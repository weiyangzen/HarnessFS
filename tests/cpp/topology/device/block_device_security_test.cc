#include <harnessfs/topology/device/block_device.hpp>

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace td = harnessfs::topology::device;
namespace wal = harnessfs::platform::wal;
int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}
#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

class TestRegularFileProbeOps final : public td::DeviceProbeOps {
 public:
  bool empty_stable_id{false};

  td::DeviceOpenStatus inspect_open_fd(
      int, const struct stat& st, td::FdProbeInfo& out) const override {
    if (!S_ISREG(st.st_mode)) {
      return {td::DeviceOpenErrc::not_a_block_device, EINVAL, "not reg"};
    }
    out.is_block_device = false;
    if (st.st_size <= 0) {
      return {td::DeviceOpenErrc::zero_capacity, EINVAL, "zero"};
    }
    out.capacity_bytes = static_cast<std::uint64_t>(st.st_size);
    out.stable_id = empty_stable_id
                        ? std::string{}
                        : "test-wwn-" + std::to_string(st.st_dev) + "-" +
                              std::to_string(st.st_ino);
    return {};
  }
};

std::filesystem::path make_temp_dir(std::string_view suffix) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs-blk-sec-" + std::to_string(::getpid()) + "-" +
                    std::string(suffix));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

bool create_zero_img(const std::filesystem::path& path, std::uint64_t size) {
  const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  const bool ok = ::ftruncate(fd, static_cast<off_t>(size)) == 0;
  ::close(fd);
  return ok;
}

bool write_at(const std::filesystem::path& path, std::uint64_t offset, std::span<const std::byte> bytes) {
  const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (fd < 0) return false;
  const auto st = wal::pwrite_all(fd, bytes, offset);
  ::close(fd);
  return st.ok();
}

std::vector<std::byte> read_head(const std::filesystem::path& path, std::size_t n) {
  std::vector<std::byte> buf(n);
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  const auto r = wal::pread_up_to(fd, buf, 0);
  ::close(fd);
  if (!r) return {};
  buf.resize(r.value());
  return buf;
}

td::DeviceOpenStatus write_fmt(td::ValidatedDevice&& dev, std::span<const std::byte> bytes) {
  return td::format_validated_device(std::move(dev), [&](int fd, const td::DeviceMetadata&) {
    const auto pw = wal::pwrite_all(fd, bytes, 0);
    return pw ? td::DeviceOpenStatus{}
              : td::DeviceOpenStatus{td::DeviceOpenErrc::io_error, pw.error().sys_errno, pw.error().message};
  });
}

void symlink_and_production_nonblk_rejected() {
  const auto dir = make_temp_dir("nonblk");
  const auto reg = dir / "real.img", link = dir / "link.img", sub = dir / "subdir", fifo = dir / "pipe.fifo";
  CHECK(create_zero_img(reg, 2ULL << 20));
  std::error_code ec;
  std::filesystem::create_symlink(reg, link, ec);
  std::filesystem::create_directory(sub, ec);
  CHECK(!ec && ::mkfifo(fifo.c_str(), 0600) == 0);

  TestRegularFileProbeOps test_ops;
  const auto r_sym1 = td::open_and_probe_device(link.string(), {}, test_ops);
  const auto r_sym2 = td::open_and_probe_device(link.string());
  CHECK(!r_sym1 && r_sym1.status.error == td::DeviceOpenErrc::symlink_rejected && r_sym1.status.sys_errno == ELOOP);
  CHECK(!r_sym2 && r_sym2.status.error == td::DeviceOpenErrc::symlink_rejected && r_sym2.status.sys_errno == ELOOP);
  CHECK(td::open_and_probe_device(reg.string()).status.error == td::DeviceOpenErrc::not_a_block_device);
  td::DeviceOpenOptions ro{true, false, true}, rw{false, false, true};
  for (const auto& p : {sub, fifo}) {
    CHECK(td::open_and_probe_device(p.string(), ro).status.error == td::DeviceOpenErrc::not_a_block_device);
    CHECK(td::open_and_probe_device(p.string(), rw).status.error == td::DeviceOpenErrc::not_a_block_device);
  }
  std::filesystem::remove_all(dir, ec);
}

void legacy_v01_and_signature_guards() {
  const auto dir = make_temp_dir("v01");
  TestRegularFileProbeOps test_ops;
  CHECK(std::string_view(td::to_string(td::DeviceOpenErrc::legacy_v01_one_host_format_detected)) ==
        "legacy_v01_one_host_format_detected");

  td::DeviceOpenOptions allow_opts{false, true, true}, fmt_opts{false, false, true};
  for (const std::uint64_t off : {std::uint64_t{0}, td::kLegacyV01FirstSlotOffset, td::kLegacyV01SecondSlotOffset}) {
    const auto img = dir / ("v01-" + std::to_string(off) + ".img");
    CHECK(create_zero_img(img, std::max<std::uint64_t>(2ULL << 20, off + 4096)));
    CHECK(write_at(img, off, td::kLegacyV01OneHostMagic));
    CHECK(td::open_and_probe_device(img.string(), {}, test_ops).status.error ==
          td::DeviceOpenErrc::legacy_v01_one_host_format_detected);
    CHECK(td::open_and_probe_device(img.string(), allow_opts, test_ops).status.error ==
          td::DeviceOpenErrc::legacy_v01_one_host_format_detected);
  }

  const auto clean = dir / "clean-2m.img";
  CHECK(create_zero_img(clean, 2ULL << 20));
  auto res = td::open_and_probe_device(clean.string(), fmt_opts, test_ops);
  CHECK(res && res.device->metadata().existing_signatures.empty());
  static constexpr std::array<std::byte, 4> kFmt{std::byte{'H'}, std::byte{'F'}, std::byte{'S'}, std::byte{'2'}};
  if (res) {
    CHECK(write_fmt(std::move(*res.device), kFmt).ok());
    const auto got = read_head(clean, kFmt.size());
    CHECK(got.size() == kFmt.size() && std::memcmp(got.data(), kFmt.data(), kFmt.size()) == 0);
  }

  const auto dirty = dir / "dirty.img";
  CHECK(create_zero_img(dirty, 2ULL << 20));
  const std::array<std::byte, 1> mark{std::byte{0x5a}};
  CHECK(write_at(dirty, 4095, mark));
  CHECK(td::open_and_probe_device(dirty.string(), fmt_opts, test_ops).status.error ==
        td::DeviceOpenErrc::existing_signatures_detected);
  auto r_ok = td::open_and_probe_device(dirty.string(), allow_opts, test_ops);
  CHECK(r_ok && r_ok.device->metadata().existing_signatures.size() == 1 &&
        r_ok.device->metadata().existing_signatures.front() == "nonzero-leading-4KiB");
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

void single_open_toctou_and_concurrent_race() {
  const auto dir = make_temp_dir("toctou");
  const auto target = dir / "target.img", link_a = dir / "a-hardlink.img", decoy_b = dir / "decoy-b.img";
  CHECK(create_zero_img(target, 2ULL << 20));
  std::error_code ec;
  std::filesystem::create_hard_link(target, link_a, ec);
  CHECK(!ec && create_zero_img(decoy_b, 2ULL << 20));
  CHECK(write_at(decoy_b, 0, td::kLegacyV01OneHostMagic));

  TestRegularFileProbeOps test_ops;
  auto res = td::open_and_probe_device(target.string(), {false, false, true}, test_ops);
  CHECK(res);
  if (res) {
    std::filesystem::remove(target, ec);
    std::filesystem::create_symlink(decoy_b, target, ec);
    CHECK(!ec);
    static constexpr std::array<std::byte, 4> kA{std::byte{'A'}, std::byte{'_'}, std::byte{'O'}, std::byte{'K'}};
    CHECK(write_fmt(std::move(*res.device), kA).ok());
    const auto a = read_head(link_a, kA.size());
    const auto b = read_head(decoy_b, td::kLegacyV01OneHostMagic.size());
    CHECK(a.size() == kA.size() && std::memcmp(a.data(), kA.data(), kA.size()) == 0);
    CHECK(b.size() == td::kLegacyV01OneHostMagic.size() &&
          std::memcmp(b.data(), td::kLegacyV01OneHostMagic.data(), td::kLegacyV01OneHostMagic.size()) == 0);
  }

  const auto race_target = dir / "race.img", race_real = dir / "race-real.img";
  CHECK(create_zero_img(race_real, 2ULL << 20));
  struct stat real_st{};
  CHECK(::stat(race_real.c_str(), &real_st) == 0);
  std::atomic<bool> stop{false};
  std::thread swapper([&] {
    while (!stop.load(std::memory_order_relaxed)) {
      std::error_code sec;
      std::filesystem::remove(race_target, sec);
      std::filesystem::create_hard_link(race_real, race_target, sec);
      std::filesystem::remove(race_target, sec);
      std::filesystem::create_symlink(decoy_b, race_target, sec);
    }
  });
  for (int i = 0; i < 200; ++i) {
    const auto r = td::open_and_probe_device(race_target.string(), {true, false, false}, test_ops);
    if (r) CHECK(r.device->metadata().st_ino == static_cast<std::uint64_t>(real_st.st_ino));
    else CHECK(r.status.error == td::DeviceOpenErrc::symlink_rejected || r.status.error == td::DeviceOpenErrc::not_found);
  }
  stop.store(true, std::memory_order_relaxed);
  swapper.join();
  std::filesystem::remove_all(dir, ec);
}

void edge_cases_and_flock_busy() {
  const auto dir = make_temp_dir("edges");
  TestRegularFileProbeOps test_ops, no_id;
  no_id.empty_stable_id = true;
  CHECK(td::open_and_probe_device("", {}, test_ops).status.error == td::DeviceOpenErrc::invalid_argument);
  CHECK(td::open_and_probe_device((dir / "missing.img").string(), {}, test_ops).status.error == td::DeviceOpenErrc::not_found);
  const auto zero = dir / "zero.img", ok = dir / "ok.img";
  CHECK(create_zero_img(zero, 0));
  CHECK(td::open_and_probe_device(zero.string(), {}, test_ops).status.error == td::DeviceOpenErrc::zero_capacity);
  CHECK(create_zero_img(ok, 2ULL << 20));
  CHECK(td::open_and_probe_device(ok.string(), {}, no_id).status.error == td::DeviceOpenErrc::stable_identity_unavailable);
  td::DeviceOpenOptions lock_opts{false, false, true};
  auto held = td::open_and_probe_device(ok.string(), lock_opts, test_ops);
  CHECK(held);
  if (held) CHECK(td::open_and_probe_device(ok.string(), lock_opts, test_ops).status.error == td::DeviceOpenErrc::busy);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

}  // namespace

int main() {
  symlink_and_production_nonblk_rejected();
  legacy_v01_and_signature_guards();
  single_open_toctou_and_concurrent_race();
  edge_cases_and_flock_busy();
  if (failures != 0) {
    std::cerr << failures << " block_device security checks failed\n";
    return 1;
  }
  return 0;
}
