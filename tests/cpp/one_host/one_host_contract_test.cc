#include <harnessfs/one_host/assembly.hpp>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace one = harnessfs::one_host;
namespace client = harnessfs::client::core;

namespace {

int failures = 0;

template <class T>
void check(T&& condition, std::string_view message) {
  if (!static_cast<bool>(condition)) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

client::Bytes bytes(std::string_view value) {
  const auto* first = reinterpret_cast<const std::byte*>(value.data());
  return {first, first + value.size()};
}

std::string text(std::span<const std::byte> value) {
  return {reinterpret_cast<const char*>(value.data()), value.size()};
}

std::filesystem::path make_device(std::filesystem::path root,
                                  std::string_view name) {
  const auto path = root / name;
  const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
  check(fd >= 0, "sparse device opens");
  if (fd >= 0) {
    check(::ftruncate(fd, 1LL << 40) == 0, "sparse device is one TiB");
    check(::close(fd) == 0, "sparse device closes");
  }
  return path;
}

void durable_namespace_round_trip(const std::filesystem::path& device) {
  constexpr std::string_view cluster = "one-host-contract-cluster";
  auto formatted = one::initialize(device, cluster);
  check(formatted && formatted.value(), "fresh device formats PENDING");
  auto pending = one::inspect(device, cluster);
  check(pending && pending.value().phase == one::Phase::pending &&
            pending.value().files == 0,
        "formatted store and namespace reopen as PENDING");
  check(!one::open_model(device, cluster),
        "PENDING store cannot expose a file model");
  auto promoted = one::promote_serving(device, cluster);
  check(promoted && promoted.value(), "reopened PENDING store promotes");

  auto opened = one::open_model(device, cluster);
  check(opened, "SERVING store opens the production model");
  if (!opened) return;
  auto model = std::move(opened.value());
  auto created = model->create(1, "alpha", 0640, O_RDWR);
  check(created, "nonempty file create succeeds");
  if (!created) return;
  const auto inode = created.value().inode.number;
  const auto token = created.value().token;
  const auto payload = bytes("committed-data");
  check(model->write(token, 0, payload, false, false),
        "ordinary write stages bytes");
  check(model->flush(token, false), "fsync publication reaches device");
  const auto tail = bytes("tail");
  check(model->write(token, 1024U * 1024U, tail, false, false),
        "sparse write stages a hole");
  check(model->flush(token, false), "sparse generation reaches device");
  check(model->close(token), "published handle closes");
  model.reset();

  opened = one::open_model(device, cluster);
  check(opened, "clean restart reopens the same namespace");
  if (!opened) return;
  model = std::move(opened.value());
  auto found = model->lookup(1, "alpha");
  check(found && found.value().number == inode &&
            found.value().size == 1024U * 1024U + tail.size(),
        "inode identity and sparse size survive restart");
  auto reader = model->open(inode, found.value().generation, O_RDONLY);
  check(reader, "restarted file opens");
  if (reader) {
    auto prefix = model->read(reader.value().token, 0, payload.size());
    auto hole = model->read(reader.value().token, 512U * 1024U, 16);
    auto suffix = model->read(reader.value().token, 1024U * 1024U, tail.size());
    check(prefix && text(prefix.value().bytes) == "committed-data",
          "committed prefix survives restart");
    check(hole && hole.value().bytes == client::Bytes(16),
          "sparse hole reads as zeroes");
    check(suffix && text(suffix.value().bytes) == "tail",
          "committed sparse tail survives restart");
    check(model->close(reader.value().token), "reader closes");
  }
  check(model->rename(1, "alpha", 1, "renamed", 0),
        "rename commits atomically");
  check(!model->lookup(1, "alpha") && model->lookup(1, "renamed"),
        "rename changes exactly one dentry");
  check(model->truncate(inode, 4, 0), "truncate commits a shorter generation");
  auto victim = model->create(1, "victim", 0600, O_RDWR);
  check(victim, "unlink victim creates");
  if (victim) check(model->close(victim.value().token), "victim closes");
  check(model->unlink(1, "victim"), "unlink commits");
  check(!model->lookup(1, "victim"), "unlinked name is absent");
  model.reset();

  opened = one::open_model(device, cluster);
  check(opened, "forced-restart equivalent reopens fsynced state");
  if (opened) {
    auto final = opened.value()->lookup(1, "renamed");
    check(final && final.value().size == 4,
          "rename, unlink, and truncate survive reopen");
  }
}

void missing_and_corrupt_fail_closed(const std::filesystem::path& root) {
  const auto device = make_device(root, "corrupt-device");
  constexpr std::string_view cluster = "corruption-contract";
  check(one::initialize(device, cluster), "corruption device initializes");
  check(one::promote_serving(device, cluster), "corruption device promotes");
  const int fd = ::open(device.c_str(), O_RDWR);
  check(fd >= 0, "corruption device reopens for fault injection");
  if (fd >= 0) {
    const std::array<std::uint64_t, 2> offsets{
        1024ULL * 1024ULL, 129ULL * 1024ULL * 1024ULL};
    const char damaged = 'X';
    for (const auto offset : offsets) {
      check(::pwrite(fd, &damaged, 1, static_cast<off_t>(offset)) == 1,
            "snapshot header fault injects");
    }
    check(::fdatasync(fd) == 0, "corruption reaches backing device");
    ::close(fd);
  }
  auto corrupt = one::inspect(device, cluster);
  check(!corrupt && corrupt.error().code == one::Errc::corrupt,
        "corrupt backing state fails closed");
  const auto missing = root / "missing-device";
  check(!one::inspect(missing, cluster), "missing backing state fails closed");
}

}  // namespace

int main() {
  std::array<char, 64> pattern{};
  std::snprintf(pattern.data(), pattern.size(), "/tmp/hfs-one-host-%ld-XXXXXX",
                static_cast<long>(::getpid()));
  char* made = ::mkdtemp(pattern.data());
  check(made != nullptr, "temporary root creates");
  if (made == nullptr) return 1;
  const std::filesystem::path root(made);
  durable_namespace_round_trip(make_device(root, "device"));
  missing_and_corrupt_fail_closed(root);
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  return failures == 0 ? 0 : 1;
}
