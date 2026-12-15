#include <harnessfs/store/recovery/recovery.hpp>
#include <harnessfs/store/segment/segment.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_set>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace recovery = harnessfs::store::recovery;
namespace segment = harnessfs::store::segment;
namespace format = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;

namespace {

int failures = 0;
void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    std::array<char, 64> pattern{};
    constexpr std::string_view value = "/tmp/hfs-recovery-contract-XXXXXX";
    std::copy(value.begin(), value.end(), pattern.begin());
    const char* path = ::mkdtemp(pattern.data());
    if (path == nullptr) std::exit(2);
    path_ = path;
  }
  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  [[nodiscard]] const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
};

segment::RecordId id(std::uint8_t seed) {
  segment::RecordId output{};
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 19U);
  }
  return output;
}
segment::Bytes bytes(std::size_t size, std::uint8_t seed) {
  segment::Bytes output(size);
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 23U);
  }
  return output;
}

segment::SealInfo seal(const std::filesystem::path& directory,
                       std::uint64_t segment_id,
                       std::span<const std::pair<segment::RecordId, segment::Bytes>> records) {
  auto writer = segment::SegmentWriter::create(directory, segment_id);
  expect(static_cast<bool>(writer), "segment writer creates");
  if (!writer) return {};
  for (const auto& [identity, payload] : records) {
    expect(writer.value().append(identity, payload).has_value(),
           "recovery fixture record appends");
  }
  auto result = writer.value().seal();
  expect(static_cast<bool>(result), "recovery fixture segment seals");
  return result ? result.value() : segment::SealInfo{};
}

bool flip(const std::filesystem::path& path, std::uint64_t offset,
          bool read_only = false) {
  if (read_only && ::chmod(path.c_str(), 0644) != 0) return false;
  const int descriptor = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (descriptor < 0) return false;
  std::uint8_t byte{};
  const bool result = ::pread(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
                      (byte ^= 0x80U, true) &&
                      ::pwrite(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
                      ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result && (!read_only || ::chmod(path.c_str(), 0444) == 0);
}

void rebuild_restore_and_crash_gap() {
  TemporaryDirectory temporary;
  const auto segments = temporary.path() / "segments";
  const auto state = temporary.path() / "state";
  std::filesystem::create_directory(segments);
  const auto a = id(1);
  const auto b = id(2);
  const auto c = id(3);
  const auto a_old = bytes(101, 1);
  const auto a_new = bytes(211, 9);
  const auto b_bytes = bytes(303, 2);
  const auto c_bytes = bytes(17, 3);
  const std::array first_records{std::pair{a, a_old}, std::pair{b, b_bytes}};
  seal(segments, 1, first_records);

  std::vector<harnessfs::store::index::Location> original;
  {
    auto rebuilt = recovery::RestartStore::open(segments, state);
    expect(rebuilt && rebuilt.value().size() == 2 &&
               rebuilt.value().recovery_info().segments_scanned == 1 &&
               rebuilt.value().recovery_info().records_scanned == 2 &&
               rebuilt.value().recovery_info().peak_scan_records == 2,
           "fresh restart rebuilds from one bounded sealed footer index");
    if (!rebuilt) return;
    auto read = rebuilt.value().read(a);
    expect(read && read.value() == a_old,
           "rebuilt index preserves the healthy read path");
    original = rebuilt.value().entries();
  }
  {
    auto restored = recovery::RestartStore::open(segments, state);
    expect(restored && restored.value().entries() == original &&
               restored.value().recovery_info().checkpoint_restored &&
               restored.value().recovery_info().segments_scanned == 0,
           "clean restart restores exactly the checkpointed index");
  }

  const std::array second_records{std::pair{a, a_new}, std::pair{c, c_bytes}};
  seal(segments, 2, second_records);
  {
    auto crash_gap = recovery::RestartStore::open(segments, state);
    expect(crash_gap && crash_gap.value().size() == 3 &&
               crash_gap.value().recovery_info().segments_scanned == 1,
           "sealed segment missing from WAL is found after a crash");
    if (!crash_gap) return;
    auto read = crash_gap.value().read(a);
    expect(read && read.value() == a_new,
           "newer sealed locator deterministically replaces old locator");
  }

  std::error_code error;
  std::filesystem::remove_all(state, error);
  auto rebuilt_again = recovery::RestartStore::open(segments, state);
  auto rebuilt_read = rebuilt_again
                          ? rebuilt_again.value().read(a)
                          : recovery::Result<segment::Bytes>::failure(
                                recovery::RecoveryErrc::io_error);
  expect(rebuilt_again && rebuilt_again.value().size() == 3 &&
             rebuilt_again.value().recovery_info().segments_scanned == 2 &&
             rebuilt_read && rebuilt_read.value() == a_new,
         "state loss rebuilds the same index by ascending sealed segment id");
}

void online_admission_bounds_and_corruption() {
  TemporaryDirectory temporary;
  const auto segments = temporary.path() / "segments";
  std::filesystem::create_directory(segments);
  const auto identity = id(31);
  const auto payload = bytes(4099, 7);
  const std::array records{std::pair{identity, payload}};
  segment::SealInfo sealed;
  {
    auto store =
        recovery::RestartStore::open(segments, temporary.path() / "live-state");
    expect(static_cast<bool>(store), "empty restart store opens");
    if (!store) return;
    sealed = seal(segments, 31, records);
    const auto admitted = store.value().admit(sealed.path);
    auto healthy_read = store.value().read(identity);
    expect(admitted && healthy_read && healthy_read.value() == payload &&
               store.value().checkpoint(),
           "validated sealed write is WAL-published, readable, and checkpointed");
  }

  const auto many_segments = temporary.path() / "bounded-segments";
  std::filesystem::create_directory(many_segments);
  const std::array two_records{std::pair{id(40), bytes(8, 1)},
                               std::pair{id(41), bytes(9, 2)}};
  seal(many_segments, 40, two_records);
  recovery::RecoveryLimits limits;
  limits.maximum_records_per_segment = 1;
  auto bounded = recovery::RestartStore::open(
      many_segments, temporary.path() / "bounded-state", limits);
  expect(!bounded && bounded.error().code == recovery::RecoveryErrc::resource_limit,
         "footer count limit rejects before allocating the complete segment index");

  const auto corrupt_segments = temporary.path() / "corrupt-segments";
  std::filesystem::create_directory(corrupt_segments);
  const auto corrupt = seal(corrupt_segments, 50, records);
  expect(flip(corrupt.path, segment::kSegmentHeaderSize + 10, true),
         "sealed record header is fault-injected");
  auto rejected = recovery::RestartStore::open(
      corrupt_segments, temporary.path() / "corrupt-state");
  expect(!rejected && rejected.error().code == recovery::RecoveryErrc::corrupt_segment,
         "corrupt sealed headers expose no recovered index");

  const auto hidden_segment = sealed.path.string() + ".missing";
  std::filesystem::rename(sealed.path, hidden_segment);
  auto missing = recovery::RestartStore::open(
      segments, temporary.path() / "live-state");
  expect(!missing && missing.error().code == recovery::RecoveryErrc::missing_segment,
         "checkpoint locators are not exposed when their sealed segment is missing");
  std::filesystem::rename(hidden_segment, sealed.path);

  expect(flip(sealed.path, segment::kSegmentHeaderSize + 10, true),
         "checkpointed segment header is fault-injected");
  auto stale_segment = recovery::RestartStore::open(
      segments, temporary.path() / "live-state");
  expect(!stale_segment &&
             stale_segment.error().code == recovery::RecoveryErrc::corrupt_segment,
         "checkpoint cannot expose locators from a corrupt sealed segment");
  expect(flip(sealed.path, segment::kSegmentHeaderSize + 10, true),
         "checkpointed segment header is restored");

  expect(flip(temporary.path() / "live-state" / "segment-index.checkpoint", 64),
         "durable recovery checkpoint is fault-injected");
  auto checkpoint_rejected = recovery::RestartStore::open(
      segments, temporary.path() / "live-state");
  expect(!checkpoint_rejected &&
             checkpoint_rejected.error().code == recovery::RecoveryErrc::corrupt_checkpoint,
         "restart rejects corrupt checkpoint instead of scanning around it");
}

void lru_cache_sync_forget_eviction_and_orphans() {
  TemporaryDirectory temporary;
  const auto segments = temporary.path() / "lru-segs";
  const auto state = temporary.path() / "lru-state";
  std::filesystem::create_directories(segments);
  std::filesystem::path seg_orphan_path;
  {
    const int fd = ::open((segments / ".tmp-seg-orphan").c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) ::close(fd);
    auto orphan_w = segment::SegmentWriter::create(segments, 100);
    expect(static_cast<bool>(orphan_w) &&
               orphan_w.value().append(id(99), bytes(32, 9)).has_value(),
           "SegmentWriter creates temporary orphan fixture");
    if (orphan_w) {
      seg_orphan_path = segments / "segment-0000000000000064.hfsseg.tmp-12345-0";
      std::filesystem::copy_file(orphan_w.value().temporary_path(),
                                 seg_orphan_path);
    }
  }

  for (std::uint64_t s = 1; s <= 4; ++s) {
    const std::array recs{
        std::pair{id(static_cast<std::uint8_t>(10 + s)),
                  bytes(128, static_cast<std::uint8_t>(s))}};
    seal(segments, s, recs);
  }

  recovery::RecoveryLimits limits;
  limits.max_open_readers = 2;
  auto store = recovery::RestartStore::open(segments, state, limits);
  expect(store && store.value().recovery_info().orphans_swept >= 2 &&
             !std::filesystem::exists(seg_orphan_path) &&
             store.value().open_reader_count() <= 2,
         "RestartStore sweeps .tmp-* and *.hfsseg.tmp-* orphans and bounds LRU");
  if (!store) return;

  for (std::uint64_t s = 1; s <= 4; ++s) {
    auto rd = store.value().read(id(static_cast<std::uint8_t>(10 + s)));
    expect(rd && rd.value() == bytes(128, static_cast<std::uint8_t>(s)) &&
               store.value().open_reader_count() <= 2,
           "LRU eviction keeps open_reader_count <= max_open_readers");
  }

  // Concurrent reads + forget_segment synchronously evicts and closes FD.
  std::atomic<bool> stop_reads{false};
  std::thread reader_thread([&]() {
    while (!stop_reads.load(std::memory_order_relaxed)) {
      static_cast<void>(store.value().read(id(14)));
    }
  });
  // Read seg 4 once so it's hot in LRU before forgetting it.
  expect(static_cast<bool>(store.value().read(id(14))),
         "read on segment 4 succeeds before forget");
  stop_reads.store(true, std::memory_order_relaxed);
  reader_thread.join();

  const std::size_t before_forget = store.value().open_reader_count();
  expect(static_cast<bool>(store.value().forget_segment(4)) &&
             store.value().open_reader_count() < before_forget,
         "forget_segment synchronously evicts and closes cached reader FD");
  const auto seg4_path = segments / "segment-0000000000000004.hfsseg";
  ::chmod(seg4_path.c_str(), 0600);
  expect(std::filesystem::remove(seg4_path),
         "forgotten segment file can be unlinked cleanly");
  auto post_forget = store.value().read(id(14));
  expect(!post_forget &&
             post_forget.error().code == recovery::RecoveryErrc::not_found,
         "forgotten segment record is no longer readable");
}

void concurrent_acquire_vs_forget_zero_unlinked_fds() {
  auto scan_unlinked = []() {
    std::unordered_set<int> fds;
    struct stat st {};
    for (int fd = 0; fd < 1024; ++fd) if (::fcntl(fd, F_GETFD) != -1 && ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 0) fds.insert(fd);
    return fds;
  };
  const auto baseline_unlinked = scan_unlinked();
  for (int round = 0; round < 25; ++round) {
    TemporaryDirectory temporary;
    const auto segments = temporary.path() / "race-segs", state = temporary.path() / "race-state";
    std::filesystem::create_directories(segments);
    for (std::uint64_t s = 1; s <= 3; ++s) {
      std::vector<std::pair<segment::RecordId, segment::Bytes>> recs;
      for (int k = 0; k < 20; ++k) recs.emplace_back(id(static_cast<std::uint8_t>(s * 30 + k)), bytes(64, static_cast<std::uint8_t>(s + k)));
      seal(segments, s, recs);
    }
    recovery::RecoveryLimits limits;
    limits.max_open_readers = 1;
    auto store = recovery::RestartStore::open(segments, state, limits);
    expect(static_cast<bool>(store), "race test RestartStore opens");
    if (!store) return;

    std::atomic<bool> start{false}, stop{false};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
      readers.emplace_back([&]() {
        while (!start.load(std::memory_order_acquire)) {}
        while (!stop.load(std::memory_order_relaxed)) static_cast<void>(store.value().read(id(30)));
      });
    }
    start.store(true, std::memory_order_release);
    static_cast<void>(store.value().read(id(60)));
    static_cast<void>(store.value().read(id(90)));
    expect(static_cast<bool>(store.value().forget_segment(1)), "forget_segment(1) succeeds under concurrent readers");
    const auto seg1_path = segments / "segment-0000000000000001.hfsseg";
    ::chmod(seg1_path.c_str(), 0600);
    expect(std::filesystem::remove(seg1_path), "seg1 unlinks cleanly");
    stop.store(true, std::memory_order_release);
    for (auto& r : readers) r.join();

    for (int fd : scan_unlinked()) if (!baseline_unlinked.contains(fd)) { expect(false, "0 new unlinked regular FDs remain open after forget+unlink"); return; }
  }
}

}  // namespace

int main() {
  rebuild_restore_and_crash_gap();
  online_admission_bounds_and_corruption();
  lru_cache_sync_forget_eviction_and_orphans();
  concurrent_acquire_vs_forget_zero_unlinked_fds();
  if (failures != 0) {
    std::cerr << failures << " recovery contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "bounded restart recovery contract passed\n";
  return 0;
}
