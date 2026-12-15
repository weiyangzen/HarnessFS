#include <harnessfs/format/v2.hpp>
#include <harnessfs/gc/cleaner/cleaner.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/store/recovery/recovery.hpp>
#include <harnessfs/store/segment/segment.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace cleaner = harnessfs::gc::cleaner;
namespace format = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace store_index = harnessfs::store::index;
namespace recovery = harnessfs::store::recovery;
namespace segment = harnessfs::store::segment;
namespace target = harnessfs::store::target;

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
    constexpr std::string_view prefix = "/tmp/hfs-cleaner-fault-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), pattern.begin());
    const char* result = ::mkdtemp(pattern.data());
    if (result == nullptr) std::exit(2);
    root = result;
    std::filesystem::create_directories(segments());
  }
  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(root, error);
  }
  [[nodiscard]] std::filesystem::path segments() const {
    return root / "segments";
  }
  [[nodiscard]] std::filesystem::path index_state() const {
    return root / "index";
  }
  [[nodiscard]] std::filesystem::path cleaner_state() const {
    return root / "cleaner";
  }
  std::filesystem::path root;
};

segment::RecordId id(std::uint8_t seed) {
  segment::RecordId output{};
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 19U);
  }
  return output;
}

segment::Bytes payload(std::uint8_t seed, std::size_t size) {
  segment::Bytes output(size);
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 11U);
  }
  return output;
}

using Record = std::pair<segment::RecordId, segment::Bytes>;

std::vector<segment::RecordLocator> write_segment(
    const std::filesystem::path& directory, std::uint64_t segment_id,
    const std::vector<Record>& records) {
  auto writer = segment::SegmentWriter::create(directory, segment_id);
  if (!writer) std::exit(2);
  for (const auto& [record_id, bytes] : records) {
    if (!writer.value().append(record_id, bytes)) std::exit(2);
  }
  auto sealed = writer.value().seal();
  if (!sealed) std::exit(2);
  auto reader = segment::SegmentReader::open(sealed.value().path);
  if (!reader) std::exit(2);
  return {reader.value().records().begin(), reader.value().records().end()};
}

std::filesystem::path segment_path(const std::filesystem::path& directory,
                                   std::uint64_t id) {
  constexpr char digits[] = "0123456789abcdef";
  std::array<char, 16> encoded{};
  for (std::size_t index = 0; index != encoded.size(); ++index) {
    const unsigned shift = static_cast<unsigned>((15 - index) * 4);
    encoded[index] = digits[(id >> shift) & 0xfU];
  }
  return directory / ("segment-" + std::string(encoded.begin(), encoded.end()) +
                      ".hfsseg");
}

bool has_copy_temporary(const std::filesystem::path& directory,
                        std::uint64_t target) {
  const auto prefix = segment_path(directory, target).filename().string() +
                      ".tmp-";
  for (const auto& entry : std::filesystem::directory_iterator(directory)) {
    if (entry.path().filename().string().starts_with(prefix)) return true;
  }
  return false;
}

class AllowGate final : public cleaner::ReclamationGate {
 public:
  bool grace_elapsed(const cleaner::ReclamationProof&) noexcept override {
    return true;
  }
};

bool reachable(store_index::DurableIndex& durable_index,
               const std::filesystem::path& directory,
               const Record& expected) {
  auto location = durable_index.lookup(expected.first);
  if (!location) return false;
  const auto path = segment_path(directory, location.value().segment_id);
  if (!std::filesystem::exists(path)) return false;
  auto reader = segment::SegmentReader::open(path);
  if (!reader) return false;
  auto bytes = reader.value().read(location.value().record);
  return bytes && bytes.value() == expected.second;
}

void crash_at_every_durable_cut() {
  const std::array cuts{
      cleaner::CutPoint::intent_durable,
      cleaner::CutPoint::record_copied,
      cleaner::CutPoint::target_sealed,
      cleaner::CutPoint::locators_committed,
      cleaner::CutPoint::reclamation_authorized,
      cleaner::CutPoint::source_forgotten,
      cleaner::CutPoint::source_retired,
      cleaner::CutPoint::source_unlinked,
      cleaner::CutPoint::intent_cleared,
  };
  for (const auto cut : cuts) {
    TemporaryDirectory temporary;
    const Record live_a{id(1), payload(10, 700)};
    const Record live_b{id(2), payload(20, 1300)};
    const Record dead_old{id(3), payload(30, 500)};
    const Record dead_new{id(3), payload(40, 600)};
    {
      auto opened = store_index::DurableIndex::open(temporary.index_state());
      if (!opened) std::exit(2);
      auto& durable_index = opened.value();
      const auto source = write_segment(
          temporary.segments(), 100, {live_a, live_b, dead_old});
      const auto newer = write_segment(temporary.segments(), 101, {dead_new});
      if (!durable_index.commit_segment(100, source) ||
          !durable_index.commit_segment(101, newer)) {
        std::exit(2);
      }
    }

    const pid_t child = ::fork();
    if (child < 0) std::exit(2);
    if (child == 0) {
      auto opened = store_index::DurableIndex::open(temporary.index_state());
      if (!opened) ::_exit(3);
      auto& durable_index = opened.value();
      auto opened_cleaner = cleaner::SegmentCleaner::open(
          temporary.segments(), temporary.cleaner_state(), durable_index);
      if (!opened_cleaner) ::_exit(4);
      AllowGate gate;
      static_cast<void>(opened_cleaner.value().clean(
          {100, 200}, gate,
          [cut](cleaner::CutPoint observed) {
            if (observed == cut) {
              ::_exit(90);
            }
            return false;
          }));
      ::_exit(5);
    }
    int child_status = 0;
    if (::waitpid(child, &child_status, 0) != child) std::exit(2);
    expect(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 90,
           "the child process crashes at the selected cleaner boundary");

    if (cut == cleaner::CutPoint::source_retired) {
      auto pre_resume_store = recovery::RestartStore::open(
          temporary.segments(), temporary.index_state());
      expect(pre_resume_store && pre_resume_store.value().read(live_a.first) &&
                 pre_resume_store.value().read(live_a.first).value() ==
                     live_a.second,
             "RestartStore::open succeeds immediately after crash at "
             "CutPoint::source_retired without missing_segment brick");
    }

    {
      auto reopened = store_index::DurableIndex::open(temporary.index_state());
      expect(static_cast<bool>(reopened),
             "the locator index replays after an injected crash");
      if (!reopened) continue;
      auto& durable_index = reopened.value();
      expect(reachable(durable_index, temporary.segments(), live_a) &&
                 reachable(durable_index, temporary.segments(), live_b) &&
                 reachable(durable_index, temporary.segments(), dead_new),
             "every record reachable before the crash remains reachable");

      auto restarted = cleaner::SegmentCleaner::open(
          temporary.segments(), temporary.cleaner_state(), durable_index);
      expect(static_cast<bool>(restarted),
             "the cleaner reopens its checksummed intent after a crash");
      if (!restarted) continue;
      AllowGate gate;
      if (cut == cleaner::CutPoint::intent_cleared) {
        expect(!restarted.value().pending(),
               "the final cut observes an already cleared intent");
      } else {
        auto resumed = restarted.value().resume(gate);
        expect(resumed && resumed.value().resumed && resumed.value().reclaimed,
               "restart idempotently completes the pending clean");
      }
      expect(!restarted.value().pending() &&
                 !std::filesystem::exists(
                     segment_path(temporary.segments(), 100)) &&
                 std::filesystem::exists(
                     segment_path(temporary.segments(), 200)) &&
                 !has_copy_temporary(temporary.segments(), 200) &&
                 reachable(durable_index, temporary.segments(), live_a) &&
                 reachable(durable_index, temporary.segments(), live_b) &&
                 reachable(durable_index, temporary.segments(), dead_new),
             "completion reclaims only the old segment and preserves data");
    }

    auto store = recovery::RestartStore::open(
        temporary.segments(), temporary.index_state());
    expect(store && store.value().read(live_a.first) &&
               store.value().read(live_a.first).value() == live_a.second &&
               store.value().read(live_b.first) &&
               store.value().read(live_b.first).value() == live_b.second &&
               store.value().read(dead_new.first) &&
               store.value().read(dead_new.first).value() == dead_new.second,
           "the normal recovery path accepts every completed crash case");
  }
}

void a_corrupt_intent_fails_closed() {
  TemporaryDirectory temporary;
  std::filesystem::create_directories(temporary.cleaner_state());
  const auto intent = temporary.cleaner_state() / "segment-cleaner.intent";
  const int descriptor =
      ::open(intent.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) std::exit(2);
  std::array<std::uint8_t, 160> corrupt{};
  corrupt[0] = 'X';
  if (::write(descriptor, corrupt.data(), corrupt.size()) !=
          static_cast<ssize_t>(corrupt.size()) ||
      ::fsync(descriptor) != 0) {
    std::exit(2);
  }
  ::close(descriptor);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto result = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), opened.value());
  expect(!result && result.error().code == cleaner::CleanerErrc::corrupt_intent,
         "a corrupt restart intent blocks reclamation rather than guessing");
}

bool has_unlinked_open_regular_fd() {
  for (int fd = 3; fd < 1024; ++fd) {
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 0) {
      return true;
    }
  }
  return false;
}

void forget_evicts_reader_cache_before_retire_and_zero_deleted_fds() {
  TemporaryDirectory temporary;
  const auto target_root = temporary.root / "target";
  std::filesystem::create_directories(target_root / "segs");

  const std::array<std::uint8_t, 32> seed{7};
  auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed);
  if (!kp) std::exit(2);
  target::LocalStorageTargetConfig cfg{};
  cfg.segment_directory = target_root / "segs";
  cfg.index_state_directory = target_root / "idx";
  cfg.locator_state_directory = target_root / "loc";
  cfg.next_segment_id = 1;
  cfg.local_signing_seed = seed;
  cfg.local_public_key = kp.value().public_key;

  auto storage = target::LocalStorageTarget::open(cfg);
  expect(static_cast<bool>(storage), "LocalStorageTarget opens");
  if (!storage) return;

  ports::StorageObjectKey key{};
  key.content_id.fill(0x22);
  key.generation = 1;
  key.extent_index = 0;
  key.shard_index = 0;
  const auto body = payload(33, 256);

  format::PersistentHeaderV2 hdr{};
  hdr.cluster_uuid.fill(1);
  hdr.object_id = key.content_id;
  hdr.data_generation = key.generation;
  hdr.extent_index = key.extent_index;
  hdr.layout_epoch = 1;
  hdr.k = 2;
  hdr.m = 1;
  hdr.shard_index = 0;
  hdr.codec = format::Codec::xor_p;
  hdr.logical_length = 512;
  hdr.payload_length = 256;
  hdr.payload_blake3 = harnessfs::platform::crypto::blake3_256(body);

  ports::StageShardRequest sreq{};
  sreq.cluster_uuid = hdr.cluster_uuid;
  sreq.key = key;
  sreq.target = {ports::Uuid{1}, ports::Uuid{2}};
  sreq.header = hdr;
  sreq.payload = body;
  sreq.layout_epoch = 1;
  expect(static_cast<bool>(storage.value()->stage_shard(sreq)),
         "shard stages into LocalStorageTarget");
  auto sealed = storage.value()->seal_shard(sreq);
  expect(static_cast<bool>(sealed) && sealed.value().segment_id == 1,
         "shard seals as segment 1");
  if (!sealed) return;

  // Read concurrently across threads to warm ReaderCache FD before cleaner forget.
  std::atomic<bool> keep_reading{true};
  std::thread reader_thread([&] {
    while (keep_reading.load(std::memory_order_relaxed)) {
      static_cast<void>(
          storage.value()->read_shard({key, 1, true}));
    }
  });
  while (storage.value()->store().open_reader_count() == 0) {
    std::this_thread::yield();
  }
  keep_reading.store(false, std::memory_order_relaxed);
  reader_thread.join();
  expect(storage.value()->store().open_reader_count() == 1,
         "ReaderCache pins an open FD before cleaner forget");

  // Also set up cleaner segment 1 -> 2 in temporary.segments() and attach
  // storage_target + on_forget_evict_readers hook to verify ordering.
  auto opened_idx = store_index::DurableIndex::open(temporary.index_state());
  if (!opened_idx) std::exit(2);
  auto& durable_index = opened_idx.value();
  const auto rec = write_segment(temporary.segments(), 1,
                                 {{id(71), payload(71, 256)}});
  if (!durable_index.commit_segment(1, rec)) std::exit(2);

  bool hook_called = false;
  bool source_present_during_forget = false;
  std::vector<cleaner::CutPoint> cut_sequence;

  cleaner::CleanerDependencies deps;
  deps.storage_target = storage.value().get();
  deps.on_forget_evict_readers = [&](std::uint64_t seg_id) {
    hook_called = (seg_id == 1);
    source_present_during_forget =
        std::filesystem::exists(segment_path(temporary.segments(), seg_id));
    return cleaner::CleanerError{};
  };

  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index, {}, deps);
  expect(static_cast<bool>(opened_cleaner), "cleaner opens with StorageTargetPort");
  if (!opened_cleaner) return;

  AllowGate gate;
  auto res = opened_cleaner.value().clean(
      {1, 2}, gate, [&](cleaner::CutPoint cp) {
        cut_sequence.push_back(cp);
        if (cp == cleaner::CutPoint::source_forgotten) {
          expect(storage.value()->store().open_reader_count() == 0,
                 "ReaderCache FD evicted synchronously at source_forgotten");
          expect(std::filesystem::exists(segment_path(temporary.segments(), 1)),
                 "source file still on disk at source_forgotten before retire");
        }
        if (cp == cleaner::CutPoint::source_retired ||
            cp == cleaner::CutPoint::source_unlinked) {
          expect(!has_unlinked_open_regular_fd(),
                 "zero unlinked regular FDs held open after retire/unlink");
        }
        return false;
      });

  expect(res && res.value().reclaimed, "cleaner completes with StorageTargetPort");
  expect(hook_called && source_present_during_forget,
         "on_forget_evict_readers ran strictly before retire_source()");
  expect(storage.value()->store().open_reader_count() == 0,
         "ReaderCache has 0 open FDs post-clean");
  expect(!has_unlinked_open_regular_fd(),
         "process has 0 unlinked regular FDs post-clean");

  const auto it_forgotten = std::find(cut_sequence.begin(), cut_sequence.end(),
                                      cleaner::CutPoint::source_forgotten);
  const auto it_retired = std::find(cut_sequence.begin(), cut_sequence.end(),
                                    cleaner::CutPoint::source_retired);
  expect(it_forgotten != cut_sequence.end() &&
             it_retired != cut_sequence.end() && it_forgotten < it_retired,
         "CutPoint::source_forgotten strictly precedes CutPoint::source_retired");
}

void resume_from_durable_forgotten_evicts_reader_cache_and_zero_deleted_fds() {
  class UnreferencedManifest final : public ports::ManifestReader {
   public:
    ports::Result<ports::Digest256> get_inode_manifest(
        ports::InodeId) const override {
      return ports::Result<ports::Digest256>::failure(
          ports::PortErrc::not_found);
    }
    ports::Result<ports::ManifestBlockLookup> read_manifest_block(
        const ports::Digest256&, std::uint64_t) const override {
      return ports::Result<ports::ManifestBlockLookup>::failure(
          ports::PortErrc::not_found);
    }
    ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(
        ports::InodeId) const override {
      return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
    }
    ports::Result<bool> is_object_referenced(const ports::Digest256&,
                                             std::uint64_t) const override {
      return ports::Result<bool>::success(false);
    }
    ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(
        const ports::Digest256&, const ports::Digest256&) const override {
      return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
    }
  };

  TemporaryDirectory temporary;
  const auto target_root = temporary.root / "target";

  const std::array<std::uint8_t, 32> seed{11};
  auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed);
  if (!kp) std::exit(2);
  target::LocalStorageTargetConfig cfg{};
  cfg.segment_directory = temporary.segments();
  cfg.index_state_directory = target_root / "idx";
  cfg.locator_state_directory = target_root / "loc";
  cfg.next_segment_id = 1;
  cfg.recovery_limits.max_open_readers = 1;
  cfg.local_signing_seed = seed;
  cfg.local_public_key = kp.value().public_key;

  ports::StorageObjectKey key{};
  key.content_id.fill(0x33);
  key.generation = 1;
  key.extent_index = 0;
  key.shard_index = 0;
  const auto body = payload(44, 256);

  format::PersistentHeaderV2 hdr{};
  hdr.cluster_uuid.fill(2);
  hdr.object_id = key.content_id;
  hdr.data_generation = key.generation;
  hdr.extent_index = key.extent_index;
  hdr.layout_epoch = 1;
  hdr.k = 2;
  hdr.m = 1;
  hdr.shard_index = 0;
  hdr.codec = format::Codec::xor_p;
  hdr.logical_length = 512;
  hdr.payload_length = 256;
  hdr.payload_blake3 = harnessfs::platform::crypto::blake3_256(body);

  ports::StageShardRequest sreq{};
  sreq.cluster_uuid = hdr.cluster_uuid;
  sreq.key = key;
  sreq.target = {ports::Uuid{3}, ports::Uuid{4}};
  sreq.header = hdr;
  sreq.payload = body;
  sreq.layout_epoch = 1;

  {
    auto storage = target::LocalStorageTarget::open(cfg);
    expect(static_cast<bool>(storage), "LocalStorageTarget opens for seed");
    if (!storage) return;
    expect(static_cast<bool>(storage.value()->stage_shard(sreq)),
           "shard stages into shared segment directory");
    auto sealed = storage.value()->seal_shard(sreq);
    expect(static_cast<bool>(sealed) && sealed.value().segment_id == 1,
           "shard seals as segment 1");
    if (!sealed) return;
  }

  auto opened_idx = store_index::DurableIndex::open(temporary.index_state());
  if (!opened_idx) std::exit(2);
  auto& durable_index = opened_idx.value();
  auto reader1 = segment::SegmentReader::open(
      segment_path(temporary.segments(), 1));
  if (!reader1) std::exit(2);
  if (!durable_index.commit_segment(1, reader1.value().records())) std::exit(2);
  reader1 = segment::Result<segment::SegmentReader>::failure(
      segment::SegmentErrc::not_found);

  UnreferencedManifest manifest;
  const auto retired_blocker =
      temporary.segments() /
      ".segment-cleaner-retired-0000000000000001-0000000000000002";
  {
    cleaner::CleanerDependencies seed_deps;
    seed_deps.manifest_reader = &manifest;
    auto opened_cleaner = cleaner::SegmentCleaner::open(
        temporary.segments(), temporary.cleaner_state(), durable_index, {},
        seed_deps);
    expect(static_cast<bool>(opened_cleaner), "cleaner opens before fault");
    if (!opened_cleaner) return;
    AllowGate gate;
    auto failed = opened_cleaner.value().clean(
        {1, 2}, gate, [&](cleaner::CutPoint cp) {
          if (cp == cleaner::CutPoint::source_forgotten) {
            const int fd = ::open(retired_blocker.c_str(),
                                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd < 0) std::exit(2);
            ::close(fd);
          }
          return false;
        });
    expect(!failed &&
               failed.error().code == cleaner::CleanerErrc::target_conflict,
           "retire_source fails after DurablePhase::forgotten is persisted");
  }

  // Reopen LocalStorageTarget and warm ReaderCache on source segment 1 while
  // DurablePhase::forgotten is durably persisted and segment 1 is unindexed in
  // cleaner's DurableIndex.
  auto reopened_storage = target::LocalStorageTarget::open(cfg);
  expect(static_cast<bool>(reopened_storage),
         "LocalStorageTarget reopens while cleaner is in DurablePhase::forgotten");
  if (!reopened_storage) return;
  auto read_res = reopened_storage.value()->read_shard({key, 1, true});
  expect(static_cast<bool>(read_res) && read_res.value().payload == body,
         "LocalStorageTarget warms ReaderCache FD for source segment 1");
  expect(reopened_storage.value()->store().open_reader_count() == 1,
         "ReaderCache pins segment 1 FD prior to cleaner resume");

  std::error_code ec;
  std::filesystem::remove(retired_blocker, ec);
  expect(!ec, "retired blocker removed cleanly");

  std::size_t evict_hook_calls = 0;
  bool source_present_during_forget = false;
  cleaner::CleanerDependencies deps;
  deps.storage_target = reopened_storage.value().get();
  deps.manifest_reader = &manifest;
  deps.on_forget_evict_readers = [&](std::uint64_t seg_id) {
    if (seg_id == 1) ++evict_hook_calls;
    source_present_during_forget =
        std::filesystem::exists(segment_path(temporary.segments(), seg_id));
    return cleaner::CleanerError{};
  };

  auto resumed_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index, {}, deps);
  expect(static_cast<bool>(resumed_cleaner) &&
             resumed_cleaner.value().pending() == cleaner::CleanRequest{1, 2},
         "cleaner reopens pending intent in DurablePhase::forgotten");
  if (!resumed_cleaner) return;

  AllowGate gate;
  auto resumed = resumed_cleaner.value().resume(gate);
  expect(resumed && resumed.value().resumed && resumed.value().reclaimed,
         "SegmentCleaner::resume completes cleanly from DurablePhase::forgotten");
  expect(evict_hook_calls == 1 && source_present_during_forget,
         "resume from DurablePhase::forgotten calls on_forget_evict_readers before retire");
  expect(reopened_storage.value()->store().open_reader_count() == 0,
         "resume from DurablePhase::forgotten evicts ReaderCache FD");
  expect(!has_unlinked_open_regular_fd(),
         "zero unlinked regular FDs remain open after resume from DurablePhase::forgotten");
}

}  // namespace

int main() {
  crash_at_every_durable_cut();
  a_corrupt_intent_fails_closed();
  forget_evicts_reader_cache_before_retire_and_zero_deleted_fds();
  resume_from_durable_forgotten_evicts_reader_cache_and_zero_deleted_fds();
  if (failures != 0) {
    std::cerr << failures << " cleaner fault assertion(s) failed\n";
    return 1;
  }
  return 0;
}
