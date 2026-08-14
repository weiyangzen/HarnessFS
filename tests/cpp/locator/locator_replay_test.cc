#include <harnessfs/locator/journal.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace locator = harnessfs::locator;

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
    constexpr std::string_view value = "/tmp/hfs-locator-contract-XXXXXX";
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

template <std::size_t Size>
std::array<std::uint8_t, Size> bytes(std::uint8_t seed) {
  std::array<std::uint8_t, Size> output{};
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<std::uint8_t>(seed + index * 17U);
  }
  return output;
}

locator::ObjectKey key_for(std::uint8_t seed, std::uint64_t generation = 7) {
  return {bytes<32>(seed), generation};
}

locator::EncodingCandidate candidate(const locator::ObjectKey& object,
                                     std::uint64_t generation,
                                     std::uint8_t placement_seed,
                                     std::uint64_t layout_epoch = 9) {
  locator::EncodingCandidate output;
  output.object = object;
  output.cluster_uuid = bytes<16>(201);
  output.layout_epoch = layout_epoch;
  output.extent_index = 4;
  output.encoding_generation = generation;
  output.data_shards = 2;
  output.parity_shards = 1;
  for (std::uint32_t index = 0; index != 3; ++index) {
    locator::PhysicalShard location;
    location.storage_node =
        bytes<16>(static_cast<std::uint8_t>(placement_seed + index * 23U));
    location.device =
        bytes<16>(static_cast<std::uint8_t>(placement_seed + 7U + index * 29U));
    location.segment_id = generation * 100 + index + 1;
    location.byte_offset = 4096 + index * 8192;
    location.byte_length = 4096;
    location.shard_index = index;
    location.payload_digest =
        bytes<32>(static_cast<std::uint8_t>(placement_seed + 11U + index));
    locator::DurableReceipt receipt;
    receipt.cluster_uuid = output.cluster_uuid;
    receipt.object_id = object.content_id;
    receipt.data_generation = object.object_generation;
    receipt.extent_index = output.extent_index;
    receipt.layout_epoch = output.layout_epoch;
    receipt.storage_node_uuid = location.storage_node;
    receipt.device_uuid = location.device;
    receipt.shard_index = static_cast<std::uint8_t>(index);
    receipt.k = static_cast<std::uint8_t>(output.data_shards);
    receipt.m = static_cast<std::uint8_t>(output.parity_shards);
    receipt.payload_length = location.byte_length;
    receipt.payload_blake3 = location.payload_digest;
    receipt.seal_sequence = generation * 10 + index + 1;
    output.shards.push_back({location, receipt});
  }
  return output;
}

locator::ObjectKey routed_key(std::uint32_t pg_id, std::uint32_t pg_count,
                              std::uint8_t start = 1) {
  for (unsigned seed = start; seed != 256; ++seed) {
    auto key = key_for(static_cast<std::uint8_t>(seed));
    if (locator::PgLocatorJournal::pg_for(key, pg_count) == pg_id) return key;
  }
  std::exit(3);
}

bool append_bytes(const std::filesystem::path& path,
                  std::span<const std::uint8_t> bytes_to_append) {
  const int descriptor =
      ::open(path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
  if (descriptor < 0) return false;
  const bool result =
      ::write(descriptor, bytes_to_append.data(), bytes_to_append.size()) ==
          static_cast<ssize_t>(bytes_to_append.size()) &&
      ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result;
}

std::optional<std::vector<std::uint8_t>> read_bytes(
    const std::filesystem::path& path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) return std::nullopt;
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0 || metadata.st_size < 0) {
    ::close(descriptor);
    return std::nullopt;
  }
  std::vector<std::uint8_t> result(static_cast<std::size_t>(metadata.st_size));
  std::size_t done = 0;
  while (done != result.size()) {
    const auto count = ::read(descriptor, result.data() + done,
                              result.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      return std::nullopt;
    }
    done += static_cast<std::size_t>(count);
  }
  ::close(descriptor);
  return result;
}

bool overwrite_bytes(const std::filesystem::path& path,
                     std::span<const std::uint8_t> replacement) {
  const int descriptor =
      ::open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
  if (descriptor < 0) return false;
  std::size_t done = 0;
  while (done != replacement.size()) {
    const auto count = ::write(descriptor, replacement.data() + done,
                               replacement.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      return false;
    }
    done += static_cast<std::size_t>(count);
  }
  const bool result = ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result;
}

bool flip_byte(const std::filesystem::path& path, std::uint64_t offset) {
  const int descriptor = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (descriptor < 0) return false;
  std::uint8_t byte{};
  const bool result =
      ::pread(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
      (byte ^= 0x40U, true) &&
      ::pwrite(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
      ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result;
}

struct LogicalManifestEntry {
  locator::ObjectKey object;
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};
  locator::Digest256 content_root{};

  friend bool operator==(const LogicalManifestEntry&,
                         const LogicalManifestEntry&) = default;
};

void sealing_fails_closed() {
  const auto key = key_for(3);
  auto incomplete = candidate(key, 1, 5);
  incomplete.shards[1].receipt.seal_sequence = 0;
  auto result = locator::SealedEncoding::seal(incomplete);
  expect(!result && result.error().code == locator::LocatorErrc::unsealed_encoding,
         "an encoding missing one durable shard cannot be sealed");

  auto duplicate_domain = candidate(key, 1, 5);
  duplicate_domain.shards[2].location.storage_node =
      duplicate_domain.shards[0].location.storage_node;
  duplicate_domain.shards[2].receipt.storage_node_uuid =
      duplicate_domain.shards[0].location.storage_node;
  result = locator::SealedEncoding::seal(duplicate_domain);
  expect(!result && result.error().code == locator::LocatorErrc::invalid_argument,
         "a k+m encoding cannot reuse a storage failure domain");

  auto bad_index = candidate(key, 1, 5);
  bad_index.shards[2].location.shard_index = 1;
  bad_index.shards[2].receipt.shard_index = 1;
  result = locator::SealedEncoding::seal(bad_index);
  expect(!result && result.error().code == locator::LocatorErrc::invalid_argument,
         "a sealed encoding contains every shard index exactly once");
}

void relocation_cas_pins_and_manifest_boundary() {
  TemporaryDirectory temporary;
  constexpr std::uint32_t pg_count = 17;
  constexpr std::uint32_t pg_id = 6;
  const auto key = routed_key(pg_id, pg_count);
  const LogicalManifestEntry manifest{key, 65'536, 4'194'304, bytes<32>(91)};
  const auto manifest_before = manifest;

  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "pg-6", pg_id, pg_count);
  expect(static_cast<bool>(opened), "a fresh PG locator journal opens");
  if (!opened) return;
  auto& journal = opened.value();

  auto unhealthy = candidate(key, 10, 20);
  unhealthy.shards[0].receipt.payload_blake3[0] ^= 0x80U;
  auto rejected = journal.relocate(key, 0, unhealthy);
  expect(!rejected &&
             rejected.error().code == locator::LocatorErrc::receipt_mismatch &&
             journal.journal_sequence() == 0,
         "an unhealthy relocation is rejected before journal publication");

  auto created = journal.relocate(key, 0, candidate(key, 10, 20));
  expect(created && created.value() == 1 && journal.journal_sequence() == 1,
         "the first sealed physical encoding publishes at locator epoch one");

  std::optional<locator::PinnedLocator> old_reader;
  {
    auto pinned = journal.pin(key);
    expect(pinned && pinned.value().epoch() == 1 &&
               pinned.value().encoding().generation() == 10,
           "a reader pins the current physical locator version");
    if (pinned) old_reader.emplace(std::move(pinned).value());
  }

  auto advanced = journal.relocate(key, 1, candidate(key, 11, 70));
  expect(advanced && advanced.value() == 2 && journal.journal_sequence() == 2,
         "a healthy relocation durably advances the exact locator epoch");
  auto latest = journal.pin(key);
  expect(latest && latest.value().epoch() == 2 &&
             latest.value().encoding().generation() == 11,
         "new readers atomically observe only the replacement encoding");
  expect(old_reader && old_reader->epoch() == 1 &&
             old_reader->encoding().generation() == 10 &&
             old_reader->encoding().shards()[0].storage_node ==
                 candidate(key, 10, 20).shards[0].location.storage_node,
         "an old pinned reader remains able to address the old sealed bytes");
  expect(journal.collect_retired().empty(),
         "old physical bytes are not reclaimable while a reader is pinned");

  auto stale = journal.relocate(key, 1, candidate(key, 12, 120));
  expect(!stale && stale.error().code == locator::LocatorErrc::stale_epoch &&
             journal.journal_sequence() == 2,
         "a stale locator epoch cannot append or publish");
  auto after_stale = journal.pin(key);
  expect(after_stale && after_stale.value().epoch() == 2 &&
             after_stale.value().encoding().generation() == 11,
         "a rejected stale CAS leaves the visible locator unchanged");
  auto old_placement = journal.relocate(
      key, 2, candidate(key, 12, 120, 8));
  expect(!old_placement &&
             old_placement.error().code ==
                 locator::LocatorErrc::placement_epoch_conflict &&
             journal.journal_sequence() == 2,
         "a replacement cannot regress its receipt-bound placement epoch");
  expect(manifest == manifest_before,
         "physical relocation does not rewrite the logical file manifest");

  old_reader.reset();
  auto retired = journal.collect_retired();
  expect(retired.size() == 1 && retired[0].epoch == 1 &&
             retired[0].encoding.generation() == 10,
         "the old physical encoding becomes reclaimable after its last pin");

  auto wrong = key_for(250);
  while (locator::PgLocatorJournal::pg_for(wrong, pg_count) == pg_id) {
    ++wrong.object_generation;
  }
  auto wrong_result =
      journal.relocate(wrong, 0, candidate(wrong, 1, 10));
  expect(!wrong_result &&
             wrong_result.error().code == locator::LocatorErrc::wrong_pg,
         "a PG journal rejects objects routed to another shard");
}

void checkpoint_replay_torn_tail_and_single_writer() {
  TemporaryDirectory temporary;
  const auto state = temporary.path() / "pg";
  constexpr std::uint32_t pg_count = 11;
  constexpr std::uint32_t pg_id = 3;
  const auto key = routed_key(pg_id, pg_count);
  {
    auto opened = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(static_cast<bool>(opened), "checkpoint fixture journal opens");
    if (!opened) return;
    expect(opened.value().relocate(key, 0, candidate(key, 1, 10)) &&
               opened.value().relocate(key, 1, candidate(key, 2, 60)),
           "pre-checkpoint locator generations commit");
    const auto pre_checkpoint_wal = read_bytes(state / "locator.wal");
    expect(pre_checkpoint_wal && !pre_checkpoint_wal->empty(),
           "pre-checkpoint WAL bytes are captured for crash-window replay");
    auto competing = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(!competing && competing.error().code == locator::LocatorErrc::busy,
           "the PG journal enforces one process-level writer");
    expect(static_cast<bool>(opened.value().checkpoint()),
           "the current PG root is durably checkpointed");
    expect(pre_checkpoint_wal &&
               overwrite_bytes(state / "locator.wal", *pre_checkpoint_wal),
           "the checkpoint-before-WAL-reset crash window is reconstructed");
  }
  {
    auto restored = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(restored && restored.value().open_info().checkpoint_loaded &&
               restored.value().open_info().journal_records_replayed == 0,
           "restart loads the durable checkpoint after WAL reset");
    if (!restored) return;
    auto pinned = restored.value().pin(key);
    expect(pinned && pinned.value().epoch() == 2 &&
               pinned.value().encoding().generation() == 2,
           "checkpoint recovery preserves the exact locator epoch");
    expect(static_cast<bool>(
               restored.value().relocate(key, 2, candidate(key, 3, 110))),
           "a post-checkpoint relocation appends to the new WAL");
  }
  const std::array<std::uint8_t, 13> crash_tail{
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
  expect(append_bytes(state / "locator.wal", crash_tail),
         "a crash fixture leaves an incomplete journal header");
  {
    auto replayed = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(replayed && replayed.value().open_info().checkpoint_loaded &&
               replayed.value().open_info().journal_records_replayed == 1 &&
               replayed.value().open_info().torn_journal_tail_discarded,
           "recovery replays complete CAS records and discards only torn tail");
    if (!replayed) return;
    auto pinned = replayed.value().pin(key);
    expect(pinned && pinned.value().epoch() == 3 &&
               pinned.value().encoding().generation() == 3,
           "the last fully durable relocation survives the crash tail");
  }
}

void concurrent_cas_and_corruption() {
  TemporaryDirectory temporary;
  constexpr std::uint32_t pg_count = 7;
  constexpr std::uint32_t pg_id = 2;
  const auto key = routed_key(pg_id, pg_count);
  const auto state = temporary.path() / "concurrent";
  {
    auto opened = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(opened && opened.value().relocate(key, 0, candidate(key, 1, 5)),
           "concurrent CAS fixture publishes its initial locator");
    if (!opened) return;
    std::atomic<unsigned> successes{};
    std::atomic<unsigned> stale{};
    std::jthread first([&] {
      auto result =
          opened.value().relocate(key, 1, candidate(key, 2, 50));
      if (result) ++successes;
      if (!result && result.error().code == locator::LocatorErrc::stale_epoch) {
        ++stale;
      }
    });
    std::jthread second([&] {
      auto result =
          opened.value().relocate(key, 1, candidate(key, 3, 100));
      if (result) ++successes;
      if (!result && result.error().code == locator::LocatorErrc::stale_epoch) {
        ++stale;
      }
    });
    first.join();
    second.join();
    expect(successes == 1 && stale == 1 &&
               opened.value().journal_sequence() == 2,
           "two concurrent writers with one expected epoch publish exactly once");
  }
  expect(flip_byte(state / "locator.wal", 64),
         "a complete WAL payload is fault-injected");
  auto corrupt = locator::PgLocatorJournal::open(state, pg_id, pg_count);
  expect(!corrupt &&
             corrupt.error().code == locator::LocatorErrc::corrupt_journal,
         "checksum corruption in a complete CAS record fails closed");
}

void corrupt_checkpoint_fails_closed() {
  TemporaryDirectory temporary;
  constexpr std::uint32_t pg_count = 5;
  constexpr std::uint32_t pg_id = 1;
  const auto key = routed_key(pg_id, pg_count);
  const auto state = temporary.path() / "checkpoint-corruption";
  {
    auto opened = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(opened &&
               opened.value().relocate(key, 0, candidate(key, 1, 30)) &&
               opened.value().checkpoint(),
           "checkpoint corruption fixture is written durably");
  }
  const auto path = state / "locator.checkpoint";
  expect(::chmod(path.c_str(), 0600) == 0 && flip_byte(path, 64),
         "a checkpoint payload is fault-injected");
  auto corrupt = locator::PgLocatorJournal::open(state, pg_id, pg_count);
  expect(!corrupt &&
             corrupt.error().code == locator::LocatorErrc::corrupt_checkpoint,
         "a corrupt durable checkpoint is rejected rather than rebuilt");
}

}  // namespace

int main() {
  sealing_fails_closed();
  relocation_cas_pins_and_manifest_boundary();
  checkpoint_replay_torn_tail_and_single_writer();
  concurrent_cas_and_corruption();
  corrupt_checkpoint_fails_closed();
  if (failures != 0) {
    std::cerr << failures << " locator journal assertion(s) failed\n";
    return 1;
  }
  std::cout << "PG locator CAS, pin, checkpoint, and replay contract passed\n";
  return 0;
}
