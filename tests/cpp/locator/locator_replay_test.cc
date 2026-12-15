#include <harnessfs/locator/journal.hpp>

#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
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
namespace format = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;
namespace ports = harnessfs::platform::ports;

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

const crypto::Ed25519KeyPair& test_receipt_keypair() {
  static const auto kp = [] {
    std::array<crypto::Byte, 32> seed{};
    for (std::size_t i = 0; i != seed.size(); ++i) {
      seed[i] = static_cast<crypto::Byte>(0x41U + i * 7U);
    }
    auto res = crypto::ed25519_from_seed(seed);
    if (!res) std::exit(4);
    return std::move(res).value();
  }();
  return kp;
}

locator::EncodingCandidate candidate(const locator::ObjectKey& object,
                                     std::uint64_t generation,
                                     std::uint8_t placement_seed,
                                     std::uint64_t layout_epoch = 9) {
  const auto& kp = test_receipt_keypair();
  locator::EncodingCandidate output;
  output.object = object;
  output.cluster_uuid = bytes<16>(201);
  output.layout_epoch = layout_epoch;
  output.extent_index = object.extent_index;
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

    locator::DurableReceiptV2 receipt_v2;
    receipt_v2.cluster_uuid = output.cluster_uuid;
    receipt_v2.object_id = object.content_id;
    receipt_v2.data_generation = object.object_generation;
    receipt_v2.extent_index = output.extent_index;
    receipt_v2.layout_epoch = output.layout_epoch;
    receipt_v2.storage_node_uuid = location.storage_node;
    receipt_v2.device_uuid = location.device;
    receipt_v2.shard_index = static_cast<std::uint8_t>(index);
    receipt_v2.k = static_cast<std::uint8_t>(output.data_shards);
    receipt_v2.m = static_cast<std::uint8_t>(output.parity_shards);
    receipt_v2.payload_length = location.byte_length;
    receipt_v2.payload_blake3 = location.payload_digest;
    receipt_v2.seal_sequence = receipt.seal_sequence;
    receipt_v2.signer_key_epoch = 5 + index;
    auto signed_r2 = format::sign_receipt_v2(receipt_v2, kp.seed.view());
    if (!signed_r2) std::exit(5);
    output.shards.push_back({location, receipt, signed_r2.value()});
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
  incomplete.shards[1].receipt_v2->seal_sequence = 0;
  auto result = locator::SealedEncoding::seal(incomplete);
  expect(!result && result.error().code == locator::LocatorErrc::unsealed_encoding,
         "an encoding missing one durable shard cannot be sealed");

  auto missing_v2 = candidate(key, 1, 5);
  missing_v2.shards[0].receipt_v2.reset();
  result = locator::SealedEncoding::seal(missing_v2);
  expect(!result && result.error().code == locator::LocatorErrc::invalid_receipt,
         "an encoding missing HFSR v2 receipt fails closed");

  auto duplicate_domain = candidate(key, 1, 5);
  duplicate_domain.shards[2].location.storage_node =
      duplicate_domain.shards[0].location.storage_node;
  duplicate_domain.shards[2].receipt.storage_node_uuid =
      duplicate_domain.shards[0].location.storage_node;
  duplicate_domain.shards[2].receipt_v2->storage_node_uuid =
      duplicate_domain.shards[0].location.storage_node;
  result = locator::SealedEncoding::seal(duplicate_domain);
  expect(!result && result.error().code == locator::LocatorErrc::invalid_argument,
         "a k+m encoding cannot reuse a storage failure domain");

  auto bad_index = candidate(key, 1, 5);
  bad_index.shards[2].location.shard_index = 1;
  bad_index.shards[2].receipt.shard_index = 1;
  bad_index.shards[2].receipt_v2->shard_index = 1;
  result = locator::SealedEncoding::seal(bad_index);
  expect(!result && result.error().code == locator::LocatorErrc::invalid_argument,
         "a sealed encoding contains every shard index exactly once");

  const auto pg0 = routed_key(0, 5); auto ext0_bad = candidate(pg0, 1, 5); ext0_bad.extent_index = 2;
  for (auto& s : ext0_bad.shards) s.receipt.extent_index = s.receipt_v2->extent_index = 2;
  result = locator::SealedEncoding::seal(ext0_bad);
  TemporaryDirectory tmp; auto pgj = locator::PgLocatorJournal::open(tmp.path() / "pg0", 0, 5);
  auto rel = pgj ? pgj.value().relocate(pg0, 0, ext0_bad) : locator::Result<locator::LocatorEpoch>::failure(locator::LocatorErrc::io_error);
  expect(pg0.extent_index == 0 && !result && result.error().code == locator::LocatorErrc::receipt_mismatch, "seal rejects extent_index != 0 when object.extent_index == 0");
  expect(pgj && !rel && rel.error().code == locator::LocatorErrc::receipt_mismatch, "relocate rejects extent_index != 0 when key.extent_index == 0");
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
  unhealthy.shards[0].receipt_v2->payload_blake3[0] ^= 0x80U;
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
               pinned.value().encoding().generation() == 2 &&
               pinned.value().encoding().receipts().size() == 3 &&
               pinned.value().encoding().receipts()[0].signer_key_epoch == 5 &&
               format::verify_receipt_v2_signature(
                   pinned.value().encoding().receipts()[0],
                   test_receipt_keypair().public_key),
           "checkpoint recovery preserves exact epoch and signed HFSR v2 receipts");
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
               pinned.value().encoding().generation() == 3 &&
               pinned.value().encoding().receipts().size() == 3 &&
               pinned.value().encoding().receipts()[1].signer_key_epoch == 6 &&
               format::verify_receipt_v2_signature(
                   pinned.value().encoding().receipts()[1],
                   test_receipt_keypair().public_key),
           "WAL replay preserves signed HFSR v2 receipts and signer_key_epoch");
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

class MockQuorumProver final : public ports::QuorumProver {
 public:
  bool allow_barrier{true};
  ports::Status verify_read_barrier(const ports::AuthorityScope&,
                                    std::uint64_t) const override {
    return allow_barrier
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::stale_term, "not leader");
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof&,
                                    std::uint64_t) const override {
    return ports::Status::success();
  }
  bool is_leader(const ports::AuthorityScope&) const noexcept override {
    return allow_barrier;
  }
};

void erase_proof_gating_orphans_and_pin_concurrency() {
  TemporaryDirectory temporary;
  const auto state = temporary.path() / "erase-pg";
  std::filesystem::create_directories(state);
  {
    const int fd = ::open((state / ".tmp-ckpt-orphan").c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) ::close(fd);
  }
  constexpr std::uint32_t pg_count = 7;
  constexpr std::uint32_t pg_id = 1;
  const auto key = routed_key(pg_id, pg_count);

  std::array<crypto::Byte, 32> v_seed{};
  v_seed.fill(0x5a);
  auto voter_kp = crypto::ed25519_from_seed(v_seed);
  expect(static_cast<bool>(voter_kp), "voter Ed25519 keypair generates");
  if (!voter_kp) return;

  format::ResolvedVoterConfig old_cfg{};
  old_cfg.config_digest = bytes<32>(0x41);
  old_cfg.voters.push_back({1, 3, voter_kp.value().public_key, false});

  auto make_auth = [&](const locator::ObjectKey& obj_key,
                       const locator::Uuid& cluster_uuid) {
    locator::EraseAuthorization authz{};
    authz.old_config = old_cfg;
    authz.gc_proof.cluster_epoch = 1;
    authz.gc_proof.frozen_seq = 10;
    authz.gc_proof.target_content_id = obj_key.content_id;
    authz.gc_proof.target_generation = obj_key.object_generation;
    authz.gc_proof.grace_epoch = 2;
    for (auto& f : authz.gc_proof.ref_fences) {
      f.checked_at_sequence = 10;
      f.references = 0;
    }
    authz.gc_proof.blake3_proof =
        format::compute_gc_proof_v2_digest(authz.gc_proof);
    auto& qc = authz.gc_proof.quorum_cert;
    qc.cert_kind = format::QuorumCertKind::cft_single;
    qc.purpose_tag = format::QuorumPurposeTag::gc_erase_v20;
    qc.old_quorum_min = 1;
    qc.cluster_uuid = cluster_uuid;
    qc.cell_uuid = bytes<16>(9);
    qc.authority_scope_id = bytes<32>(12);
    qc.authority_epoch = 1;
    qc.raft_term = 2;
    qc.committed_index = 42;
    qc.config_epoch = 1;
    qc.old_config_digest = old_cfg.config_digest;
    qc.target_digest = format::compute_gc_proof_v2_target_digest(
        qc.cluster_uuid, qc.old_config_digest, qc.committed_index,
        authz.gc_proof.blake3_proof);
    const auto qc_digest = format::quorum_cert_signing_digest(qc);
    auto sig = crypto::ed25519_sign(
        voter_kp.value().seed, std::span<const crypto::Byte>(qc_digest));
    expect(static_cast<bool>(sig), "quorum cert signs");
    qc.signers.push_back({1, 3, format::kQuorumRoleOld, sig.value()});
    return authz;
  };

  {
    auto opened = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(opened && opened.value().open_info().orphans_swept >= 1,
           "PgLocatorJournal::open sweeps .tmp-* orphans");
    if (!opened) return;
    auto& j = opened.value();
    const auto cand = candidate(key, 1, 15);
    expect(static_cast<bool>(j.relocate(key, 0, cand)), "relocate publishes");
    expect(j.has_segment_bindings(cand.shards[0].location.segment_id) &&
               j.keys_for_segment(cand.shards[0].location.segment_id) ==
                   std::vector<locator::ObjectKey>{key},
           "reverse segment->keys index tracks active bindings");

    // 2-arg unverified erase fails closed.
    auto unverified = j.erase(key, bytes<32>(99));
    expect(!unverified &&
               unverified.error.code == locator::LocatorErrc::proof_rejected,
           "unverified 2-arg erase fails closed");

    auto authz = make_auth(key, cand.cluster_uuid);
    // Unzeroed fence fails closed.
    auto bad_fence = authz;
    bad_fence.gc_proof.ref_fences[2].references = 1;
    bad_fence.gc_proof.blake3_proof =
        format::compute_gc_proof_v2_digest(bad_fence.gc_proof);
    auto r_bad =
        j.erase(key, bad_fence.gc_proof.blake3_proof, bad_fence);
    expect(!r_bad && r_bad.error().code == locator::LocatorErrc::proof_rejected,
           "erase rejects non-zero ref_fence");

    // Stale prover fails closed.
    MockQuorumProver prover;
    prover.allow_barrier = false;
    auto prover_authz = authz;
    prover_authz.prover = &prover;
    prover_authz.scope = ports::AuthorityScope{cand.cluster_uuid, bytes<16>(9),
                                               bytes<32>(12), 1};
    auto r_stale_prover =
        j.erase(key, prover_authz.gc_proof.blake3_proof, prover_authz);
    expect(!r_stale_prover &&
               r_stale_prover.error().code ==
                   locator::LocatorErrc::proof_rejected,
           "erase rejects failing QuorumProver read barrier");

    // Hold a PinnedLocator across valid erase.
    std::optional<locator::PinnedLocator> pin_before;
    if (auto p = j.pin(key); p) {
      pin_before.emplace(std::move(p).value());
    }
    expect(static_cast<bool>(pin_before), "pin succeeds before erase");
    auto r_ok = j.erase(key, authz.gc_proof.blake3_proof, authz);
    expect(r_ok && r_ok.value() == 2 &&
               !j.has_segment_bindings(cand.shards[0].location.segment_id),
           "proof-gated erase succeeds and clears reverse segment index");
    auto pin_after = j.pin(key);
    expect(!pin_after &&
               pin_after.error().code == locator::LocatorErrc::not_found,
           "pin() returns not_found after erase()");
    expect(pin_before && pin_before->epoch() == 1 &&
               j.collect_retired().empty(),
           "existing PinnedLocator keeps old encoding alive until dropped");
    pin_before.reset();
    auto retired = j.collect_retired();
    expect(retired.size() == 1 && retired[0].epoch == 1,
           "O(R) collect_retired reclaims erased version after pin drop");
    // Idempotent retry.
    auto r_idem = j.erase(key, authz.gc_proof.blake3_proof, authz);
    expect(r_idem && r_idem.value() == 2,
           "repeated erase with identical proof is idempotent");
    expect(static_cast<bool>(j.checkpoint()), "checkpoint persists erased tombstones");
  }
  {
    auto reopened = locator::PgLocatorJournal::open(state, pg_id, pg_count);
    expect(static_cast<bool>(reopened), "reopen with erased tombstone succeeds");
    if (!reopened) return;
    auto after_restart = reopened.value().pin(key);
    expect(!after_restart &&
               after_restart.error().code == locator::LocatorErrc::not_found,
           "erased key remains absent across checkpoint restart");
    auto recreate = reopened.value().relocate(key, 0, candidate(key, 2, 30));
    expect(!recreate && recreate.error().code == locator::LocatorErrc::erased,
           "erased tombstone prevents accidental resurrection");
  }

  // 8-reader / 2-writer concurrent pin() latency check.
  const auto conc_dir = temporary.path() / "conc-8r2w";
  auto conc_j = locator::PgLocatorJournal::open(conc_dir, pg_id, pg_count);
  expect(static_cast<bool>(conc_j), "8R/2W journal opens");
  if (!conc_j) return;
  auto& cj = conc_j.value();
  const auto hot_key = routed_key(pg_id, pg_count);
  expect(static_cast<bool>(cj.relocate(hot_key, 0, candidate(hot_key, 1, 5))),
         "8R/2W initial publish succeeds");
  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> pin_failures{0};
  std::vector<std::uint64_t> r0_latencies;
  std::vector<std::thread> readers;
  for (int r = 0; r < 8; ++r) {
    readers.emplace_back([&, r]() {
      std::vector<std::uint64_t> local;
      if (r == 0) local.reserve(4000);
      std::uint64_t iter = 0;
      while (!stop.load(std::memory_order_relaxed)) {
        const auto t0 = std::chrono::steady_clock::now();
        auto p = cj.pin(hot_key);
        const auto t1 = std::chrono::steady_clock::now();
        if (!p) {
          pin_failures.fetch_add(1, std::memory_order_relaxed);
        }
        if (r == 0 && iter >= 64 && local.size() < 4000) {
          local.push_back(static_cast<std::uint64_t>(
              std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
                  .count()));
        }
        ++iter;
      }
      if (r == 0) r0_latencies = std::move(local);
    });
  }
  std::vector<std::thread> writers;
  for (int w = 0; w < 2; ++w) {
    writers.emplace_back([&, w]() {
      auto wkey = routed_key(pg_id, pg_count, static_cast<std::uint8_t>(20 + w * 40));
      while (wkey == hot_key) {
        wkey = routed_key(pg_id, pg_count, static_cast<std::uint8_t>(wkey.content_id[0] + 1));
      }
      for (std::uint64_t gen = 1; gen <= 20; ++gen) {
        static_cast<void>(cj.relocate(wkey, gen - 1, candidate(wkey, gen, static_cast<std::uint8_t>(30 + w * 50 + gen))));
      }
    });
  }
  for (auto& w : writers) w.join();
  stop.store(true, std::memory_order_relaxed);
  for (auto& r : readers) r.join();
  std::sort(r0_latencies.begin(), r0_latencies.end());
  const std::uint64_t p99_ns =
      r0_latencies.empty()
          ? 0
          : r0_latencies[(r0_latencies.size() * 99) / 100];
  bool check_latency = true;
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  check_latency = false;
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  check_latency = false;
#endif
  expect(pin_failures.load() == 0 && !r0_latencies.empty() &&
             (!check_latency || p99_ns < 50'000ULL),
         "8R/2W concurrent pin() achieves zero failures and p99 < 50 us");
}

}  // namespace

int main() {
  sealing_fails_closed();
  relocation_cas_pins_and_manifest_boundary();
  checkpoint_replay_torn_tail_and_single_writer();
  concurrent_cas_and_corruption();
  corrupt_checkpoint_fails_closed();
  erase_proof_gating_orphans_and_pin_concurrency();
  if (failures != 0) {
    std::cerr << failures << " locator journal assertion(s) failed\n";
    return 1;
  }
  std::cout << "PG locator CAS, pin, checkpoint, and replay contract passed\n";
  return 0;
}
