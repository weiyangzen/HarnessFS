#include <harnessfs/gc/proof/proof.hpp>
#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

namespace proof = harnessfs::gc::proof;

[[noreturn]] void fail(const std::string& message) {
  std::cerr << "gc proof contract failure: " << message << '\n';
  std::exit(1);
}

void expect(bool condition, const std::string& message) {
  if (!condition) fail(message);
}

template <std::size_t Size>
std::array<std::uint8_t, Size> bytes(std::uint8_t seed) {
  std::array<std::uint8_t, Size> result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 13U);
  }
  return result;
}

struct TemporaryDirectory {
  std::filesystem::path path;

  explicit TemporaryDirectory(std::string_view label) {
    static std::atomic<std::uint64_t> serial{1};
    path = std::filesystem::temp_directory_path() /
           ("hfs-gc-proof-" + std::string(label) + "-" +
            std::to_string(::getpid()) + "-" +
            std::to_string(serial.fetch_add(1)));
    std::filesystem::create_directories(path);
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
  }
};

proof::Tombstone tombstone(std::uint8_t seed = 3) {
  return {{bytes<32>(seed), 9}, 30, 35, 4};
}

proof::ReachabilityProof complete_proof(
    const proof::Tombstone& tombstone, std::uint64_t membership = 7,
    std::uint64_t term = 11) {
  proof::ReachabilityProof result;
  result.target = tombstone.target;
  result.tombstone_sequence = tombstone.tombstone_sequence;
  result.cluster_epoch = tombstone.cluster_epoch;
  result.membership_epoch = membership;
  result.metadata_term = term;
  result.frozen_sequence = 40;
  result.reader_epoch = 17;
  result.grace_drained_epoch = 17;
  result.snapshots.checked_at_sequence = result.frozen_sequence;
  result.open_pins.checked_at_sequence = result.frozen_sequence;
  result.directory_versions.checked_at_sequence = result.frozen_sequence;
  result.manifests.checked_at_sequence = result.frozen_sequence;
  result.locators.checked_at_sequence = result.frozen_sequence;
  result.frozen_state_digest = bytes<32>(91);
  return result;
}

class Metadata final : public proof::MetadataQuorum {
 public:
  explicit Metadata(proof::ReachabilityProof frozen)
      : frozen(std::move(frozen)) {}

  proof::Result<proof::ReachabilityProof> freeze(
      const proof::Tombstone&) override {
    ++freeze_calls;
    if (freeze_error != proof::Errc::none) {
      return proof::Result<proof::ReachabilityProof>::failure(freeze_error);
    }
    return proof::Result<proof::ReachabilityProof>::success(frozen);
  }

  proof::Result<proof::QuorumAuthorization> commit(
      const proof::IntentId& intent_id,
      const proof::ReachabilityProof& candidate) override {
    ++commit_calls;
    if (commit_error != proof::Errc::none) {
      return proof::Result<proof::QuorumAuthorization>::failure(commit_error);
    }
    proof::QuorumAuthorization authorization;
    authorization.intent_id = intent_id;
    authorization.proof_digest = proof::fingerprint(candidate);
    authorization.cluster_epoch = candidate.cluster_epoch;
    authorization.membership_epoch = candidate.membership_epoch;
    authorization.metadata_term = candidate.metadata_term;
    authorization.commit_sequence = candidate.frozen_sequence + 1;
    authorization.voter_bitmap = voter_bitmap;
    authorization.voter_count = voter_count;
    authorization.configuration_voters = configuration_voters;
    authorization.quorum_size =
        static_cast<std::uint8_t>(configuration_voters / 2U + 1U);
    authorization.configuration_digest = bytes<32>(67);
    return proof::Result<proof::QuorumAuthorization>::success(authorization);
  }

  proof::Result<bool> confirm_current(
      const proof::Tombstone&, const proof::ReachabilityProof&,
      const proof::QuorumAuthorization&) override {
    ++confirm_calls;
    return proof::Result<bool>::success(current);
  }

  proof::ReachabilityProof frozen;
  proof::Errc freeze_error{proof::Errc::none};
  proof::Errc commit_error{proof::Errc::none};
  bool current{true};
  std::uint64_t voter_bitmap{0b111};
  std::uint8_t voter_count{3};
  std::uint8_t configuration_voters{3};
  unsigned freeze_calls{};
  unsigned commit_calls{};
  unsigned confirm_calls{};
};

class Target final : public proof::DeletionTarget {
 public:
  proof::Result<proof::DeletionReceipt> erase_once(
      const proof::DeleteCommand& command) override {
    ++calls;
    if (error != proof::Errc::none) {
      return proof::Result<proof::DeletionReceipt>::failure(error);
    }
    if (!receipt) {
      ++physical_deletions;
      receipt = proof::DeletionReceipt{
          command.authorization.intent_id, command.tombstone.target,
          proof::fingerprint(command.authorization), bytes<16>(44), 81,
          proof::ReceiptOutcome::deleted};
    } else {
      receipt->outcome = proof::ReceiptOutcome::already_deleted;
    }
    auto result = *receipt;
    if (mismatch) ++result.target.generation;
    return proof::Result<proof::DeletionReceipt>::success(result);
  }

  proof::Errc error{proof::Errc::none};
  bool mismatch{};
  unsigned calls{};
  unsigned physical_deletions{};
  std::optional<proof::DeletionReceipt> receipt;
};

proof::FileIntentJournal journal(const std::filesystem::path& path) {
  auto opened = proof::FileIntentJournal::open(path);
  expect(static_cast<bool>(opened), "journal opens");
  return std::move(opened).value();
}

void positive_case_is_reclaimed_and_receipted_once() {
  TemporaryDirectory directory("positive");
  const auto id = bytes<32>(7);
  const auto dead = tombstone();
  Metadata metadata(complete_proof(dead));
  Target target;
  {
    auto state = journal(directory.path);
    auto second = proof::FileIntentJournal::open(directory.path);
    expect(!second && second.error().code == proof::Errc::busy,
           "one process owns the durable intent journal at a time");
    proof::Coordinator coordinator(state, metadata, target);
    auto completed = coordinator.start(id, dead);
    expect(completed && completed.value().reclaimed &&
               completed.value().phase == proof::IntentPhase::complete,
           "complete unreachable generation is reclaimed");
    auto stored = state.load(id);
    expect(stored && stored.value() &&
               stored.value()->phase == proof::IntentPhase::complete &&
               stored.value()->receipt.receipt_sequence == 81,
           "authorization and deletion receipt are durable");
    auto rollback = *stored.value();
    rollback.phase = proof::IntentPhase::authorized;
    rollback.receipt = {};
    auto rejected = state.store(rollback);
    expect(!rejected &&
               rejected.error.code == proof::Errc::intent_conflict,
           "the journal rejects phase rollback after a receipt");
  }
  {
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto replay = coordinator.resume(id);
    expect(replay && replay.value().resumed && replay.value().reclaimed,
           "completed intent survives restart");
  }
  expect(target.calls == 1 && target.physical_deletions == 1,
         "completion retry never reaches or repeats physical deletion");

  auto different = dead;
  ++different.tombstone_sequence;
  different.not_before_sequence = different.tombstone_sequence;
  auto state = journal(directory.path);
  proof::Coordinator coordinator(state, metadata, target);
  auto conflict = coordinator.start(id, different);
  expect(!conflict && conflict.error().code == proof::Errc::intent_conflict,
         "an old operation id cannot be rebound by a stale retry");
}

void every_reachability_and_grace_source_fails_closed() {
  using Mutation = std::function<void(proof::ReachabilityProof&)>;
  const std::vector<Mutation> blockers{
      [](auto& value) { value.snapshots.references = 1; },
      [](auto& value) { value.open_pins.references = 1; },
      [](auto& value) { value.directory_versions.references = 1; },
      [](auto& value) { value.manifests.references = 1; },
      [](auto& value) { value.locators.references = 1; },
      [](auto& value) { value.grace_drained_epoch = value.reader_epoch - 1; },
      [](auto& value) { value.frozen_sequence = 34; },
  };
  for (std::size_t index = 0; index != blockers.size(); ++index) {
    TemporaryDirectory directory("block-" + std::to_string(index));
    const auto dead = tombstone(static_cast<std::uint8_t>(10 + index));
    auto candidate = complete_proof(dead);
    blockers[index](candidate);
    if (index == blockers.size() - 1) {
      candidate.snapshots.checked_at_sequence = candidate.frozen_sequence;
      candidate.open_pins.checked_at_sequence = candidate.frozen_sequence;
      candidate.directory_versions.checked_at_sequence =
          candidate.frozen_sequence;
      candidate.manifests.checked_at_sequence = candidate.frozen_sequence;
      candidate.locators.checked_at_sequence = candidate.frozen_sequence;
    }
    Metadata metadata(candidate);
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(static_cast<std::uint8_t>(31 + index)),
                                    dead);
    expect(!denied && denied.error().code == proof::Errc::incomplete_proof,
           "reachable or ungraced candidate is denied");
    expect(metadata.commit_calls == 0 && target.calls == 0,
           "incomplete proof cannot become an intent authorization");
  }

  TemporaryDirectory directory("mixed-freeze");
  const auto dead = tombstone(25);
  auto mixed = complete_proof(dead);
  --mixed.locators.checked_at_sequence;
  Metadata metadata(mixed);
  Target target;
  auto state = journal(directory.path);
  proof::Coordinator coordinator(state, metadata, target);
  auto stale = coordinator.start(bytes<32>(52), dead);
  expect(!stale && stale.error().code == proof::Errc::stale_proof &&
             target.calls == 0,
         "catalog scans from mixed namespace versions are rejected");
}

void quorum_membership_and_receipts_fail_closed() {
  const auto dead = tombstone(41);
  {
    TemporaryDirectory directory("uncommitted");
    Metadata metadata(complete_proof(dead));
    metadata.commit_error = proof::Errc::quorum_rejected;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(60), dead);
    expect(!denied && denied.error().code == proof::Errc::quorum_rejected &&
               target.calls == 0,
           "an uncommitted leader request has no deletion authority");
    auto stored = state.load(bytes<32>(60));
    expect(stored && stored.value() &&
               stored.value()->phase == proof::IntentPhase::prepared,
           "failed quorum commit leaves only a non-authoritative intent");
  }
  {
    TemporaryDirectory directory("minority");
    Metadata metadata(complete_proof(dead));
    metadata.voter_bitmap = 0b001;
    metadata.voter_count = 1;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(61), dead);
    expect(!denied && denied.error().code == proof::Errc::quorum_rejected &&
               target.calls == 0,
           "a leader or minority cannot authorize deletion");
  }
  {
    TemporaryDirectory directory("membership");
    Metadata metadata(complete_proof(dead, 8));
    metadata.current = false;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto stale = coordinator.start(bytes<32>(62), dead);
    expect(!stale &&
               stale.error().code == proof::Errc::stale_authorization &&
               target.calls == 0,
           "membership movement after commit stops the target");
    metadata.frozen = complete_proof(dead, 9, 12);
    metadata.current = true;
    auto renewed = coordinator.resume(bytes<32>(62));
    expect(renewed && target.physical_deletions == 1,
           "current membership re-proves and authorizes the same intent");
  }
  {
    TemporaryDirectory directory("receipt");
    Metadata metadata(complete_proof(dead));
    Target target;
    target.mismatch = true;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto rejected = coordinator.start(bytes<32>(63), dead);
    expect(!rejected &&
               rejected.error().code == proof::Errc::receipt_mismatch,
           "a receipt for another generation is never persisted");
  }
}

void corrupt_durable_state_is_not_interpreted_as_authority() {
  TemporaryDirectory directory("corrupt");
  const auto id = bytes<32>(71);
  const auto dead = tombstone(72);
  Metadata metadata(complete_proof(dead));
  Target target;
  std::filesystem::path path;
  {
    auto state = journal(directory.path);
    path = state.state_path(id);
    proof::Coordinator coordinator(state, metadata, target);
    auto interrupted = coordinator.start(
        id, dead, [](proof::CutPoint point) {
          return point == proof::CutPoint::intent_durable;
        });
    expect(!interrupted &&
               interrupted.error().code == proof::Errc::injected_crash,
           "prepared intent is durable before further work");
  }
  std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
  expect(static_cast<bool>(file), "durable intent file can be faulted");
  file.seekp(120);
  file.put(static_cast<char>(0xa5));
  file.close();
  auto state = journal(directory.path);
  auto loaded = state.load(id);
  expect(!loaded && loaded.error().code == proof::Errc::corrupt_state,
         "checksum damage fails closed");
  expect(target.calls == 0, "corruption cannot reach storage deletion");
}
struct VoterKeyPair {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{1};
  std::array<std::uint8_t, 32> seed{};
  harnessfs::platform::crypto::Ed25519PublicKey pub{}; };
VoterKeyPair make_voter(std::uint64_t node_id, std::uint8_t seed_byte, std::uint64_t key_epoch = 1) {
  VoterKeyPair kp;
  kp.node_id = node_id;
  kp.key_epoch = key_epoch;
  kp.seed = bytes<32>(seed_byte);
  auto derived = harnessfs::platform::crypto::ed25519_from_seed(kp.seed);
  expect(static_cast<bool>(derived), "ed25519 keypair derives");
  kp.pub = derived.value().public_key;
  return kp; }
harnessfs::format::ResolvedVoterConfig make_config(std::uint8_t tag, const std::vector<VoterKeyPair>& voters,
    std::uint64_t revoked_node = 0) {
  harnessfs::format::ResolvedVoterConfig cfg;
  cfg.config_digest = bytes<32>(tag);
  for (const auto& v : voters) {
    cfg.voters.push_back({v.node_id, v.key_epoch, v.pub, v.node_id == revoked_node}); }
  return cfg; }
void legacy_hfs_gcp_v1_readonly_decoder_works_and_fails_closed() {
  namespace fmt = harnessfs::format;
  TemporaryDirectory dir("legacy-v1");
  const auto id = bytes<32>(88);
  const auto dead = tombstone(89);
  // Construct an authentic 604-byte legacy 'HFSGCP' v1 prepared record.
  std::vector<std::uint8_t> raw;
  raw.insert(raw.end(), fmt::kLegacyGcProofMagic.begin(), fmt::kLegacyGcProofMagic.end());
  raw.push_back(static_cast<std::uint8_t>(proof::IntentPhase::prepared));
  raw.insert(raw.end(), 7, 0);
  raw.insert(raw.end(), id.begin(), id.end());
  raw.insert(raw.end(), dead.target.content_id.begin(), dead.target.content_id.end());
  auto push_u64 = [&](std::uint64_t v) {
    for (unsigned s = 0; s < 64; s += 8) {
      raw.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); } };
  push_u64(dead.target.generation);
  push_u64(dead.tombstone_sequence);
  push_u64(dead.not_before_sequence);
  push_u64(dead.cluster_epoch);
  while (raw.size() < fmt::kLegacyGcProofRecordSize - 4) {
    raw.push_back(0); }
  const std::uint32_t crc = harnessfs::platform::crypto::crc32c(raw);
  for (unsigned s = 0; s < 32; s += 8) {
    raw.push_back(static_cast<std::uint8_t>((crc >> s) & 0xFFU)); }
  expect(raw.size() == 604, "legacy HFSGCP v1 record is 604 B");
  auto dec_v1 = proof::WalIntentJournalV2::decode_legacy_v1_bytes(raw);
  expect(dec_v1 && dec_v1.value().intent_id == id && dec_v1.value().target_generation == dead.target.generation,
         "WalIntentJournalV2 decodes 8-byte HFSGCP v1 read-only");
  auto state = journal(dir.path);
  const auto spath = state.state_path(id);
  {
    std::ofstream out(spath, std::ios::binary);
    out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size())); }
  auto loaded = state.load(id);
  expect(loaded && loaded.value().has_value() && loaded.value()->phase == proof::IntentPhase::prepared &&
             loaded.value()->tombstone == dead, "FileIntentJournal loads legacy 604 B HFSGCP v1 read-only");
  auto corrupt = raw;
  corrupt[40] ^= 0xFFU;
  auto bad = proof::decode_legacy_hfs_gcp_v1_record(corrupt);
  expect(!bad && bad.error().code == proof::Errc::corrupt_state, "corrupt legacy v1 CRC32C fails closed"); }
class MockStorageTarget final : public harnessfs::platform::ports::StorageTargetPort {
 public: using Status = harnessfs::platform::ports::Status;
  template <class T>
  using Result = harnessfs::platform::ports::Result<T>;
  Status stage_shard(const harnessfs::platform::ports::StageShardRequest&) override { return Status::success(); }
  Result<harnessfs::platform::ports::SealedShardInfo> seal_shard(
      const harnessfs::platform::ports::StageShardRequest&) override {
    return Result<harnessfs::platform::ports::SealedShardInfo>::success({}); }
  Result<harnessfs::platform::ports::ReadShardResult> read_shard(
      const harnessfs::platform::ports::ReadShardRequest&) const override {
    return Result<harnessfs::platform::ports::ReadShardResult>::failure(
        harnessfs::platform::ports::PortErrc::not_found, "missing"); }
  Status verify_receipt(const harnessfs::format::DurableReceiptV2&) const override { return Status::success(); }
  Status publish_locator(const harnessfs::platform::ports::LocatorRecord&) override { return Status::success(); }
  Result<harnessfs::platform::ports::LocatorRecord> lookup_locator(
      const harnessfs::platform::ports::StorageObjectKey&) const override {
    return Result<harnessfs::platform::ports::LocatorRecord>::failure(
        harnessfs::platform::ports::PortErrc::not_found, "missing"); }
  Status erase(const harnessfs::platform::ports::EraseProofRequest& req) override {
    if (req.gc_proof.quorum_cert != req.quorum_cert) { return Status::failure(
          harnessfs::platform::ports::PortErrc::permission_denied, "qc mismatch"); }
    ++erases;
    return Status::success(); }
  Status forget_segment(std::uint64_t) override { return Status::success(); }
  std::uint64_t erases{0}; };
class MockBudgetPort final : public harnessfs::platform::ports::MetricsAndBudgetPort,
      public harnessfs::platform::ports::MetricsSink, public harnessfs::platform::ports::QuotaReservePort,
      public harnessfs::platform::ports::MemoryBudgetPort, public harnessfs::platform::ports::SchedulerBudgetPort {
 public: using Status = harnessfs::platform::ports::Status;
  template <class T>
  using Result = harnessfs::platform::ports::Result<T>;
  MetricsSink& metrics() noexcept override { return *this; }
  const MetricsSink& metrics() const noexcept override { return *this; }
  QuotaReservePort& quota() noexcept override { return *this; }
  const QuotaReservePort& quota() const noexcept override { return *this; }
  MemoryBudgetPort& memory_budget() noexcept override { return *this; }
  const MemoryBudgetPort& memory_budget() const noexcept override { return *this; }
  SchedulerBudgetPort& scheduler_budget() noexcept override { return *this; }
  const SchedulerBudgetPort& scheduler_budget() const noexcept override { return *this; }
  bool observe_workload(harnessfs::platform::ports::WorkloadKind, std::uint64_t,
                        std::uint64_t, std::uint64_t) override { return true; }
  harnessfs::platform::ports::LatencyQuantiles foreground_latency()
      const noexcept override { return {10, 1000, 2000, 5000}; }
  bool replace_protection(const harnessfs::platform::ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const harnessfs::platform::ports::CapacityObservation&) override { return true; }
  bool replace_repair(const harnessfs::platform::ports::RepairObservation&) override { return true; }
  bool replace_throttle(const harnessfs::platform::ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
  Status check_reserve(const harnessfs::platform::ports::QuotaDeviceCharge&) const override {
    return Status::success(); }
  Result<std::uint64_t> hold_reserve(const harnessfs::platform::ports::QuotaDeviceCharge&) override {
    return Result<std::uint64_t>::success(1); }
  Status commit_hold(std::uint64_t) override { return Status::success(); }
  Status release_hold(std::uint64_t) override { return Status::success(); }
  Status reclaim_committed(const harnessfs::platform::ports::QuotaDeviceCharge&) override {
    return Status::success(); }
  Result<harnessfs::platform::ports::QuotaStatus> device_status(
      const harnessfs::platform::ports::Uuid&) const override {
    return Result<harnessfs::platform::ports::QuotaStatus>::success({}); }
  std::size_t limit_bytes() const noexcept override { return 1024 * 1024; }
  std::size_t reserved_bytes() const noexcept override { return 0; }
  std::size_t peak_bytes() const noexcept override { return 0; }
  Status try_reserve_bytes(std::size_t) noexcept override { return Status::success(); }
  void release_bytes(std::size_t) noexcept override {}
  Result<harnessfs::platform::ports::BudgetGrant> try_acquire_budget(
      const harnessfs::platform::ports::BudgetGrantRequest& req) override {
    expect(req.tier == harnessfs::platform::ports::BackgroundTier::cleaner_gc,
           "GC requests cleaner_gc background tier");
    if (throttle) { return Result<harnessfs::platform::ports::BudgetGrant>::failure(
          harnessfs::platform::ports::PortErrc::overloaded, "throttled"); }
    ++active_leases;
    return Result<harnessfs::platform::ports::BudgetGrant>::success({++next_lease, req.tier, req.bytes, req.ops}); }
  Status release_budget(std::uint64_t) override {
    expect(active_leases > 0, "active lease exists on release");
    --active_leases;
    return Status::success(); }
  Result<harnessfs::platform::ports::RepairThrottleDecision> evaluate_throttle(
      const harnessfs::platform::ports::RepairThrottleConfig&, const harnessfs::platform::ports::LatencyQuantiles&,
      const harnessfs::platform::ports::RepairResourceView&) override {
    return Result<harnessfs::platform::ports::RepairThrottleDecision>::success({}); }
  bool throttle{false};
  std::uint64_t next_lease{0};
  std::uint64_t active_leases{0}; };
class MockMetadataV2 final : public proof::GcReachabilitySourcePortV2 {
 public: std::uint64_t committed_feature_mask() const noexcept override { return feature_mask; }
  proof::FeatureActivationPhaseV2 activation_phase() const noexcept override { return phase; }
  std::uint64_t current_cluster_epoch() const noexcept override { return cluster_epoch; }
  proof::ResultV2<proof::FrozenReachabilityScanV2> freeze_six_fences(const proof::TombstoneV2&) override {
    ++freeze_calls;
    return proof::ResultV2<proof::FrozenReachabilityScanV2>::success(scan); }
  proof::ResultV2<harnessfs::format::GcProofV2> commit_and_certify_hfgp_v20(
      const proof::IntentId&, const proof::TombstoneV2& tomb, const proof::FrozenReachabilityScanV2& sc) override {
    ++commit_calls;
    auto up = proof::assemble_unsigned_hfgp_v20(tomb, sc, feature_mask);
    if (!up) return up;
    auto p = std::move(up).value();
    auto& qc = p.quorum_cert;
    qc.purpose_tag = harnessfs::format::QuorumPurposeTag::gc_erase_v20;
    qc.cert_kind = voters.new_config.has_value() ? harnessfs::format::QuorumCertKind::cft_joint_old_new
                       : harnessfs::format::QuorumCertKind::cft_single;
    qc.old_quorum_min = static_cast<std::uint16_t>(voters.old_config.voters.size() / 2U + 1U);
    qc.new_quorum_min = voters.new_config.has_value() ? static_cast<std::uint16_t>(
                  voters.new_config->voters.size() / 2U + 1U) : 0U;
    qc.cluster_uuid = voters.cluster_uuid;
    qc.cell_uuid = voters.cell_uuid;
    qc.authority_scope_id = voters.authority_scope_id;
    qc.authority_epoch = voters.authority_epoch;
    qc.raft_term = 5;
    qc.committed_index = sc.frozen_seq + 2;
    qc.config_epoch = voters.config_epoch;
    qc.old_config_digest = voters.old_config.config_digest;
    qc.new_config_digest = voters.new_config.has_value() ? voters.new_config->config_digest : proof::Digest256{};
    qc.target_digest = harnessfs::format::compute_gc_proof_v2_target_digest(
        qc.cluster_uuid, qc.old_config_digest, qc.committed_index, p.blake3_proof);
    qc.signers = sign_fn(qc);
    if (const auto err = proof::verify_authorized_hfgp_v20(
            tomb, p, voters.old_config, voters.new_config, feature_mask);
        err != proof::ErrcV2::none) { return proof::ResultV2<harnessfs::format::GcProofV2>::failure(err); }
    return proof::ResultV2<harnessfs::format::GcProofV2>::success(std::move(p)); }
  proof::ResultV2<bool> confirm_authorization_current(
      const proof::TombstoneV2&, const harnessfs::format::GcProofV2&, std::uint64_t auth_mask) override {
    if (auth_mask != feature_mask || feature_mask != harnessfs::format::kCommunityV2FullMask) {
      return proof::ResultV2<bool>::failure(proof::ErrcV2::feature_mask_mismatch); }
    return proof::ResultV2<bool>::success(current); }
  proof::StatusV2 mark_object_erased(const proof::ObjectGeneration&, std::uint64_t) override {
    ++marked_erased;
    return proof::StatusV2::success(); }
  std::uint64_t feature_mask{harnessfs::format::kCommunityV2FullMask};
  proof::FeatureActivationPhaseV2 phase{proof::FeatureActivationPhaseV2::idle};
  std::uint64_t cluster_epoch{2};
  bool current{true};
  proof::FrozenReachabilityScanV2 scan{};
  proof::VoterConfigurationSnapshotV2 voters{};
  std::function<std::vector<harnessfs::format::QuorumCertSignerEntry>(const harnessfs::format::QuorumCertV21&)>
      sign_fn{};
  std::uint64_t freeze_calls{0};
  std::uint64_t commit_calls{0};
  std::uint64_t marked_erased{0}; };
void hfgp_v20_six_fences_joint_consensus_budget_and_activation_drain() {
  namespace fmt = harnessfs::format;
  const auto v1 = make_voter(1, 11);
  const auto v2 = make_voter(2, 22);
  const auto v3 = make_voter(3, 33);
  const auto v4 = make_voter(4, 44);
  const auto v5 = make_voter(5, 55);
  const auto c_old = make_config(0xA1, {v1, v2, v3});
  const auto c_new = make_config(0xB2, {v3, v4, v5});
  proof::TombstoneV2 tomb;
  tomb.target = {bytes<32>(0x44), 7};
  tomb.tombstone_seq = 50;
  tomb.not_before_seq = 55;
  tomb.cluster_epoch = 2;
  tomb.required_grace_epoch = 5;
  tomb.estimated_bytes = 65536;
  auto make_clean_scan = [&]() {
    proof::FrozenReachabilityScanV2 s;
    s.target = tomb.target;
    s.tombstone_seq = tomb.tombstone_seq;
    s.cluster_epoch = tomb.cluster_epoch;
    s.frozen_seq = 60;
    s.reader_epoch = 5;
    s.grace_drained_epoch = 5;
    for (auto& f : s.fences) {
      f.checked_at_sequence = s.frozen_seq;
      f.references = 0; }
    s.state_digest = bytes<32>(0x77);
    return s; };
  // 1. Every single one of the 6 ReferenceFences fails closed when non-zero or mixed-seq.
  for (std::size_t slot = 0; slot < proof::kGcFenceSlotCountV2; ++slot) {
    auto s_ref = make_clean_scan();
    s_ref.fences[slot].references = 1;
    expect(proof::validate_scan_v2(tomb, s_ref) == proof::ErrcV2::incomplete_proof,
           "non-zero reference in fence slot blocks deletion");
    auto s_mix = make_clean_scan();
    s_mix.fences[slot].checked_at_sequence = s_mix.frozen_seq - 1;
    expect(proof::validate_scan_v2(tomb, s_mix) == proof::ErrcV2::stale_proof,
           "mixed sequence in fence slot fails closed"); }
  // 2. Joint consensus C_old,new rejects C_old-only quorum (v1+v2 without C_new majority)
  // and accepts dual C_old (v1,v3) + C_new (v3,v4) majorities!
  {
    TemporaryDirectory dir("v20-joint");
    auto wj = proof::WalIntentJournalV2::open(dir.path);
    expect(static_cast<bool>(wj), "WalIntentJournalV2 opens");
    MockStorageTarget st0, st1;
    MockBudgetPort budget;
    MockMetadataV2 meta;
    meta.scan = make_clean_scan();
    meta.voters.cluster_uuid = bytes<16>(0xC1);
    meta.voters.cell_uuid = bytes<16>(0xC2);
    meta.voters.authority_scope_id = bytes<32>(0xC3);
    meta.voters.authority_epoch = 3;
    meta.voters.config_epoch = 9;
    meta.voters.old_config = c_old;
    meta.voters.new_config = c_new;
    // Sign with ONLY v1 & v2 (2/3 of C_old, 0/3 of C_new -> MUST FAIL!).
    meta.sign_fn = [&](const fmt::QuorumCertV21& qc) {
      std::vector<fmt::QuorumCertSignerEntry> entries;
      entries.push_back(fmt::sign_quorum_cert_entry(qc, 1, 1, fmt::kQuorumRoleOld, v1.seed) .value());
      entries.push_back(fmt::sign_quorum_cert_entry(qc, 2, 1, fmt::kQuorumRoleOld, v2.seed) .value());
      return entries; };
    proof::StoragePortDeletionTargetV2 del_target({{bytes<16>(0xD1), 0, &st0}, {bytes<16>(0xD2), 1, &st1}},
        [&]() { return meta.voters; }, &budget);
    proof::CoordinatorV2 coord(*wj.value(), meta, del_target);
    const auto bad_id = bytes<32>(0x11);
    auto denied = coord.start(bad_id, tomb);
    expect(!denied && denied.error().code == proof::ErrcV2::quorum_rejected && st0.erases == 0 && st1.erases == 0,
           "C_old-only quorum rejected during C_old,new joint consensus");
    // Sign with v1 (old), v3 (old|new), v4 (new) -> 2/3 C_old AND 2/3 C_new!
    meta.sign_fn = [&](const fmt::QuorumCertV21& qc) {
      std::vector<fmt::QuorumCertSignerEntry> entries;
      entries.push_back(fmt::sign_quorum_cert_entry(qc, 1, 1, fmt::kQuorumRoleOld, v1.seed) .value());
      entries.push_back(fmt::sign_quorum_cert_entry(qc, 3, 1, fmt::kQuorumRoleOld | fmt::kQuorumRoleNew, v3.seed)
              .value());
      entries.push_back(fmt::sign_quorum_cert_entry(qc, 4, 1, fmt::kQuorumRoleNew, v4.seed) .value());
      return entries; };
    // Budget throttle check: denied when cleaner_gc budget exhausted, zero leaked leases.
    budget.throttle = true;
    const auto good_id = bytes<32>(0x22);
    auto throttled = coord.start(good_id, tomb);
    expect(!throttled && throttled.error().code == proof::ErrcV2::throttled &&
               st0.erases == 0 && budget.active_leases == 0, "cleaner_gc throttle defers physical erase cleanly");
    // Resume honors persisted 'HFGP' v2.0 authorization WITHOUT re-freezing or re-committing!
    budget.throttle = false;
    const auto freezes_before = meta.freeze_calls;
    const auto commits_before = meta.commit_calls;
    auto ok = coord.resume(good_id);
    expect(ok && ok.value().reclaimed && ok.value().reused_persisted_authorization &&
               meta.freeze_calls == freezes_before && meta.commit_calls == commits_before &&
               st0.erases == 1 && st1.erases == 1 && del_target.budget_grants_acquired() == 1 &&
               del_target.budget_grants_released() == 1 && budget.active_leases == 0,
           "resume honors persisted authorized HFGP v2.0 proof under 0x0F"); }
  // 3. Feature-activation drain (V21-GRILL-R2-44):
  // Authorized v2.0 intents drain to completion during DRAINING_PENDING_V20_ERASES,
  // prepared v2.0 intents cancel cleanly, and post-Wave-6 committed mask (0x1F)
  // rejects all v2.0 proofs!
  {
    TemporaryDirectory dir("v20-drain");
    MockStorageTarget st;
    MockMetadataV2 meta;
    meta.scan = make_clean_scan();
    meta.voters.cluster_uuid = bytes<16>(0xE1);
    meta.voters.old_config = c_old;
    meta.sign_fn = [&](const fmt::QuorumCertV21& qc) { return std::vector<fmt::QuorumCertSignerEntry>{
          fmt::sign_quorum_cert_entry(qc, 1, 1, fmt::kQuorumRoleOld, v1.seed) .value(),
          fmt::sign_quorum_cert_entry(qc, 2, 1, fmt::kQuorumRoleOld, v2.seed) .value(), }; };
    const auto auth_id = bytes<32>(0x51);
    const auto prep_id = bytes<32>(0x52);
    const auto late_id = bytes<32>(0x53);
    {
      auto wj = proof::WalIntentJournalV2::open(dir.path).value();
      proof::StoragePortDeletionTargetV2 del_target({{bytes<16>(0xD1), 0, &st}}, [&]() { return meta.voters; });
      proof::CoordinatorV2 coord(*wj, meta, del_target);
      auto c1 = coord.start(auth_id, tomb, [](proof::CutPoint pt) {
        return pt == proof::CutPoint::authorization_durable;
      });
      expect(!c1 && c1.error().code == proof::ErrcV2::injected_crash, "cut after authorization_durable");
      auto tomb2 = tomb;
      tomb2.target.generation = 8;
      auto c2 = coord.start(prep_id, tomb2, [](proof::CutPoint pt) { return pt == proof::CutPoint::intent_durable;
      });
      expect(!c2 && c2.error().code == proof::ErrcV2::injected_crash, "cut after intent_durable"); }
    // Reopen WAL journal after restart and enter DRAINING_PENDING_V20_ERASES.
    auto wj = proof::WalIntentJournalV2::open(dir.path).value();
    expect(wj->list_pending_v20_intents().size() == 2, "WAL replays both pending v2.0 intents");
    proof::StoragePortDeletionTargetV2 del_target({{bytes<16>(0xD1), 0, &st}}, [&]() { return meta.voters; });
    proof::CoordinatorV2 coord(*wj, meta, del_target);
    meta.phase = proof::FeatureActivationPhaseV2::draining_pending_v20_erases;
    auto tomb3 = tomb;
    tomb3.target.generation = 9;
    auto fenced_new = coord.start(late_id, tomb3);
    expect(!fenced_new && fenced_new.error().code == proof::ErrcV2::activation_draining,
           "new v2.0 intents refused during activation drain");
    auto drained = coord.drain_for_feature_activation();
    expect(drained && drained.value().completed_authorized == 1 && drained.value().cancelled_prepared == 1 &&
               drained.value().remaining_pending == 0 && st.erases == 1,
           "activation drain completes authorized v2.0 and cancels prepared");
    // Once Wave-6 kRepositoryDagFeature (1<<4) commits, v2.0 intents fail closed.
    meta.feature_mask = fmt::kCommunityV2FullMask | fmt::kRepositoryDagFeature;
    meta.phase = proof::FeatureActivationPhaseV2::activation_committed;
    auto post_w6 = coord.start(late_id, tomb3);
    expect(!post_w6 && post_w6.error().code == proof::ErrcV2::feature_mask_mismatch,
           "v2.0 GC refused once Wave-6 feature bit commits"); } }
}  // namespace
int main() {
  positive_case_is_reclaimed_and_receipted_once();
  every_reachability_and_grace_source_fails_closed();
  quorum_membership_and_receipts_fail_closed();
  corrupt_durable_state_is_not_interpreted_as_authority();
  legacy_hfs_gcp_v1_readonly_decoder_works_and_fails_closed();
  hfgp_v20_six_fences_joint_consensus_budget_and_activation_drain();
  return 0; }
