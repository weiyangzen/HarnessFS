#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <utility>
namespace harnessfs::gc::proof {
namespace {
constexpr std::array<std::uint8_t, 4> kWalGcIntentMagic{'H', 'F', 'G', 'W'};
constexpr format::SchemaVersion kWalGcIntentVersion{2, 0};
constexpr std::uint32_t kWalRecordTypeIntentV2 = 0x48464757U;
template <class Arr>
bool is_zero_arr(const Arr& a) noexcept { return std::all_of(a.begin(), a.end(), [](auto b) { return b == 0; }); }
bool valid_tombstone_v2(const TombstoneV2& t) noexcept {
  return !is_zero_arr(t.target.content_id) && t.target.generation != 0 &&
         t.tombstone_seq != 0 && t.not_before_seq >= t.tombstone_seq &&
         t.cluster_epoch != 0 && t.required_grace_epoch != 0; }
bool trips_v2(FaultHook& hook, CutPoint pt) { return hook && hook(pt); }
ErrcV2 map_format_errc(format::FormatErrc code) noexcept {
  switch (code) {
    case format::FormatErrc::none: return ErrcV2::none;
    case format::FormatErrc::unsupported_feature: return ErrcV2::feature_mask_mismatch;
    case format::FormatErrc::unsupported_version: return ErrcV2::unsupported_version;
    default: return ErrcV2::quorum_rejected; } }
ResultV2<format::Bytes> encode_intent_v2_frame(const IntentRecordV2& rec) {
  format::Bytes qc_or_proof_bytes;
  if (rec.phase == IntentPhaseV2::authorized || rec.phase == IntentPhaseV2::complete) {
    auto enc_proof = format::encode_gc_proof_v2(rec.hfgp_proof, rec.authorized_feature_mask);
    if (!enc_proof) { return ResultV2<format::Bytes>::failure(map_format_errc(enc_proof.error().code)); }
    qc_or_proof_bytes = std::move(enc_proof).value(); }
  const std::size_t payload_len = 1 + 7 + 32 + 8 + (32 + 8 + 8 + 8 + 8 + 8 + 8 + 8) +
      (32 + 8 + 8 + 8 + 8 + 8 + 8 + 96 + 32) +
      (32 + 32 + 8 + 32 + 32 + 16 + 8 + 4 + 1 + 3) + 4 +
      qc_or_proof_bytes.size();
  return ResultV2<format::Bytes>::success(format::detail::encode_framed_with(
      kWalGcIntentMagic, kWalGcIntentVersion, payload_len, [&](format::Writer& w) {
        w.u8(static_cast<std::uint8_t>(rec.phase));
        for (int i = 0; i < 7; ++i) w.u8(0);
        w.fixed(rec.intent_id);
        w.u64(rec.authorized_feature_mask);
        w.fixed(rec.tombstone.target.content_id);
        w.u64(rec.tombstone.target.generation);
        w.u64(rec.tombstone.tombstone_seq);
        w.u64(rec.tombstone.not_before_seq);
        w.u64(rec.tombstone.cluster_epoch);
        w.u64(rec.tombstone.required_grace_epoch);
        w.u64(rec.tombstone.estimated_bytes);
        w.u64(rec.tombstone.extent_index);
        w.fixed(rec.scan.target.content_id);
        w.u64(rec.scan.target.generation);
        w.u64(rec.scan.tombstone_seq);
        w.u64(rec.scan.cluster_epoch);
        w.u64(rec.scan.frozen_seq);
        w.u64(rec.scan.reader_epoch);
        w.u64(rec.scan.grace_drained_epoch);
        for (const auto& f : rec.scan.fences) {
          w.u64(f.checked_at_sequence);
          w.u64(f.references); }
        w.fixed(rec.scan.state_digest);
        w.fixed(rec.receipt.intent_id);
        w.fixed(rec.receipt.target.content_id);
        w.u64(rec.receipt.target.generation);
        w.fixed(rec.receipt.blake3_proof);
        w.fixed(rec.receipt.target_digest);
        w.fixed(rec.receipt.storage_node);
        w.u64(rec.receipt.receipt_sequence);
        w.u32(rec.receipt.shards_erased);
        w.u8(static_cast<std::uint8_t>(rec.receipt.outcome));
        for (int i = 0; i < 3; ++i) w.u8(0);
        w.u32(static_cast<std::uint32_t>(qc_or_proof_bytes.size()));
        w.raw(qc_or_proof_bytes);
      })); }
ResultV2<IntentRecordV2> decode_intent_v2_frame(std::span<const std::uint8_t> bytes) {
  constexpr std::size_t kMaxIntentFramePayload = 16384;
  auto frame = format::detail::decode_frame(bytes, kWalGcIntentMagic, {2, 0, 0}, kMaxIntentFramePayload);
  if (!frame) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  format::detail::Reader r(frame.value().payload);
  IntentRecordV2 rec;
  std::uint8_t phase_raw{};
  std::array<std::uint8_t, 7> pad7{};
  if (!r.u8(phase_raw) || !r.fixed(pad7) || !is_zero_arr(pad7) ||
      !r.fixed(rec.intent_id) || !r.u64(rec.authorized_feature_mask)) {
    return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  if (phase_raw < 1 || phase_raw > 4) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  rec.phase = static_cast<IntentPhaseV2>(phase_raw);
  if (!r.fixed(rec.tombstone.target.content_id) || !r.u64(rec.tombstone.target.generation) ||
      !r.u64(rec.tombstone.tombstone_seq) || !r.u64(rec.tombstone.not_before_seq) ||
      !r.u64(rec.tombstone.cluster_epoch) || !r.u64(rec.tombstone.required_grace_epoch) ||
      !r.u64(rec.tombstone.estimated_bytes) || !r.u64(rec.tombstone.extent_index)) {
    return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  if (!r.fixed(rec.scan.target.content_id) || !r.u64(rec.scan.target.generation) ||
      !r.u64(rec.scan.tombstone_seq) || !r.u64(rec.scan.cluster_epoch) || !r.u64(rec.scan.frozen_seq) ||
      !r.u64(rec.scan.reader_epoch) || !r.u64(rec.scan.grace_drained_epoch)) {
    return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  for (auto& f : rec.scan.fences) {
    if (!r.u64(f.checked_at_sequence) || !r.u64(f.references)) {
      return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); } }
  if (!r.fixed(rec.scan.state_digest)) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  std::uint8_t outcome_raw{};
  std::array<std::uint8_t, 3> pad3{};
  std::uint32_t proof_len{};
  if (!r.fixed(rec.receipt.intent_id) || !r.fixed(rec.receipt.target.content_id) ||
      !r.u64(rec.receipt.target.generation) || !r.fixed(rec.receipt.blake3_proof) ||
      !r.fixed(rec.receipt.target_digest) || !r.fixed(rec.receipt.storage_node) ||
      !r.u64(rec.receipt.receipt_sequence) || !r.u32(rec.receipt.shards_erased) ||
      !r.u8(outcome_raw) || !r.fixed(pad3) || !is_zero_arr(pad3) ||
      !r.u32(proof_len) || r.remaining() != proof_len) {
    return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  rec.receipt.outcome = static_cast<ReceiptOutcome>(outcome_raw);
  format::Bytes proof_bytes;
  if (!r.raw(proof_len, proof_bytes)) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  if (rec.phase == IntentPhaseV2::authorized || rec.phase == IntentPhaseV2::complete) {
    auto dec_p = format::decode_gc_proof_v2(proof_bytes, rec.authorized_feature_mask);
    if (!dec_p) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
    rec.hfgp_proof = std::move(dec_p).value();
  } else if (!proof_bytes.empty()) { return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  if (is_zero_arr(rec.intent_id) || !valid_tombstone_v2(rec.tombstone)) {
    return ResultV2<IntentRecordV2>::failure(ErrcV2::corrupt_state); }
  return ResultV2<IntentRecordV2>::success(std::move(rec)); }
}  // namespace
ErrcV2 validate_scan_v2(const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan) noexcept {
  if (!valid_tombstone_v2(tombstone)) { return ErrcV2::invalid_argument; }
  if (scan.target != tombstone.target || scan.tombstone_seq != tombstone.tombstone_seq ||
      scan.cluster_epoch != tombstone.cluster_epoch || scan.frozen_seq == 0 || scan.reader_epoch == 0 ||
      is_zero_arr(scan.state_digest)) { return ErrcV2::stale_proof; }
  for (const auto& fence : scan.fences) {
    if (fence.checked_at_sequence != scan.frozen_seq) { return ErrcV2::stale_proof; } }
  if (scan.frozen_seq < tombstone.not_before_seq || scan.grace_drained_epoch < scan.reader_epoch ||
      scan.grace_drained_epoch < tombstone.required_grace_epoch) { return ErrcV2::incomplete_proof; }
  for (const auto& fence : scan.fences) {
    if (fence.references != 0) { return ErrcV2::incomplete_proof; } }
  return ErrcV2::none; }
ResultV2<format::GcProofV2> assemble_unsigned_hfgp_v20(
    const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan, std::uint64_t committed_mask) {
  if ((committed_mask & format::kRetiredV21FeatureBits) != 0 || committed_mask != format::kCommunityV2FullMask) {
    return ResultV2<format::GcProofV2>::failure(ErrcV2::feature_mask_mismatch, 0, committed_mask); }
  if (const auto err = validate_scan_v2(tombstone, scan);
      err != ErrcV2::none) { return ResultV2<format::GcProofV2>::failure(err); }
  format::GcProofV2 proof;
  proof.version = format::kGcProofV2Version;
  proof.cluster_epoch = scan.cluster_epoch;
  proof.frozen_seq = scan.frozen_seq;
  proof.target_content_id = scan.target.content_id;
  proof.target_generation = scan.target.generation;
  proof.grace_epoch = scan.grace_drained_epoch;
  proof.ref_fences = scan.fences;
  proof.blake3_proof = format::compute_gc_proof_v2_digest(proof);
  return ResultV2<format::GcProofV2>::success(std::move(proof)); }
ErrcV2 verify_authorized_hfgp_v20(const TombstoneV2& tombstone, const format::GcProofV2& proof,
    const format::ResolvedVoterConfig& old_cfg, const std::optional<format::ResolvedVoterConfig>& new_cfg,
    std::uint64_t committed_mask, const platform::ports::CapabilityAuthPort* auth_port) {
  if ((committed_mask & format::kRetiredV21FeatureBits) != 0 || committed_mask != format::kCommunityV2FullMask) {
    return ErrcV2::feature_mask_mismatch; }
  if (!valid_tombstone_v2(tombstone)) { return ErrcV2::invalid_argument; }
  if (proof.target_content_id != tombstone.target.content_id ||
      proof.target_generation != tombstone.target.generation || proof.cluster_epoch != tombstone.cluster_epoch) {
    return ErrcV2::stale_proof; }
  for (const auto& fence : proof.ref_fences) {
    if (fence.checked_at_sequence != proof.frozen_seq) { return ErrcV2::stale_proof; }
    if (fence.references != 0) { return ErrcV2::incomplete_proof; } }
  if (proof.frozen_seq < tombstone.not_before_seq || proof.grace_epoch < tombstone.required_grace_epoch) {
    return ErrcV2::incomplete_proof; }
  if (proof.quorum_cert.committed_index < proof.frozen_seq ||
      proof.quorum_cert.committed_index < tombstone.tombstone_seq) { return ErrcV2::quorum_rejected; }
  auto enc = format::encode_gc_proof_v2(proof, committed_mask);
  if (!enc) { return map_format_errc(enc.error().code); }
  auto dec = format::decode_and_verify_gc_proof_v2(enc.value(), old_cfg, new_cfg, committed_mask);
  if (!dec) { return map_format_errc(dec.error().code); }
  if (auth_port != nullptr) {
    const auto expected_target = format::compute_gc_proof_v2_target_digest(
        proof.quorum_cert.cluster_uuid, proof.quorum_cert.old_config_digest,
        proof.quorum_cert.committed_index, proof.blake3_proof);
    platform::ports::QuorumCertVerifyInput qin{
        proof.quorum_cert, old_cfg, new_cfg, expected_target, committed_mask};
    if (!auth_port->verify_quorum_cert_v21(qin)) { return ErrcV2::quorum_rejected; } }
  return ErrcV2::none; }
WalIntentJournalV2::WalIntentJournalV2(std::unique_ptr<platform::wal::WalLog> wal,
    std::map<IntentId, IntentRecordV2> records) : wal_(std::move(wal)), records_(std::move(records)) {}
ResultV2<std::unique_ptr<WalIntentJournalV2>> WalIntentJournalV2::open(
    const std::filesystem::path& dir, platform::wal::WalOptions options) {
  if (dir.empty()) { return ResultV2<std::unique_ptr<WalIntentJournalV2>>::failure(ErrcV2::invalid_argument); }
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) { return ResultV2<std::unique_ptr<WalIntentJournalV2>>::failure(ErrcV2::io_error, ec.value()); }
  if (options.wal_filename == "wal.log") {
    options.wal_filename = "gc_intent_v2.wal"; }
  if (options.lock_filename == "wal.lock") {
    options.lock_filename = "gc_intent_v2.lock"; }
  options.group_commit.mode = platform::wal::CoalesceMode::immediate;
  std::map<IntentId, IntentRecordV2> replayed;
  bool decode_corrupt = false;
  auto wal_res = platform::wal::WalLog::open(dir, std::move(options),
      [&](const platform::wal::WalRecordView& view) -> platform::wal::Status {
        if (view.record_type != kWalRecordTypeIntentV2) {
          decode_corrupt = true;
          return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "unexpected record type"); }
        std::span<const std::uint8_t> raw(reinterpret_cast<const std::uint8_t*>(view.payload.data()),
            view.payload.size());
        auto rec = decode_intent_v2_frame(raw);
        if (!rec) {
          decode_corrupt = true;
          return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "corrupt intent frame"); }
        replayed[rec.value().intent_id] = std::move(rec).value();
        return platform::wal::Status::success();
      });
  if (!wal_res) {
    if (wal_res.error().code == platform::wal::WalErrc::lock_busy) {
      return ResultV2<std::unique_ptr<WalIntentJournalV2>>::failure(ErrcV2::busy, wal_res.error().sys_errno); }
    if (decode_corrupt || wal_res.error().code == platform::wal::WalErrc::corrupt_wal) {
      return ResultV2<std::unique_ptr<WalIntentJournalV2>>::failure(
          ErrcV2::corrupt_state, wal_res.error().sys_errno); }
    return ResultV2<std::unique_ptr<WalIntentJournalV2>>::failure(ErrcV2::io_error, wal_res.error().sys_errno); }
  return ResultV2<std::unique_ptr<WalIntentJournalV2>>::success(
      std::unique_ptr<WalIntentJournalV2>(new WalIntentJournalV2(
          std::move(wal_res).value(), std::move(replayed)))); }
ResultV2<std::optional<IntentRecordV2>> WalIntentJournalV2::load(const IntentId& intent_id) const {
  if (is_zero_arr(intent_id)) { return ResultV2<std::optional<IntentRecordV2>>::failure(ErrcV2::invalid_argument); }
  std::lock_guard lock(mu_);
  auto it = records_.find(intent_id);
  if (it == records_.end()) { return ResultV2<std::optional<IntentRecordV2>>::success(std::nullopt); }
  return ResultV2<std::optional<IntentRecordV2>>::success(it->second); }
StatusV2 WalIntentJournalV2::store(const IntentRecordV2& record) {
  if (is_zero_arr(record.intent_id) || !valid_tombstone_v2(record.tombstone)) {
    return StatusV2::failure(ErrcV2::invalid_argument); }
  auto encoded = encode_intent_v2_frame(record);
  if (!encoded) { return StatusV2::failure(encoded.error().code, encoded.error().system_error,
                             encoded.error().detail); }
  std::lock_guard lock(mu_);
  if (auto it = records_.find(record.intent_id); it != records_.end()) {
    const auto& prev = it->second;
    if (prev.tombstone != record.tombstone) { return StatusV2::failure(ErrcV2::intent_conflict); }
    if (prev.phase == IntentPhaseV2::complete) { return prev == record ? StatusV2::success()
                            : StatusV2::failure(ErrcV2::intent_conflict); }
    if (prev.phase == IntentPhaseV2::cancelled_for_activation) { return prev == record ? StatusV2::success()
                            : StatusV2::failure(ErrcV2::intent_conflict); }
    if (static_cast<std::uint8_t>(record.phase) <
        static_cast<std::uint8_t>(prev.phase)) { return StatusV2::failure(ErrcV2::intent_conflict); }
    if (record.phase == IntentPhaseV2::cancelled_for_activation && prev.phase != IntentPhaseV2::prepared) {
      return StatusV2::failure(ErrcV2::intent_conflict); } }
  std::span<const std::byte> payload(reinterpret_cast<const std::byte*>(encoded.value().data()),
      encoded.value().size());
  auto appended = wal_->append(kWalRecordTypeIntentV2, payload);
  if (!appended) { return StatusV2::failure(ErrcV2::io_error, appended.error().sys_errno); }
  records_[record.intent_id] = record;
  return StatusV2::success(); }
std::vector<IntentRecordV2> WalIntentJournalV2::list_pending_v20_intents()
    const {
  std::lock_guard lock(mu_);
  std::vector<IntentRecordV2> out;
  for (const auto& [_, rec] : records_) {
    if ((rec.phase == IntentPhaseV2::prepared || rec.phase == IntentPhaseV2::authorized) &&
        rec.authorized_feature_mask == format::kCommunityV2FullMask) {
      out.push_back(rec); } }
  return out; }
ResultV2<format::LegacyGcProofV1> WalIntentJournalV2::decode_legacy_v1_bytes(std::span<const std::uint8_t> bytes) {
  auto res = format::decode_legacy_hfs_gcp_v1(bytes);
  if (!res) {
    if (res.error().code == format::FormatErrc::unsupported_version) {
      return ResultV2<format::LegacyGcProofV1>::failure(ErrcV2::unsupported_version); }
    return ResultV2<format::LegacyGcProofV1>::failure(ErrcV2::corrupt_state); }
  return ResultV2<format::LegacyGcProofV1>::success(std::move(res).value()); }
StoragePortDeletionTargetV2::StoragePortDeletionTargetV2(std::vector<StorageTargetShardEndpointV2> targets,
    VoterConfigProviderFn voter_provider, platform::ports::MetricsAndBudgetPort* budget_port,
    const platform::ports::CapabilityAuthPort* auth_port) : targets_(std::move(targets)),
      voter_provider_(std::move(voter_provider)), budget_port_(budget_port), auth_port_(auth_port) {}
ResultV2<DeletionReceiptV2> StoragePortDeletionTargetV2::erase_once(
    const IntentId& intent_id, const TombstoneV2& tombstone,
    const format::GcProofV2& proof, std::uint64_t committed_mask) {
  if (is_zero_arr(intent_id) || targets_.empty() || !voter_provider_) {
    return ResultV2<DeletionReceiptV2>::failure(ErrcV2::invalid_argument); }
  {
    std::lock_guard lock(mu_);
    if (auto it = completed_receipts_.find(intent_id);
        it != completed_receipts_.end()) {
      DeletionReceiptV2 dup = it->second;
      dup.outcome = ReceiptOutcome::already_deleted;
      return ResultV2<DeletionReceiptV2>::success(dup); } }
  const auto voters = voter_provider_();
  if (proof.quorum_cert.cluster_uuid != voters.cluster_uuid) {
    return ResultV2<DeletionReceiptV2>::failure(ErrcV2::quorum_rejected); }
  if (const auto verr = verify_authorized_hfgp_v20(tombstone, proof, voters.old_config, voters.new_config,
          committed_mask, auth_port_);
      verr != ErrcV2::none) { return ResultV2<DeletionReceiptV2>::failure(verr); }
  std::optional<std::uint64_t> lease_id;
  struct BudgetGuard {
    platform::ports::MetricsAndBudgetPort* port{nullptr};
    std::optional<std::uint64_t>* lease{nullptr};
    std::mutex* mu{nullptr};
    std::uint64_t* released_counter{nullptr};
    ~BudgetGuard() {
      if (port != nullptr && lease != nullptr && lease->has_value()) {
        (void)port->scheduler_budget().release_budget(**lease);
        if (mu != nullptr && released_counter != nullptr) {
          std::lock_guard lk(*mu);
          ++(*released_counter); } } } };
  BudgetGuard guard{budget_port_, &lease_id, &mu_, &budget_released_};
  if (budget_port_ != nullptr) {
    platform::ports::BudgetGrantRequest req;
    req.tier = platform::ports::BackgroundTier::cleaner_gc;
    req.bytes = tombstone.estimated_bytes;
    req.ops = static_cast<std::uint32_t>(targets_.size());
    req.foreground_p99_ns = budget_port_->metrics().foreground_latency().p99_nanoseconds;
    auto grant = budget_port_->scheduler_budget().try_acquire_budget(req);
    if (!grant) { return ResultV2<DeletionReceiptV2>::failure(ErrcV2::throttled); }
    lease_id = grant.value().lease_id;
    std::lock_guard lk(mu_);
    ++budget_acquired_; }
  std::uint32_t erased_count = 0;
  for (const auto& ep : targets_) {
    if (ep.port == nullptr) { return ResultV2<DeletionReceiptV2>::failure(ErrcV2::invalid_argument); }
    platform::ports::EraseProofRequest ereq;
    ereq.key = platform::ports::StorageObjectKey{
        tombstone.target.content_id, tombstone.target.generation, tombstone.extent_index, ep.shard_index};
    ereq.gc_proof = proof;
    ereq.quorum_cert = proof.quorum_cert;
    auto st = ep.port->erase(ereq);
    if (!st) { return ResultV2<DeletionReceiptV2>::failure(
          st.error().code == platform::ports::PortErrc::permission_denied ? ErrcV2::quorum_rejected
              : ErrcV2::io_error, st.error().sys_errno); }
    ++erased_count; }
  std::lock_guard lock(mu_);
  if (auto it = completed_receipts_.find(intent_id);
      it != completed_receipts_.end()) {
    DeletionReceiptV2 dup = it->second;
    dup.outcome = ReceiptOutcome::already_deleted;
    return ResultV2<DeletionReceiptV2>::success(dup); }
  ++physical_erase_calls_;
  Uuid node_uuid = targets_.front().storage_node_uuid;
  if (is_zero_arr(node_uuid)) {
    node_uuid[0] = 0x47;
    node_uuid[1] = 0x43; }
  DeletionReceiptV2 receipt;
  receipt.intent_id = intent_id;
  receipt.target = tombstone.target;
  receipt.blake3_proof = proof.blake3_proof;
  receipt.target_digest = proof.quorum_cert.target_digest;
  receipt.storage_node = node_uuid;
  receipt.receipt_sequence = next_receipt_seq_++;
  receipt.shards_erased = erased_count;
  receipt.outcome = ReceiptOutcome::deleted;
  completed_receipts_.emplace(intent_id, receipt);
  return ResultV2<DeletionReceiptV2>::success(receipt); }
std::uint64_t StoragePortDeletionTargetV2::physical_erase_calls()
    const noexcept {
  std::lock_guard lock(mu_);
  return physical_erase_calls_; }
std::uint64_t StoragePortDeletionTargetV2::budget_grants_acquired()
    const noexcept {
  std::lock_guard lock(mu_);
  return budget_acquired_; }
std::uint64_t StoragePortDeletionTargetV2::budget_grants_released()
    const noexcept {
  std::lock_guard lock(mu_);
  return budget_released_; }
CoordinatorV2::CoordinatorV2(WalIntentJournalV2& journal, GcReachabilitySourcePortV2& metadata,
                             StoragePortDeletionTargetV2& target) noexcept
    : journal_(&journal), metadata_(&metadata), target_(&target) {}
ResultV2<GcReportV2> CoordinatorV2::start(const IntentId& intent_id, const TombstoneV2& tombstone,
                                          FaultHook fault_hook) {
  if (is_zero_arr(intent_id) || !valid_tombstone_v2(tombstone)) {
    return ResultV2<GcReportV2>::failure(ErrcV2::invalid_argument); }
  auto loaded = journal_->load(intent_id);
  if (!loaded) { return ResultV2<GcReportV2>::failure(loaded.error().code, loaded.error().system_error,
                                         loaded.error().detail); }
  if (loaded.value().has_value()) {
    if (loaded.value()->tombstone != tombstone ||
        loaded.value()->phase == IntentPhaseV2::cancelled_for_activation) {
      return ResultV2<GcReportV2>::failure(ErrcV2::intent_conflict); }
    return drive(*loaded.value(), true, fault_hook); }
  const auto mask = metadata_->committed_feature_mask();
  if ((mask & format::kRetiredV21FeatureBits) != 0 || mask != format::kCommunityV2FullMask) {
    return ResultV2<GcReportV2>::failure(ErrcV2::feature_mask_mismatch, 0, mask); }
  if (metadata_->activation_phase() != FeatureActivationPhaseV2::idle) {
    return ResultV2<GcReportV2>::failure(ErrcV2::activation_draining); }
  IntentRecordV2 rec;
  rec.phase = IntentPhaseV2::prepared;
  rec.intent_id = intent_id;
  rec.authorized_feature_mask = mask;
  rec.tombstone = tombstone;
  if (const auto st = journal_->store(rec); !st) {
    return ResultV2<GcReportV2>::failure(st.error.code, st.error.system_error, st.error.detail); }
  if (trips_v2(fault_hook, CutPoint::intent_durable)) {
    return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash); }
  return drive(std::move(rec), false, fault_hook); }
ResultV2<GcReportV2> CoordinatorV2::resume(const IntentId& intent_id, FaultHook fault_hook) {
  auto loaded = journal_->load(intent_id);
  if (!loaded) { return ResultV2<GcReportV2>::failure(loaded.error().code, loaded.error().system_error,
                                         loaded.error().detail); }
  if (!loaded.value().has_value()) { return ResultV2<GcReportV2>::failure(ErrcV2::no_intent); }
  if (loaded.value()->phase == IntentPhaseV2::cancelled_for_activation) {
    return ResultV2<GcReportV2>::failure(ErrcV2::intent_conflict); }
  return drive(*loaded.value(), true, fault_hook); }
ResultV2<ActivationDrainReportV2> CoordinatorV2::drain_for_feature_activation(FaultHook fault_hook) {
  const auto mask = metadata_->committed_feature_mask();
  if ((mask & format::kRetiredV21FeatureBits) != 0 || mask != format::kCommunityV2FullMask) {
    return ResultV2<ActivationDrainReportV2>::failure(ErrcV2::feature_mask_mismatch, 0, mask); }
  ActivationDrainReportV2 report{};
  for (auto rec : journal_->list_pending_v20_intents()) {
    if (rec.phase == IntentPhaseV2::authorized) {
      auto res = resume(rec.intent_id, fault_hook);
      if (!res) { return ResultV2<ActivationDrainReportV2>::failure(
            res.error().code, res.error().system_error, res.error().detail); }
      ++report.completed_authorized;
    } else if (rec.phase == IntentPhaseV2::prepared) {
      rec.phase = IntentPhaseV2::cancelled_for_activation;
      if (const auto st = journal_->store(rec); !st) { return ResultV2<ActivationDrainReportV2>::failure(
            st.error.code, st.error.system_error, st.error.detail); }
      ++report.cancelled_prepared; } }
  report.remaining_pending = journal_->list_pending_v20_intents().size();
  return ResultV2<ActivationDrainReportV2>::success(report); }
ResultV2<GcReportV2> CoordinatorV2::drive(IntentRecordV2 record, bool resumed, FaultHook& fault_hook) {
  if (record.phase == IntentPhaseV2::complete) { return ResultV2<GcReportV2>::success(
        {record.intent_id, record.phase, resumed, true, false, record.receipt}); }
  const auto current_mask = metadata_->committed_feature_mask();
  if ((current_mask & format::kRetiredV21FeatureBits) != 0 || current_mask != format::kCommunityV2FullMask ||
      current_mask != record.authorized_feature_mask) {
    return ResultV2<GcReportV2>::failure(ErrcV2::feature_mask_mismatch, 0, current_mask); }
  bool reused_persisted_auth = false;
  if (record.phase == IntentPhaseV2::authorized) {
    auto cur = metadata_->confirm_authorization_current(
        record.tombstone, record.hfgp_proof, record.authorized_feature_mask);
    if (!cur) { return ResultV2<GcReportV2>::failure(cur.error().code, cur.error().system_error,
                                           cur.error().detail); }
    if (cur.value()) {
      reused_persisted_auth = resumed;
    } else {
      if (!resumed || metadata_->activation_phase() != FeatureActivationPhaseV2::idle) {
        return ResultV2<GcReportV2>::failure(ErrcV2::stale_authorization); } } }
  if (record.phase == IntentPhaseV2::prepared ||
      (record.phase == IntentPhaseV2::authorized && !reused_persisted_auth)) {
    if (metadata_->activation_phase() != FeatureActivationPhaseV2::idle) {
      return ResultV2<GcReportV2>::failure(ErrcV2::activation_draining); }
    record.tombstone.cluster_epoch = metadata_->current_cluster_epoch();
    auto scan = metadata_->freeze_six_fences(record.tombstone);
    if (!scan) { return ResultV2<GcReportV2>::failure(scan.error().code, scan.error().system_error,
                                           scan.error().detail); }
    if (const auto serr = validate_scan_v2(record.tombstone, scan.value());
        serr != ErrcV2::none) { return ResultV2<GcReportV2>::failure(serr); }
    if (trips_v2(fault_hook, CutPoint::proof_frozen)) {
      return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash); }
    auto cert_proof = metadata_->commit_and_certify_hfgp_v20(record.intent_id, record.tombstone, scan.value());
    if (!cert_proof) { return ResultV2<GcReportV2>::failure(cert_proof.error().code,
                                           cert_proof.error().system_error, cert_proof.error().detail); }
    record.phase = IntentPhaseV2::authorized;
    record.authorized_feature_mask = current_mask;
    record.scan = scan.value();
    record.hfgp_proof = std::move(cert_proof).value();
    record.receipt = {};
    if (const auto st = journal_->store(record); !st) {
      return ResultV2<GcReportV2>::failure(st.error.code, st.error.system_error, st.error.detail); }
    if (trips_v2(fault_hook, CutPoint::authorization_durable)) {
      return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash); } }
  if (trips_v2(fault_hook, CutPoint::before_delete)) { return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash);
  }
  if (!reused_persisted_auth) {
    auto cur = metadata_->confirm_authorization_current(
        record.tombstone, record.hfgp_proof, record.authorized_feature_mask);
    if (!cur) { return ResultV2<GcReportV2>::failure(cur.error().code, cur.error().system_error,
                                           cur.error().detail); }
    if (!cur.value()) { return ResultV2<GcReportV2>::failure(ErrcV2::stale_authorization); } }
  auto receipt = target_->erase_once(record.intent_id, record.tombstone, record.hfgp_proof, current_mask);
  if (!receipt) { return ResultV2<GcReportV2>::failure(receipt.error().code, receipt.error().system_error,
                                         receipt.error().detail); }
  if (receipt.value().intent_id != record.intent_id || receipt.value().target != record.tombstone.target ||
      receipt.value().blake3_proof != record.hfgp_proof.blake3_proof || receipt.value().target_digest !=
          record.hfgp_proof.quorum_cert.target_digest || receipt.value().receipt_sequence == 0) {
    return ResultV2<GcReportV2>::failure(ErrcV2::receipt_mismatch); }
  (void)metadata_->mark_object_erased(record.tombstone.target, receipt.value().receipt_sequence);
  record.receipt = receipt.value();
  if (trips_v2(fault_hook, CutPoint::target_deleted)) {
    return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash); }
  record.phase = IntentPhaseV2::complete;
  if (const auto st = journal_->store(record); !st) {
    return ResultV2<GcReportV2>::failure(st.error.code, st.error.system_error, st.error.detail); }
  if (trips_v2(fault_hook, CutPoint::receipt_durable)) {
    return ResultV2<GcReportV2>::failure(ErrcV2::injected_crash); }
  return ResultV2<GcReportV2>::success({record.intent_id, record.phase, resumed, true, reused_persisted_auth,
                                        record.receipt}); }
}  // namespace harnessfs::gc::proof
