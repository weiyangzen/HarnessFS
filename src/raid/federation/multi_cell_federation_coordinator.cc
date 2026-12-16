#include <harnessfs/raid/federation/multi_cell_federation_coordinator.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <limits>
#include <utility>

namespace harnessfs::raid::federation {

namespace {

using format::FormatErrc;
using format::QuorumCertKind;
using format::QuorumCertSignerEntry;
using format::QuorumCertV21;
using format::QuorumPurposeTag;
using format::w6::CertifiedRootTxnEntryV22;
using format::w6::HfptOperation;
using format::w6::ProductTransitionPlanV22;
using format::w6::W6OpcodeStatus;
using format::w6::W6TransitionDispatchContext;
using format::w6::Wave6FeatureActivationCasV22;
using format::w6::Wave6HfscOpcode;
using platform::ports::AuthorityScope;
using platform::ports::PortErrc;
using platform::ports::QuorumProof;
using platform::ports::RaftLogIndex;
using platform::ports::RaftProgressSnapshot;
using platform::ports::RaftProposeRequest;
using platform::ports::RaftProposeResult;
using platform::ports::RaftRole;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::AuthorityGroupKind;
using platform::ports::w6::CertifiedRootTxnCommitResult;
using platform::ports::w6::CrossCellGcVectorWatermark;
using platform::ports::w6::DestinationReadyCertV22;

bool ranges_overlap(const std::string& a_start, const std::string& a_end,
                    const std::string& b_start, const std::string& b_end) {
  return a_start < b_end && b_start < a_end;
}

Digest256 compute_destination_ready_target_digest(
    const DestinationReadyCertV22& cert) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(format::kHfsHfptCutoverDomain);
  h.update(cert.plan_digest);
  h.update(cert.target_cell_uuid);
  h.update_le64(cert.target_layout_epoch);
  h.update_le64(cert.fenced_seq_s1);
  h.update(cert.target_manifest_root);
  return h.finalize();
}

}  // namespace

Result<FederationScalePlanV22> plan_federation_scale_v22(
    std::uint64_t total_storage_nodes,
    std::span<const geometry::ProductGeometryDescriptor> cell_geometries,
    bool claim_cross_cell_failure_durability, bool has_separate_cross_cell_dr) {
  if (total_storage_nodes < 8ULL || cell_geometries.empty()) {
    return Result<FederationScalePlanV22>::failure(
        PortErrc::invalid_argument,
        "Multi-Cell Federation requires >= 8 storage nodes and >= 1 qualified cell");
  }
  // Federation Honesty Law: Multi-cell federation NEVER provides cross-cell
  // failure durability without separate cross-cell DR!
  if (claim_cross_cell_failure_durability && !has_separate_cross_cell_dr) {
    return Result<FederationScalePlanV22>::failure(
        PortErrc::invalid_argument,
        "Federation Honesty violation: N = M * N_cell provides horizontal scale only, NOT cross-cell failure durability without separate cross-cell DR");
  }

  std::uint64_t active_sum = 0ULL;
  std::uint32_t min_f = std::numeric_limits<std::uint32_t>::max();
  std::vector<std::uint32_t> sizes;
  sizes.reserve(cell_geometries.size());

  for (const auto& g : cell_geometries) {
    const std::uint32_t nc = g.total_positions();
    if (nc < 8U || !geometry::is_power_of_two_u64(nc)) {
      return Result<FederationScalePlanV22>::failure(
          PortErrc::invalid_argument,
          "every federated Product-RAID cell must be a 2^B cell >= 8 nodes");
    }
    const auto nxt = geometry::checked_add_u64(active_sum, nc);
    if (!nxt || *nxt > total_storage_nodes) {
      return Result<FederationScalePlanV22>::failure(
          PortErrc::invalid_argument,
          "sum of federated cell node counts exceeds total_storage_nodes");
    }
    active_sum = *nxt;
    min_f = std::min(min_f, g.metrics().f_any);
    sizes.push_back(nc);
  }

  FederationScalePlanV22 plan{};
  plan.total_requested_nodes = total_storage_nodes;
  plan.active_federated_nodes = active_sum;
  plan.spare_nodes = total_storage_nodes - active_sum;
  plan.cell_node_sizes = std::move(sizes);
  plan.is_strict_power_of_two_fleet =
      (plan.spare_nodes == 0ULL) &&
      geometry::is_power_of_two_u64(total_storage_nodes) &&
      std::all_of(plan.cell_node_sizes.begin(), plan.cell_node_sizes.end(),
                  [&](std::uint32_t sz) {
                    return sz == plan.cell_node_sizes.front();
                  });
  plan.cross_cell_failure_durability =
      claim_cross_cell_failure_durability && has_separate_cross_cell_dr;
  plan.min_intra_cell_cold_f_any = min_f;
  plan.cold_roster_page_hops =
      platform::ports::w6::compute_cold_roster_page_hops(cell_geometries.size());
  plan.warm_roster_page_hops = 2U;
  return Result<FederationScalePlanV22>::success(std::move(plan));
}

// --- SmallRaftAuthorityGroupV22 ---

SmallRaftAuthorityGroupV22::SmallRaftAuthorityGroupV22(
    AuthorityGroupKind kind, AuthorityScope scope,
    std::uint64_t authority_epoch, std::span<const VoterSignerConfig> voters,
    std::uint64_t initial_committed_features)
    : kind_(kind),
      scope_(scope),
      authority_epoch_(authority_epoch),
      committed_features_(initial_committed_features),
      voters_(voters.begin(), voters.end()) {
  std::sort(voters_.begin(), voters_.end(),
            [](const VoterSignerConfig& a, const VoterSignerConfig& b) {
              return a.node_id < b.node_id;
            });
  platform::crypto::Blake3Hasher h;
  h.update("HFS-VOTER-CFG-v2.2");
  h.update(scope_.authority_scope_id);
  for (const auto& v : voters_) {
    const auto kp = platform::crypto::ed25519_from_seed(v.ed25519_seed).value();
    voter_cfg_.voters.push_back(
        {v.node_id, v.key_epoch, kp.public_key, v.is_witness});
    h.update_le64(v.node_id);
    h.update_le64(v.key_epoch);
    h.update(kp.public_key);
  }
  voter_cfg_.config_digest = h.finalize();
}

const format::ResolvedVoterConfig&
SmallRaftAuthorityGroupV22::resolved_voter_config() const {
  return voter_cfg_;
}

std::uint64_t SmallRaftAuthorityGroupV22::committed_features() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return committed_features_;
}

std::uint64_t SmallRaftAuthorityGroupV22::authority_epoch() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return authority_epoch_;
}

void SmallRaftAuthorityGroupV22::bump_authority_epoch(std::uint64_t new_epoch) {
  std::lock_guard<std::mutex> lock(mu_);
  if (new_epoch > authority_epoch_) authority_epoch_ = new_epoch;
}

std::uint16_t SmallRaftAuthorityGroupV22::configured_voter_count(
    const AuthorityScope& scope) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) return 0U;
  return static_cast<std::uint16_t>(voters_.size());
}

Result<CertifiedRootTxnCommitResult>
SmallRaftAuthorityGroupV22::propose_certified_root_txn(
    const AuthorityScope& scope, const CertifiedRootTxnEntryV22& entry) {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_ ||
      !platform::ports::w6::is_admissible_small_raft_voters(
          static_cast<std::uint16_t>(voters_.size()))) {
    return Result<CertifiedRootTxnCommitResult>::failure(
        PortErrc::unavailable,
        "invalid authority scope or unsupported Raft voter group size");
  }
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(Wave6HfscOpcode::certified_root_txn),
      format::w6::kFullV22Mask, committed_features_);
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Result<CertifiedRootTxnCommitResult>::failure(
        PortErrc::unsupported_feature,
        "0x0100 certified_root_txn not admitted under committed features");
  }
  if (entry.header.authority_scope != scope_.authority_scope_id ||
      entry.header.authority_epoch != authority_epoch_) {
    return Result<CertifiedRootTxnCommitResult>::failure(
        PortErrc::stale_epoch,
        "CertifiedRootTxnEntryV22 authority_scope or authority_epoch mismatch");
  }
  const auto req_dig = format::w6::compute_certified_root_txn_request_digest_v22(
      entry.header, entry.bundle);
  if (!req_dig) {
    return Result<CertifiedRootTxnCommitResult>::failure(
        PortErrc::corrupt_data, "invalid CertifiedRootTxnEntryV22 digest");
  }

  const auto ikey = std::make_tuple(
      entry.header.authority_scope, entry.bundle.session_incarnation,
      entry.bundle.principal_id, entry.header.client_uuid,
      entry.header.request_sequence);
  const auto dit = txn_dedup_.find(ikey);
  if (dit != txn_dedup_.end()) {
    if (dit->second.request_digest != req_dig.value()) {
      return Result<CertifiedRootTxnCommitResult>::failure(
          PortErrc::replay_detected,
          "conflicting payload on duplicate TxnIdempotencyKeyV22");
    }
    return Result<CertifiedRootTxnCommitResult>::success(dit->second);
  }

  ++commit_index_;
  CertifiedRootTxnCommitResult out{};
  out.committed_index = commit_index_;
  out.term = current_term_;
  out.request_digest = req_dig.value();
  for (const auto& u : entry.bundle.updates) {
    out.ref_generations.push_back(u.expected_ref_gen + 1ULL);
    out.commit_ids.push_back(u.new_commit.value_or(Digest256{}));
  }
  txn_dedup_.emplace(ikey, out);
  return Result<CertifiedRootTxnCommitResult>::success(std::move(out));
}

Result<std::uint64_t>
SmallRaftAuthorityGroupV22::propose_feature_activation_cas(
    const AuthorityScope& scope, const Wave6FeatureActivationCasV22& cas) {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) {
    return Result<std::uint64_t>::failure(PortErrc::permission_denied,
                                          "scope mismatch on activation CAS");
  }
  const auto next_res = format::w6::evaluate_feature_activation_cas_v22(
      cas, committed_features_, activation_epoch_, format::w6::kFullV22Mask);
  if (!next_res) {
    return Result<std::uint64_t>::failure(
        PortErrc::invalid_argument, "0x0083 feature activation CAS rejected");
  }
  ++commit_index_;
  committed_features_ = next_res.value();
  activation_epoch_ = cas.activation_epoch;
  return Result<std::uint64_t>::success(committed_features_);
}

Result<RaftProposeResult> SmallRaftAuthorityGroupV22::propose_cell_move_commit(
    const AuthorityScope& directory_scope,
    const ProductTransitionPlanV22& plan,
    const DestinationReadyCertV22& destination_ready) {
  std::lock_guard<std::mutex> lock(mu_);
  if (kind_ != AuthorityGroupKind::federation_directory ||
      directory_scope != scope_) {
    return Result<RaftProposeResult>::failure(
        PortErrc::permission_denied,
        "0x0323 cell_move_commit MUST execute on Federation Directory Authority");
  }
  if (!platform::ports::w6::is_admissible_small_raft_voters(
          static_cast<std::uint16_t>(voters_.size()))) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unavailable, "unsupported voter count on directory authority");
  }

  const W6TransitionDispatchContext tctx{
      static_cast<std::uint8_t>(plan.operation), plan.source_cell_uuid,
      plan.target_cell_uuid};
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(Wave6HfscOpcode::cell_move_commit),
      format::w6::kFullV22Mask, committed_features_, tctx);
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unsupported_feature,
        "0x0323 cell_move_commit rejected by sparse opcode / {9,10,11} feature check");
  }

  if (plan.operation != HfptOperation::cell_move ||
      plan.source_cell_uuid == plan.target_cell_uuid) {
    return Result<RaftProposeResult>::failure(
        PortErrc::invalid_argument,
        "0x0323 requires HfptOperation::cell_move across distinct cells");
  }
  const auto plan_dig = format::w6::compute_hfpt_plan_digest(plan);
  if (!plan_dig || destination_ready.plan_digest != plan_dig.value() ||
      destination_ready.target_cell_uuid != plan.target_cell_uuid ||
      destination_ready.target_layout_epoch != plan.target_layout_epoch ||
      destination_ready.fenced_seq_s1 != plan.fenced_seq_S1 ||
      destination_ready.target_manifest_root != plan.target_manifest_root ||
      destination_ready.quorum_cert.purpose_tag !=
          QuorumPurposeTag::hfpt_cutover ||
      destination_ready.quorum_cert.cell_uuid != plan.target_cell_uuid) {
    return Result<RaftProposeResult>::failure(
        PortErrc::permission_denied,
        "DestinationReadyCertV22 does not match HFPT CELL_MOVE plan");
  }
  const Digest256 exp_target =
      compute_destination_ready_target_digest(destination_ready);
  if (destination_ready.quorum_cert.target_digest != exp_target ||
      format::validate_quorum_cert_v21_structure(
          destination_ready.quorum_cert, committed_features_)
              .code != FormatErrc::none) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unauthenticated,
        "DestinationReadyCertV22 failed structural/target QuorumCertV21 check");
  }

  ++commit_index_;
  const auto encoded_plan =
      format::w6::encode_hfpt_v22(plan, format::w6::kFullV22Mask,
                                  committed_features_);
  if (!encoded_plan) {
    return Result<RaftProposeResult>::failure(
        PortErrc::corrupt_data, "HFPT v2.2 encoding failed on cell_move_commit");
  }
  return Result<RaftProposeResult>::success(
      {commit_index_, current_term_, encoded_plan.value()});
}

Result<QuorumCertV21> SmallRaftAuthorityGroupV22::certify_purpose_barrier(
    const AuthorityScope& scope, QuorumPurposeTag purpose_tag,
    const Digest256& target_digest) {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_ || format::detail::all_zero(target_digest) ||
      !platform::ports::w6::is_admissible_small_raft_voters(
          static_cast<std::uint16_t>(voters_.size()))) {
    return Result<QuorumCertV21>::failure(
        PortErrc::invalid_argument, "invalid scope/voters for QuorumCertV21");
  }
  const auto quorum_min =
      static_cast<std::uint16_t>((voters_.size() / 2U) + 1U);
  QuorumCertV21 qc{};
  qc.cert_kind = QuorumCertKind::cft_single;
  qc.purpose_tag = purpose_tag;
  qc.old_quorum_min = quorum_min;
  qc.new_quorum_min = 0U;
  qc.cluster_uuid = scope_.cluster_uuid;
  qc.cell_uuid = scope_.cell_uuid;
  qc.authority_scope_id = scope_.authority_scope_id;
  qc.authority_epoch = authority_epoch_;
  qc.raft_term = current_term_;
  qc.committed_index = commit_index_;
  qc.config_epoch = config_epoch_;
  qc.old_config_digest = voter_cfg_.config_digest;
  qc.target_digest = target_digest;

  for (std::size_t i = 0U; i != quorum_min; ++i) {
    const auto entry = format::sign_quorum_cert_entry(
        qc, voters_[i].node_id, voters_[i].key_epoch, format::kQuorumRoleOld,
        voters_[i].ed25519_seed);
    if (!entry) {
      return Result<QuorumCertV21>::failure(PortErrc::corrupt_data,
                                            "failed to sign QuorumCertV21");
    }
    qc.signers.push_back(entry.value());
  }
  if (format::verify_quorum_cert_v21(qc, target_digest, voter_cfg_,
                                     std::nullopt, committed_features_)
          .code != FormatErrc::none) {
    return Result<QuorumCertV21>::failure(
        PortErrc::corrupt_data, "self-verification of QuorumCertV21 failed");
  }
  return Result<QuorumCertV21>::success(std::move(qc));
}

Status SmallRaftAuthorityGroupV22::verify_cross_cell_gc_barrier(
    const CrossCellGcVectorWatermark& watermark, std::uint64_t) const {
  if (watermark.directory_epoch == 0ULL ||
      format::detail::all_zero(watermark.source_cell_uuid) ||
      format::detail::all_zero(watermark.target_cell_uuid) ||
      watermark.source_cell_uuid == watermark.target_cell_uuid ||
      watermark.source_watermark_seq == 0ULL ||
      watermark.target_watermark_seq == 0ULL) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid CrossCellGcVectorWatermark");
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (scope_.cell_uuid == watermark.source_cell_uuid &&
      commit_index_ < watermark.source_watermark_seq) {
    return Status::failure(PortErrc::stale_epoch,
                           "source cell authority below vector watermark");
  }
  if (scope_.cell_uuid == watermark.target_cell_uuid &&
      commit_index_ < watermark.target_watermark_seq) {
    return Status::failure(PortErrc::stale_epoch,
                           "target cell authority below vector watermark");
  }
  return Status::success();
}

Status SmallRaftAuthorityGroupV22::verify_read_barrier(
    const AuthorityScope& scope, std::uint64_t) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) {
    return Status::failure(PortErrc::permission_denied, "scope mismatch");
  }
  return Status::success();
}

Status SmallRaftAuthorityGroupV22::verify_quorum_proof(
    const QuorumProof& proof, std::uint64_t now_boottime_ns) const {
  return platform::ports::validate_quorum_proof(proof, now_boottime_ns);
}

bool SmallRaftAuthorityGroupV22::is_leader(
    const AuthorityScope& scope) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return scope == scope_;
}

Result<RaftProposeResult> SmallRaftAuthorityGroupV22::propose(
    const RaftProposeRequest& request) {
  std::lock_guard<std::mutex> lock(mu_);
  if (request.scope != scope_) {
    return Result<RaftProposeResult>::failure(
        PortErrc::permission_denied,
        "proposal AuthorityScope mismatch (foreign Raft group!)");
  }
  if (!platform::ports::w6::is_admissible_small_raft_voters(
          static_cast<std::uint16_t>(voters_.size()))) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unavailable,
        "SmallRaftAuthorityGroupV22 requires 3 or 5 Raft voters");
  }
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      request.opcode, format::w6::kFullV22Mask, committed_features_);
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unsupported_feature,
        "opcode rejected by sparse Wave-6 dispatch table");
  }
  if ((request.required_features & ~committed_features_) != 0ULL) {
    return Result<RaftProposeResult>::failure(
        PortErrc::unsupported_feature,
        "proposal requires uncommitted Wave-6 feature bits");
  }
  ++commit_index_;
  return Result<RaftProposeResult>::success(
      {commit_index_, current_term_, request.body});
}

Result<RaftProgressSnapshot> SmallRaftAuthorityGroupV22::current_progress(
    const AuthorityScope& scope) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) {
    return Result<RaftProgressSnapshot>::failure(PortErrc::not_found,
                                                 "unknown AuthorityScope");
  }
  const std::uint64_t leader = voters_.empty() ? 0ULL : voters_.front().node_id;
  return Result<RaftProgressSnapshot>::success(
      {scope_, RaftRole::leader, current_term_, commit_index_, commit_index_,
       leader, true});
}

RaftLogIndex SmallRaftAuthorityGroupV22::last_applied_index(
    const AuthorityScope& scope) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return (scope == scope_) ? commit_index_ : 0ULL;
}

Result<RaftLogIndex> SmallRaftAuthorityGroupV22::submit_trust_command(
    const AuthorityScope& scope, std::span<const Byte>) {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) {
    return Result<RaftLogIndex>::failure(PortErrc::permission_denied,
                                         "scope mismatch");
  }
  ++commit_index_;
  return Result<RaftLogIndex>::success(commit_index_);
}

Result<RaftLogIndex> SmallRaftAuthorityGroupV22::submit_joint_config(
    const AuthorityScope& scope, std::span<const Byte>) {
  std::lock_guard<std::mutex> lock(mu_);
  if (scope != scope_) {
    return Result<RaftLogIndex>::failure(PortErrc::permission_denied,
                                         "scope mismatch");
  }
  ++config_epoch_;
  ++commit_index_;
  return Result<RaftLogIndex>::success(commit_index_);
}

Result<QuorumCertV21> SmallRaftAuthorityGroupV22::certify_quorum_cert(
    const AuthorityScope& scope, const QuorumCertV21& template_cert) {
  return certify_purpose_barrier(scope, template_cert.purpose_tag,
                                 template_cert.target_digest);
}

// --- MultiCellFederationCoordinatorV22 ---

MultiCellFederationCoordinatorV22::MultiCellFederationCoordinatorV22(
    SmallRaftAuthorityGroupV22& directory_authority)
    : directory_authority_(directory_authority) {}

std::uint64_t MultiCellFederationCoordinatorV22::directory_epoch()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return directory_epoch_;
}

Digest256
MultiCellFederationCoordinatorV22::committed_federation_roster_root()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return roster_root_;
}

Status MultiCellFederationCoordinatorV22::commit_federation_roster_root(
    const Digest256& new_roster_root) {
  if (format::detail::all_zero(new_roster_root)) {
    return Status::failure(PortErrc::invalid_argument,
                           "federation roster root cannot be all-zero");
  }
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(Wave6HfscOpcode::federation_roster_commit),
      format::w6::kFullV22Mask, directory_authority_.committed_features());
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Status::failure(PortErrc::unsupported_feature,
                           "0x0320 federation_roster_commit not admitted");
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (directory_authority_.authority_group_kind() !=
      AuthorityGroupKind::federation_directory) {
    return Status::failure(
        PortErrc::permission_denied,
        "coordinator requires AuthorityGroupKind::federation_directory");
  }
  roster_root_ = new_roster_root;
  ++directory_epoch_;
  directory_authority_.bump_authority_epoch(directory_epoch_);
  return Status::success();
}

Status MultiCellFederationCoordinatorV22::register_cell(
    const FederatedCellDescriptorV22& cell,
    SmallRaftAuthorityGroupV22* cell_authority) {
  if (format::detail::all_zero(cell.cell_uuid) ||
      cell.geometry.total_positions() < 8U ||
      !geometry::is_power_of_two_u64(cell.geometry.total_positions()) ||
      !platform::ports::w6::is_admissible_small_raft_voters(
          cell.raft_voter_count) ||
      cell_authority == nullptr ||
      cell_authority->authority_group_kind() !=
          AuthorityGroupKind::cell_placement ||
      cell_authority->configured_voter_count(cell.placement_authority_scope) !=
          cell.raft_voter_count) {
    return Status::failure(
        PortErrc::invalid_argument,
        "invalid FederatedCellDescriptorV22 or per-cell 3/5-voter authority");
  }

  // Propose 0x0321 cell_register_or_update check against directory features.
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(Wave6HfscOpcode::cell_register_or_update),
      format::w6::kFullV22Mask, directory_authority_.committed_features());
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Status::failure(PortErrc::unsupported_feature,
                           "0x0321 cell_register_or_update not admitted");
  }

  std::lock_guard<std::mutex> lock(mu_);
  cells_[cell.cell_uuid] = cell;
  cell_authorities_[cell.cell_uuid] = cell_authority;
  return Status::success();
}

Result<NamespaceRangeOwnershipV22>
MultiCellFederationCoordinatorV22::assign_disjoint_namespace_range(
    const std::string& start_key, const std::string& end_key,
    const Uuid& owner_cell_uuid, const Digest256& namespace_scope_id) {
  if (start_key.empty() || start_key >= end_key ||
      format::detail::all_zero(namespace_scope_id)) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::invalid_argument, "invalid [start_key, end_key) range");
  }
  const auto op_v = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(Wave6HfscOpcode::namespace_range_assign_owner),
      format::w6::kFullV22Mask, directory_authority_.committed_features());
  if (op_v.status != W6OpcodeStatus::admitted) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::unsupported_feature,
        "0x0322 namespace_range_assign_owner not admitted");
  }

  std::lock_guard<std::mutex> lock(mu_);
  if (cells_.find(owner_cell_uuid) == cells_.end()) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::not_found, "owner_cell_uuid not registered in federation");
  }
  // Strict single-canonical-owner fencing: reject ANY overlapping range!
  for (const auto& r : owned_ranges_) {
    if (ranges_overlap(start_key, end_key, r.start_key, r.end_key)) {
      return Result<NamespaceRangeOwnershipV22>::failure(
          PortErrc::already_exists,
          "dual-owner namespace range violation: overlapping [start_key, end_key)");
    }
  }

  ++directory_epoch_;
  directory_authority_.bump_authority_epoch(directory_epoch_);
  NamespaceRangeOwnershipV22 entry{start_key,          end_key,
                                   owner_cell_uuid,    namespace_scope_id,
                                   directory_epoch_,   directory_epoch_};
  owned_ranges_.push_back(entry);
  std::sort(owned_ranges_.begin(), owned_ranges_.end(),
            [](const NamespaceRangeOwnershipV22& a,
               const NamespaceRangeOwnershipV22& b) {
              return a.start_key < b.start_key;
            });
  return Result<NamespaceRangeOwnershipV22>::success(std::move(entry));
}

Result<NamespaceRangeOwnershipV22>
MultiCellFederationCoordinatorV22::resolve_fenced_range_owner(
    const std::string& object_key,
    std::optional<std::uint64_t> expected_directory_epoch) const {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& r : owned_ranges_) {
    if (object_key >= r.start_key && object_key < r.end_key) {
      if (expected_directory_epoch.has_value() &&
          *expected_directory_epoch != r.directory_epoch) {
        return Result<NamespaceRangeOwnershipV22>::failure(
            PortErrc::stale_epoch,
            "stale directory_epoch fenced by canonical range owner table");
      }
      return Result<NamespaceRangeOwnershipV22>::success(r);
    }
  }
  return Result<NamespaceRangeOwnershipV22>::failure(
      PortErrc::not_found, "no canonical owner assigned for object_key");
}

Result<NamespaceRangeOwnershipV22>
MultiCellFederationCoordinatorV22::commit_cell_move_ownership_transfer(
    const std::string& start_key, const std::string& end_key,
    const ProductTransitionPlanV22& plan,
    const DestinationReadyCertV22& destination_ready,
    std::uint64_t required_source_drain_seq) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto src_it = cells_.find(plan.source_cell_uuid);
  const auto dst_it = cells_.find(plan.target_cell_uuid);
  if (src_it == cells_.end() || dst_it == cells_.end()) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::not_found, "source or target cell_uuid not registered");
  }

  auto rit = std::find_if(owned_ranges_.begin(), owned_ranges_.end(),
                          [&](const NamespaceRangeOwnershipV22& r) {
                            return r.start_key == start_key &&
                                   r.end_key == end_key;
                          });
  if (rit == owned_ranges_.end() ||
      rit->owner_cell_uuid != plan.source_cell_uuid) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::permission_denied,
        "source_cell_uuid is not the canonical live owner of [start_key, end_key)");
  }
  if (plan.directory_epoch != rit->directory_epoch) {
    return Result<NamespaceRangeOwnershipV22>::failure(
        PortErrc::stale_epoch,
        "HFPT CELL_MOVE directory_epoch stale against live range ownership");
  }

  const AuthorityScope dir_scope{plan.cluster_uuid, Uuid{},
                                 plan.authority_scope_id};
  const auto prop = directory_authority_.propose_cell_move_commit(
      dir_scope, plan, destination_ready);
  if (!prop) {
    return Result<NamespaceRangeOwnershipV22>::failure(prop.error());
  }

  ++directory_epoch_;
  directory_authority_.bump_authority_epoch(directory_epoch_);
  rit->owner_cell_uuid = plan.target_cell_uuid;
  rit->directory_epoch = directory_epoch_;
  rit->assigned_at_directory_seq = prop.value().committed_index;

  // Install Cross-Cell Vector-Watermark GC Barrier (V22-GRILL-R2-22): source
  // physical layouts CANNOT retire until BOTH cells pass their independent
  // sequence watermarks!
  pending_move_gc_barriers_[{start_key, end_key}] =
      PendingCrossCellGcObligationV22{
          start_key,
          end_key,
          directory_epoch_,
          plan.source_cell_uuid,
          std::max<std::uint64_t>(1ULL, required_source_drain_seq),
          plan.target_cell_uuid,
          std::max<std::uint64_t>(1ULL, destination_ready.fenced_seq_s1)};
  return Result<NamespaceRangeOwnershipV22>::success(*rit);
}

Status MultiCellFederationCoordinatorV22::verify_ownership_scoped_gc_barrier(
    const std::string& object_key, const Uuid& claiming_cell_uuid,
    const AuthorityScope& supplied_sequence_scope,
    std::uint64_t claiming_directory_epoch, std::uint64_t local_frozen_seq,
    std::uint64_t local_tombstone_seq) const {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& r : owned_ranges_) {
    if (object_key >= r.start_key && object_key < r.end_key) {
      if (r.owner_cell_uuid != claiming_cell_uuid ||
          r.directory_epoch != claiming_directory_epoch) {
        return Status::failure(
            PortErrc::stale_epoch,
            "GC barrier rejected: claiming cell/epoch is not canonical owner");
      }
      if (pending_move_gc_barriers_.find({r.start_key, r.end_key}) !=
          pending_move_gc_barriers_.end()) {
        return Status::failure(
            PortErrc::permission_denied,
            "pending CELL_MOVE requires CrossCellGcVectorWatermark before GC");
      }

      const auto cit = cells_.find(claiming_cell_uuid);
      const auto ait = cell_authorities_.find(claiming_cell_uuid);
      if (cit == cells_.end() || ait == cell_authorities_.end()) {
        return Status::failure(PortErrc::not_found,
                               "cell authority not registered");
      }
      // V22-GRILL-R2-22: NEVER compare Raft log indices across independent
      // authority groups! supplied_sequence_scope MUST match claiming_cell's
      // own placement authority scope!
      if (supplied_sequence_scope != cit->second.placement_authority_scope) {
        return Status::failure(
            PortErrc::permission_denied,
            "V22-GRILL-R2-22 violation: cross-group Raft index comparison forbidden");
      }
      const std::uint64_t local_applied =
          ait->second->last_applied_index(supplied_sequence_scope);
      if (local_frozen_seq == 0ULL || local_tombstone_seq <= local_frozen_seq ||
          local_tombstone_seq > local_applied) {
        return Status::failure(
            PortErrc::stale_epoch,
            "local cell GC fence/tombstone sequence invalid or uncommitted");
      }
      return Status::success();
    }
  }
  return Status::failure(PortErrc::not_found,
                         "object_key not covered by any owned namespace range");
}

Status MultiCellFederationCoordinatorV22::satisfy_cross_cell_gc_vector_barrier(
    const std::string& start_key, const std::string& end_key,
    const CrossCellGcVectorWatermark& watermark) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto bit = pending_move_gc_barriers_.find({start_key, end_key});
  if (bit == pending_move_gc_barriers_.end()) {
    return Status::failure(PortErrc::not_found,
                           "no pending cross-cell GC obligation for range");
  }
  const auto& ob = bit->second;
  if (watermark.directory_epoch < ob.move_directory_epoch ||
      watermark.source_cell_uuid != ob.source_cell_uuid ||
      watermark.target_cell_uuid != ob.target_cell_uuid ||
      watermark.source_watermark_seq < ob.required_source_drain_seq ||
      watermark.target_watermark_seq < ob.required_target_ready_seq) {
    return Status::failure(
        PortErrc::stale_epoch,
        "CrossCellGcVectorWatermark below required (directory, source, target) vector");
  }

  const auto src_auth = cell_authorities_.find(ob.source_cell_uuid);
  const auto dst_auth = cell_authorities_.find(ob.target_cell_uuid);
  if (src_auth == cell_authorities_.end() ||
      dst_auth == cell_authorities_.end()) {
    return Status::failure(PortErrc::not_found, "missing cell authority");
  }
  // Verify each watermark component strictly against its OWN cell authority!
  if (const auto st =
          src_auth->second->verify_cross_cell_gc_barrier(watermark, 0ULL);
      !st.ok()) {
    return st;
  }
  if (const auto st =
          dst_auth->second->verify_cross_cell_gc_barrier(watermark, 0ULL);
      !st.ok()) {
    return st;
  }

  pending_move_gc_barriers_.erase(bit);
  return Status::success();
}

}  // namespace harnessfs::raid::federation
