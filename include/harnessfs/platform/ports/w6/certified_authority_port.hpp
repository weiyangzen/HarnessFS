#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

#include <cstdint>
#include <vector>

namespace harnessfs::platform::ports::w6 {

enum class AuthorityGroupKind : std::uint8_t { federation_directory = 1, sharded_namespace = 2, cell_placement = 3 };

[[nodiscard]] inline constexpr bool is_admissible_small_raft_voters(std::uint16_t voter_count) noexcept {
  return voter_count == 3U || voter_count == 5U;
}

struct CrossCellGcVectorWatermark {
  std::uint64_t directory_epoch{};
  CellUuid source_cell_uuid{};
  std::uint64_t source_watermark_seq{};
  CellUuid target_cell_uuid{};
  std::uint64_t target_watermark_seq{};
  friend constexpr bool operator==(const CrossCellGcVectorWatermark&, const CrossCellGcVectorWatermark&) = default;
};

struct DestinationReadyCertV22 {
  Digest256 plan_digest{};
  CellUuid target_cell_uuid{};
  std::uint64_t target_layout_epoch{}, fenced_seq_s1{};
  Digest256 target_manifest_root{};
  format::QuorumCertV21 quorum_cert{};
  friend bool operator==(const DestinationReadyCertV22&, const DestinationReadyCertV22&) = default;
};

struct CertifiedRootTxnCommitResult {
  RaftLogIndex committed_index{};
  RaftTerm term{};
  Digest256 request_digest{};
  std::vector<std::uint64_t> ref_generations{};
  std::vector<Digest256> commit_ids{};
  friend bool operator==(const CertifiedRootTxnCommitResult&, const CertifiedRootTxnCommitResult&) = default;
};

// Small 3/5-voter Raft group subinterface for Federation Directory, Sharded Namespace & Cell Placement Authorities.
class CertifiedAuthorityPort : public RaftLogPort {
 public:
  ~CertifiedAuthorityPort() override = default;
  [[nodiscard]] virtual AuthorityGroupKind authority_group_kind() const noexcept = 0;
  [[nodiscard]] virtual std::uint16_t configured_voter_count(const AuthorityScope& scope) const noexcept = 0;
  [[nodiscard]] virtual Result<CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) = 0;
  [[nodiscard]] virtual Result<std::uint64_t> propose_feature_activation_cas(
      const AuthorityScope& scope, const format::w6::Wave6FeatureActivationCasV22& cas) = 0;
  [[nodiscard]] virtual Result<RaftProposeResult> propose_cell_move_commit(
      const AuthorityScope& directory_scope, const format::w6::ProductTransitionPlanV22& plan,
      const DestinationReadyCertV22& destination_ready) = 0;
  [[nodiscard]] virtual Result<format::QuorumCertV21> certify_purpose_barrier(
      const AuthorityScope& scope, format::QuorumPurposeTag purpose_tag, const Digest256& target_digest) = 0;
  [[nodiscard]] virtual Status verify_cross_cell_gc_barrier(
      const CrossCellGcVectorWatermark& watermark, std::uint64_t now_boottime_ns) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
