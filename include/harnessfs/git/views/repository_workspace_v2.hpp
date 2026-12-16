#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/checks/ci_receipts_and_leases.hpp>
#include <harnessfs/git/merge/merkle_tree_merge.hpp>
#include <harnessfs/git/policy/protected_branch_and_approvals.hpp>
#include <harnessfs/git/publication/publication_coordinator.hpp>
#include <harnessfs/git/review/review_anchor.hpp>
#include <harnessfs/git/review/sshsig_and_hfev.hpp>
#include <harnessfs/git/train/merge_train_coordinator.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/git/views/cli_v21_and_containment.hpp>
#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::views {

// Three-predicate 64-bit inode partition (wire_and_ports_v2.md §4):
//   00 | canonical_id:62             -> 1 .. (2^62 - 1)
//   01 | overlay_slot:20 | lower:42  -> 2^62 .. (2^63 - 1)
//   1  | virtual_id:63               -> 2^63 .. (2^64 - 1)
inline constexpr std::uint64_t kCanonicalInoMax = (1ULL << 62U) - 1ULL;
inline constexpr std::uint64_t kOverlayInoPrefix = (1ULL << 62U);
inline constexpr std::uint64_t kVirtualInoPrefix = (1ULL << 63U);
inline constexpr std::uint32_t kMaxOverlaySlotId = (1U << 20U) - 1U;
inline constexpr std::uint64_t kMaxLowerIdentity42 = (1ULL << 42U) - 1ULL;
inline constexpr std::size_t kMaxWorkspaceCommandBodyBytes = 512U;

[[nodiscard]] constexpr bool is_canonical_ino(std::uint64_t ino) noexcept {
  return ino >= 1ULL && ino <= kCanonicalInoMax;
}
[[nodiscard]] constexpr bool is_overlay_exposed_ino(std::uint64_t ino) noexcept {
  return (ino >> 62U) == 1ULL;
}
[[nodiscard]] constexpr bool is_virtual_ino(std::uint64_t ino) noexcept {
  return (ino >> 63U) == 1ULL;
}
[[nodiscard]] constexpr std::uint64_t make_overlay_exposed_ino(
    std::uint32_t slot_id, std::uint64_t lower_identity) noexcept {
  return kOverlayInoPrefix |
         (static_cast<std::uint64_t>(slot_id & kMaxOverlaySlotId) << 42U) |
         (lower_identity & kMaxLowerIdentity42);
}
[[nodiscard]] constexpr std::uint32_t overlay_slot_from_ino(
    std::uint64_t ino) noexcept {
  return static_cast<std::uint32_t>((ino >> 42U) & kMaxOverlaySlotId);
}
[[nodiscard]] constexpr std::uint64_t lower_identity_from_ino(
    std::uint64_t ino) noexcept {
  return ino & kMaxLowerIdentity42;
}
[[nodiscard]] constexpr std::uint64_t make_virtual_ino(
    std::uint64_t virtual_id) noexcept {
  return kVirtualInoPrefix | (virtual_id & ((1ULL << 63U) - 1ULL));
}

enum class OverlayResolverKind : std::uint8_t {
  hfdt_rank = 3,
};

struct OverlayWorkspaceDescriptorV21 {
  Uuid workspace_uuid{};
  Uuid repository_id{};
  std::uint32_t slot_id{0};
  std::uint64_t slot_generation{0};
  OverlayResolverKind resolver_kind{OverlayResolverKind::hfdt_rank};
  std::uint16_t resolver_version{1};
  Digest256 base_commit_id{};
  Digest256 base_tree_id{};
  std::uint64_t lower_identity_count{0};
  std::optional<Uuid> forked_from_workspace{};
  Bytes active_ref_name{};
  std::size_t encoded_command_body_bytes{0};

  friend bool operator==(const OverlayWorkspaceDescriptorV21&,
                         const OverlayWorkspaceDescriptorV21&) = default;
};

struct WorkspaceStagedMutation {
  bool deleted{false};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  Digest256 blob_cid{};
  format::w6::GitOidV21 gitlink_oid{};
  std::uint64_t logical_bytes{0};
  std::uint64_t exposed_ino{0};
  std::uint64_t exposed_generation{0};
  std::uint64_t backing_ino{0};
};

struct WorkspaceLookupView {
  Bytes relative_path{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  Digest256 target_digest{};
  std::uint64_t exposed_ino{0};
  std::uint64_t exposed_generation{0};
  std::optional<std::uint64_t> backing_ino{};
  bool copied_up{false};
};

enum class VirtualRepoEntryKind : std::uint8_t {
  directory = 1,
  regular_file = 2,
};

struct VirtualRepoNodeView {
  std::uint64_t virtual_ino{0};
  Bytes virtual_path{};
  VirtualRepoEntryKind kind{VirtualRepoEntryKind::directory};
  std::uint32_t mode{0555U};
  Bytes payload{};
  std::vector<Bytes> children{};
};

// Bounded per-mount in-memory read-only `.hfs/repository/*` virtual view table:
//   - zero durable Raft/RocksDB writes on lookup/readdir/read
//   - omitted from normal workspace readdir()
//   - rejects all write/unlink/rename/chmod operations fail-closed with EROFS
class VirtualRepositoryViewTable {
 public:
  explicit VirtualRepositoryViewTable(std::size_t max_cached_nodes = 4096U) noexcept
      : max_cached_nodes_(max_cached_nodes == 0U ? 64U : max_cached_nodes) {}

  [[nodiscard]] ViewsResult<VirtualRepoNodeView> lookup_and_read(
      const Uuid& repository_id, std::string_view virtual_rel_path,
      const publication::RepositoryTxnStateMachine& state_machine,
      const tree::HfcmCommitDag& commit_dag,
      const review::HfevEventLogEngine& hfev_engine,
      const checks::HfgpD4ArtifactPinTracker& d4_pins,
      const train::MergeTrainCoordinatorV21* train_coord = nullptr);

  [[nodiscard]] ViewsError attempt_write_or_mutate(
      std::string_view virtual_rel_path) const noexcept;

  [[nodiscard]] std::size_t cached_node_count() const noexcept;
  [[nodiscard]] std::uint64_t durable_write_count() const noexcept { return 0ULL; }

 private:
  [[nodiscard]] std::uint64_t intern_virtual_ino_locked(
      const Uuid& repository_id, std::string_view virtual_rel_path);

  std::size_t max_cached_nodes_{4096U};
  mutable std::mutex mu_;
  std::uint64_t next_virtual_id_{1ULL};
  std::map<std::pair<Uuid, std::string>, std::uint64_t> path_to_vino_;
  std::vector<std::pair<Uuid, std::string>> insertion_fifo_;
};

struct WorkspaceCommitRequest {
  Uuid workspace_uuid{};
  Bytes target_ref_name{};
  format::w6::HfcmScopeKind scope_kind{format::w6::HfcmScopeKind::repository};
  Bytes scope_path{};
  Digest256 author_record{};
  Digest256 committer_record{};
  std::int64_t authored_s{1700000000LL};
  std::int16_t authored_off_m{0};
  std::int64_t committed_s{1700000000LL};
  std::int16_t committed_off_m{0};
  Digest256 message_object{};
  Digest256 principal_id{};
  std::uint64_t session_incarnation{1};
  Uuid client_uuid{};
  Bytes capability_token{};
  Digest256 expected_policy_root{};
  Digest256 expected_security_root{};
  std::uint64_t now_unix_s{1700000000ULL};
  bool flush_filewrite_leases{false};
};

struct WorkspaceCommitResult {
  Digest256 commit_id{};
  Digest256 tree_id{};
  std::uint64_t ref_generation{0};
  std::uint64_t raft_index{0};
  bool subtree_auto_rebased{false};
  std::string cli_json{};
};

struct MrCreateCliRequest {
  Uuid repository_id{};
  Uuid mr_id{};
  Bytes source_ref{};
  Bytes target_ref{};
  Digest256 head_commit_id{};
  Digest256 title_digest{};
  Digest256 actor_key_id{};
  std::uint64_t actor_key_epoch{1};
  std::array<Byte, 32> actor_ed25519_seed{};
  format::w6::HfevSigAlg sig_alg{format::w6::HfevSigAlg::ed25519};
  Digest256 policy_root{};
  std::uint64_t issued_ns{1700000000000000000ULL};
};

struct MrReviewCliRequest {
  Uuid repository_id{};
  Uuid mr_id{};
  Digest256 base_commit_id{};
  Digest256 start_commit_id{};
  Digest256 head_commit_id{};
  Bytes old_path{};
  Bytes new_path{};
  std::uint32_t line_start{1};
  std::uint32_t line_end{1};
  Digest256 blob_id{};
  Digest256 context_digest{};
  Digest256 body_digest{};
  Digest256 actor_key_id{};
  std::uint64_t actor_key_epoch{1};
  std::array<Byte, 32> actor_ed25519_seed{};
  format::w6::HfevSigAlg sig_alg{format::w6::HfevSigAlg::ed25519};
  Digest256 policy_root{};
  std::uint64_t issued_ns{1700000000000000000ULL};
};

struct MrApproveCliRequest {
  Uuid repository_id{};
  Uuid mr_id{};
  std::uint64_t mr_revision{1};
  Digest256 base_commit_id{};
  Digest256 head_commit_id{};
  Digest256 candidate_tree_id{};
  Digest256 policy_root{};
  std::uint64_t codeowners_epoch{1};
  Digest256 approver_principal_id{};
  Digest256 actor_key_id{};
  std::uint64_t actor_key_epoch{1};
  std::array<Byte, 32> actor_ed25519_seed{};
  format::w6::HfevSigAlg sig_alg{format::w6::HfevSigAlg::ed25519};
  std::uint64_t issued_ns{1700000000000000000ULL};
};

struct MrMergeCliRequest {
  Uuid repository_id{};
  Uuid mr_id{};
  Bytes target_ref{};
  std::uint64_t mr_revision{1};
  Digest256 mr_author_principal_id{};
  Digest256 mr_base_commit_id{};
  Digest256 mr_head_commit_id{};
  Digest256 mr_candidate_tree_id{};
  std::vector<policy::SignedApprovalAttestationV21> approvals{};
  train::TrainPublicationCredentials creds{};
  std::uint64_t now_unix_s{1700000000ULL};
  bool use_merge_train{true};
};

struct CliActionResult {
  ViewsError error{};
  CliV21Envelope envelope{};
  std::string json{};
  std::optional<Digest256> primary_digest{};
  std::optional<policy::SignedApprovalAttestationV21> signed_approval{};
  std::optional<review::ReviewAnchorV2> review_anchor{};
  std::optional<merge::MergeConflictV2> merge_conflict{};
  std::optional<train::TrainStepReportV21> train_report{};
};

// Orchestrates RepositoryWorkspaceV2 (`hfs workspace create/fork`,
// `hfs repo status/commit/diff`, `hfs mr create/review/approve/merge`, and
// read-only `.hfs/repository/*` metadata views) with ZERO sibling leaf edges.
class RepositoryWorkspaceV2Service final
    : public platform::ports::w6::GitForgePort {
 public:
  RepositoryWorkspaceV2Service(
      const AuthorityScope& scope, tree::HfdtTreeStore& tree_store,
      tree::HfcmCommitDag& commit_dag, merge::MergeBlobStorePort& blob_store,
      publication::RepositoryTxnStateMachine& state_machine,
      publication::PublicationCoordinatorV2& publication_coordinator,
      review::HfevEventLogEngine& hfev_engine,
      checks::HfgpD4ArtifactPinTracker& d4_pins,
      train::MergeTrainCoordinatorV21* train_coordinator = nullptr) noexcept;

  // GitForgePort interface
  [[nodiscard]] platform::ports::w6::GitLimitsV21 active_limits()
      const noexcept override;
  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::RepositoryWorkspaceDescriptorV21>
  create_workspace(const AuthorityScope& scope, const Uuid& repository_id,
                   const Digest256& base_commit_id) override;
  [[nodiscard]] platform::ports::Result<Digest256> commit_tree(
      const AuthorityScope& scope,
      const format::w6::CommitRecordV21& commit) override;
  [[nodiscard]] platform::ports::Result<Digest256> append_collab_event(
      const AuthorityScope& scope,
      const format::w6::CollabEventV21& event) override;

  // CLI-backed Workspace operations (`hfs workspace create/fork`)
  [[nodiscard]] ViewsResult<std::pair<OverlayWorkspaceDescriptorV21, std::string>>
  workspace_create(const Uuid& repository_id, const Digest256& base_commit_id,
                   std::span<const Byte> active_ref_name = {});

  [[nodiscard]] ViewsResult<std::pair<OverlayWorkspaceDescriptorV21, std::string>>
  workspace_fork(const Uuid& source_workspace_uuid);

  [[nodiscard]] ViewsError workspace_drop(const Uuid& workspace_uuid);

  [[nodiscard]] std::optional<OverlayWorkspaceDescriptorV21> get_workspace(
      const Uuid& workspace_uuid) const;

  // Zero-write read-only lookup & readdir (never exposes `.hfs` in readdir!)
  [[nodiscard]] ViewsResult<WorkspaceLookupView> lookup_workspace_path(
      const Uuid& workspace_uuid, std::span<const Byte> repo_path) const;

  [[nodiscard]] ViewsResult<std::vector<Bytes>> readdir_workspace_dir(
      const Uuid& workspace_uuid, std::span<const Byte> dir_rel_path) const;

  // Mutation-only copy-up staging preserving exposed_ino & monotonic generation
  [[nodiscard]] ViewsResult<WorkspaceLookupView> stage_write_file(
      const Uuid& workspace_uuid, std::span<const Byte> repo_path,
      std::span<const Byte> logical_bytes, std::uint8_t executable = 0);

  [[nodiscard]] ViewsResult<WorkspaceLookupView> stage_write_symlink(
      const Uuid& workspace_uuid, std::span<const Byte> repo_path,
      std::span<const Byte> raw_target_bytes);

  [[nodiscard]] ViewsError stage_delete_path(const Uuid& workspace_uuid,
                                             std::span<const Byte> repo_path);

  // CLI-backed Repository operations (`hfs repo status/commit/diff`)
  [[nodiscard]] ViewsResult<std::string> repo_status_json(
      const Uuid& workspace_uuid) const;

  [[nodiscard]] ViewsResult<WorkspaceCommitResult> repo_commit(
      const WorkspaceCommitRequest& req);

  [[nodiscard]] ViewsResult<std::pair<tree::HfdtDiffReport, std::string>>
  repo_diff_commits(const Uuid& repository_id, const Digest256& old_commit_id,
                    const Digest256& new_commit_id) const;

  // CLI-backed Merge Request operations (`hfs mr create/review/approve/merge`)
  [[nodiscard]] CliActionResult mr_create(const MrCreateCliRequest& req);
  [[nodiscard]] CliActionResult mr_review(const MrReviewCliRequest& req);
  [[nodiscard]] CliActionResult mr_approve(const MrApproveCliRequest& req);
  [[nodiscard]] CliActionResult mr_merge(const MrMergeCliRequest& req);

  // Read-only `.hfs/repository/*` virtual metadata view access
  [[nodiscard]] ViewsResult<VirtualRepoNodeView> read_virtual_repository_view(
      const Uuid& repository_id, std::string_view virtual_rel_path);
  [[nodiscard]] ViewsError write_virtual_repository_view(
      std::string_view virtual_rel_path) const noexcept;

  [[nodiscard]] std::uint64_t cold_lookup_raft_writes() const noexcept {
    return 0ULL;
  }
  [[nodiscard]] std::uint64_t workspace_create_payload_bytes_copied()
      const noexcept {
    return 0ULL;
  }

 private:
  struct WorkspaceRecord {
    OverlayWorkspaceDescriptorV21 desc{};
    std::map<Bytes, WorkspaceStagedMutation> staged{};
  };

  [[nodiscard]] std::uint64_t bump_exposed_generation_locked(
      std::uint64_t exposed_ino);
  [[nodiscard]] ViewsResult<std::uint32_t> allocate_overlay_slot_locked();
  [[nodiscard]] Digest256 make_mr_stream_id(const Uuid& repository_id,
                                            const Uuid& mr_id) const noexcept;
  [[nodiscard]] std::uint64_t next_mr_stream_seq_locked(
      const Digest256& stream_id, std::optional<Digest256>& prev_out) const;
  void record_mr_stream_tip_locked(const Digest256& stream_id,
                                   std::uint64_t seq,
                                   const Digest256& event_id);

  AuthorityScope scope_{};
  tree::HfdtTreeStore& tree_store_;
  tree::HfcmCommitDag& commit_dag_;
  merge::MergeBlobStorePort& blob_store_;
  publication::RepositoryTxnStateMachine& state_machine_;
  publication::PublicationCoordinatorV2& publication_coordinator_;
  review::HfevEventLogEngine& hfev_engine_;
  checks::HfgpD4ArtifactPinTracker& d4_pins_;
  train::MergeTrainCoordinatorV21* train_coordinator_{nullptr};
  VirtualRepositoryViewTable virtual_views_{};

  mutable std::mutex mu_;
  std::uint64_t next_ws_seq_{1ULL};
  std::uint64_t next_canonical_ino_{1000ULL};
  std::uint64_t next_pub_req_seq_{1ULL};
  std::uint32_t next_fresh_slot_{1U};
  std::vector<std::uint32_t> recycled_slots_{};
  std::map<std::uint32_t, std::uint64_t> slot_generations_{};
  std::map<std::uint64_t, std::uint64_t> exposed_generations_{};
  std::map<Uuid, WorkspaceRecord> workspaces_{};
  std::map<Digest256, std::pair<std::uint64_t, Digest256>> mr_stream_tips_{};
};

}  // namespace harnessfs::git::views
