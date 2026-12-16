#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::git::publication {

class FileWriteLeaseRecallPort {
 public:
  virtual ~FileWriteLeaseRecallPort() = default;
  [[nodiscard]] virtual platform::ports::Status recall_repository_write_leases(
      const Uuid& repository_id, std::span<const Byte> scope_path) = 0;
};

struct StagedBlobObject {
  Digest256 blob_cid{};
  std::uint64_t object_generation{1};
  Bytes raw_shard_payload{};
  platform::ports::StorageShardTarget shard_target{};
};

struct SubtreeAutoRebaseSpec {
  Bytes target_ref_name{};
  std::uint64_t expected_ref_gen{1};
  format::w6::CommitRecordV21 proposed_subtree_commit{};
  Digest256 base_commit_id{};
  Digest256 current_head_commit_id{};
  Digest256 current_head_tree_root{};
  Digest256 base_scope_policy_digest{};
  Digest256 current_scope_policy_digest{};
};

struct PublicationRequestV2 {
  Uuid repository_id{};
  AuthorityScope authority_scope{};
  Digest256 principal_id{};
  std::uint64_t session_incarnation{0};
  Uuid client_uuid{};
  std::uint64_t request_sequence{0};
  Bytes capability_token{};
  std::uint64_t now_unix_s{0};
  bool flush_filewrite_leases{false};

  Digest256 expected_policy_root{};
  Digest256 expected_security_root{};

  std::vector<StagedBlobObject> blobs_to_stage{};
  std::vector<format::w6::HfdtNodeV21> hfdt_nodes_to_stage{};
  std::vector<format::w6::CommitRecordV21> commits_to_stage{};

  std::vector<format::w6::RefUpdateV2> ref_updates{};
  std::optional<SubtreeAutoRebaseSpec> subtree_auto_rebase{};

  std::vector<format::w6::ApplyKvDeltaV22> extra_kv_deltas{};
  Bytes pin_delta_bytes{};
  Bytes quota_delta_bytes{};
  std::uint32_t txn_flags{0};
};

enum class PublicationFaultStage : std::uint8_t {
  none = 0,
  abort_after_step3_staging = 1,
  abort_before_step7_raft_propose = 2,
};

struct PublicationOutcomeV2 {
  CertifiedRootTxnCommitResult commit_result{};
  bool served_from_step0_idempotency{false};
  std::size_t sealed_receipt_count{0};
  std::size_t embedded_apply_bundle_bytes{0};
  std::size_t framed_raft_command_bytes{0};
  std::optional<tree::SubtreeRebaseOutcome> subtree_rebase{};
};

class PublicationCoordinatorV2 {
 public:
  PublicationCoordinatorV2(
      platform::ports::CapabilityAuthPort& auth_port,
      platform::ports::StorageTargetPort& storage_port,
      platform::ports::w6::Wave6MetadataStateMachinePort& state_machine,
      platform::ports::RaftLogPort& raft_port, tree::HfdtTreeStore& tree_store,
      tree::HfcmCommitDag& commit_dag,
      FileWriteLeaseRecallPort* lease_recall_port = nullptr) noexcept;

  [[nodiscard]] PubResult<PublicationOutcomeV2> publish(
      const PublicationRequestV2& req,
      PublicationFaultStage fault_stage = PublicationFaultStage::none);

  [[nodiscard]] static PubResult<format::RaftCommandV2>
  build_raft_0x0100_command(const Uuid& cluster_uuid, const Uuid& client_uuid,
                            std::uint64_t session_incarnation,
                            std::uint64_t request_sequence,
                            const format::w6::CertifiedRootTxnEntryV22& entry);

 private:
  platform::ports::CapabilityAuthPort& auth_port_;
  platform::ports::StorageTargetPort& storage_port_;
  platform::ports::w6::Wave6MetadataStateMachinePort& state_machine_;
  platform::ports::RaftLogPort& raft_port_;
  tree::HfdtTreeStore& tree_store_;
  tree::HfcmCommitDag& commit_dag_;
  FileWriteLeaseRecallPort* lease_recall_port_{nullptr};
};

}  // namespace harnessfs::git::publication
