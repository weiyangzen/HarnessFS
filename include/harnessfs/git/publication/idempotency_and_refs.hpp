#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace harnessfs::git::publication {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;
using CertifiedRootTxnCommitResult =
    platform::ports::w6::CertifiedRootTxnCommitResult;
using TxnIdempotencyRecordV22 = platform::ports::w6::TxnIdempotencyRecordV22;

inline constexpr std::uint8_t kCfVersionRefsId = 4U;
inline constexpr Byte kRefKeyPrefix0x40 = 0x40U;
inline constexpr Byte kCommitIdxPrefix0x41 = 0x41U;
inline constexpr Byte kIdempotencyPrefix0x42 = 0x42U;
inline constexpr std::uint16_t kGcSlotRepositoryRefsD3 = 3U;

enum class PublicationErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  format_invalid = 2,
  batch_limit_exceeded = 3,
  unauthenticated = 4,
  permission_denied = 5,
  lease_recall_failed = 6,
  storage_staging_failed = 7,
  closure_incomplete = 8,
  tombstoned_object_referenced = 9,
  stale_authority_epoch = 10,
  policy_root_mismatch = 11,
  security_root_mismatch = 12,
  cas_conflict = 13,
  ref_prefix_conflict = 14,
  protected_path_policy_changed = 15,
  idempotency_payload_mismatch = 16,
  raft_propose_failed = 17,
};

struct PublicationError {
  PublicationErrc code{PublicationErrc::none};
  format::FormatError format_error{};
  platform::ports::PortError port_error{};
  std::string detail{};

  friend bool operator==(const PublicationError&,
                         const PublicationError&) = default;
};

template <class T>
class PubResult {
 public:
  static PubResult success(T value) {
    PubResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static PubResult failure(PublicationErrc code, std::string detail = {},
                           format::FormatError ferr = {},
                           platform::ports::PortError perr = {}) {
    PubResult r;
    r.error_ = {code, ferr, std::move(perr), std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const PublicationError& error() const noexcept {
    return error_;
  }

 private:
  std::optional<T> value_;
  PublicationError error_{};
};

struct LiveRefRecordV21 {
  Bytes ref_name{};
  Digest256 commit_id{};
  std::uint64_t ref_generation{0};
  Digest256 policy_root{};

  friend bool operator==(const LiveRefRecordV21&,
                         const LiveRefRecordV21&) = default;
};

struct SubtreeApplyWitnessV22 {
  Bytes ref_name{};
  Digest256 expected_current_commit{};
  Digest256 expected_current_tree_root{};
  Bytes scope_path{};
  Digest256 expected_base_subtree{};
  Digest256 new_subtree_root{};
  Digest256 rebased_tree_root{};
  Digest256 rebased_commit_id{};
  Digest256 scope_policy_digest{};

  friend bool operator==(const SubtreeApplyWitnessV22&,
                         const SubtreeApplyWitnessV22&) = default;
};

[[nodiscard]] PubResult<Bytes> encode_committed_txn_result(
    const CertifiedRootTxnCommitResult& res);
[[nodiscard]] PubResult<CertifiedRootTxnCommitResult>
decode_committed_txn_result(std::span<const Byte> bytes);

[[nodiscard]] Bytes make_cf_ref_key_0x40(const Uuid& repository_id,
                                         std::span<const Byte> ref_name);
[[nodiscard]] Bytes make_cf_commit_key_0x41(const Uuid& repository_id,
                                            const Digest256& commit_id);
[[nodiscard]] Bytes make_cf_idempotency_key_0x42(
    const format::w6::TxnIdempotencyKeyV22& key);

[[nodiscard]] PubResult<Bytes> encode_subtree_witness_value(
    const SubtreeApplyWitnessV22& witness);
[[nodiscard]] PubResult<SubtreeApplyWitnessV22> decode_subtree_witness_value(
    std::span<const Byte> bytes);

[[nodiscard]] bool has_ref_hierarchy_prefix_conflict(
    const std::map<Bytes, LiveRefRecordV21>& live_refs);

// Deterministic zero-IO Raft state machine backing Wave6MetadataStateMachinePort
// for CertifiedRootTxnV2 (opcode 0x0100) across leader and lagging followers.
class RepositoryTxnStateMachine
    : public platform::ports::w6::Wave6MetadataStateMachinePort {
 public:
  RepositoryTxnStateMachine(const AuthorityScope& initial_scope,
                            const Digest256& initial_policy_root,
                            const Digest256& initial_security_root);

  void set_authority_epoch(std::uint64_t epoch) noexcept;
  void set_policy_and_security_roots(const Digest256& policy_root,
                                     const Digest256& security_root) noexcept;
  void set_idempotency_retention_floor(std::uint64_t floor_index) noexcept;
  void mark_object_tombstoned(const Digest256& object_id);
  void bind_commit_tree_for_witness(const Digest256& commit_id,
                                    const Digest256& tree_root,
                                    const Digest256& scope_policy_digest);

  [[nodiscard]] std::optional<LiveRefRecordV21> get_ref(
      const Uuid& repository_id, std::span<const Byte> ref_name) const;
  [[nodiscard]] std::vector<LiveRefRecordV21> list_refs(
      const Uuid& repository_id) const;
  [[nodiscard]] std::optional<Bytes> get_projected_kv(
      std::uint8_t cf_id, std::span<const Byte> key) const;
  [[nodiscard]] std::size_t dirty_root_d3_count() const noexcept;
  [[nodiscard]] Digest256 compute_state_digest() const;

  [[nodiscard]] PubResult<Bytes> export_install_snapshot() const;
  [[nodiscard]] PublicationError import_install_snapshot(
      std::span<const Byte> snapshot_bytes);

  [[nodiscard]] PubResult<CertifiedRootTxnCommitResult>
  apply_raft_0x0100_command(const AuthorityScope& scope,
                            platform::ports::RaftLogIndex raft_index,
                            platform::ports::RaftTerm term,
                            const format::RaftCommandV2& cmd);

  // Wave6MetadataStateMachinePort & MetadataStateMachinePort implementation
  [[nodiscard]] platform::ports::Result<TxnIdempotencyRecordV22>
  lookup_txn_idempotency_step0(
      const format::w6::TxnIdempotencyKeyV22& key) const override;

  [[nodiscard]] platform::ports::Result<platform::ports::MetadataApplyResult>
  apply_certified_root_txn(
      const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
      platform::ports::RaftTerm term,
      const format::w6::CertifiedRootTxnEntryV22& entry) override;

  [[nodiscard]] platform::ports::Result<platform::ports::MetadataApplyResult>
  apply_committed(
      const platform::ports::MetadataApplyRequest& request) override;

  [[nodiscard]] platform::ports::Status record_typed_dirty_root(
      std::uint16_t slot_index_0_to_5, const Digest256& root_digest,
      std::uint64_t raft_seq) override;

  // Unused non-git port methods return unsupported_feature / not_found cleanly
  [[nodiscard]] platform::ports::Result<Digest256> get_inode_manifest(
      platform::ports::InodeId) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::ManifestBlockLookup>
  read_manifest_block(const Digest256&, std::uint64_t) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  list_live_extents(platform::ports::InodeId) const override;
  [[nodiscard]] platform::ports::Result<bool> is_object_referenced(
      const Digest256&, std::uint64_t) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  diff_manifest_roots(const Digest256&, const Digest256&) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup(
      platform::ports::InodeId, std::string_view) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeMetadataView>
  getattr(platform::ports::InodeId) const override;
  [[nodiscard]] platform::ports::Status record_dirty_root(
      const platform::ports::DirtyRootEntry&) override;
  [[nodiscard]] platform::ports::Result<bool> check_tombstone_safe(
      const Digest256&, std::uint64_t, std::uint64_t) const override;
  [[nodiscard]] platform::ports::Status register_locator_epoch(
      std::uint64_t) override;
  [[nodiscard]] platform::ports::Status register_product_geometry(
      const AuthorityScope&,
      const format::w6::ProductRaidGeometryV22&) override;
  [[nodiscard]] platform::ports::Status register_product_locator_root(
      const AuthorityScope&,
      const platform::ports::w6::ProductLocatorCommitRootV22&) override;
  [[nodiscard]] platform::ports::Result<Digest256> advance_transition_plan_cas(
      const AuthorityScope&, const std::optional<Digest256>&,
      const format::w6::ProductTransitionPlanV22&) override;
  [[nodiscard]] platform::ports::Result<std::uint64_t>
  resolve_hfdt_occurrence_rank(const Digest256&,
                               std::string_view) const override;

 private:
  struct IdemStoredValue {
    platform::ports::RaftLogIndex committed_index{};
    Digest256 request_digest{};
    CertifiedRootTxnCommitResult result{};
    Bytes encoded_result{};
  };

  struct CommitWitnessMeta {
    Digest256 tree_root{};
    Digest256 scope_policy_digest{};
  };

  [[nodiscard]] PubResult<CertifiedRootTxnCommitResult> apply_entry_locked(
      const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
      platform::ports::RaftTerm term,
      const format::w6::CertifiedRootTxnEntryV22& entry);

  [[nodiscard]] Digest256 compute_state_digest_locked() const;

  mutable std::mutex mu_;
  AuthorityScope scope_{};
  Digest256 policy_root_{};
  Digest256 security_root_{};
  platform::ports::RaftLogIndex last_applied_index_{0};
  std::uint64_t idempotency_retention_floor_{0};

  // Per-repository sorted live ref maps + cross-incarnation monotonic ref_gen
  std::map<Uuid, std::map<Bytes, LiveRefRecordV21>> repo_refs_;
  std::map<Uuid, std::map<Bytes, std::uint64_t>> max_historical_ref_gen_;

  // Materialized 9-CF KV table (0..8 -> sorted key -> value)
  std::array<std::map<Bytes, Bytes>, 9> cf_kv_;

  // 5-key idempotency map (keyed by canonical 0x42 binary key)
  std::map<Bytes, IdemStoredValue> idempotency_;

  // Tombstoned objects & pre-bound commit tree metadata for zero-IO witnesses
  std::unordered_set<Digest256, tree::Digest256Hash> tombstoned_objects_;
  std::unordered_map<Digest256, CommitWitnessMeta, tree::Digest256Hash>
      commit_witness_meta_;
  std::vector<std::pair<std::uint64_t, Digest256>> dirty_roots_d3_;
};

}  // namespace harnessfs::git::publication
