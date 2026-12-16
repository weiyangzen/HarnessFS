#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/oid/git_projection.hpp>
#include <harnessfs/git/oid/object_binding.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/crypto/types.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace harnessfs::git::pack {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;

enum class GitPackErrc : std::uint8_t {
  none = 0, invalid_argument = 1, security_context_mismatch = 2, unauthorized_object = 3,
  missing_native_object = 4, invalid_filter_spec = 5, visited_commit_cap_exceeded = 6,
  memory_budget_exhausted = 7, scheduler_budget_exhausted = 8, zlib_deflate_failed = 9, sink_write_aborted = 10,
  projection_failed = 11, };

template <class T>
class PackResult {
 public:
  static PackResult success(T value) {
    PackResult r;
    r.value_.emplace(std::move(value));
    return r;
  }
  static PackResult failure(GitPackErrc code) noexcept {
    PackResult r;
    r.error_ = code;
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] GitPackErrc error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  GitPackErrc error_{GitPackErrc::none};
};

// Strict security partition key binding (repository_id, security_context_digest, oid_alg)
// so neither reachability bitmaps nor pack caches can ever leak across principals or repos.
struct SecurityPartitionContext { Uuid repository_id{};
  platform::ports::AuthorityScope authority_scope{};
  Digest256 principal_id{};
  std::uint64_t policy_epoch{1};
  std::vector<std::string> authorized_ref_names{};

  [[nodiscard]] Digest256 compute_security_context_digest() const noexcept;
};

struct SecurityPartitionKey { Uuid repository_id{};
  Digest256 security_context_digest{};
  format::w6::GitOidAlg oid_alg{format::w6::GitOidAlg::sha1};

  friend bool operator==(const SecurityPartitionKey&, const SecurityPartitionKey&) = default;
};

struct SecurityPartitionKeyHash {
  [[nodiscard]] std::size_t operator()(const SecurityPartitionKey& k) const noexcept;
};

[[nodiscard]] SecurityPartitionKey make_security_partition_key(const SecurityPartitionContext& ctx,
    format::w6::GitOidAlg oid_alg = format::w6::GitOidAlg::sha1) noexcept;

enum class PartialCloneFilterKind : std::uint8_t { none = 0, blob_none = 1, blob_limit = 2, tree_depth = 3, };

struct PartialCloneFilterSpec { PartialCloneFilterKind kind{PartialCloneFilterKind::none};
  std::uint64_t blob_limit_bytes{0};
  std::uint32_t max_tree_depth{0};

  [[nodiscard]] static PackResult<PartialCloneFilterSpec> parse(std::string_view text) noexcept;
  [[nodiscard]] std::string to_canonical_string() const;

  friend constexpr bool operator==(const PartialCloneFilterSpec&, const PartialCloneFilterSpec&) = default;
};

struct AuthorizedRefTip { std::string ref_name{};
  format::w6::GitOidV21 target_oid{};
  oid::GitObjectKind target_kind{oid::GitObjectKind::commit};
  std::optional<format::w6::GitOidV21> peeled_oid{};
  std::optional<std::string> symref_target{};
};

// Native zero-duplicate-pack repository backing store view over BlobCID extents,
// HFDT directory tries, HFCM commit DAG, GitObjectBindingTable, and SignedGitEnvelopeStore.
class NativeRepositoryPackSource {
 public:
  NativeRepositoryPackSource() = default;

  void put_blob(const Digest256& blob_cid, Bytes logical_bytes);
  [[nodiscard]] std::optional<Bytes> read_blob(const Digest256& blob_cid) const;
  [[nodiscard]] std::size_t blob_count() const noexcept;

  void put_cached_tree_wire(const format::w6::GitOidV21& tree_oid, Bytes wire_body);
  [[nodiscard]] std::optional<Bytes> find_cached_tree_wire(const format::w6::GitOidV21& tree_oid) const;

  [[nodiscard]] PackResult<Bytes> materialize_git_object_body(const oid::GitObjectBindingV2& binding,
      format::w6::GitOidAlg target_alg, oid::GitEmptyDirExportPolicy empty_dir_policy =
          oid::GitEmptyDirExportPolicy::preserve_sidecar);

  tree::HfdtTreeStore& trees() noexcept { return trees_; }
  const tree::HfdtTreeStore& trees() const noexcept { return trees_; }

  tree::HfcmCommitDag& commits() noexcept { return commits_; }
  const tree::HfcmCommitDag& commits() const noexcept { return commits_; }

  oid::GitObjectBindingTable& bindings() noexcept { return bindings_; }
  const oid::GitObjectBindingTable& bindings() const noexcept { return bindings_; }

  oid::SignedGitEnvelopeStore& envelopes() noexcept { return envelopes_; }
  const oid::SignedGitEnvelopeStore& envelopes() const noexcept { return envelopes_; }

 private:
  mutable std::mutex mu_;
  std::unordered_map<Digest256, Bytes, tree::Digest256Hash> blobs_;
  std::unordered_map<std::string, Bytes> tree_wire_cache_;

  tree::HfdtTreeStore trees_{};
  tree::HfcmCommitDag commits_{};
  oid::GitObjectBindingTable bindings_{};
  oid::SignedGitEnvelopeStore envelopes_{};
};

struct SelectedPackObject { oid::GitObjectKind kind{oid::GitObjectKind::blob};
  format::w6::GitOidV21 git_oid{};
  Digest256 native_id{};
  std::uint64_t logical_bytes{0};
  std::uint32_t commit_generation{0};
  std::uint32_t min_tree_depth{0};
  std::uint32_t path_grouping_hash{0};
};

struct BitmapSelectionRequest { std::vector<format::w6::GitOidV21> wants{};
  std::vector<format::w6::GitOidV21> haves{};
  std::vector<format::w6::GitOidV21> shallow_boundary_commits{};
  PartialCloneFilterSpec filter{};
  std::uint32_t max_visited_commits{262144};
};

struct BitmapSelectionReport { std::vector<SelectedPackObject> objects{};
  std::uint32_t visited_commits{0};
  std::uint32_t bitmap_checkpoints_used{0};
};

class CommitGenerationBitmapSnapshot {
 public:
  static PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>> build(
      const SecurityPartitionKey& partition_key, NativeRepositoryPackSource& source,
      std::span<const AuthorizedRefTip> authorized_tips, std::uint32_t checkpoint_stride = 64U,
      oid::GitEmptyDirExportPolicy empty_dir_policy = oid::GitEmptyDirExportPolicy::preserve_sidecar);

  [[nodiscard]] const SecurityPartitionKey& partition_key() const noexcept {
    return partition_key_;
  }
  [[nodiscard]] std::size_t total_commits() const noexcept { return commit_nodes_.size(); }
  [[nodiscard]] std::size_t total_objects() const noexcept { return objects_.size(); }
  [[nodiscard]] std::size_t checkpoint_bitmap_count() const noexcept {
    return checkpoint_bitmaps_.size();
  }
  [[nodiscard]] std::size_t word_count() const noexcept { return words_per_bitmap_; }

  // Authorizes any OID within the caller's authorized reachable OR valid
  // promisor closure (commits, tags, trees, and blobs reachable from visible refs).
  [[nodiscard]] bool contains_authorized_closure_oid(const format::w6::GitOidV21& oid) const;

  [[nodiscard]] std::optional<oid::GitObjectKind> lookup_authorized_kind(const format::w6::GitOidV21& oid) const;

  [[nodiscard]] std::optional<std::uint32_t> commit_generation(const format::w6::GitOidV21& commit_oid) const;

  [[nodiscard]] PackResult<std::vector<format::w6::GitOidV21>>
  compute_deepen_shallow_boundaries(std::span<const format::w6::GitOidV21> want_tips,
      std::uint32_t deepen_depth, std::optional<std::int64_t> deepen_since_s = std::nullopt,
      std::span<const format::w6::GitOidV21> deepen_not_tips = {}, std::uint32_t max_visited_commits = 262144U,
      std::uint32_t* visited_out = nullptr) const;

  [[nodiscard]] PackResult<BitmapSelectionReport> select_objects(const SecurityPartitionKey& caller_key,
      const BitmapSelectionRequest& request) const;

 private:
  struct IndexedObject { oid::GitObjectKind kind{oid::GitObjectKind::blob};
    format::w6::GitOidV21 git_oid{};
    Digest256 native_id{};
    std::uint64_t logical_bytes{0};
    std::uint32_t commit_generation{0};
    std::uint32_t min_tree_depth{0};
    std::uint32_t path_hash{0};
  };

  struct CommitDagEntry {
    std::size_t object_bit{0};
    std::uint32_t generation{1};
    std::int64_t committed_s{0};
    std::size_t root_tree_obj_bit{0};
    std::vector<std::size_t> parent_commit_indices{};
    std::optional<std::size_t> checkpoint_slot{};
  };

  struct TreeGraphEntry {
    std::vector<std::pair<std::size_t, bool>> children_obj_bits{};  // (bit, is_dir)
  };

  CommitGenerationBitmapSnapshot() = default;

  SecurityPartitionKey partition_key_{};
  std::size_t words_per_bitmap_{0};
  std::vector<IndexedObject> objects_;
  std::unordered_map<std::string, std::size_t> oid_hex_to_bit_;
  std::vector<CommitDagEntry> commit_nodes_;
  std::unordered_map<std::size_t, std::size_t> obj_bit_to_commit_idx_;
  std::unordered_map<std::size_t, TreeGraphEntry> tree_children_;
  std::unordered_map<std::size_t, std::size_t> tag_target_bit_;
  std::vector<std::vector<std::uint64_t>> checkpoint_bitmaps_;
};

class SecurityPartitionedBitmapRegistry {
 public:
  SecurityPartitionedBitmapRegistry() = default;

  void put_snapshot(std::shared_ptr<const CommitGenerationBitmapSnapshot> snapshot);

  [[nodiscard]] std::shared_ptr<const CommitGenerationBitmapSnapshot> find_snapshot(
      const SecurityPartitionKey& partition_key) const;

  void invalidate_repository(const Uuid& repository_id);
  void clear() noexcept;

  [[nodiscard]] std::size_t snapshot_count() const noexcept;
  [[nodiscard]] std::uint64_t lookup_hits() const noexcept;
  [[nodiscard]] std::uint64_t lookup_misses() const noexcept;

 private:
  mutable std::mutex mu_;
  std::unordered_map<SecurityPartitionKey, std::shared_ptr<const CommitGenerationBitmapSnapshot>,
                     SecurityPartitionKeyHash>
      snapshots_;
  mutable std::uint64_t hits_{0};
  mutable std::uint64_t misses_{0};
};

}  // namespace harnessfs::git::pack
