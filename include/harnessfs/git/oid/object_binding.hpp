#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/oid/sha1dc.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace harnessfs::git::oid {

using Digest256 = platform::crypto::Digest256;

enum class GitObjectKind : std::uint8_t {
  blob = 1, tree = 2, commit = 3, tag = 4,
};

[[nodiscard]] constexpr std::string_view git_object_kind_name(GitObjectKind kind) noexcept {
  switch (kind) {
    case GitObjectKind::blob:
      return "blob";
    case GitObjectKind::tree:
      return "tree";
    case GitObjectKind::commit:
      return "commit";
    case GitObjectKind::tag:
      return "tag";
  }
  return "unknown";
}

enum class GitOidErrc : std::uint8_t {
  none = 0, invalid_argument = 1, format_error = 2, crypto_error = 3,
  sha1_collision_detected = 4, cas_oid_payload_collision = 5,
  missing_object_binding = 6, empty_directory_rejected = 7,
  unmapped_gitlink_projection = 8, invalid_gitmodules = 9, malformed_git_envelope = 10,
};

struct GitOidError {
  GitOidErrc code{GitOidErrc::none};
  Sha1DcDetectionInfo collision_info{};
  format::FormatError format_error{};

  friend constexpr bool operator==(const GitOidError&, const GitOidError&) = default;
};

template <class T>
class OidResult {
 public:
  static OidResult success(T value) {
    OidResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static OidResult failure(GitOidErrc code, Sha1DcDetectionInfo coll = {}, format::FormatError ferr = {}) {
    OidResult r;
    r.error_ = {code, coll, ferr};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const GitOidError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  GitOidError error_{};
};

[[nodiscard]] OidResult<format::w6::GitOidV21> parse_git_oid_hex(std::string_view hex) noexcept;
[[nodiscard]] std::string format_git_oid_hex(const format::w6::GitOidV21& oid) noexcept;
[[nodiscard]] format::w6::GitOidV21 make_sha1_git_oid(const Sha1Digest& sha1) noexcept;
[[nodiscard]] format::w6::GitOidV21 make_sha256_git_oid(const Digest256& sha256) noexcept;

struct GitObjectBindingV2 {
  GitObjectKind object_kind{GitObjectKind::blob};
  Digest256 native_id{};
  Digest256 exact_payload_digest{};
  std::uint64_t logical_bytes{0};
  Sha1Digest sha1_oid{};
  Digest256 sha256_oid{};
  std::optional<Digest256> hfmb_manifest_root{};
  std::uint64_t object_generation{1};
  std::uint64_t disclosed_git_warming_bytes{0};
  bool reused_aligned_blake3_subtree{false};

  [[nodiscard]] format::w6::GitOidV21 oid_for(format::w6::GitOidAlg alg) const noexcept {
    return alg == format::w6::GitOidAlg::sha1 ? make_sha1_git_oid(sha1_oid)
                                              : make_sha256_git_oid(sha256_oid);
  }

  friend bool operator==(const GitObjectBindingV2&, const GitObjectBindingV2&) = default;
};

class DualHashBlobStreamer {
 public:
  static OidResult<DualHashBlobStreamer> create(std::uint64_t expected_logical_bytes,
      std::optional<Digest256> preverified_aligned_blob_cid = std::nullopt,
      std::optional<Digest256> hfmb_manifest_root = std::nullopt, std::uint64_t object_generation = 1) noexcept;

  [[nodiscard]] GitOidError append_bytes(std::span<const Byte> chunk) noexcept;
  [[nodiscard]] GitOidError append_zeros(std::uint64_t zero_length) noexcept;

  [[nodiscard]] std::uint64_t expected_logical_bytes() const noexcept {
    return expected_logical_bytes_;
  }
  [[nodiscard]] std::uint64_t consumed_logical_bytes() const noexcept {
    return consumed_logical_bytes_;
  }

  [[nodiscard]] OidResult<GitObjectBindingV2> finalize() noexcept;

 private:
  DualHashBlobStreamer() = default;

  std::uint64_t expected_logical_bytes_{0};
  std::uint64_t consumed_logical_bytes_{0};
  std::optional<Digest256> preverified_blob_cid_{};
  std::optional<Digest256> hfmb_manifest_root_{};
  std::uint64_t object_generation_{1};
  std::optional<tree::BlobCidStreamHasher> blake3_streamer_{};
  Sha1DcHasher git_wire_sha1_{};
  Sha1DcHasher payload_aligned_sha1_{};
  platform::crypto::Sha256Hasher git_wire_sha256_{};
};

[[nodiscard]] OidResult<GitObjectBindingV2> stream_dual_hash_blob_extents(std::uint64_t logical_bytes,
    std::span<const tree::LogicalExtentSlice> extents,
    const tree::AlignedBlake3SubtreeState* aligned_subtree = nullptr,
    std::optional<Digest256> hfmb_manifest_root = std::nullopt, std::uint64_t object_generation = 1);

class GitObjectBindingTable {
 public:
  GitObjectBindingTable() = default;

  [[nodiscard]] std::size_t size() const noexcept;

  [[nodiscard]] OidResult<GitObjectBindingV2> register_binding(const GitObjectBindingV2& binding);

  [[nodiscard]] OidResult<GitObjectBindingV2> stream_and_bind_blob(std::uint64_t logical_bytes,
      std::span<const tree::LogicalExtentSlice> extents,
      const tree::AlignedBlake3SubtreeState* aligned_subtree = nullptr,
      std::optional<Digest256> hfmb_manifest_root = std::nullopt, std::uint64_t object_generation = 1);

  [[nodiscard]] std::optional<GitObjectBindingV2> find_by_native(
      GitObjectKind kind, const Digest256& native_id) const;
  [[nodiscard]] std::optional<GitObjectBindingV2> find_by_sha1(const Sha1Digest& sha1_oid) const;
  [[nodiscard]] std::optional<GitObjectBindingV2> find_by_sha256(const Digest256& sha256_oid) const;
  [[nodiscard]] std::optional<GitObjectBindingV2> find_by_git_oid(const format::w6::GitOidV21& oid) const;

 private:
  struct NativeKey {
    GitObjectKind kind{GitObjectKind::blob};
    Digest256 id{};
    friend bool operator==(const NativeKey&, const NativeKey&) = default;
  };
  struct NativeKeyHash {
    [[nodiscard]] std::size_t operator()(const NativeKey& k) const noexcept;
  };
  struct Sha1Hash {
    [[nodiscard]] std::size_t operator()(const Sha1Digest& d) const noexcept;
  };

  mutable std::mutex mu_;
  std::unordered_map<NativeKey, GitObjectBindingV2, NativeKeyHash> by_native_;
  std::unordered_map<Sha1Digest, GitObjectBindingV2, Sha1Hash> by_sha1_;
  std::unordered_map<Digest256, GitObjectBindingV2, tree::Digest256Hash>
      by_sha256_;
};

enum class OidWarmingStatus : std::uint8_t {
  cold = 0, queued = 1, warmed = 2, failed_collision = 3,
};

struct LazyWarmBatchReport {
  std::size_t blobs_warmed{0};
  std::size_t blobs_failed{0};
  std::uint64_t logical_bytes_processed{0};
  std::size_t remaining_queue_depth{0};
};

class LazyOidWarmer {
 public:
  using ExtentProvider = std::function<OidResult<Bytes>()>;

  explicit LazyOidWarmer(GitObjectBindingTable& table) noexcept
      : table_(table) {}

  void enqueue_cold_blob(const Digest256& blob_cid, std::uint64_t logical_bytes,
                         std::optional<Digest256> hfmb_manifest_root,
                         std::uint64_t object_generation, ExtentProvider provider);

  [[nodiscard]] OidWarmingStatus status(const Digest256& blob_cid) const;
  [[nodiscard]] std::size_t queued_count() const noexcept;
  [[nodiscard]] std::uint64_t total_disclosed_warming_bytes() const noexcept;

  [[nodiscard]] LazyWarmBatchReport warm_next_batch(std::size_t max_items, std::uint64_t max_bytes_budget);

  [[nodiscard]] OidResult<GitObjectBindingV2> ensure_warmed(const Digest256& blob_cid);

 private:
  struct QueuedBlobJob {
    Digest256 blob_cid{};
    std::uint64_t logical_bytes{0};
    std::optional<Digest256> hfmb_manifest_root{};
    std::uint64_t object_generation{1};
    ExtentProvider provider{};
  };

  [[nodiscard]] OidResult<GitObjectBindingV2> execute_job(const QueuedBlobJob& job);

  GitObjectBindingTable& table_;
  mutable std::mutex mu_;
  std::deque<QueuedBlobJob> queue_;
  std::unordered_map<Digest256, OidWarmingStatus, tree::Digest256Hash> states_;
  std::unordered_map<Digest256, GitOidError, tree::Digest256Hash> failures_;
  std::uint64_t total_disclosed_warming_bytes_{0};
};

}  // namespace harnessfs::git::oid
