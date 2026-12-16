#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::git::tree {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = platform::crypto::Digest256;

inline constexpr std::uint64_t kAlignedSubtreeBlockBytes = 4096ULL;

enum class LogicalExtentKind : std::uint8_t {
  data = 1, explicit_zero = 2,
};

struct LogicalExtentSlice {
  std::uint64_t logical_offset{0};
  std::uint64_t logical_length{0};
  LogicalExtentKind kind{LogicalExtentKind::data};
  std::span<const Byte> bytes{};
};

struct BlobBindingV21 {
  std::uint64_t logical_bytes{0};
  Digest256 verified_content_digest{};
  Digest256 hfmb_manifest_root{};
  std::uint64_t object_generation{0};

  friend constexpr bool operator==(const BlobBindingV21&, const BlobBindingV21&) = default;
};

enum class BlobCidEvalMode : std::uint8_t {
  full_logical_rehash = 1, noop_identical_block = 2, incremental_prefix_resume = 3,
};

struct AlignedPrefixCheckpoint {
  std::uint64_t logical_offset{0};
  platform::crypto::Blake3Hasher hasher_state{};
};

struct AlignedBlake3SubtreeState {
  std::uint64_t logical_bytes{0};
  std::uint64_t block_bytes{kAlignedSubtreeBlockBytes};
  std::uint64_t checkpoint_stride_bytes{65536ULL};
  std::vector<Digest256> aligned_block_digests{};
  Digest256 subtree_merkle_root{};
  std::vector<AlignedPrefixCheckpoint> prefix_checkpoints{};
  Digest256 blob_cid{};
};

struct BlobCidEvaluationReport {
  Digest256 blob_cid{};
  std::uint64_t logical_bytes{0};
  std::uint64_t hashed_bytes{0};
  std::uint64_t zero_expanded_bytes{0};
  BlobCidEvalMode mode{BlobCidEvalMode::full_logical_rehash};
};

class BlobCidStreamHasher {
 public:
  explicit BlobCidStreamHasher(std::uint64_t expected_logical_bytes) noexcept;

  [[nodiscard]] format::FormatError append_bytes(std::span<const Byte> chunk) noexcept;
  [[nodiscard]] format::FormatError append_zeros(std::uint64_t zero_length) noexcept;

  [[nodiscard]] std::uint64_t expected_logical_bytes() const noexcept {
    return expected_logical_bytes_;
  }
  [[nodiscard]] std::uint64_t consumed_logical_bytes() const noexcept {
    return consumed_logical_bytes_;
  }
  [[nodiscard]] std::uint64_t zero_expanded_bytes() const noexcept {
    return zero_expanded_bytes_;
  }

  [[nodiscard]] format::Result<Digest256> finalize() const noexcept;

 private:
  std::uint64_t expected_logical_bytes_{0};
  std::uint64_t consumed_logical_bytes_{0};
  std::uint64_t zero_expanded_bytes_{0};
  platform::crypto::Blake3Hasher hasher_{};
};

[[nodiscard]] format::FormatError validate_logical_extent_layout(std::uint64_t logical_bytes,
    std::span<const LogicalExtentSlice> extents) noexcept;

[[nodiscard]] format::Result<BlobCidEvaluationReport>
compute_blob_cid_from_extents(std::uint64_t logical_bytes, std::span<const LogicalExtentSlice> extents) noexcept;

using ManifestBlockResolver = std::function<format::Result<format::ManifestBlockV2>(const Digest256& block_id)>;
using ExtentPayloadReader = std::function<format::Result<Bytes>(const format::ManifestExtentV2& extent)>;

[[nodiscard]] format::Result<BlobCidEvaluationReport>
compute_blob_cid_from_manifest(const format::ManifestBlockV2& root_block, const ManifestBlockResolver& resolve_block,
                               const ExtentPayloadReader& read_extent);

[[nodiscard]] format::Result<BlobBindingV21> make_verified_blob_binding(
    std::uint64_t logical_bytes, std::span<const LogicalExtentSlice> extents,
    const Digest256& hfmb_manifest_root, std::uint64_t object_generation) noexcept;

[[nodiscard]] format::Result<AlignedBlake3SubtreeState>
build_aligned_blake3_subtree_state(std::uint64_t logical_bytes, std::span<const LogicalExtentSlice> extents,
    std::uint64_t block_bytes = kAlignedSubtreeBlockBytes, std::uint64_t checkpoint_stride_bytes = 65536ULL);

[[nodiscard]] format::Result<BlobCidEvaluationReport>
update_aligned_blake3_subtree_edit(AlignedBlake3SubtreeState& state, std::uint64_t edit_offset,
    std::span<const Byte> replacement_bytes, std::span<const LogicalExtentSlice> post_edit_extents);

}  // namespace harnessfs::git::tree
