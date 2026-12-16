#pragma once

#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>
#include <harnessfs/raid/codec/gf256_field.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::raid::codec {

inline constexpr std::size_t kCodecSimdAlignment = 64U;
inline constexpr std::uint16_t kMaxAxisWidthV22 = 256U;
inline constexpr std::size_t kMaxAxisDecodeScratchBytes =
    platform::ports::w6::kMaxIsalTableBytes + 4096U;

enum class ProductCodecBackendMode : std::uint8_t {
  simd_or_isal = 0,          // Production: SIMD XOR + ISA-L (or SIMD nibble LUT fallback)
  simd_intrinsics_only = 1,  // Forces first-party NEON/AVX2/SSSE3 SIMD kernels (bypasses libisal)
  portable_nibble_lut = 2,   // Portable C++20 reading exact 32 B ISA-L nibble tables
  portable_scalar = 3,       // Pure scalar GF(2^8) log/exp reference implementation
};

[[nodiscard]] std::string_view to_string(ProductCodecBackendMode mode) noexcept;
[[nodiscard]] bool native_isal_available() noexcept;
[[nodiscard]] std::string_view active_simd_backend_name() noexcept;

// Dynamically sized 64-byte cacheline-aligned byte buffer for SIMD & ISA-L tables.
class AlignedByteBuffer {
 public:
  AlignedByteBuffer() = default;
  explicit AlignedByteBuffer(std::size_t size, Byte fill = 0U) {
    resize(size, fill);
  }
  ~AlignedByteBuffer() { reset(); }

  AlignedByteBuffer(const AlignedByteBuffer& other) {
    if (other.size_ != 0U) {
      resize(other.size_);
      std::memcpy(data_, other.data_, other.size_);
    }
  }
  AlignedByteBuffer& operator=(const AlignedByteBuffer& other) {
    if (this != &other) {
      reset();
      if (other.size_ != 0U) {
        resize(other.size_);
        std::memcpy(data_, other.data_, other.size_);
      }
    }
    return *this;
  }
  AlignedByteBuffer(AlignedByteBuffer&& other) noexcept
      : data_(other.data_), size_(other.size_), alloc_bytes_(other.alloc_bytes_) {
    other.data_ = nullptr;
    other.size_ = 0U;
    other.alloc_bytes_ = 0U;
  }
  AlignedByteBuffer& operator=(AlignedByteBuffer&& other) noexcept {
    if (this != &other) {
      reset();
      data_ = other.data_;
      size_ = other.size_;
      alloc_bytes_ = other.alloc_bytes_;
      other.data_ = nullptr;
      other.size_ = 0U;
      other.alloc_bytes_ = 0U;
    }
    return *this;
  }

  void resize(std::size_t new_size, Byte fill = 0U) {
    reset();
    if (new_size == 0U) {
      return;
    }
    const std::size_t rounded =
        ((new_size + kCodecSimdAlignment - 1U) / kCodecSimdAlignment) *
        kCodecSimdAlignment;
    data_ = static_cast<Byte*>(
        ::operator new(rounded, std::align_val_t{kCodecSimdAlignment}));
    size_ = new_size;
    alloc_bytes_ = rounded;
    std::memset(data_, fill, rounded);
  }

  void reset() noexcept {
    if (data_ != nullptr) {
      ::operator delete(data_, std::align_val_t{kCodecSimdAlignment});
      data_ = nullptr;
      size_ = 0U;
      alloc_bytes_ = 0U;
    }
  }

  [[nodiscard]] Byte* data() noexcept { return data_; }
  [[nodiscard]] const Byte* data() const noexcept { return data_; }
  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }
  [[nodiscard]] std::span<Byte> span() noexcept { return {data_, size_}; }
  [[nodiscard]] std::span<const Byte> span() const noexcept {
    return {data_, size_};
  }
  [[nodiscard]] Bytes to_bytes() const {
    return data_ == nullptr ? Bytes{} : Bytes(data_, data_ + size_);
  }

 private:
  Byte* data_{nullptr};
  std::size_t size_{0U};
  std::size_t alloc_bytes_{0U};
};

// Immutable cached table entry keyed by (field_id=1, k_i, p_i) with uint16_t
// dimensions (never narrowing through legacy uint8_t structs; V22-GRILL-R2-02).
struct CachedAxisTablesV22 {
  std::uint8_t field_id{1U};
  std::uint8_t matrix_id{1U};
  std::uint16_t k_i{0U};
  std::uint16_t p_i{0U};
  AlignedByteBuffer parity_rows{};  // p_i * k_i bytes (P row all 0x01; Q row alpha^j)
  AlignedByteBuffer isal_gftbls{};  // 32 * p_i * k_i bytes (ISA-L nibble-split layout)
  bool initialized_via_native_isal{false};
};

// Bounded pre-allocated decoding scratch workspace for 1D axis fiber recovery
// up to s_i = 256 (uint16_t indices, 64-byte aligned SIMD lookup tables).
struct BoundedAxisDecodeScratchV22 {
  alignas(kCodecSimdAlignment) std::array<Byte, 4U * 32U> inv_nibble_tables{};
  std::array<const Byte*, kMaxAxisWidthV22> helper_ptrs{};
  std::array<std::uint16_t, 2U> erased_positions{};
  Bytes temp_p_rem{};
  Bytes temp_q_rem{};
  std::size_t max_scratch_bytes{2U * 16U * 1024U * 1024U + 4096U};

  [[nodiscard]] bool ensure_shard_scratch(std::size_t shard_bytes,
                                          bool need_q_scratch) {
    const std::size_t needed =
        sizeof(inv_nibble_tables) + shard_bytes * (need_q_scratch ? 2U : 1U);
    if (needed > max_scratch_bytes) {
      return false;
    }
    if (temp_p_rem.size() != shard_bytes) {
      temp_p_rem.assign(shard_bytes, 0U);
    }
    if (need_q_scratch && temp_q_rem.size() != shard_bytes) {
      temp_q_rem.assign(shard_bytes, 0U);
    }
    return true;
  }
};

// Looks up or lazily constructs the canonical cached GF(2^8) tables for
// (field_id == 1, k_i, p_i) in O(1) thread-safely (1 <= k_i <= 255 for p_i=1;
// 2 <= k_i <= 254 for p_i=2).
[[nodiscard]] platform::ports::Result<const CachedAxisTablesV22*>
lookup_cached_axis_tables_v22(std::uint8_t field_id, std::uint16_t k_i,
                              std::uint8_t p_i);

// Builds a validated power-of-two Wave-6 ProductAxisMatrixV22 (s_i = 2^{axis_bits} <= 256).
[[nodiscard]] platform::ports::Result<platform::ports::w6::ProductAxisMatrixV22>
build_dedicated_axis_matrix_v22(std::uint8_t axis_index, std::uint8_t axis_bits,
                                std::uint8_t axis_parity);

// Builds a dedicated uint16_t axis matrix for arbitrary admissible k_i
// (k_i in [1..255] for p_i=1; k_i in [2..254] for p_i=2) for R-02 differential
// verification across every width up to (256, 1) and (256, 2).
[[nodiscard]] platform::ports::Result<const CachedAxisTablesV22*>
validate_and_cache_arbitrary_k_v22(std::uint16_t k_i, std::uint8_t p_i);

// Encodes one 1D fiber of `k_i` data shards (`shard_bytes` each) into `p_i`
// parity shards (`P` and optional `Q`).
[[nodiscard]] platform::ports::Status encode_axis_fiber_v22(
    const CachedAxisTablesV22& tables,
    std::span<const Byte* const> data_shards,
    std::span<Byte* const> parity_shards, std::size_t shard_bytes,
    ProductCodecBackendMode backend_mode = ProductCodecBackendMode::simd_or_isal);

// Reconstructs 1 (for p_i in {1,2}) or 2 (for p_i == 2) erased shards along a
// single 1D axis line of width s_i = k_i + p_i using bounded scratch space.
[[nodiscard]] platform::ports::Status reconstruct_axis_fiber_v22(
    const CachedAxisTablesV22& tables,
    std::span<Byte* const> all_line_shards,
    std::span<const std::uint8_t> shard_present, std::size_t shard_bytes,
    BoundedAxisDecodeScratchV22& scratch,
    ProductCodecBackendMode backend_mode = ProductCodecBackendMode::simd_or_isal);

}  // namespace harnessfs::raid::codec
