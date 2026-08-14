#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::codec {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using Shard = Bytes;

// These values are persistent-format identifiers. They must never be reused or
// renumbered. The bytes encode version, family, k, and m respectively.
enum class MatrixId : std::uint32_t {
  rep2_v1 = 0x01'01'01'01U,
  rep3_v1 = 0x01'02'01'02U,
  xor_2_1_v1 = 0x01'03'02'01U,
  xor_3_1_v1 = 0x01'03'03'01U,
  xor_4_1_v1 = 0x01'03'04'01U,
  pq_2_2_v1 = 0x01'04'02'02U,
  pq_3_2_v1 = 0x01'04'03'02U,
  pq_4_2_v1 = 0x01'04'04'02U,
};

enum class Family : std::uint8_t {
  rep2 = 1,
  rep3 = 2,
  xor_p = 3,
  reed_solomon_pq = 4,
};

struct Geometry {
  MatrixId matrix_id{};
  Family family{};
  std::uint8_t data_shards{};
  std::uint8_t parity_shards{};

  [[nodiscard]] constexpr std::size_t total_shards() const noexcept {
    return static_cast<std::size_t>(data_shards) + parity_shards;
  }
  [[nodiscard]] constexpr bool replicated() const noexcept {
    return family == Family::rep2 || family == Family::rep3;
  }

  friend constexpr bool operator==(const Geometry&, const Geometry&) = default;
};

inline constexpr std::array<Geometry, 8> kSupportedGeometries{{
    {MatrixId::rep2_v1, Family::rep2, 1, 1},
    {MatrixId::rep3_v1, Family::rep3, 1, 2},
    {MatrixId::xor_2_1_v1, Family::xor_p, 2, 1},
    {MatrixId::xor_3_1_v1, Family::xor_p, 3, 1},
    {MatrixId::xor_4_1_v1, Family::xor_p, 4, 1},
    {MatrixId::pq_2_2_v1, Family::reed_solomon_pq, 2, 2},
    {MatrixId::pq_3_2_v1, Family::reed_solomon_pq, 3, 2},
    {MatrixId::pq_4_2_v1, Family::reed_solomon_pq, 4, 2},
}};

inline constexpr std::uint16_t kGaloisPolynomial = 0x011dU;
inline constexpr std::string_view kIsaLCompatibilityVersion = "2.31-ec-abi";
inline constexpr std::size_t kMaximumLogicalExtent = 4U * 1024U * 1024U;
inline constexpr std::size_t kMaximumShards = 6;

[[nodiscard]] constexpr std::optional<Geometry> geometry(
    MatrixId id) noexcept {
  for (const auto candidate : kSupportedGeometries) {
    if (candidate.matrix_id == id) {
      return candidate;
    }
  }
  return std::nullopt;
}

[[nodiscard]] constexpr std::optional<MatrixId> matrix_id(
    std::uint8_t data_shards, std::uint8_t parity_shards) noexcept {
  for (const auto candidate : kSupportedGeometries) {
    if (candidate.data_shards == data_shards &&
        candidate.parity_shards == parity_shards) {
      return candidate.matrix_id;
    }
  }
  return std::nullopt;
}

enum class CodecErrc {
  none = 0,
  unsupported_matrix,
  invalid_length,
  shard_count_mismatch,
  shard_size_mismatch,
  insufficient_shards,
  singular_matrix,
  noncanonical_padding,
  inconsistent_shard,
  backend_failure,
};

[[nodiscard]] constexpr std::string_view to_string(CodecErrc code) noexcept {
  switch (code) {
    case CodecErrc::none:
      return "none";
    case CodecErrc::unsupported_matrix:
      return "unsupported_matrix";
    case CodecErrc::invalid_length:
      return "invalid_length";
    case CodecErrc::shard_count_mismatch:
      return "shard_count_mismatch";
    case CodecErrc::shard_size_mismatch:
      return "shard_size_mismatch";
    case CodecErrc::insufficient_shards:
      return "insufficient_shards";
    case CodecErrc::singular_matrix:
      return "singular_matrix";
    case CodecErrc::noncanonical_padding:
      return "noncanonical_padding";
    case CodecErrc::inconsistent_shard:
      return "inconsistent_shard";
    case CodecErrc::backend_failure:
      return "backend_failure";
  }
  return "unknown";
}

inline constexpr std::size_t kNoShard = static_cast<std::size_t>(-1);

struct CodecError {
  CodecErrc code{CodecErrc::none};
  std::size_t shard_index{kNoShard};

  friend constexpr bool operator==(const CodecError&, const CodecError&) =
      default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(CodecErrc code, std::size_t shard_index = kNoShard) {
    Result result;
    result.error_ = {code, shard_index};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const CodecError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  CodecError error_{};
};

// Row-major systematic generator matrix. Only rows*columns entries are used.
struct Matrix {
  std::uint8_t rows{};
  std::uint8_t columns{};
  std::array<Byte, kMaximumShards * kMaximumShards> coefficients{};

  [[nodiscard]] constexpr Byte at(std::size_t row,
                                  std::size_t column) const noexcept {
    return coefficients[row * columns + column];
  }
};

[[nodiscard]] Result<Matrix> generator_matrix(MatrixId id);

enum class Backend {
  production,
  portable,
};

enum class ProductionEngine {
  native_isa_l,
  isa_l_compatible_tables,
};

// Native ISA-L is selected when its version-2 EC ABI is present at runtime.
// The table engine is byte-compatible and keeps production usable on portable
// builds; the scalar backend below remains the independent reference oracle.
[[nodiscard]] ProductionEngine production_engine() noexcept;

struct EncodedStripe {
  MatrixId matrix_id{};
  std::size_t logical_size{};
  std::size_t shard_size{};
  std::vector<Shard> shards;

  friend bool operator==(const EncodedStripe&, const EncodedStripe&) = default;
};

// COLD input is divided into k contiguous, equal, zero-padded data shards.
// REP2/REP3 retain the exact input in each replica. Empty or >4 MiB records are
// rejected so padding and resource bounds are stable across implementations.
[[nodiscard]] Result<EncodedStripe> encode(
    MatrixId id, std::span<const Byte> logical,
    Backend backend = Backend::production);

// Every present shard must have the canonical shard size. At least k verified
// shards are required. Present shards that disagree with the reconstructed
// canonical stripe are rejected instead of silently choosing one copy.
[[nodiscard]] Result<EncodedStripe> reconstruct(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards,
    Backend backend = Backend::production);

[[nodiscard]] Result<Bytes> decode(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards,
    Backend backend = Backend::production);

inline Result<EncodedStripe> encode_portable(MatrixId id,
                                              std::span<const Byte> logical) {
  return encode(id, logical, Backend::portable);
}

inline Result<EncodedStripe> reconstruct_portable(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards) {
  return reconstruct(id, logical_size, shards, Backend::portable);
}

inline Result<Bytes> decode_portable(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards) {
  return decode(id, logical_size, shards, Backend::portable);
}

}  // namespace harnessfs::codec
