#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::platform::ports {

enum class CodecFamily : std::uint8_t {
  unspecified = 0,
  rep2 = 1,
  rep3 = 2,
  xor_p = 3,
  reed_solomon_pq = 4,
  product_gf256 = 5,
};

struct CodecGeometry {
  CodecFamily family{CodecFamily::unspecified};
  std::uint16_t k{};
  std::uint16_t m{};
  std::vector<std::uint16_t> axis_widths{};
  std::vector<std::uint16_t> axis_parities{};

  friend bool operator==(const CodecGeometry&, const CodecGeometry&) = default;
};

struct EncodedShardSet {
  CodecGeometry geometry{};
  std::size_t logical_size{};
  std::size_t shard_size{};
  std::vector<Bytes> shards{};

  friend bool operator==(const EncodedShardSet&,
                         const EncodedShardSet&) = default;
};

struct CodecVerifyResult {
  bool consistent{false};
  std::size_t healthy_shards{};
  std::size_t missing_shards{};
  bool zero_padding_valid{false};

  friend constexpr bool operator==(const CodecVerifyResult&,
                                   const CodecVerifyResult&) = default;
};

[[nodiscard]] Status validate_codec_geometry(
    const CodecGeometry& geometry) noexcept;

class ErasureCodecPort {
 public:
  virtual ~ErasureCodecPort() = default;

  [[nodiscard]] virtual Result<EncodedShardSet> encode(
      const CodecGeometry& geometry,
      std::span<const Byte> logical_payload) const = 0;
  [[nodiscard]] virtual Result<Bytes> reconstruct(
      const CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<Bytes>> shards) const = 0;
  [[nodiscard]] virtual Result<Bytes> decode(
      const CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<Bytes>> shards) const = 0;
  [[nodiscard]] virtual Result<CodecVerifyResult> verify_stripe(
      const CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<Bytes>> shards) const = 0;
};

}  // namespace harnessfs::platform::ports
