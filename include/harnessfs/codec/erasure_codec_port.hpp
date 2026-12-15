#pragma once

#include <harnessfs/codec/codec.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <span>

namespace harnessfs::codec {

class IsaLErasureCodec final : public platform::ports::ErasureCodecPort {
 public:
  explicit IsaLErasureCodec(Backend backend = Backend::production) noexcept;

  [[nodiscard]] Backend backend() const noexcept { return backend_; }

  [[nodiscard]] platform::ports::Result<platform::ports::EncodedShardSet>
  encode(const platform::ports::CodecGeometry& geometry,
         std::span<const platform::ports::Byte> logical_payload)
      const override;

  [[nodiscard]] platform::ports::Result<platform::ports::Bytes> reconstruct(
      const platform::ports::CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<platform::ports::Bytes>> shards)
      const override;

  [[nodiscard]] platform::ports::Result<platform::ports::Bytes> decode(
      const platform::ports::CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<platform::ports::Bytes>> shards)
      const override;

  [[nodiscard]] platform::ports::Result<platform::ports::CodecVerifyResult>
  verify_stripe(
      const platform::ports::CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<platform::ports::Bytes>> shards)
      const override;

 private:
  Backend backend_{Backend::production};
};

[[nodiscard]] std::shared_ptr<platform::ports::ErasureCodecPort>
make_erasure_codec(Backend backend = Backend::production);

}  // namespace harnessfs::codec
