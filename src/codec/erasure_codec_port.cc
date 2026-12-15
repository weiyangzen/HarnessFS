#include <harnessfs/codec/erasure_codec_port.hpp>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>

namespace harnessfs::codec {
namespace {

platform::ports::PortErrc map_errc(CodecErrc code) noexcept {
  switch (code) {
    case CodecErrc::none:
      return platform::ports::PortErrc::none;
    case CodecErrc::unsupported_matrix:
    case CodecErrc::invalid_length:
    case CodecErrc::shard_count_mismatch:
    case CodecErrc::shard_size_mismatch:
      return platform::ports::PortErrc::invalid_argument;
    case CodecErrc::insufficient_shards:
      return platform::ports::PortErrc::insufficient_shards;
    case CodecErrc::noncanonical_padding:
    case CodecErrc::inconsistent_shard:
      return platform::ports::PortErrc::corrupt_data;
    case CodecErrc::singular_matrix:
    case CodecErrc::backend_failure:
      return platform::ports::PortErrc::internal_error;
  }
  return platform::ports::PortErrc::internal_error;
}

platform::ports::Result<MatrixId> to_matrix_id(
    const platform::ports::CodecGeometry& geom) {
  const auto valid = platform::ports::validate_codec_geometry(geom);
  if (!valid.ok()) return platform::ports::Result<MatrixId>::failure(valid.error());
  if (geom.family == platform::ports::CodecFamily::product_gf256) {
    return platform::ports::Result<MatrixId>::failure(
        platform::ports::PortErrc::unsupported_feature,
        "product_gf256 requires raid#HRAID-002");
  }
  if (geom.family == platform::ports::CodecFamily::rep2) {
    return platform::ports::Result<MatrixId>::success(MatrixId::rep2_v1);
  }
  if (geom.family == platform::ports::CodecFamily::rep3) {
    return platform::ports::Result<MatrixId>::success(MatrixId::rep3_v1);
  }
  const auto id = matrix_id(static_cast<std::uint8_t>(geom.k),
                            static_cast<std::uint8_t>(geom.m));
  if (!id) {
    return platform::ports::Result<MatrixId>::failure(
        platform::ports::PortErrc::invalid_argument, "unsupported geometry");
  }
  return platform::ports::Result<MatrixId>::success(*id);
}

template <class T>
platform::ports::Result<T> codec_failure(const CodecError& error) {
  return platform::ports::Result<T>::failure(
      map_errc(error.code), std::string(to_string(error.code)),
      error.shard_index == kNoShard ? 0 : error.shard_index);
}

}  // namespace

IsaLErasureCodec::IsaLErasureCodec(Backend backend) noexcept
    : backend_(backend) {}

platform::ports::Result<platform::ports::EncodedShardSet>
IsaLErasureCodec::encode(
    const platform::ports::CodecGeometry& geom,
    std::span<const platform::ports::Byte> logical_payload) const {
  const auto id = to_matrix_id(geom);
  if (!id) return platform::ports::Result<platform::ports::EncodedShardSet>::failure(id.error());
  auto res = harnessfs::codec::encode(id.value(), logical_payload, backend_);
  if (!res) return codec_failure<platform::ports::EncodedShardSet>(res.error());
  return platform::ports::Result<platform::ports::EncodedShardSet>::success(
      {geom, res.value().logical_size, res.value().shard_size,
       std::move(res.value().shards)});
}

platform::ports::Result<platform::ports::Bytes> IsaLErasureCodec::reconstruct(
    const platform::ports::CodecGeometry& geom, std::size_t logical_size,
    std::span<const std::optional<platform::ports::Bytes>> shards) const {
  const auto id = to_matrix_id(geom);
  if (!id) return platform::ports::Result<platform::ports::Bytes>::failure(id.error());
  auto res =
      harnessfs::codec::reconstruct(id.value(), logical_size, shards, backend_);
  if (!res) return codec_failure<platform::ports::Bytes>(res.error());
  platform::ports::Bytes logical;
  logical.reserve(res.value().logical_size);
  std::size_t rem = res.value().logical_size;
  for (std::size_t i = 0; i != geom.k && rem != 0; ++i) {
    const std::size_t take = std::min(rem, res.value().shards[i].size());
    logical.insert(logical.end(), res.value().shards[i].begin(),
                   res.value().shards[i].begin() + static_cast<std::ptrdiff_t>(take));
    rem -= take;
  }
  return platform::ports::Result<platform::ports::Bytes>::success(std::move(logical));
}

platform::ports::Result<platform::ports::Bytes> IsaLErasureCodec::decode(
    const platform::ports::CodecGeometry& geom, std::size_t logical_size,
    std::span<const std::optional<platform::ports::Bytes>> shards) const {
  const auto id = to_matrix_id(geom);
  if (!id) return platform::ports::Result<platform::ports::Bytes>::failure(id.error());
  auto res = harnessfs::codec::decode(id.value(), logical_size, shards, backend_);
  if (!res) return codec_failure<platform::ports::Bytes>(res.error());
  return platform::ports::Result<platform::ports::Bytes>::success(std::move(res.value()));
}

platform::ports::Result<platform::ports::CodecVerifyResult>
IsaLErasureCodec::verify_stripe(
    const platform::ports::CodecGeometry& geom, std::size_t logical_size,
    std::span<const std::optional<platform::ports::Bytes>> shards) const {
  const auto id = to_matrix_id(geom);
  if (!id) return platform::ports::Result<platform::ports::CodecVerifyResult>::failure(id.error());
  const auto desc = geometry(id.value());
  if (!desc || logical_size == 0 || logical_size > kMaximumLogicalExtent ||
      shards.size() != desc->total_shards()) {
    return platform::ports::Result<platform::ports::CodecVerifyResult>::failure(
        platform::ports::PortErrc::invalid_argument, "invalid verify args");
  }
  const std::size_t expected_size =
      (logical_size + desc->data_shards - 1U) / desc->data_shards;
  std::size_t healthy = 0, missing = 0;
  for (std::size_t i = 0; i != shards.size(); ++i) {
    if (!shards[i]) { ++missing; continue; }
    if (shards[i]->size() != expected_size) {
      return platform::ports::Result<platform::ports::CodecVerifyResult>::failure(
          platform::ports::PortErrc::invalid_argument, "shard_size_mismatch", i);
    }
    ++healthy;
  }
  if (healthy < desc->data_shards) {
    return platform::ports::Result<platform::ports::CodecVerifyResult>::success(
        {false, healthy, missing, false});
  }
  auto res = harnessfs::codec::reconstruct(id.value(), logical_size, shards, backend_);
  if (res) {
    return platform::ports::Result<platform::ports::CodecVerifyResult>::success(
        {true, healthy, missing, true});
  }
  if (res.error().code == CodecErrc::noncanonical_padding) {
    return platform::ports::Result<platform::ports::CodecVerifyResult>::success(
        {false, healthy, missing, false});
  }
  if (res.error().code == CodecErrc::inconsistent_shard) {
    bool pad_ok = true;
    if (std::all_of(shards.begin(), shards.begin() + desc->data_shards,
                    [](const auto& s) { return s.has_value(); })) {
      const std::size_t padded = static_cast<std::size_t>(desc->data_shards) * expected_size;
      for (std::size_t off = logical_size; off != padded; ++off) {
        if ((*shards[off / expected_size])[off % expected_size] != 0) { pad_ok = false; break; }
      }
    }
    return platform::ports::Result<platform::ports::CodecVerifyResult>::success(
        {false, healthy, missing, pad_ok});
  }
  return codec_failure<platform::ports::CodecVerifyResult>(res.error());
}

std::shared_ptr<platform::ports::ErasureCodecPort> make_erasure_codec(
    Backend backend) {
  return std::make_shared<IsaLErasureCodec>(backend);
}

}  // namespace harnessfs::codec
