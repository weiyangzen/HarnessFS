#include <harnessfs/codec/codec.hpp>

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <vector>

namespace harnessfs::codec {
namespace {

bool valid_backend(Backend backend) noexcept {
  return backend == Backend::production || backend == Backend::portable;
}

std::vector<Shard> apply(Backend backend, std::span<const Shard> inputs,
                         std::span<const Byte> coefficients,
                         std::size_t output_rows, std::size_t shard_size) {
  if (backend == Backend::portable) {
    return detail::apply_portable(inputs, coefficients, output_rows,
                                  shard_size);
  }
  return detail::apply_production(inputs, coefficients, output_rows,
                                  shard_size);
}

std::size_t shard_size_for(std::size_t logical_size,
                           const Geometry& descriptor) noexcept {
  return (logical_size + descriptor.data_shards - 1U) /
         descriptor.data_shards;
}

}  // namespace

Result<Matrix> generator_matrix(MatrixId id) {
  const auto descriptor = geometry(id);
  if (!descriptor) {
    return Result<Matrix>::failure(CodecErrc::unsupported_matrix);
  }

  Matrix matrix;
  matrix.rows = static_cast<std::uint8_t>(descriptor->total_shards());
  matrix.columns = descriptor->data_shards;
  const std::size_t columns = matrix.columns;
  for (std::size_t data = 0; data != columns; ++data) {
    matrix.coefficients[data * columns + data] = 1;
  }

  // REP rows and the first parity row are the P vector (all ones).
  const std::size_t first_parity = columns;
  for (std::size_t column = 0; column != columns; ++column) {
    matrix.coefficients[first_parity * columns + column] = 1;
  }
  if (descriptor->parity_shards == 2) {
    // ISA-L's systematic RAID P/Q convention: Q[j] = 2^j in GF(2^8).
    Byte coefficient = 1;
    for (std::size_t column = 0; column != columns; ++column) {
      matrix.coefficients[(first_parity + 1U) * columns + column] =
          coefficient;
      coefficient = detail::gf_multiply(coefficient, 2);
    }
  }
  return Result<Matrix>::success(matrix);
}

Result<EncodedStripe> encode(MatrixId id, std::span<const Byte> logical,
                             Backend backend) {
  const auto descriptor = geometry(id);
  if (!descriptor) {
    return Result<EncodedStripe>::failure(CodecErrc::unsupported_matrix);
  }
  if (logical.empty() || logical.size() > kMaximumLogicalExtent) {
    return Result<EncodedStripe>::failure(CodecErrc::invalid_length);
  }
  if (!valid_backend(backend)) {
    return Result<EncodedStripe>::failure(CodecErrc::backend_failure);
  }

  const std::size_t shard_size = shard_size_for(logical.size(), *descriptor);
  std::vector<Shard> data(descriptor->data_shards, Shard(shard_size, 0));
  for (std::size_t index = 0; index != data.size(); ++index) {
    const std::size_t begin = index * shard_size;
    if (begin >= logical.size()) {
      break;
    }
    const std::size_t length = std::min(shard_size, logical.size() - begin);
    std::copy_n(logical.begin() + static_cast<std::ptrdiff_t>(begin), length,
                data[index].begin());
  }

  auto matrix = generator_matrix(id);
  if (!matrix) {
    return Result<EncodedStripe>::failure(matrix.error().code);
  }
  const std::size_t coefficient_count =
      static_cast<std::size_t>(matrix.value().rows) * matrix.value().columns;
  auto shards = apply(
      backend, data,
      std::span<const Byte>(matrix.value().coefficients).first(
          coefficient_count),
      matrix.value().rows, shard_size);
  return Result<EncodedStripe>::success(
      {id, logical.size(), shard_size, std::move(shards)});
}

Result<EncodedStripe> reconstruct(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards, Backend backend) {
  const auto descriptor = geometry(id);
  if (!descriptor) {
    return Result<EncodedStripe>::failure(CodecErrc::unsupported_matrix);
  }
  if (logical_size == 0 || logical_size > kMaximumLogicalExtent) {
    return Result<EncodedStripe>::failure(CodecErrc::invalid_length);
  }
  if (!valid_backend(backend)) {
    return Result<EncodedStripe>::failure(CodecErrc::backend_failure);
  }
  if (shards.size() != descriptor->total_shards()) {
    return Result<EncodedStripe>::failure(CodecErrc::shard_count_mismatch);
  }

  const std::size_t expected_size = shard_size_for(logical_size, *descriptor);
  std::vector<std::size_t> selected_indices;
  selected_indices.reserve(descriptor->data_shards);
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if (!shards[index]) {
      continue;
    }
    if (shards[index]->size() != expected_size) {
      return Result<EncodedStripe>::failure(CodecErrc::shard_size_mismatch,
                                            index);
    }
    if (selected_indices.size() < descriptor->data_shards) {
      selected_indices.push_back(index);
    }
  }
  if (selected_indices.size() != descriptor->data_shards) {
    return Result<EncodedStripe>::failure(CodecErrc::insufficient_shards);
  }

  auto matrix = generator_matrix(id);
  if (!matrix) {
    return Result<EncodedStripe>::failure(matrix.error().code);
  }
  const std::size_t columns = descriptor->data_shards;
  std::array<Byte, kMaximumShards * kMaximumShards> selected_matrix{};
  std::array<Byte, kMaximumShards * kMaximumShards> inverse{};
  std::vector<Shard> selected_shards;
  selected_shards.reserve(columns);
  for (std::size_t row = 0; row != columns; ++row) {
    const std::size_t source_row = selected_indices[row];
    for (std::size_t column = 0; column != columns; ++column) {
      selected_matrix[row * columns + column] =
          matrix.value().at(source_row, column);
    }
    selected_shards.push_back(*shards[source_row]);
  }
  if (!detail::invert_matrix(
          std::span<const Byte>(selected_matrix).first(columns * columns),
          columns, std::span<Byte>(inverse).first(columns * columns))) {
    return Result<EncodedStripe>::failure(CodecErrc::singular_matrix);
  }

  auto data = apply(backend, selected_shards,
                    std::span<const Byte>(inverse).first(columns * columns),
                    columns, expected_size);
  const std::size_t padded_size = columns * expected_size;
  for (std::size_t offset = logical_size; offset != padded_size; ++offset) {
    const std::size_t data_index = offset / expected_size;
    const std::size_t shard_offset = offset % expected_size;
    if (data[data_index][shard_offset] != 0) {
      return Result<EncodedStripe>::failure(CodecErrc::noncanonical_padding,
                                            data_index);
    }
  }

  const std::size_t coefficient_count = descriptor->total_shards() * columns;
  auto canonical = apply(
      backend, data,
      std::span<const Byte>(matrix.value().coefficients).first(
          coefficient_count),
      descriptor->total_shards(), expected_size);
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if (shards[index] && *shards[index] != canonical[index]) {
      return Result<EncodedStripe>::failure(CodecErrc::inconsistent_shard,
                                            index);
    }
  }
  return Result<EncodedStripe>::success(
      {id, logical_size, expected_size, std::move(canonical)});
}

Result<Bytes> decode(MatrixId id, std::size_t logical_size,
                     std::span<const std::optional<Shard>> shards,
                     Backend backend) {
  auto stripe = reconstruct(id, logical_size, shards, backend);
  if (!stripe) {
    return Result<Bytes>::failure(stripe.error().code,
                                  stripe.error().shard_index);
  }
  Bytes logical;
  logical.reserve(logical_size);
  const auto descriptor = geometry(id);
  for (std::size_t index = 0; index != descriptor->data_shards; ++index) {
    logical.insert(logical.end(), stripe.value().shards[index].begin(),
                   stripe.value().shards[index].end());
  }
  logical.resize(logical_size);
  return Result<Bytes>::success(std::move(logical));
}

}  // namespace harnessfs::codec
