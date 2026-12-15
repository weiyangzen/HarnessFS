#include <harnessfs/codec/codec.hpp>

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <vector>

namespace harnessfs::codec {
namespace {

bool valid_backend(Backend backend) noexcept {
  return backend == Backend::production || backend == Backend::portable;
}

void apply_into(Backend backend, std::span<const Byte* const> inputs,
                std::span<Byte* const> outputs,
                std::span<const Byte> coefficients, std::size_t shard_size,
                std::optional<MatrixId> parity_matrix_id = std::nullopt) noexcept {
  if (backend == Backend::portable) {
    detail::apply_portable_into(inputs, outputs, coefficients, shard_size);
    return;
  }
  detail::apply_production_into(inputs, outputs, coefficients, shard_size,
                                parity_matrix_id);
}

std::size_t shard_size_for(std::size_t logical_size,
                           const Geometry& descriptor) noexcept {
  return (logical_size + descriptor.data_shards - 1U) / descriptor.data_shards;
}

const Matrix& cached_matrix(MatrixId id) {
  switch (id) {
    case MatrixId::rep2_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::rep3_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::xor_2_1_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::xor_3_1_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::xor_4_1_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::pq_2_2_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::pq_3_2_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
    case MatrixId::pq_4_2_v1: { static const Matrix m = generator_matrix(id).value(); return m; }
  }
  static const Matrix empty{};
  return empty;
}

std::optional<std::size_t> check_zero_padding(
    std::span<const Byte* const> data_ptrs, std::size_t columns,
    std::size_t expected_size, std::size_t logical_size) noexcept {
  const std::size_t padded_size = columns * expected_size;
  for (std::size_t offset = logical_size; offset != padded_size; ++offset) {
    if (data_ptrs[offset / expected_size][offset % expected_size] != 0) {
      return offset / expected_size;
    }
  }
  return std::nullopt;
}

Bytes assemble_logical(std::span<const Byte* const> data_ptrs,
                       std::size_t columns, std::size_t shard_size,
                       std::size_t logical_size) {
  Bytes logical;
  logical.reserve(logical_size);
  std::size_t remaining = logical_size;
  for (std::size_t i = 0; i != columns && remaining != 0; ++i) {
    const std::size_t take = std::min(remaining, shard_size);
    logical.insert(logical.end(), data_ptrs[i], data_ptrs[i] + take);
    remaining -= take;
  }
  return logical;
}

struct Selection {
  Geometry desc{};
  std::size_t expected_size{};
  std::array<std::size_t, kMaximumShards> selected_indices{};
  bool all_data_present{true};
  bool any_parity_present{false};
};

CodecError inspect_shards(MatrixId id, std::size_t logical_size,
                          std::span<const std::optional<Shard>> shards,
                          Backend backend, Selection& out) noexcept {
  const auto descriptor = geometry(id);
  if (!descriptor) return {CodecErrc::unsupported_matrix, kNoShard};
  if (logical_size == 0 || logical_size > kMaximumLogicalExtent) {
    return {CodecErrc::invalid_length, kNoShard};
  }
  if (!valid_backend(backend)) return {CodecErrc::backend_failure, kNoShard};
  if (shards.size() != descriptor->total_shards()) {
    return {CodecErrc::shard_count_mismatch, kNoShard};
  }
  out.desc = *descriptor;
  out.expected_size = shard_size_for(logical_size, out.desc);
  std::size_t selected_count = 0;
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if (!shards[index]) {
      if (index < out.desc.data_shards) out.all_data_present = false;
      continue;
    }
    if (shards[index]->size() != out.expected_size) {
      return {CodecErrc::shard_size_mismatch, index};
    }
    if (index >= out.desc.data_shards) out.any_parity_present = true;
    if (selected_count < out.desc.data_shards) {
      out.selected_indices[selected_count++] = index;
    }
  }
  if (selected_count != out.desc.data_shards) {
    return {CodecErrc::insufficient_shards, kNoShard};
  }
  return {};
}

bool recover_degraded_data(const Matrix& matrix, const Selection& sel,
                           std::span<const std::optional<Shard>> shards,
                           Backend backend, std::vector<Shard>& out_bufs,
                           std::array<const Byte*, kMaximumShards>& data_ptrs,
                           std::array<bool, kMaximumShards>& is_selected) {
  const std::size_t k = sel.desc.data_shards;
  std::array<Byte, kMaximumShards * kMaximumShards> selected_matrix{};
  std::array<Byte, kMaximumShards * kMaximumShards> inverse{};
  std::array<const Byte*, kMaximumShards> sel_ptrs{};
  for (std::size_t row = 0; row != k; ++row) {
    const std::size_t src_row = sel.selected_indices[row];
    is_selected[src_row] = true;
    for (std::size_t col = 0; col != k; ++col) {
      selected_matrix[row * k + col] = matrix.at(src_row, col);
    }
    sel_ptrs[row] = shards[src_row]->data();
  }
  if (!detail::invert_matrix(std::span<const Byte>(selected_matrix).first(k * k),
                             k, std::span<Byte>(inverse).first(k * k))) {
    return false;
  }
  out_bufs.resize(k);
  std::array<Byte, kMaximumShards * kMaximumShards> missing_coeffs{};
  std::array<Byte*, kMaximumShards> missing_ptrs{};
  std::size_t missing_count = 0;
  for (std::size_t i = 0; i != k; ++i) {
    if (shards[i]) {
      data_ptrs[i] = shards[i]->data();
    } else {
      out_bufs[i].resize(sel.expected_size);
      data_ptrs[i] = out_bufs[i].data();
      std::copy_n(inverse.data() + i * k, k,
                  missing_coeffs.data() + missing_count * k);
      missing_ptrs[missing_count++] = out_bufs[i].data();
    }
  }
  apply_into(backend, {sel_ptrs.data(), k},
             {missing_ptrs.data(), missing_count},
             {missing_coeffs.data(), missing_count * k}, sel.expected_size);
  return true;
}

}  // namespace

Result<Matrix> generator_matrix(MatrixId id) {
  const auto descriptor = geometry(id);
  if (!descriptor) return Result<Matrix>::failure(CodecErrc::unsupported_matrix);
  Matrix matrix;
  matrix.rows = static_cast<std::uint8_t>(descriptor->total_shards());
  matrix.columns = descriptor->data_shards;
  const std::size_t columns = matrix.columns;
  for (std::size_t data = 0; data != columns; ++data) {
    matrix.coefficients[data * columns + data] = 1;
  }
  const std::size_t first_parity = columns;
  for (std::size_t column = 0; column != columns; ++column) {
    matrix.coefficients[first_parity * columns + column] = 1;
  }
  if (descriptor->parity_shards == 2) {
    Byte coefficient = 1;
    for (std::size_t column = 0; column != columns; ++column) {
      matrix.coefficients[(first_parity + 1U) * columns + column] = coefficient;
      coefficient = detail::gf_multiply(coefficient, 2);
    }
  }
  return Result<Matrix>::success(matrix);
}

Result<EncodedStripe> encode(MatrixId id, std::span<const Byte> logical,
                             Backend backend) {
  const auto descriptor = geometry(id);
  if (!descriptor) return Result<EncodedStripe>::failure(CodecErrc::unsupported_matrix);
  if (logical.empty() || logical.size() > kMaximumLogicalExtent) {
    return Result<EncodedStripe>::failure(CodecErrc::invalid_length);
  }
  if (!valid_backend(backend)) return Result<EncodedStripe>::failure(CodecErrc::backend_failure);

  const std::size_t shard_size = shard_size_for(logical.size(), *descriptor);
  const std::size_t total = descriptor->total_shards();
  const std::size_t k = descriptor->data_shards;
  const std::size_t m = descriptor->parity_shards;
  std::vector<Shard> shards(total);
  if (descriptor->replicated()) {
    shards[0].assign(logical.begin(), logical.end());
    for (std::size_t r = 1; r != total; ++r) shards[r] = shards[0];
    return Result<EncodedStripe>::success(
        {id, logical.size(), shard_size, std::move(shards)});
  }

  std::array<const Byte*, kMaximumShards> in_ptrs{};
  std::array<Byte*, kMaximumShards> out_ptrs{};
  for (std::size_t index = 0; index != k; ++index) {
    const std::size_t begin = index * shard_size;
    if (begin + shard_size <= logical.size()) {
      shards[index].assign(logical.data() + begin, logical.data() + begin + shard_size);
    } else if (begin < logical.size()) {
      const std::size_t length = logical.size() - begin;
      shards[index].reserve(shard_size);
      shards[index].assign(logical.data() + begin, logical.data() + begin + length);
      shards[index].resize(shard_size, 0);
    } else {
      shards[index].assign(shard_size, 0);
    }
    in_ptrs[index] = shards[index].data();
  }
  for (std::size_t r = 0; r != m; ++r) {
    shards[k + r].resize(shard_size);
    out_ptrs[r] = shards[k + r].data();
  }
  const auto& matrix = cached_matrix(id);
  apply_into(backend, {in_ptrs.data(), k}, {out_ptrs.data(), m},
             std::span<const Byte>(matrix.coefficients.data() + k * k, m * k),
             shard_size, id);
  return Result<EncodedStripe>::success(
      {id, logical.size(), shard_size, std::move(shards)});
}

Result<EncodedStripe> reconstruct(
    MatrixId id, std::size_t logical_size,
    std::span<const std::optional<Shard>> shards, Backend backend) {
  Selection sel;
  if (const auto err = inspect_shards(id, logical_size, shards, backend, sel);
      err.code != CodecErrc::none) {
    return Result<EncodedStripe>::failure(err.code, err.shard_index);
  }
  const std::size_t k = sel.desc.data_shards;
  const std::size_t m = sel.desc.parity_shards;
  const std::size_t total = sel.desc.total_shards();
  std::vector<Shard> canonical(total);
  std::array<const Byte*, kMaximumShards> data_ptrs{};
  const auto& matrix = cached_matrix(id);

  if (sel.all_data_present) {
    for (std::size_t i = 0; i != k; ++i) {
      canonical[i] = *shards[i];
      data_ptrs[i] = canonical[i].data();
    }
  } else {
    std::vector<Shard> recovered;
    std::array<bool, kMaximumShards> is_selected{};
    if (!recover_degraded_data(matrix, sel, shards, backend, recovered,
                               data_ptrs, is_selected)) {
      return Result<EncodedStripe>::failure(CodecErrc::singular_matrix);
    }
    for (std::size_t i = 0; i != k; ++i) {
      canonical[i] = shards[i] ? *shards[i] : std::move(recovered[i]);
      data_ptrs[i] = canonical[i].data();
    }
  }
  if (const auto bad = check_zero_padding({data_ptrs.data(), k}, k,
                                          sel.expected_size, logical_size)) {
    return Result<EncodedStripe>::failure(CodecErrc::noncanonical_padding, *bad);
  }
  if (sel.desc.replicated()) {
    for (std::size_t r = 1; r != total; ++r) {
      canonical[r] = canonical[0];
      if (shards[r] && *shards[r] != canonical[r]) {
        return Result<EncodedStripe>::failure(CodecErrc::inconsistent_shard, r);
      }
    }
    return Result<EncodedStripe>::success(
        {id, logical_size, sel.expected_size, std::move(canonical)});
  }
  std::array<Byte*, kMaximumShards> parity_ptrs{};
  for (std::size_t r = 0; r != m; ++r) {
    canonical[k + r].resize(sel.expected_size);
    parity_ptrs[r] = canonical[k + r].data();
  }
  apply_into(backend, {data_ptrs.data(), k}, {parity_ptrs.data(), m},
             std::span<const Byte>(matrix.coefficients.data() + k * k, m * k),
             sel.expected_size, id);
  for (std::size_t index = k; index != total; ++index) {
    if (shards[index] && *shards[index] != canonical[index]) {
      return Result<EncodedStripe>::failure(CodecErrc::inconsistent_shard, index);
    }
  }
  return Result<EncodedStripe>::success(
      {id, logical_size, sel.expected_size, std::move(canonical)});
}

Result<Bytes> decode(MatrixId id, std::size_t logical_size,
                     std::span<const std::optional<Shard>> shards,
                     Backend backend) {
  Selection sel;
  if (const auto err = inspect_shards(id, logical_size, shards, backend, sel);
      err.code != CodecErrc::none) {
    return Result<Bytes>::failure(err.code, err.shard_index);
  }
  const std::size_t k = sel.desc.data_shards;
  const std::size_t total = sel.desc.total_shards();
  std::array<const Byte*, kMaximumShards> data_ptrs{};
  std::vector<Shard> recovered;
  std::array<bool, kMaximumShards> is_selected{};
  const auto& matrix = cached_matrix(id);

  if (sel.all_data_present) {
    for (std::size_t i = 0; i != k; ++i) data_ptrs[i] = shards[i]->data();
    if (const auto bad = check_zero_padding({data_ptrs.data(), k}, k,
                                            sel.expected_size, logical_size)) {
      return Result<Bytes>::failure(CodecErrc::noncanonical_padding, *bad);
    }
    if (!sel.any_parity_present) {
      return Result<Bytes>::success(
          assemble_logical({data_ptrs.data(), k}, k, sel.expected_size, logical_size));
    }
    std::fill(is_selected.begin(), is_selected.begin() + static_cast<std::ptrdiff_t>(k), true);
  } else {
    if (!recover_degraded_data(matrix, sel, shards, backend, recovered,
                               data_ptrs, is_selected)) {
      return Result<Bytes>::failure(CodecErrc::singular_matrix);
    }
    if (const auto bad = check_zero_padding({data_ptrs.data(), k}, k,
                                            sel.expected_size, logical_size)) {
      return Result<Bytes>::failure(CodecErrc::noncanonical_padding, *bad);
    }
  }

  std::array<Shard, kMaximumShards> check_bufs{};
  std::array<Byte*, kMaximumShards> check_ptrs{};
  std::array<Byte, kMaximumShards * kMaximumShards> check_coeffs{};
  std::array<std::size_t, kMaximumShards> check_indices{};
  std::size_t check_count = 0;
  for (std::size_t index = k; index != total; ++index) {
    if (!shards[index] || is_selected[index]) continue;
    if (sel.desc.replicated()) {
      if (std::memcmp(shards[index]->data(), data_ptrs[0], sel.expected_size) != 0) {
        return Result<Bytes>::failure(CodecErrc::inconsistent_shard, index);
      }
      continue;
    }
    check_bufs[check_count].resize(sel.expected_size);
    check_ptrs[check_count] = check_bufs[check_count].data();
    std::copy_n(matrix.coefficients.data() + index * k, k,
                check_coeffs.data() + check_count * k);
    check_indices[check_count++] = index;
  }
  if (check_count != 0) {
    apply_into(backend, {data_ptrs.data(), k}, {check_ptrs.data(), check_count},
               {check_coeffs.data(), check_count * k}, sel.expected_size,
               check_count == sel.desc.parity_shards ? std::optional<MatrixId>(id)
                                                     : std::nullopt);
    for (std::size_t c = 0; c != check_count; ++c) {
      if (std::memcmp(shards[check_indices[c]]->data(), check_ptrs[c],
                      sel.expected_size) != 0) {
        return Result<Bytes>::failure(CodecErrc::inconsistent_shard,
                                      check_indices[c]);
      }
    }
  }
  return Result<Bytes>::success(
      assemble_logical({data_ptrs.data(), k}, k, sel.expected_size, logical_size));
}

}  // namespace harnessfs::codec
