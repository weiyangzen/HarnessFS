#pragma once

#include <harnessfs/codec/codec.hpp>

#include <cstddef>
#include <span>
#include <vector>

namespace harnessfs::codec::detail {

[[nodiscard]] Byte gf_multiply(Byte left, Byte right) noexcept;
[[nodiscard]] Byte gf_inverse(Byte value) noexcept;

[[nodiscard]] bool invert_matrix(std::span<const Byte> input,
                                 std::size_t size,
                                 std::span<Byte> output) noexcept;

[[nodiscard]] std::vector<Shard> apply_portable(
    std::span<const Shard> inputs, std::span<const Byte> coefficients,
    std::size_t output_rows, std::size_t shard_size);

[[nodiscard]] std::vector<Shard> apply_production(
    std::span<const Shard> inputs, std::span<const Byte> coefficients,
    std::size_t output_rows, std::size_t shard_size);

[[nodiscard]] bool native_isa_l_available() noexcept;

}  // namespace harnessfs::codec::detail
