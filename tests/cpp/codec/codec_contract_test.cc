#include <harnessfs/codec/codec.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs::codec;

static_assert(static_cast<std::uint32_t>(MatrixId::rep2_v1) == 0x01010101U);
static_assert(static_cast<std::uint32_t>(MatrixId::rep3_v1) == 0x01020102U);
static_assert(static_cast<std::uint32_t>(MatrixId::xor_2_1_v1) == 0x01030201U);
static_assert(static_cast<std::uint32_t>(MatrixId::xor_3_1_v1) == 0x01030301U);
static_assert(static_cast<std::uint32_t>(MatrixId::xor_4_1_v1) == 0x01030401U);
static_assert(static_cast<std::uint32_t>(MatrixId::pq_2_2_v1) == 0x01040202U);
static_assert(static_cast<std::uint32_t>(MatrixId::pq_3_2_v1) == 0x01040302U);
static_assert(static_cast<std::uint32_t>(MatrixId::pq_4_2_v1) == 0x01040402U);
static_assert(kGaloisPolynomial == 0x11dU);

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

template <class T>
void expect_error(const Result<T>& result, CodecErrc code, int line) {
  if (result || result.error().code != code) {
    std::cerr << "line " << line << ": expected " << to_string(code)
              << ", got "
              << (result ? "success" : to_string(result.error().code)) << '\n';
    ++failures;
  }
}

#define EXPECT_ERROR(result, code) expect_error((result), (code), __LINE__)

Bytes input_of_size(std::size_t size) {
  Bytes result(size);
  for (std::size_t index = 0; index != size; ++index) {
    result[index] = static_cast<Byte>((index * 73U + index / 7U + 19U) & 0xffU);
  }
  return result;
}

std::vector<std::optional<Shard>> available(const EncodedStripe& stripe) {
  std::vector<std::optional<Shard>> result;
  result.reserve(stripe.shards.size());
  for (const auto& shard : stripe.shards) {
    result.emplace_back(shard);
  }
  return result;
}

void check_matrix(MatrixId id, std::uint8_t rows, std::uint8_t columns,
                  std::initializer_list<Byte> expected) {
  const auto result = generator_matrix(id);
  CHECK(result);
  if (!result) {
    return;
  }
  CHECK(result.value().rows == rows);
  CHECK(result.value().columns == columns);
  CHECK(expected.size() == static_cast<std::size_t>(rows) * columns);
  CHECK(std::equal(expected.begin(), expected.end(),
                   result.value().coefficients.begin()));
}

void test_frozen_identifiers_and_matrices() {
  CHECK(kSupportedGeometries.size() == 8);
  for (const auto descriptor : kSupportedGeometries) {
    CHECK(geometry(descriptor.matrix_id) == descriptor);
    CHECK(matrix_id(descriptor.data_shards, descriptor.parity_shards) ==
          descriptor.matrix_id);
    CHECK(descriptor.total_shards() <= kMaximumShards);
  }
  CHECK(!geometry(static_cast<MatrixId>(0)));
  CHECK(!matrix_id(1, 0));
  CHECK(!matrix_id(5, 1));

  check_matrix(MatrixId::rep2_v1, 2, 1, {1, 1});
  check_matrix(MatrixId::rep3_v1, 3, 1, {1, 1, 1});
  check_matrix(MatrixId::xor_2_1_v1, 3, 2, {1, 0, 0, 1, 1, 1});
  check_matrix(MatrixId::xor_3_1_v1, 4, 3,
               {1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1});
  check_matrix(MatrixId::xor_4_1_v1, 5, 4,
               {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1,
                1, 1, 1, 1});
  check_matrix(MatrixId::pq_2_2_v1, 4, 2,
               {1, 0, 0, 1, 1, 1, 1, 2});
  check_matrix(MatrixId::pq_3_2_v1, 5, 3,
               {1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 2, 4});
  check_matrix(MatrixId::pq_4_2_v1, 6, 4,
               {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1,
                1, 1, 1, 1, 1, 2, 4, 8});
  EXPECT_ERROR(generator_matrix(static_cast<MatrixId>(0)),
               CodecErrc::unsupported_matrix);
}

void test_frozen_vectors() {
  const Bytes logical{0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
  struct Vector {
    MatrixId id;
    std::vector<Shard> shards;
  };
  const std::array<Vector, 8> vectors{{
      {MatrixId::rep2_v1, {logical, logical}},
      {MatrixId::rep3_v1, {logical, logical, logical}},
      {MatrixId::xor_2_1_v1,
       {{0, 1, 2, 3, 4}, {5, 6, 7, 8, 9}, {5, 7, 5, 11, 13}}},
      {MatrixId::xor_3_1_v1,
       {{0, 1, 2, 3}, {4, 5, 6, 7}, {8, 9, 0, 0}, {12, 13, 4, 4}}},
      {MatrixId::xor_4_1_v1,
       {{0, 1, 2}, {3, 4, 5}, {6, 7, 8}, {9, 0, 0}, {12, 2, 15}}},
      {MatrixId::pq_2_2_v1,
       {{0, 1, 2, 3, 4},
        {5, 6, 7, 8, 9},
        {5, 7, 5, 11, 13},
        {10, 13, 12, 19, 22}}},
      {MatrixId::pq_3_2_v1,
       {{0, 1, 2, 3},
        {4, 5, 6, 7},
        {8, 9, 0, 0},
        {12, 13, 4, 4},
        {40, 47, 14, 13}}},
      {MatrixId::pq_4_2_v1,
       {{0, 1, 2},
        {3, 4, 5},
        {6, 7, 8},
        {9, 0, 0},
        {12, 2, 15},
        {86, 21, 40}}},
  }};

  for (const auto& vector : vectors) {
    const auto portable = encode_portable(vector.id, logical);
    const auto production = encode(vector.id, logical);
    CHECK(portable);
    CHECK(production);
    if (portable && production) {
      CHECK(portable.value().shards == vector.shards);
      CHECK(production.value() == portable.value());
      CHECK(encode(vector.id, logical).value() == production.value());
    }
  }
}

void test_backend_compatibility_and_recovery() {
  const std::array<std::size_t, 8> sizes{1, 2, 3, 7, 10, 31, 257, 4097};
  for (const auto descriptor : kSupportedGeometries) {
    for (const std::size_t size : sizes) {
      const auto logical = input_of_size(size);
      const auto production = encode(descriptor.matrix_id, logical);
      const auto portable = encode_portable(descriptor.matrix_id, logical);
      CHECK(production);
      CHECK(portable);
      if (!production || !portable) {
        continue;
      }
      CHECK(production.value() == portable.value());

      const unsigned combinations = 1U << descriptor.total_shards();
      for (unsigned missing = 0; missing != combinations; ++missing) {
        if (std::popcount(missing) > descriptor.parity_shards) {
          continue;
        }
        auto shards = available(production.value());
        for (std::size_t index = 0; index != shards.size(); ++index) {
          if ((missing & (1U << index)) != 0) {
            shards[index].reset();
          }
        }
        const auto decoded_production =
            decode(descriptor.matrix_id, logical.size(), shards);
        const auto decoded_portable =
            decode_portable(descriptor.matrix_id, logical.size(), shards);
        const auto repaired_production =
            reconstruct(descriptor.matrix_id, logical.size(), shards);
        const auto repaired_portable =
            reconstruct_portable(descriptor.matrix_id, logical.size(), shards);
        CHECK(decoded_production);
        CHECK(decoded_portable);
        CHECK(repaired_production);
        CHECK(repaired_portable);
        if (decoded_production && decoded_portable && repaired_production &&
            repaired_portable) {
          CHECK(decoded_production.value() == logical);
          CHECK(decoded_portable.value() == logical);
          CHECK(repaired_production.value() == production.value());
          CHECK(repaired_portable.value() == production.value());
        }
      }
    }
  }
}

void test_bounds_and_malformed_inputs() {
  const Bytes one{42};
  const Bytes empty;
  const Bytes too_large(kMaximumLogicalExtent + 1U, 0);
  EXPECT_ERROR(encode(MatrixId::rep2_v1, empty), CodecErrc::invalid_length);
  EXPECT_ERROR(encode(MatrixId::rep2_v1, too_large),
               CodecErrc::invalid_length);
  EXPECT_ERROR(encode(static_cast<MatrixId>(0), one),
               CodecErrc::unsupported_matrix);
  EXPECT_ERROR(encode(MatrixId::rep2_v1, one, static_cast<Backend>(99)),
               CodecErrc::backend_failure);

  const Bytes logical = input_of_size(10);
  const auto encoded = encode(MatrixId::pq_3_2_v1, logical);
  CHECK(encoded);
  if (!encoded) {
    return;
  }
  auto shards = available(encoded.value());
  shards.pop_back();
  EXPECT_ERROR(decode(MatrixId::pq_3_2_v1, logical.size(), shards),
               CodecErrc::shard_count_mismatch);

  shards = available(encoded.value());
  shards[2]->pop_back();
  EXPECT_ERROR(decode(MatrixId::pq_3_2_v1, logical.size(), shards),
               CodecErrc::shard_size_mismatch);

  shards = available(encoded.value());
  shards[0].reset();
  shards[1].reset();
  shards[2].reset();
  EXPECT_ERROR(decode(MatrixId::pq_3_2_v1, logical.size(), shards),
               CodecErrc::insufficient_shards);

  shards = available(encoded.value());
  (*shards[4])[0] ^= 1;
  EXPECT_ERROR(decode(MatrixId::pq_3_2_v1, logical.size(), shards),
               CodecErrc::inconsistent_shard);

  const auto replicated = encode(MatrixId::rep3_v1, logical);
  CHECK(replicated);
  shards = available(replicated.value());
  (*shards[1])[0] ^= 1;
  EXPECT_ERROR(decode(MatrixId::rep3_v1, logical.size(), shards),
               CodecErrc::inconsistent_shard);

  const auto padded = encode(MatrixId::xor_3_1_v1, logical);
  CHECK(padded);
  shards = available(padded.value());
  (*shards[2])[2] = 1;
  (*shards[3])[2] ^= 1;
  EXPECT_ERROR(decode(MatrixId::xor_3_1_v1, logical.size(), shards),
               CodecErrc::noncanonical_padding);

  EXPECT_ERROR(decode(MatrixId::rep2_v1, 0, {}),
               CodecErrc::invalid_length);
  EXPECT_ERROR(decode(MatrixId::rep2_v1, 1, {}, static_cast<Backend>(99)),
               CodecErrc::backend_failure);
}

void test_maximum_extent() {
  const auto logical = input_of_size(kMaximumLogicalExtent);
  const auto encoded = encode(MatrixId::pq_4_2_v1, logical);
  CHECK(encoded);
  if (!encoded) {
    return;
  }
  auto shards = available(encoded.value());
  shards[0].reset();
  shards[5].reset();
  const auto decoded = decode(MatrixId::pq_4_2_v1, logical.size(), shards);
  CHECK(decoded);
  if (decoded) {
    CHECK(decoded.value() == logical);
  }
}

}  // namespace

int main() {
  test_frozen_identifiers_and_matrices();
  test_frozen_vectors();
  test_backend_compatibility_and_recovery();
  test_bounds_and_malformed_inputs();
  test_maximum_extent();

  CHECK(production_engine() == ProductionEngine::native_isa_l ||
        production_engine() == ProductionEngine::isa_l_compatible_tables);
  if (std::getenv("HFS_EXPECT_NATIVE_ISAL") != nullptr) {
    CHECK(production_engine() == ProductionEngine::native_isa_l);
  }
  if (failures != 0) {
    std::cerr << failures << " codec contract checks failed\n";
    return 1;
  }
  std::cout << "codec production/reference compatibility: ok\n";
  return 0;
}
