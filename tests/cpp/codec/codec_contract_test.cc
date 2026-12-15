#include <harnessfs/codec/codec.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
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

void test_erasure_codec_port_and_threads() {
  namespace ports = harnessfs::platform::ports;
  auto port = make_erasure_codec();
  CHECK(port != nullptr);

  const auto logical = input_of_size(4097);
  const std::array<ports::CodecGeometry, 4> geoms{{
      {ports::CodecFamily::rep2, 1, 1, {}, {}},
      {ports::CodecFamily::rep3, 1, 2, {}, {}},
      {ports::CodecFamily::xor_p, 3, 1, {}, {}},
      {ports::CodecFamily::reed_solomon_pq, 4, 2, {}, {}},
  }};
  for (const auto& g : geoms) {
    auto enc = port->encode(g, logical);
    CHECK(enc);
    if (!enc) continue;
    std::vector<std::optional<ports::Bytes>> data_only(g.k + g.m);
    for (std::size_t i = 0; i != g.k; ++i) data_only[i] = enc.value().shards[i];
    auto dec0 = port->decode(g, logical.size(), data_only);
    CHECK(dec0 && dec0.value() == logical);
    auto v0 = port->verify_stripe(g, logical.size(), data_only);
    CHECK(v0 && v0.value().consistent && v0.value().zero_padding_valid &&
          v0.value().healthy_shards == g.k && v0.value().missing_shards == g.m);

    std::vector<std::optional<ports::Bytes>> degraded(g.k + g.m);
    for (std::size_t i = 0; i != g.k + g.m; ++i) degraded[i] = enc.value().shards[i];
    degraded[0].reset();
    auto rec = port->reconstruct(g, logical.size(), degraded);
    CHECK(rec && rec.value() == logical);
    auto vd = port->verify_stripe(g, logical.size(), degraded);
    CHECK(vd && vd.value().consistent && vd.value().healthy_shards == g.k + g.m - 1);

    std::vector<std::optional<ports::Bytes>> full(g.k + g.m);
    for (std::size_t i = 0; i != g.k + g.m; ++i) full[i] = enc.value().shards[i];
    (*full[g.k])[0] ^= 1U;
    auto vp = port->verify_stripe(g, logical.size(), full);
    CHECK(vp && !vp.value().consistent && vp.value().zero_padding_valid);

    if (g.k > 1) {
      std::vector<std::optional<ports::Bytes>> bad_pad = data_only;
      bad_pad[g.k - 1]->back() ^= 1U;
      auto vpad = port->verify_stripe(g, logical.size(), bad_pad);
      CHECK(vpad && !vpad.value().consistent && !vpad.value().zero_padding_valid);
    }

    std::vector<std::optional<ports::Bytes>> too_few(g.k + g.m);
    if (g.k > 1) too_few[0] = enc.value().shards[0];
    auto vfew = port->verify_stripe(g, logical.size(), too_few);
    CHECK(vfew && !vfew.value().consistent && !vfew.value().zero_padding_valid);
  }

  ports::CodecGeometry product{ports::CodecFamily::product_gf256, 4, 2, {2, 2}, {1, 1}};
  auto prod_res = port->encode(product, logical);
  CHECK(!prod_res && prod_res.error().code == ports::PortErrc::unsupported_feature);

  std::vector<std::thread> workers;
  for (int t = 0; t != 4; ++t) {
    workers.emplace_back([&, t]() {
      const auto msg = input_of_size(1025 + static_cast<std::size_t>(t) * 33);
      for (int iter = 0; iter != 8; ++iter) {
        const auto s = encode(MatrixId::pq_4_2_v1, msg);
        CHECK(s);
        if (s) {
          std::vector<std::optional<Shard>> d_only(6);
          for (std::size_t i = 0; i != 4; ++i) d_only[i] = s.value().shards[i];
          const auto dec = decode(MatrixId::pq_4_2_v1, msg.size(), d_only);
          CHECK(dec && dec.value() == msg);
        }
      }
    });
  }
  for (auto& w : workers) w.join();
}

int run_benchmark() {
  const auto logical = input_of_size(kMaximumLogicalExtent);
  volatile std::uint64_t sink = 0;

  // Warmup
  for (int i = 0; i != 8; ++i) {
    auto s = encode(MatrixId::pq_4_2_v1, logical);
    if (!s) return 1;
    sink += s.value().shards[4][0] + s.value().shards[5][0];
  }

  constexpr int kEncodeIters = 128;
  const auto enc_t0 = std::chrono::steady_clock::now();
  for (int i = 0; i != kEncodeIters; ++i) {
    auto s = encode(MatrixId::pq_4_2_v1, logical);
    if (!s) return 1;
    sink += s.value().shards[4][static_cast<std::size_t>(i) & 1023U] ^
            s.value().shards[5][static_cast<std::size_t>(i) & 1023U];
  }
  const auto enc_t1 = std::chrono::steady_clock::now();
  const double enc_sec =
      std::chrono::duration<double>(enc_t1 - enc_t0).count();
  const double enc_gbps =
      (static_cast<double>(logical.size()) * kEncodeIters) /
      (enc_sec * 1'000'000'000.0);

  auto base = encode(MatrixId::pq_4_2_v1, logical);
  if (!base) return 1;
  std::vector<std::optional<Shard>> data_only(6);
  for (std::size_t i = 0; i != 4; ++i) data_only[i] = base.value().shards[i];

  for (int i = 0; i != 8; ++i) {
    auto d = decode(MatrixId::pq_4_2_v1, logical.size(), data_only);
    if (!d) return 1;
    sink += d.value()[0];
  }

  constexpr int kDecodeIters = 256;
  const auto dec_t0 = std::chrono::steady_clock::now();
  for (int i = 0; i != kDecodeIters; ++i) {
    auto d = decode(MatrixId::pq_4_2_v1, logical.size(), data_only);
    if (!d) return 1;
    sink += d.value()[static_cast<std::size_t>(i) & 1023U];
  }
  const auto dec_t1 = std::chrono::steady_clock::now();
  const double dec_sec =
      std::chrono::duration<double>(dec_t1 - dec_t0).count();
  const double dec_gbps =
      (static_cast<double>(logical.size()) * kDecodeIters) /
      (dec_sec * 1'000'000'000.0);

  std::cout << "pq_4_2_v1 4MiB single-core: encode=" << enc_gbps
            << " GB/s, healthy_decode=" << dec_gbps
            << " GB/s (sink=" << sink << ")\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1 && std::string_view(argv[1]) == "--benchmark") {
    return run_benchmark();
  }
  test_frozen_identifiers_and_matrices();
  test_frozen_vectors();
  test_backend_compatibility_and_recovery();
  test_bounds_and_malformed_inputs();
  test_maximum_extent();
  test_erasure_codec_port_and_threads();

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
