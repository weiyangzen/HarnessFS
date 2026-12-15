#include <harnessfs/codec/codec.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>

#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

using namespace harnessfs::codec;

constexpr std::uint64_t kDefaultSeed = 0x7b6d'2f19'86a4'c305ULL;
constexpr std::size_t kRandomCasesPerGeometry = 32;

static_assert(geometry(MatrixId::rep2_v1) ==
              Geometry{MatrixId::rep2_v1, Family::rep2, 1, 1});
static_assert(geometry(MatrixId::rep3_v1) ==
              Geometry{MatrixId::rep3_v1, Family::rep3, 1, 2});
static_assert(geometry(MatrixId::xor_2_1_v1) ==
              Geometry{MatrixId::xor_2_1_v1, Family::xor_p, 2, 1});
static_assert(geometry(MatrixId::xor_3_1_v1) ==
              Geometry{MatrixId::xor_3_1_v1, Family::xor_p, 3, 1});
static_assert(geometry(MatrixId::xor_4_1_v1) ==
              Geometry{MatrixId::xor_4_1_v1, Family::xor_p, 4, 1});
static_assert(geometry(MatrixId::pq_2_2_v1) ==
              Geometry{MatrixId::pq_2_2_v1, Family::reed_solomon_pq, 2, 2});
static_assert(geometry(MatrixId::pq_3_2_v1) ==
              Geometry{MatrixId::pq_3_2_v1, Family::reed_solomon_pq, 3, 2});
static_assert(geometry(MatrixId::pq_4_2_v1) ==
              Geometry{MatrixId::pq_4_2_v1, Family::reed_solomon_pq, 4, 2});

class Generator {
 public:
  explicit Generator(std::uint64_t seed) : state_(seed) {}

  [[nodiscard]] std::uint64_t next() noexcept {
    state_ += 0x9e37'79b9'7f4a'7c15ULL;
    std::uint64_t value = state_;
    value = (value ^ (value >> 30U)) * 0xbf58'476d'1ce4'e5b9ULL;
    value = (value ^ (value >> 27U)) * 0x94d0'49bb'1331'11ebULL;
    return value ^ (value >> 31U);
  }

  [[nodiscard]] std::size_t bounded(std::size_t upper_exclusive) noexcept {
    return static_cast<std::size_t>(next() % upper_exclusive);
  }

  [[nodiscard]] Byte byte() noexcept {
    return static_cast<Byte>(next() & 0xffU);
  }

 private:
  std::uint64_t state_;
};

struct Context {
  std::uint64_t seed{};
  MatrixId matrix_id{};
  std::size_t case_index{};
  std::size_t logical_size{};
  unsigned erased_mask{};
  unsigned corrupted_mask{};
};

int failures = 0;

void fail(std::string_view property, const Context& context,
          std::string_view detail = {}) {
  std::cerr << "property failed: " << property << "; seed=0x" << std::hex
            << context.seed << "; matrix=0x"
            << static_cast<std::uint32_t>(context.matrix_id) << std::dec
            << "; case=" << context.case_index
            << "; logical_size=" << context.logical_size
            << "; erased_mask=" << context.erased_mask
            << "; corrupted_mask=" << context.corrupted_mask;
  if (!detail.empty()) {
    std::cerr << "; " << detail;
  }
  std::cerr << '\n';
  ++failures;
}

std::optional<std::uint64_t> parse_seed(std::string_view text) {
  int base = 10;
  if (text.starts_with("0x") || text.starts_with("0X")) {
    text.remove_prefix(2);
    base = 16;
  }
  if (text.empty()) {
    return std::nullopt;
  }
  std::uint64_t seed = 0;
  const auto parsed =
      std::from_chars(text.data(), text.data() + text.size(), seed, base);
  if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) {
    return std::nullopt;
  }
  return seed;
}

std::uint64_t selected_seed() {
  const char* text = std::getenv("HFS_CODEC_PROPERTY_SEED");
  if (text == nullptr) {
    return kDefaultSeed;
  }
  const auto parsed = parse_seed(text);
  if (!parsed) {
    std::cerr << "HFS_CODEC_PROPERTY_SEED must be a decimal or 0x-prefixed "
                 "64-bit integer\n";
    std::exit(2);
  }
  return *parsed;
}

Bytes generated_payload(Generator& generator, std::size_t size) {
  Bytes logical(size);
  for (auto& value : logical) {
    value = generator.byte();
  }
  return logical;
}

std::vector<std::optional<Shard>> available(const EncodedStripe& stripe) {
  std::vector<std::optional<Shard>> shards;
  shards.reserve(stripe.shards.size());
  for (const auto& shard : stripe.shards) {
    shards.emplace_back(shard);
  }
  return shards;
}

void apply_erasure_mask(std::vector<std::optional<Shard>>& shards,
                        unsigned erased_mask) {
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if ((erased_mask & (1U << index)) != 0) {
      shards[index].reset();
    }
  }
}

void apply_corruption_mask(std::vector<std::optional<Shard>>& shards,
                           unsigned corrupted_mask, Generator& generator) {
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if ((corrupted_mask & (1U << index)) == 0) {
      continue;
    }
    auto& shard = *shards[index];
    const std::size_t first_offset = generator.bounded(shard.size());
    shard[first_offset] ^=
        static_cast<Byte>(1U + generator.bounded(
                                   std::numeric_limits<Byte>::max()));
    if (shard.size() > 1U && (generator.next() & 1U) != 0) {
      std::size_t second_offset = generator.bounded(shard.size() - 1U);
      if (second_offset >= first_offset) {
        ++second_offset;
      }
      shard[second_offset] ^=
          static_cast<Byte>(1U + generator.bounded(
                                     std::numeric_limits<Byte>::max()));
    }
  }
}

bool is_exact(const Result<Bytes>& decoded, const Bytes& logical) {
  return decoded && decoded.value() == logical;
}

bool is_exact(const Result<EncodedStripe>& reconstructed,
              const EncodedStripe& encoded) {
  return reconstructed && reconstructed.value() == encoded;
}

void expect_exact_on_both_backends(
    const Context& context, const Bytes& logical, const EncodedStripe& encoded,
    std::span<const std::optional<Shard>> shards, std::string_view property) {
  const auto decoded_production =
      decode(context.matrix_id, logical.size(), shards, Backend::production);
  const auto decoded_portable =
      decode(context.matrix_id, logical.size(), shards, Backend::portable);
  const auto repaired_production = reconstruct(
      context.matrix_id, logical.size(), shards, Backend::production);
  const auto repaired_portable = reconstruct(
      context.matrix_id, logical.size(), shards, Backend::portable);
  if (!is_exact(decoded_production, logical) ||
      !is_exact(decoded_portable, logical) ||
      !is_exact(repaired_production, encoded) ||
      !is_exact(repaired_portable, encoded)) {
    fail(property, context, "production/portable recovery was not exact");
  }
}

void expect_rejected_on_both_backends(
    const Context& context, std::span<const std::optional<Shard>> shards,
    std::string_view property) {
  const auto decoded_production = decode(
      context.matrix_id, context.logical_size, shards, Backend::production);
  const auto decoded_portable = decode(
      context.matrix_id, context.logical_size, shards, Backend::portable);
  const auto repaired_production = reconstruct(
      context.matrix_id, context.logical_size, shards, Backend::production);
  const auto repaired_portable = reconstruct(
      context.matrix_id, context.logical_size, shards, Backend::portable);
  if (decoded_production || decoded_portable || repaired_production ||
      repaired_portable) {
    fail(property, context, "an unverified value was returned");
  }
}

void check_payload(std::uint64_t seed, const Geometry& geometry,
                   std::size_t case_index, const Bytes& logical,
                   Generator& generator) {
  Context context{seed, geometry.matrix_id, case_index, logical.size(), 0, 0};
  const auto production =
      encode(geometry.matrix_id, logical, Backend::production);
  const auto portable = encode(geometry.matrix_id, logical, Backend::portable);
  if (!production || !portable || production.value() != portable.value()) {
    fail("production and portable encoders agree", context);
    return;
  }
  const auto& encoded = production.value();
  const unsigned combination_count = 1U << geometry.total_shards();

  static const IsaLErasureCodec port_codec(Backend::production);
  harnessfs::platform::ports::CodecGeometry port_geom{};
  switch (geometry.family) {
    case Family::rep2:
      port_geom.family = harnessfs::platform::ports::CodecFamily::rep2;
      break;
    case Family::rep3:
      port_geom.family = harnessfs::platform::ports::CodecFamily::rep3;
      break;
    case Family::xor_p:
      port_geom.family = harnessfs::platform::ports::CodecFamily::xor_p;
      break;
    case Family::reed_solomon_pq:
      port_geom.family =
          harnessfs::platform::ports::CodecFamily::reed_solomon_pq;
      break;
  }
  port_geom.k = geometry.data_shards;
  port_geom.m = geometry.parity_shards;
  if (case_index < 4) {
    const auto port_enc = port_codec.encode(port_geom, logical);
    if (!port_enc || port_enc.value().shards != encoded.shards) {
      fail("ErasureCodecPort matches codec::encode", context);
    }
    std::vector<std::optional<Shard>> data_only(geometry.total_shards());
    for (std::size_t i = 0; i != geometry.data_shards; ++i) {
      data_only[i] = encoded.shards[i];
    }
    const auto port_dec =
        port_codec.decode(port_geom, logical.size(), data_only);
    const auto port_ver =
        port_codec.verify_stripe(port_geom, logical.size(), data_only);
    if (!port_dec || port_dec.value() != logical || !port_ver ||
        !port_ver.value().consistent || !port_ver.value().zero_padding_valid) {
      fail("ErasureCodecPort healthy data-only decode/verify", context);
    }
  }

  // Every erasure set inside the advertised tolerance must return the original
  // bytes and the byte-for-byte canonical stripe.
  for (unsigned erased = 0; erased != combination_count; ++erased) {
    context.erased_mask = erased;
    context.corrupted_mask = 0;
    auto shards = available(encoded);
    apply_erasure_mask(shards, erased);
    if (std::popcount(erased) <= geometry.parity_shards) {
      expect_exact_on_both_backends(context, logical, encoded, shards,
                                    "allowed erasures recover exactly");
    } else {
      expect_rejected_on_both_backends(context, shards,
                                       "excess erasures are rejected");
    }
  }

  // Enumerate every disjoint erasure/corruption assignment whose total bad
  // shards is within tolerance.  A corrupt shard is first left present to
  // prove no decoder emits unverified bytes, then removed as checksum
  // verification would do and treated as an erasure for exact recovery.
  for (unsigned erased = 0; erased != combination_count; ++erased) {
    for (unsigned corrupted = 1; corrupted != combination_count;
         ++corrupted) {
      if ((erased & corrupted) != 0 ||
          std::popcount(erased) + std::popcount(corrupted) >
              geometry.parity_shards) {
        continue;
      }
      context.erased_mask = erased;
      context.corrupted_mask = corrupted;
      auto unverified = available(encoded);
      apply_erasure_mask(unverified, erased);
      apply_corruption_mask(unverified, corrupted, generator);
      expect_rejected_on_both_backends(
          context, unverified, "present corruption is rejected");

      auto verified = std::move(unverified);
      apply_erasure_mask(verified, corrupted);
      expect_exact_on_both_backends(
          context, logical, encoded, verified,
          "verified corruption degrades to recoverable erasure");
    }
  }
}

std::size_t generated_size(const Geometry& geometry, std::size_t case_index,
                           Generator& generator) {
  constexpr std::array<std::size_t, 17> boundary_sizes{
      1,  2,  3,  4,  5,  7,  8,   15,  16,
      17, 31, 32, 33, 63, 64, 65, 4097,
  };
  if (case_index < boundary_sizes.size()) {
    return boundary_sizes[case_index];
  }

  // Bias cases around a multiple of k so both padded and unpadded stripes are
  // generated for every geometry while still exploring arbitrary sizes.
  const std::size_t multiple = 1U + generator.bounded(2048);
  const std::size_t base = multiple * geometry.data_shards;
  const std::size_t adjustment = generator.bounded(3);
  if (adjustment == 0 && base > 1U) {
    return base - 1U;
  }
  if (adjustment == 2) {
    return base + 1U;
  }
  return base;
}

void run_properties(std::uint64_t seed) {
  Generator generator(seed);
  for (const auto geometry : kSupportedGeometries) {
    for (std::size_t case_index = 0; case_index != kRandomCasesPerGeometry;
         ++case_index) {
      const std::size_t size =
          generated_size(geometry, case_index, generator);
      const auto logical = generated_payload(generator, size);
      check_payload(seed, geometry, case_index, logical, generator);
    }
  }
}

}  // namespace

int main() {
  const std::uint64_t seed = selected_seed();
  run_properties(seed);

  if (std::getenv("HFS_EXPECT_NATIVE_ISAL") != nullptr &&
      production_engine() != ProductionEngine::native_isa_l) {
    std::cerr << "property failed: native ISA-L dispatch was requested but not "
                 "selected\n";
    ++failures;
  }
  if (failures != 0) {
    std::cerr << failures << " codec property checks failed; rerun with "
              << "HFS_CODEC_PROPERTY_SEED=0x" << std::hex << seed << std::dec
              << '\n';
    return 1;
  }
  std::cout << "codec erasure/corruption properties: ok; seed=0x" << std::hex
            << seed << std::dec << "; cases="
            << kSupportedGeometries.size() * kRandomCasesPerGeometry << '\n';
  return 0;
}
