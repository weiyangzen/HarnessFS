#include <harnessfs/format/formats.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs::format;

constexpr Byte kPersistentGolden[] = {
#include "../../fixtures/formats/persistent_v1.inc"
};
constexpr Byte kWireV11Golden[] = {
#include "../../fixtures/formats/wire_v1_1.inc"
};
constexpr Byte kWireV10Golden[] = {
#include "../../fixtures/formats/wire_v1_0.inc"
};
constexpr Byte kReceiptGolden[] = {
#include "../../fixtures/formats/receipt_v1.inc"
};
constexpr Byte kPlacementGolden[] = {
#include "../../fixtures/formats/placement_map_v1.inc"
};
constexpr Byte kRaftGolden[] = {
#include "../../fixtures/formats/raft_command_v1.inc"
};
constexpr std::array<Byte, 9> kCrc32cCheck{
    '1', '2', '3', '4', '5', '6', '7', '8', '9'};
static_assert(checksum_crc32c(kCrc32cCheck) == 0xe306'9283U);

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
void expect_error(const Result<T>& result, FormatErrc code, int line) {
  if (result || result.error().code != code) {
    std::cerr << "line " << line << ": expected " << to_string(code)
              << ", got "
              << (result ? "success" : to_string(result.error().code)) << '\n';
    ++failures;
  }
}

#define EXPECT_ERROR(result, code) expect_error((result), (code), __LINE__)

template <std::size_t N>
std::array<Byte, N> filled(Byte first) {
  std::array<Byte, N> value{};
  for (std::size_t index = 0; index != N; ++index) {
    value[index] = static_cast<Byte>(first + index);
  }
  return value;
}

template <std::size_t N>
Bytes bytes_of(const Byte (&value)[N]) {
  return Bytes(std::begin(value), std::end(value));
}

PersistentHeader persistent_sample() {
  PersistentHeader value;
  value.cluster_uuid = filled<16>(0x10);
  value.object_id = filled<32>(0x20);
  value.data_generation = 7;
  value.extent_index = 3;
  value.layout_epoch = 9;
  value.k = 3;
  value.m = 1;
  value.shard_index = 2;
  value.codec = Codec::xor_p;
  value.logical_length = 3 * 1024 * 1024;
  value.payload_length = 1024 * 1024;
  value.payload_blake3 = filled<32>(0x40);
  return value;
}

WireEnvelope wire_sample(SchemaVersion version = kWireVersion) {
  WireEnvelope value;
  value.version = version;
  value.cluster_uuid = filled<16>(0x10);
  value.peer_uuid = filled<16>(0x50);
  value.request_uuid = filled<16>(0x60);
  value.sequence = version.minor == 0 ? 41 : 42;
  value.message_type = WireMessageType::storage_write;
  value.flags = 1;
  if (version.minor == 0) {
    value.body = {0x6f, 0x6c, 0x64};
  } else {
    value.required_features = 2;
    value.optional_features = 4;
    value.body = {0xde, 0xad, 0xbe, 0xef};
  }
  return value;
}

DurableReceipt receipt_sample() {
  DurableReceipt value;
  value.cluster_uuid = filled<16>(0x10);
  value.object_id = filled<32>(0x20);
  value.data_generation = 7;
  value.extent_index = 3;
  value.layout_epoch = 9;
  value.storage_node_uuid = filled<16>(0x70);
  value.device_uuid = filled<16>(0x80);
  value.shard_index = 2;
  value.k = 3;
  value.m = 1;
  value.payload_length = 1024 * 1024;
  value.payload_blake3 = filled<32>(0x40);
  value.seal_sequence = 99;
  return value;
}

PlacementMap placement_sample() {
  PlacementMap value;
  value.cluster_uuid = filled<16>(0x10);
  value.placement_epoch = 11;
  value.committed_raft_index = 22;
  value.required_format_features = 8;
  value.signer_uuid = filled<16>(0x90);

  PlacementEntry first;
  first.node_uuid = filled<16>(0xa0);
  first.device_uuid = filled<16>(0xb0);
  first.failure_domain_uuid = filled<16>(0xc0);
  first.capacity_bytes = 1'000'000'000;
  first.available_bytes = 700'000'000;
  first.weight = 1000;
  first.state = PlacementState::eligible;

  PlacementEntry second;
  second.node_uuid = filled<16>(0xd0);
  second.device_uuid = filled<16>(0xe0);
  second.failure_domain_uuid = filled<16>(0xf0);
  second.capacity_bytes = 2'000'000'000;
  second.available_bytes = 1'200'000'000;
  second.weight = 900;
  second.state = PlacementState::draining;

  value.entries = {first, second};
  value.signature = filled<64>(1);
  return value;
}

RaftCommand raft_sample() {
  RaftCommand value;
  value.cluster_uuid = filled<16>(0x10);
  value.client_uuid = filled<16>(0x60);
  value.session_epoch = 5;
  value.request_sequence = 44;
  value.kind = RaftCommandKind::rename;
  value.required_features = 16;
  value.body = {1, 2, 3, 4, 5};
  return value;
}

void rewrite_crc(Bytes& bytes) {
  CHECK(bytes.size() >= 4);
  const std::size_t offset = bytes.size() - 4;
  const auto crc = checksum_crc32c(std::span<const Byte>(bytes).first(offset));
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes[offset + shift / 8] = static_cast<Byte>(crc >> shift);
  }
}

void write_u32(Bytes& bytes, std::size_t offset, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes[offset + shift / 8] = static_cast<Byte>(value >> shift);
  }
}

void test_golden_round_trips() {
  const auto persistent_bytes = bytes_of(kPersistentGolden);
  const auto persistent_encoded = encode_persistent(persistent_sample());
  CHECK(persistent_encoded);
  CHECK(persistent_encoded.value() == persistent_bytes);
  const auto persistent_decoded = decode_persistent(persistent_bytes);
  CHECK(persistent_decoded);
  CHECK(persistent_decoded.value() == persistent_sample());
  CHECK(encode_persistent(persistent_decoded.value()).value() ==
        persistent_bytes);

  const auto wire_v11_bytes = bytes_of(kWireV11Golden);
  const auto wire_v11_encoded = encode_wire(wire_sample());
  CHECK(wire_v11_encoded);
  CHECK(wire_v11_encoded.value() == wire_v11_bytes);
  const auto wire_v11_decoded = decode_wire(wire_v11_bytes, 2);
  CHECK(wire_v11_decoded);
  CHECK(wire_v11_decoded.value() == wire_sample());
  CHECK(encode_wire(wire_v11_decoded.value()).value() == wire_v11_bytes);

  const auto wire_v10_bytes = bytes_of(kWireV10Golden);
  const auto wire_v10_value = wire_sample({1, 0});
  const auto wire_v10_encoded = encode_wire(wire_v10_value);
  CHECK(wire_v10_encoded);
  CHECK(wire_v10_encoded.value() == wire_v10_bytes);
  const auto wire_v10_decoded = decode_wire(wire_v10_bytes);
  CHECK(wire_v10_decoded);
  CHECK(wire_v10_decoded.value() == wire_v10_value);
  CHECK(encode_wire(wire_v10_decoded.value()).value() == wire_v10_bytes);

  const auto receipt_bytes = bytes_of(kReceiptGolden);
  const auto receipt_encoded = encode_receipt(receipt_sample());
  CHECK(receipt_encoded);
  CHECK(receipt_encoded.value() == receipt_bytes);
  const auto receipt_decoded = decode_receipt(receipt_bytes);
  CHECK(receipt_decoded);
  CHECK(receipt_decoded.value() == receipt_sample());
  CHECK(encode_receipt(receipt_decoded.value()).value() == receipt_bytes);

  const auto placement_bytes = bytes_of(kPlacementGolden);
  const auto placement_encoded = encode_placement_map(placement_sample());
  CHECK(placement_encoded);
  CHECK(placement_encoded.value() == placement_bytes);
  const auto placement_decoded = decode_placement_map(placement_bytes, 8);
  CHECK(placement_decoded);
  CHECK(placement_decoded.value() == placement_sample());
  CHECK(encode_placement_map(placement_decoded.value()).value() ==
        placement_bytes);

  const auto raft_bytes = bytes_of(kRaftGolden);
  const auto raft_encoded = encode_raft_command(raft_sample());
  CHECK(raft_encoded);
  CHECK(raft_encoded.value() == raft_bytes);
  const auto raft_decoded = decode_raft_command(raft_bytes, 16);
  CHECK(raft_decoded);
  CHECK(raft_decoded.value() == raft_sample());
  CHECK(encode_raft_command(raft_decoded.value()).value() == raft_bytes);

  CHECK(encode_persistent(persistent_sample()).value() ==
        encode_persistent(persistent_sample()).value());
  CHECK(encode_placement_map(placement_sample()).value() ==
        encode_placement_map(placement_sample()).value());
}

template <class Decoder>
void expect_all_prefixes_truncated(const Bytes& bytes, Decoder decoder) {
  for (std::size_t size = 0; size != bytes.size(); ++size) {
    const auto result = decoder(std::span<const Byte>(bytes.data(), size));
    if (result || result.error().code != FormatErrc::truncated) {
      std::cerr << "prefix " << size << " did not fail as truncated\n";
      ++failures;
      return;
    }
  }
}

void test_truncation() {
  expect_all_prefixes_truncated(bytes_of(kPersistentGolden), decode_persistent);
  expect_all_prefixes_truncated(bytes_of(kWireV11Golden),
                                [](auto bytes) { return decode_wire(bytes, 2); });
  expect_all_prefixes_truncated(bytes_of(kWireV10Golden),
                                [](auto bytes) { return decode_wire(bytes); });
  expect_all_prefixes_truncated(bytes_of(kReceiptGolden), decode_receipt);
  expect_all_prefixes_truncated(
      bytes_of(kPlacementGolden),
      [](auto bytes) { return decode_placement_map(bytes, 8); });
  expect_all_prefixes_truncated(
      bytes_of(kRaftGolden),
      [](auto bytes) { return decode_raft_command(bytes, 16); });
}

void test_explicit_compatibility_failures() {
  auto persistent = bytes_of(kPersistentGolden);
  persistent[4] = 2;
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::unsupported_version);

  auto wire = bytes_of(kWireV11Golden);
  wire[6] = 2;
  EXPECT_ERROR(decode_wire(wire, 2), FormatErrc::unsupported_version);

  auto receipt = bytes_of(kReceiptGolden);
  receipt[4] = 2;
  EXPECT_ERROR(decode_receipt(receipt), FormatErrc::unsupported_version);

  auto placement = bytes_of(kPlacementGolden);
  placement[6] = 1;
  EXPECT_ERROR(decode_placement_map(placement, 8),
               FormatErrc::unsupported_version);

  auto raft = bytes_of(kRaftGolden);
  raft[4] = 2;
  EXPECT_ERROR(decode_raft_command(raft, 16),
               FormatErrc::unsupported_version);

  EXPECT_ERROR(decode_wire(bytes_of(kWireV11Golden)),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_placement_map(bytes_of(kPlacementGolden)),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_raft_command(bytes_of(kRaftGolden)),
               FormatErrc::unsupported_feature);
  CHECK(decode_wire(bytes_of(kWireV10Golden)));
}

void test_malformed_frames() {
  auto persistent = bytes_of(kPersistentGolden);
  persistent[0] ^= 1;
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::bad_magic);

  persistent = bytes_of(kPersistentGolden);
  persistent[20] ^= 1;
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::checksum_mismatch);

  persistent = bytes_of(kPersistentGolden);
  persistent.push_back(0);
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::trailing_bytes);

  persistent = bytes_of(kPersistentGolden);
  write_u32(persistent, 92, 1);
  rewrite_crc(persistent);
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::length_mismatch);

  persistent = bytes_of(kPersistentGolden);
  persistent[87] = 99;
  rewrite_crc(persistent);
  EXPECT_ERROR(decode_persistent(persistent), FormatErrc::invalid_field);

  auto wire = bytes_of(kWireV11Golden);
  write_u32(wire, 8, kMaximumWireBody + 81);
  EXPECT_ERROR(decode_wire(wire, 2), FormatErrc::size_limit);

  wire = bytes_of(kWireV11Golden);
  write_u32(wire, 88, 9);
  rewrite_crc(wire);
  EXPECT_ERROR(decode_wire(wire, 2), FormatErrc::length_mismatch);

  auto receipt = bytes_of(kReceiptGolden);
  receipt[119] = 1;
  rewrite_crc(receipt);
  EXPECT_ERROR(decode_receipt(receipt), FormatErrc::noncanonical);

  auto placement = bytes_of(kPlacementGolden);
  std::swap_ranges(placement.begin() + 70, placement.begin() + 139,
                   placement.begin() + 139);
  rewrite_crc(placement);
  EXPECT_ERROR(decode_placement_map(placement, 8), FormatErrc::noncanonical);

  placement = bytes_of(kPlacementGolden);
  placement[68] = 3;
  rewrite_crc(placement);
  EXPECT_ERROR(decode_placement_map(placement, 8),
               FormatErrc::length_mismatch);

  auto raft = bytes_of(kRaftGolden);
  raft[60] = 0;
  raft[61] = 0;
  rewrite_crc(raft);
  EXPECT_ERROR(decode_raft_command(raft, 16), FormatErrc::invalid_field);
}

void test_encoder_rejection() {
  auto persistent = persistent_sample();
  persistent.data_generation = 0;
  EXPECT_ERROR(encode_persistent(persistent), FormatErrc::invalid_field);
  persistent = persistent_sample();
  persistent.version = {1, 1};
  EXPECT_ERROR(encode_persistent(persistent),
               FormatErrc::unsupported_version);

  auto wire = wire_sample({1, 0});
  wire.required_features = 1;
  EXPECT_ERROR(encode_wire(wire), FormatErrc::invalid_field);

  auto receipt = receipt_sample();
  receipt.shard_index = 4;
  EXPECT_ERROR(encode_receipt(receipt), FormatErrc::invalid_field);

  auto placement = placement_sample();
  std::reverse(placement.entries.begin(), placement.entries.end());
  EXPECT_ERROR(encode_placement_map(placement), FormatErrc::noncanonical);
  placement = placement_sample();
  placement.entries[1].device_uuid = placement.entries[0].device_uuid;
  EXPECT_ERROR(encode_placement_map(placement), FormatErrc::invalid_field);

  auto raft = raft_sample();
  raft.body.resize(static_cast<std::size_t>(kMaximumRaftCommandBody) + 1);
  EXPECT_ERROR(encode_raft_command(raft), FormatErrc::size_limit);
}

}  // namespace

int main() {
  test_golden_round_trips();
  test_truncation();
  test_explicit_compatibility_failures();
  test_malformed_frames();
  test_encoder_rejection();
  if (failures != 0) {
    std::cerr << failures << " format contract check(s) failed\n";
    return 1;
  }
  std::cout << "HarnessFS format contracts: ok\n";
  return 0;
}
