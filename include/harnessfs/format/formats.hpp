#pragma once

#include "schemas.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace harnessfs::format {

inline constexpr std::array<Byte, 4> kPersistentMagic{'H', 'F', 'S', 'P'};
inline constexpr std::array<Byte, 4> kWireMagic{'H', 'F', 'S', 'W'};
inline constexpr std::array<Byte, 4> kReceiptMagic{'H', 'F', 'S', 'R'};
inline constexpr std::array<Byte, 4> kPlacementMapMagic{'H', 'F', 'S', 'M'};
inline constexpr std::array<Byte, 4> kRaftCommandMagic{'H', 'F', 'S', 'C'};

inline std::uint32_t checksum_crc32c(std::span<const Byte> bytes) noexcept {
  return harnessfs::platform::crypto::crc32c(bytes);
}

namespace detail {

inline constexpr std::size_t kPersistentPayloadSize = 116;
inline constexpr std::size_t kReceiptPayloadSize = 152;
inline constexpr std::size_t kPlacementEntrySize = 69;
inline constexpr std::size_t kPlacementFixedPayloadSize = 122;
inline constexpr std::size_t kWireV10FixedPayloadSize = 64;
inline constexpr std::size_t kWireV11FixedPayloadSize = 80;
inline constexpr std::size_t kRaftFixedPayloadSize = 62;

inline std::uint64_t packed_version(SchemaVersion version) noexcept {
  return static_cast<std::uint64_t>(version.major) << 16U | version.minor;
}

inline FormatError require_exact_version(SchemaVersion version,
                                         SchemaVersion expected) {
  if (version != expected) {
    return {FormatErrc::unsupported_version, 4, packed_version(version)};
  }
  return {};
}

inline FormatError require_wire_version(SchemaVersion version) {
  if (version.major != kWireVersion.major || version.minor > kWireVersion.minor ||
      version.minor + 1U < kWireVersion.minor) {
    return {FormatErrc::unsupported_version, 4, packed_version(version)};
  }
  return {};
}

inline bool known_layout(std::uint8_t k, std::uint8_t m,
                         std::uint8_t shard_index) noexcept {
  return k >= 1 && k <= 4 && m >= 1 && m <= 2 &&
         static_cast<unsigned>(k) + m <= 6 && shard_index < k + m;
}

inline bool codec_matches(Codec codec, std::uint8_t k,
                          std::uint8_t m) noexcept {
  if (k == 1) {
    return (m == 1 && codec == Codec::rep2) ||
           (m == 2 && codec == Codec::rep3);
  }
  return (m == 1 && codec == Codec::xor_p) ||
         (m == 2 && codec == Codec::reed_solomon_pq);
}

inline bool known_message_type(WireMessageType type) noexcept {
  const auto value = static_cast<std::uint16_t>(type);
  return value >= static_cast<std::uint16_t>(WireMessageType::hello) &&
         value <= static_cast<std::uint16_t>(WireMessageType::control);
}

inline bool known_placement_state(PlacementState state) noexcept {
  const auto value = static_cast<std::uint8_t>(state);
  return value >= static_cast<std::uint8_t>(PlacementState::eligible) &&
         value <= static_cast<std::uint8_t>(PlacementState::unavailable);
}

inline bool known_command(RaftCommandKind kind) noexcept {
  const auto value = static_cast<std::uint16_t>(kind);
  return value >= static_cast<std::uint16_t>(RaftCommandKind::create) &&
         value <=
                    static_cast<std::uint16_t>(RaftCommandKind::commit_format_feature);
}

inline FormatError validate(const PersistentHeader& value) {
  if (const auto error = require_exact_version(value.version, kPersistentVersion);
      error.code != FormatErrc::none) {
    return error;
  }
  if (all_zero(value.cluster_uuid) || all_zero(value.object_id) ||
      value.data_generation == 0 || value.layout_epoch == 0 ||
      !known_layout(value.k, value.m, value.shard_index) ||
      !codec_matches(value.codec, value.k, value.m) ||
      value.logical_length == 0 ||
      value.logical_length > kMaximumLogicalRecord ||
      value.payload_length == 0 || all_zero(value.payload_blake3)) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  const auto expected_payload =
      (value.logical_length + value.k - 1U) / value.k;
  if (value.payload_length != expected_payload) {
    return {FormatErrc::length_mismatch, kFramePrefixSize + 80,
            expected_payload};
  }
  return {};
}

inline FormatError validate(const WireEnvelope& value) {
  if (const auto error = require_wire_version(value.version);
      error.code != FormatErrc::none) {
    return error;
  }
  if (all_zero(value.cluster_uuid) || all_zero(value.peer_uuid) ||
      all_zero(value.request_uuid) || value.sequence == 0 ||
      !known_message_type(value.message_type) || (value.flags & 0xfffcU) != 0) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  if (value.version.minor == 0 &&
      (value.required_features != 0 || value.optional_features != 0)) {
    return {FormatErrc::invalid_field, kFramePrefixSize + 60};
  }
  if (value.body.size() > kMaximumWireBody) {
    return {FormatErrc::size_limit, kFramePrefixSize, value.body.size()};
  }
  return {};
}

inline FormatError validate(const DurableReceipt& value) {
  if (const auto error = require_exact_version(value.version, kReceiptVersion);
      error.code != FormatErrc::none) {
    return error;
  }
  if (all_zero(value.cluster_uuid) || all_zero(value.object_id) ||
      value.data_generation == 0 || value.layout_epoch == 0 ||
      all_zero(value.storage_node_uuid) || all_zero(value.device_uuid) ||
      !known_layout(value.k, value.m, value.shard_index) ||
      value.payload_length == 0 || value.payload_length > kMaximumLogicalRecord ||
      all_zero(value.payload_blake3) || value.seal_sequence == 0) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  return {};
}

inline bool entry_less(const PlacementEntry& left,
                       const PlacementEntry& right) noexcept {
  const int node_order = compare(left.node_uuid, right.node_uuid);
  return node_order < 0 ||
         (node_order == 0 && compare(left.device_uuid, right.device_uuid) < 0);
}

inline FormatError validate(const PlacementMap& value) {
  if (const auto error =
          require_exact_version(value.version, kPlacementMapVersion);
      error.code != FormatErrc::none) {
    return error;
  }
  if (all_zero(value.cluster_uuid) || value.placement_epoch == 0 ||
      value.committed_raft_index == 0 || all_zero(value.signer_uuid) ||
      all_zero(value.signature) || value.entries.empty()) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  if (value.entries.size() > kMaximumPlacementEntries) {
    return {FormatErrc::size_limit, kFramePrefixSize + 56,
            value.entries.size()};
  }
  std::vector<std::pair<Uuid, std::size_t>> devices;
  devices.reserve(value.entries.size());
  for (std::size_t index = 0; index != value.entries.size(); ++index) {
    const auto& entry = value.entries[index];
    if (all_zero(entry.node_uuid) || all_zero(entry.device_uuid) ||
        all_zero(entry.failure_domain_uuid) || entry.capacity_bytes == 0 ||
        entry.available_bytes > entry.capacity_bytes || entry.weight == 0 ||
        !known_placement_state(entry.state)) {
      return {FormatErrc::invalid_field,
              kFramePrefixSize + 58 + index * kPlacementEntrySize, index};
    }
    if (index != 0 && !entry_less(value.entries[index - 1], entry)) {
      return {FormatErrc::noncanonical,
              kFramePrefixSize + 58 + index * kPlacementEntrySize, index};
    }
    devices.emplace_back(entry.device_uuid, index);
  }
  std::sort(devices.begin(), devices.end(),
            [](const auto& left, const auto& right) {
              const int ord = compare(left.first, right.first);
              return ord < 0 || (ord == 0 && left.second < right.second);
            });
  for (std::size_t i = 1; i != devices.size(); ++i) {
    if (devices[i].first == devices[i - 1].first) {
      const std::size_t dup_index = devices[i].second;
      return {FormatErrc::invalid_field,
              kFramePrefixSize + 74 + dup_index * kPlacementEntrySize,
              dup_index};
    }
  }
  return {};
}

inline FormatError validate(const RaftCommand& value) {
  if (const auto error =
          require_exact_version(value.version, kRaftCommandVersion);
      error.code != FormatErrc::none) {
    return error;
  }
  if (all_zero(value.cluster_uuid) || all_zero(value.client_uuid) ||
      value.session_epoch == 0 || value.request_sequence == 0 ||
      !known_command(value.kind)) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  if (value.body.size() > kMaximumRaftCommandBody) {
    return {FormatErrc::size_limit, kFramePrefixSize, value.body.size()};
  }
  return {};
}

template <class T>
Result<T> read_failure(const Reader& reader) {
  return Result<T>::failure(FormatErrc::truncated,
                            kFramePrefixSize + reader.position());
}

template <class T>
Result<T> validation_failure(FormatError error) {
  return Result<T>::failure(error.code, error.offset, error.context);
}

}  // namespace detail

inline Result<Bytes> encode_persistent(const PersistentHeader& value) {
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return Result<Bytes>::failure(error.code, error.offset, error.context);
  }
  detail::Writer payload;
  payload.fixed(value.cluster_uuid);
  payload.fixed(value.object_id);
  payload.u64(value.data_generation);
  payload.u64(value.extent_index);
  payload.u64(value.layout_epoch);
  payload.u8(value.k);
  payload.u8(value.m);
  payload.u8(value.shard_index);
  payload.u8(static_cast<std::uint8_t>(value.codec));
  payload.u32(value.logical_length);
  payload.u32(value.payload_length);
  payload.fixed(value.payload_blake3);
  return Result<Bytes>::success(
      detail::encode_frame(kPersistentMagic, value.version, payload.bytes()));
}

inline Result<PersistentHeader> decode_persistent(
    std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kPersistentMagic, {1, 0, 0},
                                    detail::kPersistentPayloadSize);
  if (!frame) {
    return Result<PersistentHeader>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() != detail::kPersistentPayloadSize) {
    return Result<PersistentHeader>::failure(
        FormatErrc::length_mismatch, 8, frame.value().payload.size());
  }
  PersistentHeader value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint8_t codec{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.object_id) ||
      !reader.u64(value.data_generation) || !reader.u64(value.extent_index) ||
      !reader.u64(value.layout_epoch) || !reader.u8(value.k) ||
      !reader.u8(value.m) || !reader.u8(value.shard_index) ||
      !reader.u8(codec) || !reader.u32(value.logical_length) ||
      !reader.u32(value.payload_length) ||
      !reader.fixed(value.payload_blake3)) {
    return detail::read_failure<PersistentHeader>(reader);
  }
  value.codec = static_cast<Codec>(codec);
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return detail::validation_failure<PersistentHeader>(error);
  }
  return Result<PersistentHeader>::success(std::move(value));
}

inline Result<Bytes> encode_wire(const WireEnvelope& value) {
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return Result<Bytes>::failure(error.code, error.offset, error.context);
  }
  detail::Writer payload;
  payload.fixed(value.cluster_uuid);
  payload.fixed(value.peer_uuid);
  payload.fixed(value.request_uuid);
  payload.u64(value.sequence);
  payload.u16(static_cast<std::uint16_t>(value.message_type));
  payload.u16(value.flags);
  if (value.version.minor >= 1) {
    payload.u64(value.required_features);
    payload.u64(value.optional_features);
  }
  payload.u32(static_cast<std::uint32_t>(value.body.size()));
  payload.raw(value.body);
  return Result<Bytes>::success(
      detail::encode_frame(kWireMagic, value.version, payload.bytes()));
}

inline Result<WireEnvelope> decode_wire(std::span<const Byte> input,
                                        std::uint64_t supported_features = 0) {
  auto frame = detail::decode_frame(
      input, kWireMagic, {kWireVersion.major, kWireVersion.minor - 1,
                          kWireVersion.minor},
      detail::kWireV11FixedPayloadSize + kMaximumWireBody);
  if (!frame) {
    return Result<WireEnvelope>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  WireEnvelope value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint16_t type{};
  std::uint32_t body_size{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.peer_uuid) ||
      !reader.fixed(value.request_uuid) || !reader.u64(value.sequence) ||
      !reader.u16(type) || !reader.u16(value.flags)) {
    return detail::read_failure<WireEnvelope>(reader);
  }
  if (value.version.minor >= 1 &&
      (!reader.u64(value.required_features) ||
       !reader.u64(value.optional_features))) {
    return detail::read_failure<WireEnvelope>(reader);
  }
  if (!reader.u32(body_size)) {
    return detail::read_failure<WireEnvelope>(reader);
  }
  if (body_size > kMaximumWireBody) {
    return Result<WireEnvelope>::failure(FormatErrc::size_limit,
                                         detail::kFramePrefixSize +
                                             reader.position() - 4,
                                         body_size);
  }
  if (body_size != reader.remaining()) {
    return Result<WireEnvelope>::failure(
        FormatErrc::length_mismatch,
        detail::kFramePrefixSize + reader.position() - 4, body_size);
  }
  if (!reader.raw(body_size, value.body)) {
    return detail::read_failure<WireEnvelope>(reader);
  }
  value.message_type = static_cast<WireMessageType>(type);
  if (const auto unknown = value.required_features & ~supported_features;
      unknown != 0) {
    return Result<WireEnvelope>::failure(FormatErrc::unsupported_feature,
                                         detail::kFramePrefixSize + 60,
                                         unknown);
  }
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return detail::validation_failure<WireEnvelope>(error);
  }
  return Result<WireEnvelope>::success(std::move(value));
}

inline Result<Bytes> encode_receipt(const DurableReceipt& value) {
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return Result<Bytes>::failure(error.code, error.offset, error.context);
  }
  detail::Writer payload;
  payload.fixed(value.cluster_uuid);
  payload.fixed(value.object_id);
  payload.u64(value.data_generation);
  payload.u64(value.extent_index);
  payload.u64(value.layout_epoch);
  payload.fixed(value.storage_node_uuid);
  payload.fixed(value.device_uuid);
  payload.u8(value.shard_index);
  payload.u8(value.k);
  payload.u8(value.m);
  payload.u8(0);
  payload.u32(value.payload_length);
  payload.fixed(value.payload_blake3);
  payload.u64(value.seal_sequence);
  return Result<Bytes>::success(
      detail::encode_frame(kReceiptMagic, value.version, payload.bytes()));
}

inline Result<DurableReceipt> decode_receipt(std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kReceiptMagic, {1, 0, 0},
                                    detail::kReceiptPayloadSize);
  if (!frame) {
    return Result<DurableReceipt>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() != detail::kReceiptPayloadSize) {
    return Result<DurableReceipt>::failure(
        FormatErrc::length_mismatch, 8, frame.value().payload.size());
  }
  DurableReceipt value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint8_t reserved{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.object_id) ||
      !reader.u64(value.data_generation) || !reader.u64(value.extent_index) ||
      !reader.u64(value.layout_epoch) ||
      !reader.fixed(value.storage_node_uuid) ||
      !reader.fixed(value.device_uuid) || !reader.u8(value.shard_index) ||
      !reader.u8(value.k) || !reader.u8(value.m) || !reader.u8(reserved) ||
      !reader.u32(value.payload_length) ||
      !reader.fixed(value.payload_blake3) ||
      !reader.u64(value.seal_sequence)) {
    return detail::read_failure<DurableReceipt>(reader);
  }
  if (reserved != 0) {
    return Result<DurableReceipt>::failure(FormatErrc::noncanonical,
                                           detail::kFramePrefixSize + 107,
                                           reserved);
  }
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return detail::validation_failure<DurableReceipt>(error);
  }
  return Result<DurableReceipt>::success(std::move(value));
}

inline Result<Bytes> encode_placement_map(const PlacementMap& value) {
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return Result<Bytes>::failure(error.code, error.offset, error.context);
  }
  detail::Writer payload;
  payload.fixed(value.cluster_uuid);
  payload.u64(value.placement_epoch);
  payload.u64(value.committed_raft_index);
  payload.u64(value.required_format_features);
  payload.fixed(value.signer_uuid);
  payload.u16(static_cast<std::uint16_t>(value.entries.size()));
  for (const auto& entry : value.entries) {
    payload.fixed(entry.node_uuid);
    payload.fixed(entry.device_uuid);
    payload.fixed(entry.failure_domain_uuid);
    payload.u64(entry.capacity_bytes);
    payload.u64(entry.available_bytes);
    payload.u32(entry.weight);
    payload.u8(static_cast<std::uint8_t>(entry.state));
  }
  payload.fixed(value.signature);
  return Result<Bytes>::success(detail::encode_frame(
      kPlacementMapMagic, value.version, payload.bytes()));
}

inline Result<PlacementMap> decode_placement_map(
    std::span<const Byte> input, std::uint64_t supported_format_features = 0) {
  constexpr auto maximum = detail::kPlacementFixedPayloadSize +
                           detail::kPlacementEntrySize *
                               kMaximumPlacementEntries;
  auto frame = detail::decode_frame(input, kPlacementMapMagic, {1, 0, 0},
                                    maximum);
  if (!frame) {
    return Result<PlacementMap>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  PlacementMap value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint16_t entry_count{};
  if (!reader.fixed(value.cluster_uuid) || !reader.u64(value.placement_epoch) ||
      !reader.u64(value.committed_raft_index) ||
      !reader.u64(value.required_format_features) ||
      !reader.fixed(value.signer_uuid) || !reader.u16(entry_count)) {
    return detail::read_failure<PlacementMap>(reader);
  }
  if (entry_count == 0 || entry_count > kMaximumPlacementEntries) {
    return Result<PlacementMap>::failure(FormatErrc::size_limit,
                                         detail::kFramePrefixSize + 56,
                                         entry_count);
  }
  const std::size_t expected_remaining =
      static_cast<std::size_t>(entry_count) * detail::kPlacementEntrySize +
      value.signature.size();
  if (reader.remaining() != expected_remaining) {
    return Result<PlacementMap>::failure(
        FormatErrc::length_mismatch,
        detail::kFramePrefixSize + reader.position(), expected_remaining);
  }
  value.entries.reserve(entry_count);
  for (std::uint16_t index = 0; index != entry_count; ++index) {
    PlacementEntry entry;
    std::uint8_t state{};
    if (!reader.fixed(entry.node_uuid) || !reader.fixed(entry.device_uuid) ||
        !reader.fixed(entry.failure_domain_uuid) ||
        !reader.u64(entry.capacity_bytes) ||
        !reader.u64(entry.available_bytes) || !reader.u32(entry.weight) ||
        !reader.u8(state)) {
      return detail::read_failure<PlacementMap>(reader);
    }
    entry.state = static_cast<PlacementState>(state);
    value.entries.push_back(entry);
  }
  if (!reader.fixed(value.signature)) {
    return detail::read_failure<PlacementMap>(reader);
  }
  if (const auto unknown =
          value.required_format_features & ~supported_format_features;
      unknown != 0) {
    return Result<PlacementMap>::failure(FormatErrc::unsupported_feature,
                                         detail::kFramePrefixSize + 32,
                                         unknown);
  }
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return detail::validation_failure<PlacementMap>(error);
  }
  return Result<PlacementMap>::success(std::move(value));
}

inline Result<Bytes> encode_raft_command(const RaftCommand& value) {
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return Result<Bytes>::failure(error.code, error.offset, error.context);
  }
  detail::Writer payload;
  payload.fixed(value.cluster_uuid);
  payload.fixed(value.client_uuid);
  payload.u64(value.session_epoch);
  payload.u64(value.request_sequence);
  payload.u16(static_cast<std::uint16_t>(value.kind));
  payload.u64(value.required_features);
  payload.u32(static_cast<std::uint32_t>(value.body.size()));
  payload.raw(value.body);
  return Result<Bytes>::success(detail::encode_frame(
      kRaftCommandMagic, value.version, payload.bytes()));
}

inline Result<RaftCommand> decode_raft_command(
    std::span<const Byte> input, std::uint64_t supported_features = 0) {
  auto frame = detail::decode_frame(
      input, kRaftCommandMagic, {1, 0, 0},
      detail::kRaftFixedPayloadSize + kMaximumRaftCommandBody);
  if (!frame) {
    return Result<RaftCommand>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  RaftCommand value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint16_t kind{};
  std::uint32_t body_size{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.client_uuid) ||
      !reader.u64(value.session_epoch) ||
      !reader.u64(value.request_sequence) || !reader.u16(kind) ||
      !reader.u64(value.required_features) || !reader.u32(body_size)) {
    return detail::read_failure<RaftCommand>(reader);
  }
  if (body_size > kMaximumRaftCommandBody) {
    return Result<RaftCommand>::failure(FormatErrc::size_limit,
                                        detail::kFramePrefixSize + 58,
                                        body_size);
  }
  if (body_size != reader.remaining()) {
    return Result<RaftCommand>::failure(FormatErrc::length_mismatch,
                                        detail::kFramePrefixSize + 58,
                                        body_size);
  }
  if (!reader.raw(body_size, value.body)) {
    return detail::read_failure<RaftCommand>(reader);
  }
  value.kind = static_cast<RaftCommandKind>(kind);
  if (const auto unknown = value.required_features & ~supported_features;
      unknown != 0) {
    return Result<RaftCommand>::failure(FormatErrc::unsupported_feature,
                                        detail::kFramePrefixSize + 50,
                                        unknown);
  }
  if (const auto error = detail::validate(value);
      error.code != FormatErrc::none) {
    return detail::validation_failure<RaftCommand>(error);
  }
  return Result<RaftCommand>::success(std::move(value));
}

inline constexpr std::string_view kPlacementMapSigningDomain{"HFSM-v2\0", 8};

inline Result<Digest256> placement_map_signing_digest(
    const PlacementMap& value) {
  if (detail::all_zero(value.cluster_uuid) || value.placement_epoch == 0 ||
      value.committed_raft_index == 0 || detail::all_zero(value.signer_uuid) ||
      value.entries.empty() || value.entries.size() > kMaximumPlacementEntries) {
    return Result<Digest256>::failure(FormatErrc::invalid_field,
                                      detail::kFramePrefixSize);
  }
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kPlacementMapSigningDomain);
  hasher.update(value.cluster_uuid);
  hasher.update_le64(value.placement_epoch);
  hasher.update_le64(value.committed_raft_index);
  hasher.update_le64(value.required_format_features);
  hasher.update(value.signer_uuid);
  hasher.update_le16(static_cast<std::uint16_t>(value.entries.size()));
  for (const auto& entry : value.entries) {
    hasher.update(entry.node_uuid);
    hasher.update(entry.device_uuid);
    hasher.update(entry.failure_domain_uuid);
    hasher.update_le64(entry.capacity_bytes);
    hasher.update_le64(entry.available_bytes);
    hasher.update_le32(entry.weight);
    const Byte state_byte = static_cast<Byte>(entry.state);
    hasher.update(std::span<const Byte>(&state_byte, 1));
  }
  return Result<Digest256>::success(hasher.finalize());
}

inline Result<PlacementMap> sign_placement_map(
    PlacementMap value, std::span<const Byte, 32> ed25519_seed) {
  const auto digest = placement_map_signing_digest(value);
  if (!digest) {
    return Result<PlacementMap>::failure(
        digest.error().code, digest.error().offset, digest.error().context);
  }
  const auto sig = harnessfs::platform::crypto::ed25519_sign(
      ed25519_seed, std::span<const Byte>(digest.value()));
  if (!sig) {
    return Result<PlacementMap>::failure(FormatErrc::invalid_field,
                                         detail::kFramePrefixSize);
  }
  value.signature = sig.value();
  if (const auto err = detail::validate(value); err.code != FormatErrc::none) {
    return detail::validation_failure<PlacementMap>(err);
  }
  return Result<PlacementMap>::success(std::move(value));
}

inline bool verify_placement_map_signature(
    const PlacementMap& value, std::span<const Byte, 32> public_key) {
  if (detail::validate(value).code != FormatErrc::none) {
    return false;
  }
  const auto digest = placement_map_signing_digest(value);
  if (!digest) {
    return false;
  }
  return harnessfs::platform::crypto::ed25519_verify(
      public_key, std::span<const Byte>(digest.value()), value.signature);
}

inline Result<PlacementMap> decode_placement_map_verified(
    std::span<const Byte> input, std::span<const Byte, 32> public_key,
    std::uint64_t supported_format_features = 0) {
  auto decoded = decode_placement_map(input, supported_format_features);
  if (!decoded) {
    return decoded;
  }
  if (!verify_placement_map_signature(decoded.value(), public_key)) {
    return Result<PlacementMap>::failure(FormatErrc::invalid_field,
                                         detail::kFramePrefixSize);
  }
  return decoded;
}

}  // namespace harnessfs::format
