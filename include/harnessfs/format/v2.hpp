#pragma once

#include "formats.hpp"
#include "quorum_cert_v21.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::format {

// ============================================================================
// 1. HFSP v2.0 (124 B payload / 140 B framed)
// ============================================================================

inline constexpr SchemaVersion kPersistentV2Version{2, 0};
inline constexpr std::size_t kPersistentV2PayloadSize = 124;
inline constexpr std::size_t kPersistentV2FrameSize = 140;

static_assert(16 + 32 + 8 + 8 + 8 + 1 + 1 + 1 + 1 + 4 + 4 + 32 + 8 ==
              kPersistentV2PayloadSize);
static_assert(detail::kFramePrefixSize + kPersistentV2PayloadSize +
                  detail::kFrameChecksumSize ==
              kPersistentV2FrameSize);

struct PersistentHeaderV2 {
  SchemaVersion version{kPersistentV2Version};
  Uuid cluster_uuid{};
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  std::uint64_t layout_epoch{};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint8_t shard_index{};
  Codec codec{};
  std::uint32_t logical_length{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  std::uint64_t required_format_features{kBaseV11Feature |
                                         kAuthenticatedReceiptV2Feature};

  friend bool operator==(const PersistentHeaderV2&,
                         const PersistentHeaderV2&) = default;
};

namespace detail {

inline FormatError validate(
    const PersistentHeaderV2& value,
    std::uint64_t supported_features = kCommunityV2FullMask,
    std::uint64_t committed_features = kCommunityV2FullMask) noexcept {
  if (const auto err = require_exact_version(value.version, kPersistentV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if (const auto err = validate_feature_lattice(
          value.required_format_features, supported_features,
          committed_features, kFramePrefixSize + 116);
      err.code != FormatErrc::none) {
    return err;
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

}  // namespace detail

[[nodiscard]] inline Result<Bytes> encode_persistent_v2(
    const PersistentHeaderV2& value) {
  if (const auto err = detail::validate(
          value, kWave6V22FullMask,
          value.required_format_features == 0 ? kCommunityV2FullMask
                                              : kWave6V22FullMask);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  return Result<Bytes>::success(detail::encode_framed_with(
      kPersistentMagic, value.version, kPersistentV2PayloadSize,
      [&](Writer& w) {
        w.fixed(value.cluster_uuid);
        w.fixed(value.object_id);
        w.u64(value.data_generation);
        w.u64(value.extent_index);
        w.u64(value.layout_epoch);
        w.u8(value.k);
        w.u8(value.m);
        w.u8(value.shard_index);
        w.u8(static_cast<Byte>(value.codec));
        w.u32(value.logical_length);
        w.u32(value.payload_length);
        w.fixed(value.payload_blake3);
        w.u64(value.required_format_features);
      }));
}

[[nodiscard]] inline Result<PersistentHeaderV2> decode_persistent_v2(
    std::span<const Byte> input,
    std::uint64_t supported_features = kCommunityV2FullMask,
    std::uint64_t committed_features = kCommunityV2FullMask) {
  auto frame = detail::decode_frame(input, kPersistentMagic, {2, 0, 0},
                                    kPersistentV2PayloadSize);
  if (!frame) {
    return Result<PersistentHeaderV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() != kPersistentV2PayloadSize) {
    return Result<PersistentHeaderV2>::failure(FormatErrc::length_mismatch, 8,
                                               frame.value().payload.size());
  }
  PersistentHeaderV2 value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  Byte codec{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.object_id) ||
      !reader.u64(value.data_generation) || !reader.u64(value.extent_index) ||
      !reader.u64(value.layout_epoch) || !reader.u8(value.k) ||
      !reader.u8(value.m) || !reader.u8(value.shard_index) ||
      !reader.u8(codec) || !reader.u32(value.logical_length) ||
      !reader.u32(value.payload_length) || !reader.fixed(value.payload_blake3) ||
      !reader.u64(value.required_format_features)) {
    return detail::read_failure<PersistentHeaderV2>(reader);
  }
  value.codec = static_cast<Codec>(codec);
  if (const auto err =
          detail::validate(value, supported_features, committed_features);
      err.code != FormatErrc::none) {
    return detail::validation_failure<PersistentHeaderV2>(err);
  }
  return Result<PersistentHeaderV2>::success(std::move(value));
}

// ============================================================================
// 2. HFSR v2.0 (224 B payload / 240 B framed, Ed25519 over BLAKE3("HFSR-v2\0"))
// ============================================================================

inline constexpr SchemaVersion kReceiptV2Version{2, 0};
inline constexpr std::size_t kReceiptV2SignedPrefixSize = 160;
inline constexpr std::size_t kReceiptV2PayloadSize = 224;
inline constexpr std::size_t kReceiptV2FrameSize = 240;
inline constexpr std::string_view kHfsrV2Domain{"HFSR-v2\0", 8};

static_assert(152 + 8 == kReceiptV2SignedPrefixSize);
static_assert(kReceiptV2SignedPrefixSize + 64 == kReceiptV2PayloadSize);
static_assert(detail::kFramePrefixSize + kReceiptV2PayloadSize +
                  detail::kFrameChecksumSize ==
              kReceiptV2FrameSize);
static_assert(kHfsrV2Domain.size() == 8);

struct DurableReceiptV2 {
  SchemaVersion version{kReceiptV2Version};
  Uuid cluster_uuid{};
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  std::uint64_t layout_epoch{};
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint8_t shard_index{};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  std::uint64_t seal_sequence{};
  std::uint64_t signer_key_epoch{};
  Signature512 ed25519_sig{};

  friend bool operator==(const DurableReceiptV2&,
                         const DurableReceiptV2&) = default;
};

namespace detail {

inline FormatError validate_receipt_v2_body(
    const DurableReceiptV2& value) noexcept {
  if (const auto err = require_exact_version(value.version, kReceiptV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if (all_zero(value.cluster_uuid) || all_zero(value.object_id) ||
      value.data_generation == 0 || value.layout_epoch == 0 ||
      all_zero(value.storage_node_uuid) || all_zero(value.device_uuid) ||
      !known_layout(value.k, value.m, value.shard_index) ||
      value.payload_length == 0 || value.payload_length > kMaximumLogicalRecord ||
      all_zero(value.payload_blake3) || value.seal_sequence == 0 ||
      value.signer_key_epoch == 0) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  return {};
}

inline void write_receipt_v2_prefix(Writer& w, const DurableReceiptV2& value) {
  w.fixed(value.cluster_uuid);
  w.fixed(value.object_id);
  w.u64(value.data_generation);
  w.u64(value.extent_index);
  w.u64(value.layout_epoch);
  w.fixed(value.storage_node_uuid);
  w.fixed(value.device_uuid);
  w.u8(value.shard_index);
  w.u8(value.k);
  w.u8(value.m);
  w.u8(0);
  w.u32(value.payload_length);
  w.fixed(value.payload_blake3);
  w.u64(value.seal_sequence);
  w.u64(value.signer_key_epoch);
}

}  // namespace detail

[[nodiscard]] inline Result<Digest256> receipt_v2_signing_digest(
    const DurableReceiptV2& value) noexcept {
  if (const auto err = detail::validate_receipt_v2_body(value);
      err.code != FormatErrc::none) {
    return Result<Digest256>::failure(err.code, err.offset, err.context);
  }
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kHfsrV2Domain);
  hasher.update(value.cluster_uuid);
  hasher.update(value.object_id);
  hasher.update_le64(value.data_generation);
  hasher.update_le64(value.extent_index);
  hasher.update_le64(value.layout_epoch);
  hasher.update(value.storage_node_uuid);
  hasher.update(value.device_uuid);
  const std::array<Byte, 4> layout_bytes{value.shard_index, value.k, value.m,
                                         0};
  hasher.update(layout_bytes);
  hasher.update_le32(value.payload_length);
  hasher.update(value.payload_blake3);
  hasher.update_le64(value.seal_sequence);
  hasher.update_le64(value.signer_key_epoch);
  return Result<Digest256>::success(hasher.finalize());
}

[[nodiscard]] inline Result<DurableReceiptV2> sign_receipt_v2(
    DurableReceiptV2 value, std::span<const Byte, 32> ed25519_seed) {
  const auto digest = receipt_v2_signing_digest(value);
  if (!digest) {
    return Result<DurableReceiptV2>::failure(
        digest.error().code, digest.error().offset, digest.error().context);
  }
  const auto sig = harnessfs::platform::crypto::ed25519_sign(
      ed25519_seed, std::span<const Byte>(digest.value()));
  if (!sig) {
    return Result<DurableReceiptV2>::failure(FormatErrc::invalid_field,
                                             detail::kFramePrefixSize + 160);
  }
  value.ed25519_sig = sig.value();
  return Result<DurableReceiptV2>::success(std::move(value));
}

[[nodiscard]] inline bool verify_receipt_v2_signature(
    const DurableReceiptV2& value, std::span<const Byte, 32> public_key) {
  if (detail::all_zero(value.ed25519_sig)) {
    return false;
  }
  const auto digest = receipt_v2_signing_digest(value);
  if (!digest) {
    return false;
  }
  return harnessfs::platform::crypto::ed25519_verify(
      public_key, std::span<const Byte>(digest.value()), value.ed25519_sig);
}

[[nodiscard]] inline Result<Bytes> encode_receipt_v2(
    const DurableReceiptV2& value) {
  if (const auto err = detail::validate_receipt_v2_body(value);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  if (detail::all_zero(value.ed25519_sig)) {
    return Result<Bytes>::failure(FormatErrc::invalid_field,
                                  detail::kFramePrefixSize + 160);
  }
  return Result<Bytes>::success(detail::encode_framed_with(
      kReceiptMagic, value.version, kReceiptV2PayloadSize, [&](Writer& w) {
        detail::write_receipt_v2_prefix(w, value);
        w.fixed(value.ed25519_sig);
      }));
}

[[nodiscard]] inline Result<DurableReceiptV2> decode_receipt_v2(
    std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kReceiptMagic, {2, 0, 0},
                                    kReceiptV2PayloadSize);
  if (!frame) {
    return Result<DurableReceiptV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() != kReceiptV2PayloadSize) {
    return Result<DurableReceiptV2>::failure(FormatErrc::length_mismatch, 8,
                                             frame.value().payload.size());
  }
  DurableReceiptV2 value;
  value.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  Byte reserved{};
  if (!reader.fixed(value.cluster_uuid) || !reader.fixed(value.object_id) ||
      !reader.u64(value.data_generation) || !reader.u64(value.extent_index) ||
      !reader.u64(value.layout_epoch) ||
      !reader.fixed(value.storage_node_uuid) ||
      !reader.fixed(value.device_uuid) || !reader.u8(value.shard_index) ||
      !reader.u8(value.k) || !reader.u8(value.m) || !reader.u8(reserved) ||
      !reader.u32(value.payload_length) ||
      !reader.fixed(value.payload_blake3) || !reader.u64(value.seal_sequence) ||
      !reader.u64(value.signer_key_epoch) ||
      !reader.fixed(value.ed25519_sig)) {
    return detail::read_failure<DurableReceiptV2>(reader);
  }
  if (reserved != 0) {
    return Result<DurableReceiptV2>::failure(FormatErrc::noncanonical,
                                             detail::kFramePrefixSize + 107,
                                             reserved);
  }
  if (const auto err = detail::validate_receipt_v2_body(value);
      err.code != FormatErrc::none) {
    return detail::validation_failure<DurableReceiptV2>(err);
  }
  if (detail::all_zero(value.ed25519_sig)) {
    return Result<DurableReceiptV2>::failure(FormatErrc::invalid_field,
                                             detail::kFramePrefixSize + 160);
  }
  return Result<DurableReceiptV2>::success(std::move(value));
}

[[nodiscard]] inline Result<DurableReceiptV2> decode_receipt_v2_verified(
    std::span<const Byte> input, std::span<const Byte, 32> public_key) {
  auto decoded = decode_receipt_v2(input);
  if (!decoded) {
    return decoded;
  }
  if (!verify_receipt_v2_signature(decoded.value(), public_key)) {
    return Result<DurableReceiptV2>::failure(FormatErrc::invalid_field,
                                             detail::kFramePrefixSize + 160);
  }
  return decoded;
}

// ============================================================================
// 3. HFVR v2.0 (236 B payload / 252 B framed) & HFVH v2.0 (<= 64 KiB)
// ============================================================================

inline constexpr std::array<Byte, 4> kVersionRecordMagic{'H', 'F', 'V', 'R'};
inline constexpr std::array<Byte, 4> kVersionHistoryMagic{'H', 'F', 'V', 'H'};
inline constexpr SchemaVersion kVersionRecordV2Version{2, 0};
inline constexpr SchemaVersion kVersionHistoryV2Version{2, 0};
inline constexpr std::size_t kVersionRecordV2PayloadSize = 236;
inline constexpr std::size_t kVersionRecordV2FrameSize = 252;
inline constexpr std::size_t kMaximumVersionHistoryFrameBytes = 65536;
inline constexpr std::size_t kMaximumVersionHistoryPayloadBytes =
    kMaximumVersionHistoryFrameBytes - detail::kFramePrefixSize -
    detail::kFrameChecksumSize;
inline constexpr std::size_t kVersionHistoryHeaderSize = 34;
inline constexpr std::size_t kMaximumVersionHistoryRecords =
    (kMaximumVersionHistoryPayloadBytes - kVersionHistoryHeaderSize) /
    kVersionRecordV2PayloadSize;

inline constexpr std::string_view kHfvrIdV2Domain{"HFVR-ID-v2\0", 11};

static_assert(16 + 8 + 8 + 8 + 32 + 32 + 32 + 8 + 32 + 8 + 8 + 4 + 4 + 4 + 4 +
                  28 ==
              kVersionRecordV2PayloadSize);
static_assert(detail::kFramePrefixSize + kVersionRecordV2PayloadSize +
                  detail::kFrameChecksumSize ==
              kVersionRecordV2FrameSize);
static_assert(kHfvrIdV2Domain.size() == 11);

struct VersionRecordV2 {
  SchemaVersion version{kVersionRecordV2Version};
  Uuid origin_cluster_uuid{};
  std::uint64_t ino{};
  std::uint64_t inode_gen{};
  std::uint64_t data_gen{};
  Digest256 parent_vid{};
  Digest256 origin_vid{};
  Digest256 manifest_root{};
  std::uint64_t logical_bytes{};
  Digest256 content_digest{};
  std::uint64_t created_seq{};
  std::uint64_t created_ns{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint32_t mode{};
  std::uint32_t immutable_flags{};
  std::array<Byte, 28> reserved_zero{};

  friend bool operator==(const VersionRecordV2&,
                         const VersionRecordV2&) = default;
};

namespace detail {

inline FormatError validate(const VersionRecordV2& value,
                            std::size_t base_offset = kFramePrefixSize) noexcept {
  if (const auto err =
          require_exact_version(value.version, kVersionRecordV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if (!all_zero(value.reserved_zero)) {
    return {FormatErrc::noncanonical, base_offset + 208};
  }
  if (all_zero(value.origin_cluster_uuid) || value.ino == 0 ||
      value.inode_gen == 0 || value.created_seq == 0) {
    return {FormatErrc::invalid_field, base_offset};
  }
  return {};
}

inline void write_version_record_v2_payload(Writer& w,
                                            const VersionRecordV2& v) {
  w.fixed(v.origin_cluster_uuid);
  w.u64(v.ino);
  w.u64(v.inode_gen);
  w.u64(v.data_gen);
  w.fixed(v.parent_vid);
  w.fixed(v.origin_vid);
  w.fixed(v.manifest_root);
  w.u64(v.logical_bytes);
  w.fixed(v.content_digest);
  w.u64(v.created_seq);
  w.u64(v.created_ns);
  w.u32(v.uid);
  w.u32(v.gid);
  w.u32(v.mode);
  w.u32(v.immutable_flags);
  w.fixed(v.reserved_zero);
}

inline Result<VersionRecordV2> read_version_record_v2_payload(
    Reader& reader, std::size_t base_offset) {
  VersionRecordV2 v;
  v.version = kVersionRecordV2Version;
  if (!reader.fixed(v.origin_cluster_uuid) || !reader.u64(v.ino) ||
      !reader.u64(v.inode_gen) || !reader.u64(v.data_gen) ||
      !reader.fixed(v.parent_vid) || !reader.fixed(v.origin_vid) ||
      !reader.fixed(v.manifest_root) || !reader.u64(v.logical_bytes) ||
      !reader.fixed(v.content_digest) || !reader.u64(v.created_seq) ||
      !reader.u64(v.created_ns) || !reader.u32(v.uid) || !reader.u32(v.gid) ||
      !reader.u32(v.mode) || !reader.u32(v.immutable_flags) ||
      !reader.fixed(v.reserved_zero)) {
    return Result<VersionRecordV2>::failure(FormatErrc::truncated,
                                            base_offset + reader.position());
  }
  if (const auto err = validate(v, base_offset); err.code != FormatErrc::none) {
    return validation_failure<VersionRecordV2>(err);
  }
  return Result<VersionRecordV2>::success(std::move(v));
}

}  // namespace detail

[[nodiscard]] inline Result<Digest256> compute_version_id_v2(
    const VersionRecordV2& value) noexcept {
  if (const auto err = detail::validate(value); err.code != FormatErrc::none) {
    return Result<Digest256>::failure(err.code, err.offset, err.context);
  }
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kHfvrIdV2Domain);
  hasher.update(value.origin_cluster_uuid);
  hasher.update_le64(value.ino);
  hasher.update_le64(value.inode_gen);
  hasher.update_le64(value.data_gen);
  hasher.update(value.parent_vid);
  hasher.update(value.origin_vid);
  hasher.update(value.manifest_root);
  hasher.update_le64(value.logical_bytes);
  hasher.update(value.content_digest);
  hasher.update_le64(value.created_seq);
  hasher.update_le64(value.created_ns);
  hasher.update_le32(value.uid);
  hasher.update_le32(value.gid);
  hasher.update_le32(value.mode);
  hasher.update_le32(value.immutable_flags);
  hasher.update(value.reserved_zero);
  return Result<Digest256>::success(hasher.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_version_record_v2(
    const VersionRecordV2& value) {
  if (const auto err = detail::validate(value); err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  return Result<Bytes>::success(detail::encode_framed_with(
      kVersionRecordMagic, value.version, kVersionRecordV2PayloadSize,
      [&](Writer& w) { detail::write_version_record_v2_payload(w, value); }));
}

[[nodiscard]] inline Result<VersionRecordV2> decode_version_record_v2(
    std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kVersionRecordMagic, {2, 0, 0},
                                    kVersionRecordV2PayloadSize);
  if (!frame) {
    return Result<VersionRecordV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() != kVersionRecordV2PayloadSize) {
    return Result<VersionRecordV2>::failure(FormatErrc::length_mismatch, 8,
                                            frame.value().payload.size());
  }
  detail::Reader reader(frame.value().payload);
  return detail::read_version_record_v2_payload(reader,
                                                detail::kFramePrefixSize);
}

struct VersionHistoryBlockV2 {
  SchemaVersion version{kVersionHistoryV2Version};
  Digest256 prev_block_id{};
  std::vector<VersionRecordV2> records;

  friend bool operator==(const VersionHistoryBlockV2&,
                         const VersionHistoryBlockV2&) = default;
};

namespace detail {

inline FormatError validate(const VersionHistoryBlockV2& block) noexcept {
  if (const auto err =
          require_exact_version(block.version, kVersionHistoryV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if (block.records.empty()) {
    return {FormatErrc::invalid_field, kFramePrefixSize + 32, 0};
  }
  if (block.records.size() > kMaximumVersionHistoryRecords) {
    return {FormatErrc::size_limit, kFramePrefixSize + 32,
            block.records.size()};
  }
  for (std::size_t i = 0; i != block.records.size(); ++i) {
    if (const auto err = validate(
            block.records[i],
            kFramePrefixSize + kVersionHistoryHeaderSize +
                i * kVersionRecordV2PayloadSize);
        err.code != FormatErrc::none) {
      return err;
    }
  }
  return {};
}

}  // namespace detail

[[nodiscard]] inline Result<Bytes> encode_version_history_v2(
    const VersionHistoryBlockV2& block) {
  if (const auto err = detail::validate(block); err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  const std::size_t payload_bytes =
      kVersionHistoryHeaderSize +
      block.records.size() * kVersionRecordV2PayloadSize;
  return Result<Bytes>::success(detail::encode_framed_with(
      kVersionHistoryMagic, block.version, payload_bytes, [&](Writer& w) {
        w.fixed(block.prev_block_id);
        w.u16(static_cast<std::uint16_t>(block.records.size()));
        for (const auto& rec : block.records) {
          detail::write_version_record_v2_payload(w, rec);
        }
      }));
}

[[nodiscard]] inline Result<VersionHistoryBlockV2> decode_version_history_v2(
    std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kVersionHistoryMagic, {2, 0, 0},
                                    kMaximumVersionHistoryPayloadBytes);
  if (!frame) {
    return Result<VersionHistoryBlockV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() < kVersionHistoryHeaderSize) {
    return Result<VersionHistoryBlockV2>::failure(
        FormatErrc::truncated,
        detail::kFramePrefixSize + frame.value().payload.size());
  }
  detail::Reader reader(frame.value().payload);
  VersionHistoryBlockV2 block;
  block.version = frame.value().version;
  std::uint16_t count{};
  if (!reader.fixed(block.prev_block_id) || !reader.u16(count)) {
    return detail::read_failure<VersionHistoryBlockV2>(reader);
  }
  if (count == 0) {
    return Result<VersionHistoryBlockV2>::failure(FormatErrc::invalid_field,
                                                  detail::kFramePrefixSize + 32,
                                                  0);
  }
  if (count > kMaximumVersionHistoryRecords) {
    return Result<VersionHistoryBlockV2>::failure(FormatErrc::size_limit,
                                                  detail::kFramePrefixSize + 32,
                                                  count);
  }
  const std::size_t expected_remaining =
      static_cast<std::size_t>(count) * kVersionRecordV2PayloadSize;
  if (reader.remaining() != expected_remaining) {
    return Result<VersionHistoryBlockV2>::failure(
        FormatErrc::length_mismatch, detail::kFramePrefixSize + 32, count);
  }
  block.records.reserve(count);
  for (std::uint16_t i = 0; i != count; ++i) {
    auto rec = detail::read_version_record_v2_payload(
        reader, detail::kFramePrefixSize + kVersionHistoryHeaderSize +
                    static_cast<std::size_t>(i) * kVersionRecordV2PayloadSize);
    if (!rec) {
      return Result<VersionHistoryBlockV2>::failure(
          rec.error().code, rec.error().offset, rec.error().context);
    }
    block.records.push_back(std::move(rec.value()));
  }
  return Result<VersionHistoryBlockV2>::success(std::move(block));
}

// ============================================================================
// 4. HFGP v2.0 (192 B + QuorumCertV21) & Read-Only Legacy HFSGCP v1 (604 B)
// ============================================================================

inline constexpr std::array<Byte, 4> kGcProofMagic{'H', 'F', 'G', 'P'};
inline constexpr SchemaVersion kGcProofV2Version{2, 0};
inline constexpr std::size_t kGcProofV2PrefixSize = 160;
inline constexpr std::size_t kGcProofV2FixedSize = 192;
inline constexpr std::size_t kGcReferenceFenceCount = 6;
inline constexpr std::string_view kHfgpProofV2Domain{"HFGP-PROOF-v2\0", 14};

static_assert(8 + 8 + 32 + 8 + 8 + (6 * 16) == kGcProofV2PrefixSize);
static_assert(kGcProofV2PrefixSize + 32 == kGcProofV2FixedSize);
static_assert(kHfgpProofV2Domain.size() == 14);

struct ReferenceFenceV2 {
  std::uint64_t checked_at_sequence{};
  std::uint64_t references{};

  friend constexpr bool operator==(const ReferenceFenceV2&,
                                   const ReferenceFenceV2&) = default;
};

struct GcProofV2 {
  SchemaVersion version{kGcProofV2Version};
  std::uint64_t cluster_epoch{};
  std::uint64_t frozen_seq{};
  Digest256 target_content_id{};
  std::uint64_t target_generation{};
  std::uint64_t grace_epoch{};
  std::array<ReferenceFenceV2, kGcReferenceFenceCount> ref_fences{};
  Digest256 blake3_proof{};
  QuorumCertV21 quorum_cert{};

  friend bool operator==(const GcProofV2&, const GcProofV2&) = default;
};

namespace detail {

inline void write_gc_proof_v2_prefix(Writer& w, const GcProofV2& p) {
  w.u64(p.cluster_epoch);
  w.u64(p.frozen_seq);
  w.fixed(p.target_content_id);
  w.u64(p.target_generation);
  w.u64(p.grace_epoch);
  for (const auto& fence : p.ref_fences) {
    w.u64(fence.checked_at_sequence);
    w.u64(fence.references);
  }
}

}  // namespace detail

[[nodiscard]] inline Digest256 compute_gc_proof_v2_digest(
    const GcProofV2& proof) noexcept {
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kHfgpProofV2Domain);
  hasher.update_le64(proof.cluster_epoch);
  hasher.update_le64(proof.frozen_seq);
  hasher.update(proof.target_content_id);
  hasher.update_le64(proof.target_generation);
  hasher.update_le64(proof.grace_epoch);
  for (const auto& fence : proof.ref_fences) {
    hasher.update_le64(fence.checked_at_sequence);
    hasher.update_le64(fence.references);
  }
  return hasher.finalize();
}

[[nodiscard]] inline Digest256 compute_gc_proof_v2_target_digest(
    const Uuid& cluster_uuid, const Digest256& old_config_digest,
    std::uint64_t committed_index, const Digest256& blake3_proof) noexcept {
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kHfgpTargetV20Domain);
  hasher.update(cluster_uuid);
  hasher.update(old_config_digest);
  hasher.update_le64(committed_index);
  hasher.update(blake3_proof);
  return hasher.finalize();
}

namespace detail {

inline FormatError validate_gc_proof_v2(
    const GcProofV2& proof,
    std::uint64_t committed_mask = kCommunityV2FullMask) noexcept {
  if ((committed_mask & kRetiredV21FeatureBits) != 0 ||
      committed_mask != kCommunityV2FullMask) {
    return {FormatErrc::unsupported_feature, kFramePrefixSize, committed_mask};
  }
  if (const auto err = require_exact_version(proof.version, kGcProofV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if (proof.cluster_epoch == 0 || proof.frozen_seq == 0 ||
      all_zero(proof.target_content_id) || proof.target_generation == 0) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  for (std::size_t i = 0; i != proof.ref_fences.size(); ++i) {
    const auto& fence = proof.ref_fences[i];
    if (fence.checked_at_sequence < proof.frozen_seq ||
        fence.references != 0) {
      return {FormatErrc::invalid_field, kFramePrefixSize + 64 + i * 16, i};
    }
  }
  const Digest256 expected_proof = compute_gc_proof_v2_digest(proof);
  if (proof.blake3_proof != expected_proof) {
    return {FormatErrc::checksum_mismatch, kFramePrefixSize + 160};
  }
  if (proof.quorum_cert.purpose_tag != QuorumPurposeTag::gc_erase_v20) {
    return {FormatErrc::invalid_field, kFramePrefixSize + 193};
  }
  if (const auto err = validate_quorum_cert_v21_structure(
          proof.quorum_cert, committed_mask, kFramePrefixSize + 192);
      err.code != FormatErrc::none) {
    return err;
  }
  const Digest256 expected_target = compute_gc_proof_v2_target_digest(
      proof.quorum_cert.cluster_uuid, proof.quorum_cert.old_config_digest,
      proof.quorum_cert.committed_index, proof.blake3_proof);
  if (proof.quorum_cert.target_digest != expected_target) {
    return {FormatErrc::invalid_field, kFramePrefixSize + 192 + 168};
  }
  return {};
}

}  // namespace detail

[[nodiscard]] inline Result<Bytes> encode_gc_proof_v2(
    const GcProofV2& proof,
    std::uint64_t committed_mask = kCommunityV2FullMask) {
  if (const auto err = detail::validate_gc_proof_v2(proof, committed_mask);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  const std::size_t qc_size = quorum_cert_serialized_size(proof.quorum_cert);
  const std::size_t payload_bytes = kGcProofV2FixedSize + qc_size;
  return Result<Bytes>::success(detail::encode_framed_with(
      kGcProofMagic, proof.version, payload_bytes, [&](Writer& w) {
        detail::write_gc_proof_v2_prefix(w, proof);
        w.fixed(proof.blake3_proof);
        (void)write_quorum_cert_v21(w, proof.quorum_cert, committed_mask);
      }));
}

[[nodiscard]] inline Result<GcProofV2> decode_gc_proof_v2(
    std::span<const Byte> input,
    std::uint64_t committed_mask = kCommunityV2FullMask) {
  if ((committed_mask & kRetiredV21FeatureBits) != 0 ||
      committed_mask != kCommunityV2FullMask) {
    return Result<GcProofV2>::failure(FormatErrc::unsupported_feature, 0,
                                      committed_mask);
  }
  constexpr std::size_t kMaxPayload =
      kGcProofV2FixedSize + kMaximumQuorumCertBytes;
  auto frame =
      detail::decode_frame(input, kGcProofMagic, {2, 0, 0}, kMaxPayload);
  if (!frame) {
    return Result<GcProofV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() <
      kGcProofV2FixedSize + kQuorumCertHeaderSize) {
    return Result<GcProofV2>::failure(
        FormatErrc::truncated,
        detail::kFramePrefixSize + frame.value().payload.size());
  }
  GcProofV2 proof;
  proof.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  if (!reader.u64(proof.cluster_epoch) || !reader.u64(proof.frozen_seq) ||
      !reader.fixed(proof.target_content_id) ||
      !reader.u64(proof.target_generation) || !reader.u64(proof.grace_epoch)) {
    return detail::read_failure<GcProofV2>(reader);
  }
  for (auto& fence : proof.ref_fences) {
    if (!reader.u64(fence.checked_at_sequence) || !reader.u64(fence.references)) {
      return detail::read_failure<GcProofV2>(reader);
    }
  }
  if (!reader.fixed(proof.blake3_proof)) {
    return detail::read_failure<GcProofV2>(reader);
  }
  auto qc = decode_quorum_cert_v21(
      frame.value().payload.subspan(kGcProofV2FixedSize), committed_mask);
  if (!qc) {
    return Result<GcProofV2>::failure(
        qc.error().code, detail::kFramePrefixSize + kGcProofV2FixedSize +
                             qc.error().offset,
        qc.error().context);
  }
  proof.quorum_cert = std::move(qc.value());
  if (const auto err = detail::validate_gc_proof_v2(proof, committed_mask);
      err.code != FormatErrc::none) {
    return detail::validation_failure<GcProofV2>(err);
  }
  return Result<GcProofV2>::success(std::move(proof));
}

[[nodiscard]] inline Result<GcProofV2> decode_and_verify_gc_proof_v2(
    std::span<const Byte> input, const ResolvedVoterConfig& old_cfg,
    const std::optional<ResolvedVoterConfig>& new_cfg = std::nullopt,
    std::uint64_t committed_mask = kCommunityV2FullMask) {
  auto decoded = decode_gc_proof_v2(input, committed_mask);
  if (!decoded) {
    return decoded;
  }
  const Digest256 expected_target = compute_gc_proof_v2_target_digest(
      decoded.value().quorum_cert.cluster_uuid,
      decoded.value().quorum_cert.old_config_digest,
      decoded.value().quorum_cert.committed_index,
      decoded.value().blake3_proof);
  if (const auto err = verify_quorum_cert_v21(decoded.value().quorum_cert,
                                              expected_target, old_cfg, new_cfg,
                                              committed_mask);
      err.code != FormatErrc::none) {
    return Result<GcProofV2>::failure(
        err.code, detail::kFramePrefixSize + kGcProofV2FixedSize + err.offset,
        err.context);
  }
  return decoded;
}

// Read-only legacy 8-byte 'H','F','S','G','C','P',1,0 (604 B) decoder
inline constexpr std::array<Byte, 8> kLegacyGcProofMagic{
    'H', 'F', 'S', 'G', 'C', 'P', 1, 0};
inline constexpr std::size_t kLegacyGcProofRecordSize = 604;

struct LegacyGcProofV1 {
  std::uint8_t phase{};
  Digest256 intent_id{};
  Digest256 target_content_id{};
  std::uint64_t target_generation{};
  std::uint64_t tombstone_sequence{};
  std::uint64_t not_before_sequence{};
  std::uint64_t cluster_epoch{};
  std::uint64_t frozen_sequence{};
  std::uint64_t reader_epoch{};
  std::uint64_t grace_drained_epoch{};
  std::array<ReferenceFenceV2, 5> fences{};
  Digest256 frozen_state_digest{};
  Digest256 proof_digest{};
  std::uint64_t commit_sequence{};
  std::uint64_t voter_bitmap{};
  std::uint8_t voter_count{};
  std::uint8_t configuration_voters{};
  std::uint8_t quorum_size{};
  Digest256 configuration_digest{};
  Uuid storage_node{};
  std::uint64_t receipt_sequence{};
  std::uint8_t receipt_outcome{};

  friend bool operator==(const LegacyGcProofV1&,
                         const LegacyGcProofV1&) = default;
};

[[nodiscard]] inline Result<LegacyGcProofV1> decode_legacy_hfs_gcp_v1(
    std::span<const Byte> input) {
  if (input.size() < 8) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::truncated,
                                            input.size());
  }
  for (std::size_t i = 0; i != 6; ++i) {
    if (input[i] != kLegacyGcProofMagic[i]) {
      return Result<LegacyGcProofV1>::failure(FormatErrc::bad_magic, i);
    }
  }
  if (input[6] != 1) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::unsupported_version, 6,
                                            input[6]);
  }
  if (input[7] != 0) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::noncanonical, 7,
                                            input[7]);
  }
  if (input.size() < kLegacyGcProofRecordSize) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::truncated,
                                            input.size(),
                                            kLegacyGcProofRecordSize);
  }
  if (input.size() > kLegacyGcProofRecordSize) {
    return Result<LegacyGcProofV1>::failure(
        FormatErrc::trailing_bytes, kLegacyGcProofRecordSize,
        input.size() - kLegacyGcProofRecordSize);
  }
  const auto stored_crc = detail::read_u32(input, kLegacyGcProofRecordSize - 4);
  if (harnessfs::platform::crypto::crc32c(
          input.first(kLegacyGcProofRecordSize - 4)) != stored_crc) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::checksum_mismatch,
                                            kLegacyGcProofRecordSize - 4);
  }

  detail::Reader r(input.subspan(8, kLegacyGcProofRecordSize - 12));
  LegacyGcProofV1 out;
  std::array<Byte, 7> hdr_res{};
  Digest256 proof_target_id{};
  std::uint64_t proof_target_gen{};
  std::uint64_t proof_tomb_seq{};
  std::uint64_t proof_cluster_epoch{};
  std::uint64_t proof_membership_epoch{};
  std::uint64_t proof_metadata_term{};
  Digest256 auth_intent_id{};
  std::uint64_t auth_cluster_epoch{};
  std::uint64_t auth_membership_epoch{};
  std::uint64_t auth_metadata_term{};
  std::array<Byte, 5> auth_res{};
  Digest256 rcpt_intent_id{};
  Digest256 rcpt_target_id{};
  std::uint64_t rcpt_target_gen{};
  Digest256 rcpt_auth_digest{};
  std::array<Byte, 7> rcpt_res{};

  if (!r.u8(out.phase) || !r.fixed(hdr_res) || !r.fixed(out.intent_id) ||
      !r.fixed(out.target_content_id) || !r.u64(out.target_generation) ||
      !r.u64(out.tombstone_sequence) || !r.u64(out.not_before_sequence) ||
      !r.u64(out.cluster_epoch) || !r.fixed(proof_target_id) ||
      !r.u64(proof_target_gen) || !r.u64(proof_tomb_seq) ||
      !r.u64(proof_cluster_epoch) || !r.u64(proof_membership_epoch) ||
      !r.u64(proof_metadata_term) || !r.u64(out.frozen_sequence) ||
      !r.u64(out.reader_epoch) || !r.u64(out.grace_drained_epoch)) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::truncated,
                                            8 + r.position());
  }
  for (auto& f : out.fences) {
    if (!r.u64(f.checked_at_sequence) || !r.u64(f.references)) {
      return Result<LegacyGcProofV1>::failure(FormatErrc::truncated,
                                              8 + r.position());
    }
  }
  if (!r.fixed(out.frozen_state_digest) || !r.fixed(auth_intent_id) ||
      !r.fixed(out.proof_digest) || !r.u64(auth_cluster_epoch) ||
      !r.u64(auth_membership_epoch) || !r.u64(auth_metadata_term) ||
      !r.u64(out.commit_sequence) || !r.u64(out.voter_bitmap) ||
      !r.u8(out.voter_count) || !r.u8(out.configuration_voters) ||
      !r.u8(out.quorum_size) || !r.fixed(auth_res) ||
      !r.fixed(out.configuration_digest) || !r.fixed(rcpt_intent_id) ||
      !r.fixed(rcpt_target_id) || !r.u64(rcpt_target_gen) ||
      !r.fixed(rcpt_auth_digest) || !r.fixed(out.storage_node) ||
      !r.u64(out.receipt_sequence) || !r.u8(out.receipt_outcome) ||
      !r.fixed(rcpt_res)) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::truncated,
                                            8 + r.position());
  }
  if (!detail::all_zero(hdr_res) || !detail::all_zero(auth_res) ||
      !detail::all_zero(rcpt_res)) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::noncanonical, 9);
  }
  if (out.phase < 1 || out.phase > 3 || detail::all_zero(out.intent_id) ||
      detail::all_zero(out.target_content_id) || out.target_generation == 0) {
    return Result<LegacyGcProofV1>::failure(FormatErrc::invalid_field, 8);
  }
  return Result<LegacyGcProofV1>::success(std::move(out));
}

// ============================================================================
// 5. HFMB v2.0 (Little-Endian, Strict Height <= 16, Cross-Inode COW)
// ============================================================================

inline constexpr std::array<Byte, 4> kManifestBlockMagic{'H', 'F', 'M', 'B'};
inline constexpr SchemaVersion kManifestBlockV2Version{2, 0};
inline constexpr std::uint8_t kMaximumManifestHeight = 16;
inline constexpr std::size_t kManifestBlockV2HeaderSize = 54;
inline constexpr std::size_t kManifestExtentV2Size = 88;
inline constexpr std::size_t kManifestChildRefV2Size = 49;
inline constexpr std::size_t kMaximumManifestBlockPayloadBytes = 1024U * 1024U;
inline constexpr std::string_view kHfmbV2Domain{"HFMB-v2\0", 8};

static_assert(1 + 1 + 32 + 8 + 8 + 4 == kManifestBlockV2HeaderSize);
static_assert(32 + 8 + 8 + 8 + 32 == kManifestExtentV2Size);
static_assert(32 + 1 + 8 + 8 == kManifestChildRefV2Size);

enum class ManifestBlockKindV2 : std::uint8_t {
  leaf = 0,
  branch = 1,
};

struct ManifestExtentV2 {
  Digest256 content_id{};
  std::uint64_t object_generation{};
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};
  Digest256 content_root{};

  friend bool operator==(const ManifestExtentV2&,
                         const ManifestExtentV2&) = default;
};

struct ManifestChildRefV2 {
  Digest256 object_id{};
  std::uint8_t height{};
  std::uint64_t logical_begin{};
  std::uint64_t logical_end{};

  friend bool operator==(const ManifestChildRefV2&,
                         const ManifestChildRefV2&) = default;
};

struct ManifestBlockV2 {
  SchemaVersion version{kManifestBlockV2Version};
  ManifestBlockKindV2 kind{ManifestBlockKindV2::leaf};
  std::uint8_t height{};
  Digest256 object_id{};
  std::uint64_t logical_begin{};
  std::uint64_t logical_end{};
  std::vector<ManifestExtentV2> extents;
  std::vector<ManifestChildRefV2> children;

  friend bool operator==(const ManifestBlockV2&,
                         const ManifestBlockV2&) = default;
};

namespace detail {

inline FormatError validate(const ManifestBlockV2& block) noexcept {
  if (const auto err =
          require_exact_version(block.version, kManifestBlockV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if ((block.kind != ManifestBlockKindV2::leaf &&
       block.kind != ManifestBlockKindV2::branch) ||
      all_zero(block.object_id) || block.logical_begin > block.logical_end ||
      block.height > kMaximumManifestHeight) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }

  if (block.kind == ManifestBlockKindV2::leaf) {
    if (block.height != 0 || !block.children.empty()) {
      return {FormatErrc::noncanonical, kFramePrefixSize + 1, block.height};
    }
    const std::size_t payload_size =
        kManifestBlockV2HeaderSize +
        block.extents.size() * kManifestExtentV2Size;
    if (payload_size > kMaximumManifestBlockPayloadBytes) {
      return {FormatErrc::size_limit, kFramePrefixSize + 50,
              block.extents.size()};
    }
    std::uint64_t prev_end = block.logical_begin;
    for (std::size_t i = 0; i != block.extents.size(); ++i) {
      const auto& e = block.extents[i];
      const std::size_t off =
          kFramePrefixSize + kManifestBlockV2HeaderSize + i * kManifestExtentV2Size;
      if (all_zero(e.content_id) || e.object_generation == 0 ||
          e.logical_length == 0 || all_zero(e.content_root) ||
          e.logical_offset >
              std::numeric_limits<std::uint64_t>::max() - e.logical_length) {
        return {FormatErrc::invalid_field, off, i};
      }
      const std::uint64_t end = e.logical_offset + e.logical_length;
      if (e.logical_offset < block.logical_begin || end > block.logical_end ||
          (i != 0 && e.logical_offset < prev_end)) {
        return {FormatErrc::noncanonical, off, i};
      }
      prev_end = end;
    }
    return {};
  }

  if (block.height == 0 || !block.extents.empty() || block.children.empty() ||
      block.logical_begin >= block.logical_end) {
    return {FormatErrc::noncanonical, kFramePrefixSize + 1, block.height};
  }
  const std::size_t payload_size =
      kManifestBlockV2HeaderSize +
      block.children.size() * kManifestChildRefV2Size;
  if (payload_size > kMaximumManifestBlockPayloadBytes) {
    return {FormatErrc::size_limit, kFramePrefixSize + 50,
            block.children.size()};
  }
  std::uint64_t prev_end = block.logical_begin;
  for (std::size_t i = 0; i != block.children.size(); ++i) {
    const auto& c = block.children[i];
    const std::size_t off = kFramePrefixSize + kManifestBlockV2HeaderSize +
                            i * kManifestChildRefV2Size;
    if (all_zero(c.object_id) || c.object_id == block.object_id ||
        c.height >= block.height || c.logical_begin >= c.logical_end) {
      return {FormatErrc::invalid_field, off, i};
    }
    if (c.logical_begin < block.logical_begin ||
        c.logical_end > block.logical_end ||
        (i != 0 && c.logical_begin < prev_end)) {
      return {FormatErrc::noncanonical, off, i};
    }
    prev_end = c.logical_end;
  }
  return {};
}

}  // namespace detail

[[nodiscard]] inline Result<Bytes> encode_manifest_block_v2(
    const ManifestBlockV2& block) {
  if (const auto err = detail::validate(block); err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  const std::size_t count = block.kind == ManifestBlockKindV2::leaf
                                ? block.extents.size()
                                : block.children.size();
  const std::size_t elem_size = block.kind == ManifestBlockKindV2::leaf
                                    ? kManifestExtentV2Size
                                    : kManifestChildRefV2Size;
  const std::size_t payload_bytes =
      kManifestBlockV2HeaderSize + count * elem_size;
  return Result<Bytes>::success(detail::encode_framed_with(
      kManifestBlockMagic, block.version, payload_bytes, [&](Writer& w) {
        w.u8(static_cast<Byte>(block.kind));
        w.u8(block.height);
        w.fixed(block.object_id);
        w.u64(block.logical_begin);
        w.u64(block.logical_end);
        w.u32(static_cast<std::uint32_t>(count));
        if (block.kind == ManifestBlockKindV2::leaf) {
          for (const auto& e : block.extents) {
            w.fixed(e.content_id);
            w.u64(e.object_generation);
            w.u64(e.logical_offset);
            w.u64(e.logical_length);
            w.fixed(e.content_root);
          }
        } else {
          for (const auto& c : block.children) {
            w.fixed(c.object_id);
            w.u8(c.height);
            w.u64(c.logical_begin);
            w.u64(c.logical_end);
          }
        }
      }));
}

[[nodiscard]] inline Result<ManifestBlockV2> decode_manifest_block_v2(
    std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kManifestBlockMagic, {2, 0, 0},
                                    kMaximumManifestBlockPayloadBytes);
  if (!frame) {
    return Result<ManifestBlockV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  if (frame.value().payload.size() < kManifestBlockV2HeaderSize) {
    return Result<ManifestBlockV2>::failure(
        FormatErrc::truncated,
        detail::kFramePrefixSize + frame.value().payload.size());
  }
  detail::Reader r(frame.value().payload);
  ManifestBlockV2 block;
  block.version = frame.value().version;
  Byte kind{};
  std::uint32_t count{};
  if (!r.u8(kind) || !r.u8(block.height) || !r.fixed(block.object_id) ||
      !r.u64(block.logical_begin) || !r.u64(block.logical_end) ||
      !r.u32(count)) {
    return detail::read_failure<ManifestBlockV2>(r);
  }
  if (kind > 1) {
    return Result<ManifestBlockV2>::failure(FormatErrc::invalid_field,
                                            detail::kFramePrefixSize, kind);
  }
  block.kind = static_cast<ManifestBlockKindV2>(kind);
  const std::size_t elem_size = block.kind == ManifestBlockKindV2::leaf
                                    ? kManifestExtentV2Size
                                    : kManifestChildRefV2Size;
  const std::size_t max_count =
      (kMaximumManifestBlockPayloadBytes - kManifestBlockV2HeaderSize) /
      elem_size;
  if (count > max_count) {
    return Result<ManifestBlockV2>::failure(FormatErrc::size_limit,
                                            detail::kFramePrefixSize + 50,
                                            count);
  }
  const std::size_t expected_rem = static_cast<std::size_t>(count) * elem_size;
  if (r.remaining() != expected_rem) {
    return Result<ManifestBlockV2>::failure(FormatErrc::length_mismatch,
                                            detail::kFramePrefixSize + 50,
                                            count);
  }
  if (block.kind == ManifestBlockKindV2::leaf) {
    block.extents.reserve(count);
    for (std::uint32_t i = 0; i != count; ++i) {
      ManifestExtentV2 e;
      if (!r.fixed(e.content_id) || !r.u64(e.object_generation) ||
          !r.u64(e.logical_offset) || !r.u64(e.logical_length) ||
          !r.fixed(e.content_root)) {
        return detail::read_failure<ManifestBlockV2>(r);
      }
      block.extents.push_back(e);
    }
  } else {
    block.children.reserve(count);
    for (std::uint32_t i = 0; i != count; ++i) {
      ManifestChildRefV2 c;
      if (!r.fixed(c.object_id) || !r.u8(c.height) ||
          !r.u64(c.logical_begin) || !r.u64(c.logical_end)) {
        return detail::read_failure<ManifestBlockV2>(r);
      }
      block.children.push_back(c);
    }
  }
  if (const auto err = detail::validate(block); err.code != FormatErrc::none) {
    return detail::validation_failure<ManifestBlockV2>(err);
  }
  return Result<ManifestBlockV2>::success(std::move(block));
}

// ============================================================================
// 6. HFSC Sparse Command Opcodes & RaftCommandV2 (1..9, 10..27, Retired, Wave-6)
// ============================================================================

inline constexpr SchemaVersion kRaftCommandV2Version{2, 0};

enum class HfscOpcodeCategory : std::uint8_t {
  v11 = 1,
  v20_versioning = 2,
  v20_joint_consensus = 3,
  w6_gc_neutral = 4,
  w6_activation_cas = 5,
  w6_forge_dag = 6,
  w6_forge_collab = 7,
  w6_product_raid = 8,
  w6_transition = 9,
  w6_federation = 10,
  w6_cell_move_commit = 11,
  retired_v21 = 12,
  unassigned = 13,
};

struct HfscOpcodeInfo {
  HfscOpcodeCategory category{HfscOpcodeCategory::unassigned};
  std::uint64_t required_feature_mask{0};
  bool any_wave6_bit_required{false};
};

[[nodiscard]] inline constexpr HfscOpcodeInfo classify_hfsc_opcode(
    std::uint16_t opcode) noexcept {
  if (opcode >= 1 && opcode <= 9) {
    return {HfscOpcodeCategory::v11, kBaseV11Feature, false};
  }
  if ((opcode >= 10 && opcode <= 21) || (opcode >= 23 && opcode <= 27)) {
    return {HfscOpcodeCategory::v20_versioning,
            kBaseV11Feature | kFileVersionControlFeature, false};
  }
  if (opcode == 22) {
    return {HfscOpcodeCategory::v20_joint_consensus,
            kBaseV11Feature | kJointConsensusFeature, false};
  }
  if (opcode >= 0x0080 && opcode <= 0x0082) {
    return {HfscOpcodeCategory::w6_gc_neutral, kWave6ActiveFeatureBits, true};
  }
  if (opcode == 0x0083) {
    return {HfscOpcodeCategory::w6_activation_cas,
            kBaseV11Feature | kWave6ActiveFeatureBits, true};
  }
  if (opcode >= 0x0100 && opcode <= 0x0105) {
    return {HfscOpcodeCategory::w6_forge_dag,
            kCommunityV2FullMask | kRepositoryDagFeature, false};
  }
  if (opcode >= 0x0120 && opcode <= 0x0125) {
    return {HfscOpcodeCategory::w6_forge_collab,
            kCommunityV2FullMask | kRepositoryDagFeature |
                kSignedCollaborationFeature,
            false};
  }
  if (opcode >= 0x0200 && opcode <= 0x023F) {
    return {HfscOpcodeCategory::retired_v21, 0, false};
  }
  if (opcode >= 0x0300 && opcode <= 0x0301) {
    return {HfscOpcodeCategory::w6_product_raid,
            kCommunityV2FullMask | kProductRaidFeature, false};
  }
  if (opcode >= 0x0302 && opcode <= 0x0305) {
    return {HfscOpcodeCategory::w6_transition,
            kCommunityV2FullMask | kProductRaidFeature |
                kOnlineGeometryTransitionFeature,
            false};
  }
  if (opcode >= 0x0320 && opcode <= 0x0322) {
    return {HfscOpcodeCategory::w6_federation,
            kCommunityV2FullMask | kProductRaidFeature |
                kMultiCellFederationFeature,
            false};
  }
  if (opcode == 0x0323) {
    return {HfscOpcodeCategory::w6_cell_move_commit,
            kCommunityV2FullMask | kProductRaidFeature |
                kOnlineGeometryTransitionFeature | kMultiCellFederationFeature,
            false};
  }
  return {HfscOpcodeCategory::unassigned, 0, false};
}

enum class RaftCommandKindV2 : std::uint16_t {
  create = 1,
  rename = 2,
  link = 3,
  unlink = 4,
  publish_manifest = 5,
  acknowledge_result_floor = 6,
  expire_session = 7,
  update_cluster = 8,
  commit_format_feature = 9,

  commit_version = 10,
  restore_version = 11,
  pin_version = 12,
  unpin_version = 13,
  set_version_ref = 14,
  delete_version_ref = 15,
  set_version_policy = 16,
  prune_versions = 17,
  cow_fork_file = 18,
  overlay_fork_tree = 19,
  snapshot_create = 20,
  snapshot_delete = 21,
  joint_config = 22,
  rotate_ca = 23,
  revoke_issuer = 24,
  rotate_handle_key = 25,
  open_version_pin = 26,
  release_version_pin = 27,
};

struct RaftCommandV2 {
  SchemaVersion version{kRaftCommandV2Version};
  Uuid cluster_uuid{};
  Uuid client_uuid{};
  std::uint64_t session_epoch{};
  std::uint64_t request_sequence{};
  std::uint16_t opcode{};
  std::uint64_t required_features{};
  Bytes body;

  friend bool operator==(const RaftCommandV2&, const RaftCommandV2&) = default;
};

namespace detail {

inline FormatError validate_hfsc_v2(
    const RaftCommandV2& cmd, std::uint64_t supported_features,
    std::uint64_t committed_features) noexcept {
  if (const auto err = require_exact_version(cmd.version, kRaftCommandV2Version);
      err.code != FormatErrc::none) {
    return err;
  }
  if ((supported_features & kRetiredV21FeatureBits) != 0 ||
      (committed_features & kRetiredV21FeatureBits) != 0) {
    return {FormatErrc::unsupported_feature, kFramePrefixSize + 50};
  }
  const auto info = classify_hfsc_opcode(cmd.opcode);
  if (info.category == HfscOpcodeCategory::unassigned) {
    return {FormatErrc::unknown_command, kFramePrefixSize + 48, cmd.opcode};
  }
  if (info.category == HfscOpcodeCategory::retired_v21) {
    return {FormatErrc::unsupported_feature, kFramePrefixSize + 48, cmd.opcode};
  }
  if (info.category == HfscOpcodeCategory::w6_gc_neutral) {
    if ((supported_features & kWave6ActiveFeatureBits) == 0 ||
        (committed_features & kWave6ActiveFeatureBits) == 0) {
      return {FormatErrc::unsupported_feature, kFramePrefixSize + 48,
              cmd.opcode};
    }
  } else if (info.category == HfscOpcodeCategory::w6_activation_cas) {
    if ((supported_features & kWave6ActiveFeatureBits) == 0 ||
        (supported_features & kBaseV11Feature) == 0 ||
        (committed_features & kBaseV11Feature) == 0) {
      return {FormatErrc::unsupported_feature, kFramePrefixSize + 48,
              cmd.opcode};
    }
  } else {
    if ((info.required_feature_mask & ~supported_features) != 0 ||
        (info.required_feature_mask & ~committed_features) != 0) {
      return {FormatErrc::unsupported_feature, kFramePrefixSize + 48,
              info.required_feature_mask};
    }
  }
  if (const auto err = validate_feature_lattice(
          cmd.required_features, supported_features, committed_features,
          kFramePrefixSize + 50);
      err.code != FormatErrc::none) {
    return err;
  }
  if (all_zero(cmd.cluster_uuid) || all_zero(cmd.client_uuid) ||
      cmd.session_epoch == 0 || cmd.request_sequence == 0) {
    return {FormatErrc::invalid_field, kFramePrefixSize};
  }
  if (cmd.body.size() > kMaximumRaftCommandBody) {
    return {FormatErrc::size_limit, kFramePrefixSize + 58, cmd.body.size()};
  }
  return {};
}

}  // namespace detail

[[nodiscard]] inline Result<Bytes> encode_raft_command_v2(
    const RaftCommandV2& cmd,
    std::uint64_t supported_features = kCommunityV2FullMask,
    std::uint64_t committed_features = kCommunityV2FullMask) {
  if (const auto err =
          detail::validate_hfsc_v2(cmd, supported_features, committed_features);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  const std::size_t payload_bytes =
      detail::kRaftFixedPayloadSize + cmd.body.size();
  return Result<Bytes>::success(detail::encode_framed_with(
      kRaftCommandMagic, cmd.version, payload_bytes, [&](Writer& w) {
        w.fixed(cmd.cluster_uuid);
        w.fixed(cmd.client_uuid);
        w.u64(cmd.session_epoch);
        w.u64(cmd.request_sequence);
        w.u16(cmd.opcode);
        w.u64(cmd.required_features);
        w.u32(static_cast<std::uint32_t>(cmd.body.size()));
        w.raw(cmd.body);
      }));
}

[[nodiscard]] inline Result<RaftCommandV2> decode_raft_command_v2(
    std::span<const Byte> input,
    std::uint64_t supported_features = kCommunityV2FullMask,
    std::uint64_t committed_features = kCommunityV2FullMask) {
  auto frame = detail::decode_frame(
      input, kRaftCommandMagic, {2, 0, 0},
      detail::kRaftFixedPayloadSize + kMaximumRaftCommandBody);
  if (!frame) {
    return Result<RaftCommandV2>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }
  RaftCommandV2 cmd;
  cmd.version = frame.value().version;
  detail::Reader reader(frame.value().payload);
  std::uint32_t body_size{};
  if (!reader.fixed(cmd.cluster_uuid) || !reader.fixed(cmd.client_uuid) ||
      !reader.u64(cmd.session_epoch) || !reader.u64(cmd.request_sequence) ||
      !reader.u16(cmd.opcode) || !reader.u64(cmd.required_features) ||
      !reader.u32(body_size)) {
    return detail::read_failure<RaftCommandV2>(reader);
  }
  if (body_size > kMaximumRaftCommandBody) {
    return Result<RaftCommandV2>::failure(FormatErrc::size_limit,
                                          detail::kFramePrefixSize + 58,
                                          body_size);
  }
  if (body_size != reader.remaining()) {
    return Result<RaftCommandV2>::failure(FormatErrc::length_mismatch,
                                          detail::kFramePrefixSize + 58,
                                          body_size);
  }
  if (!reader.raw(body_size, cmd.body)) {
    return detail::read_failure<RaftCommandV2>(reader);
  }
  if (const auto err =
          detail::validate_hfsc_v2(cmd, supported_features, committed_features);
      err.code != FormatErrc::none) {
    return detail::validation_failure<RaftCommandV2>(err);
  }
  return Result<RaftCommandV2>::success(std::move(cmd));
}

}  // namespace harnessfs::format
