#pragma once

#include <harnessfs/format/formats.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::repair::verify {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;
using Uuid = format::Uuid;

inline constexpr std::size_t kMaximumShards = 6;

struct RecordId {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};

  friend constexpr bool operator==(const RecordId&, const RecordId&) = default;
  friend constexpr auto operator<=>(const RecordId&, const RecordId&) = default;
};

struct ShardExpectation {
  std::uint8_t shard_index{};
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};

  friend constexpr bool operator==(const ShardExpectation&,
                                   const ShardExpectation&) = default;
};

// This is a frozen locator/catalog view. The content root is the immutable
// logical identity, while each shard digest and target come from the sealed
// physical generation selected by layout_epoch.
struct RecordExpectation {
  Uuid cluster_uuid{};
  RecordId record;
  std::uint64_t layout_epoch{};
  platform::ports::CodecGeometry geometry{
      platform::ports::CodecFamily::rep2, 1, 1, {}, {}};
  std::uint32_t logical_length{};
  Digest256 content_root{};
  std::vector<ShardExpectation> shards;

  friend bool operator==(const RecordExpectation&,
                         const RecordExpectation&) = default;
};

struct Candidate {
  DurableReceipt receipt;
  Bytes payload;

  friend bool operator==(const Candidate&, const Candidate&) = default;
};

enum class CandidateRejectReason : std::uint8_t {
  none = 0,
  missing,
  invalid_receipt,
  identity_mismatch,
  layout_mismatch,
  geometry_mismatch,
  shard_index_mismatch,
  target_mismatch,
  length_mismatch,
  checksum_mismatch,
};

[[nodiscard]] constexpr std::string_view to_string(
    CandidateRejectReason reason) noexcept {
  switch (reason) {
    case CandidateRejectReason::none: return "none";
    case CandidateRejectReason::missing: return "missing";
    case CandidateRejectReason::invalid_receipt: return "invalid_receipt";
    case CandidateRejectReason::identity_mismatch: return "identity_mismatch";
    case CandidateRejectReason::layout_mismatch: return "layout_mismatch";
    case CandidateRejectReason::geometry_mismatch: return "geometry_mismatch";
    case CandidateRejectReason::shard_index_mismatch:
      return "shard_index_mismatch";
    case CandidateRejectReason::target_mismatch: return "target_mismatch";
    case CandidateRejectReason::length_mismatch: return "length_mismatch";
    case CandidateRejectReason::checksum_mismatch: return "checksum_mismatch";
  }
  return "unknown";
}

enum class VerificationErrc : std::uint8_t {
  none = 0,
  invalid_expectation,
  candidate_count_mismatch,
  invalid_repair_shard,
  insufficient_verified_sources,
  reconstruction_failed,
  content_root_mismatch,
  repaired_shard_checksum_mismatch,
};

[[nodiscard]] constexpr std::string_view to_string(
    VerificationErrc error) noexcept {
  switch (error) {
    case VerificationErrc::none: return "none";
    case VerificationErrc::invalid_expectation: return "invalid_expectation";
    case VerificationErrc::candidate_count_mismatch:
      return "candidate_count_mismatch";
    case VerificationErrc::invalid_repair_shard:
      return "invalid_repair_shard";
    case VerificationErrc::insufficient_verified_sources:
      return "insufficient_verified_sources";
    case VerificationErrc::reconstruction_failed:
      return "reconstruction_failed";
    case VerificationErrc::content_root_mismatch:
      return "content_root_mismatch";
    case VerificationErrc::repaired_shard_checksum_mismatch:
      return "repaired_shard_checksum_mismatch";
  }
  return "unknown";
}

struct CandidateAssessment {
  std::uint8_t shard_index{};
  CandidateRejectReason reason{CandidateRejectReason::none};

  [[nodiscard]] constexpr bool verified() const noexcept {
    return reason == CandidateRejectReason::none;
  }
  friend constexpr bool operator==(const CandidateAssessment&,
                                   const CandidateAssessment&) = default;
};

struct VerifiedSource {
  std::uint8_t shard_index{};
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  Digest256 payload_blake3{};

  friend constexpr bool operator==(const VerifiedSource&,
                                   const VerifiedSource&) = default;
};

struct RecordVerification {
  VerificationErrc error{VerificationErrc::none};
  std::vector<CandidateAssessment> candidates;
  std::vector<VerifiedSource> sources;
  bool content_root_verified{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == VerificationErrc::none && content_root_verified;
  }
  friend bool operator==(const RecordVerification&,
                         const RecordVerification&) = default;
};

struct RepairSourceSelection {
  VerificationErrc error{VerificationErrc::none};
  std::uint8_t repair_shard{};
  std::vector<CandidateAssessment> candidates;
  std::vector<VerifiedSource> sources;
  Bytes repaired_payload;
  bool source_checksums_verified{};
  bool content_root_verified{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == VerificationErrc::none && !sources.empty() &&
           source_checksums_verified && content_root_verified;
  }
  friend bool operator==(const RepairSourceSelection&,
                         const RepairSourceSelection&) = default;
};

// Rejects malformed geometry, non-distinct targets, zero identities, and
// shard lengths that do not match the frozen codec geometry.
[[nodiscard]] VerificationErrc validate_expectation(
    const RecordExpectation& expected) noexcept;

// Verifies every candidate's sealed receipt and payload checksum, then chooses
// a deterministic minimum-k set whose reconstruction matches content_root.
// It never treats a per-shard checksum alone as logical-root authority.
[[nodiscard]] RecordVerification verify_record(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates,
    const platform::ports::ErasureCodecPort& codec);

// The repair target is excluded from the source set. Success returns the exact
// canonical bytes for that shard only after both source checksums and the
// reconstructed logical content root have been verified.
[[nodiscard]] RepairSourceSelection select_repair_sources(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates,
    std::uint8_t repair_shard,
    const platform::ports::ErasureCodecPort& codec);

}  // namespace harnessfs::repair::verify
