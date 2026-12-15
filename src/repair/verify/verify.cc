#include <harnessfs/repair/verify/verify.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <bit>
#include <limits>
#include <optional>
#include <set>
#include <utility>

namespace harnessfs::repair::verify {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

bool is_supported_community_geometry(
    const platform::ports::CodecGeometry& geometry) noexcept {
  return platform::ports::validate_codec_geometry(geometry).ok() &&
         geometry.family != platform::ports::CodecFamily::product_gf256 &&
         geometry.axis_widths.empty() && geometry.axis_parities.empty() &&
         geometry.k >= 1 && geometry.k <= 4 && geometry.m >= 1 &&
         geometry.m <= 2 &&
         static_cast<std::size_t>(geometry.k) + geometry.m <= kMaximumShards;
}

std::vector<CandidateAssessment> assess_candidates(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates) {
  std::vector<CandidateAssessment> assessments;
  assessments.reserve(candidates.size());
  for (std::size_t index = 0; index != candidates.size(); ++index) {
    CandidateRejectReason reason = CandidateRejectReason::none;
    const auto& candidate = candidates[index];
    const auto& shard = expected.shards[index];
    if (!candidate) {
      reason = CandidateRejectReason::missing;
    } else if (!format::encode_receipt(candidate->receipt)) {
      reason = CandidateRejectReason::invalid_receipt;
    } else if (candidate->receipt.cluster_uuid != expected.cluster_uuid ||
               candidate->receipt.object_id != expected.record.object_id ||
               candidate->receipt.data_generation !=
                   expected.record.data_generation ||
               candidate->receipt.extent_index != expected.record.extent_index) {
      reason = CandidateRejectReason::identity_mismatch;
    } else if (candidate->receipt.layout_epoch != expected.layout_epoch) {
      reason = CandidateRejectReason::layout_mismatch;
    } else if (candidate->receipt.k != expected.geometry.k ||
               candidate->receipt.m != expected.geometry.m) {
      reason = CandidateRejectReason::geometry_mismatch;
    } else if (candidate->receipt.shard_index != shard.shard_index) {
      reason = CandidateRejectReason::shard_index_mismatch;
    } else if (candidate->receipt.storage_node_uuid !=
                   shard.storage_node_uuid ||
               candidate->receipt.device_uuid != shard.device_uuid) {
      reason = CandidateRejectReason::target_mismatch;
    } else if (candidate->receipt.payload_length != shard.payload_length ||
               candidate->payload.size() != shard.payload_length) {
      reason = CandidateRejectReason::length_mismatch;
    } else if (candidate->receipt.payload_blake3 != shard.payload_blake3 ||
               platform::crypto::blake3_256(candidate->payload) !=
                   shard.payload_blake3) {
      reason = CandidateRejectReason::checksum_mismatch;
    }
    assessments.push_back(
        {static_cast<std::uint8_t>(index), reason});
  }
  return assessments;
}

struct SourceSet {
  VerificationErrc error{VerificationErrc::none};
  std::vector<std::uint8_t> indices;
  Bytes logical;
};

SourceSet find_root_verified_sources(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates,
    std::span<const CandidateAssessment> assessments,
    std::optional<std::uint8_t> excluded,
    const platform::ports::ErasureCodecPort& codec) {
  const auto width = expected.shards.size();
  std::size_t available = 0;
  for (std::size_t index = 0; index != width; ++index) {
    if (assessments[index].verified() &&
        (!excluded || index != *excluded)) {
      ++available;
    }
  }
  if (available < expected.geometry.k) {
    return {VerificationErrc::insufficient_verified_sources, {}, {}};
  }

  bool reconstructed_any = false;
  const auto limit = std::uint32_t{1} << width;
  for (std::uint32_t mask = 0; mask != limit; ++mask) {
    if (static_cast<std::uint16_t>(std::popcount(mask)) != expected.geometry.k) {
      continue;
    }
    std::vector<std::optional<Bytes>> selected(width);
    std::vector<std::uint8_t> indices;
    bool usable = true;
    for (std::size_t index = 0; index != width; ++index) {
      if ((mask & (std::uint32_t{1} << index)) == 0) continue;
      if (!assessments[index].verified() ||
          (excluded && index == *excluded)) {
        usable = false;
        break;
      }
      selected[index] = candidates[index]->payload;
      indices.push_back(static_cast<std::uint8_t>(index));
    }
    if (!usable) continue;
    auto logical = codec.decode(expected.geometry, expected.logical_length,
                                selected);
    if (!logical) continue;
    reconstructed_any = true;
    if (platform::crypto::blake3_256(logical.value()) != expected.content_root) {
      continue;
    }
    return {VerificationErrc::none, std::move(indices),
            std::move(logical).value()};
  }
  return {reconstructed_any ? VerificationErrc::content_root_mismatch
                            : VerificationErrc::reconstruction_failed,
          {}, {}};
}

std::vector<VerifiedSource> source_proofs(
    const RecordExpectation& expected,
    std::span<const std::uint8_t> indices) {
  std::vector<VerifiedSource> sources;
  sources.reserve(indices.size());
  for (const auto index : indices) {
    const auto& shard = expected.shards[index];
    sources.push_back({index, shard.storage_node_uuid, shard.device_uuid,
                       shard.payload_blake3});
  }
  return sources;
}

}  // namespace

VerificationErrc validate_expectation(
    const RecordExpectation& expected) noexcept {
  const auto total_shards =
      static_cast<std::size_t>(expected.geometry.k) + expected.geometry.m;
  if (!is_supported_community_geometry(expected.geometry) ||
      all_zero(expected.cluster_uuid) ||
      all_zero(expected.record.object_id) ||
      expected.record.data_generation == 0 || expected.layout_epoch == 0 ||
      expected.logical_length == 0 ||
      expected.logical_length > format::kMaximumLogicalRecord ||
      all_zero(expected.content_root) ||
      expected.shards.size() != total_shards) {
    return VerificationErrc::invalid_expectation;
  }
  const bool replicated =
      expected.geometry.family == platform::ports::CodecFamily::rep2 ||
      expected.geometry.family == platform::ports::CodecFamily::rep3;
  const auto expected_payload = replicated
                                    ? expected.logical_length
                                    : (expected.logical_length +
                                       expected.geometry.k - 1U) /
                                          expected.geometry.k;
  std::set<Uuid> nodes;
  std::set<Uuid> devices;
  for (std::size_t index = 0; index != expected.shards.size(); ++index) {
    const auto& shard = expected.shards[index];
    if (shard.shard_index != index || all_zero(shard.storage_node_uuid) ||
        all_zero(shard.device_uuid) ||
        shard.payload_length != expected_payload ||
        all_zero(shard.payload_blake3) ||
        !nodes.insert(shard.storage_node_uuid).second ||
        !devices.insert(shard.device_uuid).second) {
      return VerificationErrc::invalid_expectation;
    }
  }
  return VerificationErrc::none;
}

RecordVerification verify_record(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates,
    const platform::ports::ErasureCodecPort& codec) {
  RecordVerification result;
  result.error = validate_expectation(expected);
  if (result.error != VerificationErrc::none) return result;
  if (candidates.size() != expected.shards.size()) {
    result.error = VerificationErrc::candidate_count_mismatch;
    return result;
  }
  result.candidates = assess_candidates(expected, candidates);
  auto selected = find_root_verified_sources(expected, candidates,
                                              result.candidates, std::nullopt,
                                              codec);
  result.error = selected.error;
  if (selected.error == VerificationErrc::none) {
    result.sources = source_proofs(expected, selected.indices);
    result.content_root_verified = true;
  }
  return result;
}

RepairSourceSelection select_repair_sources(
    const RecordExpectation& expected,
    std::span<const std::optional<Candidate>> candidates,
    std::uint8_t repair_shard,
    const platform::ports::ErasureCodecPort& codec) {
  RepairSourceSelection result;
  result.repair_shard = repair_shard;
  result.error = validate_expectation(expected);
  if (result.error != VerificationErrc::none) return result;
  if (candidates.size() != expected.shards.size()) {
    result.error = VerificationErrc::candidate_count_mismatch;
    return result;
  }
  if (repair_shard >= expected.shards.size()) {
    result.error = VerificationErrc::invalid_repair_shard;
    return result;
  }
  result.candidates = assess_candidates(expected, candidates);
  auto selected = find_root_verified_sources(expected, candidates,
                                              result.candidates, repair_shard,
                                              codec);
  result.error = selected.error;
  if (selected.error != VerificationErrc::none) return result;
  auto encoded = codec.encode(expected.geometry, selected.logical);
  if (!encoded || repair_shard >= encoded.value().shards.size()) {
    result.error = VerificationErrc::reconstruction_failed;
    return result;
  }
  auto repaired = std::move(encoded.value().shards[repair_shard]);
  if (repaired.size() != expected.shards[repair_shard].payload_length ||
      platform::crypto::blake3_256(repaired) !=
          expected.shards[repair_shard].payload_blake3) {
    result.error = VerificationErrc::repaired_shard_checksum_mismatch;
    return result;
  }
  result.sources = source_proofs(expected, selected.indices);
  result.repaired_payload.assign(repaired.begin(), repaired.end());
  result.source_checksums_verified = true;
  result.content_root_verified = true;
  return result;
}

}  // namespace harnessfs::repair::verify
