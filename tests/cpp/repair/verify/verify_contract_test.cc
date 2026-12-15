#include <harnessfs/repair/verify/verify.hpp>

#include "test_support.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>

namespace verify = harnessfs::repair::verify;
namespace support = harnessfs::repair::verify::test_support;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

constexpr std::array kFrozenLayouts{
    harnessfs::codec::MatrixId::rep2_v1,
    harnessfs::codec::MatrixId::rep3_v1,
    harnessfs::codec::MatrixId::xor_2_1_v1,
    harnessfs::codec::MatrixId::xor_3_1_v1,
    harnessfs::codec::MatrixId::pq_2_2_v1,
};

void every_frozen_hot_cold_loss_has_verified_sources() {
  std::uint8_t seed = 10;
  for (const auto matrix : kFrozenLayouts) {
    auto intact = support::fixture(matrix, seed++);
    const auto geometry = harnessfs::codec::geometry(matrix).value();
    CHECK(verify::validate_expectation(intact.expected) ==
          verify::VerificationErrc::none);
    auto healthy = verify::verify_record(intact.expected, intact.candidates,
                                         support::erasure_codec());
    CHECK(healthy);
    CHECK(healthy.sources.size() == geometry.data_shards);
    for (std::size_t lost = 0; lost != intact.candidates.size(); ++lost) {
      auto damaged = intact;
      damaged.candidates[lost].reset();
      auto selected = verify::select_repair_sources(
          damaged.expected, damaged.candidates,
          static_cast<std::uint8_t>(lost), support::erasure_codec());
      CHECK(selected);
      CHECK(selected.sources.size() == geometry.data_shards);
      CHECK(selected.repaired_payload == intact.stripe.shards[lost]);
      CHECK(selected.source_checksums_verified);
      CHECK(selected.content_root_verified);
      CHECK(selected.candidates[lost].reason ==
            verify::CandidateRejectReason::missing);
      for (const auto& source : selected.sources) {
        CHECK(source.shard_index != lost);
      }
    }
  }
}

void every_within_tolerance_multi_loss_reconstructs() {
  for (const auto matrix : {harnessfs::codec::MatrixId::rep3_v1,
                            harnessfs::codec::MatrixId::pq_2_2_v1}) {
    auto intact = support::fixture(matrix, static_cast<std::uint8_t>(matrix));
    auto damaged = intact;
    damaged.candidates[0].reset();
    damaged.candidates[1].reset();
    for (std::uint8_t lost : {std::uint8_t{0}, std::uint8_t{1}}) {
      auto selected = verify::select_repair_sources(
          damaged.expected, damaged.candidates, lost,
          support::erasure_codec());
      CHECK(selected);
      CHECK(selected.repaired_payload == intact.stripe.shards[lost]);
    }
  }
}

void beyond_tolerance_is_exact_and_never_fabricates_a_source() {
  std::uint8_t seed = 40;
  for (const auto matrix : kFrozenLayouts) {
    auto damaged = support::fixture(matrix, seed++);
    const auto geometry = harnessfs::codec::geometry(matrix).value();
    for (std::size_t index = 0;
         index != static_cast<std::size_t>(geometry.parity_shards) + 1;
         ++index) {
      damaged.candidates[index].reset();
    }
    auto selected = verify::select_repair_sources(
        damaged.expected, damaged.candidates, 0, support::erasure_codec());
    CHECK(!selected);
    CHECK(selected.error ==
          verify::VerificationErrc::insufficient_verified_sources);
    CHECK(selected.sources.empty());
    CHECK(!selected.source_checksums_verified);
    CHECK(!selected.content_root_verified);
  }
}

void corrupt_and_unsealed_candidates_are_rejected() {
  auto damaged = support::fixture(harnessfs::codec::MatrixId::rep3_v1, 60);
  damaged.candidates[0]->payload[0] ^= 0x80U;
  damaged.candidates[1]->receipt.object_id = support::digest(99);
  auto verified = verify::verify_record(damaged.expected, damaged.candidates,
                                        support::erasure_codec());
  CHECK(verified);
  CHECK(verified.candidates[0].reason ==
        verify::CandidateRejectReason::checksum_mismatch);
  CHECK(verified.candidates[1].reason ==
        verify::CandidateRejectReason::identity_mismatch);
  CHECK(verified.sources.size() == 1);
  CHECK(verified.sources.front().shard_index == 2);

  auto stale = support::fixture(harnessfs::codec::MatrixId::rep3_v1, 61);
  --stale.candidates[0]->receipt.layout_epoch;
  stale.candidates[1]->receipt.seal_sequence = 0;
  auto inspected = verify::verify_record(stale.expected, stale.candidates,
                                         support::erasure_codec());
  CHECK(inspected);
  CHECK(inspected.candidates[0].reason ==
        verify::CandidateRejectReason::layout_mismatch);
  CHECK(inspected.candidates[1].reason ==
        verify::CandidateRejectReason::invalid_receipt);
  CHECK(inspected.sources.front().shard_index == 2);
}

void logical_root_is_required_in_addition_to_shard_checksum() {
  auto forged = support::fixture(harnessfs::codec::MatrixId::rep2_v1, 70);
  auto wrong_payload = forged.logical;
  wrong_payload[0] ^= 0x20U;
  support::replace_candidate_payload(forged, 0, std::move(wrong_payload));
  forged.candidates[1].reset();
  auto selected = verify::select_repair_sources(forged.expected,
                                                forged.candidates, 1,
                                                support::erasure_codec());
  CHECK(!selected);
  CHECK(selected.candidates.size() == 2);
  if (selected.candidates.size() == 2) {
    CHECK(selected.candidates[0].verified());
  }
  CHECK(selected.error == verify::VerificationErrc::content_root_mismatch);
  CHECK(selected.sources.empty());
  CHECK(!selected.content_root_verified);
}

void reconstructed_target_must_match_its_frozen_checksum() {
  auto damaged = support::fixture(harnessfs::codec::MatrixId::xor_2_1_v1, 71);
  damaged.candidates[0].reset();
  damaged.expected.shards[0].payload_blake3 = support::digest(0xa5);
  auto selected = verify::select_repair_sources(damaged.expected,
                                                damaged.candidates, 0,
                                                support::erasure_codec());
  CHECK(!selected);
  CHECK(selected.error ==
        verify::VerificationErrc::repaired_shard_checksum_mismatch);
  CHECK(selected.sources.empty());
}

void malformed_frozen_contracts_fail_closed() {
  auto invalid = support::fixture(harnessfs::codec::MatrixId::rep2_v1, 80);
  invalid.expected.shards[1].storage_node_uuid =
      invalid.expected.shards[0].storage_node_uuid;
  CHECK(verify::validate_expectation(invalid.expected) ==
        verify::VerificationErrc::invalid_expectation);
  CHECK(verify::verify_record(invalid.expected, invalid.candidates,
                              support::erasure_codec())
            .error == verify::VerificationErrc::invalid_expectation);

  auto wrong_count = support::fixture(harnessfs::codec::MatrixId::rep2_v1, 81);
  wrong_count.candidates.pop_back();
  CHECK(verify::verify_record(wrong_count.expected, wrong_count.candidates,
                              support::erasure_codec())
            .error == verify::VerificationErrc::candidate_count_mismatch);
  CHECK(verify::select_repair_sources(wrong_count.expected,
                                     wrong_count.candidates, 9,
                                     support::erasure_codec())
            .error == verify::VerificationErrc::candidate_count_mismatch);
}

}  // namespace

int main() {
  every_frozen_hot_cold_loss_has_verified_sources();
  every_within_tolerance_multi_loss_reconstructs();
  beyond_tolerance_is_exact_and_never_fabricates_a_source();
  corrupt_and_unsealed_candidates_are_rejected();
  logical_root_is_required_in_addition_to_shard_checksum();
  reconstructed_target_must_match_its_frozen_checksum();
  malformed_frozen_contracts_fail_closed();
  return failures == 0 ? 0 : 1;
}
