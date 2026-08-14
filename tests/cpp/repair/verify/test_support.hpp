#pragma once

#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/repair/verify/verify.hpp>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace harnessfs::repair::verify::test_support {

inline Uuid uuid(std::uint8_t seed) {
  Uuid result{};
  result.back() = seed;
  return result;
}

inline Digest256 digest(std::uint8_t seed) {
  Digest256 result{};
  result.fill(seed);
  return result;
}

inline Bytes bytes(std::string_view text) {
  return {text.begin(), text.end()};
}

struct Fixture {
  RecordExpectation expected;
  std::vector<std::optional<Candidate>> candidates;
  codec::EncodedStripe stripe;
  Bytes logical;
};

inline Fixture fixture(codec::MatrixId matrix_id, std::uint8_t seed,
                       std::string_view text = "scrub-verification-payload") {
  Fixture result;
  result.logical = bytes(text);
  auto encoded = codec::encode(matrix_id, result.logical);
  if (!encoded) return result;
  result.stripe = encoded.value();
  const auto geometry = codec::geometry(matrix_id).value();
  result.expected.cluster_uuid = uuid(1);
  result.expected.record = {
      digest(seed), std::uint64_t{10} + seed, std::uint64_t{20} + seed};
  result.expected.layout_epoch = std::uint64_t{100} + seed;
  result.expected.matrix_id = matrix_id;
  result.expected.logical_length =
      static_cast<std::uint32_t>(result.logical.size());
  result.expected.content_root = manifest::blake3_256(result.logical);
  for (std::size_t index = 0; index != result.stripe.shards.size(); ++index) {
    ShardExpectation expected_shard;
    expected_shard.shard_index = static_cast<std::uint8_t>(index);
    expected_shard.storage_node_uuid =
        uuid(static_cast<std::uint8_t>(10 + index));
    expected_shard.device_uuid =
        uuid(static_cast<std::uint8_t>(40 + index));
    expected_shard.payload_length =
        static_cast<std::uint32_t>(result.stripe.shards[index].size());
    expected_shard.payload_blake3 =
        manifest::blake3_256(result.stripe.shards[index]);
    result.expected.shards.push_back(expected_shard);

    DurableReceipt receipt;
    receipt.cluster_uuid = result.expected.cluster_uuid;
    receipt.object_id = result.expected.record.object_id;
    receipt.data_generation = result.expected.record.data_generation;
    receipt.extent_index = result.expected.record.extent_index;
    receipt.layout_epoch = result.expected.layout_epoch;
    receipt.storage_node_uuid = expected_shard.storage_node_uuid;
    receipt.device_uuid = expected_shard.device_uuid;
    receipt.shard_index = expected_shard.shard_index;
    receipt.k = geometry.data_shards;
    receipt.m = geometry.parity_shards;
    receipt.payload_length = expected_shard.payload_length;
    receipt.payload_blake3 = expected_shard.payload_blake3;
    receipt.seal_sequence = 1000 + index;
    result.candidates.emplace_back(
        Candidate{receipt, result.stripe.shards[index]});
  }
  return result;
}

inline void replace_candidate_payload(Fixture& value, std::size_t index,
                                      Bytes payload) {
  const auto checksum = manifest::blake3_256(payload);
  value.expected.shards[index].payload_length =
      static_cast<std::uint32_t>(payload.size());
  value.expected.shards[index].payload_blake3 = checksum;
  value.candidates[index]->receipt.payload_length =
      static_cast<std::uint32_t>(payload.size());
  value.candidates[index]->receipt.payload_blake3 = checksum;
  value.candidates[index]->payload = std::move(payload);
}

}  // namespace harnessfs::repair::verify::test_support
