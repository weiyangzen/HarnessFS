#include "hedged_read.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace hedged = harnessfs::client::hedged_read;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

hedged::Bytes bytes(std::string_view value) {
  const auto* begin = reinterpret_cast<const std::byte*>(value.data());
  return {begin, begin + value.size()};
}

hedged::Candidate hot_candidate(std::string identity, std::uint64_t latency,
                                std::string payload, bool transport = true,
                                std::vector<std::uint64_t>* starts = nullptr) {
  return {std::move(identity), 0, 0,
          [latency, payload = std::move(payload), transport,
           starts](std::uint64_t start) {
            if (starts != nullptr) starts->push_back(start);
            return hedged::AttemptReply{bytes(payload), latency,
                                        payload.size(), transport};
          }};
}

hedged::Verification verify_hot(const hedged::Candidate&,
                                const hedged::AttemptReply& reply) {
  // This is the contract boundary where a real client checks the immutable
  // generation, receipt identity, and BLAKE3 digest.
  const auto accepted = reply.payload != bytes("bad!");
  return {accepted, accepted ? reply.payload : hedged::Bytes{}, 0,
          reply.physical_bytes};
}

void hot_selects_fastest_verified_replica() {
  hedged::Policy policy;
  policy.initial_hedge_delay_us = 100;
  policy.minimum_hedge_delay_us = 25;
  policy.maximum_hedge_delay_us = 10'000;
  hedged::Coordinator coordinator(policy);
  std::vector<std::uint64_t> starts;
  hedged::ReadRequest request;
  request.logical_bytes = 4;
  request.candidates = {
      hot_candidate("hot-a", 1'000, "bad!", true, &starts),
      hot_candidate("hot-b", 50, "good", true, &starts),
  };
  request.verify = verify_hot;
  const auto result = coordinator.read(request);
  expect(result && result.value().winner == "hot-b",
         "HOT hedge returns the fastest verified replica");
  expect(result && result.value().payload == bytes("good") &&
             result.value().completion_time_us == 150 &&
             result.value().completion_time_us < 1'000,
         "HOT result uses the verified bytes and scheduled completion time");
  expect(result && result.value().attempts == 2 &&
             result.value().physical_bytes == 8 && result.value().hedged,
         "HOT duplicate reads remain bounded and account physical bytes");
  expect(starts == std::vector<std::uint64_t>{0, 100},
         "fast path launches the duplicate at the adaptive delay");
}

void budget_counts_failed_and_unverified_attempts() {
  hedged::Policy policy;
  policy.amplification_limit_ppm = 1'500'000;
  policy.initial_hedge_delay_us = 10;
  policy.minimum_hedge_delay_us = 1;
  policy.maximum_hedge_delay_us = 100;
  hedged::Coordinator coordinator(policy);
  hedged::ReadRequest request;
  request.logical_bytes = 4;
  request.candidates = {
      hot_candidate("bad-a", 100, "bad!"),
      hot_candidate("bad-b", 1, "bad!"),
  };
  request.verify = verify_hot;
  const auto result = coordinator.read(request);
  expect(!result && result.error().code == hedged::Errc::amplification_budget,
         "unverified duplicate bytes still consume the amplification budget");
  expect(!result && result.error().physical_bytes == 4,
         "budget failure reports bytes issued before the blocked hedge");
}

void fast_primary_avoids_unneeded_amplification() {
  hedged::Policy policy;
  policy.initial_hedge_delay_us = 100;
  policy.minimum_hedge_delay_us = 1;
  hedged::Coordinator coordinator(policy);
  std::vector<std::uint64_t> starts;
  hedged::ReadRequest request;
  request.logical_bytes = 4;
  request.candidates = {
      hot_candidate("quick", 25, "good", true, &starts),
      hot_candidate("unused", 1, "good", true, &starts),
  };
  request.verify = verify_hot;
  const auto result = coordinator.read(request);
  expect(result && result.value().winner == "quick" &&
             result.value().attempts == 1 &&
             result.value().physical_bytes == 4 && !result.value().hedged,
         "a primary that completes before the threshold suppresses its hedge");
  expect(starts == std::vector<std::uint64_t>{0},
         "suppressed HOT hedge never reaches the transport");
}

void cold_requires_verified_shards_and_reconstructs_once() {
  hedged::Policy policy;
  policy.initial_hedge_delay_us = 50;
  policy.minimum_hedge_delay_us = 5;
  policy.maximum_hedge_delay_us = 1'000;
  policy.max_hedges = 2;
  hedged::Coordinator coordinator(policy);
  hedged::ReadRequest request;
  request.layout = hedged::Layout::cold;
  request.logical_bytes = 6;
  request.required_shards = 2;
  request.candidates = {
      {"cold-a", 0, 0,
       [](std::uint64_t) {
         return hedged::AttemptReply{bytes("bad"), 300, 3, true};
       }},
      {"cold-b", 1, 0,
       [](std::uint64_t) {
         return hedged::AttemptReply{bytes("def"), 100, 3, true};
       }},
      {"cold-c", 2, 0,
       [](std::uint64_t) {
         return hedged::AttemptReply{bytes("ghi"), 10, 3, true};
       }},
  };
  request.verify = [](const hedged::Candidate& candidate,
                      const hedged::AttemptReply& reply) {
    const auto accepted = candidate.shard_index != 0;
    return hedged::Verification{accepted,
                                accepted ? reply.payload : hedged::Bytes{},
                                candidate.shard_index, reply.physical_bytes};
  };
  request.assemble = [](std::span<const hedged::Verification> shards)
      -> std::optional<hedged::Bytes> {
    if (shards.size() < 2) return std::nullopt;
    auto ordered = std::vector<const hedged::Verification*>{};
    for (const auto& shard : shards) ordered.push_back(&shard);
    std::sort(ordered.begin(), ordered.end(),
              [](const auto* left, const auto* right) {
                return left->shard_index < right->shard_index;
              });
    hedged::Bytes result;
    for (const auto* shard : ordered) {
      result.insert(result.end(), shard->payload.begin(), shard->payload.end());
    }
    return result;
  };
  const auto result = coordinator.read(request);
  expect(result && result.value().winner == "cold-b" &&
             result.value().completion_time_us == 100,
         "COLD result is ready when the fastest valid shard set completes");
  expect(result && result.value().payload == bytes("defghi") &&
             result.value().attempts == 3,
         "COLD reconstruction uses only verifier-approved shards");
  expect(result && result.value().physical_bytes == 9,
         "COLD shard reads are charged individually against amplification");
}

void latency_history_adapts_the_next_hedge() {
  hedged::Policy policy;
  policy.initial_hedge_delay_us = 100;
  policy.minimum_hedge_delay_us = 10;
  policy.maximum_hedge_delay_us = 2'000;
  hedged::Coordinator coordinator(policy);
  hedged::ReadRequest first;
  first.logical_bytes = 4;
  first.candidates = {hot_candidate("primary", 1'000, "good"),
                      hot_candidate("backup", 200, "good")};
  first.verify = [](const hedged::Candidate&, const hedged::AttemptReply& reply) {
    return hedged::Verification{true, reply.payload, 0, reply.physical_bytes};
  };
  const auto first_result = coordinator.read(first);
  expect(first_result && first_result.value().hedge_delay_us == 100,
         "first read uses the configured hedge delay");
  expect(coordinator.latency_ewma("primary").has_value(),
         "accepted primary latency updates the EWMA");

  std::vector<std::uint64_t> starts;
  hedged::ReadRequest second;
  second.logical_bytes = 4;
  second.candidates = {hot_candidate("primary", 800, "good"),
                       hot_candidate("backup", 100, "good", true, &starts)};
  second.verify = first.verify;
  const auto second_result = coordinator.read(second);
  expect(second_result && second_result.value().hedge_delay_us == 500,
         "next hedge delay follows the primary latency EWMA");
  expect(starts == std::vector<std::uint64_t>{500},
         "adaptive delay is applied to the duplicate launch");
}

void malformed_requests_fail_closed() {
  hedged::Coordinator coordinator;
  hedged::ReadRequest duplicate;
  duplicate.layout = hedged::Layout::cold;
  duplicate.logical_bytes = 2;
  duplicate.required_shards = 2;
  duplicate.candidates = {hot_candidate("same", 1, "a"),
                          hot_candidate("same", 1, "b")};
  duplicate.verify = verify_hot;
  duplicate.assemble = [](std::span<const hedged::Verification>)
      -> std::optional<hedged::Bytes> { return std::nullopt; };
  const auto result = coordinator.read(duplicate);
  expect(!result && result.error().code == hedged::Errc::duplicate_candidate,
         "duplicate target identities are rejected before dispatch");

  duplicate.candidates[1].identity = "different";
  const auto duplicate_shard = coordinator.read(duplicate);
  expect(!duplicate_shard &&
             duplicate_shard.error().code == hedged::Errc::duplicate_shard,
         "two COLD candidates cannot claim the same shard");

  hedged::ReadRequest underreported;
  underreported.logical_bytes = 4;
  underreported.candidates = {
      {"underreported", 0, 4,
       [](std::uint64_t) {
         return hedged::AttemptReply{bytes("good"), 1, 1, true};
       }},
  };
  underreported.verify = verify_hot;
  const auto accounted = coordinator.read(underreported);
  expect(accounted && accounted.value().physical_bytes == 4,
         "transport accounting cannot report fewer bytes than its payload");
}

}  // namespace

int main() {
  hot_selects_fastest_verified_replica();
  budget_counts_failed_and_unverified_attempts();
  fast_primary_avoids_unneeded_amplification();
  cold_requires_verified_shards_and_reconstructs_once();
  latency_history_adapts_the_next_hedge();
  malformed_requests_fail_closed();
  return failures == 0 ? 0 : 1;
}
