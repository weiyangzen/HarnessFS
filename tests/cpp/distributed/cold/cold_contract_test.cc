#include <harnessfs/distributed/cold/cold.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace cold = harnessfs::distributed::cold;
namespace format = harnessfs::format;
namespace placement = harnessfs::placement;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

cold::Uuid uuid(std::uint8_t value) {
  cold::Uuid result{};
  result.back() = value;
  return result;
}

cold::Digest256 digest(std::uint8_t value) {
  cold::Digest256 result{};
  result.fill(value);
  return result;
}

cold::Bytes bytes(std::string_view value) {
  return {value.begin(), value.end()};
}

cold::PlacementMap placement_map(std::size_t nodes, std::uint64_t epoch = 7,
                                 std::size_t devices_per_node = 1) {
  cold::PlacementMap map;
  map.cluster_uuid = uuid(1);
  map.placement_epoch = epoch;
  map.committed_raft_index = epoch * 10;
  map.signer_uuid = uuid(2);
  map.signature.fill(0x5a);
  for (std::size_t node = 0; node != nodes; ++node) {
    for (std::size_t device = 0; device != devices_per_node; ++device) {
      format::PlacementEntry entry;
      entry.node_uuid = uuid(static_cast<std::uint8_t>(10 + node));
      entry.device_uuid = uuid(
          static_cast<std::uint8_t>(40 + node * devices_per_node + device));
      entry.failure_domain_uuid =
          uuid(static_cast<std::uint8_t>(80 + node));
      entry.capacity_bytes = 1'000'000;
      entry.available_bytes = 900'000;
      entry.weight = 1;
      entry.state = format::PlacementState::eligible;
      map.entries.push_back(entry);
    }
  }
  return map;
}

cold::RecordKey key(std::uint8_t identity, std::uint64_t generation = 1) {
  return {digest(identity), generation, 0};
}

cold::StageRequest request(cold::RecordKey record, std::uint32_t pg,
                           std::string_view payload) {
  return {record, pg, bytes(payload)};
}

cold::DurableReceipt receipt_for(const cold::PlacementMap& map,
                                 const cold::PreparedRecord& prepared,
                                 std::size_t shard) {
  cold::DurableReceipt receipt;
  receipt.cluster_uuid = map.cluster_uuid;
  receipt.object_id = prepared.key.object_id;
  receipt.data_generation = prepared.key.data_generation;
  receipt.extent_index = prepared.key.extent_index;
  receipt.layout_epoch = prepared.layout.layout_epoch;
  receipt.storage_node_uuid =
      prepared.shards[shard].target.storage_node_uuid;
  receipt.device_uuid = prepared.shards[shard].target.device_uuid;
  receipt.shard_index = static_cast<std::uint8_t>(shard);
  receipt.k = prepared.layout.geometry.k;
  receipt.m = prepared.layout.geometry.m;
  receipt.payload_length =
      static_cast<std::uint32_t>(prepared.shards[shard].payload.size());
  receipt.payload_blake3 = prepared.shards[shard].payload_blake3;
  receipt.seal_sequence = 100 + shard;
  return receipt;
}

void protect(cold::ColdRecordStore& store, const cold::PlacementMap& map,
             const cold::PreparedRecord& prepared) {
  for (std::size_t shard = 0; shard != prepared.shards.size(); ++shard) {
    auto receipt = receipt_for(map, prepared, shard);
    auto recorded = shard == 0
                        ? store.record_receipt(
                              prepared.stage,
                              format::encode_receipt(receipt).value())
                        : store.record_receipt(prepared.stage, receipt);
    CHECK(recorded);
  }
}

void frozen_geometry_table_is_exact_and_unavailable_is_explicit() {
  auto two_one = cold::community_geometry(placement::Policy::raid5, 3);
  auto three_one = cold::community_geometry(placement::Policy::raid5, 4);
  auto two_two = cold::community_geometry(placement::Policy::raid6, 4);
  CHECK(two_one && two_one.value() == cold::kCold2Plus1);
  CHECK(three_one && three_one.value() == cold::kCold3Plus1);
  CHECK(two_two && two_two.value() == cold::kCold2Plus2);
  for (const auto& unavailable : {
           cold::community_geometry(placement::Policy::raid5, 2),
           cold::community_geometry(placement::Policy::raid6, 2),
           cold::community_geometry(placement::Policy::raid6, 3)}) {
    CHECK(!unavailable);
    CHECK(unavailable.error().code ==
          cold::ColdErrc::cold_geometry_unavailable);
  }
  CHECK(cold::community_geometry(placement::Policy::raid5, 1).error().code ==
        cold::ColdErrc::unsupported_topology);
  CHECK(cold::community_geometry(placement::Policy::raid6, 5).error().code ==
        cold::ColdErrc::unsupported_topology);

  for (const auto& config : {
           cold::ColdConfig{placement::Policy::raid5, placement_map(2)},
           cold::ColdConfig{placement::Policy::raid6, placement_map(2)},
           cold::ColdConfig{placement::Policy::raid6, placement_map(3)}}) {
    auto created = cold::ColdRecordStore::create(config);
    CHECK(!created);
    CHECK(created.error().code == cold::ColdErrc::cold_geometry_unavailable);
  }
}

void every_geometry_requires_exact_placement_and_all_receipts() {
  struct Case {
    placement::Policy policy;
    std::size_t nodes;
    cold::Geometry expected;
  };
  std::uint8_t identity = 10;
  for (const auto& test :
       std::array{Case{placement::Policy::raid5, 3, cold::kCold2Plus1},
                  Case{placement::Policy::raid5, 4, cold::kCold3Plus1},
                  Case{placement::Policy::raid6, 4, cold::kCold2Plus2}}) {
    auto map = placement_map(test.nodes);
    auto created = cold::ColdRecordStore::create({test.policy, map});
    CHECK(created);
    if (!created) continue;
    auto store = std::move(created).value();
    CHECK(store.geometry() == test.expected);
    const std::string payload =
        "nonempty-cold-" + std::to_string(test.expected.k) + "+" +
        std::to_string(test.expected.m);
    const auto record = key(identity++);
    auto staged = store.stage(request(record, 13, payload));
    CHECK(staged);
    if (!staged) continue;
    CHECK(staged.value().layout.geometry == test.expected);
    CHECK(staged.value().shards.size() == test.expected.width());
    CHECK(!staged.value().fully_protected());
    CHECK(!store.read(record));
    std::set<cold::Uuid> nodes;
    std::set<cold::Uuid> devices;
    for (const auto& shard : staged.value().shards) {
      nodes.insert(shard.target.storage_node_uuid);
      devices.insert(shard.target.device_uuid);
      CHECK(!shard.payload.empty());
    }
    CHECK(nodes.size() == test.expected.width());
    CHECK(devices.size() == test.expected.width());

    for (std::size_t shard = 0; shard != test.expected.width(); ++shard) {
      auto early = store.publish(staged.value().stage, map.placement_epoch);
      CHECK(!early);
      CHECK(early.error().code == cold::ColdErrc::incomplete_receipts);
      CHECK(early.error().actual == shard);
      CHECK(store.record_receipt(staged.value().stage,
                                 receipt_for(map, staged.value(), shard)));
    }
    auto published = store.publish(staged.value().stage, map.placement_epoch);
    CHECK(published);
    CHECK(!store.stage_state(staged.value().stage));
    CHECK(published.value().readable_with(test.expected.k));
    CHECK(!published.value().readable_with(test.expected.k - 1));
    CHECK(published.value().fully_writable_with(test.expected.width()));
    CHECK(!published.value().fully_writable_with(test.expected.width() - 1));
    auto read = store.read(record);
    CHECK(read && read.value() == bytes(payload));
  }
}

void under_policy_parity_and_epoch_substitutions_fail_closed() {
  auto map = placement_map(4, 20);
  auto created = cold::ColdRecordStore::create(
      {placement::Policy::raid6, map});
  CHECK(created);
  if (!created) return;
  auto store = std::move(created).value();
  auto layout = store.layout_for(1, 4);
  CHECK(layout);
  if (!layout) return;

  auto narrow_targets = layout.value().targets;
  narrow_targets.pop_back();
  auto narrow = store.stage_on(request(key(30), 1, "narrow"), narrow_targets);
  CHECK(!narrow && narrow.error().code == cold::ColdErrc::under_policy);
  auto duplicate_targets = layout.value().targets;
  duplicate_targets.back() = duplicate_targets.front();
  auto collapsed =
      store.stage_on(request(key(31), 1, "duplicate"), duplicate_targets);
  CHECK(!collapsed && collapsed.error().code == cold::ColdErrc::under_policy);

  auto staged = store.stage(request(key(32), 1, "protected"));
  CHECK(staged);
  if (!staged) return;
  auto lowered = receipt_for(map, staged.value(), 0);
  lowered.m = 1;
  auto lowered_result = store.record_receipt(staged.value().stage, lowered);
  CHECK(!lowered_result);
  CHECK(lowered_result.error().code == cold::ColdErrc::receipt_mismatch);
  auto stale = receipt_for(map, staged.value(), 0);
  stale.layout_epoch = 19;
  auto stale_result = store.record_receipt(staged.value().stage, stale);
  CHECK(!stale_result);
  CHECK(stale_result.error().code == cold::ColdErrc::stale_layout_epoch);
  CHECK(!store.publish(staged.value().stage, 19));

  protect(store, map, staged.value());
  auto advanced = map;
  advanced.placement_epoch = 21;
  advanced.committed_raft_index = 210;
  CHECK(store.install_placement(advanced));
  auto fenced = store.publish(staged.value().stage, 21);
  CHECK(!fenced &&
        fenced.error().code == cold::ColdErrc::stale_layout_epoch);
  CHECK(!store.read(staged.value().key));
  CHECK(store.discard(staged.value().stage));

  advanced.entries.back().state = format::PlacementState::unavailable;
  auto next = advanced;
  next.placement_epoch = 22;
  next.committed_raft_index = 220;
  CHECK(store.install_placement(next));
  auto under_policy = store.stage(request(key(33), 1, "blocked"));
  CHECK(!under_policy);
  CHECK(under_policy.error().code == cold::ColdErrc::under_policy);
  CHECK(under_policy.error().expected == 4 && under_policy.error().actual == 3);
}

void only_verified_shards_reach_reconstruction() {
  auto map = placement_map(4);
  auto created = cold::ColdRecordStore::create(
      {placement::Policy::raid6, map});
  CHECK(created);
  if (!created) return;
  auto store = std::move(created).value();
  auto staged = store.stage(request(key(40), 0, "verified-read-payload"));
  CHECK(staged);
  if (!staged) return;
  protect(store, map, staged.value());
  CHECK(store.publish(staged.value().stage, map.placement_epoch));

  std::vector<std::optional<cold::ReadShard>> candidates;
  for (std::size_t index = 0; index != staged.value().shards.size(); ++index) {
    candidates.emplace_back(cold::ReadShard{
        receipt_for(map, staged.value(), index),
        staged.value().shards[index].payload});
  }
  candidates[0]->payload[0] ^= 0xffU;
  auto one_corrupt = store.read_from(staged.value().key, candidates);
  CHECK(one_corrupt && one_corrupt.value() == bytes("verified-read-payload"));
  candidates[1]->receipt.layout_epoch = map.placement_epoch - 1;
  auto two_corrupt = store.read_from(staged.value().key, candidates);
  // Two valid shards remain in 2+2, so this is still readable.
  CHECK(two_corrupt &&
        two_corrupt.value() == bytes("verified-read-payload"));

  candidates[2]->receipt.m = 1;
  auto three_corrupt = store.read_from(staged.value().key, candidates);
  CHECK(!three_corrupt);
  CHECK(three_corrupt.error().code ==
        cold::ColdErrc::insufficient_verified_shards);
  CHECK(three_corrupt.error().expected == 2 && three_corrupt.error().actual == 1);
  candidates.pop_back();
  auto wrong_width = store.read_from(staged.value().key, candidates);
  CHECK(!wrong_width &&
        wrong_width.error().code == cold::ColdErrc::shard_count_mismatch);
}

}  // namespace

int main() {
  frozen_geometry_table_is_exact_and_unavailable_is_explicit();
  every_geometry_requires_exact_placement_and_all_receipts();
  under_policy_parity_and_epoch_substitutions_fail_closed();
  only_verified_shards_reach_reconstruction();
  if (failures != 0) {
    std::cerr << failures << " COLD record contract checks failed\n";
    return 1;
  }
  std::cout << "COLD record contract checks passed\n";
  return 0;
}
