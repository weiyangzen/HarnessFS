#include <harnessfs/distributed/hot/hot.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace format = harnessfs::format;
namespace hot = harnessfs::distributed::hot;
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

hot::Uuid uuid(std::uint8_t value) {
  hot::Uuid result{};
  result.back() = value;
  return result;
}

hot::Digest256 digest(std::uint8_t value) {
  hot::Digest256 result{};
  result.fill(value);
  return result;
}

hot::Bytes bytes(std::string_view value) {
  return {value.begin(), value.end()};
}

hot::PlacementMap placement_map(std::size_t node_count,
                                std::uint64_t epoch = 7,
                                std::size_t devices_per_node = 1) {
  hot::PlacementMap map;
  map.cluster_uuid = uuid(1);
  map.placement_epoch = epoch;
  map.committed_raft_index = epoch * 10;
  map.signer_uuid = uuid(2);
  map.signature.fill(0x5a);
  for (std::size_t node = 0; node != node_count; ++node) {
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

hot::RecordKey key(std::uint8_t identity, std::uint64_t generation = 1,
                   std::uint64_t extent = 0) {
  return {digest(identity), generation, extent};
}

hot::StageRequest request(hot::RecordKey record, std::uint32_t pg,
                          std::string_view payload) {
  return {record, pg, bytes(payload)};
}

hot::DurableReceipt receipt_for(const hot::PlacementMap& map,
                                const hot::PreparedRecord& prepared,
                                std::size_t replica) {
  hot::DurableReceipt receipt;
  receipt.cluster_uuid = map.cluster_uuid;
  receipt.object_id = prepared.key.object_id;
  receipt.data_generation = prepared.key.data_generation;
  receipt.extent_index = prepared.key.extent_index;
  receipt.layout_epoch = prepared.layout.layout_epoch;
  receipt.storage_node_uuid =
      prepared.layout.targets[replica].storage_node_uuid;
  receipt.device_uuid = prepared.layout.targets[replica].device_uuid;
  receipt.shard_index = static_cast<std::uint8_t>(replica);
  receipt.k = prepared.layout.k();
  receipt.m = prepared.layout.m();
  receipt.payload_length = prepared.payload_length;
  receipt.payload_blake3 = prepared.payload_blake3;
  receipt.seal_sequence = 100 + replica;
  return receipt;
}

void frozen_community_matrix_publishes_only_fully_protected_records() {
  std::uint8_t identity = 1;
  for (std::size_t nodes = 2; nodes <= 4; ++nodes) {
    for (const auto policy : {placement::Policy::raid5,
                              placement::Policy::raid6}) {
      auto map = placement_map(nodes);
      auto created = hot::HotRecordStore::create({policy, map});
      if (nodes == 2 && policy == placement::Policy::raid6) {
        CHECK(!created);
        CHECK(created.error().code == hot::HotErrc::policy_unavailable);
        continue;
      }
      CHECK(created);
      if (!created) continue;
      auto store = std::move(created).value();
      const auto expected = policy == placement::Policy::raid5 ? 2U : 3U;
      CHECK(store.required_replicas() == expected);
      CHECK(store.protection() == (expected == 2 ? hot::Protection::rep2
                                                 : hot::Protection::rep3));

      const std::string payload = "matrix-" + std::to_string(nodes) + "-" +
                                  std::to_string(expected);
      const auto record = key(identity++);
      auto staged = store.stage(request(record, 19, payload));
      CHECK(staged);
      if (!staged) continue;
      CHECK(staged.value().layout.targets.size() == expected);
      CHECK(staged.value().receipts.size() == expected);
      CHECK(staged.value().layout.k() == 1);
      CHECK(staged.value().layout.m() == expected - 1);
      std::set<hot::Uuid> target_nodes;
      std::set<hot::Uuid> target_devices;
      for (const auto& target : staged.value().layout.targets) {
        target_nodes.insert(target.storage_node_uuid);
        target_devices.insert(target.device_uuid);
      }
      CHECK(target_nodes.size() == expected);
      CHECK(target_devices.size() == expected);
      CHECK(!store.read(record));

      auto early = store.publish(staged.value().stage, map.placement_epoch);
      CHECK(!early);
      CHECK(early.error().code == hot::HotErrc::incomplete_receipts);
      CHECK(early.error().missing_replicas.size() == expected);
      for (std::size_t replica = 0; replica != expected; ++replica) {
        auto receipt = receipt_for(map, staged.value(), replica);
        auto submitted = replica == 0
                             ? store.record_receipt(
                                   staged.value().stage,
                                   format::encode_receipt(receipt).value())
                             : store.record_receipt(staged.value().stage,
                                                    receipt);
        CHECK(submitted);
        if (replica + 1 != expected) {
          auto incomplete =
              store.publish(staged.value().stage, map.placement_epoch);
          CHECK(!incomplete);
          CHECK(incomplete.error().code ==
                hot::HotErrc::incomplete_receipts);
          CHECK(incomplete.error().actual == replica + 1);
        }
      }
      auto published =
          store.publish(staged.value().stage, map.placement_epoch);
      CHECK(published);
      CHECK(published.value().layout.protection == store.protection());
      CHECK(published.value().published_at_sequence == 1);
      CHECK(!store.stage_state(staged.value().stage));
      CHECK(store.published(record).has_value());
      auto read = store.read(record);
      CHECK(read);
      CHECK(read.value() == bytes(payload));
    }
  }
}

void unavailable_and_under_policy_device_sets_fail_explicitly() {
  {
    auto map = placement_map(3);
    map.entries.back().state = format::PlacementState::unavailable;
    auto created =
        hot::HotRecordStore::create({placement::Policy::raid6, map});
    CHECK(created);
    if (created) {
      auto store = std::move(created).value();
      auto layout = store.layout_for(0, 4);
      auto staged = store.stage(request(key(20), 0, "data"));
      CHECK(!layout && !staged);
      CHECK(layout.error().code == hot::HotErrc::under_policy);
      CHECK(layout.error().expected == 3 && layout.error().actual == 2);
      CHECK(staged.error().code == hot::HotErrc::under_policy);
    }
  }
  {
    auto map = placement_map(4);
    auto created =
        hot::HotRecordStore::create({placement::Policy::raid5, map});
    CHECK(created);
    if (created) {
      auto store = std::move(created).value();
      auto layout = store.layout_for(3, 4);
      CHECK(layout);
      if (!layout) return;
      std::array one_target{layout.value().targets.front()};
      auto narrow = store.stage_on(request(key(21), 3, "data"), one_target);
      CHECK(!narrow);
      CHECK(narrow.error().code == hot::HotErrc::under_policy);
      CHECK(narrow.error().expected == 2 && narrow.error().actual == 1);

      std::array duplicate{layout.value().targets.front(),
                           layout.value().targets.front()};
      auto collapsed =
          store.stage_on(request(key(22), 3, "data"), duplicate);
      CHECK(!collapsed);
      CHECK(collapsed.error().code == hot::HotErrc::under_policy);

      auto unavailable_map = map;
      unavailable_map.entries.front().state =
          format::PlacementState::unavailable;
      auto unavailable_target = hot::ReplicaTarget{
          unavailable_map.entries.front().node_uuid,
          unavailable_map.entries.front().device_uuid};
      auto advanced = unavailable_map;
      advanced.placement_epoch = 8;
      advanced.committed_raft_index = 80;
      CHECK(store.install_placement(advanced));
      auto targets = layout.value().targets;
      targets.front() = unavailable_target;
      auto unavailable =
          store.stage_on(request(key(23), 3, "data"), targets);
      CHECK(!unavailable);
      CHECK(unavailable.error().code == hot::HotErrc::target_unavailable);
    }
  }
  {
    auto map = placement_map(2);
    map.entries.front().available_bytes = 3;
    auto created =
        hot::HotRecordStore::create({placement::Policy::raid5, map});
    CHECK(created);
    if (created) {
      auto store = std::move(created).value();
      auto staged = store.stage(request(key(24), 0, "four"));
      CHECK(!staged);
      CHECK(staged.error().code == hot::HotErrc::under_policy);
    }
  }
  {
    auto map = placement_map(3);
    map.entries.back().failure_domain_uuid =
        map.entries.front().failure_domain_uuid;
    auto created =
        hot::HotRecordStore::create({placement::Policy::raid6, map});
    CHECK(created);
    if (created) {
      auto store = std::move(created).value();
      auto staged = store.stage(request(key(25), 0, "data"));
      CHECK(!staged);
      CHECK(staged.error().code == hot::HotErrc::under_policy);
      CHECK(staged.error().expected == 3 && staged.error().actual == 2);
    }
  }
  {
    auto unsupported = hot::HotRecordStore::create(
        {placement::Policy::raid5, placement_map(5)});
    CHECK(!unsupported);
    CHECK(unsupported.error().code == hot::HotErrc::unsupported_topology);
  }
}

void stale_epochs_and_receipt_substitution_never_publish() {
  auto map = placement_map(3, 12);
  auto created =
      hot::HotRecordStore::create({placement::Policy::raid6, map});
  CHECK(created);
  if (!created) return;
  auto store = std::move(created).value();
  auto staged = store.stage(request(key(30), 4, "protected"));
  CHECK(staged);
  if (!staged) return;

  auto stale = receipt_for(map, staged.value(), 0);
  stale.layout_epoch = 11;
  auto stale_result = store.record_receipt(staged.value().stage, stale);
  CHECK(!stale_result);
  CHECK(stale_result.error().code == hot::HotErrc::stale_layout_epoch);

  auto weakened = receipt_for(map, staged.value(), 0);
  weakened.m = 1;
  auto weakened_result = store.record_receipt(staged.value().stage, weakened);
  CHECK(!weakened_result);
  CHECK(weakened_result.error().code == hot::HotErrc::receipt_mismatch);
  auto still_missing = store.publish(staged.value().stage, 12);
  CHECK(!still_missing);
  CHECK(still_missing.error().missing_replicas ==
        std::vector<std::uint8_t>({0, 1, 2}));

  for (std::size_t replica = 0; replica != 3; ++replica) {
    CHECK(store.record_receipt(staged.value().stage,
                               receipt_for(map, staged.value(), replica)));
  }
  auto conflict = receipt_for(map, staged.value(), 0);
  ++conflict.seal_sequence;
  auto conflict_result =
      store.record_receipt(staged.value().stage, conflict);
  CHECK(!conflict_result);
  CHECK(conflict_result.error().code == hot::HotErrc::receipt_conflict);

  auto next_map = map;
  next_map.placement_epoch = 13;
  next_map.committed_raft_index = 130;
  CHECK(store.install_placement(next_map));
  auto fenced = store.publish(staged.value().stage, 13);
  CHECK(!fenced);
  CHECK(fenced.error().code == hot::HotErrc::stale_layout_epoch);
  CHECK(!store.read(staged.value().key));
  auto old_receipt = receipt_for(map, staged.value(), 1);
  auto fenced_receipt =
      store.record_receipt(staged.value().stage, old_receipt);
  CHECK(!fenced_receipt);
  CHECK(fenced_receipt.error().code == hot::HotErrc::stale_layout_epoch);

  auto same_epoch = store.install_placement(next_map);
  CHECK(!same_epoch);
  CHECK(same_epoch.error.code ==
        hot::HotErrc::placement_epoch_not_increasing);
  CHECK(store.discard(staged.value().stage));

  auto current = store.stage(request(key(31), 4, "current"));
  CHECK(current);
  if (!current) return;
  for (std::size_t replica = 0; replica != 3; ++replica) {
    CHECK(store.record_receipt(
        current.value().stage,
        receipt_for(next_map, current.value(), replica)));
  }
  auto wrong_authority = store.publish(current.value().stage, 12);
  CHECK(!wrong_authority);
  CHECK(wrong_authority.error().code == hot::HotErrc::stale_layout_epoch);
  CHECK(store.publish(current.value().stage, 13));
  auto read = store.read(current.value().key);
  CHECK(read && read.value() == bytes("current"));
}

void pg_selection_rotates_nodes_and_devices_without_lowering_width() {
  auto map = placement_map(4, 21, 2);
  auto created =
      hot::HotRecordStore::create({placement::Policy::raid5, map});
  CHECK(created);
  if (!created) return;
  auto store = std::move(created).value();
  std::set<hot::ReplicaTarget> observed;
  for (std::uint32_t pg = 0; pg != 8; ++pg) {
    auto layout = store.layout_for(pg, 1);
    CHECK(layout);
    if (!layout) continue;
    CHECK(layout.value().targets.size() == 2);
    CHECK(layout.value().protection == hot::Protection::rep2);
    observed.insert(layout.value().targets.begin(),
                    layout.value().targets.end());
  }
  CHECK(observed.size() == 8);
}

}  // namespace

int main() {
  frozen_community_matrix_publishes_only_fully_protected_records();
  unavailable_and_under_policy_device_sets_fail_explicitly();
  stale_epochs_and_receipt_substitution_never_publish();
  pg_selection_rotates_nodes_and_devices_without_lowering_width();
  if (failures != 0) {
    std::cerr << failures << " HOT record contract checks failed\n";
    return 1;
  }
  std::cout << "HOT record contract checks passed\n";
  return 0;
}
