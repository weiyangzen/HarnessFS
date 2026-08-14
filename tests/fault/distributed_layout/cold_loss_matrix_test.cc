#include <harnessfs/distributed/cold/cold.hpp>

#include <bit>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace cold = harnessfs::distributed::cold;
namespace format = harnessfs::format;
namespace placement = harnessfs::placement;

int failures = 0;

void expect(bool condition, std::string_view description) {
  if (!condition) {
    std::cerr << "failed: " << description << '\n';
    ++failures;
  }
}

cold::Uuid uuid(std::uint8_t value) {
  cold::Uuid result{};
  result.back() = value;
  return result;
}

cold::PlacementMap map_for(std::size_t nodes, std::uint64_t epoch) {
  cold::PlacementMap map;
  map.cluster_uuid = uuid(1);
  map.placement_epoch = epoch;
  map.committed_raft_index = epoch * 10;
  map.signer_uuid = uuid(2);
  map.signature.fill(0xa5);
  for (std::size_t node = 0; node != nodes; ++node) {
    format::PlacementEntry entry;
    entry.node_uuid = uuid(static_cast<std::uint8_t>(10 + node));
    entry.device_uuid = uuid(static_cast<std::uint8_t>(30 + node));
    entry.failure_domain_uuid = uuid(static_cast<std::uint8_t>(50 + node));
    entry.capacity_bytes = 1'000'000;
    entry.available_bytes = 900'000;
    entry.weight = 1;
    entry.state = format::PlacementState::eligible;
    map.entries.push_back(entry);
  }
  return map;
}

cold::DurableReceipt receipt(const cold::PlacementMap& map,
                             const cold::PreparedRecord& prepared,
                             std::size_t shard) {
  cold::DurableReceipt result;
  result.cluster_uuid = map.cluster_uuid;
  result.object_id = prepared.key.object_id;
  result.data_generation = prepared.key.data_generation;
  result.extent_index = prepared.key.extent_index;
  result.layout_epoch = prepared.layout.layout_epoch;
  result.storage_node_uuid =
      prepared.shards[shard].target.storage_node_uuid;
  result.device_uuid = prepared.shards[shard].target.device_uuid;
  result.shard_index = static_cast<std::uint8_t>(shard);
  result.k = prepared.layout.geometry.k;
  result.m = prepared.layout.geometry.m;
  result.payload_length =
      static_cast<std::uint32_t>(prepared.shards[shard].payload.size());
  result.payload_blake3 = prepared.shards[shard].payload_blake3;
  result.seal_sequence = 1 + shard;
  return result;
}

void exhaust_loss_matrix(placement::Policy policy, std::size_t nodes,
                         std::uint8_t identity) {
  const auto map = map_for(nodes, identity);
  auto created = cold::ColdRecordStore::create({policy, map});
  expect(static_cast<bool>(created), "applicable geometry creates");
  if (!created) return;
  auto store = std::move(created).value();
  cold::Digest256 object{};
  object.fill(identity);
  const std::string source = "loss-matrix-" + std::to_string(identity);
  auto staged = store.stage({{object, 1, 0}, 17,
                             cold::Bytes(source.begin(), source.end())});
  expect(static_cast<bool>(staged), "nonempty record stages");
  if (!staged) return;
  for (std::size_t shard = 0; shard != staged.value().shards.size(); ++shard) {
    expect(static_cast<bool>(store.record_receipt(
               staged.value().stage, receipt(map, staged.value(), shard))),
           "all durable receipts record");
  }
  expect(static_cast<bool>(
             store.publish(staged.value().stage, map.placement_epoch)),
         "fully protected record publishes");

  const auto geometry = store.geometry();
  const std::uint32_t combinations = 1U << geometry.width();
  for (std::uint32_t mask = 0; mask != combinations; ++mask) {
    std::vector<std::uint8_t> losses;
    for (std::size_t shard = 0; shard != geometry.width(); ++shard) {
      if ((mask & (1U << shard)) != 0) {
        losses.push_back(static_cast<std::uint8_t>(shard));
      }
    }
    const auto read = store.read(staged.value().key, losses);
    const bool must_read = std::popcount(mask) <= geometry.m;
    expect(static_cast<bool>(read) == must_read,
           "each declared loss combination has the exact outcome");
    if (must_read && read) {
      expect(std::string(read.value().begin(), read.value().end()) == source,
             "survivor reconstruction returns verified source bytes");
    } else if (!must_read && !read) {
      expect(read.error().code ==
                 cold::ColdErrc::insufficient_verified_shards,
             "beyond-tolerance loss is explicit EIO-class failure");
    }
  }
}

}  // namespace

int main() {
  exhaust_loss_matrix(placement::Policy::raid5, 3, 21);
  exhaust_loss_matrix(placement::Policy::raid5, 4, 31);
  exhaust_loss_matrix(placement::Policy::raid6, 4, 42);
  if (failures != 0) {
    std::cerr << failures << " distributed COLD loss checks failed\n";
    return 1;
  }
  std::cout << "all Community COLD loss matrices passed\n";
  return 0;
}
