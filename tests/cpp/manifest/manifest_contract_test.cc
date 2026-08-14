#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs::manifest;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

template <std::size_t Size>
std::array<Byte, Size> id(Byte seed) {
  std::array<Byte, Size> result{};
  for (std::size_t index = 0; index != Size; ++index) {
    result[index] = static_cast<Byte>(seed + index);
  }
  return result;
}

Digest256 hex_digest(std::string_view hex) {
  Digest256 result{};
  const auto nibble = [](char value) -> Byte {
    if (value >= '0' && value <= '9') return static_cast<Byte>(value - '0');
    return static_cast<Byte>(value - 'a' + 10);
  };
  CHECK(hex.size() == result.size() * 2);
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<Byte>((nibble(hex[index * 2]) << 4U) |
                                      nibble(hex[index * 2 + 1]));
  }
  return result;
}

ManifestConfig config_for(std::size_t nodes) {
  ManifestConfig config;
  config.cluster_uuid = id<16>(1);
  config.layout_epoch = 77;
  for (std::size_t index = 0; index != nodes; ++index) {
    config.eligible_targets.push_back(
        {id<16>(static_cast<Byte>(20 + index * 3)),
         id<16>(static_cast<Byte>(100 + index * 3))});
  }
  return config;
}

ManifestStore store_for(std::size_t nodes) {
  auto created = ManifestStore::create(config_for(nodes));
  CHECK(created);
  return created ? std::move(created).value() : ManifestStore{};
}

std::vector<ReplicaTarget> placement_for(std::size_t nodes) {
  auto config = config_for(nodes);
  const std::size_t width = nodes == 2 ? 2 : 3;
  config.eligible_targets.resize(width);
  return config.eligible_targets;
}

LogicalExtent extent(Byte seed, std::uint64_t generation,
                     std::uint64_t offset, std::uint64_t length) {
  return {id<32>(seed), generation, offset, length,
          id<32>(static_cast<Byte>(seed + 70))};
}

ManifestBlock leaf(std::uint64_t generation, std::uint64_t index,
                   std::uint64_t begin, std::uint64_t end,
                   std::vector<LogicalExtent> extents) {
  return {BlockKind::leaf, generation, index, begin, end, std::move(extents),
          {}};
}

ManifestBlock branch(std::uint64_t generation, std::uint64_t index,
                     std::uint64_t begin, std::uint64_t end,
                     std::vector<BlockRef> children) {
  return {BlockKind::branch, generation, index, begin, end, {},
          std::move(children)};
}

DurableReceipt receipt_for(const ManifestConfig& config,
                           const BlockProtection& state,
                           std::size_t replica, std::uint64_t seal_sequence) {
  DurableReceipt receipt;
  receipt.cluster_uuid = config.cluster_uuid;
  receipt.object_id = state.reference.object_id;
  receipt.data_generation = state.reference.generation;
  receipt.extent_index = state.reference.block_index;
  receipt.layout_epoch = config.layout_epoch;
  receipt.storage_node_uuid = state.targets[replica].storage_node_uuid;
  receipt.device_uuid = state.targets[replica].device_uuid;
  receipt.shard_index = static_cast<std::uint8_t>(replica);
  receipt.k = 1;
  receipt.m = state.policy == Protection::rep2 ? 1 : 2;
  receipt.payload_length = state.payload_length;
  receipt.payload_blake3 = state.reference.object_id;
  receipt.seal_sequence = seal_sequence;
  return receipt;
}

void protect(ManifestStore& store, const ManifestConfig& config,
             const BlockRef& reference, std::uint64_t sequence_base = 1000) {
  const auto state = store.block_state(reference);
  CHECK(state);
  if (!state) return;
  for (std::size_t replica = 0; replica != state->targets.size(); ++replica) {
    const auto recorded = store.record_receipt(
        receipt_for(config, *state, replica, sequence_base + replica));
    CHECK(recorded);
    CHECK(recorded && recorded.value());
  }
  CHECK(store.fully_protected(reference));
}

void blake3_and_canonical_block_contract() {
  const Bytes empty;
  const Bytes abc{'a', 'b', 'c'};
  CHECK(blake3_256(empty) ==
        hex_digest("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"));
  CHECK(blake3_256(abc) ==
        hex_digest("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"));

  const auto block = leaf(9, 3, 0, 8, {extent(11, 4, 0, 8)});
  auto encoded = encode_manifest_block(block);
  CHECK(encoded);
  if (!encoded) return;
  const auto decoded = decode_manifest_block(encoded.value().bytes);
  CHECK(decoded);
  CHECK(decoded && decoded.value() == encoded.value());
  const auto verified = verify_manifest_block(encoded.value().bytes,
                                               encoded.value().reference);
  CHECK(verified && verified.value() == block);

  auto changed = encoded.value().bytes;
  changed[52] ^= 0x40;
  const auto checksum_failure =
      verify_manifest_block(changed, encoded.value().reference);
  CHECK(!checksum_failure &&
        checksum_failure.error().code == ManifestErrc::checksum_mismatch);
  changed = encoded.value().bytes;
  changed[7] = 1;
  CHECK(!decode_manifest_block(changed) &&
        decode_manifest_block(changed).error().code ==
            ManifestErrc::noncanonical);
  changed.pop_back();
  CHECK(!decode_manifest_block(changed));

  std::vector<LogicalExtent> many;
  for (std::uint64_t index = 0; index != 32; ++index) {
    many.push_back(extent(static_cast<Byte>(index + 1), index + 1,
                          index * 8, 8));
  }
  const auto large = encode_manifest_block(leaf(10, 4, 0, 256, many));
  CHECK(large && large.value().bytes.size() > 1024);
  CHECK(large && verify_manifest_block(large.value().bytes,
                                       large.value().reference));
  CHECK(!encode_manifest_block(block, 64) &&
        encode_manifest_block(block, 64).error().code ==
            ManifestErrc::resource_limit);
}

void exact_replica_policy_and_receipt_contract() {
  auto one = config_for(1);
  auto five = config_for(5);
  CHECK(!ManifestStore::create(one));
  CHECK(!ManifestStore::create(five));

  for (std::size_t nodes = 2; nodes <= 4; ++nodes) {
    auto store = store_for(nodes);
    const auto expected = nodes == 2 ? Protection::rep2 : Protection::rep3;
    CHECK(store.protection() == expected);
    CHECK(store.required_replicas() == (nodes == 2 ? 2 : 3));
  }

  const auto config = config_for(3);
  auto store = store_for(3);
  const auto block = leaf(1, 0, 0, 4, {extent(9, 1, 0, 4)});
  auto placement = placement_for(3);
  auto too_short = placement;
  too_short.pop_back();
  CHECK(!store.stage_block(block, too_short));
  auto duplicate_node = placement;
  duplicate_node[2].storage_node_uuid = duplicate_node[0].storage_node_uuid;
  CHECK(!store.stage_block(block, duplicate_node));

  const auto staged = store.stage_block(block, placement);
  CHECK(staged);
  if (!staged) return;
  const auto state = store.block_state(staged.value());
  CHECK(state && state->policy == Protection::rep3 &&
        state->receipts.size() == 3 && !state->fully_protected());
  if (!state) return;

  auto mismatch = receipt_for(config, *state, 0, 10);
  ++mismatch.payload_length;
  const auto rejected = store.record_receipt(mismatch);
  CHECK(!rejected && rejected.error().code == ManifestErrc::receipt_mismatch);
  CHECK(!store.fully_protected(staged.value()));

  const auto first_receipt = receipt_for(config, *state, 0, 10);
  const auto first = store.record_receipt(first_receipt);
  const auto duplicate = store.record_receipt(first_receipt);
  CHECK(first && first.value() && duplicate && !duplicate.value());
  auto conflicting = first_receipt;
  ++conflicting.seal_sequence;
  const auto conflict = store.record_receipt(conflicting);
  CHECK(!conflict && conflict.error().code == ManifestErrc::receipt_conflict);

  auto raw = harnessfs::format::encode_receipt(
      receipt_for(config, *state, 1, 11));
  CHECK(raw);
  if (raw) {
    raw.value().back() ^= 1;
    const auto corrupt = store.record_receipt(
        std::span<const Byte>(raw.value().data(), raw.value().size()));
    CHECK(!corrupt && corrupt.error().code == ManifestErrc::invalid_receipt);
  }
  CHECK(store.record_receipt(receipt_for(config, *state, 1, 11)));
  CHECK(store.record_receipt(receipt_for(config, *state, 2, 12)));
  CHECK(store.fully_protected(staged.value()));
}

void protection_and_reachability_gate_inode_commits() {
  const auto config = config_for(3);
  const auto placement = placement_for(3);
  auto store = store_for(3);

  const auto left =
      store.stage_block(leaf(1, 1, 0, 4, {extent(1, 7, 0, 4)}), placement);
  const auto right =
      store.stage_block(leaf(1, 2, 8, 12, {extent(2, 8, 8, 4)}), placement);
  CHECK(left && right);
  if (!left || !right) return;
  const auto root = store.stage_block(
      branch(1, 0, 0, 12, {left.value(), right.value()}), placement);
  CHECK(root);
  if (!root) return;

  CHECK(!store.reachable(root.value()) && !store.reachable(left.value()));
  const auto unprotected = store.commit_inode(41, 0, root.value());
  CHECK(!unprotected && unprotected.error().code ==
                            ManifestErrc::incomplete_protection);
  CHECK(!store.inode_manifest(41) && store.namespace_sequence() == 0);

  protect(store, config, root.value(), 10);
  const auto child_unprotected = store.commit_inode(41, 0, root.value());
  CHECK(!child_unprotected && child_unprotected.error().code ==
                                  ManifestErrc::incomplete_protection);
  CHECK(!store.inode_manifest(41));

  protect(store, config, left.value(), 20);
  protect(store, config, right.value(), 30);
  CHECK(!store.reachable(root.value()));
  const auto committed = store.commit_inode(41, 0, root.value());
  CHECK(committed && committed.value().data_generation == 1 &&
        committed.value().committed_at_sequence == 1);
  CHECK(store.reachable(root.value()) && store.reachable(left.value()) &&
        store.reachable(right.value()));
  const auto read = store.read_inode(41);
  CHECK(read && read.value().logical_size == 12 &&
        read.value().extents ==
            std::vector<LogicalExtent>({extent(1, 7, 0, 4),
                                        extent(2, 8, 8, 4)}));
  const auto retry = store.commit_inode(41, 0, root.value());
  CHECK(retry && retry.value() == committed.value() &&
        store.namespace_sequence() == 1);

  const auto next = store.stage_block(
      leaf(2, 0, 0, 3, {extent(4, 9, 0, 3)}), placement);
  CHECK(next);
  if (next) {
    protect(store, config, next.value(), 40);
    const auto stale = store.commit_inode(41, 0, next.value());
    CHECK(!stale && stale.error().code == ManifestErrc::generation_conflict);
    CHECK(store.reachable(root.value()) && !store.reachable(next.value()));
    const auto replaced = store.commit_inode(41, 1, next.value());
    CHECK(replaced && replaced.value().data_generation == 2 &&
          replaced.value().committed_at_sequence == 2);
    CHECK(!store.reachable(root.value()) && !store.reachable(left.value()) &&
          store.reachable(next.value()));
    const auto new_read = store.read_inode(41);
    CHECK(new_read && new_read.value().extents ==
                          std::vector<LogicalExtent>({extent(4, 9, 0, 3)}));
  }
}

void unknown_or_disconnected_roots_never_enter_an_inode() {
  const auto config = config_for(2);
  const auto placement = placement_for(2);
  auto store = store_for(2);

  BlockRef unknown{id<32>(200), 1, 9, 0, 1};
  const auto absent = store.commit_inode(8, 0, unknown);
  CHECK(!absent && absent.error().code == ManifestErrc::unreachable_root);
  CHECK(!store.inode_manifest(8));

  const BlockRef missing_child{id<32>(210), 1, 7, 0, 1};
  const auto disconnected = store.stage_block(
      branch(1, 0, 0, 1, {missing_child}), placement);
  CHECK(disconnected);
  if (disconnected) {
    protect(store, config, disconnected.value());
    const auto rejected = store.commit_inode(8, 0, disconnected.value());
    CHECK(!rejected && rejected.error().code == ManifestErrc::unreachable_root);
    CHECK(!store.inode_manifest(8) &&
          !store.reachable(disconnected.value()));
  }

  const auto orphan = store.stage_block(
      leaf(2, 0, 0, 1, {extent(8, 1, 0, 1)}), placement);
  CHECK(orphan);
  if (orphan) {
    protect(store, config, orphan.value(), 200);
    CHECK(store.fully_protected(orphan.value()) &&
          !store.reachable(orphan.value()));
  }
  CHECK(!store.read_inode(999) &&
        store.read_inode(999).error().code ==
            ManifestErrc::no_committed_manifest);
}

}  // namespace

int main() {
  blake3_and_canonical_block_contract();
  exact_replica_policy_and_receipt_contract();
  protection_and_reachability_gate_inode_commits();
  unknown_or_disconnected_roots_never_enter_an_inode();
  if (failures != 0) {
    std::cerr << failures << " manifest contract checks failed\n";
    return 1;
  }
  std::cout << "manifest protection contract: ok\n";
  return 0;
}
