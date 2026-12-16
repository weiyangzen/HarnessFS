#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>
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

void v1_cross_gen_cow_dag_cycle_and_fast_receipt_index() {
  const auto config = config_for(2);
  const auto placement = placement_for(2);
  auto store = store_for(2);

  // Child generation=100, block_index=0 referenced by parent generation=2, block_index=0.
  const auto child = store.stage_block(
      leaf(100, 0, 0, 4, {extent(12, 100, 0, 4)}), placement);
  const auto extra = store.stage_block(
      leaf(2, 1, 4, 8, {extent(13, 2, 4, 4)}), placement);
  CHECK(child && extra);
  if (!child || !extra) return;
  protect(store, config, child.value(), 1);
  protect(store, config, extra.value(), 3);
  const auto parent = store.stage_block(
      branch(2, 0, 0, 8, {child.value(), extra.value()}), placement);
  CHECK(parent);
  if (!parent) return;
  protect(store, config, parent.value(), 5);
  const auto committed = store.commit_inode(501, 0, parent.value());
  CHECK(committed && committed.value().data_generation == 2);
  const auto view = store.read_inode(501);
  CHECK(view && view.value().extents.size() == 2);

  // Self-referencing cycle in branch must be rejected.
  BlockRef fake_self{id<32>(77), 3, 0, 0, 4};
  const auto bad_cycle = store.stage_block(
      branch(3, 0, 0, 4, {fake_self}), placement);
  if (bad_cycle) {
    protect(store, config, bad_cycle.value(), 10);
    const auto rej = store.commit_inode(502, 0, bad_cycle.value());
    CHECK(!rej && rej.error().code == ManifestErrc::unreachable_root);
  }

  // O(1) receipt indexing over 10,000+ blocks (< 10 us per call).
  auto big_store = store_for(2);
  std::vector<BlockRef> staged_refs;
  staged_refs.reserve(10000);
  for (std::uint64_t i = 0; i < 10000; ++i) {
    auto r = big_store.stage_block(
        leaf(i + 1, i, 0, 4, {extent(static_cast<Byte>((i % 200) + 1), i + 1, 0, 4)}),
        placement);
    if (!r) { CHECK(false); return; }
    staged_refs.push_back(r.value());
  }
  std::vector<DurableReceipt> receipts;
  receipts.reserve(10000);
  for (std::size_t i = 0; i < staged_refs.size(); ++i) {
    const auto st = big_store.block_state(staged_refs[i]);
    receipts.push_back(receipt_for(config, *st, 0, 1000 + i));
  }
  const auto t0 = std::chrono::steady_clock::now();
  for (const auto& rec : receipts) {
    const auto res = big_store.record_receipt(rec);
    if (!res || !res.value()) { CHECK(false); return; }
  }
  const auto t1 = std::chrono::steady_clock::now();
  const double us_per_call =
      std::chrono::duration<double, std::micro>(t1 - t0).count() / 10000.0;
#if defined(__SANITIZE_THREAD__)
  constexpr double kMaxUsPerReceipt = 100.0;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
  constexpr double kMaxUsPerReceipt = 100.0;
#else
  constexpr double kMaxUsPerReceipt = 10.0;
#endif
#else
  constexpr double kMaxUsPerReceipt = 10.0;
#endif
  CHECK(us_per_call < kMaxUsPerReceipt);
}

harnessfs::format::DurableReceiptV2 receipt_v2_for(
    const ManifestStoreV2Config& cfg, const BlockProtectionV2& state,
    std::size_t replica, std::uint64_t seq) {
  harnessfs::format::DurableReceiptV2 r;
  r.cluster_uuid = cfg.cluster_uuid;
  r.object_id = state.object_id;
  r.data_generation = state.data_generation;
  r.extent_index = state.extent_index;
  r.layout_epoch = cfg.layout_epoch;
  r.storage_node_uuid = state.targets[replica].storage_node_uuid;
  r.device_uuid = state.targets[replica].device_uuid;
  r.shard_index = static_cast<std::uint8_t>(replica);
  r.k = 1;
  r.m = state.policy == Protection::rep2 ? 1 : 2;
  r.payload_length = state.payload_length;
  r.payload_blake3 = state.payload_blake3;
  r.seal_sequence = seq;
  r.signer_key_epoch = 1;
  r.ed25519_sig[0] = 0x5A;
  return r;
}

void protect_v2(ManifestStoreV2& store, const ManifestStoreV2Config& cfg,
                const Digest256& block_id, std::uint64_t seq_base = 500) {
  const auto st = store.block_state(block_id);
  CHECK(st.has_value());
  if (!st) return;
  for (std::size_t i = 0; i != st->targets.size(); ++i) {
    const auto r = store.record_receipt_v2(receipt_v2_for(cfg, *st, i, seq_base + i));
    CHECK(r && r.value());
  }
  CHECK(store.fully_protected(block_id));
}

void hfmb_v2_cow_height_cache_diff_and_delegate_contract() {
  namespace fmt = harnessfs::format;
  namespace ports = harnessfs::platform::ports;

  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs_ver002_mc_v2_" + std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);

  ManifestStoreV2Config cfg;
  cfg.cluster_uuid = id<16>(5);
  cfg.layout_epoch = 99;
  cfg.eligible_targets = placement_for(2);
  cfg.storage_dir = dir;
  cfg.max_cached_blocks = 256;

  auto opened = ManifestStoreV2::open(cfg);
  CHECK(opened);
  if (!opened) return;
  auto store = std::move(opened).value();
  const auto placement = cfg.eligible_targets;

  // Reject cyclic, equal-height, and height > 16 HFMB v2 blocks.
  fmt::ManifestBlockV2 bad_cycle;
  bad_cycle.kind = fmt::ManifestBlockKindV2::branch;
  bad_cycle.height = 1;
  bad_cycle.object_id = id<32>(42);
  bad_cycle.logical_begin = 0;
  bad_cycle.logical_end = 4096;
  bad_cycle.children.push_back({bad_cycle.object_id, 0, 0, 4096});
  CHECK(!fmt::encode_manifest_block_v2(bad_cycle));

  fmt::ManifestBlockV2 bad_eq = bad_cycle;
  bad_eq.children[0].object_id = id<32>(43);
  bad_eq.children[0].height = 1;  // equal height == 1
  CHECK(!fmt::encode_manifest_block_v2(bad_eq));

  fmt::ManifestBlockV2 bad_h17 = bad_eq;
  bad_h17.height = 17;
  bad_h17.children[0].height = 16;
  CHECK(!fmt::encode_manifest_block_v2(bad_h17));

  // Build 10 GiB multi-level HFMB v2 tree (height 2: 8 branches x 8 leaves x 4 KiB spaced over 10 GiB).
  constexpr std::uint64_t k10GiB = 10ULL * 1024ULL * 1024ULL * 1024ULL;
  constexpr std::uint64_t k4KiB = 4096ULL;
  std::unordered_map<std::uint64_t, Bytes> payload_by_gen;
  std::vector<fmt::ManifestChildRefV2> top_children;
  std::uint64_t seq = 1;
  for (std::uint64_t b = 0; b < 8; ++b) {
    std::vector<fmt::ManifestChildRefV2> leaves;
    const std::uint64_t b_base = b * (k10GiB / 8ULL);
    for (std::uint64_t l = 0; l < 8; ++l) {
      const std::uint64_t off = b_base + l * 1024ULL * 1024ULL;
      Bytes data(k4KiB, static_cast<Byte>('A' + ((b * 8 + l) % 26)));
      const auto cid = blake3_256(data);
      const std::uint64_t obj_gen = 100;
      payload_by_gen[off] = data;
      auto lf = make_hfmb_v2_leaf(off, off + k4KiB,
                                  {{cid, obj_gen, off, k4KiB, cid}});
      CHECK(lf);
      auto st = store->stage_block(lf.value(), 100, placement, 0, 0, b * 8 + l);
      CHECK(st);
      protect_v2(*store, cfg, st.value(), seq);
      seq += 2;
      leaves.push_back({lf.value().object_id, 0, off, off + k4KiB});
    }
    const std::uint64_t b_end =
        (b == 7) ? k10GiB : leaves.back().logical_end;
    auto br = make_hfmb_v2_branch(1, b_base, b_end, std::move(leaves));
    CHECK(br);
    auto st = store->stage_block(br.value(), 100, placement, 0, 0, 100 + b);
    CHECK(st);
    protect_v2(*store, cfg, st.value(), seq);
    seq += 2;
    top_children.push_back({br.value().object_id, 1, b_base, b_end});
  }
  auto root_a = make_hfmb_v2_branch(2, 0, k10GiB, std::move(top_children));
  CHECK(root_a);
  auto st_a = store->stage_block(root_a.value(), 100, placement, 0, 0, 999);
  CHECK(st_a);
  protect_v2(*store, cfg, st_a.value(), seq);
  seq += 2;
  const auto comm_a = store->commit_inode(10, 0, 100, st_a.value(), k10GiB);
  CHECK(comm_a && comm_a.value().data_generation == 100);

  // Cross-inode COW fork: File A (gen=100) -> File B (gen=1) -> overwrite 4 KiB at gen=2.
  const auto fork_b = store->cow_fork_inode(10, 20, 0, 1);
  CHECK(fork_b && fork_b.value().manifest_root == st_a.value());

  const std::uint64_t mod_off1 = 0;
  const std::uint64_t mod_off2 = 5ULL * (k10GiB / 8ULL);
  Bytes new_data1(k4KiB, 'Z');
  const auto ncid1 = blake3_256(new_data1);
  auto plan1 = store->build_cow_overwrite(
      fork_b.value().manifest_root, k10GiB, mod_off1, k4KiB,
      {ncid1, 2, mod_off1, k4KiB, ncid1}, 8);
  CHECK(plan1 && plan1.value().created_blocks.size() <= 3);
  for (std::size_t i = 0; i != plan1.value().created_blocks.size(); ++i) {
    auto st = store->stage_block(plan1.value().created_blocks[i], 2, placement,
                                 0, 0, 2000 + i);
    CHECK(st);
    protect_v2(*store, cfg, st.value(), seq);
    seq += 2;
  }
  const auto comm_b2 = store->commit_inode(20, 1, 2, plan1.value().new_root, k10GiB);
  CHECK(comm_b2 && comm_b2.value().data_generation == 2);

  // Overwrite second 4 KiB extent at gen=3 for 2-changed-extent diff test.
  Bytes new_data2(k4KiB, 'Y');
  const auto ncid2 = blake3_256(new_data2);
  auto plan2 = store->build_cow_overwrite(
      comm_b2.value().manifest_root, k10GiB, mod_off2, k4KiB,
      {ncid2, 3, mod_off2, k4KiB, ncid2}, 8);
  CHECK(plan2 && plan2.value().created_blocks.size() <= 3);
  for (std::size_t i = 0; i != plan2.value().created_blocks.size(); ++i) {
    auto st = store->stage_block(plan2.value().created_blocks[i], 3, placement,
                                 0, 0, 3000 + i);
    CHECK(st);
    protect_v2(*store, cfg, st.value(), seq);
    seq += 2;
  }
  const auto comm_b3 = store->commit_inode(20, 2, 3, plan2.value().new_root, k10GiB);
  CHECK(comm_b3);

  // O(changed * log N) diff_manifests on 10 GiB file with 2 changed extents:
  // must read O(log N) manifest blocks (<= 14) and 0 payload bytes!
  ManifestDiffStats dstats{};
  const auto diff = store->diff_manifests(comm_a.value().manifest_root,
                                          comm_b3.value().manifest_root, &dstats);
  CHECK(diff && diff.value().size() == 2);
  CHECK(dstats.blocks_read <= 14 && dstats.subtrees_skipped >= 6 &&
        dstats.data_bytes_read == 0);

  // Historical read on File B gen=1 (pre-overwrite) vs gen=3 + sparse hole zero-fill + EOF clamp.
  auto reader = [&](const fmt::ManifestExtentV2& e, std::uint64_t rel,
                    std::size_t len) -> ports::Result<Bytes> {
    if (e.content_id == ncid1) return ports::Result<Bytes>::success(Bytes(len, 'Z'));
    if (e.content_id == ncid2) return ports::Result<Bytes>::success(Bytes(len, 'Y'));
    auto it = payload_by_gen.find(e.logical_offset);
    if (it == payload_by_gen.end()) return ports::Result<Bytes>::failure(ports::PortErrc::not_found);
    return ports::Result<Bytes>::success(
        Bytes(it->second.begin() + static_cast<std::ptrdiff_t>(rel),
              it->second.begin() + static_cast<std::ptrdiff_t>(rel + len)));
  };
  const auto hist = store->read_version(20, fork_b.value().version_id, 0, 16, reader);
  CHECK(hist && hist.value() == Bytes(16, 'A'));
  const auto cur_head = store->read_range(20, 0, 16, reader);
  CHECK(cur_head && cur_head.value() == Bytes(16, 'Z'));
  const auto hole = store->read_range(20, k4KiB, 32, reader);
  CHECK(hole && hole.value() == Bytes(32, 0));
  const auto eof_clamp = store->read_range(20, k10GiB - 8, 64, reader);
  CHECK(eof_clamp && eof_clamp.value().size() == 8);

  // Close & reopen from disk: verify persistence, cold decode count, then 0-rehash cache hit.
  store.reset();
  auto reopened = ManifestStoreV2::open(cfg);
  CHECK(reopened);
  if (!reopened) return;
  auto store2 = std::move(reopened).value();
  const auto c0 = store2->cache_stats();
  CHECK(c0.cached_entries == 0);
  const auto blk_cold = store2->read_manifest_block(comm_a.value().manifest_root, 100);
  CHECK(blk_cold);
  const auto c1 = store2->cache_stats();
  CHECK(c1.decode_and_hash_count == 1 && c1.cache_misses == 1);
  const auto blk_warm = store2->read_manifest_block(comm_a.value().manifest_root, 100);
  CHECK(blk_warm);
  const auto c2 = store2->cache_stats();
  CHECK(c2.cache_hits == 1 && c2.decode_and_hash_count == 1);
  const auto bad_gen = store2->read_manifest_block(comm_a.value().manifest_root, 999);
  CHECK(!bad_gen && bad_gen.error().code == ports::PortErrc::stale_epoch);

  // UnifiedMetadataStateMachine::set_manifest_reader_delegate integration test.
  const auto ns_dir = dir / "ns_kv";
  auto md = harnessfs::namespace_core::UnifiedMetadataStateMachine::open_path(ns_dir);
  CHECK(md);
  if (md) {
    md.value()->set_manifest_reader_delegate(store2.get());
    CHECK(md.value()->get_inode_manifest(10).value() == comm_a.value().manifest_root);
    CHECK(md.value()->list_live_extents(10).value().size() == 64);
    CHECK(md.value()->is_object_referenced(ncid1, 2).value() == true);
    CHECK(md.value()->is_object_referenced(id<32>(250), 999).value() == false);
    const auto d_refs = md.value()->diff_manifest_roots(
        comm_a.value().manifest_root, comm_b3.value().manifest_root);
    CHECK(d_refs && d_refs.value().size() == 2);
  }
  std::filesystem::remove_all(dir, ec);
}

void hfmb_v2_adversarial_regression_contract() {
  namespace fmt = harnessfs::format;
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs_ver002_mc_reg_" + std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ec; std::filesystem::remove_all(dir, ec);
  ManifestStoreV2Config cfg; cfg.cluster_uuid = id<16>(7); cfg.layout_epoch = 12;
  cfg.eligible_targets = placement_for(2); cfg.storage_dir = dir;
  auto opened = ManifestStoreV2::open(cfg); CHECK(opened);
  if (!opened) return;
  auto store = std::move(opened).value();
  const auto pl = cfg.eligible_targets;
  std::uint64_t seq = 1;
  std::map<Digest256, Bytes> blobs;
  auto put_blob = [&](const Bytes& b) { auto d = blake3_256(b); blobs[d] = b; return d; };
  auto slice_cb = [&](const fmt::ManifestExtentV2& e, std::uint64_t sb, std::uint64_t se) -> Result<fmt::ManifestExtentV2> {
    const auto& src = blobs.at(e.content_id);
    auto cid = put_blob(Bytes(src.begin() + static_cast<std::ptrdiff_t>(sb - e.logical_offset),
                              src.begin() + static_cast<std::ptrdiff_t>(se - e.logical_offset)));
    return Result<fmt::ManifestExtentV2>::success({cid, e.object_generation + 1, sb, se - sb, cid});
  };
  auto rd_cb = [&](const fmt::ManifestExtentV2& e, std::uint64_t rel, std::size_t len) -> harnessfs::platform::ports::Result<Bytes> {
    const auto& src = blobs.at(e.content_id);
    return harnessfs::platform::ports::Result<Bytes>::success(
        Bytes(src.begin() + static_cast<std::ptrdiff_t>(rel), src.begin() + static_cast<std::ptrdiff_t>(rel + len)));
  };
  auto stage_commit = [&](std::uint64_t ino, std::uint64_t eg, std::uint64_t ng, const CowWritePlan& plan) {
    for (std::size_t i = 0; i != plan.created_blocks.size(); ++i) {
      auto st = store->stage_block(plan.created_blocks[i], ng, pl, 0, 0, i);
      CHECK(st); protect_v2(*store, cfg, st.value(), seq); seq += 2;
    }
    return store->commit_inode(ino, eg, ng, plan.new_root, plan.new_logical_size);
  };

  // 1. Partial overwrite fail-closed + front/mid/tail re-sealing.
  Bytes b8(8192, '1'); std::fill(b8.begin() + 4096, b8.end(), '2');
  auto c8 = put_blob(b8);
  auto p0 = store->build_cow_overwrite({}, 0, 0, 8192, {c8, 1, 0, 8192, c8}, 2);
  CHECK(p0 && stage_commit(30, 0, 1, p0.value()));
  auto cx = put_blob(Bytes(2048, 'X'));
  auto no_sl = store->build_cow_overwrite(p0.value().new_root, 8192, 0, 2048, {cx, 2, 0, 2048, cx}, 2);
  CHECK(!no_sl && no_sl.error().code == ManifestErrc::invalid_argument);
  auto p_mid = store->build_cow_overwrite(p0.value().new_root, 8192, 2048, 2048, {cx, 2, 2048, 2048, cx}, 2, slice_cb);
  CHECK(p_mid && stage_commit(30, 1, 2, p_mid.value()));
  auto r_mid = store->read_range(30, 0, 8192, rd_cb);
  CHECK(r_mid && r_mid.value()[0] == '1' && r_mid.value()[2048] == 'X' && r_mid.value()[4096] == '2');

  // 2. Multi-child spanning & sparse-hole overlap COW + O(changed*log N) diff across splits/growth.
  Digest256 r_span{}; std::uint64_t sz_span = 0;
  for (int i = 0; i < 6; ++i) {
    auto ck = put_blob(Bytes(4096, static_cast<Byte>('a' + i)));
    const std::uint64_t off = static_cast<std::uint64_t>(i) * 8192ULL;
    auto pln = store->build_cow_overwrite(r_span, sz_span, off, 4096, {ck, static_cast<std::uint64_t>(i + 1), off, 4096, ck}, 2, slice_cb);
    CHECK(pln && stage_commit(31, static_cast<std::uint64_t>(i), static_cast<std::uint64_t>(i + 1), pln.value()));
    r_span = pln.value().new_root; sz_span = pln.value().new_logical_size;
  }
  auto c_big = put_blob(Bytes(12288, 'M'));
  auto p_str = store->build_cow_overwrite(r_span, sz_span, 2048, 12288, {c_big, 7, 2048, 12288, c_big}, 2, slice_cb);
  CHECK(p_str && stage_commit(31, 6, 7, p_str.value()));
  auto r_str = store->read_range(31, 0, 18000, rd_cb);
  CHECK(r_str && r_str.value()[0] == 'a' && r_str.value()[2048] == 'M' && r_str.value()[14335] == 'M' && r_str.value()[16384] == 'c');

  auto c_tail = put_blob(Bytes(4096, 'T'));
  auto p_grow = store->build_cow_overwrite(r_span, sz_span, 100000, 4096, {c_tail, 8, 100000, 4096, c_tail}, 2, slice_cb);
  CHECK(p_grow);
  for (std::size_t i = 0; i != p_grow.value().created_blocks.size(); ++i) {
    auto st = store->stage_block(p_grow.value().created_blocks[i], 8, pl, 0, 0, i);
    CHECK(st); protect_v2(*store, cfg, st.value(), seq); seq += 2;
  }
  ManifestDiffStats dstats{};
  auto df = store->diff_manifests(r_span, p_grow.value().new_root, &dstats);
  CHECK(df && df.value().size() == 1 && df.value()[0].kind == ManifestDiffKind::added &&
        df.value()[0].logical_offset == 100000 && dstats.blocks_read <= 10 && dstats.subtrees_skipped >= 1);
  auto sp_df = store->diff_manifests(p0.value().new_root, p_mid.value().new_root);
  CHECK(sp_df && sp_df.value().size() == 4);

  // 2b. >= 45 consecutive straddling/partial/sparse overwrites with max_branch_fanout=2 stay height <= 8.
  Bytes oracle(16384, 0); Digest256 r_h{}; std::uint64_t sz_h = 0, gen_h = 0;
  auto do_ov = [&](std::uint64_t off, std::uint64_t len, Byte ch) {
    Bytes pay(len, ch); auto cid = put_blob(pay); ++gen_h;
    auto pln = store->build_cow_overwrite(r_h, sz_h, off, len, {cid, gen_h, off, len, cid}, 2, slice_cb);
    CHECK(pln && stage_commit(33, gen_h - 1, gen_h, pln.value()));
    r_h = pln.value().new_root; sz_h = pln.value().new_logical_size;
    if (off + len > oracle.size()) oracle.resize(off + len, 0);
    std::fill_n(oracle.begin() + static_cast<std::ptrdiff_t>(off), len, ch);
  };
  do_ov(0, 16384, 'S');
  for (int s = 1; s <= 20; ++s) do_ov(4096 - 64 * s, 8192 + 128 * s, static_cast<Byte>('A' + (s % 20)));
  std::uint64_t prng = 0x123456789abcdef0ULL;
  for (int s = 0; s < 30; ++s) {
    prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
    do_ov((prng >> 16) % 24000, 128 + ((prng >> 32) % 2048), static_cast<Byte>('a' + (s % 26)));
  }
  auto r_blk = store->read_manifest_block(r_h, 0);
  CHECK(r_blk && r_blk.value().block.height <= 8);
  auto r_all = store->read_range(33, 0, oracle.size(), rd_cb);
  CHECK(r_all && r_all.value() == oracle);

  // 3. Reject mismatched child ref bounds/height + ttl saturation + corrupt receipts.wal.
  auto cb = put_blob(Bytes(4096, 'B'));
  auto lf_b = make_hfmb_v2_leaf(0, 4096, {{cb, 1, 0, 4096, cb}}); CHECK(lf_b);
  auto st_lf = store->stage_block(lf_b.value(), 1, pl, std::numeric_limits<std::uint64_t>::max() - 5, 100, 50);
  CHECK(st_lf && store->evict_expired_stages(std::numeric_limits<std::uint64_t>::max() - 1) == 0);
  protect_v2(*store, cfg, st_lf.value(), seq); seq += 2;
  auto br_bad = make_hfmb_v2_branch(1, 0, 2048, {{lf_b.value().object_id, 0, 0, 2048}}); CHECK(br_bad);
  auto st_br = store->stage_block(br_bad.value(), 1, pl, 0, 0, 51); CHECK(st_br);
  protect_v2(*store, cfg, st_br.value(), seq); seq += 2;
  auto bad_comm = store->commit_inode(32, 0, 1, st_br.value(), 2048);
  CHECK(!bad_comm && bad_comm.error().code == ManifestErrc::malformed_graph);

  auto lf_wal = make_hfmb_v2_leaf(0, 4096, {{cb, 2, 0, 4096, cb}}); CHECK(lf_wal);
  auto st_wal = store->stage_block(lf_wal.value(), 2, pl, 0, 0, 52); CHECK(st_wal);
  protect_v2(*store, cfg, st_wal.value(), seq); seq += 2;
  store.reset();
  const auto wal_path = dir / "receipts.wal";
  if (FILE* wf = std::fopen(wal_path.c_str(), "r+b")) {
    std::fseek(wf, -2, SEEK_END); const int ch = std::fgetc(wf);
    std::fseek(wf, -2, SEEK_END); std::fputc(ch ^ 0xFF, wf); std::fclose(wf);
  }
  auto bad_open = ManifestStoreV2::open(cfg);
  CHECK(!bad_open && bad_open.error().code == ManifestErrc::corrupt_data);

  // 4. Overlapping 4-node rep3 WAL replay isolation (both directions) & co-staged lease eviction.
  for (int seal_which = 0; seal_which < 2; ++seal_which) {
    const auto d4 = dir / ("ov" + std::to_string(seal_which));
    ManifestStoreV2Config c4; c4.cluster_uuid = id<16>(8); c4.layout_epoch = 14;
    c4.eligible_targets = config_for(4).eligible_targets; c4.storage_dir = d4;
    const std::vector<ReplicaTarget> p0{c4.eligible_targets[0], c4.eligible_targets[1], c4.eligible_targets[2]};
    const std::vector<ReplicaTarget> p1{c4.eligible_targets[0], c4.eligible_targets[1], c4.eligible_targets[3]};
    const auto &sp = seal_which == 0 ? p0 : p1, &op = seal_which == 0 ? p1 : p0;
    auto o4 = ManifestStoreV2::open(c4); CHECK(o4); if (!o4) return;
    auto s4 = std::move(o4).value();
    auto lf0 = make_hfmb_v2_leaf(0, 0, {}); CHECK(lf0);
    const auto bid = lf0.value().object_id;
    CHECK(s4->stage_block(lf0.value(), 1, p0, 0, 0, 0) && s4->stage_block(lf0.value(), 1, p1, 0, 0, 0));
    auto bs = s4->block_state(bid, 1, sp), bo = s4->block_state(bid, 1, op); CHECK(bs && bo);
    for (std::size_t i = 0; i < 2; ++i) CHECK(s4->record_receipt_v2(receipt_v2_for(c4, *bs, i, 700 + i), sp));
    CHECK(s4->record_receipt_v2(receipt_v2_for(c4, *bo, 2, 710), op));
    s4.reset(); o4 = ManifestStoreV2::open(c4); CHECK(o4); if (!o4) return;
    s4 = std::move(o4).value();
    CHECK(!s4->fully_protected(bid, 1, sp) && !s4->fully_protected(bid, 1, op) && !s4->commit_inode(40, 0, 1, bid, 0));
    CHECK(s4->record_receipt_v2(receipt_v2_for(c4, *bs, 2, 702), sp));
    s4.reset(); o4 = ManifestStoreV2::open(c4); CHECK(o4); if (!o4) return;
    s4 = std::move(o4).value();
    CHECK(s4->fully_protected(bid, 1, sp) && !s4->fully_protected(bid, 1, op) && s4->commit_inode(40, 0, 1, bid, 0));
  }
  ManifestStoreV2Config cc = cfg; cc.storage_dir = dir / "co";
  auto oc = ManifestStoreV2::open(cc); CHECK(oc); if (!oc) return;
  auto sc = std::move(oc).value();
  auto lc = make_hfmb_v2_leaf(0, 0, {}); CHECK(lc); const auto cid = lc.value().object_id;
  CHECK(sc->stage_block(lc.value(), 1, pl, 1000, 1000, 0) && sc->stage_block(lc.value(), 1, pl, 1100, 200, 0));
  CHECK(sc->abort_stage(cid, 1, pl));
  sc.reset(); oc = ManifestStoreV2::open(cc); CHECK(oc); if (!oc) return;
  sc = std::move(oc).value();
  CHECK(sc->evict_expired_stages(1400) == 0 && sc->evict_expired_stages(2500) == 1 && !sc->block_state(cid, 1, pl));
  CHECK(sc->stage_block(lc.value(), 1, pl, 1000, 1000, 0) && sc->stage_block(lc.value(), 1, pl, 1100, 200, 0));
  CHECK(sc->evict_expired_stages(1400) == 0 && sc->evict_expired_stages(2500) == 1 && !sc->block_state(cid, 1, pl));
  std::filesystem::remove_all(dir, ec);
}

}  // namespace

int main() {
  blake3_and_canonical_block_contract();
  exact_replica_policy_and_receipt_contract();
  protection_and_reachability_gate_inode_commits();
  unknown_or_disconnected_roots_never_enter_an_inode();
  v1_cross_gen_cow_dag_cycle_and_fast_receipt_index();
  hfmb_v2_cow_height_cache_diff_and_delegate_contract();
  hfmb_v2_adversarial_regression_contract();
  if (failures != 0) {
    std::cerr << failures << " manifest contract checks failed\n";
    return 1;
  }
  std::cout << "manifest protection contract: ok\n";
  return 0;
}
