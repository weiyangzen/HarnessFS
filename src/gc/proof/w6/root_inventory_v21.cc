#include <harnessfs/gc/proof/w6/root_inventory_v21.hpp>

#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <deque>
#include <set>

namespace harnessfs::gc::proof::w6 {
namespace {

using CfId = namespace_core::CfId;
using KvBytes = namespace_core::KvBytes;
using PE = platform::ports::PortErrc;
using PS = platform::ports::Status;
template <class T>
using PR = platform::ports::Result<T>;

inline constexpr std::string_view kGcInvEmptyDomain = format::w6::domain_tag("HFS-GC-INV-EMPTY-v2.1");
inline constexpr std::string_view kGcInvLeafDomain = format::w6::domain_tag("HFS-GC-INV-LEAF-v2.1");
inline constexpr std::string_view kGcInvNodeDomain = format::w6::domain_tag("HFS-GC-INV-NODE-v2.1");

// Distinct key tag inside cf_open_pins for typed dirty-root metadata (non-overlapping
// with VER-009 0x47 dirty-root index and VER-001 open_pins tags).
inline constexpr std::uint8_t kW6GcDirtyMetaTag = 0x5AU;

[[nodiscard]] std::span<const format::Byte> as_u8(std::span<const std::byte> s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

[[nodiscard]] bool is_nonzero(const Digest256& d) noexcept {
  return !format::detail::all_zero(d);
}

void push_unique_nonzero(std::vector<Digest256>& dst, const Digest256& d) {
  if (is_nonzero(d)) dst.push_back(d);
}

void dedup_and_sort(std::vector<Digest256>& v) {
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
}

}  // namespace

Digest256 compute_slot_inventory_merkle_root(std::span<const Digest256> roots) noexcept {
  if (roots.empty()) {
    platform::crypto::Blake3Hasher h;
    h.update(kGcInvEmptyDomain);
    return h.finalize();
  }
  std::vector<Digest256> level;
  level.reserve(roots.size());
  for (std::size_t i = 0; i != roots.size(); ++i) {
    platform::crypto::Blake3Hasher h;
    h.update(kGcInvLeafDomain);
    h.update_le64(static_cast<std::uint64_t>(i));
    h.update(roots[i]);
    level.push_back(h.finalize());
  }
  std::uint16_t depth = 1;
  while (level.size() > 1U) {
    std::vector<Digest256> next;
    next.reserve((level.size() + 1U) / 2U);
    for (std::size_t i = 0; i < level.size(); i += 2U) {
      const Digest256& left = level[i];
      const Digest256& right = (i + 1U < level.size()) ? level[i + 1U] : level[i];
      platform::crypto::Blake3Hasher h;
      h.update(kGcInvNodeDomain);
      h.update_le16(depth);
      h.update_le32(static_cast<std::uint32_t>(i / 2U));
      h.update(left);
      h.update(right);
      next.push_back(h.finalize());
    }
    level = std::move(next);
    ++depth;
  }
  return level.front();
}

KvBytes w6_gc_dirty_meta_prefix(std::uint16_t slot_index) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6GcDirtyMetaTag);
  namespace_core::kv_codec::append_u8(k, static_cast<std::uint8_t>((slot_index >> 8U) & 0xFFU));
  namespace_core::kv_codec::append_u8(k, static_cast<std::uint8_t>(slot_index & 0xFFU));
  return k;
}

KvBytes w6_gc_dirty_meta_key(
    std::uint16_t slot_index, std::uint64_t raft_seq, const Digest256& root_id) {
  KvBytes k = w6_gc_dirty_meta_prefix(slot_index);
  namespace_core::kv_codec::append_be64(k, raft_seq);
  namespace_core::kv_codec::append_raw(k, root_id);
  return k;
}

W6RootInventoryScanner::W6RootInventoryScanner(
    std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm)
    : w6_sm_(std::move(w6_sm)) {}

void W6RootInventoryScanner::register_dag_edges(const Digest256& root_id, W6DagNodeEdges edges) {
  if (!is_nonzero(root_id)) return;
  std::lock_guard lk(mu_);
  dag_edges_[root_id] = std::move(edges);
}

void W6RootInventoryScanner::unregister_dag_edges(const Digest256& root_id) {
  std::lock_guard lk(mu_);
  dag_edges_.erase(root_id);
}

void W6RootInventoryScanner::register_external_root(W6GcRootKind kind, const Digest256& root_id) {
  if (!is_nonzero(root_id)) return;
  std::lock_guard lk(mu_);
  external_roots_[kind].insert(root_id);
}

void W6RootInventoryScanner::unregister_external_root(W6GcRootKind kind, const Digest256& root_id) {
  std::lock_guard lk(mu_);
  if (auto it = external_roots_.find(kind); it != external_roots_.end()) {
    it->second.erase(root_id);
    if (it->second.empty()) external_roots_.erase(it);
  }
}

void W6RootInventoryScanner::register_physical_layout(PhysicalLayoutBindingV22 binding) {
  std::lock_guard lk(mu_);
  const PhysicalLayoutKeyV22 key = binding.key;
  if (const auto old = physical_layouts_.find(key); old != physical_layouts_.end()) {
    const ObjectGeneration og{old->second.layout.object_or_container_id, old->second.layout.object_generation};
    object_to_layouts_[og].erase(key);
    digest_to_layouts_[old->second.layout.object_or_container_id].erase(key);
    digest_to_layouts_[old->second.key.layout_digest].erase(key);
  }
  const ObjectGeneration og{binding.layout.object_or_container_id, binding.layout.object_generation};
  object_to_layouts_[og].insert(key);
  digest_to_layouts_[binding.layout.object_or_container_id].insert(key);
  digest_to_layouts_[key.layout_digest].insert(key);
  if (binding.packed_container.has_value()) {
    for (const auto& entry : binding.packed_container->entries) {
      object_to_layouts_[{entry.object_id, entry.object_generation}].insert(key);
      digest_to_layouts_[entry.object_id].insert(key);
    }
  }
  physical_layouts_[key] = std::move(binding);
}

void W6RootInventoryScanner::set_physical_layout_active(
    const PhysicalLayoutKeyV22& key, bool active_locator, bool has_live_readers) {
  std::lock_guard lk(mu_);
  if (auto it = physical_layouts_.find(key); it != physical_layouts_.end()) {
    it->second.is_active_locator = active_locator;
    it->second.has_live_historical_readers = has_live_readers;
  }
}

void W6RootInventoryScanner::unregister_physical_layout(const PhysicalLayoutKeyV22& key) {
  std::lock_guard lk(mu_);
  auto it = physical_layouts_.find(key);
  if (it == physical_layouts_.end()) return;
  const ObjectGeneration og{it->second.layout.object_or_container_id, it->second.layout.object_generation};
  object_to_layouts_[og].erase(key);
  digest_to_layouts_[it->second.layout.object_or_container_id].erase(key);
  digest_to_layouts_[key.layout_digest].erase(key);
  if (it->second.packed_container.has_value()) {
    for (const auto& entry : it->second.packed_container->entries) {
      object_to_layouts_[{entry.object_id, entry.object_generation}].erase(key);
      digest_to_layouts_[entry.object_id].erase(key);
    }
  }
  physical_layouts_.erase(it);
}

std::optional<PhysicalLayoutBindingV22> W6RootInventoryScanner::get_physical_layout(
    const PhysicalLayoutKeyV22& key) const {
  std::lock_guard lk(mu_);
  if (auto it = physical_layouts_.find(key); it != physical_layouts_.end()) {
    return it->second;
  }
  return std::nullopt;
}

PS W6RootInventoryScanner::record_dirty_root(
    W6GcRootKind kind, const Digest256& root_id, std::uint64_t raft_seq,
    namespace_core::KvWriteBatch* opt_batch) {
  if (!w6_sm_ || !is_nonzero(root_id) || raft_seq == 0ULL) {
    return PS::failure(PE::invalid_argument, "invalid typed dirty root");
  }
  const std::uint16_t slot_idx = static_cast<std::uint16_t>(slot_for_root_kind(kind));
  KvBytes seq_val;
  namespace_core::kv_codec::append_le64(seq_val, raft_seq);
  KvBytes meta_val;
  namespace_core::kv_codec::append_u8(meta_val, static_cast<std::uint8_t>(kind));
  namespace_core::kv_codec::append_le64(meta_val, raft_seq);
  if (opt_batch != nullptr) {
    opt_batch->put(CfId::cf_open_pins, namespace_core::w6::w6_typed_dirty_root_key(slot_idx, raft_seq, root_id), seq_val);
    opt_batch->put(CfId::cf_open_pins, w6_gc_dirty_meta_key(slot_idx, raft_seq, root_id), meta_val);
    return PS::success();
  }
  if (auto st = w6_sm_->record_typed_dirty_root(slot_idx, root_id, raft_seq); !st) return st;
  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_open_pins, w6_gc_dirty_meta_key(slot_idx, raft_seq, root_id), meta_val);
  return w6_sm_->kv_engine()->write_batch(batch, false);
}

PR<std::vector<W6TypedDirtyRootRecord>> W6RootInventoryScanner::list_dirty_roots(
    std::uint64_t after_seq, std::uint64_t up_to_seq) const {
  if (!w6_sm_) return PR<std::vector<W6TypedDirtyRootRecord>>::failure(PE::invalid_argument, "null state machine");
  if (up_to_seq <= after_seq) return PR<std::vector<W6TypedDirtyRootRecord>>::success({});

  std::map<std::tuple<std::uint16_t, std::uint64_t, Digest256>, W6GcRootKind> kind_map;
  auto kv = w6_sm_->kv_engine();
  for (std::uint16_t slot = 0; slot != kW6GcRootSlotCount; ++slot) {
    const auto pfx = w6_gc_dirty_meta_prefix(slot);
    auto st = kv->scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
      if (k.size() != 1U + 2U + 8U + 32U || v.size() < 9U) return true;
      std::size_t off = 3U;
      std::uint64_t seq = 0;
      if (!namespace_core::kv_codec::read_be64(k, off, seq)) return true;
      if (seq <= after_seq || seq > up_to_seq) return true;
      Digest256 rid{};
      for (std::size_t i = 0; i != 32U; ++i) rid[i] = std::to_integer<std::uint8_t>(k[off + i]);
      const auto kind = static_cast<W6GcRootKind>(std::to_integer<std::uint8_t>(v[0]));
      kind_map[{slot, seq, rid}] = kind;
      return true;
    });
    if (!st) return PR<std::vector<W6TypedDirtyRootRecord>>::failure(st.error());
  }

  std::vector<W6TypedDirtyRootRecord> out;
  for (std::uint16_t slot = 0; slot != kW6GcRootSlotCount; ++slot) {
    auto listed = w6_sm_->list_typed_dirty_roots(slot, after_seq, up_to_seq);
    if (!listed) return PR<std::vector<W6TypedDirtyRootRecord>>::failure(listed.error());
    for (const auto& [seq, rid] : listed.value()) {
      W6GcRootKind kind = W6GcRootKind::live_inode_manifest;
      if (slot == 1U) kind = W6GcRootKind::open_pin;
      else if (slot == 2U) kind = W6GcRootKind::workspace_root;
      else if (slot == 3U) kind = W6GcRootKind::repo_ref;
      else if (slot == 4U) kind = W6GcRootKind::open_mr;
      else if (slot == 5U) kind = W6GcRootKind::restripe_staging_root;
      if (auto it = kind_map.find({slot, seq, rid}); it != kind_map.end()) kind = it->second;
      out.push_back({static_cast<W6GcRootSlot>(slot), kind, seq, rid});
    }
  }
  return PR<std::vector<W6TypedDirtyRootRecord>>::success(std::move(out));
}

PR<std::uint64_t> W6RootInventoryScanner::latest_dirty_root_seq() const {
  auto all = list_dirty_roots(0ULL, UINT64_MAX);
  if (!all) return PR<std::uint64_t>::failure(all.error());
  std::uint64_t max_seq = 0;
  for (const auto& r : all.value()) max_seq = std::max(max_seq, r.raft_seq);
  return PR<std::uint64_t>::success(max_seq);
}

void W6RootInventoryScanner::collect_slot_roots_locked(
    std::array<std::vector<Digest256>, kW6GcRootSlotCount>& slot_roots,
    std::set<PhysicalLayoutKeyV22>& active_hfpt_layouts) const {
  auto kv = w6_sm_->kv_engine();

  // D_0: Baseline live inode/file manifests, hot versions, HFVH history chains.
  const KvBytes ino_sample = namespace_core::UnifiedMetadataStateMachine::inode_key(0);
  if (!ino_sample.empty()) {
    const KvBytes ino_pfx{ino_sample[0]};
    (void)kv->scan_prefix(CfId::cf_inodes, ino_pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
      if (auto dec = namespace_core::UnifiedMetadataStateMachine::decode_inode(v)) {
        push_unique_nonzero(slot_roots[0], dec.value().manifest_root);
        push_unique_nonzero(slot_roots[0], dec.value().head_version_id);
        push_unique_nonzero(slot_roots[0], dec.value().history_chain_root);
      }
      return true;
    });
  }
  (void)kv->scan_prefix(CfId::cf_versions_hot, {}, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto dec = format::decode_version_record_v2(as_u8(v))) {
      push_unique_nonzero(slot_roots[0], dec.value().manifest_root);
      if (auto vid = format::compute_version_id_v2(dec.value())) push_unique_nonzero(slot_roots[0], vid.value());
    }
    return true;
  });

  // D_1: Open pins, OpenVersionPins, snapshots, and backup/export pins.
  (void)kv->scan_prefix(CfId::cf_snapshots, {}, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (v.size() >= 32U) {
      platform::crypto::Blake3Hasher h;
      h.update(v);
      push_unique_nonzero(slot_roots[1], h.finalize());
    }
    return true;
  });

  // D_2: Active overlays & workspaces (`cf_overlays` + `0x47` active workspaces).
  const KvBytes ov_sample = namespace_core::OverlayDirManager::descriptor_key(0);
  if (!ov_sample.empty()) {
    const KvBytes ov_pfx{ov_sample[0]};
    (void)kv->scan_prefix(CfId::cf_overlays, ov_pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
      if (auto dec = namespace_core::OverlayDirManager::decode_descriptor(v)) {
        if (dec.value().state == namespace_core::OverlayState::active) push_unique_nonzero(slot_roots[2], dec.value().identity_index_root);
      }
      return true;
    });
  }
  if (auto ws_list = w6_sm_->list_active_workspaces()) {
    for (const auto& ws : ws_list.value()) {
      if (ws.active) {
        push_unique_nonzero(slot_roots[2], ws.base_commit_id);
        push_unique_nonzero(slot_roots[2], ws.base_tree_id);
      }
    }
  }

  // D_3 & D_4: Scan all repositories in `0x40`, then collect refs, pending closures,
  // open MRs, merge train slots, CI checks/artifacts, and pending outbox payloads.
  std::vector<Uuid> repo_ids;
  {
    KvBytes repo_pfx;
    namespace_core::kv_codec::append_u8(repo_pfx, namespace_core::w6::kW6TagRepoCatalogAndPolicy);
    namespace_core::kv_codec::append_u8(repo_pfx, namespace_core::w6::kW6SubRepoDescriptor);
    (void)kv->scan_prefix(CfId::cf_version_refs, repo_pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
      if (auto dec = namespace_core::w6::decode_w6_repo_record(v)) {
        repo_ids.push_back(dec.value().repository_id);
      }
      return true;
    });
  }
  for (const auto& repo_id : repo_ids) {
    if (auto refs = w6_sm_->list_refs(repo_id)) {
      for (const auto& [name, rec] : refs.value()) {
        (void)name;
        if (rec.present) {
          push_unique_nonzero(slot_roots[3], rec.commit_id);
          push_unique_nonzero(slot_roots[3], rec.tree_root);
        }
      }
    }
    if (auto mrs = w6_sm_->list_merge_requests(repo_id)) {
      for (const auto& mr : mrs.value()) {
        if (mr.open) {
          push_unique_nonzero(slot_roots[4], mr.head_commit);
          push_unique_nonzero(slot_roots[4], mr.head_tree);
        }
      }
    }
    if (auto trains = w6_sm_->list_merge_train_slots(repo_id)) {
      for (const auto& tr : trains.value()) {
        push_unique_nonzero(slot_roots[4], tr.base_commit);
        if (tr.spec_commit.has_value()) push_unique_nonzero(slot_roots[4], *tr.spec_commit);
      }
    }
    if (auto checks = w6_sm_->list_ci_checks(repo_id)) {
      for (const auto& chk : checks.value()) {
        push_unique_nonzero(slot_roots[4], chk.candidate_commit);
        push_unique_nonzero(slot_roots[4], chk.candidate_tree);
        if (chk.artifact_root.has_value()) push_unique_nonzero(slot_roots[4], *chk.artifact_root);
      }
    }
    if (auto arts = w6_sm_->list_ci_artifact_roots(repo_id)) {
      for (const auto& a : arts.value()) push_unique_nonzero(slot_roots[4], a);
    }
    if (auto outbox = w6_sm_->list_pending_outbox(repo_id)) {
      for (const auto& ob : outbox.value()) {
        if (!ob.delivered) {
          push_unique_nonzero(slot_roots[4], ob.event_id);
          push_unique_nonzero(slot_roots[4], ob.payload_root);
        }
      }
    }
  }
  // Pending Forge publication closures (`0x42 / 0x05`) -> D_3.
  {
    KvBytes pend_pfx;
    namespace_core::kv_codec::append_u8(pend_pfx, namespace_core::w6::kW6TagCommitAndObjectStore);
    namespace_core::kv_codec::append_u8(pend_pfx, namespace_core::w6::kW6SubPendingPubClosure);
    (void)kv->scan_prefix(CfId::cf_version_refs, pend_pfx, [&](std::span<const std::byte> k, std::span<const std::byte>) {
      if (k.size() >= 32U) {
        Digest256 closure{};
        for (std::size_t i = 0; i != 32U; ++i) {
          closure[i] = std::to_integer<std::uint8_t>(k[k.size() - 32U + i]);
        }
        push_unique_nonzero(slot_roots[3], closure);
      }
      return true;
    });
  }

  // D_5: Active HFPT transition plans (source/target/staging/delta roots),
  // active HFPX product locator roots & HFPC packed containers, plus retention/migration roots.
  if (auto plans = w6_sm_->list_transition_plans()) {
    for (const auto& [plan_digest, plan] : plans.value()) {
      const bool active_plan =
          (plan.phase != format::w6::HfptPhase::done && plan.phase != format::w6::HfptPhase::aborted);
      if (!active_plan) continue;
      push_unique_nonzero(slot_roots[5], plan_digest);
      push_unique_nonzero(slot_roots[5], plan.source_manifest_root);
      push_unique_nonzero(slot_roots[5], plan.target_manifest_root);
      push_unique_nonzero(slot_roots[5], plan.coverage_and_delta_root);
      for (const auto& [lkey, lbind] : physical_layouts_) {
        (void)lbind;
        const bool matches_src =
            (lkey.cell_uuid == plan.source_cell_uuid && lkey.layout_epoch == plan.source_layout_epoch);
        const bool matches_dst =
            (lkey.cell_uuid == plan.target_cell_uuid && lkey.layout_epoch == plan.target_layout_epoch);
        if (matches_src || matches_dst) {
          active_hfpt_layouts.insert(lkey);
          push_unique_nonzero(slot_roots[5], lkey.layout_digest);
        }
      }
    }
  }
  if (auto locs = w6_sm_->list_product_locator_roots()) {
    for (const auto& loc : locs.value()) {
      if (loc.layout.container_kind == format::w6::HfpxContainerKind::packed_container_hfpc) {
        push_unique_nonzero(slot_roots[5], loc.layout_digest);
      }
    }
  }

  // Merge explicitly registered external roots (backup/export pins, retention/migration,
  // restripe staging roots, pending closures, etc.) into their canonical slots D_0..D_5.
  for (const auto& [kind, roots] : external_roots_) {
    const std::size_t idx = static_cast<std::size_t>(slot_for_root_kind(kind));
    for (const auto& r : roots) push_unique_nonzero(slot_roots[idx], r);
  }

  for (auto& sr : slot_roots) dedup_and_sort(sr);
}

void W6RootInventoryScanner::mark_transitive_closure_locked(
    std::span<const Digest256> seed_roots, W6FrozenInventoryV21& out) const {
  std::deque<Digest256> queue;
  const auto enqueue_digest = [&](const Digest256& d) {
    if (!is_nonzero(d)) return;
    if (out.reachable_digests.insert(d).second) queue.push_back(d);
  };
  const auto mark_object_gen = [&](const ObjectGeneration& og) {
    if (!is_nonzero(og.content_id) || og.generation == 0ULL) return;
    out.reachable_objects.insert(og);
    enqueue_digest(og.content_id);
    if (auto it = object_to_layouts_.find(og); it != object_to_layouts_.end()) {
      for (const auto& lkey : it->second) {
        const auto lit = physical_layouts_.find(lkey);
        if (lit != physical_layouts_.end() &&
            (lit->second.is_active_locator || lit->second.has_live_historical_readers ||
             lit->second.layout.container_kind == format::w6::HfpxContainerKind::packed_container_hfpc)) {
          out.reachable_layouts.insert(lkey);
        }
      }
    }
  };

  for (const auto& s : seed_roots) enqueue_digest(s);

  std::vector<Uuid> repo_ids;
  {
    KvBytes repo_pfx;
    namespace_core::kv_codec::append_u8(repo_pfx, namespace_core::w6::kW6TagRepoCatalogAndPolicy);
    namespace_core::kv_codec::append_u8(repo_pfx, namespace_core::w6::kW6SubRepoDescriptor);
    (void)w6_sm_->kv_engine()->scan_prefix(
        CfId::cf_version_refs, repo_pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
          if (auto dec = namespace_core::w6::decode_w6_repo_record(v)) {
            repo_ids.push_back(dec.value().repository_id);
          }
          return true;
        });
  }

  while (!queue.empty()) {
    const Digest256 cur = queue.front();
    queue.pop_front();

    if (auto it = dag_edges_.find(cur); it != dag_edges_.end()) {
      for (const auto& child : it->second.child_roots) enqueue_digest(child);
      for (const auto& leaf : it->second.leaf_objects) mark_object_gen(leaf);
      for (const auto& lkey : it->second.physical_layouts) {
        if (const auto lit = physical_layouts_.find(lkey);
            lit != physical_layouts_.end() &&
            (lit->second.is_active_locator || lit->second.has_live_historical_readers)) {
          out.reachable_layouts.insert(lkey);
        }
      }
    }

    if (auto it = digest_to_layouts_.find(cur); it != digest_to_layouts_.end()) {
      for (const auto& lkey : it->second) {
        const auto lit = physical_layouts_.find(lkey);
        if (lit == physical_layouts_.end()) continue;
        if (lit->second.is_active_locator || lit->second.has_live_historical_readers) {
          out.reachable_layouts.insert(lkey);
        }
      }
    }

    if (auto nd = w6_sm_->get_hfdt_node(cur)) {
      const auto& node = nd.value();
      if (node.kind == format::w6::HfdtNodeKind::branch) {
        enqueue_digest(node.left_id);
        enqueue_digest(node.right_id);
      } else if (node.kind == format::w6::HfdtNodeKind::entry &&
                 node.entry_kind != format::w6::HfdtEntryKind::gitlink) {
        enqueue_digest(node.target_digest);
      }
    }

    if (auto bb = w6_sm_->get_blob_binding(cur)) {
      mark_object_gen({bb.value().blob_cid, bb.value().object_generation});
      mark_object_gen({bb.value().hfmb_manifest_root, bb.value().object_generation});
      enqueue_digest(bb.value().hfmb_manifest_root);
    }

    for (const auto& repo_id : repo_ids) {
      if (auto cm = w6_sm_->get_commit(repo_id, cur)) {
        const auto& c = cm.value();
        enqueue_digest(c.tree_root);
        for (const auto& p : c.parents) enqueue_digest(p);
        if (c.base_subtree.has_value()) enqueue_digest(*c.base_subtree);
        enqueue_digest(c.author_record);
        enqueue_digest(c.committer_record);
        enqueue_digest(c.message_object);
        if (c.metadata_sidecar.has_value()) enqueue_digest(*c.metadata_sidecar);
        if (c.imported_git_envelope.has_value()) enqueue_digest(*c.imported_git_envelope);
      }
    }
  }

  // HFPC packed container liveness closure: if ANY packed extent inside an HFPC
  // container is reachable, that physical container layout remains reachable.
  for (const auto& [lkey, lbind] : physical_layouts_) {
    if (lbind.layout.container_kind != format::w6::HfpxContainerKind::packed_container_hfpc ||
        !lbind.packed_container.has_value()) {
      continue;
    }
    for (const auto& entry : lbind.packed_container->entries) {
      if (out.is_logical_object_reachable({entry.object_id, entry.object_generation})) {
        out.reachable_layouts.insert(lkey);
        break;
      }
    }
  }
}

PR<W6FrozenInventoryV21> W6RootInventoryScanner::freeze_and_scan(std::uint64_t frozen_seq) const {
  if (!w6_sm_ || frozen_seq == 0ULL) {
    return PR<W6FrozenInventoryV21>::failure(PE::invalid_argument, "invalid frozen_seq");
  }
  std::lock_guard lk(mu_);
  W6FrozenInventoryV21 inv{};
  inv.frozen_seq = frozen_seq;
  inv.reconciled_barrier_seq = frozen_seq;
  inv.authority_scope_id = w6_sm_->w6_super_state().authority_scope_id;

  collect_slot_roots_locked(inv.slot_roots, inv.active_hfpt_protected_layouts);

  std::vector<Digest256> all_seeds;
  for (std::uint16_t slot = 0; slot != kW6GcRootSlotCount; ++slot) {
    inv.inv_merkle_roots[slot] = compute_slot_inventory_merkle_root(inv.slot_roots[slot]);
    inv.ref_fences[slot] = {frozen_seq, 0ULL};
    inv.slot_digests[slot] = format::w6::compute_gc_fence_slot_v21(
        slot, frozen_seq, inv.ref_fences[slot], inv.inv_merkle_roots[slot]);
    all_seeds.insert(all_seeds.end(), inv.slot_roots[slot].begin(), inv.slot_roots[slot].end());
  }
  inv.typed_fence_root = format::w6::compute_gc_typed_fence_root_v21(inv.slot_digests);

  mark_transitive_closure_locked(all_seeds, inv);
  return PR<W6FrozenInventoryV21>::success(std::move(inv));
}

PS W6RootInventoryScanner::reconcile_dirty_roots(
    W6FrozenInventoryV21& inventory, std::uint64_t up_to_barrier_seq) const {
  if (!w6_sm_ || up_to_barrier_seq < inventory.frozen_seq) {
    return PS::failure(PE::invalid_argument, "barrier_seq < frozen_seq");
  }
  if (up_to_barrier_seq <= inventory.reconciled_barrier_seq) {
    return PS::success();
  }
  auto dirty = list_dirty_roots(inventory.reconciled_barrier_seq, up_to_barrier_seq);
  if (!dirty) return PS::failure(dirty.error());

  std::lock_guard lk(mu_);
  std::vector<Digest256> dirty_seeds;
  dirty_seeds.reserve(dirty.value().size());
  for (const auto& rec : dirty.value()) {
    const std::size_t slot_idx = static_cast<std::size_t>(rec.slot);
    if (slot_idx < kW6GcRootSlotCount) {
      ++inventory.dirty_roots_reconciled[slot_idx];
      dirty_seeds.push_back(rec.root_id);
    }
  }
  mark_transitive_closure_locked(dirty_seeds, inventory);
  inventory.reconciled_barrier_seq = up_to_barrier_seq;
  return PS::success();
}

bool W6RootInventoryScanner::hfpc_container_has_live_extents(
    const PhysicalLayoutKeyV22& layout_key, const W6FrozenInventoryV21& inventory) const {
  std::lock_guard lk(mu_);
  const auto it = physical_layouts_.find(layout_key);
  if (it == physical_layouts_.end() ||
      it->second.layout.container_kind != format::w6::HfpxContainerKind::packed_container_hfpc ||
      !it->second.packed_container.has_value()) {
    return false;
  }
  for (const auto& entry : it->second.packed_container->entries) {
    if (inventory.is_logical_object_reachable({entry.object_id, entry.object_generation})) {
      return true;
    }
  }
  return false;
}

bool W6RootInventoryScanner::is_layout_protected_from_retire(
    const PhysicalLayoutKeyV22& layout_key, const W6FrozenInventoryV21& inventory) const {
  std::lock_guard lk(mu_);
  if (inventory.active_hfpt_protected_layouts.contains(layout_key) ||
      inventory.reachable_layouts.contains(layout_key)) {
    return true;
  }
  const auto it = physical_layouts_.find(layout_key);
  if (it == physical_layouts_.end()) return false;
  if (it->second.is_active_locator || it->second.has_live_historical_readers) return true;
  if (it->second.layout.container_kind == format::w6::HfpxContainerKind::packed_container_hfpc &&
      it->second.packed_container.has_value()) {
    for (const auto& entry : it->second.packed_container->entries) {
      if (inventory.is_logical_object_reachable({entry.object_id, entry.object_generation})) {
        return true;
      }
    }
  }
  const ObjectGeneration og{it->second.layout.object_or_container_id, it->second.layout.object_generation};
  if (inventory.is_logical_object_reachable(og)) {
    std::size_t other_active = 0;
    if (auto oit = object_to_layouts_.find(og); oit != object_to_layouts_.end()) {
      for (const auto& lk_other : oit->second) {
        if (lk_other == layout_key) continue;
        if (auto bit = physical_layouts_.find(lk_other);
            bit != physical_layouts_.end() && bit->second.is_active_locator) {
          ++other_active;
        }
      }
    }
    if (other_active == 0U) return true;
  }
  return false;
}

}  // namespace harnessfs::gc::proof::w6
