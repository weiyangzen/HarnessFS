#include <harnessfs/versioning/w6/w6_shadow_views.hpp>

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace harnessfs::versioning::w6 {
namespace {

using platform::cluster::Byte;
using platform::cluster::CallerIdentity;
using platform::cluster::ClusterErrc;
using platform::cluster::CopyFileRangeRequest;
using platform::cluster::InodeId;
using platform::cluster::kVirtualInodeBit;
using platform::cluster::ShadowDirEntry;
using platform::cluster::ShadowInodeAttr;
using platform::cluster::ShadowOpenResult;
template <class T>
using CResult = platform::cluster::Result<T>;
using CStatus = platform::cluster::Status;

inline constexpr std::string_view kW6VnodeKeyDomain = format::w6::domain_tag("HFS-W6-VNODE-K6-v2.2");

[[nodiscard]] std::string to_hex(std::span<const std::uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (std::uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

[[nodiscard]] std::string json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 4U);
  for (char c : sv) {
    if (c == '"' || c == '\\') out.push_back('\\');
    out.push_back(c);
  }
  return out;
}

[[nodiscard]] std::string sanitize_ref_filename(std::string_view ref_name) {
  std::string out;
  out.reserve(ref_name.size() + 8U);
  for (char c : ref_name) {
    if (c == '/') out.append("__");
    else out.push_back(c);
  }
  out.append(".json");
  return out;
}

[[nodiscard]] bool is_dir_subkind(W6ShadowSubkind sk) noexcept {
  switch (sk) {
    case W6ShadowSubkind::hfs_root:
    case W6ShadowSubkind::repository_root:
    case W6ShadowSubkind::repo_refs_dir:
    case W6ShadowSubkind::repo_commits_dir:
    case W6ShadowSubkind::repo_mrs_dir:
    case W6ShadowSubkind::repo_checks_dir:
    case W6ShadowSubkind::repo_artifacts_dir:
    case W6ShadowSubkind::topology_root:
    case W6ShadowSubkind::topo_geometry_dir:
    case W6ShadowSubkind::topo_transitions_dir:
      return true;
    default:
      return false;
  }
}

[[nodiscard]] const char* hfpt_op_name(format::w6::HfptOperation op) noexcept {
  switch (op) {
    case format::w6::HfptOperation::restripe: return "RESTRIPE";
    case format::w6::HfptOperation::append_q: return "APPEND_Q";
    case format::w6::HfptOperation::drop_q: return "DROP_Q";
    case format::w6::HfptOperation::cell_move: return "CELL_MOVE";
  }
  return "UNKNOWN";
}

[[nodiscard]] const char* hfpt_phase_name(format::w6::HfptPhase ph) noexcept {
  switch (ph) {
    case format::w6::HfptPhase::planned: return "PLANNED";
    case format::w6::HfptPhase::pinned_and_fenced: return "PINNED_AND_FENCED";
    case format::w6::HfptPhase::copying: return "COPYING";
    case format::w6::HfptPhase::drain_and_replay: return "DRAIN_AND_REPLAY";
    case format::w6::HfptPhase::verified_final: return "VERIFIED_FINAL";
    case format::w6::HfptPhase::committed: return "COMMITTED";
    case format::w6::HfptPhase::retiring: return "RETIRING";
    case format::w6::HfptPhase::done: return "DONE";
    case format::w6::HfptPhase::aborted: return "ABORTED";
  }
  return "UNKNOWN";
}

[[nodiscard]] platform::ports::Digest256 hash_w6_key(const W6VirtualNodeKey& k) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kW6VnodeKeyDomain);
  const std::array<std::uint8_t, 2> hdr{k.virtual_kind, static_cast<std::uint8_t>(k.subkind)};
  h.update(hdr);
  h.update_le64(k.anchor_dir_ino);
  h.update(k.repository_id);
  h.update_le32(static_cast<std::uint32_t>(k.primary_name.size()));
  h.update(k.primary_name);
  h.update_le32(static_cast<std::uint32_t>(k.secondary_name.size()));
  h.update(k.secondary_name);
  return h.finalize();
}

[[nodiscard]] std::uint64_t digest_le64_prefix(const platform::ports::Digest256& d) noexcept {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(d[static_cast<std::size_t>(i)]) << (i * 8);
  return v;
}

}  // namespace

std::size_t W6MountShadowHook::KeyHasher::operator()(const W6VirtualNodeKey& k) const noexcept {
  return static_cast<std::size_t>(digest_le64_prefix(hash_w6_key(k)));
}

W6MountShadowHook::W6MountShadowHook(W6ShadowViewConfig config) : cfg_(std::move(config)) {}

CResult<std::shared_ptr<W6MountShadowHook>> W6MountShadowHook::open(W6ShadowViewConfig config) {
  if (config.w6_sm == nullptr || config.max_virtual_nodes == 0U) {
    return CResult<std::shared_ptr<W6MountShadowHook>>::failure(
        ClusterErrc::invalid_argument, "invalid W6ShadowViewConfig");
  }
  if (config.virtual_inode_payload_mask == 0U || (config.virtual_inode_payload_mask & kVirtualInodeBit) != 0ULL) {
    return CResult<std::shared_ptr<W6MountShadowHook>>::failure(
        ClusterErrc::invalid_argument, "virtual_inode_payload_mask must fit in low 63 bits");
  }
  return CResult<std::shared_ptr<W6MountShadowHook>>::success(
      std::shared_ptr<W6MountShadowHook>(new W6MountShadowHook(std::move(config))));
}

bool W6MountShadowHook::is_shadow_entry_name(std::string_view name) const noexcept {
  return name == platform::cluster::kShadowDirectoryName;
}

bool W6MountShadowHook::handles_inode(InodeId ino) const noexcept {
  if (!platform::cluster::is_virtual_inode(ino)) return false;
  {
    std::lock_guard lk(mu_);
    if (by_ino_.contains(ino)) return true;
  }
  return cfg_.inner_v20_hook != nullptr && cfg_.inner_v20_hook->handles_inode(ino);
}

W6MountShadowHook::VirtualEntry* W6MountShadowHook::find_virtual_node_locked(InodeId ino) {
  auto it = by_ino_.find(ino);
  if (it == by_ino_.end()) return nullptr;
  lru_.splice(lru_.begin(), lru_, it->second.lru_it);
  return &it->second;
}

CResult<W6MountShadowHook::VirtualEntry*> W6MountShadowHook::intern_virtual_node_locked(const W6VirtualNodeKey& key) {
  if (auto kit = by_key_.find(key); kit != by_key_.end()) {
    return CResult<VirtualEntry*>::success(find_virtual_node_locked(kit->second));
  }
  // Evict least-recently-used unpinned virtual node when bounded table is full.
  while (by_ino_.size() >= cfg_.max_virtual_nodes) {
    bool evicted = false;
    for (auto rit = lru_.rbegin(); rit != lru_.rend(); ++rit) {
      auto eit = by_ino_.find(*rit);
      if (eit != by_ino_.end() && eit->second.open_pins == 0U) {
        const InodeId victim = eit->first;
        by_key_.erase(eit->second.key);
        lru_.erase(eit->second.lru_it);
        by_ino_.erase(victim);
        ++total_evictions_;
        evicted = true;
        break;
      }
    }
    if (!evicted) {
      return CResult<VirtualEntry*>::failure(ClusterErrc::no_space, "bounded virtual table full of pinned handles");
    }
  }

  const std::uint64_t base = digest_le64_prefix(hash_w6_key(key));
  const std::uint64_t mask = cfg_.virtual_inode_payload_mask;
  InodeId chosen = 0;
  for (std::uint64_t probe = 0; probe <= cfg_.max_virtual_nodes + 16U; ++probe) {
    const std::uint64_t payload = ((base + probe * 0x9E3779B97F4A7C15ULL) & mask);
    if (payload == 0ULL) continue;
    const InodeId cand = kVirtualInodeBit | payload;
    if (!by_ino_.contains(cand)) {
      if (probe > 0U) collision_probes_ += probe;
      chosen = cand;
      break;
    }
  }
  if (chosen == 0ULL) {
    return CResult<VirtualEntry*>::failure(ClusterErrc::no_space, "virtual inode probe space exhausted");
  }

  lru_.push_front(chosen);
  VirtualEntry ent{};
  ent.ino = chosen;
  ent.generation = next_generation_++;
  ent.key = key;
  ent.open_pins = 0;
  ent.lru_it = lru_.begin();
  auto [it, ok] = by_ino_.emplace(chosen, std::move(ent));
  (void)ok;
  by_key_.emplace(key, chosen);
  return CResult<VirtualEntry*>::success(&it->second);
}

CResult<std::string> W6MountShadowHook::render_virtual_file_locked(const W6VirtualNodeKey& key) const {
  std::ostringstream os;
  switch (key.subkind) {
    case W6ShadowSubkind::repo_ref_file: {
      auto refs = cfg_.w6_sm->list_refs(key.repository_id);
      if (!refs) return CResult<std::string>::failure(ClusterErrc::not_found, "refs unavailable");
      for (const auto& [rname, rec] : refs.value()) {
        if (sanitize_ref_filename(rname) == key.primary_name || rname == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"repository/refs\",\"ref\":\"" << json_escape(rname)
             << "\",\"commit_id\":\"" << to_hex(rec.commit_id)
             << "\",\"tree_root\":\"" << to_hex(rec.tree_root)
             << "\",\"ref_generation\":" << rec.ref_generation
             << ",\"policy_root\":\"" << to_hex(rec.policy_root)
             << "\",\"protected_no_delete\":" << (rec.protected_no_delete ? "true" : "false") << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "ref not found");
    }
    case W6ShadowSubkind::repo_commit_file: {
      auto commits = cfg_.w6_sm->list_commits(key.repository_id);
      if (!commits) return CResult<std::string>::failure(ClusterErrc::not_found, "commits unavailable");
      for (const auto& [cid, cm] : commits.value()) {
        const std::string fname = to_hex(cid) + ".json";
        if (fname == key.primary_name || to_hex(cid) == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"repository/commits\",\"commit_id\":\"" << to_hex(cid)
             << "\",\"tree_root\":\"" << to_hex(cm.tree_root)
             << "\",\"parent_count\":" << cm.parents.size()
             << ",\"scope_kind\":" << static_cast<unsigned>(cm.scope_kind)
             << ",\"authored_s\":" << cm.authored_s
             << ",\"committed_s\":" << cm.committed_s << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "commit not found");
    }
    case W6ShadowSubkind::repo_mr_file: {
      auto mrs = cfg_.w6_sm->list_merge_requests(key.repository_id);
      if (!mrs) return CResult<std::string>::failure(ClusterErrc::not_found, "merge-requests unavailable");
      for (const auto& mr : mrs.value()) {
        const std::string fname = to_hex(mr.mr_id) + ".json";
        if (fname == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"repository/merge-requests\",\"mr_id\":\"" << to_hex(mr.mr_id)
             << "\",\"src_ref\":\"" << json_escape(mr.src_ref)
             << "\",\"dst_ref\":\"" << json_escape(mr.dst_ref)
             << "\",\"head_commit\":\"" << to_hex(mr.head_commit)
             << "\",\"revision\":" << mr.revision
             << ",\"open\":" << (mr.open ? "true" : "false")
             << ",\"valid_approvals\":" << mr.valid_approvals << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "merge-request not found");
    }
    case W6ShadowSubkind::repo_check_file: {
      auto checks = cfg_.w6_sm->list_ci_checks(key.repository_id);
      if (!checks) return CResult<std::string>::failure(ClusterErrc::not_found, "checks unavailable");
      for (const auto& chk : checks.value()) {
        const std::string fname = to_hex(chk.job_id) + "-" + std::to_string(chk.attempt) + ".json";
        if (fname == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"repository/checks\",\"job_id\":\"" << to_hex(chk.job_id)
             << "\",\"attempt\":" << chk.attempt
             << ",\"candidate_commit\":\"" << to_hex(chk.candidate_commit)
             << "\",\"candidate_tree\":\"" << to_hex(chk.candidate_tree)
             << "\",\"train_gen\":" << chk.train_gen
             << ",\"exit_status\":" << chk.exit_status << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "check not found");
    }
    case W6ShadowSubkind::repo_artifact_file: {
      auto arts = cfg_.w6_sm->list_ci_artifact_roots(key.repository_id);
      if (!arts) return CResult<std::string>::failure(ClusterErrc::not_found, "artifacts unavailable");
      for (const auto& ar : arts.value()) {
        const std::string fname = to_hex(ar) + ".json";
        if (fname == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"repository/artifacts\",\"repository_id\":\"" << to_hex(key.repository_id)
             << "\",\"artifact_root\":\"" << to_hex(ar) << "\"}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "artifact not found");
    }
    case W6ShadowSubkind::topo_geometry_file: {
      auto geoms = cfg_.w6_sm->list_product_geometries();
      if (!geoms) return CResult<std::string>::failure(ClusterErrc::not_found, "geometries unavailable");
      for (const auto& [gid, g] : geoms.value()) {
        const std::string fname = to_hex(gid) + ".json";
        if (fname == key.primary_name) {
          auto m = format::w6::compute_product_geometry_metrics(g);
          const std::uint32_t f_any = m ? m.value().f_any : 0U;
          const std::uint32_t d_min = m ? m.value().d_min : 0U;
          const std::uint32_t r_rep = m ? m.value().r_repair : 0U;
          os << "{\"kind\":6,\"view\":\"topology/geometry\",\"geometry_id\":\"" << to_hex(gid)
             << "\",\"dimensions\":" << static_cast<unsigned>(g.dimensions)
             << ",\"shard_bytes\":" << g.shard_bytes
             << ",\"data_positions\":" << g.data_positions
             << ",\"total_positions\":" << g.total_positions
             << ",\"f_any\":" << f_any
             << ",\"d_min\":" << d_min
             << ",\"r_repair\":" << r_rep << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "geometry not found");
    }
    case W6ShadowSubkind::topo_transition_file: {
      auto plans = cfg_.w6_sm->list_transition_plans();
      if (!plans) return CResult<std::string>::failure(ClusterErrc::not_found, "transitions unavailable");
      for (const auto& [pdig, p] : plans.value()) {
        const std::string fname = to_hex(p.plan_uuid) + ".json";
        if (fname == key.primary_name) {
          os << "{\"kind\":6,\"view\":\"topology/transitions\",\"plan_uuid\":\"" << to_hex(p.plan_uuid)
             << "\",\"plan_digest\":\"" << to_hex(pdig)
             << "\",\"operation\":\"" << hfpt_op_name(p.operation)
             << "\",\"phase\":\"" << hfpt_phase_name(p.phase)
             << "\",\"source_layout_epoch\":" << p.source_layout_epoch
             << ",\"target_layout_epoch\":" << p.target_layout_epoch
             << ",\"base_seq_S0\":" << p.base_seq_S0
             << ",\"fenced_seq_S1\":" << p.fenced_seq_S1
             << ",\"revision\":" << p.revision << "}\n";
          return CResult<std::string>::success(os.str());
        }
      }
      return CResult<std::string>::failure(ClusterErrc::not_found, "transition not found");
    }
    default:
      return CResult<std::string>::failure(ClusterErrc::is_a_directory, "cannot read virtual directory");
  }
}

CResult<ShadowInodeAttr> W6MountShadowHook::build_attr_locked(const VirtualEntry& entry) const {
  ShadowInodeAttr attr{};
  attr.ino = entry.ino;
  attr.generation = entry.generation;
  if (is_dir_subkind(entry.key.subkind)) {
    attr.mode = 0040555U;  // read-only directory (r-xr-xr-x)
    attr.links = 2U;
    attr.size = 0U;
  } else {
    auto rendered = render_virtual_file_locked(entry.key);
    if (!rendered) return CResult<ShadowInodeAttr>::failure(rendered.error());
    attr.mode = 0100444U;  // read-only file (r--r--r--)
    attr.links = 1U;
    attr.size = rendered.value().size();
  }
  return CResult<ShadowInodeAttr>::success(attr);
}

CResult<ShadowInodeAttr> W6MountShadowHook::lookup(
    const CallerIdentity& caller, InodeId parent_ino, std::string_view name) {
  if (!platform::cluster::is_virtual_inode(parent_ino)) {
    if (!is_shadow_entry_name(name)) {
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "not a shadow entry");
    }
    std::lock_guard lk(mu_);
    W6VirtualNodeKey key{kW6ShadowVirtualKind, W6ShadowSubkind::hfs_root, parent_ino, cfg_.default_repository_id, ".hfs", ""};
    auto ent = intern_virtual_node_locked(key);
    if (!ent) return CResult<ShadowInodeAttr>::failure(ent.error());
    return build_attr_locked(*ent.value());
  }

  // Check if parent_ino is owned by our Wave-6 table; otherwise delegate to inner v2.0 hook!
  W6VirtualNodeKey parent_key{};
  {
    std::lock_guard lk(mu_);
    VirtualEntry* p = find_virtual_node_locked(parent_ino);
    if (p == nullptr) {
      if (cfg_.inner_v20_hook != nullptr && cfg_.inner_v20_hook->handles_inode(parent_ino)) {
        return cfg_.inner_v20_hook->lookup(caller, parent_ino, name);
      }
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown virtual parent");
    }
    parent_key = p->key;
  }

  // Handle `.hfs/<child>` delegation for legacy VER-006 views (`versions`, `deleted`, `snapshots`).
  if (parent_key.subkind == W6ShadowSubkind::hfs_root && name != "repository" && name != "topology") {
    if (cfg_.inner_v20_hook != nullptr) {
      auto inner_root = cfg_.inner_v20_hook->lookup(caller, parent_key.anchor_dir_ino, ".hfs");
      if (inner_root) return cfg_.inner_v20_hook->lookup(caller, inner_root.value().ino, name);
    }
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown .hfs child");
  }

  std::lock_guard lk(mu_);
  W6VirtualNodeKey child_key{kW6ShadowVirtualKind, W6ShadowSubkind::hfs_root, parent_key.anchor_dir_ino,
                             parent_key.repository_id, std::string(name), ""};
  switch (parent_key.subkind) {
    case W6ShadowSubkind::hfs_root:
      if (name == "repository") child_key.subkind = W6ShadowSubkind::repository_root;
      else if (name == "topology") child_key.subkind = W6ShadowSubkind::topology_root;
      else return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown .hfs child");
      break;
    case W6ShadowSubkind::repository_root:
      if (name == "refs") child_key.subkind = W6ShadowSubkind::repo_refs_dir;
      else if (name == "commits") child_key.subkind = W6ShadowSubkind::repo_commits_dir;
      else if (name == "merge-requests") child_key.subkind = W6ShadowSubkind::repo_mrs_dir;
      else if (name == "checks") child_key.subkind = W6ShadowSubkind::repo_checks_dir;
      else if (name == "artifacts") child_key.subkind = W6ShadowSubkind::repo_artifacts_dir;
      else return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown repository view");
      break;
    case W6ShadowSubkind::topology_root:
      if (name == "geometry") child_key.subkind = W6ShadowSubkind::topo_geometry_dir;
      else if (name == "transitions") child_key.subkind = W6ShadowSubkind::topo_transitions_dir;
      else return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown topology view");
      break;
    case W6ShadowSubkind::repo_refs_dir: child_key.subkind = W6ShadowSubkind::repo_ref_file; break;
    case W6ShadowSubkind::repo_commits_dir: child_key.subkind = W6ShadowSubkind::repo_commit_file; break;
    case W6ShadowSubkind::repo_mrs_dir: child_key.subkind = W6ShadowSubkind::repo_mr_file; break;
    case W6ShadowSubkind::repo_checks_dir: child_key.subkind = W6ShadowSubkind::repo_check_file; break;
    case W6ShadowSubkind::repo_artifacts_dir: child_key.subkind = W6ShadowSubkind::repo_artifact_file; break;
    case W6ShadowSubkind::topo_geometry_dir: child_key.subkind = W6ShadowSubkind::topo_geometry_file; break;
    case W6ShadowSubkind::topo_transitions_dir: child_key.subkind = W6ShadowSubkind::topo_transition_file; break;
    default:
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_a_directory, "not a virtual directory");
  }

  if (!is_dir_subkind(child_key.subkind)) {
    auto rendered = render_virtual_file_locked(child_key);
    if (!rendered) return CResult<ShadowInodeAttr>::failure(rendered.error());
  }
  auto ent = intern_virtual_node_locked(child_key);
  if (!ent) return CResult<ShadowInodeAttr>::failure(ent.error());
  return build_attr_locked(*ent.value());
}

CResult<ShadowInodeAttr> W6MountShadowHook::getattr(const CallerIdentity& caller, InodeId ino) {
  {
    std::lock_guard lk(mu_);
    if (VirtualEntry* e = find_virtual_node_locked(ino)) return build_attr_locked(*e);
  }
  if (cfg_.inner_v20_hook != nullptr && cfg_.inner_v20_hook->handles_inode(ino)) {
    return cfg_.inner_v20_hook->getattr(caller, ino);
  }
  return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "virtual inode not found");
}

CResult<ShadowOpenResult> W6MountShadowHook::open(
    const CallerIdentity& caller, InodeId ino, bool write_requested) {
  if (write_requested) {
    return CResult<ShadowOpenResult>::failure(ClusterErrc::read_only_fs, ".hfs virtual views are strictly read-only");
  }
  {
    std::lock_guard lk(mu_);
    VirtualEntry* e = find_virtual_node_locked(ino);
    if (e != nullptr) {
      if (is_dir_subkind(e->key.subkind)) {
        return CResult<ShadowOpenResult>::failure(ClusterErrc::is_a_directory, "cannot open virtual dir as file");
      }
      auto rendered = render_virtual_file_locked(e->key);
      if (!rendered) return CResult<ShadowOpenResult>::failure(rendered.error());
      e->open_pins += 1U;
      const std::uint64_t hid = next_handle_id_++;
      OpenVirtualHandle h{};
      h.ino = ino;
      h.materialized_bytes.assign(
          reinterpret_cast<const Byte*>(rendered.value().data()),
          reinterpret_cast<const Byte*>(rendered.value().data()) + rendered.value().size());
      handles_.emplace(hid, std::move(h));
      return CResult<ShadowOpenResult>::success({hid, 0ULL, true});
    }
  }
  if (cfg_.inner_v20_hook != nullptr && cfg_.inner_v20_hook->handles_inode(ino)) {
    auto inner = cfg_.inner_v20_hook->open(caller, ino, write_requested);
    if (!inner) return inner;
    std::lock_guard lk(mu_);
    const std::uint64_t hid = next_handle_id_++;
    handles_.emplace(hid, OpenVirtualHandle{ino, {}, true, inner.value().handle});
    return CResult<ShadowOpenResult>::success({hid, inner.value().pin_id, true});
  }
  return CResult<ShadowOpenResult>::failure(ClusterErrc::not_found, "virtual inode not found");
}

CResult<std::vector<Byte>> W6MountShadowHook::read(std::uint64_t handle, std::uint64_t offset, std::size_t size) {
  bool delegated = false;
  std::uint64_t inner_h = 0;
  {
    std::lock_guard lk(mu_);
    auto it = handles_.find(handle);
    if (it == handles_.end()) return CResult<std::vector<Byte>>::failure(ClusterErrc::not_found, "invalid handle");
    if (it->second.delegated_to_inner) {
      delegated = true;
      inner_h = it->second.inner_handle;
    } else {
      const auto& buf = it->second.materialized_bytes;
      if (offset >= buf.size() || size == 0U) return CResult<std::vector<Byte>>::success({});
      const std::size_t avail = static_cast<std::size_t>(std::min<std::uint64_t>(size, buf.size() - offset));
      return CResult<std::vector<Byte>>::success(
          std::vector<Byte>(buf.begin() + static_cast<std::ptrdiff_t>(offset),
                            buf.begin() + static_cast<std::ptrdiff_t>(offset + avail)));
    }
  }
  if (delegated && cfg_.inner_v20_hook != nullptr) {
    return cfg_.inner_v20_hook->read(inner_h, offset, size);
  }
  return CResult<std::vector<Byte>>::failure(ClusterErrc::not_found, "invalid delegated handle");
}

CResult<std::vector<ShadowDirEntry>> W6MountShadowHook::readdir(const CallerIdentity& caller, InodeId dir_ino) {
  W6VirtualNodeKey dkey{};
  {
    std::lock_guard lk(mu_);
    VirtualEntry* e = find_virtual_node_locked(dir_ino);
    if (e == nullptr) {
      if (cfg_.inner_v20_hook != nullptr && cfg_.inner_v20_hook->handles_inode(dir_ino)) {
        return cfg_.inner_v20_hook->readdir(caller, dir_ino);
      }
      return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::not_found, "virtual dir not found");
    }
    if (!is_dir_subkind(e->key.subkind)) {
      return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::not_a_directory, "not a directory");
    }
    dkey = e->key;
  }

  std::vector<std::pair<std::string, W6ShadowSubkind>> children;
  switch (dkey.subkind) {
    case W6ShadowSubkind::hfs_root:
      children.push_back({"repository", W6ShadowSubkind::repository_root});
      children.push_back({"topology", W6ShadowSubkind::topology_root});
      break;
    case W6ShadowSubkind::repository_root:
      children.push_back({"artifacts", W6ShadowSubkind::repo_artifacts_dir});
      children.push_back({"checks", W6ShadowSubkind::repo_checks_dir});
      children.push_back({"commits", W6ShadowSubkind::repo_commits_dir});
      children.push_back({"merge-requests", W6ShadowSubkind::repo_mrs_dir});
      children.push_back({"refs", W6ShadowSubkind::repo_refs_dir});
      break;
    case W6ShadowSubkind::topology_root:
      children.push_back({"geometry", W6ShadowSubkind::topo_geometry_dir});
      children.push_back({"transitions", W6ShadowSubkind::topo_transitions_dir});
      break;
    case W6ShadowSubkind::repo_refs_dir:
      if (auto r = cfg_.w6_sm->list_refs(dkey.repository_id)) {
        for (const auto& [name, rec] : r.value()) {
          (void)rec;
          children.push_back({sanitize_ref_filename(name), W6ShadowSubkind::repo_ref_file});
        }
      }
      break;
    case W6ShadowSubkind::repo_commits_dir:
      if (auto c = cfg_.w6_sm->list_commits(dkey.repository_id)) {
        for (const auto& [cid, cm] : c.value()) {
          (void)cm;
          children.push_back({to_hex(cid) + ".json", W6ShadowSubkind::repo_commit_file});
        }
      }
      break;
    case W6ShadowSubkind::repo_mrs_dir:
      if (auto m = cfg_.w6_sm->list_merge_requests(dkey.repository_id)) {
        for (const auto& mr : m.value()) {
          children.push_back({to_hex(mr.mr_id) + ".json", W6ShadowSubkind::repo_mr_file});
        }
      }
      break;
    case W6ShadowSubkind::repo_checks_dir:
      if (auto ch = cfg_.w6_sm->list_ci_checks(dkey.repository_id)) {
        for (const auto& chk : ch.value()) {
          children.push_back({to_hex(chk.job_id) + "-" + std::to_string(chk.attempt) + ".json",
                              W6ShadowSubkind::repo_check_file});
        }
      }
      break;
    case W6ShadowSubkind::repo_artifacts_dir:
      if (auto a = cfg_.w6_sm->list_ci_artifact_roots(dkey.repository_id)) {
        for (const auto& ar : a.value()) {
          children.push_back({to_hex(ar) + ".json", W6ShadowSubkind::repo_artifact_file});
        }
      }
      break;
    case W6ShadowSubkind::topo_geometry_dir:
      if (auto g = cfg_.w6_sm->list_product_geometries()) {
        for (const auto& [gid, geom] : g.value()) {
          (void)geom;
          children.push_back({to_hex(gid) + ".json", W6ShadowSubkind::topo_geometry_file});
        }
      }
      break;
    case W6ShadowSubkind::topo_transitions_dir:
      if (auto t = cfg_.w6_sm->list_transition_plans()) {
        for (const auto& [pdig, plan] : t.value()) {
          (void)pdig;
          children.push_back({to_hex(plan.plan_uuid) + ".json", W6ShadowSubkind::topo_transition_file});
        }
      }
      break;
    default:
      break;
  }

  std::vector<ShadowDirEntry> out;
  out.reserve(children.size());
  {
    std::lock_guard lk(mu_);
    for (const auto& [cname, csub] : children) {
      W6VirtualNodeKey ckey{kW6ShadowVirtualKind, csub, dkey.anchor_dir_ino, dkey.repository_id, cname, ""};
      auto ent = intern_virtual_node_locked(ckey);
      if (!ent) return CResult<std::vector<ShadowDirEntry>>::failure(ent.error());
      auto attr = build_attr_locked(*ent.value());
      if (!attr) return CResult<std::vector<ShadowDirEntry>>::failure(attr.error());
      out.push_back({cname, attr.value()});
    }
  }

  // Merge legacy VER-006 `.hfs/` top-level entries if an inner hook is attached.
  if (dkey.subkind == W6ShadowSubkind::hfs_root && cfg_.inner_v20_hook != nullptr) {
    if (auto inner_root = cfg_.inner_v20_hook->lookup(caller, dkey.anchor_dir_ino, ".hfs")) {
      if (auto inner_list = cfg_.inner_v20_hook->readdir(caller, inner_root.value().ino)) {
        for (auto& e : inner_list.value()) {
          if (e.name != "repository" && e.name != "topology") out.push_back(std::move(e));
        }
      }
    }
  }
  return CResult<std::vector<ShadowDirEntry>>::success(std::move(out));
}

CStatus W6MountShadowHook::release(std::uint64_t handle) {
  bool delegated = false;
  std::uint64_t inner_h = 0;
  {
    std::lock_guard lk(mu_);
    auto it = handles_.find(handle);
    if (it == handles_.end()) return CStatus::failure(ClusterErrc::not_found, "handle not found");
    if (it->second.delegated_to_inner) {
      delegated = true;
      inner_h = it->second.inner_handle;
    } else if (auto eit = by_ino_.find(it->second.ino); eit != by_ino_.end() && eit->second.open_pins > 0U) {
      eit->second.open_pins -= 1U;
    }
    handles_.erase(it);
  }
  if (delegated && cfg_.inner_v20_hook != nullptr) return cfg_.inner_v20_hook->release(inner_h);
  return CStatus::success();
}

CStatus W6MountShadowHook::ficlone(const CallerIdentity& caller, InodeId src_ino, InodeId dst_ino) {
  if (platform::cluster::is_virtual_inode(dst_ino)) {
    return CStatus::failure(ClusterErrc::read_only_fs, "cannot ficlone into virtual inode");
  }
  if (cfg_.inner_v20_hook != nullptr) return cfg_.inner_v20_hook->ficlone(caller, src_ino, dst_ino);
  return CStatus::failure(ClusterErrc::not_supported, "no inner ficlone hook attached");
}

CResult<std::size_t> W6MountShadowHook::copy_file_range(
    const CallerIdentity& caller, const CopyFileRangeRequest& req) {
  if (platform::cluster::is_virtual_inode(req.dst_ino)) {
    return CResult<std::size_t>::failure(ClusterErrc::read_only_fs, "cannot copy_file_range into virtual inode");
  }
  if (cfg_.inner_v20_hook != nullptr) return cfg_.inner_v20_hook->copy_file_range(caller, req);
  return CResult<std::size_t>::failure(ClusterErrc::not_supported, "no inner copy_file_range hook attached");
}

W6VirtualTableStats W6MountShadowHook::stats() const {
  std::lock_guard lk(mu_);
  std::size_t pinned = 0;
  for (const auto& [ino, e] : by_ino_) {
    (void)ino;
    if (e.open_pins > 0U) ++pinned;
  }
  return {cfg_.max_virtual_nodes, by_ino_.size(), pinned, handles_.size(),
          total_evictions_, collision_probes_, next_generation_, 0ULL};
}

}  // namespace harnessfs::versioning::w6
