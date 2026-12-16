#include <harnessfs/versioning/w6/repository_workspace_v2.hpp>

#include <harnessfs/format/codec.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>

namespace harnessfs::versioning::w6 {
namespace {

using CfId = namespace_core::CfId;
using KvBytes = namespace_core::KvBytes;
using PE = platform::ports::PortErrc;
using PS = platform::ports::Status;
template <class T>
using PR = platform::ports::Result<T>;
using namespace_core::OverlayCopyUpEntry;
using namespace_core::OverlayDescriptorV21;
using namespace_core::OverlayDirManager;
using namespace_core::OverlayResolverKind;
using namespace_core::OverlayState;

// Distinct cf_overlays tags for Wave-6 workspace auxiliary persisted state
// (non-overlapping with VER-001 OverlayDirManager tags 0x10..0x14).
inline constexpr std::uint8_t kW6TagWorkspaceMeta = 0x60U;
inline constexpr std::uint8_t kW6TagWorkspaceSidecar = 0x61U;
inline constexpr std::uint8_t kW6TagCopyUpPayload = 0x62U;
inline constexpr std::uint8_t kW6TagBackingAllocSeq = 0x63U;
inline constexpr std::uint8_t kW6TagWorkspaceRedirect = 0x64U;

template <class T>
PR<T> fail_res(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PR<T>::failure(std::move(pe));
}

PS fail_st(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PS::failure(std::move(pe));
}

[[nodiscard]] KvBytes to_kv(std::span<const format::Byte> b) {
  KvBytes out(b.size());
  for (std::size_t i = 0; i != b.size(); ++i) out[i] = static_cast<std::byte>(b[i]);
  return out;
}

[[nodiscard]] std::span<const format::Byte> as_u8(std::span<const std::byte> s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

[[nodiscard]] KvBytes w6_ws_meta_key(std::uint32_t slot_id) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagWorkspaceMeta);
  namespace_core::kv_codec::append_be32(k, slot_id);
  return k;
}

[[nodiscard]] KvBytes w6_ws_sidecar_key(std::uint32_t slot_id) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagWorkspaceSidecar);
  namespace_core::kv_codec::append_be32(k, slot_id);
  return k;
}

[[nodiscard]] KvBytes w6_copyup_payload_key(InodeId backing_ino) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagCopyUpPayload);
  namespace_core::kv_codec::append_be64(k, backing_ino);
  return k;
}

[[nodiscard]] KvBytes w6_backing_alloc_key() {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagBackingAllocSeq);
  return k;
}

[[nodiscard]] KvBytes w6_redirect_key(std::uint32_t slot_id, std::uint64_t slot_gen, std::string_view new_prefix) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagWorkspaceRedirect);
  namespace_core::kv_codec::append_be32(k, slot_id);
  namespace_core::kv_codec::append_be64(k, slot_gen);
  namespace_core::kv_codec::append_str(k, new_prefix);
  return k;
}

[[nodiscard]] std::uint32_t mode_for_hfdt_entry(
    format::w6::HfdtEntryKind kind, std::uint8_t exec, bool is_root) noexcept {
  if (is_root || kind == format::w6::HfdtEntryKind::dir) return 0040755U;
  if (kind == format::w6::HfdtEntryKind::symlink) return 0120777U;
  if (kind == format::w6::HfdtEntryKind::gitlink) return 0160000U;
  return exec != 0U ? 0100755U : 0100644U;
}

[[nodiscard]] std::string normalize_rel_path(std::string_view p) {
  while (!p.empty() && p.front() == '/') p.remove_prefix(1);
  while (!p.empty() && p.back() == '/') p.remove_suffix(1);
  return std::string(p);
}

}  // namespace

RepositoryWorkspaceV2::RepositoryWorkspaceV2(RepositoryWorkspaceV2Config config) : cfg_(std::move(config)) {}

PR<std::shared_ptr<RepositoryWorkspaceV2>> RepositoryWorkspaceV2::open(RepositoryWorkspaceV2Config config) {
  if (!config.w6_sm) {
    return fail_res<std::shared_ptr<RepositoryWorkspaceV2>>(PE::invalid_argument, EINVAL, "null w6 state machine");
  }
  auto ptr = std::shared_ptr<RepositoryWorkspaceV2>(new RepositoryWorkspaceV2(std::move(config)));
  std::unique_lock lk(ptr->mu_);
  if (auto st = ptr->reload_persisted_state_locked(); !st) {
    return PR<std::shared_ptr<RepositoryWorkspaceV2>>::failure(st.error());
  }
  return PR<std::shared_ptr<RepositoryWorkspaceV2>>::success(std::move(ptr));
}

PS RepositoryWorkspaceV2::reload_persisted_state_locked() {
  auto kv = cfg_.w6_sm->kv_engine();
  if (auto alloc_raw = kv->get(CfId::cf_overlays, w6_backing_alloc_key()); alloc_raw && alloc_raw.value().has_value()) {
    std::size_t off = 0;
    std::uint64_t next_b = 0;
    if (namespace_core::kv_codec::read_le64(*alloc_raw.value(), off, next_b) && next_b >= 1000ULL) {
      next_backing_ino_ = next_b;
    }
  }
  // Reload workspace metadata & sidecars per slot.
  KvBytes meta_pfx;
  namespace_core::kv_codec::append_u8(meta_pfx, kW6TagWorkspaceMeta);
  auto st = kv->scan_prefix(CfId::cf_overlays, meta_pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    if (k.size() != 5U) return true;
    std::size_t off = 1U;
    std::uint32_t slot_id = 0;
    slot_id = (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(k[off])) << 24U) |
              (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(k[off + 1])) << 16U) |
              (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(k[off + 2])) << 8U) |
              static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(k[off + 3]));
    format::detail::Reader r(as_u8(v));
    SlotAuxState aux{};
    if (r.fixed(aux.repository_id) && r.fixed(aux.workspace_uuid) && r.fixed(aux.base_commit_id)) {
      if (auto sc_raw = kv->get(CfId::cf_overlays, w6_ws_sidecar_key(slot_id)); sc_raw && sc_raw.value().has_value()) {
        if (auto desc = overlay_mgr_.get_descriptor(*kv, slot_id)) {
          // Sidecar bytes have trailing 32-byte digest; verify binding against descriptor's tree root!
          const auto sp = as_u8(*sc_raw.value());
          if (sp.size() >= 68U) {
            Digest256 expected_dig{};
            std::copy_n(sp.end() - 32, 32, expected_dig.begin());
            if (auto dec = decode_and_verify_hardlink_sidecar_v21(sp, desc.value().identity_index_root, expected_dig)) {
              aux.hardlink_sidecar = std::move(dec.value());
            }
          }
        }
      }
      slot_aux_[slot_id] = std::move(aux);
      if (slot_id >= next_slot_hint_) next_slot_hint_ = slot_id + 1U;
    }
    return true;
  });
  if (!st) return st;

  // Reload copied-up file payloads.
  KvBytes pay_pfx;
  namespace_core::kv_codec::append_u8(pay_pfx, kW6TagCopyUpPayload);
  st = kv->scan_prefix(CfId::cf_overlays, pay_pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    if (k.size() != 9U) return true;
    std::size_t off = 1U;
    std::uint64_t bino = 0;
    if (namespace_core::kv_codec::read_be64(k, off, bino)) {
      const auto u8v = as_u8(v);
      copied_up_payloads_[bino] = format::Bytes(u8v.begin(), u8v.end());
    }
    return true;
  });
  return st;
}

void RepositoryWorkspaceV2::register_blob_storage(
    const Digest256& blob_cid, format::Bytes payload, std::uint64_t layout_epoch) {
  std::unique_lock lk(mu_);
  auto& entry = blob_storage_[blob_cid];
  entry.payload = std::move(payload);
  entry.physical_layout_epoch = layout_epoch;
}

void RepositoryWorkspaceV2::on_physical_restripe_layout_switch(
    const Digest256& blob_cid, std::uint64_t new_layout_epoch, const Digest256& new_geometry_id) {
  std::unique_lock lk(mu_);
  auto& entry = blob_storage_[blob_cid];
  entry.physical_layout_epoch = new_layout_epoch;
  entry.geometry_id = new_geometry_id;
}

HfdtNodeLookupFn RepositoryWorkspaceV2::make_hfdt_lookup_locked() const {
  return [sm = cfg_.w6_sm](const Digest256& tid) -> PR<format::w6::HfdtNodeV21> {
    return sm->get_hfdt_node(tid);
  };
}

std::string RepositoryWorkspaceV2::apply_redirects_locked(std::uint32_t slot_id, std::string_view path) const {
  std::string norm = normalize_rel_path(path);
  auto it = slot_aux_.find(slot_id);
  if (it == slot_aux_.end() || it->second.dir_redirects.empty() || norm.empty()) return norm;
  for (const auto& [new_pfx, old_pfx] : it->second.dir_redirects) {
    if (norm == new_pfx) return old_pfx;
    if (norm.size() > new_pfx.size() && norm.starts_with(new_pfx) && norm[new_pfx.size()] == '/') {
      return old_pfx + norm.substr(new_pfx.size());
    }
  }
  return norm;
}

PR<std::uint64_t> RepositoryWorkspaceV2::compute_effective_exposed_gen_locked(
    InodeId exposed_ino, std::uint64_t slot_generation) const {
  auto kv = cfg_.w6_sm->kv_engine();
  auto persisted = overlay_mgr_.read_exposed_generation(*kv, exposed_ino);
  if (!persisted) return persisted;
  const std::uint64_t eff = std::max<std::uint64_t>({1ULL, slot_generation, persisted.value()});
  return PR<std::uint64_t>::success(eff);
}

PR<InodeId> RepositoryWorkspaceV2::alloc_canonical_backing_ino_locked(namespace_core::KvWriteBatch& batch) {
  const InodeId candidate = next_backing_ino_++;
  if (!platform::cluster::is_canonical_inode(candidate)) {
    return fail_res<InodeId>(PE::no_space, ENOSPC, "canonical backing inode space exhausted");
  }
  KvBytes v;
  namespace_core::kv_codec::append_le64(v, next_backing_ino_);
  batch.put(CfId::cf_overlays, w6_backing_alloc_key(), v);
  return PR<InodeId>::success(candidate);
}

format::Bytes RepositoryWorkspaceV2::encode_create_cmd_v22(
    const WorkspaceCreateRequestV22& req, const OverlayDescriptorV21& desc) const {
  format::Writer w(192);
  w.fixed(req.repository_id);
  w.fixed(req.workspace_uuid);
  w.u32(desc.slot_id);
  w.u64(desc.slot_generation);
  w.u64(desc.base_snapshot_id);
  w.u64(desc.base_snapshot_seq);
  w.u8(static_cast<format::Byte>(desc.resolver_kind));
  w.u64(desc.lower_identity_count);
  w.fixed(req.base_commit_id);
  w.fixed(req.base_tree_id);
  w.fixed(req.hardlink_sidecar.has_value() ? req.hardlink_sidecar->sidecar_digest : Digest256{});
  return std::move(w).take();
}

PR<WorkspaceCreateResultV22> RepositoryWorkspaceV2::create_workspace(const WorkspaceCreateRequestV22& req) {
  if (format::detail::all_zero(req.repository_id) || format::detail::all_zero(req.workspace_uuid) ||
      format::detail::all_zero(req.base_tree_id) || req.base_snapshot_id == 0ULL) {
    return fail_res<WorkspaceCreateResultV22>(PE::invalid_argument, EINVAL, "invalid workspace create request");
  }
  std::unique_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  const auto lookup_fn = make_hfdt_lookup_locked();

  // Pre-publication checked <= 2^42-1 HFDT cardinality validation (rejects oversized DAGs with EOVERFLOW!).
  auto dag_rep = validate_hfdt_dag_cardinality_pre_publication(
      req.base_tree_id, lookup_fn, req.hardlink_sidecar.has_value() ? &(*req.hardlink_sidecar) : nullptr);
  if (!dag_rep) return PR<WorkspaceCreateResultV22>::failure(dag_rep.error());

  std::uint32_t slot_id = 0;
  if (req.requested_slot_id.has_value()) {
    slot_id = *req.requested_slot_id;
    if (slot_id == 0U || slot_id > cfg_.max_slots || slot_id > platform::cluster::kMaxOverlaySlots) {
      return fail_res<WorkspaceCreateResultV22>(PE::no_space, ENOSPC, "overlay slot out of range");
    }
  } else {
    while (next_slot_hint_ <= cfg_.max_slots && next_slot_hint_ <= platform::cluster::kMaxOverlaySlots) {
      const auto existing = kv->get(CfId::cf_overlays, OverlayDirManager::descriptor_key(next_slot_hint_));
      if (!existing) return PR<WorkspaceCreateResultV22>::failure(existing.error());
      if (!existing.value().has_value()) {
        slot_id = next_slot_hint_++;
        break;
      }
      ++next_slot_hint_;
    }
    if (slot_id == 0U) {
      return fail_res<WorkspaceCreateResultV22>(PE::no_space, ENOSPC, "overlay slot table exhausted");
    }
  }

  // Validate root exposed_ino encoding (01 | slot_id:20 | 0:42).
  auto root_ino_res = platform::cluster::encode_overlay_exposed_inode(slot_id, 0ULL);
  if (!root_ino_res) return fail_res<WorkspaceCreateResultV22>(PE::invalid_argument, EINVAL, root_ino_res.error().message);

  auto existing_desc = kv->get(CfId::cf_overlays, OverlayDirManager::descriptor_key(slot_id));
  if (!existing_desc) return PR<WorkspaceCreateResultV22>::failure(existing_desc.error());
  if (existing_desc.value().has_value()) {
    return fail_res<WorkspaceCreateResultV22>(PE::already_exists, EEXIST, "overlay slot already allocated");
  }

  OverlayDescriptorV21 desc{};
  desc.slot_id = slot_id;
  desc.slot_generation = 1ULL;
  desc.state = OverlayState::active;
  desc.overlay_root_ino = root_ino_res.value();
  desc.base_snapshot_id = req.base_snapshot_id;
  desc.base_snapshot_seq = req.base_snapshot_seq;
  desc.resolver_kind = OverlayResolverKind::hfdt_rank;
  desc.resolver_version = 1U;
  desc.lower_identity_count = dag_rep.value().total_occurrences;
  desc.identity_index_root = req.base_tree_id;
  desc.upper_backing_root_ino = 0ULL;
  desc.created_seq = req.raft_seq;
  desc.retire_grace_seq = 0ULL;

  const format::Bytes cmd_body = encode_create_cmd_v22(req, desc);
  if (cmd_body.size() > kMaxWorkspaceCreateCmdBytes) {
    return fail_res<WorkspaceCreateResultV22>(PE::invalid_argument, E2BIG, "workspace create cmd > 512 B");
  }

  namespace_core::w6::W6WorkspacePinRecordV22 pin{};
  pin.repository_id = req.repository_id;
  pin.workspace_uuid = req.workspace_uuid;
  pin.overlay_slot_id = slot_id;
  pin.slot_generation = desc.slot_generation;
  pin.base_commit_id = req.base_commit_id;
  pin.base_tree_id = req.base_tree_id;
  pin.pinned_seq = req.raft_seq;
  pin.active = true;

  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_overlays, OverlayDirManager::descriptor_key(slot_id), OverlayDirManager::encode_descriptor(desc));
  format::Writer mw(64);
  mw.fixed(req.repository_id);
  mw.fixed(req.workspace_uuid);
  mw.fixed(req.base_commit_id);
  batch.put(CfId::cf_overlays, w6_ws_meta_key(slot_id), to_kv(mw.bytes()));
  if (req.hardlink_sidecar.has_value()) {
    auto enc_sc = encode_hardlink_sidecar_v21(*req.hardlink_sidecar);
    if (!enc_sc) return PR<WorkspaceCreateResultV22>::failure(enc_sc.error());
    batch.put(CfId::cf_overlays, w6_ws_sidecar_key(slot_id), to_kv(enc_sc.value()));
  }
  const KvBytes pin_bytes = namespace_core::w6::encode_w6_workspace_pin(pin);
  batch.put(CfId::cf_version_refs, namespace_core::w6::w6_workspace_uuid_key(req.repository_id, req.workspace_uuid), pin_bytes);
  batch.put(CfId::cf_version_refs, namespace_core::w6::w6_workspace_slot_key(slot_id), pin_bytes);
  // Register GC D_2 dirty root for workspace base_tree_id!
  KvBytes seq_val;
  namespace_core::kv_codec::append_le64(seq_val, req.raft_seq);
  batch.put(CfId::cf_open_pins, namespace_core::w6::w6_typed_dirty_root_key(2U, req.raft_seq, req.base_tree_id), seq_val);

  if (auto wst = kv->write_batch(batch, false); !wst) return PR<WorkspaceCreateResultV22>::failure(wst.error());
  raft_writes_.fetch_add(1, std::memory_order_acq_rel);
  kv_writes_.fetch_add(1, std::memory_order_acq_rel);

  SlotAuxState aux{};
  aux.repository_id = req.repository_id;
  aux.workspace_uuid = req.workspace_uuid;
  aux.base_commit_id = req.base_commit_id;
  aux.hardlink_sidecar = req.hardlink_sidecar;
  slot_aux_[slot_id] = std::move(aux);

  return PR<WorkspaceCreateResultV22>::success({desc, pin, cmd_body, dag_rep.value().total_occurrences});
}

PS RepositoryWorkspaceV2::attempt_change_resolver_kind(std::uint32_t slot_id, OverlayResolverKind new_kind) {
  std::shared_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc) return PS::failure(desc.error());
  if (desc.value().resolver_kind != new_kind) {
    return fail_st(PE::permission_denied, EPERM, "resolver_kind is immutable for overlay incarnation");
  }
  return PS::success();
}

PR<WorkspaceEntryAttrV22> RepositoryWorkspaceV2::lookup(std::uint32_t slot_id, std::string_view relative_path) const {
  std::shared_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc_res) return PR<WorkspaceEntryAttrV22>::failure(desc_res.error());
  const auto& desc = desc_res.value();
  if (desc.state != OverlayState::active) {
    return fail_res<WorkspaceEntryAttrV22>(PE::stale_epoch, ESTALE, "workspace slot is not active");
  }
  if (desc.resolver_kind != OverlayResolverKind::hfdt_rank) {
    return fail_res<WorkspaceEntryAttrV22>(PE::invalid_argument, EINVAL, "unsupported resolver_kind");
  }

  const std::string resolved_path = apply_redirects_locked(slot_id, relative_path);
  const NativeHardlinkAliasSidecarV21* sc = nullptr;
  if (auto it = slot_aux_.find(slot_id); it != slot_aux_.end() && it->second.hardlink_sidecar.has_value()) {
    sc = &(*it->second.hardlink_sidecar);
  }
  auto id_res = resolve_hfdt_lower_identity_v21(desc.identity_index_root, resolved_path, make_hfdt_lookup_locked(), sc);
  if (!id_res) return PR<WorkspaceEntryAttrV22>::failure(id_res.error());
  const auto& id = id_res.value();

  auto ino_res = platform::cluster::encode_overlay_exposed_inode(slot_id, id.lower_identity);
  if (!ino_res) return fail_res<WorkspaceEntryAttrV22>(PE::no_space, EOVERFLOW, ino_res.error().message);
  const InodeId exposed_ino = ino_res.value();

  // Check for existing mutation-only copy-up (pure read — 0 writes!).
  WorkspaceEntryAttrV22 attr{};
  attr.exposed_ino = exposed_ino;
  attr.resolver_kind = desc.resolver_kind;
  attr.entry_kind = id.entry_kind;
  attr.mode = mode_for_hfdt_entry(id.entry_kind, id.executable, id.is_root_dir);
  attr.nlink = id.link_count;
  attr.blob_cid = id.target_digest;

  auto cu_raw = kv->get(CfId::cf_overlays, OverlayDirManager::copy_up_key(slot_id, desc.slot_generation, id.lower_identity));
  if (!cu_raw) return PR<WorkspaceEntryAttrV22>::failure(cu_raw.error());
  if (cu_raw.value().has_value()) {
    auto cu = OverlayDirManager::decode_copy_up(*cu_raw.value());
    if (!cu) return PR<WorkspaceEntryAttrV22>::failure(cu.error());
    attr.exposed_generation = cu.value().exposed_gen;
    attr.backing_ino = cu.value().backing_ino;
    attr.backing_gen = cu.value().backing_gen;
    attr.copied_up = true;
    if (auto pit = copied_up_payloads_.find(attr.backing_ino); pit != copied_up_payloads_.end()) {
      attr.size_bytes = pit->second.size();
    }
  } else {
    auto gen_res = compute_effective_exposed_gen_locked(exposed_ino, desc.slot_generation);
    if (!gen_res) return PR<WorkspaceEntryAttrV22>::failure(gen_res.error());
    attr.exposed_generation = gen_res.value();
    if (!id.is_root_dir && id.entry_kind == format::w6::HfdtEntryKind::file) {
      if (auto bit = blob_storage_.find(id.target_digest); bit != blob_storage_.end()) {
        attr.size_bytes = bit->second.payload.size();
        attr.physical_layout_epoch = bit->second.physical_layout_epoch;
      } else if (auto bb = cfg_.w6_sm->get_blob_binding(id.target_digest)) {
        attr.size_bytes = bb.value().logical_bytes;
      }
    }
  }
  return PR<WorkspaceEntryAttrV22>::success(std::move(attr));
}

PR<WorkspaceEntryAttrV22> RepositoryWorkspaceV2::getattr(InodeId exposed_ino, std::string_view relative_path) const {
  auto parts = platform::cluster::decode_overlay_exposed_inode(exposed_ino);
  if (!parts) return fail_res<WorkspaceEntryAttrV22>(PE::invalid_argument, EINVAL, parts.error().message);
  auto res = lookup(parts.value().slot, relative_path);
  if (!res) return res;
  if (res.value().exposed_ino != exposed_ino) {
    return fail_res<WorkspaceEntryAttrV22>(PE::conflict, ESTALE, "exposed_ino mismatch for path");
  }
  return res;
}

PR<std::vector<WorkspaceDirEntryV22>> RepositoryWorkspaceV2::readdir(
    std::uint32_t slot_id, std::string_view dir_relative_path) const {
  std::shared_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc_res) return PR<std::vector<WorkspaceDirEntryV22>>::failure(desc_res.error());
  const auto& desc = desc_res.value();
  if (desc.state != OverlayState::active) {
    return fail_res<std::vector<WorkspaceDirEntryV22>>(PE::stale_epoch, ESTALE, "workspace slot not active");
  }
  const std::string resolved_dir = apply_redirects_locked(slot_id, dir_relative_path);
  const NativeHardlinkAliasSidecarV21* sc = nullptr;
  if (auto it = slot_aux_.find(slot_id); it != slot_aux_.end() && it->second.hardlink_sidecar.has_value()) {
    sc = &(*it->second.hardlink_sidecar);
  }
  auto children = list_hfdt_dir_identities_v21(desc.identity_index_root, resolved_dir, make_hfdt_lookup_locked(), sc);
  if (!children) return PR<std::vector<WorkspaceDirEntryV22>>::failure(children.error());

  std::vector<WorkspaceDirEntryV22> out;
  out.reserve(children.value().size());
  for (const auto& ch : children.value()) {
    auto ino_res = platform::cluster::encode_overlay_exposed_inode(slot_id, ch.identity.lower_identity);
    if (!ino_res) return fail_res<std::vector<WorkspaceDirEntryV22>>(PE::no_space, EOVERFLOW, ino_res.error().message);
    auto gen_res = compute_effective_exposed_gen_locked(ino_res.value(), desc.slot_generation);
    if (!gen_res) return PR<std::vector<WorkspaceDirEntryV22>>::failure(gen_res.error());

    WorkspaceEntryAttrV22 attr{};
    attr.exposed_ino = ino_res.value();
    attr.exposed_generation = gen_res.value();
    attr.resolver_kind = desc.resolver_kind;
    attr.entry_kind = ch.identity.entry_kind;
    attr.mode = mode_for_hfdt_entry(ch.identity.entry_kind, ch.identity.executable, false);
    attr.nlink = ch.identity.link_count;
    attr.blob_cid = ch.identity.target_digest;
    out.push_back({ch.name, attr});
  }
  return PR<std::vector<WorkspaceDirEntryV22>>::success(std::move(out));
}

PR<WorkspaceOpenHandleV22> RepositoryWorkspaceV2::open_readonly(
    std::uint32_t slot_id, std::string_view relative_path, bool unprotected_historical, std::uint64_t seq) {
  auto attr_res = lookup(slot_id, relative_path);
  if (!attr_res) return PR<WorkspaceOpenHandleV22>::failure(attr_res.error());
  const auto& attr = attr_res.value();

  std::unique_lock lk(mu_);
  std::uint64_t pin_id = 0;
  if (unprotected_historical) {
    // Acquire durable pin BEFORE exposing unprotected historical/unlink-sensitive handle!
    pin_id = next_pin_id_++;
    KvBytes pkey;
    namespace_core::kv_codec::append_u8(pkey, 0x65U);
    namespace_core::kv_codec::append_be64(pkey, pin_id);
    KvBytes pval;
    namespace_core::kv_codec::append_le64(pval, attr.exposed_ino);
    namespace_core::kv_codec::append_le64(pval, seq);
    namespace_core::KvWriteBatch batch;
    batch.put(CfId::cf_open_pins, pkey, pval);
    if (auto wst = cfg_.w6_sm->kv_engine()->write_batch(batch, false); !wst) {
      return PR<WorkspaceOpenHandleV22>::failure(wst.error());
    }
    raft_writes_.fetch_add(1, std::memory_order_acq_rel);
    kv_writes_.fetch_add(1, std::memory_order_acq_rel);
  }
  const std::uint64_t hid = next_handle_id_++;
  open_handles_.emplace(hid, OpenHandleState{slot_id, attr.exposed_ino, pin_id, unprotected_historical});
  return PR<WorkspaceOpenHandleV22>::success({hid, attr.exposed_ino, attr.exposed_generation, pin_id, unprotected_historical});
}

PS RepositoryWorkspaceV2::close_handle(std::uint64_t handle_id) {
  std::unique_lock lk(mu_);
  auto it = open_handles_.find(handle_id);
  if (it == open_handles_.end()) return fail_st(PE::not_found, ENOENT, "handle not found");
  const auto st = it->second;
  open_handles_.erase(it);
  if (st.has_durable_pin) {
    KvBytes pkey;
    namespace_core::kv_codec::append_u8(pkey, 0x65U);
    namespace_core::kv_codec::append_be64(pkey, st.pin_id);
    namespace_core::KvWriteBatch batch;
    batch.del(CfId::cf_open_pins, pkey);
    if (auto wst = cfg_.w6_sm->kv_engine()->write_batch(batch, false); !wst) return wst;
    kv_writes_.fetch_add(1, std::memory_order_acq_rel);
  }
  return PS::success();
}

PR<format::Bytes> RepositoryWorkspaceV2::read_file_data(std::uint32_t slot_id, std::string_view relative_path) const {
  auto attr_res = lookup(slot_id, relative_path);
  if (!attr_res) return PR<format::Bytes>::failure(attr_res.error());
  const auto& attr = attr_res.value();
  std::shared_lock lk(mu_);
  if (attr.copied_up) {
    if (auto it = copied_up_payloads_.find(attr.backing_ino); it != copied_up_payloads_.end()) {
      return PR<format::Bytes>::success(it->second);
    }
    return PR<format::Bytes>::success(format::Bytes{});
  }
  if (auto it = blob_storage_.find(attr.blob_cid); it != blob_storage_.end()) {
    return PR<format::Bytes>::success(it->second.payload);
  }
  return fail_res<format::Bytes>(PE::not_found, ENOENT, "blob payload not registered");
}

PR<WorkspaceEntryAttrV22> RepositoryWorkspaceV2::copy_up_on_write(
    std::uint32_t slot_id, std::string_view relative_path, std::span<const format::Byte> new_payload,
    std::uint64_t seq) {
  std::unique_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc_res) return PR<WorkspaceEntryAttrV22>::failure(desc_res.error());
  const auto& desc = desc_res.value();
  if (desc.state != OverlayState::active) {
    return fail_res<WorkspaceEntryAttrV22>(PE::stale_epoch, ESTALE, "workspace slot not active");
  }

  const std::string resolved_path = apply_redirects_locked(slot_id, relative_path);
  const NativeHardlinkAliasSidecarV21* sc = nullptr;
  if (auto it = slot_aux_.find(slot_id); it != slot_aux_.end() && it->second.hardlink_sidecar.has_value()) {
    sc = &(*it->second.hardlink_sidecar);
  }
  auto id_res = resolve_hfdt_lower_identity_v21(desc.identity_index_root, resolved_path, make_hfdt_lookup_locked(), sc);
  if (!id_res) return PR<WorkspaceEntryAttrV22>::failure(id_res.error());
  const auto& id = id_res.value();
  if (id.is_root_dir || id.entry_kind == format::w6::HfdtEntryKind::dir) {
    return fail_res<WorkspaceEntryAttrV22>(PE::invalid_argument, EISDIR, "cannot copy-up write directory");
  }

  auto ino_res = platform::cluster::encode_overlay_exposed_inode(slot_id, id.lower_identity);
  if (!ino_res) return fail_res<WorkspaceEntryAttrV22>(PE::no_space, EOVERFLOW, ino_res.error().message);
  const InodeId exposed_ino = ino_res.value();
  const KvBytes ckey = OverlayDirManager::copy_up_key(slot_id, desc.slot_generation, id.lower_identity);

  namespace_core::KvWriteBatch batch;
  OverlayCopyUpEntry cu{};
  auto existing = kv->get(CfId::cf_overlays, ckey);
  if (!existing) return PR<WorkspaceEntryAttrV22>::failure(existing.error());
  if (existing.value().has_value()) {
    auto dec = OverlayDirManager::decode_copy_up(*existing.value());
    if (!dec) return PR<WorkspaceEntryAttrV22>::failure(dec.error());
    cu = dec.value();
    cu.backing_gen += 1ULL;
  } else {
    // First mutation: allocate canonical 00:... backing_ino while preserving EXACT exposed_ino & exposed_generation!
    auto bino = alloc_canonical_backing_ino_locked(batch);
    if (!bino) return PR<WorkspaceEntryAttrV22>::failure(bino.error());
    auto eff_gen = compute_effective_exposed_gen_locked(exposed_ino, desc.slot_generation);
    if (!eff_gen) return PR<WorkspaceEntryAttrV22>::failure(eff_gen.error());

    cu.exposed_ino = exposed_ino;
    cu.exposed_gen = eff_gen.value();
    cu.backing_ino = bino.value();
    cu.backing_gen = 1ULL;
    cu.state = namespace_core::OverlayCopyState::copied_up;

    // Persist cross-incarnation exposed_generation per exposed_ino in cf_inodes!
    KvBytes gen_bytes;
    namespace_core::kv_codec::append_le64(gen_bytes, cu.exposed_gen);
    batch.put(CfId::cf_inodes, OverlayDirManager::exposed_gen_key(exposed_ino), gen_bytes);

    KvBytes br_bytes;
    namespace_core::kv_codec::append_le64(br_bytes, exposed_ino);
    namespace_core::kv_codec::append_le64(br_bytes, seq);
    batch.put(CfId::cf_overlays, OverlayDirManager::backref_key(cu.backing_ino), br_bytes);
  }

  batch.put(CfId::cf_overlays, ckey, OverlayDirManager::encode_copy_up(cu));
  batch.put(CfId::cf_overlays, w6_copyup_payload_key(cu.backing_ino), to_kv(new_payload));
  if (auto wst = kv->write_batch(batch, false); !wst) return PR<WorkspaceEntryAttrV22>::failure(wst.error());
  raft_writes_.fetch_add(1, std::memory_order_acq_rel);
  kv_writes_.fetch_add(1, std::memory_order_acq_rel);

  copied_up_payloads_[cu.backing_ino].assign(new_payload.begin(), new_payload.end());

  WorkspaceEntryAttrV22 attr{};
  attr.exposed_ino = cu.exposed_ino;
  attr.exposed_generation = cu.exposed_gen;
  attr.backing_ino = cu.backing_ino;
  attr.backing_gen = cu.backing_gen;
  attr.resolver_kind = desc.resolver_kind;
  attr.entry_kind = id.entry_kind;
  attr.mode = mode_for_hfdt_entry(id.entry_kind, id.executable, false);
  attr.nlink = id.link_count;
  attr.size_bytes = new_payload.size();
  attr.blob_cid = id.target_digest;
  attr.copied_up = true;
  return PR<WorkspaceEntryAttrV22>::success(std::move(attr));
}

PS RepositoryWorkspaceV2::rename_lower_dir(
    std::uint32_t slot_id, std::string_view old_dir_path, std::string_view new_dir_path,
    std::uint8_t current_depth, std::size_t sparse_delta_bytes, std::uint64_t seq) {
  if (current_depth > namespace_core::kOverlayMaxRedirectDepth ||
      (current_depth == namespace_core::kOverlayMaxRedirectDepth &&
       sparse_delta_bytes > namespace_core::kOverlayCollapseMaxBytes)) {
    return fail_st(PE::invalid_argument, ELOOP, "overlay redirect depth==16 collapse exceeded 512 KiB");
  }
  const std::string old_norm = normalize_rel_path(old_dir_path);
  const std::string new_norm = normalize_rel_path(new_dir_path);
  if (old_norm.empty() || new_norm.empty() || old_norm == new_norm) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid lower-dir rename paths");
  }
  // Reject renaming directory into its own descendant (EINVAL).
  if (new_norm.size() > old_norm.size() && new_norm.starts_with(old_norm) && new_norm[old_norm.size()] == '/') {
    return fail_st(PE::invalid_argument, EINVAL, "cannot rename directory into descendant");
  }
  std::unique_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc_res) return PS::failure(desc_res.error());
  if (desc_res.value().state != OverlayState::active) return fail_st(PE::stale_epoch, ESTALE, "slot not active");

  // Resolve underlying original path in case old_norm was already redirected.
  const std::string target_lower = apply_redirects_locked(slot_id, old_norm);
  namespace_core::KvWriteBatch batch;
  KvBytes rval;
  namespace_core::kv_codec::append_le64(rval, seq);
  namespace_core::kv_codec::append_str(rval, target_lower);
  batch.put(CfId::cf_overlays, w6_redirect_key(slot_id, desc_res.value().slot_generation, new_norm), rval);
  if (auto wst = kv->write_batch(batch, false); !wst) return wst;
  raft_writes_.fetch_add(1, std::memory_order_acq_rel);
  kv_writes_.fetch_add(1, std::memory_order_acq_rel);

  slot_aux_[slot_id].dir_redirects[new_norm] = target_lower;
  return PS::success();
}

PS RepositoryWorkspaceV2::retire_workspace(std::uint32_t slot_id, std::uint64_t grace_seq) {
  std::unique_lock lk(mu_);
  for (const auto& [hid, h] : open_handles_) {
    (void)hid;
    if (h.slot_id == slot_id) {
      return fail_st(PE::conflict, EBUSY, "cannot retire workspace with open handles/pins");
    }
  }
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!desc_res) return PS::failure(desc_res.error());
  auto desc = desc_res.value();
  if (desc.state == OverlayState::retired) return fail_st(PE::conflict, EINVAL, "already retired");

  desc.state = OverlayState::retired;
  desc.retire_grace_seq = grace_seq;

  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_overlays, OverlayDirManager::descriptor_key(slot_id), OverlayDirManager::encode_descriptor(desc));
  if (auto it = slot_aux_.find(slot_id); it != slot_aux_.end()) {
    batch.del(CfId::cf_version_refs, namespace_core::w6::w6_workspace_uuid_key(it->second.repository_id, it->second.workspace_uuid));
    batch.del(CfId::cf_version_refs, namespace_core::w6::w6_workspace_slot_key(slot_id));
  }
  if (auto wst = kv->write_batch(batch, false); !wst) return wst;
  raft_writes_.fetch_add(1, std::memory_order_acq_rel);
  kv_writes_.fetch_add(1, std::memory_order_acq_rel);
  return PS::success();
}

PR<WorkspaceCreateResultV22> RepositoryWorkspaceV2::reuse_slot_for_workspace(
    std::uint32_t slot_id, const WorkspaceCreateRequestV22& req, std::uint64_t current_seq) {
  std::unique_lock lk(mu_);
  for (const auto& [hid, h] : open_handles_) {
    (void)hid;
    if (h.slot_id == slot_id) {
      return fail_res<WorkspaceCreateResultV22>(PE::conflict, EBUSY, "cannot reuse slot with active open handles");
    }
  }
  auto kv = cfg_.w6_sm->kv_engine();
  auto prev_res = overlay_mgr_.get_descriptor(*kv, slot_id);
  if (!prev_res) return PR<WorkspaceCreateResultV22>::failure(prev_res.error());
  const auto& prev = prev_res.value();
  if (prev.state != OverlayState::retired) {
    return fail_res<WorkspaceCreateResultV22>(PE::conflict, EBUSY, "slot must be retired before reuse");
  }
  if (current_seq < prev.retire_grace_seq) {
    return fail_res<WorkspaceCreateResultV22>(PE::conflict, EAGAIN, "slot GC grace not expired");
  }

  auto dag_rep = validate_hfdt_dag_cardinality_pre_publication(
      req.base_tree_id, make_hfdt_lookup_locked(),
      req.hardlink_sidecar.has_value() ? &(*req.hardlink_sidecar) : nullptr);
  if (!dag_rep) return PR<WorkspaceCreateResultV22>::failure(dag_rep.error());

  // Cross-incarnation strictly monotonic non-zero exposed_generation advancement (V22-GRILL-R2-36):
  // Scan ALL persisted exposed_generation entries belonging to `slot_id` and bump them strictly
  // via MonotonicExposureGen::next (failing closed with EOVERFLOW at UINT64_MAX!).
  auto next_slot_gen_res = platform::cluster::MonotonicExposureGen::next(prev.slot_generation);
  if (!next_slot_gen_res) {
    return fail_res<WorkspaceCreateResultV22>(PE::no_space, EOVERFLOW, next_slot_gen_res.error().message);
  }
  std::uint64_t new_slot_gen = next_slot_gen_res.value();

  namespace_core::KvWriteBatch batch;
  const KvBytes sample_eg = OverlayDirManager::exposed_gen_key(0);
  if (!sample_eg.empty()) {
    const KvBytes eg_pfx{sample_eg[0]};
    bool overflow_hit = false;
    auto st = kv->scan_prefix(CfId::cf_inodes, eg_pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
      if (k.size() != 9U || v.size() != 8U) return true;
      std::size_t off = 1U;
      std::uint64_t ino = 0;
      if (!namespace_core::kv_codec::read_be64(k, off, ino)) return true;
      auto parts = platform::cluster::decode_overlay_exposed_inode(ino);
      if (!parts || parts.value().slot != slot_id) return true;
      std::size_t voff = 0;
      std::uint64_t old_gen = 0;
      if (!namespace_core::kv_codec::read_le64(v, voff, old_gen)) return true;
      auto adv = platform::cluster::MonotonicExposureGen::next(old_gen);
      if (!adv) {
        overflow_hit = true;
        return false;
      }
      const std::uint64_t bumped = std::max(adv.value(), new_slot_gen);
      new_slot_gen = std::max(new_slot_gen, bumped);
      KvBytes nv;
      namespace_core::kv_codec::append_le64(nv, bumped);
      batch.put(CfId::cf_inodes, KvBytes(k.begin(), k.end()), nv);
      return true;
    });
    if (!st) return PR<WorkspaceCreateResultV22>::failure(st.error());
    if (overflow_hit) {
      return fail_res<WorkspaceCreateResultV22>(PE::no_space, EOVERFLOW, "exposed_generation reached UINT64_MAX");
    }
  }

  auto root_ino_res = platform::cluster::encode_overlay_exposed_inode(slot_id, 0ULL);
  if (!root_ino_res) return fail_res<WorkspaceCreateResultV22>(PE::invalid_argument, EINVAL, root_ino_res.error().message);

  OverlayDescriptorV21 desc{};
  desc.slot_id = slot_id;
  desc.slot_generation = new_slot_gen;
  desc.state = OverlayState::active;
  desc.overlay_root_ino = root_ino_res.value();
  desc.base_snapshot_id = req.base_snapshot_id;
  desc.base_snapshot_seq = req.base_snapshot_seq;
  desc.resolver_kind = OverlayResolverKind::hfdt_rank;
  desc.resolver_version = 1U;
  desc.lower_identity_count = dag_rep.value().total_occurrences;
  desc.identity_index_root = req.base_tree_id;
  desc.upper_backing_root_ino = 0ULL;
  desc.created_seq = current_seq;
  desc.retire_grace_seq = 0ULL;

  const format::Bytes cmd_body = encode_create_cmd_v22(req, desc);
  if (cmd_body.size() > kMaxWorkspaceCreateCmdBytes) {
    return fail_res<WorkspaceCreateResultV22>(PE::invalid_argument, E2BIG, "workspace reuse cmd > 512 B");
  }

  namespace_core::w6::W6WorkspacePinRecordV22 pin{};
  pin.repository_id = req.repository_id;
  pin.workspace_uuid = req.workspace_uuid;
  pin.overlay_slot_id = slot_id;
  pin.slot_generation = desc.slot_generation;
  pin.base_commit_id = req.base_commit_id;
  pin.base_tree_id = req.base_tree_id;
  pin.pinned_seq = current_seq;
  pin.active = true;

  batch.put(CfId::cf_overlays, OverlayDirManager::descriptor_key(slot_id), OverlayDirManager::encode_descriptor(desc));
  format::Writer mw(64);
  mw.fixed(req.repository_id);
  mw.fixed(req.workspace_uuid);
  mw.fixed(req.base_commit_id);
  batch.put(CfId::cf_overlays, w6_ws_meta_key(slot_id), to_kv(mw.bytes()));
  if (req.hardlink_sidecar.has_value()) {
    auto enc_sc = encode_hardlink_sidecar_v21(*req.hardlink_sidecar);
    if (!enc_sc) return PR<WorkspaceCreateResultV22>::failure(enc_sc.error());
    batch.put(CfId::cf_overlays, w6_ws_sidecar_key(slot_id), to_kv(enc_sc.value()));
  } else {
    batch.del(CfId::cf_overlays, w6_ws_sidecar_key(slot_id));
  }
  const KvBytes pin_bytes = namespace_core::w6::encode_w6_workspace_pin(pin);
  batch.put(CfId::cf_version_refs, namespace_core::w6::w6_workspace_uuid_key(req.repository_id, req.workspace_uuid), pin_bytes);
  batch.put(CfId::cf_version_refs, namespace_core::w6::w6_workspace_slot_key(slot_id), pin_bytes);

  if (auto wst = kv->write_batch(batch, false); !wst) return PR<WorkspaceCreateResultV22>::failure(wst.error());
  raft_writes_.fetch_add(1, std::memory_order_acq_rel);
  kv_writes_.fetch_add(1, std::memory_order_acq_rel);

  SlotAuxState aux{};
  aux.repository_id = req.repository_id;
  aux.workspace_uuid = req.workspace_uuid;
  aux.base_commit_id = req.base_commit_id;
  aux.hardlink_sidecar = req.hardlink_sidecar;
  slot_aux_[slot_id] = std::move(aux);

  return PR<WorkspaceCreateResultV22>::success({desc, pin, cmd_body, dag_rep.value().total_occurrences});
}

PS RepositoryWorkspaceV2::seed_exposed_generation_for_test(InodeId exposed_ino, std::uint64_t generation) {
  if (!platform::cluster::is_overlay_exposed_inode(exposed_ino) || generation == 0ULL) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid exposed_ino or zero generation");
  }
  std::unique_lock lk(mu_);
  namespace_core::KvWriteBatch batch;
  KvBytes gv;
  namespace_core::kv_codec::append_le64(gv, generation);
  batch.put(CfId::cf_inodes, OverlayDirManager::exposed_gen_key(exposed_ino), gv);
  return cfg_.w6_sm->kv_engine()->write_batch(batch, false);
}

PR<platform::cluster::EncodedHandle> RepositoryWorkspaceV2::mint_scoped_handle(
    InodeId exposed_ino, std::string_view relative_path) const {
  if (cfg_.handle_key_ring == nullptr) {
    return fail_res<platform::cluster::EncodedHandle>(PE::invalid_argument, EINVAL, "handle_key_ring not configured");
  }
  auto attr = getattr(exposed_ino, relative_path);
  if (!attr) return PR<platform::cluster::EncodedHandle>::failure(attr.error());
  const auto scope_id = cfg_.w6_sm->w6_super_state().authority_scope_id;
  auto h = cfg_.handle_key_ring->mint(
      attr.value().exposed_ino, attr.value().exposed_generation,
      platform::cluster::HandleDomain::scoped_file_handle_v22, scope_id);
  if (!h) return fail_res<platform::cluster::EncodedHandle>(PE::internal_error, EIO, h.error().message);
  return PR<platform::cluster::EncodedHandle>::success(h.value());
}

PR<platform::cluster::FileHandleClaims> RepositoryWorkspaceV2::verify_scoped_handle(
    const platform::cluster::EncodedHandle& handle) const {
  if (cfg_.handle_key_ring == nullptr) {
    return fail_res<platform::cluster::FileHandleClaims>(PE::invalid_argument, EINVAL, "handle_key_ring not configured");
  }
  const auto scope_id = cfg_.w6_sm->w6_super_state().authority_scope_id;
  auto vr = cfg_.handle_key_ring->verify(handle, platform::cluster::HandleDomain::scoped_file_handle_v22, scope_id);
  if (!vr) return fail_res<platform::cluster::FileHandleClaims>(PE::unauthenticated, EACCES, vr.error().message);
  const auto& claims = vr.value();
  auto parts = platform::cluster::decode_overlay_exposed_inode(claims.exposed_ino);
  if (!parts) return fail_res<platform::cluster::FileHandleClaims>(PE::invalid_argument, EINVAL, parts.error().message);

  std::shared_lock lk(mu_);
  auto kv = cfg_.w6_sm->kv_engine();
  auto desc = overlay_mgr_.get_descriptor(*kv, parts.value().slot);
  if (!desc) return PR<platform::cluster::FileHandleClaims>::failure(desc.error());
  if (desc.value().state != OverlayState::active) {
    return fail_res<platform::cluster::FileHandleClaims>(PE::stale_epoch, ESTALE, "handle references retired slot");
  }
  auto eff_gen = compute_effective_exposed_gen_locked(claims.exposed_ino, desc.value().slot_generation);
  if (!eff_gen) return PR<platform::cluster::FileHandleClaims>::failure(eff_gen.error());
  if (claims.exposed_generation != eff_gen.value()) {
    return fail_res<platform::cluster::FileHandleClaims>(
        PE::stale_epoch, ESTALE, "stale handle: exposed_generation does not match current incarnation");
  }
  return PR<platform::cluster::FileHandleClaims>::success(claims);
}

PR<OverlayDescriptorV21> RepositoryWorkspaceV2::get_descriptor(std::uint32_t slot_id) const {
  std::shared_lock lk(mu_);
  return overlay_mgr_.get_descriptor(*cfg_.w6_sm->kv_engine(), slot_id);
}

}  // namespace harnessfs::versioning::w6
