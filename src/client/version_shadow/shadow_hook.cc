#include <harnessfs/versioning/shadow_hook.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <limits>
#include <set>
#include <sys/stat.h>
#include <utility>

namespace harnessfs::versioning {
namespace {

using namespace_core::CfId;
using namespace_core::InodeKindV2;
using namespace_core::InodeRecordV2;
using namespace_core::KvBytes;
using namespace_core::KvReader;
using namespace_core::UnifiedMetadataStateMachine;
using namespace namespace_core::kv_codec;
using platform::cluster::AccessMask;
using platform::cluster::Byte;
using platform::cluster::CallerIdentity;
using platform::cluster::ClusterErrc;
using platform::cluster::CopyFileRangeRequest;
using platform::cluster::InodeAuthMetadata;
using platform::cluster::InodeId;
using platform::cluster::kVirtualInodeBit;
using platform::cluster::ShadowDirEntry;
using platform::cluster::ShadowInodeAttr;
using platform::cluster::ShadowOpenResult;
template <typename T>
using CResult = platform::cluster::Result<T>;
using CStatus = platform::cluster::Status;
using platform::ports::Digest256;

constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint64_t kVirtualPayloadMask = kVirtualInodeBit - 1ULL;
constexpr std::size_t kMaxLeafFanout = 64;
constexpr std::uint16_t kOpCommitVersion = 10;
constexpr std::uint16_t kOpCowForkFile = 18;
constexpr std::uint16_t kOpOpenVersionPin = 26;
constexpr std::uint16_t kOpReleaseVersionPin = 27;

std::uint64_t now_unix_ns() noexcept {
  const auto d = std::chrono::system_clock::now().time_since_epoch();
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(d).count();
  return ns > 0 ? static_cast<std::uint64_t>(ns) : 1ULL;
}

Digest256 hash_virtual_key(const VirtualNodeKey& k) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-VNODE-KEY-v2\0");
  const std::array<std::uint8_t, 1> kind_b{static_cast<std::uint8_t>(k.kind)};
  h.update(kind_b);
  h.update_le64(k.anchor_dir_ino);
  h.update_le64(k.target_ino);
  h.update_le64(k.snapshot_id);
  h.update_le64(k.unlink_seq);
  h.update(k.version_id);
  h.update_le32(static_cast<std::uint32_t>(k.primary_name.size()));
  h.update(k.primary_name);
  h.update_le32(static_cast<std::uint32_t>(k.secondary_name.size()));
  h.update(k.secondary_name);
  return h.finalize();
}

std::uint64_t digest_prefix_u64(const Digest256& d) noexcept {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(d[static_cast<std::size_t>(i)]) << (i * 8);
  return v;
}

struct VirtualKeyHasher {
  std::size_t operator()(const VirtualNodeKey& k) const noexcept {
    return static_cast<std::size_t>(digest_prefix_u64(hash_virtual_key(k)));
  }
};

std::string hex_digest(const Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(64, '0');
  for (std::size_t i = 0; i < 32; ++i) {
    out[2 * i] = kHex[(d[i] >> 4U) & 0x0FU];
    out[2 * i + 1] = kHex[d[i] & 0x0FU];
  }
  return out;
}

bool parse_hex_digest(std::string_view s, Digest256& out) noexcept {
  if (s.size() != 64) return false;
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (std::size_t i = 0; i < 32; ++i) {
    const int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool parse_gen_selector(std::string_view s, std::uint64_t& gen_out) noexcept {
  if (s.starts_with("@v")) s.remove_prefix(2);
  else if (s.starts_with("v")) s.remove_prefix(1);
  else return false;
  if (s.empty()) return false;
  std::uint64_t val = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    const std::uint64_t d = static_cast<std::uint64_t>(c - '0');
    if (val > (kMaxU64 - d) / 10ULL) return false;
    val = val * 10ULL + d;
  }
  if (val == 0) return false;
  gen_out = val;
  return true;
}

ClusterErrc map_port_err(const platform::ports::PortError& err) noexcept {
  switch (err.sys_errno) {
    case ENOENT: return ClusterErrc::not_found;
    case ESTALE: return ClusterErrc::stale_handle;
    case EEXIST: return ClusterErrc::already_exists;
    case ENOTDIR: return ClusterErrc::not_a_directory;
    case EISDIR: return ClusterErrc::is_a_directory;
    case EACCES: return ClusterErrc::access_denied;
    case EPERM: return ClusterErrc::permission_denied;
    case EROFS: return ClusterErrc::read_only_fs;
    case ENOSPC:
    case EDQUOT: return ClusterErrc::no_space;
    case EOVERFLOW: return ClusterErrc::overflow;
    case EBUSY:
    case EAGAIN: return ClusterErrc::busy;
    case EINVAL: return ClusterErrc::invalid_argument;
    default: break;
  }
  switch (err.code) {
    case platform::ports::PortErrc::not_found: return ClusterErrc::not_found;
    case platform::ports::PortErrc::already_exists: return ClusterErrc::already_exists;
    case platform::ports::PortErrc::invalid_argument: return ClusterErrc::invalid_argument;
    case platform::ports::PortErrc::permission_denied: return ClusterErrc::permission_denied;
    case platform::ports::PortErrc::stale_epoch: return ClusterErrc::stale_handle;
    case platform::ports::PortErrc::no_space:
    case platform::ports::PortErrc::repair_reserve_protected: return ClusterErrc::no_space;
    case platform::ports::PortErrc::conflict: return ClusterErrc::conflict;
    default: return ClusterErrc::io_error;
  }
}

std::uint32_t ro_dir_mode(std::uint32_t base_perm = 0555U) noexcept {
  return static_cast<std::uint32_t>(S_IFDIR) | ((base_perm & 0777U) & ~0222U);
}
std::uint32_t ro_reg_mode(std::uint32_t base_perm = 0444U) noexcept {
  const std::uint32_t stripped = (base_perm & 0777U) & ~0222U;
  return static_cast<std::uint32_t>(S_IFREG) | (stripped != 0 ? stripped : 0444U);
}

struct VirtualNodePayload {
  VirtualNodeKey key{};
  InodeId virtual_ino{};
  std::uint64_t generation{1};
  std::uint64_t snapshot_seq{};
  Digest256 manifest_root{};
  std::uint64_t size_bytes{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::int64_t mtime_ns{};
  std::size_t open_handle_count{0};

  [[nodiscard]] bool is_dir() const noexcept { return S_ISDIR(mode); }
  [[nodiscard]] ShadowInodeAttr to_attr() const noexcept {
    return ShadowInodeAttr{
        virtual_ino, generation, is_dir() ? 0ULL : size_bytes, mode, uid, gid,
        is_dir() ? 2U : 1U, mtime_ns, mtime_ns, mtime_ns};
  }
};

struct ActiveShadowHandle {
  std::uint64_t handle_id{};
  InodeId virtual_ino{};
  std::uint64_t virtual_gen{};
  std::uint64_t pin_id{};
  bool is_version_pin{true};
  InodeId target_ino{};
  Digest256 version_id{};
  Digest256 manifest_root{};
  std::uint64_t logical_size{};
};

}  // namespace

struct MountVersionShadowHook::Impl {
  explicit Impl(VersionShadowHookConfig cfg)
      : config(std::move(cfg)),
        capacity(std::max<std::size_t>(4, config.max_virtual_nodes)) {
    if (platform::cluster::is_all_zero(config.session_id)) {
      config.session_id[0] = 0x56;
      config.session_id[15] = 0x06;
    }
    if (platform::cluster::is_all_zero(config.authority_scope.cluster_uuid) &&
        config.state_machine != nullptr) {
      config.authority_scope.cluster_uuid = config.state_machine->super_state().cluster_uuid;
    }
    if (platform::cluster::is_all_zero(config.authority_scope.cluster_uuid)) {
      config.authority_scope.cluster_uuid[0] = 1U;
    }
    static std::atomic<std::uint64_t> g_hook_instance{1};
    platform::crypto::Blake3Hasher ch;
    ch.update("HFS-SHADOW-HOOK-CLIENT\0");
    ch.update(config.session_id);
    ch.update_le64(g_hook_instance.fetch_add(1, std::memory_order_relaxed));
    const auto cd = ch.finalize();
    std::copy_n(cd.begin(), hook_client_uuid.size(), hook_client_uuid.begin());
  }

  VersionShadowHookConfig config;
  platform::ports::Uuid hook_client_uuid{};
  std::size_t capacity;
  mutable std::mutex mu;

  // Bounded per-mount in-memory virtual-node table (LRU eviction of unpinned
  // entries, deterministic BLAKE3 bit-63 probing collision resolution, and
  // strictly monotonic generation fencing).
  std::list<InodeId> lru;
  struct TableSlot {
    VirtualNodePayload node{};
    std::list<InodeId>::iterator lru_it{};
  };
  std::unordered_map<InodeId, TableSlot> by_ino;
  std::unordered_map<VirtualNodeKey, InodeId, VirtualKeyHasher> by_key;
  std::uint64_t next_generation{1};
  std::uint64_t total_evictions{0};
  std::uint64_t collision_probes{0};

  std::unordered_map<std::uint64_t, ActiveShadowHandle> open_handles;
  std::uint64_t next_handle_id{1};
  std::uint64_t next_client_req_seq{1};
  std::uint64_t next_receipt_seal_seq{1};
  RangeCloneStats clone_stats{};

  [[nodiscard]] const KvReader* kv_reader() const noexcept {
    return (config.state_machine && config.state_machine->kv_engine())
               ? config.state_machine->kv_engine().get() : nullptr;
  }

  CStatus check_posix(const CallerIdentity& caller, InodeId ino, bool dir,
                      std::uint32_t mode, std::uint32_t uid, std::uint32_t gid,
                      AccessMask mask) const noexcept {
    if (config.auth_enforcer == nullptr) return CStatus::success();
    InodeAuthMetadata meta{
        ino, dir ? platform::cluster::InodeKind::directory : platform::cluster::InodeKind::regular,
        mode & platform::cluster::kModePermMask, uid, gid, {}};
    return config.auth_enforcer->check_access(caller, meta, mask);
  }

  CResult<ShadowInodeAttr> upsert_virtual_locked(VirtualNodePayload proto) {
    if (const auto kit = by_key.find(proto.key); kit != by_key.end()) {
      auto& slot = by_ino.at(kit->second);
      lru.splice(lru.begin(), lru, slot.lru_it);
      slot.node.manifest_root = proto.manifest_root;
      slot.node.size_bytes = proto.size_bytes;
      slot.node.mode = proto.mode;
      slot.node.uid = proto.uid;
      slot.node.gid = proto.gid;
      slot.node.mtime_ns = proto.mtime_ns;
      slot.node.snapshot_seq = proto.snapshot_seq;
      return CResult<ShadowInodeAttr>::success(slot.node.to_attr());
    }

    if (by_ino.size() >= capacity) {
      auto evict_it = lru.end();
      for (auto rit = lru.rbegin(); rit != lru.rend(); ++rit) {
        if (by_ino.at(*rit).node.open_handle_count == 0) {
          evict_it = std::prev(rit.base());
          break;
        }
      }
      if (evict_it == lru.end()) {
        return CResult<ShadowInodeAttr>::failure(
            ClusterErrc::no_space, "virtual shadow table full with pinned handles");
      }
      const InodeId victim_ino = *evict_it;
      const auto vit = by_ino.find(victim_ino);
      by_key.erase(vit->second.node.key);
      lru.erase(evict_it);
      by_ino.erase(vit);
      ++total_evictions;
    }

    const std::uint64_t eff_mask =
        (config.virtual_inode_payload_mask & kVirtualPayloadMask) != 0ULL
            ? (config.virtual_inode_payload_mask & kVirtualPayloadMask)
            : kVirtualPayloadMask;
    const std::uint64_t seed = digest_prefix_u64(hash_virtual_key(proto.key));
    std::uint64_t low = seed & eff_mask;
    if (low == 0) low = 1ULL;
    const std::uint64_t start_low = low;
    InodeId cand = kVirtualInodeBit | low;
    while (by_ino.contains(cand)) {
      ++collision_probes;
      low = (low + 1ULL) & eff_mask;
      if (low == 0) low = 1ULL;
      if (low == start_low) {
        return CResult<ShadowInodeAttr>::failure(
            ClusterErrc::no_space, "virtual inode payload space exhausted");
      }
      cand = kVirtualInodeBit | low;
    }

    proto.virtual_ino = cand;
    proto.generation = next_generation++;
    lru.push_front(cand);
    by_ino.emplace(cand, TableSlot{proto, lru.begin()});
    by_key.emplace(proto.key, cand);
    return CResult<ShadowInodeAttr>::success(proto.to_attr());
  }

  struct AnchorDirInfo {
    InodeId dir_ino{};
    std::uint32_t mode{0755};
    std::uint32_t uid{0};
    std::uint32_t gid{0};
    std::int64_t mtime_ns{0};
  };

  CResult<AnchorDirInfo> resolve_real_dir(const CallerIdentity& caller,
                                          InodeId dir_ino, AccessMask mask) const {
    if (config.state_machine == nullptr)
      return CResult<AnchorDirInfo>::failure(ClusterErrc::unavailable, "no metadata state machine");
    AnchorDirInfo info{};
    info.dir_ino = dir_ino;
    if (is_canonical(dir_ino)) {
      auto rec = config.state_machine->read_inode(dir_ino);
      if (!rec) return CResult<AnchorDirInfo>::failure(map_port_err(rec.error()), rec.error().message);
      if (rec.value().kind != InodeKindV2::directory)
        return CResult<AnchorDirInfo>::failure(ClusterErrc::not_a_directory, "not a directory");
      info.mode = rec.value().mode; info.uid = rec.value().uid;
      info.gid = rec.value().gid; info.mtime_ns = rec.value().mtime_ns;
    } else if (is_overlay_exposed(dir_ino)) {
      auto view = config.state_machine->getattr(dir_ino);
      if (!view) return CResult<AnchorDirInfo>::failure(map_port_err(view.error()), view.error().message);
      if (!S_ISDIR(view.value().mode))
        return CResult<AnchorDirInfo>::failure(ClusterErrc::not_a_directory, "overlay inode not directory");
      info.mode = view.value().mode & 07777U;
      info.uid = view.value().uid; info.gid = view.value().gid;
    } else {
      return CResult<AnchorDirInfo>::failure(ClusterErrc::invalid_argument, "invalid anchor inode");
    }
    if (auto st = check_posix(caller, dir_ino, true, info.mode, info.uid, info.gid, mask); !st)
      return CResult<AnchorDirInfo>::failure(st.error());
    return CResult<AnchorDirInfo>::success(info);
  }

  CResult<InodeRecordV2> resolve_dir_regular_child(InodeId anchor_dir_ino,
                                                   std::string_view file_name) const {
    if (file_name.empty() || file_name == "." || file_name == ".." ||
        file_name == platform::cluster::kShadowDirectoryName ||
        file_name.find('/') != std::string_view::npos) {
      return CResult<InodeRecordV2>::failure(ClusterErrc::not_found, "invalid file name");
    }
    auto child_id = config.state_machine->lookup(anchor_dir_ino, file_name);
    if (!child_id)
      return CResult<InodeRecordV2>::failure(map_port_err(child_id.error()), child_id.error().message);
    InodeId target = child_id.value();
    if (is_overlay_exposed(target)) {
      auto parts = platform::cluster::decode_overlay_exposed_inode(target);
      if (!parts) return CResult<InodeRecordV2>::failure(parts.error());
      target = parts.value().lower_identity;
    }
    auto rec = config.state_machine->read_inode(target);
    if (!rec) return CResult<InodeRecordV2>::failure(map_port_err(rec.error()), rec.error().message);
    if (rec.value().kind != InodeKindV2::regular)
      return CResult<InodeRecordV2>::failure(ClusterErrc::not_found, "target is not a regular file");
    return CResult<InodeRecordV2>::success(std::move(rec).value());
  }

  VirtualNodePayload make_version_file_node(
      InodeId anchor_dir, std::string_view file_name, std::string_view selector,
      const InodeRecordV2& fallback_ino, const format::VersionRecordV2* vr,
      const Digest256& vid) const {
    VirtualNodePayload p{};
    p.key = {VirtualNodeKind::version_file, anchor_dir, fallback_ino.ino, 0, 0,
             vid, std::string(file_name), std::string(selector)};
    p.manifest_root = vr ? vr->manifest_root : fallback_ino.manifest_root;
    p.size_bytes = vr ? vr->logical_bytes : fallback_ino.size_bytes;
    p.mode = ro_reg_mode(vr ? vr->mode : fallback_ino.mode);
    p.uid = vr ? vr->uid : fallback_ino.uid;
    p.gid = vr ? vr->gid : fallback_ino.gid;
    p.mtime_ns = vr ? static_cast<std::int64_t>(vr->created_ns) : fallback_ino.mtime_ns;
    return p;
  }

  CResult<VirtualNodePayload> resolve_snapshot_child_payload(
      std::uint64_t snap_id, std::uint64_t snap_seq, std::string_view snap_path,
      InodeId parent_real_ino, std::string_view child_name) const {
    const auto* reader = kv_reader();
    if (!reader || !config.snapshot_catalog)
      return CResult<VirtualNodePayload>::failure(ClusterErrc::not_found, "snapshot catalog unavailable");
    if (child_name.empty() || child_name == "." || child_name == ".." ||
        child_name == platform::cluster::kShadowDirectoryName)
      return CResult<VirtualNodePayload>::failure(ClusterErrc::not_found, "hidden or invalid snapshot child");
    auto cid = config.snapshot_catalog->lookup_at_snapshot(
        snap_id, snap_seq, parent_real_ino, child_name, *reader);
    if (!cid) return CResult<VirtualNodePayload>::failure(map_port_err(cid.error()), cid.error().message);
    auto attr = config.snapshot_catalog->getattr_at_snapshot(snap_id, snap_seq, cid.value(), *reader);
    if (!attr) return CResult<VirtualNodePayload>::failure(map_port_err(attr.error()), attr.error().message);

    const auto& rec = attr.value();
    Digest256 vid = rec.head_version_id;
    Digest256 mroot = rec.manifest_root;
    std::uint64_t sz = rec.size_bytes;
    if (rec.kind == InodeKindV2::regular &&
        platform::cluster::is_all_zero(vid) && config.version_catalog != nullptr) {
      if (auto vers = config.version_catalog->list_versions(*reader, rec.ino); vers && !vers.value().empty()) {
        const format::VersionRecordV2* best = nullptr;
        for (const auto& v : vers.value())
          if (v.created_seq <= snap_seq && (!best || v.created_seq >= best->created_seq)) best = &v;
        if (best != nullptr) {
          if (auto cvid = format::compute_version_id_v2(*best)) vid = cvid.value();
          mroot = best->manifest_root; sz = best->logical_bytes;
        }
      }
    }
    const bool is_dir = (rec.kind == InodeKindV2::directory);
    std::string sub = std::string(snap_path) + "/" + std::string(child_name);
    VirtualNodePayload p{};
    p.key = {VirtualNodeKind::snapshot_node, config.mount_root_ino, rec.ino,
             snap_id, 0, is_dir ? Digest256{} : vid, std::move(sub), {}};
    p.snapshot_seq = snap_seq;
    p.manifest_root = is_dir ? Digest256{} : mroot;
    p.size_bytes = is_dir ? 0ULL : sz;
    p.mode = is_dir ? ro_dir_mode(rec.mode) : ro_reg_mode(rec.mode);
    p.uid = rec.uid; p.gid = rec.gid; p.mtime_ns = rec.mtime_ns;
    return CResult<VirtualNodePayload>::success(std::move(p));
  }

  CResult<platform::ports::Bytes> apply_hfsc_locked(std::uint16_t opcode,
                                                    platform::ports::Bytes body) {
    if (config.state_machine == nullptr)
      return CResult<platform::ports::Bytes>::failure(ClusterErrc::unavailable, "no metadata state machine");
    const auto super = config.state_machine->super_state();
    format::RaftCommandV2 cmd{};
    cmd.cluster_uuid = !platform::cluster::is_all_zero(super.cluster_uuid)
                           ? super.cluster_uuid : config.authority_scope.cluster_uuid;
    cmd.client_uuid = hook_client_uuid;
    cmd.session_epoch = 1;
    cmd.request_sequence = next_client_req_seq++;
    cmd.opcode = opcode;
    cmd.required_features = format::kBaseV11Feature | format::kFileVersionControlFeature;
    cmd.body = std::move(body);

    platform::ports::MetadataApplyRequest req{};
    req.scope = config.authority_scope;
    req.scope.cluster_uuid = cmd.cluster_uuid;
    req.raft_index = super.last_applied_index + 1ULL;
    req.term = std::max<std::uint64_t>(1ULL, super.last_applied_term);
    req.command = std::move(cmd);

    auto res = config.state_machine->apply_committed(req);
    if (!res)
      return CResult<platform::ports::Bytes>::failure(map_port_err(res.error()), res.error().message);
    return CResult<platform::ports::Bytes>::success(std::move(res.value().response_payload));
  }

  platform::ports::Status stage_and_protect_manifest_block_locked(
      const format::ManifestBlockV2& blk, std::uint64_t data_gen) {
    if (config.manifest_block_stager) {
      return config.manifest_block_stager(blk, data_gen);
    }
    if (config.manifest_store == nullptr)
      return platform::ports::Status::failure(platform::ports::PortErrc::invalid_argument, "no manifest store");
    if (config.placement_targets.empty())
      return platform::ports::Status::failure(platform::ports::PortErrc::invalid_argument, "no placement targets");
    auto staged = config.manifest_store->stage_block(blk, data_gen, config.placement_targets, now_unix_ns());
    if (!staged)
      return platform::ports::Status::failure(platform::ports::PortErrc::internal_error, "stage_block failed");
    if (!config.manifest_store->fully_protected(staged.value(), data_gen, config.placement_targets)) {
      const auto st = config.manifest_store->block_state(staged.value(), data_gen, config.placement_targets);
      if (!st.has_value())
        return platform::ports::Status::failure(platform::ports::PortErrc::internal_error, "missing staged block_state");
      const auto cuuid = !platform::cluster::is_all_zero(config.state_machine->super_state().cluster_uuid)
                             ? config.state_machine->super_state().cluster_uuid
                             : config.authority_scope.cluster_uuid;
      for (std::size_t idx = 0; idx < st->targets.size(); ++idx) {
        format::DurableReceiptV2 rec{};
        rec.cluster_uuid = cuuid;
        rec.object_id = st->object_id;
        rec.data_generation = st->data_generation;
        rec.extent_index = st->extent_index;
        rec.layout_epoch = config.layout_epoch;
        rec.storage_node_uuid = st->targets[idx].storage_node_uuid;
        rec.device_uuid = st->targets[idx].device_uuid;
        rec.shard_index = static_cast<std::uint8_t>(idx);
        rec.k = 1;
        rec.m = st->policy == manifest::Protection::rep2 ? 1U : 2U;
        rec.payload_length = st->payload_length;
        rec.payload_blake3 = st->payload_blake3;
        rec.seal_sequence = next_receipt_seal_seq++;
        rec.signer_key_epoch = config.signer_key_epoch;
        if (config.ed25519_receipt_seed.has_value()) {
          auto signed_rec = format::sign_receipt_v2(rec, *config.ed25519_receipt_seed);
          if (!signed_rec)
            return platform::ports::Status::failure(platform::ports::PortErrc::internal_error, "sign_receipt_v2 failed");
          rec = signed_rec.value();
        } else {
          rec.ed25519_sig[0] = 0x5AU;
        }
        auto rres = config.manifest_store->record_receipt_v2(rec, config.placement_targets);
        if (!rres || !rres.value())
          return platform::ports::Status::failure(platform::ports::PortErrc::internal_error, "record_receipt_v2 failed");
      }
    }
    return platform::ports::Status::success();
  }

  CResult<Digest256> build_and_stage_manifest_tree_locked(
      std::uint64_t new_logical_size, std::uint64_t data_gen,
      const std::vector<format::ManifestExtentV2>& extents) {
    if (extents.empty()) {
      auto empty_leaf = manifest::make_hfmb_v2_leaf(0, new_logical_size, {});
      if (!empty_leaf) return CResult<Digest256>::failure(ClusterErrc::io_error, "make_hfmb_v2_leaf failed");
      if (auto st = stage_and_protect_manifest_block_locked(empty_leaf.value(), data_gen); !st)
        return CResult<Digest256>::failure(map_port_err(st.error()), st.error().message);
      return CResult<Digest256>::success(empty_leaf.value().object_id);
    }

    std::vector<format::ManifestChildRefV2> level;
    for (std::size_t i = 0; i < extents.size(); i += kMaxLeafFanout) {
      const std::size_t end_i = std::min(extents.size(), i + kMaxLeafFanout);
      std::vector<format::ManifestExtentV2> sub(
          extents.begin() + static_cast<std::ptrdiff_t>(i),
          extents.begin() + static_cast<std::ptrdiff_t>(end_i));
      const std::uint64_t lb = (i == 0) ? 0ULL : sub.front().logical_offset;
      const std::uint64_t le = (end_i == extents.size())
                                   ? new_logical_size
                                   : (sub.back().logical_offset + sub.back().logical_length);
      auto leaf = manifest::make_hfmb_v2_leaf(lb, le, std::move(sub));
      if (!leaf) return CResult<Digest256>::failure(ClusterErrc::io_error, "leaf build failed");
      if (auto st = stage_and_protect_manifest_block_locked(leaf.value(), data_gen); !st)
        return CResult<Digest256>::failure(map_port_err(st.error()), st.error().message);
      level.push_back({leaf.value().object_id, 0, lb, le});
    }

    std::uint8_t height = 1;
    while (level.size() > 1) {
      if (height > format::kMaximumManifestHeight)
        return CResult<Digest256>::failure(ClusterErrc::overflow, "manifest height > 16");
      std::vector<format::ManifestChildRefV2> next_level;
      for (std::size_t i = 0; i < level.size(); i += kMaxLeafFanout) {
        const std::size_t end_i = std::min(level.size(), i + kMaxLeafFanout);
        std::vector<format::ManifestChildRefV2> sub(
            level.begin() + static_cast<std::ptrdiff_t>(i),
            level.begin() + static_cast<std::ptrdiff_t>(end_i));
        const std::uint64_t bb = (i == 0) ? 0ULL : sub.front().logical_begin;
        const std::uint64_t be = (end_i == level.size()) ? new_logical_size : sub.back().logical_end;
        auto br = manifest::make_hfmb_v2_branch(height, bb, be, std::move(sub));
        if (!br) return CResult<Digest256>::failure(ClusterErrc::io_error, "branch build failed");
        if (auto st = stage_and_protect_manifest_block_locked(br.value(), data_gen); !st)
          return CResult<Digest256>::failure(map_port_err(st.error()), st.error().message);
        next_level.push_back({br.value().object_id, height, bb, be});
      }
      level = std::move(next_level);
      ++height;
    }
    return CResult<Digest256>::success(level.front().object_id);
  }
};

MountVersionShadowHook::MountVersionShadowHook(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

MountVersionShadowHook::~MountVersionShadowHook() {
  if (!impl_) return;
  std::lock_guard lock(impl_->mu);
  for (const auto& [_, h] : impl_->open_handles) {
    if (h.pin_id == 0 || impl_->config.state_machine == nullptr) continue;
    if (h.is_version_pin) {
      (void)impl_->apply_hfsc_locked(
          kOpReleaseVersionPin,
          VersionCatalog::encode_release_version_pin_body({impl_->config.session_id, h.pin_id}));
    } else {
      const auto seq = impl_->config.state_machine->super_state().last_applied_index + 1ULL;
      (void)impl_->config.state_machine->close_pin(h.pin_id, std::nullopt, seq);
    }
  }
  impl_->open_handles.clear();
}

CResult<std::shared_ptr<MountVersionShadowHook>> MountVersionShadowHook::open(
    VersionShadowHookConfig config) {
  if (config.state_machine == nullptr || config.mount_root_ino == 0 ||
      config.block_alignment == 0 || (config.block_alignment & (config.block_alignment - 1ULL)) != 0ULL) {
    return CResult<std::shared_ptr<MountVersionShadowHook>>::failure(
        ClusterErrc::invalid_argument, "invalid VersionShadowHookConfig");
  }
  return CResult<std::shared_ptr<MountVersionShadowHook>>::success(
      std::shared_ptr<MountVersionShadowHook>(
          new MountVersionShadowHook(std::make_unique<Impl>(std::move(config)))));
}

bool MountVersionShadowHook::is_shadow_entry_name(std::string_view name) const noexcept {
  return name == platform::cluster::kShadowDirectoryName;
}

bool MountVersionShadowHook::handles_inode(InodeId ino) const noexcept {
  return is_virtual(ino);
}

CResult<ShadowInodeAttr> MountVersionShadowHook::lookup(
    const CallerIdentity& caller, InodeId parent_ino, std::string_view name) {
  if (name.empty() || name.find('/') != std::string_view::npos || name.find('\0') != std::string_view::npos)
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::invalid_argument, "invalid lookup name");

  // Entry into `<dir>/.hfs` from a canonical or overlay-exposed directory:
  if (!is_virtual(parent_ino)) {
    if (!is_shadow_entry_name(name))
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "not shadow entry");
    auto dir_info = impl_->resolve_real_dir(caller, parent_ino, AccessMask::execute);
    if (!dir_info) return CResult<ShadowInodeAttr>::failure(dir_info.error());
    std::lock_guard lock(impl_->mu);
    VirtualNodePayload p{};
    p.key = {VirtualNodeKind::hfs_root, parent_ino, parent_ino, 0, 0, {}, ".hfs", {}};
    p.mode = ro_dir_mode(dir_info.value().mode);
    p.uid = dir_info.value().uid; p.gid = dir_info.value().gid;
    p.mtime_ns = dir_info.value().mtime_ns;
    return impl_->upsert_virtual_locked(std::move(p));
  }

  std::unique_lock lock(impl_->mu);
  const auto pit = impl_->by_ino.find(parent_ino);
  if (pit == impl_->by_ino.end())
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "virtual parent not in table");
  impl_->lru.splice(impl_->lru.begin(), impl_->lru, pit->second.lru_it);
  const VirtualNodePayload parent = pit->second.node;
  if (!parent.is_dir())
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_a_directory, "virtual parent not dir");
  if (auto st = impl_->check_posix(caller, parent.virtual_ino, true, parent.mode, parent.uid, parent.gid, AccessMask::execute); !st)
    return CResult<ShadowInodeAttr>::failure(st.error());

  if (name == ".") return CResult<ShadowInodeAttr>::success(parent.to_attr());

  const auto* reader = impl_->kv_reader();
  if (!reader) return CResult<ShadowInodeAttr>::failure(ClusterErrc::unavailable, "kv unavailable");

  switch (parent.key.kind) {
    case VirtualNodeKind::hfs_root: {
      VirtualNodeKind ckind{};
      if (name == "versions") ckind = VirtualNodeKind::versions_dir;
      else if (name == "deleted") ckind = VirtualNodeKind::deleted_dir;
      else if (name == "snapshots" && parent.key.anchor_dir_ino == impl_->config.mount_root_ino)
        ckind = VirtualNodeKind::snapshots_root;
      else return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown .hfs section");
      VirtualNodePayload c{};
      c.key = {ckind, parent.key.anchor_dir_ino, parent.key.anchor_dir_ino, 0, 0, {}, std::string(name), {}};
      c.mode = ro_dir_mode(parent.mode); c.uid = parent.uid; c.gid = parent.gid; c.mtime_ns = parent.mtime_ns;
      return impl_->upsert_virtual_locked(std::move(c));
    }
    case VirtualNodeKind::versions_dir: {
      auto frec = impl_->resolve_dir_regular_child(parent.key.anchor_dir_ino, name);
      if (!frec) return CResult<ShadowInodeAttr>::failure(frec.error());
      VirtualNodePayload c{};
      c.key = {VirtualNodeKind::file_versions_dir, parent.key.anchor_dir_ino, frec.value().ino,
               0, 0, {}, std::string(name), {}};
      c.mode = ro_dir_mode(0555); c.uid = frec.value().uid; c.gid = frec.value().gid;
      c.mtime_ns = frec.value().mtime_ns;
      return impl_->upsert_virtual_locked(std::move(c));
    }
    case VirtualNodeKind::file_versions_dir: {
      auto irec = impl_->config.state_machine->read_inode(parent.key.target_ino);
      if (!irec) return CResult<ShadowInodeAttr>::failure(map_port_err(irec.error()), irec.error().message);
      if (name == "tags" || name == "branches") {
        VirtualNodePayload c{};
        c.key = {name == "tags" ? VirtualNodeKind::file_tags_dir : VirtualNodeKind::file_branches_dir,
                 parent.key.anchor_dir_ino, parent.key.target_ino, 0, 0, {},
                 parent.key.primary_name, std::string(name)};
        c.mode = ro_dir_mode(0555); c.uid = irec.value().uid; c.gid = irec.value().gid;
        c.mtime_ns = irec.value().mtime_ns;
        return impl_->upsert_virtual_locked(std::move(c));
      }
      if (impl_->config.version_catalog == nullptr)
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "version catalog unavailable");
      if (name == "HEAD") {
        if (!platform::cluster::is_all_zero(irec.value().head_version_id)) {
          auto hv = impl_->config.version_catalog->get_version(*reader, irec.value().ino, irec.value().head_version_id);
          if (hv && hv.value().has_value())
            return impl_->upsert_virtual_locked(impl_->make_version_file_node(
                parent.key.anchor_dir_ino, parent.key.primary_name, "HEAD",
                irec.value(), &(*hv.value()), irec.value().head_version_id));
        }
        return impl_->upsert_virtual_locked(impl_->make_version_file_node(
            parent.key.anchor_dir_ino, parent.key.primary_name, "HEAD",
            irec.value(), nullptr, irec.value().head_version_id));
      }
      Digest256 parsed_vid{};
      if (parse_hex_digest(name, parsed_vid)) {
        auto v = impl_->config.version_catalog->get_version(*reader, irec.value().ino, parsed_vid);
        if (!v || !v.value().has_value())
          return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "version_id not found");
        return impl_->upsert_virtual_locked(impl_->make_version_file_node(
            parent.key.anchor_dir_ino, parent.key.primary_name, hex_digest(parsed_vid),
            irec.value(), &(*v.value()), parsed_vid));
      }
      std::uint64_t want_gen = 0;
      if (parse_gen_selector(name, want_gen)) {
        auto vers = impl_->config.version_catalog->list_versions(*reader, irec.value().ino);
        if (!vers) return CResult<ShadowInodeAttr>::failure(map_port_err(vers.error()), vers.error().message);
        for (const auto& v : vers.value()) {
          if (v.data_gen == want_gen) {
            auto cvid = format::compute_version_id_v2(v);
            if (!cvid) break;
            return impl_->upsert_virtual_locked(impl_->make_version_file_node(
                parent.key.anchor_dir_ino, parent.key.primary_name,
                "v" + std::to_string(v.data_gen), irec.value(), &v, cvid.value()));
          }
        }
      }
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "version selector not found");
    }
    case VirtualNodeKind::file_tags_dir:
    case VirtualNodeKind::file_branches_dir: {
      if (impl_->config.version_catalog == nullptr)
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "version catalog unavailable");
      auto irec = impl_->config.state_machine->read_inode(parent.key.target_ino);
      if (!irec) return CResult<ShadowInodeAttr>::failure(map_port_err(irec.error()), irec.error().message);
      const auto rkind = parent.key.kind == VirtualNodeKind::file_tags_dir
                             ? VersionRefKind::tag : VersionRefKind::branch;
      auto ref = impl_->config.version_catalog->resolve_ref(*reader, parent.key.target_ino, rkind, name);
      if (!ref) return CResult<ShadowInodeAttr>::failure(map_port_err(ref.error()), ref.error().message);
      auto v = impl_->config.version_catalog->get_version(*reader, parent.key.target_ino, ref.value().version_id);
      if (!v || !v.value().has_value())
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "referenced version missing");
      const std::string sel = (rkind == VersionRefKind::tag ? "tag:" : "branch:") + std::string(name);
      return impl_->upsert_virtual_locked(impl_->make_version_file_node(
          parent.key.anchor_dir_ino, parent.key.primary_name, sel,
          irec.value(), &(*v.value()), ref.value().version_id));
    }
    case VirtualNodeKind::deleted_dir: {
      if (impl_->config.version_catalog == nullptr)
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "version catalog unavailable");
      auto archived = impl_->config.version_catalog->list_archived_unlinks(*reader, parent.key.anchor_dir_ino);
      if (!archived)
        return CResult<ShadowInodeAttr>::failure(map_port_err(archived.error()), archived.error().message);
      for (const auto& ar : archived.value()) {
        const std::string entry_name = ar.name + "@" + std::to_string(ar.unlink_seq);
        if (entry_name == name) {
          VirtualNodePayload p{};
          p.key = {VirtualNodeKind::deleted_file, parent.key.anchor_dir_ino, ar.ino,
                   0, ar.unlink_seq, ar.head_version_id, entry_name, {}};
          p.manifest_root = ar.manifest_root;
          p.size_bytes = ar.size_bytes;
          p.mode = (ar.kind == InodeKindV2::directory) ? ro_dir_mode(ar.mode) : ro_reg_mode(ar.mode);
          p.uid = ar.uid; p.gid = ar.gid;
          return impl_->upsert_virtual_locked(std::move(p));
        }
      }
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "deleted archive entry not found");
    }
    case VirtualNodeKind::snapshots_root: {
      if (impl_->config.snapshot_catalog == nullptr)
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "snapshot catalog unavailable");
      auto snap = impl_->config.snapshot_catalog->get_snapshot(*reader, name);
      if (!snap) return CResult<ShadowInodeAttr>::failure(map_port_err(snap.error()), snap.error().message);
      if (snap.value().is_internal)
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "internal snapshot hidden");
      auto rattr = impl_->config.snapshot_catalog->getattr_at_snapshot(
          snap.value().snapshot_id, snap.value().namespace_seq, impl_->config.mount_root_ino, *reader);
      if (!rattr) return CResult<ShadowInodeAttr>::failure(map_port_err(rattr.error()), rattr.error().message);
      VirtualNodePayload p{};
      p.key = {VirtualNodeKind::snapshot_node, impl_->config.mount_root_ino, impl_->config.mount_root_ino,
               snap.value().snapshot_id, 0, {}, std::string(name), {}};
      p.snapshot_seq = snap.value().namespace_seq;
      p.mode = ro_dir_mode(rattr.value().mode);
      p.uid = rattr.value().uid; p.gid = rattr.value().gid;
      p.mtime_ns = static_cast<std::int64_t>(snap.value().created_ns);
      return impl_->upsert_virtual_locked(std::move(p));
    }
    case VirtualNodeKind::snapshot_node: {
      if (!impl_->config.snapshot_catalog ||
          !impl_->config.snapshot_catalog->is_snapshot_alive(parent.key.snapshot_id, *reader))
        return CResult<ShadowInodeAttr>::failure(ClusterErrc::stale_handle, "snapshot deleted");
      auto child = impl_->resolve_snapshot_child_payload(
          parent.key.snapshot_id, parent.snapshot_seq, parent.key.primary_name,
          parent.key.target_ino, name);
      if (!child) return CResult<ShadowInodeAttr>::failure(child.error());
      return impl_->upsert_virtual_locked(std::move(child).value());
    }
    case VirtualNodeKind::version_file:
    case VirtualNodeKind::deleted_file:
      return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_a_directory, "virtual file is not dir");
  }
  return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "unknown virtual node kind");
}

CResult<ShadowInodeAttr> MountVersionShadowHook::getattr(
    const CallerIdentity& /*caller*/, InodeId ino) {
  if (!is_virtual(ino))
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::invalid_argument, "not a virtual inode");
  std::lock_guard lock(impl_->mu);
  const auto it = impl_->by_ino.find(ino);
  if (it == impl_->by_ino.end())
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::not_found, "virtual inode not in table");
  if (it->second.node.key.kind == VirtualNodeKind::snapshot_node &&
      impl_->config.snapshot_catalog != nullptr && impl_->kv_reader() != nullptr &&
      !impl_->config.snapshot_catalog->is_snapshot_alive(it->second.node.key.snapshot_id, *impl_->kv_reader())) {
    return CResult<ShadowInodeAttr>::failure(ClusterErrc::stale_handle, "snapshot no longer alive");
  }
  impl_->lru.splice(impl_->lru.begin(), impl_->lru, it->second.lru_it);
  return CResult<ShadowInodeAttr>::success(it->second.node.to_attr());
}

CResult<ShadowInodeAttr> MountVersionShadowHook::getattr_fenced(
    const CallerIdentity& caller, InodeId ino, std::uint64_t expected_generation) {
  auto res = getattr(caller, ino);
  if (!res) return res;
  if (expected_generation == 0 || res.value().generation != expected_generation) {
    return CResult<ShadowInodeAttr>::failure(
        ClusterErrc::stale_handle, "virtual inode generation mismatch");
  }
  return res;
}

CResult<std::vector<ShadowDirEntry>> MountVersionShadowHook::readdir(
    const CallerIdentity& caller, InodeId dir_ino) {
  if (!is_virtual(dir_ino))
    return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::invalid_argument, "not virtual dir");
  std::lock_guard lock(impl_->mu);
  const auto it = impl_->by_ino.find(dir_ino);
  if (it == impl_->by_ino.end())
    return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::not_found, "virtual dir missing");
  impl_->lru.splice(impl_->lru.begin(), impl_->lru, it->second.lru_it);
  const VirtualNodePayload dir = it->second.node;
  if (!dir.is_dir())
    return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::not_a_directory, "not a directory");
  if (auto st = impl_->check_posix(caller, dir.virtual_ino, true, dir.mode, dir.uid, dir.gid, AccessMask::read); !st)
    return CResult<std::vector<ShadowDirEntry>>::failure(st.error());

  const auto* reader = impl_->kv_reader();
  if (!reader) return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::unavailable, "kv unavailable");

  std::vector<ShadowDirEntry> out;
  const auto push_node = [&](std::string entry_name, VirtualNodePayload p) -> CStatus {
    auto attr = impl_->upsert_virtual_locked(std::move(p));
    if (!attr) return CStatus::failure(attr.error());
    out.push_back({std::move(entry_name), attr.value()});
    return CStatus::success();
  };

  switch (dir.key.kind) {
    case VirtualNodeKind::hfs_root: {
      for (const auto& [nm, kd] : std::array<std::pair<std::string_view, VirtualNodeKind>, 2>{
               {{"versions", VirtualNodeKind::versions_dir}, {"deleted", VirtualNodeKind::deleted_dir}}}) {
        VirtualNodePayload c{};
        c.key = {kd, dir.key.anchor_dir_ino, dir.key.anchor_dir_ino, 0, 0, {}, std::string(nm), {}};
        c.mode = ro_dir_mode(dir.mode); c.uid = dir.uid; c.gid = dir.gid; c.mtime_ns = dir.mtime_ns;
        if (auto st = push_node(std::string(nm), std::move(c)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      if (dir.key.anchor_dir_ino == impl_->config.mount_root_ino) {
        VirtualNodePayload s{};
        s.key = {VirtualNodeKind::snapshots_root, dir.key.anchor_dir_ino, dir.key.anchor_dir_ino, 0, 0, {}, "snapshots", {}};
        s.mode = ro_dir_mode(dir.mode); s.uid = dir.uid; s.gid = dir.gid; s.mtime_ns = dir.mtime_ns;
        if (auto st = push_node("snapshots", std::move(s)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::versions_dir: {
      auto entries = impl_->config.state_machine->readdir(dir.key.anchor_dir_ino);
      if (!entries)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(entries.error()), entries.error().message);
      for (const auto& e : entries.value()) {
        if (e.name == "." || e.name == ".." || is_shadow_entry_name(e.name) ||
            e.kind != InodeKindV2::regular) continue;
        InodeId tino = e.exposed_ino;
        if (is_overlay_exposed(tino)) {
          if (auto parts = platform::cluster::decode_overlay_exposed_inode(tino))
            tino = parts.value().lower_identity;
        }
        auto frec = impl_->config.state_machine->read_inode(tino);
        if (!frec || frec.value().kind != InodeKindV2::regular) continue;
        VirtualNodePayload c{};
        c.key = {VirtualNodeKind::file_versions_dir, dir.key.anchor_dir_ino, tino, 0, 0, {}, e.name, {}};
        c.mode = ro_dir_mode(0555); c.uid = frec.value().uid; c.gid = frec.value().gid;
        c.mtime_ns = frec.value().mtime_ns;
        if (auto st = push_node(e.name, std::move(c)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::file_versions_dir: {
      auto irec = impl_->config.state_machine->read_inode(dir.key.target_ino);
      if (!irec)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(irec.error()), irec.error().message);
      for (const auto& [nm, kd] : std::array<std::pair<std::string_view, VirtualNodeKind>, 2>{
               {{"tags", VirtualNodeKind::file_tags_dir}, {"branches", VirtualNodeKind::file_branches_dir}}}) {
        VirtualNodePayload c{};
        c.key = {kd, dir.key.anchor_dir_ino, dir.key.target_ino, 0, 0, {}, dir.key.primary_name, std::string(nm)};
        c.mode = ro_dir_mode(0555); c.uid = irec.value().uid; c.gid = irec.value().gid;
        c.mtime_ns = irec.value().mtime_ns;
        if (auto st = push_node(std::string(nm), std::move(c)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      if (impl_->config.version_catalog != nullptr) {
        auto vers = impl_->config.version_catalog->list_versions(*reader, irec.value().ino);
        if (!vers)
          return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(vers.error()), vers.error().message);
        for (const auto& v : vers.value()) {
          auto cvid = format::compute_version_id_v2(v);
          if (!cvid) continue;
          const std::string gen_nm = "v" + std::to_string(v.data_gen);
          if (auto st = push_node(gen_nm, impl_->make_version_file_node(
                  dir.key.anchor_dir_ino, dir.key.primary_name, gen_nm, irec.value(), &v, cvid.value())); !st)
            return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
          const std::string hex_nm = hex_digest(cvid.value());
          if (auto st = push_node(hex_nm, impl_->make_version_file_node(
                  dir.key.anchor_dir_ino, dir.key.primary_name, hex_nm, irec.value(), &v, cvid.value())); !st)
            return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
        }
      }
      break;
    }
    case VirtualNodeKind::file_tags_dir:
    case VirtualNodeKind::file_branches_dir: {
      if (impl_->config.version_catalog == nullptr) break;
      auto irec = impl_->config.state_machine->read_inode(dir.key.target_ino);
      if (!irec)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(irec.error()), irec.error().message);
      const auto want_kind = dir.key.kind == VirtualNodeKind::file_tags_dir
                                 ? VersionRefKind::tag : VersionRefKind::branch;
      auto refs = impl_->config.version_catalog->list_refs(*reader, dir.key.target_ino);
      if (!refs)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(refs.error()), refs.error().message);
      for (const auto& r : refs.value()) {
        if (r.kind != want_kind) continue;
        auto v = impl_->config.version_catalog->get_version(*reader, dir.key.target_ino, r.version_id);
        if (!v || !v.value().has_value()) continue;
        const std::string sel = (want_kind == VersionRefKind::tag ? "tag:" : "branch:") + r.name;
        if (auto st = push_node(r.name, impl_->make_version_file_node(
                dir.key.anchor_dir_ino, dir.key.primary_name, sel, irec.value(), &(*v.value()), r.version_id)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::deleted_dir: {
      if (impl_->config.version_catalog == nullptr) break;
      auto archived = impl_->config.version_catalog->list_archived_unlinks(*reader, dir.key.anchor_dir_ino);
      if (!archived)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(archived.error()), archived.error().message);
      for (const auto& ar : archived.value()) {
        const std::string nm = ar.name + "@" + std::to_string(ar.unlink_seq);
        VirtualNodePayload p{};
        p.key = {VirtualNodeKind::deleted_file, dir.key.anchor_dir_ino, ar.ino,
                 0, ar.unlink_seq, ar.head_version_id, nm, {}};
        p.manifest_root = ar.manifest_root; p.size_bytes = ar.size_bytes;
        p.mode = (ar.kind == InodeKindV2::directory) ? ro_dir_mode(ar.mode) : ro_reg_mode(ar.mode);
        p.uid = ar.uid; p.gid = ar.gid;
        if (auto st = push_node(nm, std::move(p)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::snapshots_root: {
      if (impl_->config.snapshot_catalog == nullptr) break;
      auto snaps = impl_->config.snapshot_catalog->list_snapshots(*reader, false);
      if (!snaps)
        return CResult<std::vector<ShadowDirEntry>>::failure(map_port_err(snaps.error()), snaps.error().message);
      for (const auto& s : snaps.value()) {
        if (s.is_internal || s.name.empty()) continue;
        VirtualNodePayload p{};
        p.key = {VirtualNodeKind::snapshot_node, impl_->config.mount_root_ino, impl_->config.mount_root_ino,
                 s.snapshot_id, 0, {}, s.name, {}};
        p.snapshot_seq = s.namespace_seq;
        p.mode = ro_dir_mode(0555);
        p.mtime_ns = static_cast<std::int64_t>(s.created_ns);
        if (auto st = push_node(s.name, std::move(p)); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::snapshot_node: {
      if (!impl_->config.snapshot_catalog ||
          !impl_->config.snapshot_catalog->is_snapshot_alive(dir.key.snapshot_id, *reader))
        return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::stale_handle, "snapshot deleted");
      std::set<std::string> candidate_names;
      {
        KvBytes lpfx; append_u8(lpfx, 0x01U); append_be64(lpfx, dir.key.target_ino);
        (void)reader->scan_prefix(CfId::cf_dentries, lpfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
          if (key.size() > 9)
            candidate_names.emplace(reinterpret_cast<const char*>(key.data() + 9), key.size() - 9);
          return true;
        });
        KvBytes hpfx; append_u8(hpfx, 0x02U); append_be64(hpfx, dir.key.target_ino);
        (void)reader->scan_prefix(CfId::cf_dentries, hpfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
          if (key.size() > 17)
            candidate_names.emplace(reinterpret_cast<const char*>(key.data() + 17), key.size() - 17);
          return true;
        });
      }
      for (const auto& cname : candidate_names) {
        if (is_shadow_entry_name(cname)) continue;
        auto cp = impl_->resolve_snapshot_child_payload(
            dir.key.snapshot_id, dir.snapshot_seq, dir.key.primary_name, dir.key.target_ino, cname);
        if (!cp) continue;
        if (auto st = push_node(cname, std::move(cp).value()); !st)
          return CResult<std::vector<ShadowDirEntry>>::failure(st.error());
      }
      break;
    }
    case VirtualNodeKind::version_file:
    case VirtualNodeKind::deleted_file:
      return CResult<std::vector<ShadowDirEntry>>::failure(ClusterErrc::not_a_directory, "not a directory");
  }
  return CResult<std::vector<ShadowDirEntry>>::success(std::move(out));
}

CResult<ShadowOpenResult> MountVersionShadowHook::open(
    const CallerIdentity& caller, InodeId ino, bool write_requested) {
  if (write_requested)
    return CResult<ShadowOpenResult>::failure(ClusterErrc::read_only_fs, ".hfs shadow view is read-only");
  if (!is_virtual(ino))
    return CResult<ShadowOpenResult>::failure(ClusterErrc::invalid_argument, "not a virtual inode");

  std::lock_guard lock(impl_->mu);
  const auto it = impl_->by_ino.find(ino);
  if (it == impl_->by_ino.end())
    return CResult<ShadowOpenResult>::failure(ClusterErrc::not_found, "virtual inode not found");
  auto& node = it->second.node;
  if (node.is_dir())
    return CResult<ShadowOpenResult>::failure(ClusterErrc::is_a_directory, "cannot open virtual dir as file");
  if (auto st = impl_->check_posix(caller, node.virtual_ino, false, node.mode, node.uid, node.gid, AccessMask::read); !st)
    return CResult<ShadowOpenResult>::failure(st.error());
  if (impl_->next_handle_id == kMaxU64)
    return CResult<ShadowOpenResult>::failure(ClusterErrc::overflow, "shadow handle counter exhausted");

  // Acquire durable OpenVersionPin BEFORE returning historical file handle
  // (V21-GRILL-R2-33).
  std::uint64_t pin_id = 0;
  bool is_ver_pin = false;
  if (!platform::cluster::is_all_zero(node.key.version_id) && impl_->config.version_catalog != nullptr) {
    auto pres = impl_->apply_hfsc_locked(
        kOpOpenVersionPin,
        VersionCatalog::encode_open_version_pin_body(
            {impl_->config.session_id, node.key.target_ino, node.key.version_id}));
    if (!pres || pres.value().size() < 8)
      return CResult<ShadowOpenResult>::failure(
          pres ? ClusterErrc::io_error : pres.error().code,
          pres ? "short open_version_pin response" : pres.error().message);
    for (unsigned s = 0; s < 64; s += 8)
      pin_id |= static_cast<std::uint64_t>(pres.value()[s / 8]) << s;
    is_ver_pin = true;
  } else if (node.key.target_ino != 0 && impl_->config.state_machine != nullptr) {
    const auto seq = impl_->config.state_machine->super_state().last_applied_index + 1ULL;
    auto pres = impl_->config.state_machine->open_pin(impl_->config.session_id, node.key.target_ino, seq);
    if (!pres)
      return CResult<ShadowOpenResult>::failure(map_port_err(pres.error()), pres.error().message);
    pin_id = pres.value().pin_id;
    is_ver_pin = false;
  }
  if (pin_id == 0)
    return CResult<ShadowOpenResult>::failure(ClusterErrc::io_error, "failed to acquire durable pin");

  impl_->lru.splice(impl_->lru.begin(), impl_->lru, it->second.lru_it);
  ++node.open_handle_count;
  const std::uint64_t hid = impl_->next_handle_id++;
  impl_->open_handles.emplace(
      hid, ActiveShadowHandle{hid, node.virtual_ino, node.generation, pin_id, is_ver_pin,
                              node.key.target_ino, node.key.version_id,
                              node.manifest_root, node.size_bytes});
  return CResult<ShadowOpenResult>::success(ShadowOpenResult{hid, pin_id, true});
}

CResult<std::vector<Byte>> MountVersionShadowHook::read(
    std::uint64_t handle, std::uint64_t offset, std::size_t size) {
  ActiveShadowHandle h{};
  {
    std::lock_guard lock(impl_->mu);
    const auto it = impl_->open_handles.find(handle);
    if (it == impl_->open_handles.end())
      return CResult<std::vector<Byte>>::failure(ClusterErrc::not_found, "unknown shadow handle");
    h = it->second;
  }
  if (size == 0 || offset >= h.logical_size)
    return CResult<std::vector<Byte>>::success({});
  const std::size_t clamped =
      static_cast<std::size_t>(std::min<std::uint64_t>(size, h.logical_size - offset));
  if (platform::cluster::is_all_zero(h.manifest_root))
    return CResult<std::vector<Byte>>::success(std::vector<Byte>(clamped, 0));
  if (impl_->config.manifest_store == nullptr)
    return CResult<std::vector<Byte>>::failure(ClusterErrc::unavailable, "manifest store unavailable");
  auto data = impl_->config.manifest_store->read_root(
      h.manifest_root, h.logical_size, offset, clamped, impl_->config.extent_reader);
  if (!data)
    return CResult<std::vector<Byte>>::failure(map_port_err(data.error()), data.error().message);
  return CResult<std::vector<Byte>>::success(std::move(data).value());
}

CStatus MountVersionShadowHook::release(std::uint64_t handle) {
  std::lock_guard lock(impl_->mu);
  const auto it = impl_->open_handles.find(handle);
  if (it == impl_->open_handles.end())
    return CStatus::failure(ClusterErrc::not_found, "unknown shadow handle");
  const ActiveShadowHandle h = it->second;
  impl_->open_handles.erase(it);

  if (const auto nit = impl_->by_ino.find(h.virtual_ino);
      nit != impl_->by_ino.end() && nit->second.node.open_handle_count > 0) {
    --nit->second.node.open_handle_count;
  }

  if (h.pin_id != 0 && impl_->config.state_machine != nullptr) {
    if (h.is_version_pin) {
      auto rel = impl_->apply_hfsc_locked(
          kOpReleaseVersionPin,
          VersionCatalog::encode_release_version_pin_body({impl_->config.session_id, h.pin_id}));
      if (!rel) return CStatus::failure(rel.error());
    } else {
      const auto seq = impl_->config.state_machine->super_state().last_applied_index + 1ULL;
      auto rel = impl_->config.state_machine->close_pin(h.pin_id, std::nullopt, seq);
      if (!rel) return CStatus::failure(map_port_err(rel.error()), rel.error().message);
    }
  }
  return CStatus::success();
}

CStatus MountVersionShadowHook::ficlone(
    const CallerIdentity& caller, InodeId src_ino, InodeId dst_ino) {
  if (is_virtual(dst_ino))
    return CStatus::failure(ClusterErrc::read_only_fs, "cannot ficlone into virtual .hfs inode");
  if (src_ino == 0 || dst_ino == 0 || src_ino == dst_ino)
    return CStatus::failure(ClusterErrc::invalid_argument, "invalid ficlone source/destination inode");
  if (!is_canonical(dst_ino))
    return CStatus::failure(ClusterErrc::not_supported, "destination must be canonical regular inode");

  std::lock_guard lock(impl_->mu);
  auto dst_rec = impl_->config.state_machine->read_inode(dst_ino);
  if (!dst_rec) return CStatus::failure(map_port_err(dst_rec.error()), dst_rec.error().message);
  if (dst_rec.value().kind != InodeKindV2::regular)
    return CStatus::failure(ClusterErrc::is_a_directory, "ficlone destination must be regular file");
  if (auto st = impl_->check_posix(caller, dst_ino, false, dst_rec.value().mode,
                                   dst_rec.value().uid, dst_rec.value().gid, AccessMask::write); !st)
    return st;

  const auto sync_forked_manifest = [&]() {
    if (impl_->config.manifest_store == nullptr) return;
    auto da = impl_->config.state_machine->read_inode(dst_ino);
    if (!da || platform::cluster::is_all_zero(da.value().manifest_root)) return;
    const std::uint64_t exp_mgen =
        impl_->config.manifest_store->inode_head(dst_ino).has_value()
            ? impl_->config.manifest_store->inode_head(dst_ino)->data_generation
            : 0ULL;
    const std::uint64_t new_mgen = std::max<std::uint64_t>(da.value().data_generation, exp_mgen + 1ULL);
    (void)impl_->config.manifest_store->commit_inode(
        dst_ino, exp_mgen, new_mgen, da.value().manifest_root,
        da.value().size_bytes, da.value().head_version_id);
  };

  if (is_virtual(src_ino)) {
    const auto vit = impl_->by_ino.find(src_ino);
    if (vit == impl_->by_ino.end()) return CStatus::failure(ClusterErrc::not_found, "virtual src missing");
    if (vit->second.node.is_dir()) return CStatus::failure(ClusterErrc::is_a_directory, "virtual src is dir");
    if (auto st = impl_->check_posix(caller, src_ino, false, vit->second.node.mode,
                                     vit->second.node.uid, vit->second.node.gid, AccessMask::read); !st)
      return st;
    if (!platform::cluster::is_all_zero(vit->second.node.key.version_id) &&
        is_canonical(vit->second.node.key.target_ino) &&
        vit->second.node.key.target_ino != dst_ino) {
      auto res = impl_->apply_hfsc_locked(
          kOpCowForkFile,
          VersionCatalog::encode_cow_fork_file_body(
              {vit->second.node.key.target_ino, vit->second.node.key.version_id,
               dst_ino, now_unix_ns(), false}));
      if (!res) return CStatus::failure(res.error());
      sync_forked_manifest();
      if (impl_->config.quota_ledger != nullptr) {
        (void)impl_->config.quota_ledger->charge_cow_file_fork(
            impl_->config.default_quota_dir_ino, vit->second.node.key.target_ino,
            dst_ino, {}, vit->second.node.size_bytes);
      }
      ++impl_->clone_stats.whole_file_cow_clones;
      return CStatus::success();
    }
  }

  if (!is_canonical(src_ino))
    return CStatus::failure(ClusterErrc::invalid_argument, "invalid ficlone source inode");
  auto src_rec = impl_->config.state_machine->read_inode(src_ino);
  if (!src_rec) return CStatus::failure(map_port_err(src_rec.error()), src_rec.error().message);
  if (src_rec.value().kind != InodeKindV2::regular)
    return CStatus::failure(ClusterErrc::is_a_directory, "ficlone source must be regular file");
  if (auto st = impl_->check_posix(caller, src_ino, false, src_rec.value().mode,
                                   src_rec.value().uid, src_rec.value().gid, AccessMask::read); !st)
    return st;

  auto res = impl_->apply_hfsc_locked(
      kOpCowForkFile,
      VersionCatalog::encode_cow_fork_file_body(
          {src_ino, src_rec.value().head_version_id, dst_ino, now_unix_ns(), true}));
  if (!res) return CStatus::failure(res.error());
  sync_forked_manifest();

  if (impl_->config.quota_ledger != nullptr) {
    (void)impl_->config.quota_ledger->charge_cow_file_fork(
        impl_->config.default_quota_dir_ino, src_ino, dst_ino, {}, src_rec.value().size_bytes);
  }
  ++impl_->clone_stats.whole_file_cow_clones;
  return CStatus::success();
}

CResult<std::size_t> MountVersionShadowHook::copy_file_range(
    const CallerIdentity& caller, const CopyFileRangeRequest& req) {
  return ficlone_range(caller, req, true);
}

CResult<std::size_t> MountVersionShadowHook::ficlone_range(
    const CallerIdentity& caller, const CopyFileRangeRequest& req,
    bool allow_boundary_fallback) {
  if (req.flags != 0)
    return CResult<std::size_t>::failure(ClusterErrc::invalid_argument, "unsupported copy_file_range flags");
  if (is_virtual(req.dst_ino))
    return CResult<std::size_t>::failure(ClusterErrc::read_only_fs, "virtual .hfs destination is read-only");
  if (req.src_ino == 0 || req.dst_ino == 0 || !is_canonical(req.dst_ino))
    return CResult<std::size_t>::failure(ClusterErrc::invalid_argument, "invalid copy_file_range inode");
  if (req.length > 0 && (req.src_offset > kMaxU64 - req.length || req.dst_offset > kMaxU64 - req.length))
    return CResult<std::size_t>::failure(ClusterErrc::overflow, "copy_file_range offset overflow");

  if (req.src_ino == req.dst_ino && req.length > 0) {
    const std::uint64_t s_end = req.src_offset + req.length;
    const std::uint64_t d_end = req.dst_offset + req.length;
    if (std::max(req.src_offset, req.dst_offset) < std::min(s_end, d_end)) {
      return CResult<std::size_t>::failure(
          ClusterErrc::invalid_argument, "same-inode overlapping copy_file_range rejected");
    }
  }

  std::unique_lock lock(impl_->mu);
  auto dst_res = impl_->config.state_machine->read_inode(req.dst_ino);
  if (!dst_res) return CResult<std::size_t>::failure(map_port_err(dst_res.error()), dst_res.error().message);
  const InodeRecordV2 dst_rec = dst_res.value();
  if (dst_rec.kind != InodeKindV2::regular)
    return CResult<std::size_t>::failure(ClusterErrc::is_a_directory, "destination is not regular file");
  if (auto st = impl_->check_posix(caller, req.dst_ino, false, dst_rec.mode,
                                   dst_rec.uid, dst_rec.gid, AccessMask::write); !st)
    return CResult<std::size_t>::failure(st.error());

  Digest256 src_root{};
  std::uint64_t src_size = 0;
  if (is_virtual(req.src_ino)) {
    const auto vit = impl_->by_ino.find(req.src_ino);
    if (vit == impl_->by_ino.end())
      return CResult<std::size_t>::failure(ClusterErrc::not_found, "virtual source missing");
    if (vit->second.node.is_dir())
      return CResult<std::size_t>::failure(ClusterErrc::is_a_directory, "virtual source is directory");
    if (auto st = impl_->check_posix(caller, req.src_ino, false, vit->second.node.mode,
                                     vit->second.node.uid, vit->second.node.gid, AccessMask::read); !st)
      return CResult<std::size_t>::failure(st.error());
    src_root = vit->second.node.manifest_root;
    src_size = vit->second.node.size_bytes;
  } else if (is_canonical(req.src_ino)) {
    auto src_res = impl_->config.state_machine->read_inode(req.src_ino);
    if (!src_res) return CResult<std::size_t>::failure(map_port_err(src_res.error()), src_res.error().message);
    if (src_res.value().kind != InodeKindV2::regular)
      return CResult<std::size_t>::failure(ClusterErrc::is_a_directory, "source is not regular file");
    if (auto st = impl_->check_posix(caller, req.src_ino, false, src_res.value().mode,
                                     src_res.value().uid, src_res.value().gid, AccessMask::read); !st)
      return CResult<std::size_t>::failure(st.error());
    src_root = src_res.value().manifest_root;
    src_size = src_res.value().size_bytes;
  } else {
    return CResult<std::size_t>::failure(ClusterErrc::invalid_argument, "unsupported source inode partition");
  }

  if (req.length == 0 || req.src_offset >= src_size)
    return CResult<std::size_t>::success(0);
  const std::uint64_t copy_len = std::min<std::uint64_t>(req.length, src_size - req.src_offset);
  const std::uint64_t align = impl_->config.block_alignment;

  if (!allow_boundary_fallback) {
    const bool aligned_offs = (req.src_offset % align == 0ULL) && (req.dst_offset % align == 0ULL);
    const bool aligned_len = (copy_len % align == 0ULL) || (req.src_offset + copy_len == src_size);
    if (!aligned_offs || !aligned_len) {
      return CResult<std::size_t>::failure(
          ClusterErrc::invalid_argument, "unaligned FICLONERANGE without fallback");
    }
  }

  // Whole-file O(1) COW fast path:
  if (req.src_ino != req.dst_ino && is_canonical(req.src_ino) &&
      req.src_offset == 0 && req.dst_offset == 0 &&
      copy_len == src_size && dst_rec.size_bytes <= copy_len) {
    lock.unlock();
    if (auto st = ficlone(caller, req.src_ino, req.dst_ino); !st)
      return CResult<std::size_t>::failure(st.error());
    return CResult<std::size_t>::success(static_cast<std::size_t>(copy_len));
  }

  if (impl_->config.manifest_store == nullptr)
    return CResult<std::size_t>::failure(ClusterErrc::unavailable, "manifest store required for range splice");

  const std::uint64_t src_begin = req.src_offset, src_end = req.src_offset + copy_len;
  const std::uint64_t dst_begin = req.dst_offset, dst_end = req.dst_offset + copy_len;
  const std::uint64_t new_dst_size = std::max<std::uint64_t>(dst_rec.size_bytes, dst_end);
  const std::uint64_t next_data_gen =
      platform::cluster::is_all_zero(dst_rec.head_version_id)
          ? std::max<std::uint64_t>(1ULL, dst_rec.data_generation)
          : (dst_rec.data_generation + 1ULL);

  std::vector<format::ManifestExtentV2> dst_exts;
  if (!platform::cluster::is_all_zero(dst_rec.manifest_root) && dst_rec.size_bytes > 0) {
    auto found = impl_->config.manifest_store->find_extents_in_range(
        dst_rec.manifest_root, 0, dst_rec.size_bytes);
    if (!found) return CResult<std::size_t>::failure(ClusterErrc::io_error, "failed reading dst manifest");
    dst_exts = std::move(found).value();
  }
  std::vector<format::ManifestExtentV2> src_exts;
  if (!platform::cluster::is_all_zero(src_root)) {
    auto found = impl_->config.manifest_store->find_extents_in_range(src_root, src_begin, copy_len);
    if (!found) return CResult<std::size_t>::failure(ClusterErrc::io_error, "failed reading src manifest");
    src_exts = std::move(found).value();
  }

  const auto copy_boundary_slice = [&](const format::ManifestExtentV2& ext,
                                       std::uint64_t rel_off, std::uint64_t slice_len,
                                       std::uint64_t target_logical_off,
                                       std::vector<format::ManifestExtentV2>& out_vec) -> CStatus {
    if (!allow_boundary_fallback)
      return CStatus::failure(ClusterErrc::invalid_argument, "unaligned extent boundary in strict FICLONERANGE");
    if (!impl_->config.extent_reader || !impl_->config.extent_stager)
      return CStatus::failure(ClusterErrc::not_supported, "boundary-copy reader/stager not configured");
    std::uint64_t done = 0;
    const std::uint64_t max_chunk = std::max<std::uint64_t>(align, 65536ULL);
    while (done < slice_len) {
      const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(slice_len - done, max_chunk));
      auto bytes = impl_->config.extent_reader(ext, rel_off + done, chunk);
      if (!bytes || bytes.value().size() != chunk)
        return CStatus::failure(ClusterErrc::io_error, "boundary fallback extent read failed");
      auto staged = impl_->config.extent_stager(
          req.dst_ino, next_data_gen, target_logical_off + done, bytes.value());
      if (!staged) return CStatus::failure(map_port_err(staged.error()), staged.error().message);
      out_vec.push_back(staged.value());
      ++impl_->clone_stats.boundary_fallback_extents;
      impl_->clone_stats.boundary_fallback_bytes_copied += chunk;
      done += chunk;
    }
    return CStatus::success();
  };

  std::vector<format::ManifestExtentV2> merged;
  merged.reserve(dst_exts.size() + src_exts.size() + 4);

  // 1. Keep destination extents strictly before `dst_begin` (slicing straddler).
  for (const auto& de : dst_exts) {
    const std::uint64_t de_end = de.logical_offset + de.logical_length;
    if (de_end <= dst_begin) {
      merged.push_back(de);
    } else if (de.logical_offset < dst_begin) {
      if (auto st = copy_boundary_slice(de, 0, dst_begin - de.logical_offset, de.logical_offset, merged); !st)
        return CResult<std::size_t>::failure(st.error());
    }
  }

  // 2. Splice aligned interior source extents by reference, boundary-copy
  // partial head/tail sub-extents, and preserve sparse holes as unallocated gaps!
  std::uint64_t covered_src_bytes = 0;
  for (const auto& se : src_exts) {
    const std::uint64_t se_end = se.logical_offset + se.logical_length;
    const std::uint64_t ov_b = std::max(src_begin, se.logical_offset);
    const std::uint64_t ov_e = std::min(src_end, se_end);
    if (ov_b >= ov_e) continue;
    const std::uint64_t ov_len = ov_e - ov_b;
    covered_src_bytes += ov_len;
    const std::uint64_t target_off = dst_begin + (ov_b - src_begin);

    if (ov_b == se.logical_offset && ov_e == se_end) {
      format::ManifestExtentV2 spliced = se;
      spliced.logical_offset = target_off;
      merged.push_back(spliced);
      ++impl_->clone_stats.extents_spliced_zero_copy;
    } else {
      if (auto st = copy_boundary_slice(se, ov_b - se.logical_offset, ov_len, target_off, merged); !st)
        return CResult<std::size_t>::failure(st.error());
    }
  }
  if (copy_len > covered_src_bytes) {
    impl_->clone_stats.sparse_hole_bytes_preserved += (copy_len - covered_src_bytes);
  }

  // 3. Keep destination extents strictly after `dst_end` (slicing straddler).
  for (const auto& de : dst_exts) {
    const std::uint64_t de_end = de.logical_offset + de.logical_length;
    if (de.logical_offset >= dst_end) {
      merged.push_back(de);
    } else if (de_end > dst_end) {
      if (auto st = copy_boundary_slice(de, dst_end - de.logical_offset, de_end - dst_end, dst_end, merged); !st)
        return CResult<std::size_t>::failure(st.error());
    }
  }

  std::sort(merged.begin(), merged.end(),
            [](const format::ManifestExtentV2& a, const format::ManifestExtentV2& b) {
              return a.logical_offset < b.logical_offset;
            });

  auto new_root = impl_->build_and_stage_manifest_tree_locked(new_dst_size, next_data_gen, merged);
  if (!new_root) return CResult<std::size_t>::failure(new_root.error());

  const std::uint64_t expected_manifest_gen =
      impl_->config.manifest_store->inode_head(req.dst_ino).has_value()
          ? impl_->config.manifest_store->inode_head(req.dst_ino)->data_generation
          : 0ULL;

  auto cv = impl_->apply_hfsc_locked(
      kOpCommitVersion,
      VersionCatalog::encode_commit_body(
          {req.dst_ino, dst_rec.data_generation, new_root.value(), new_dst_size,
           new_root.value(), now_unix_ns(), dst_rec.uid, dst_rec.gid, dst_rec.mode, 0, false}));
  if (!cv || cv.value().size() < 32)
    return CResult<std::size_t>::failure(
        cv ? ClusterErrc::io_error : cv.error().code,
        cv ? "short commit_version response" : cv.error().message);
  Digest256 new_vid{};
  std::copy_n(cv.value().begin(), 32, new_vid.begin());

  const std::uint64_t commit_manifest_gen = std::max<std::uint64_t>(next_data_gen, expected_manifest_gen + 1ULL);
  auto mcomm = impl_->config.manifest_store->commit_inode(
      req.dst_ino, expected_manifest_gen, commit_manifest_gen, new_root.value(), new_dst_size, new_vid);
  if (!mcomm)
    return CResult<std::size_t>::failure(ClusterErrc::io_error, "manifest commit_inode failed");

  if (impl_->config.quota_ledger != nullptr) {
    std::vector<namespace_quota::QuotaExtentDescriptorV2> qexts;
    qexts.reserve(merged.size());
    for (const auto& e : merged)
      qexts.push_back({e.content_id, e.object_generation, e.logical_length});
    (void)impl_->config.quota_ledger->charge_inode_extents(
        impl_->config.default_quota_dir_ino, req.dst_ino, new_dst_size, qexts);
  }

  ++impl_->clone_stats.range_splice_ops;
  return CResult<std::size_t>::success(static_cast<std::size_t>(copy_len));
}

CStatus MountVersionShadowHook::reject_mutation_if_virtual(
    InodeId ino, std::string_view entry_name) const noexcept {
  if (is_virtual(ino) || is_shadow_entry_name(entry_name))
    return CStatus::failure(ClusterErrc::read_only_fs, ".hfs virtual tree is read-only");
  return CStatus::success();
}

CStatus MountVersionShadowHook::write(
    std::uint64_t /*handle*/, std::uint64_t /*offset*/,
    std::span<const std::uint8_t> /*data*/) const noexcept {
  return CStatus::failure(ClusterErrc::read_only_fs, "cannot write to virtual .hfs handle");
}

CStatus MountVersionShadowHook::setattr(InodeId ino) const noexcept {
  return is_virtual(ino)
             ? CStatus::failure(ClusterErrc::read_only_fs, "cannot setattr virtual .hfs inode")
             : CStatus::failure(ClusterErrc::not_supported, "setattr handled by live namespace");
}

CStatus MountVersionShadowHook::truncate(InodeId ino, std::uint64_t /*size*/) const noexcept {
  return is_virtual(ino)
             ? CStatus::failure(ClusterErrc::read_only_fs, "cannot truncate virtual .hfs inode")
             : CStatus::failure(ClusterErrc::not_supported, "truncate handled by live namespace");
}

CStatus MountVersionShadowHook::unlink(InodeId parent_ino, std::string_view name) const noexcept {
  if (is_virtual(parent_ino) || is_shadow_entry_name(name))
    return CStatus::failure(ClusterErrc::read_only_fs, "cannot unlink inside .hfs virtual tree");
  return CStatus::failure(ClusterErrc::not_supported, "unlink handled by live namespace");
}

CStatus MountVersionShadowHook::rename(
    InodeId old_parent, std::string_view old_name,
    InodeId new_parent, std::string_view new_name) const noexcept {
  if (is_virtual(old_parent) || is_virtual(new_parent) ||
      is_shadow_entry_name(old_name) || is_shadow_entry_name(new_name)) {
    return CStatus::failure(ClusterErrc::read_only_fs, "cannot rename .hfs virtual entries");
  }
  return CStatus::failure(ClusterErrc::not_supported, "rename handled by live namespace");
}

VirtualTableStats MountVersionShadowHook::virtual_table_stats() const {
  std::lock_guard lock(impl_->mu);
  std::size_t pinned = 0;
  for (const auto& [_, slot] : impl_->by_ino)
    if (slot.node.open_handle_count > 0) ++pinned;
  return VirtualTableStats{
      impl_->capacity, impl_->by_ino.size(), pinned, impl_->open_handles.size(),
      impl_->total_evictions, impl_->collision_probes, impl_->next_generation};
}

RangeCloneStats MountVersionShadowHook::range_clone_stats() const {
  std::lock_guard lock(impl_->mu);
  return impl_->clone_stats;
}

std::optional<VirtualNodeKey> MountVersionShadowHook::inspect_virtual_key(
    InodeId virtual_ino) const {
  std::lock_guard lock(impl_->mu);
  const auto it = impl_->by_ino.find(virtual_ino);
  if (it == impl_->by_ino.end()) return std::nullopt;
  return it->second.node.key;
}

}  // namespace harnessfs::versioning
