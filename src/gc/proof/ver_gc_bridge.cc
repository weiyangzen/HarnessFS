#include <harnessfs/gc/proof/ver_gc_bridge.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <utility>
namespace harnessfs::gc::proof {
namespace {
using namespace_core::CfId;
using namespace_core::InodeKindV2;
using namespace_core::InodeRecordV2;
using namespace_core::KvBytes;
using namespace_core::KvReader;
using namespace_core::OverlayDescriptorV21;
using namespace_core::OverlayDirManager;
using namespace_core::OverlayState;
using namespace_core::ScopedKvAccessor;
using namespace_core::UnifiedMetadataStateMachine;
using PE = platform::ports::PortErrc;
template <class T>
using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::Bytes;
using namespace namespace_core::kv_codec;
// Tags in cf_version_refs strictly disjoint from VER-003 (0x01..0x09)
// and Wave-6 reserved range (0x40..0x48).
constexpr std::uint8_t kTagGcTombstoneV2 = 0x30;
constexpr std::uint8_t kTagGcSubMagic[4] = {'H', 'F', 'G', 'T'};
constexpr std::uint8_t kGcSubOpRegisterTombstone = 1;
constexpr std::uint8_t kGcSubOpAuthorizeDelete = 2;
constexpr std::uint8_t kGcSubOpMarkErased = 3;
constexpr std::uint8_t kCfInodeRecTag = 0x01;
constexpr std::uint8_t kCfInodeHistTag = 0x03;
constexpr std::uint8_t kCfOpenPinSessionTag = 0x01;
constexpr std::uint8_t kCfOpenPinDirtyRootTag = 0x03;
template <class Arr>
bool all_zero_bytes(const Arr& arr) noexcept {
  return std::all_of(arr.begin(), arr.end(), [](auto b) { return b == 0; }); }
KvBytes tombstone_key(const ObjectGeneration& target) {
  KvBytes k;
  append_u8(k, kTagGcTombstoneV2);
  append_raw(k, target.content_id);
  append_be64(k, target.generation);
  return k; }
KvBytes encode_tombstone_ledger(const TombstoneLedgerRecordV2& rec) {
  KvBytes out;
  append_raw(out, rec.target.content_id);
  append_le64(out, rec.target.generation);
  append_le64(out, rec.tombstone_seq);
  append_le64(out, rec.not_before_seq);
  append_le64(out, rec.cluster_epoch);
  append_le64(out, rec.authorized_commit_seq);
  append_u8(out, rec.authorized ? 1U : 0U);
  append_u8(out, rec.erased ? 1U : 0U);
  return out; }
std::optional<TombstoneLedgerRecordV2> decode_tombstone_ledger(std::span<const std::byte> raw) {
  if (raw.size() != 32 + 8 * 5 + 2) return std::nullopt;
  TombstoneLedgerRecordV2 rec;
  std::size_t off = 0;
  for (auto& b : rec.target.content_id) {
    b = std::to_integer<std::uint8_t>(raw[off++]); }
  std::uint8_t auth_b = 0;
  std::uint8_t er_b = 0;
  if (!read_le64(raw, off, rec.target.generation) || !read_le64(raw, off, rec.tombstone_seq) ||
      !read_le64(raw, off, rec.not_before_seq) || !read_le64(raw, off, rec.cluster_epoch) ||
      !read_le64(raw, off, rec.authorized_commit_seq) || !read_u8(raw, off, auth_b) || !read_u8(raw, off, er_b) ||
      off != raw.size()) { return std::nullopt; }
  rec.authorized = (auth_b != 0);
  rec.erased = (er_b != 0);
  return rec; }
void put_u64_le(Bytes& b, std::uint64_t v) {
  for (unsigned s = 0; s < 64; s += 8) {
    b.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); } }
bool get_u64_le(std::span<const std::uint8_t> b, std::size_t& off, std::uint64_t& out) {
  if (b.size() - off < 8) return false;
  out = 0;
  for (unsigned s = 0; s < 64; s += 8) {
    out |= static_cast<std::uint64_t>(b[off++]) << s; }
  return true; }
PR<Bytes> fail_resurrection(std::string msg) {
  auto err = platform::ports::make_port_error(PE::conflict, std::move(msg), static_cast<std::uint64_t>(ESTALE));
  err.sys_errno = ESTALE;
  return PR<Bytes>::failure(std::move(err)); }
std::optional<platform::ports::ManifestBlockLookup> read_block_from_kv(
    const KvReader& reader, const Digest256& block_id) {
  KvBytes k;
  append_u8(k, 0x10U);
  append_raw(k, block_id);
  auto raw = reader.get(CfId::cf_inodes, k);
  if (!raw || !raw.value().has_value() || raw.value()->size() < 8) { return std::nullopt; }
  std::size_t off = 0;
  std::uint64_t gen = 0;
  (void)read_le64(*raw.value(), off, gen);
  std::vector<std::uint8_t> framed;
  framed.reserve(raw.value()->size() - off);
  for (std::size_t i = off; i < raw.value()->size(); ++i) {
    framed.push_back(std::to_integer<std::uint8_t>((*raw.value())[i])); }
  auto dec = format::decode_manifest_block_v2(framed);
  if (!dec) return std::nullopt;
  return platform::ports::ManifestBlockLookup{
      block_id, gen, std::move(dec).value()}; }
}  // namespace
UnifiedVersionGcBridgeV2::UnifiedVersionGcBridgeV2(UnifiedVersionGcBridgeConfigV2 config) : cfg_(std::move(config)),
      cluster_epoch_(cfg_.initial_cluster_epoch), reader_epoch_(cfg_.initial_reader_epoch),
      grace_drained_epoch_(cfg_.initial_grace_drained_epoch) {
  if (all_zero_bytes(cfg_.gc_client_uuid)) {
    cfg_.gc_client_uuid[0] = 0x48;
    cfg_.gc_client_uuid[1] = 0x46;
    cfg_.gc_client_uuid[2] = 0x47;
    cfg_.gc_client_uuid[3] = 0x50; } }
void UnifiedVersionGcBridgeV2::advance_reader_epoch(std::uint64_t new_reader_epoch) noexcept {
  if (new_reader_epoch > 0) reader_epoch_.store(new_reader_epoch); }
void UnifiedVersionGcBridgeV2::advance_grace_drained_epoch(std::uint64_t drained_epoch) noexcept {
  grace_drained_epoch_.store(drained_epoch); }
void UnifiedVersionGcBridgeV2::set_cluster_epoch(std::uint64_t cluster_epoch) noexcept {
  if (cluster_epoch > 0) cluster_epoch_.store(cluster_epoch); }
void UnifiedVersionGcBridgeV2::set_activation_phase(FeatureActivationPhaseV2 phase) noexcept {
  activation_phase_.store(phase); }
void UnifiedVersionGcBridgeV2::set_committed_feature_mask_override(std::optional<std::uint64_t> mask) noexcept {
  std::lock_guard lock(mu_);
  feature_mask_override_ = mask; }
void UnifiedVersionGcBridgeV2::pin_staged_or_locator_object(const ObjectGeneration& obj) {
  std::lock_guard lock(mu_);
  pinned_locator_objects_.insert({obj.content_id, obj.generation}); }
void UnifiedVersionGcBridgeV2::unpin_staged_or_locator_object(const ObjectGeneration& obj) {
  std::lock_guard lock(mu_);
  pinned_locator_objects_.erase({obj.content_id, obj.generation}); }
std::uint64_t UnifiedVersionGcBridgeV2::committed_feature_mask()
    const noexcept {
  {
    std::lock_guard lock(mu_);
    if (feature_mask_override_.has_value()) { return *feature_mask_override_; } }
  if (!cfg_.state_machine) { return format::kCommunityV2FullMask; }
  return cfg_.state_machine->super_state().committed_feature_mask; }
FeatureActivationPhaseV2 UnifiedVersionGcBridgeV2::activation_phase()
    const noexcept { return activation_phase_.load(); }
std::uint64_t UnifiedVersionGcBridgeV2::current_cluster_epoch()
    const noexcept { return cluster_epoch_.load(); }
bool UnifiedVersionGcBridgeV2::is_tombstoned(const ObjectGeneration& target) const {
  if (!cfg_.state_machine || all_zero_bytes(target.content_id) || target.generation == 0) { return false; }
  auto raw = cfg_.state_machine->kv_engine()->get(CfId::cf_version_refs, tombstone_key(target));
  return raw && raw.value().has_value(); }
StatusV2 UnifiedVersionGcBridgeV2::check_object_no_resurrection(const ObjectGeneration& target) const {
  if (is_tombstoned(target)) { return StatusV2::failure(ErrcV2::resurrection_denied, ESTALE); }
  return StatusV2::success(); }
StatusV2 UnifiedVersionGcBridgeV2::check_manifest_tree_resurrection(
    const KvReader& reader, const Digest256& root_id, std::set<Digest256>& visited_blocks) const {
  if (all_zero_bytes(root_id) || !visited_blocks.insert(root_id).second) { return StatusV2::success(); }
  auto check_tomb = [&](const ObjectGeneration& obj) -> bool {
    auto raw = reader.get(CfId::cf_version_refs, tombstone_key(obj));
    return raw && raw.value().has_value(); };
  std::optional<platform::ports::ManifestBlockLookup> blk_lookup;
  if (cfg_.manifest_store != nullptr) {
    if (auto r = cfg_.manifest_store->read_manifest_block(root_id, 0)) {
      blk_lookup = std::move(r).value(); } }
  if (!blk_lookup) {
    blk_lookup = read_block_from_kv(reader, root_id); }
  if (blk_lookup.has_value()) {
    const std::uint64_t bgen = blk_lookup->generation == 0 ? 1ULL : blk_lookup->generation;
    if (check_tomb({root_id, bgen}) || check_tomb({root_id, 1ULL})) {
      return StatusV2::failure(ErrcV2::resurrection_denied, ESTALE); }
    if (blk_lookup->block.kind == format::ManifestBlockKindV2::leaf) {
      for (const auto& ext : blk_lookup->block.extents) {
        if (check_tomb({ext.content_id, ext.object_generation})) {
          return StatusV2::failure(ErrcV2::resurrection_denied, ESTALE); } }
    } else {
      for (const auto& ch : blk_lookup->block.children) {
        if (auto st = check_manifest_tree_resurrection(reader, ch.object_id, visited_blocks);
            !st) { return st; } } }
  } else if (check_tomb({root_id, 1ULL})) { return StatusV2::failure(ErrcV2::resurrection_denied, ESTALE); }
  return StatusV2::success(); }
StatusV2 UnifiedVersionGcBridgeV2::check_manifest_no_resurrection(const Digest256& manifest_root) const {
  if (!cfg_.state_machine || all_zero_bytes(manifest_root)) { return StatusV2::success(); }
  std::set<Digest256> visited;
  return check_manifest_tree_resurrection(*cfg_.state_machine->kv_engine(), manifest_root, visited); }
bool UnifiedVersionGcBridgeV2::manifest_tree_references_target(const KvReader& reader, const Digest256& root_id,
    const ObjectGeneration& target, std::set<Digest256>& visited_blocks) const {
  (void)reader;
  if (all_zero_bytes(root_id)) return false;
  if (root_id == target.content_id) {
    if (cfg_.manifest_store != nullptr) {
      if (auto r = cfg_.manifest_store->read_manifest_block(root_id, 0)) {
        const std::uint64_t g = r.value().generation == 0 ? 1ULL : r.value().generation;
        if (g == target.generation || target.generation == 1ULL) return true;
      } else if (target.generation == 1ULL) { return true; }
    } else if (target.generation == 1ULL) { return true; } }
  if (!visited_blocks.insert(root_id).second) return false;
  std::optional<platform::ports::ManifestBlockLookup> blk_lookup;
  if (cfg_.manifest_store != nullptr) {
    if (auto r = cfg_.manifest_store->read_manifest_block(root_id, 0)) {
      blk_lookup = std::move(r).value(); } }
  if (!blk_lookup) {
    blk_lookup = read_block_from_kv(reader, root_id); }
  if (!blk_lookup.has_value()) return false;
  const std::uint64_t bgen = blk_lookup->generation == 0 ? 1ULL : blk_lookup->generation;
  if (root_id == target.content_id && bgen == target.generation) { return true; }
  if (blk_lookup->block.kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : blk_lookup->block.extents) {
      if (ext.content_id == target.content_id && ext.object_generation == target.generation) { return true; } }
    return false; }
  for (const auto& ch : blk_lookup->block.children) {
    if (manifest_tree_references_target(reader, ch.object_id, target, visited_blocks)) { return true; } }
  return false; }
class BufferedScanKvReader final : public namespace_core::KvReader {
 public:
  explicit BufferedScanKvReader(const namespace_core::KvReader& inner) noexcept : inner_(inner) {}
  [[nodiscard]] platform::ports::Result<std::optional<namespace_core::KvBytes>> get(
      namespace_core::CfId cf, std::span<const std::byte> key) const override {
    return inner_.get(cf, key);
  }
  [[nodiscard]] platform::ports::Status scan_prefix(
      namespace_core::CfId cf, std::span<const std::byte> prefix, const ScanVisitor& visitor) const override {
    if (!visitor) return platform::ports::Status::failure(platform::ports::PortErrc::invalid_argument, "bad scan");
    std::vector<std::pair<namespace_core::KvBytes, namespace_core::KvBytes>> rows;
    auto st = inner_.scan_prefix(cf, prefix, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
      rows.emplace_back(namespace_core::KvBytes(k.begin(), k.end()), namespace_core::KvBytes(v.begin(), v.end()));
      return true;
    });
    if (!st) return st;
    for (const auto& [k, v] : rows) {
      if (!visitor(k, v)) break;
    }
    return platform::ports::Status::success();
  }
 private:
  const namespace_core::KvReader& inner_;
};

class BufferedScopedKvAccessor final : public namespace_core::ScopedKvAccessor {
 public:
  explicit BufferedScopedKvAccessor(namespace_core::ScopedKvAccessor& inner) noexcept
      : inner_(inner), reader_(inner.reader()) {}
  [[nodiscard]] const namespace_core::KvReader& reader() const noexcept override { return reader_; }
  [[nodiscard]] platform::ports::Status put_versioning_cf(
      namespace_core::CfId cf, std::span<const std::byte> k, std::span<const std::byte> v) override {
    return inner_.put_versioning_cf(cf, k, v);
  }
  [[nodiscard]] platform::ports::Status del_versioning_cf(
      namespace_core::CfId cf, std::span<const std::byte> k) override {
    return inner_.del_versioning_cf(cf, k);
  }
  [[nodiscard]] platform::ports::Status put_overlay_cf(
      std::span<const std::byte> k, std::span<const std::byte> v) override {
    return inner_.put_overlay_cf(k, v);
  }
  [[nodiscard]] platform::ports::Status del_overlay_cf(std::span<const std::byte> k) override {
    return inner_.del_overlay_cf(k);
  }
  [[nodiscard]] platform::ports::Status update_inode_version_fields(
      platform::ports::InodeId ino, const namespace_core::InodeVersionFieldsUpdate& u, std::uint64_t seq) override {
    return inner_.update_inode_version_fields(ino, u, seq);
  }
  [[nodiscard]] platform::ports::Result<namespace_core::InodeRecordV2> read_inode(
      platform::ports::InodeId ino) const override {
    return inner_.read_inode(ino);
  }
 private:
  namespace_core::ScopedKvAccessor& inner_;
  BufferedScanKvReader reader_;
};

FrozenReachabilityScanV2
UnifiedVersionGcBridgeV2::compute_six_fences_unlocked(const KvReader& raw_reader, const TombstoneV2& tombstone,
    std::uint64_t frozen_seq, const Digest256& state_digest) const {
  const BufferedScanKvReader reader(raw_reader);
  FrozenReachabilityScanV2 scan;
  scan.target = tombstone.target;
  scan.tombstone_seq = tombstone.tombstone_seq;
  scan.cluster_epoch = cluster_epoch_.load();
  scan.frozen_seq = frozen_seq == 0 ? 1ULL : frozen_seq;
  scan.reader_epoch = reader_epoch_.load();
  scan.grace_drained_epoch = grace_drained_epoch_.load();
  scan.state_digest = state_digest;
  if (all_zero_bytes(scan.state_digest)) {
    scan.state_digest[0] = 0x01; }
  for (auto& f : scan.fences) {
    f.checked_at_sequence = scan.frozen_seq;
    f.references = 0; }
  std::map<Digest256, bool> root_cache;
  auto root_reaches_target = [&](const Digest256& root) -> bool {
    if (all_zero_bytes(root)) return false;
    if (auto it = root_cache.find(root); it != root_cache.end()) { return it->second; }
    std::set<Digest256> visited;
    const bool hit = manifest_tree_references_target(reader, root, tombstone.target, visited);
    root_cache.emplace(root, hit);
    return hit; };
  // Collect all canonical inodes once for directory_versions + file_versions + snapshots.
  std::map<platform::ports::InodeId, InodeRecordV2> live_inodes;
  {
    KvBytes ipfx;
    append_u8(ipfx, kCfInodeRecTag);
    (void)reader.scan_prefix(CfId::cf_inodes, ipfx,
        [&](std::span<const std::byte>, std::span<const std::byte> val) {
          if (auto dec = UnifiedMetadataStateMachine::decode_inode(val)) {
            live_inodes.emplace(dec.value().ino, std::move(dec).value()); }
          return true;
        }); }
  // Collect per-inode history once for O(inodes) snapshot evaluation.
  struct HistPoint {
    std::uint64_t seq{};
    bool reclaimed{false};
    Digest256 manifest_root{};
    Digest256 history_chain_root{}; };
  std::map<platform::ports::InodeId, std::vector<HistPoint>> inode_hist;
  {
    KvBytes hpfx;
    append_u8(hpfx, kCfInodeHistTag);
    (void)reader.scan_prefix(CfId::cf_dentries, hpfx,
        [&](std::span<const std::byte> key, std::span<const std::byte> val) {
          if (key.size() != 17) return true;
          std::size_t off = 1;
          platform::ports::InodeId ino = 0;
          std::uint64_t seq = 0;
          if (!read_be64(key, off, ino) || !read_be64(key, off, seq)) { return true; }
          HistPoint pt{};
          pt.seq = seq;
          if (val.empty()) {
            pt.reclaimed = true;
          } else if (auto dec = UnifiedMetadataStateMachine::decode_inode(val)) {
            pt.manifest_root = dec.value().manifest_root;
            pt.history_chain_root = dec.value().history_chain_root;
          } else { return true; }
          inode_hist[ino].push_back(pt);
          return true;
        }); }
  auto count_snapshot_at_seq = [&](std::uint64_t snap_seq) -> std::uint64_t {
    std::uint64_t hits = 0;
    std::set<platform::ports::InodeId> seen_inos;
    for (const auto& [ino, pts] : inode_hist) {
      seen_inos.insert(ino);
      const HistPoint* best = nullptr;
      for (const auto& pt : pts) {
        if (pt.seq <= snap_seq && (best == nullptr || pt.seq >= best->seq)) {
          best = &pt; } }
      if (best != nullptr && !best->reclaimed) {
        if (root_reaches_target(best->manifest_root) || best->history_chain_root == tombstone.target.content_id) {
          ++hits; } } }
    for (const auto& [ino, rec] : live_inodes) {
      if (seen_inos.contains(ino)) continue;
      if (rec.changed_seq <= snap_seq && (root_reaches_target(rec.manifest_root) ||
           rec.history_chain_root == tombstone.target.content_id)) {
        ++hits; } }
    return hits; };
  // Fence 0: snapshots (user + internal overlay base snapshots).
  if (cfg_.snapshot_catalog != nullptr) {
    if (auto snaps =
            cfg_.snapshot_catalog->list_snapshots(reader, /*include_internal=*/true)) {
      for (const auto& s : snaps.value()) {
        if (s.refcount > 0) {
          scan.fence(GcFenceSlotV2::snapshots).references += count_snapshot_at_seq(s.namespace_seq); } } } }
  // Fence 1: open_pins (active canonical/overlay open pins + dirty roots).
  {
    KvBytes spfx;
    append_u8(spfx, kCfOpenPinSessionTag);
    (void)reader.scan_prefix(CfId::cf_open_pins, spfx,
        [&](std::span<const std::byte> key, std::span<const std::byte> val) {
          if (key.size() != 25 || val.size() < 16) return true;
          std::size_t off = 0;
          platform::ports::InodeId ino = 0;
          if (!read_le64(val, off, ino)) return true;
          if (auto it = live_inodes.find(ino); it != live_inodes.end()) {
            if (root_reaches_target(it->second.manifest_root)) {
              ++scan.fence(GcFenceSlotV2::open_pins).references; }
          } else if (platform::cluster::is_overlay_exposed_inode(ino) && cfg_.snapshot_catalog != nullptr) {
            OverlayDirManager ov;
            if (auto r = ov.getattr(reader, *cfg_.snapshot_catalog, ino)) {
              if (root_reaches_target(r.value().manifest_root)) {
                ++scan.fence(GcFenceSlotV2::open_pins).references; } } }
          return true;
        });
    KvBytes dpfx;
    append_u8(dpfx, kCfOpenPinDirtyRootTag);
    (void)reader.scan_prefix(CfId::cf_open_pins, dpfx,
        [&](std::span<const std::byte> key, std::span<const std::byte> val) {
          std::size_t koff = 1;
          std::uint64_t dseq = 0;
          if (key.size() == 17 && read_be64(key, koff, dseq)) {
            if (dseq > scan.frozen_seq) {
              ++scan.fence(GcFenceSlotV2::open_pins).references;
              return true; } }
          if (val.size() >= 40) {
            Digest256 rid{};
            for (std::size_t i = 0; i < 32; ++i) {
              rid[i] = std::to_integer<std::uint8_t>(val[8 + i]); }
            if (root_reaches_target(rid)) {
              ++scan.fence(GcFenceSlotV2::open_pins).references; } }
          return true;
        }); }
  // Fence 2: open_version_pins (session-bound historical version pins).
  if (cfg_.version_catalog != nullptr) {
    if (auto vpins = cfg_.version_catalog->list_open_version_pins(reader)) {
      for (const auto& vp : vpins.value()) {
        if (auto ver = cfg_.version_catalog->get_version(reader, vp.ino, vp.version_id);
            ver && ver.value().has_value()) {
          if (root_reaches_target(ver.value()->manifest_root)) {
            ++scan.fence(GcFenceSlotV2::open_version_pins).references; } }
        if (auto cold = cfg_.version_catalog->list_cold_history_blocks(reader, vp.ino)) {
          for (const auto& cid : cold.value()) {
            if (cid == tombstone.target.content_id) {
              ++scan.fence(GcFenceSlotV2::open_version_pins).references; } } } } } }
  // Fence 3: directory_versions (live canonical inodes with nlink>0, active or
  // ungraced overlays, and archived unlinked directory entries).
  std::set<platform::ports::InodeId> versioned_inos;
  for (const auto& [ino, rec] : live_inodes) {
    versioned_inos.insert(ino);
    if (rec.nlink > 0 && root_reaches_target(rec.manifest_root)) {
      ++scan.fence(GcFenceSlotV2::directory_versions).references; }
    if (rec.kind == InodeKindV2::directory && cfg_.version_catalog != nullptr) {
      if (auto arch = cfg_.version_catalog->list_archived_unlinks(reader, ino)) {
        for (const auto& ae : arch.value()) {
          versioned_inos.insert(ae.ino);
          if (root_reaches_target(ae.manifest_root)) {
            ++scan.fence(GcFenceSlotV2::directory_versions).references; } } } } }
  {
    const KvBytes sample_dk = OverlayDirManager::descriptor_key(1);
    if (!sample_dk.empty()) {
      KvBytes opfx{sample_dk[0]};
      (void)reader.scan_prefix(CfId::cf_overlays, opfx,
          [&](std::span<const std::byte>, std::span<const std::byte> val) {
            if (auto desc = OverlayDirManager::decode_descriptor(val)) {
              if (desc.value().state != OverlayState::retired || desc.value().retire_grace_seq > scan.frozen_seq) {
                scan.fence(GcFenceSlotV2::directory_versions).references +=
                    count_snapshot_at_seq(desc.value().base_snapshot_seq); } }
            return true;
          }); } }
  // Fence 4: file_versions (hot versions, named tags/branches, cold 'HFVH' chains).
  if (cfg_.version_catalog != nullptr) {
    for (const auto ino : versioned_inos) {
      if (auto vers = cfg_.version_catalog->list_versions(reader, ino)) {
        for (const auto& vr : vers.value()) {
          if (root_reaches_target(vr.manifest_root)) {
            ++scan.fence(GcFenceSlotV2::file_versions).references; } } }
      if (auto refs = cfg_.version_catalog->list_refs(reader, ino)) {
        for (const auto& rf : refs.value()) {
          if (auto vr = cfg_.version_catalog->get_version(reader, ino, rf.version_id);
              vr && vr.value().has_value() && root_reaches_target(vr.value()->manifest_root)) {
            ++scan.fence(GcFenceSlotV2::file_versions).references; } } }
      if (auto cold = cfg_.version_catalog->list_cold_history_blocks(reader, ino)) {
        for (const auto& cid : cold.value()) {
          if (cid == tombstone.target.content_id) {
            ++scan.fence(GcFenceSlotV2::file_versions).references; } } } } }
  // Fence 5: manifests_and_locators (active staging/locator pins + unsealed stages).
  {
    std::lock_guard lock(mu_);
    if (pinned_locator_objects_.contains({tombstone.target.content_id, tombstone.target.generation})) {
      ++scan.fence(GcFenceSlotV2::manifests_and_locators).references; } }
  return scan; }
void UnifiedVersionGcBridgeV2::attach_to_state_machine() {
  if (!cfg_.state_machine) return;
  auto& sm = *cfg_.state_machine;
  using Op = format::RaftCommandKindV2;
  // 1. Register publish_manifest (opcode 5) enforcing anti-resurrection on root.
  sm.register_command_handler(static_cast<std::uint16_t>(Op::publish_manifest),
      [this](const platform::ports::MetadataApplyRequest& req,
             ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        if (req.command.body.size() < 40) { return PR<Bytes>::failure(PE::invalid_argument,
                                    "short publish_manifest"); }
        std::size_t off = 0;
        platform::ports::InodeId ino = 0;
        (void)get_u64_le(req.command.body, off, ino);
        Digest256 root{};
        std::copy_n(req.command.body.begin() + 8, 32, root.begin());
        std::set<Digest256> visited;
        if (!check_manifest_tree_resurrection(kv.reader(), root, visited)) { return fail_resurrection(
              "anti-resurrection: publish_manifest references tombstoned object"); }
        namespace_core::InodeVersionFieldsUpdate upd;
        upd.manifest_root = root;
        if (auto st = kv.update_inode_version_fields(ino, upd, seq); !st) { return PR<Bytes>::failure(st.error()); }
        return PR<Bytes>::success({});
      });
  // 2. Register GC Raft sub-commands under acknowledge_result_floor (opcode 6).
  sm.register_command_handler(static_cast<std::uint16_t>(Op::acknowledge_result_floor),
      [this](const platform::ports::MetadataApplyRequest& req,
             ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        const auto& body = req.command.body;
        if (body.size() < 5 || std::memcmp(body.data(), kTagGcSubMagic, 4) != 0) { return PR<Bytes>::success({}); }
        const std::uint8_t sub_op = body[4];
        std::size_t off = 5;
        ObjectGeneration target{};
        if (body.size() < off + 40) { return PR<Bytes>::failure(PE::invalid_argument, "short HFGT target"); }
        std::copy_n(body.begin() + static_cast<std::ptrdiff_t>(off), 32, target.content_id.begin());
        off += 32;
        (void)get_u64_le(body, off, target.generation);
        if (sub_op == kGcSubOpRegisterTombstone) {
          std::uint64_t not_before = 0;
          std::uint64_t c_epoch = 0;
          if (!get_u64_le(body, off, not_before) || !get_u64_le(body, off, c_epoch)) {
            return PR<Bytes>::failure(PE::invalid_argument, "short tombstone"); }
          TombstoneV2 probe{target, seq, std::max(seq, not_before), c_epoch, 1};
          Digest256 dummy_d{};
          dummy_d[0] = 1;
          const auto scan = compute_six_fences_unlocked(kv.reader(), probe, seq, dummy_d);
          for (const auto& f : scan.fences) {
            if (f.references != 0) { return PR<Bytes>::failure(
                  PE::conflict, "cannot tombstone currently reachable object"); } }
          TombstoneLedgerRecordV2 rec;
          if (auto ex = kv.reader().get(CfId::cf_version_refs, tombstone_key(target));
              ex && ex.value().has_value()) {
            if (auto dec = decode_tombstone_ledger(*ex.value())) {
              rec = *dec; }
          } else {
            rec.target = target;
            rec.tombstone_seq = seq;
            rec.not_before_seq = std::max(seq, not_before);
            rec.cluster_epoch = c_epoch; }
          const auto enc = encode_tombstone_ledger(rec);
          if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, tombstone_key(target), enc);
              !st) { return PR<Bytes>::failure(st.error()); }
          Bytes resp;
          put_u64_le(resp, rec.tombstone_seq);
          put_u64_le(resp, rec.not_before_seq);
          return PR<Bytes>::success(std::move(resp)); }
        if (sub_op == kGcSubOpAuthorizeDelete) {
          std::uint64_t t_seq = 0;
          std::uint64_t nb_seq = 0;
          std::uint64_t c_epoch = 0;
          std::uint64_t req_grace = 0;
          if (!get_u64_le(body, off, t_seq) || !get_u64_le(body, off, nb_seq) || !get_u64_le(body, off, c_epoch) ||
              !get_u64_le(body, off, req_grace)) {
            return PR<Bytes>::failure(PE::invalid_argument, "short authorize"); }
          TombstoneV2 tomb{target, t_seq, nb_seq, c_epoch, req_grace};
          Digest256 dummy_d{};
          dummy_d[0] = 1;
          const auto live_scan = compute_six_fences_unlocked(kv.reader(), tomb, seq, dummy_d);
          if (validate_scan_v2(tomb, live_scan) != ErrcV2::none) { return PR<Bytes>::failure(PE::conflict,
                "object became reachable or grace insufficient before commit"); }
          TombstoneLedgerRecordV2 rec{};
          rec.target = target;
          rec.tombstone_seq = t_seq;
          rec.not_before_seq = nb_seq;
          rec.cluster_epoch = c_epoch;
          rec.authorized_commit_seq = seq;
          rec.authorized = true;
          if (auto ex = kv.reader().get(CfId::cf_version_refs, tombstone_key(target));
              ex && ex.value().has_value()) {
            if (auto dec = decode_tombstone_ledger(*ex.value())) {
              rec.erased = dec->erased; } }
          const auto enc = encode_tombstone_ledger(rec);
          if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, tombstone_key(target), enc);
              !st) { return PR<Bytes>::failure(st.error()); }
          Bytes resp;
          put_u64_le(resp, seq);
          return PR<Bytes>::success(std::move(resp)); }
        if (sub_op == kGcSubOpMarkErased) {
          TombstoneLedgerRecordV2 rec{};
          rec.target = target;
          rec.tombstone_seq = seq;
          rec.not_before_seq = seq;
          rec.cluster_epoch = cluster_epoch_.load();
          rec.authorized_commit_seq = seq;
          rec.authorized = true;
          rec.erased = true;
          if (auto ex = kv.reader().get(CfId::cf_version_refs, tombstone_key(target));
              ex && ex.value().has_value()) {
            if (auto dec = decode_tombstone_ledger(*ex.value())) {
              rec = *dec;
              rec.erased = true; } }
          const auto enc = encode_tombstone_ledger(rec);
          if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, tombstone_key(target), enc);
              !st) { return PR<Bytes>::failure(st.error()); }
          return PR<Bytes>::success({}); }
        return PR<Bytes>::failure(PE::invalid_argument, "unknown HFGT sub_op");
      });
  // 3. Wrap VersionCatalog mutation opcodes (10, 11, 14, 18) with Raft-atomic
  // Anti-Resurrection checks if VersionCatalog is attached.
  if (cfg_.version_catalog != nullptr) {
    auto wrap_vid = [](PR<Digest256> r) -> PR<Bytes> {
      if (!r) return PR<Bytes>::failure(r.error());
      return PR<Bytes>::success(Bytes(r.value().begin(), r.value().end())); };
    sm.register_command_handler(static_cast<std::uint16_t>(Op::commit_version),
        [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& raw_kv,
                         std::uint64_t seq) -> PR<Bytes> {
          BufferedScopedKvAccessor kv(raw_kv);
          auto cmd = versioning::VersionCatalog::decode_commit_body(req.command.body);
          if (!cmd) return PR<Bytes>::failure(cmd.error());
          std::set<Digest256> visited;
          if (!check_manifest_tree_resurrection(kv.reader(), cmd.value().manifest_root, visited)) {
            return fail_resurrection("anti-resurrection: commit_version references tombstoned extent"); }
          return wrap_vid(cfg_.version_catalog->commit_version(cmd.value(), req.scope.cluster_uuid, kv, seq));
        });
    sm.register_command_handler(static_cast<std::uint16_t>(Op::restore_version),
        [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& raw_kv,
                         std::uint64_t seq) -> PR<Bytes> {
          BufferedScopedKvAccessor kv(raw_kv);
          auto cmd = versioning::VersionCatalog::decode_restore_body(req.command.body);
          if (!cmd) return PR<Bytes>::failure(cmd.error());
          if (auto tv = cfg_.version_catalog->get_version(
                  kv.reader(), cmd.value().target_ino, cmd.value().target_vid);
              tv && tv.value().has_value()) {
            std::set<Digest256> visited;
            if (!check_manifest_tree_resurrection(kv.reader(), tv.value()->manifest_root, visited)) {
              return fail_resurrection("anti-resurrection: restore_version references tombstoned extent"); } }
          return wrap_vid(cfg_.version_catalog->restore_version(cmd.value(), req.scope.cluster_uuid, kv, seq));
        });
    sm.register_command_handler(static_cast<std::uint16_t>(Op::set_version_ref),
        [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& raw_kv,
                         std::uint64_t seq) -> PR<Bytes> {
          BufferedScopedKvAccessor kv(raw_kv);
          auto cmd = versioning::VersionCatalog::decode_set_ref_body(req.command.body);
          if (!cmd) return PR<Bytes>::failure(cmd.error());
          if (auto tv = cfg_.version_catalog->get_version(kv.reader(), cmd.value().ino, cmd.value().target_vid);
              tv && tv.value().has_value()) {
            std::set<Digest256> visited;
            if (!check_manifest_tree_resurrection(kv.reader(), tv.value()->manifest_root, visited)) {
              return fail_resurrection("anti-resurrection: set_version_ref references tombstoned extent"); } }
          return wrap_vid(cfg_.version_catalog->set_version_ref(cmd.value(), req.scope.cluster_uuid, kv, seq));
        });
    sm.register_command_handler(static_cast<std::uint16_t>(Op::cow_fork_file),
        [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& raw_kv,
                         std::uint64_t seq) -> PR<Bytes> {
          BufferedScopedKvAccessor kv(raw_kv);
          Bytes raw = req.command.body;
          if (raw.size() >= 40) {
            std::size_t off = 0;
            platform::ports::InodeId src_ino = 0;
            (void)get_u64_le(raw, off, src_ino);
            Digest256 src_vid{};
            std::copy_n(raw.begin() + 8, 32, src_vid.begin());
            Digest256 mroot{};
            if (!all_zero_bytes(src_vid)) {
              if (auto tv = cfg_.version_catalog->get_version(kv.reader(), src_ino, src_vid);
                  tv && tv.value().has_value()) {
                mroot = tv.value()->manifest_root; }
            } else if (auto ino_rec = kv.read_inode(src_ino)) {
              mroot = ino_rec.value().manifest_root; }
            std::set<Digest256> visited;
            if (!check_manifest_tree_resurrection(kv.reader(), mroot, visited)) { return fail_resurrection(
                  "anti-resurrection: cow_fork_file references tombstoned extent"); } }
          // Delegate via VersionCatalog::cow_fork_file decoded fields.
          if (raw.size() != 8 + 32 + 8 + 8 + 1) { return PR<Bytes>::failure(PE::invalid_argument,
                                      "invalid cow_fork_file"); }
          versioning::CowForkFileCommandV2 c{};
          std::size_t off = 0;
          (void)get_u64_le(raw, off, c.src_ino);
          std::copy_n(raw.begin() + 8, 32, c.src_vid.begin());
          off = 40;
          (void)get_u64_le(raw, off, c.dst_ino);
          (void)get_u64_le(raw, off, c.created_ns);
          c.flush_src = (raw[56] != 0);
          return wrap_vid(cfg_.version_catalog->cow_fork_file(c, req.scope.cluster_uuid, kv, seq));
        }); } }
std::uint64_t UnifiedVersionGcBridgeV2::next_raft_seq_and_req(std::uint64_t& req_seq_out) const {
  req_seq_out = next_req_seq_.fetch_add(1);
  if (!cfg_.state_machine) return req_seq_out;
  return cfg_.state_machine->super_state().last_applied_index + 1; }
ResultV2<TombstoneV2> UnifiedVersionGcBridgeV2::propose_tombstone(
    const ObjectGeneration& target, std::uint64_t grace_seq_delta,
    std::uint64_t required_grace_epoch, std::uint64_t estimated_bytes) {
  if (!cfg_.state_machine || all_zero_bytes(target.content_id) ||
      target.generation == 0 || required_grace_epoch == 0) {
    return ResultV2<TombstoneV2>::failure(ErrcV2::invalid_argument); }
  const auto super = cfg_.state_machine->super_state();
  std::uint64_t req_seq = 0;
  const std::uint64_t next_idx = next_raft_seq_and_req(req_seq);
  const std::uint64_t not_before = next_idx + grace_seq_delta;
  const std::uint64_t c_epoch = cluster_epoch_.load();
  Bytes body(kTagGcSubMagic, kTagGcSubMagic + 4);
  body.push_back(kGcSubOpRegisterTombstone);
  body.insert(body.end(), target.content_id.begin(), target.content_id.end());
  put_u64_le(body, target.generation);
  put_u64_le(body, not_before);
  put_u64_le(body, c_epoch);
  std::uint64_t apply_idx = next_idx;
  std::uint64_t apply_term = std::max<std::uint64_t>(1ULL, super.last_applied_term);
  if (cfg_.raft_port != nullptr) {
    platform::ports::RaftProposeRequest preq;
    preq.scope.cluster_uuid = super.cluster_uuid;
    preq.client_uuid = cfg_.gc_client_uuid;
    preq.session_epoch = 1;
    preq.request_sequence = req_seq;
    preq.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::acknowledge_result_floor);
    preq.required_features = format::kBaseV11Feature;
    preq.body = body;
    auto pres = cfg_.raft_port->propose(preq);
    if (!pres) { return ResultV2<TombstoneV2>::failure(pres.error().code == PE::conflict ? ErrcV2::incomplete_proof
                                            : ErrcV2::quorum_rejected); }
    apply_idx = std::max(apply_idx, pres.value().committed_index);
    apply_term = std::max(apply_term, pres.value().term);
    if (pres.value().result_bytes.size() == 16 && cfg_.state_machine->super_state().last_applied_index >=
            pres.value().committed_index) {
      std::size_t off = 0;
      std::uint64_t t_seq = 0;
      std::uint64_t nb_seq = 0;
      (void)get_u64_le(pres.value().result_bytes, off, t_seq);
      (void)get_u64_le(pres.value().result_bytes, off, nb_seq);
      return ResultV2<TombstoneV2>::success(TombstoneV2{target, t_seq, nb_seq, c_epoch, required_grace_epoch,
                      estimated_bytes, 0}); } }
  platform::ports::MetadataApplyRequest areq;
  areq.scope.cluster_uuid = super.cluster_uuid;
  areq.raft_index = apply_idx;
  areq.term = apply_term;
  areq.command.cluster_uuid = super.cluster_uuid;
  areq.command.client_uuid = cfg_.gc_client_uuid;
  areq.command.session_epoch = 1;
  areq.command.request_sequence = req_seq;
  areq.command.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::acknowledge_result_floor);
  areq.command.required_features = format::kBaseV11Feature;
  areq.command.body = std::move(body);
  auto ares = cfg_.state_machine->apply_committed(areq);
  if (!ares) { return ResultV2<TombstoneV2>::failure(ares.error().code == PE::conflict ? ErrcV2::incomplete_proof
                                          : ErrcV2::io_error); }
  std::uint64_t t_seq = apply_idx;
  std::uint64_t nb_seq = std::max(apply_idx, not_before);
  if (ares.value().response_payload.size() == 16) {
    std::size_t off = 0;
    (void)get_u64_le(ares.value().response_payload, off, t_seq);
    (void)get_u64_le(ares.value().response_payload, off, nb_seq); }
  return ResultV2<TombstoneV2>::success(TombstoneV2{target, t_seq, nb_seq, c_epoch, required_grace_epoch,
                  estimated_bytes, 0}); }
ResultV2<FrozenReachabilityScanV2> UnifiedVersionGcBridgeV2::freeze_six_fences(const TombstoneV2& tombstone) {
  if (!cfg_.state_machine) { return ResultV2<FrozenReachabilityScanV2>::failure(ErrcV2::invalid_argument); }
  const auto super = cfg_.state_machine->super_state();
  const auto scan = compute_six_fences_unlocked(
      *cfg_.state_machine->kv_engine(), tombstone, super.last_applied_index, super.state_digest);
  return ResultV2<FrozenReachabilityScanV2>::success(scan); }
ResultV2<format::GcProofV2>
UnifiedVersionGcBridgeV2::commit_and_certify_hfgp_v20(const IntentId& intent_id, const TombstoneV2& tombstone,
    const FrozenReachabilityScanV2& scan) {
  (void)intent_id;
  if (!cfg_.state_machine || !cfg_.voter_provider || !cfg_.raft_port) {
    return ResultV2<format::GcProofV2>::failure(ErrcV2::invalid_argument); }
  const auto mask = committed_feature_mask();
  auto unsigned_proof = assemble_unsigned_hfgp_v20(tombstone, scan, mask);
  if (!unsigned_proof) { return unsigned_proof; }
  const auto super = cfg_.state_machine->super_state();
  std::uint64_t req_seq = 0;
  const std::uint64_t next_idx = next_raft_seq_and_req(req_seq);
  Bytes body(kTagGcSubMagic, kTagGcSubMagic + 4);
  body.push_back(kGcSubOpAuthorizeDelete);
  body.insert(body.end(), tombstone.target.content_id.begin(), tombstone.target.content_id.end());
  put_u64_le(body, tombstone.target.generation);
  put_u64_le(body, tombstone.tombstone_seq);
  put_u64_le(body, tombstone.not_before_seq);
  put_u64_le(body, tombstone.cluster_epoch);
  put_u64_le(body, tombstone.required_grace_epoch);
  platform::ports::AuthorityScope scope{};
  const auto voters = cfg_.voter_provider();
  scope.cluster_uuid = voters.cluster_uuid;
  scope.cell_uuid = voters.cell_uuid;
  scope.authority_scope_id = voters.authority_scope_id;
  scope.authority_epoch = voters.authority_epoch;
  platform::ports::RaftProposeRequest preq;
  preq.scope = scope;
  preq.client_uuid = cfg_.gc_client_uuid;
  preq.session_epoch = 1;
  preq.request_sequence = req_seq;
  preq.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::acknowledge_result_floor);
  preq.required_features = format::kBaseV11Feature;
  preq.body = body;
  auto pres = cfg_.raft_port->propose(preq);
  if (!pres) { return ResultV2<format::GcProofV2>::failure(
        pres.error().code == PE::conflict ? ErrcV2::incomplete_proof : ErrcV2::quorum_rejected); }
  std::uint64_t commit_idx = std::max({next_idx, pres.value().committed_index, scan.frozen_seq + 1});
  const std::uint64_t commit_term = std::max<std::uint64_t>({1ULL, super.last_applied_term, pres.value().term});
  if (cfg_.state_machine->super_state().last_applied_index <
          pres.value().committed_index || pres.value().result_bytes.empty()) {
    platform::ports::MetadataApplyRequest areq;
    areq.scope.cluster_uuid = super.cluster_uuid;
    areq.raft_index = commit_idx;
    areq.term = commit_term;
    areq.command.cluster_uuid = super.cluster_uuid;
    areq.command.client_uuid = cfg_.gc_client_uuid;
    areq.command.session_epoch = 1;
    areq.command.request_sequence = req_seq;
    areq.command.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::acknowledge_result_floor);
    areq.command.required_features = format::kBaseV11Feature;
    areq.command.body = std::move(body);
    auto ares = cfg_.state_machine->apply_committed(areq);
    if (!ares) { return ResultV2<format::GcProofV2>::failure(
          ares.error().code == PE::conflict ? ErrcV2::incomplete_proof : ErrcV2::quorum_rejected); }
  } else {
    commit_idx = pres.value().committed_index; }
  format::GcProofV2 proof = std::move(unsigned_proof).value();
  format::QuorumCertV21 tmpl{};
  tmpl.purpose_tag = format::QuorumPurposeTag::gc_erase_v20;
  tmpl.cert_kind = voters.new_config.has_value() ? format::QuorumCertKind::cft_joint_old_new
                       : format::QuorumCertKind::cft_single;
  tmpl.old_quorum_min = static_cast<std::uint16_t>(voters.old_config.voters.size() / 2U + 1U);
  tmpl.new_quorum_min = voters.new_config.has_value() ? static_cast<std::uint16_t>(
                voters.new_config->voters.size() / 2U + 1U) : 0U;
  tmpl.cluster_uuid = voters.cluster_uuid;
  tmpl.cell_uuid = voters.cell_uuid;
  tmpl.authority_scope_id = voters.authority_scope_id;
  tmpl.authority_epoch = voters.authority_epoch;
  tmpl.raft_term = commit_term;
  tmpl.committed_index = commit_idx;
  tmpl.config_epoch = voters.config_epoch;
  tmpl.old_config_digest = voters.old_config.config_digest;
  tmpl.new_config_digest = voters.new_config.has_value() ? voters.new_config->config_digest : Digest256{};
  tmpl.target_digest = format::compute_gc_proof_v2_target_digest(
      tmpl.cluster_uuid, tmpl.old_config_digest, tmpl.committed_index, proof.blake3_proof);
  auto qc_res = cfg_.raft_port->certify_quorum_cert(scope, tmpl);
  if (!qc_res) { return ResultV2<format::GcProofV2>::failure(ErrcV2::quorum_rejected); }
  proof.quorum_cert = std::move(qc_res).value();
  if (const auto verr = verify_authorized_hfgp_v20(tombstone, proof, voters.old_config, voters.new_config, mask,
          cfg_.auth_port);
      verr != ErrcV2::none) { return ResultV2<format::GcProofV2>::failure(verr); }
  return ResultV2<format::GcProofV2>::success(std::move(proof)); }
ResultV2<bool> UnifiedVersionGcBridgeV2::confirm_authorization_current(
    const TombstoneV2& tombstone, const format::GcProofV2& proof, std::uint64_t authorized_feature_mask) {
  if (!cfg_.voter_provider) { return ResultV2<bool>::failure(ErrcV2::invalid_argument); }
  const auto mask = committed_feature_mask();
  if ((mask & format::kRetiredV21FeatureBits) != 0 || mask != format::kCommunityV2FullMask ||
      mask != authorized_feature_mask) { return ResultV2<bool>::failure(ErrcV2::feature_mask_mismatch); }
  if (proof.cluster_epoch != cluster_epoch_.load()) { return ResultV2<bool>::success(false); }
  const auto voters = cfg_.voter_provider();
  if (proof.quorum_cert.config_epoch != voters.config_epoch ||
      proof.quorum_cert.old_config_digest != voters.old_config.config_digest) {
    return ResultV2<bool>::success(false); }
  if (verify_authorized_hfgp_v20(tombstone, proof, voters.old_config, voters.new_config, mask,
                                 cfg_.auth_port) != ErrcV2::none) { return ResultV2<bool>::success(false); }
  if (cfg_.state_machine) {
    auto safe = cfg_.state_machine->check_tombstone_safe(tombstone.target.content_id, tombstone.target.generation,
        proof.frozen_seq);
    if (!safe || !safe.value()) { return ResultV2<bool>::success(false); } }
  return ResultV2<bool>::success(true); }
StatusV2 UnifiedVersionGcBridgeV2::mark_object_erased(const ObjectGeneration& target, std::uint64_t receipt_seq) {
  (void)receipt_seq;
  if (!cfg_.state_machine) return StatusV2::success();
  const auto super = cfg_.state_machine->super_state();
  std::uint64_t req_seq = 0;
  const std::uint64_t next_idx = next_raft_seq_and_req(req_seq);
  Bytes body(kTagGcSubMagic, kTagGcSubMagic + 4);
  body.push_back(kGcSubOpMarkErased);
  body.insert(body.end(), target.content_id.begin(), target.content_id.end());
  put_u64_le(body, target.generation);
  platform::ports::MetadataApplyRequest areq;
  areq.scope.cluster_uuid = super.cluster_uuid;
  areq.raft_index = next_idx;
  areq.term = std::max<std::uint64_t>(1ULL, super.last_applied_term);
  areq.command.cluster_uuid = super.cluster_uuid;
  areq.command.client_uuid = cfg_.gc_client_uuid;
  areq.command.session_epoch = 1;
  areq.command.request_sequence = req_seq;
  areq.command.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::acknowledge_result_floor);
  areq.command.required_features = format::kBaseV11Feature;
  areq.command.body = std::move(body);
  (void)cfg_.state_machine->apply_committed(areq);
  return StatusV2::success(); }
}  // namespace harnessfs::gc::proof
