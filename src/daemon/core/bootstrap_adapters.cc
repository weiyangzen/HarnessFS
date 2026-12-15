#include "bootstrap_adapters.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string_view>

namespace harnessfs::daemon::core {
namespace {

namespace ports = platform::ports;

bool is_all_zero_uuid(const ports::Uuid& u) noexcept {
  return std::all_of(u.begin(), u.end(), [](ports::Byte b) { return b == 0; });
}

bool is_all_zero_digest(const ports::Digest256& d) noexcept {
  return std::all_of(d.begin(), d.end(), [](ports::Byte b) { return b == 0; });
}

}  // namespace

std::size_t BootstrapMetadataStateMachine::DigestHash::operator()(
    const ports::Digest256& d) const noexcept {
  std::size_t out = 0;
  std::memcpy(&out, d.data(), sizeof(out));
  return out;
}

void BootstrapMetadataStateMachine::seed_inode(
    const ports::InodeMetadataView& inode) {
  std::unique_lock lock(mutex_);
  inodes_[inode.ino] = inode;
}

void BootstrapMetadataStateMachine::seed_dentry(ports::InodeId parent,
                                                std::string name,
                                                ports::InodeId child) {
  std::unique_lock lock(mutex_);
  dentries_[{parent, std::move(name)}] = child;
}

void BootstrapMetadataStateMachine::seed_manifest_block(
    const ports::ManifestBlockLookup& block) {
  std::unique_lock lock(mutex_);
  manifest_blocks_[block.block_id] = block;
  if (block.block.kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : block.block.extents) {
      referenced_objects_[{ext.content_id, ext.object_generation}] =
          ext.logical_length;
    }
  }
}

void BootstrapMetadataStateMachine::seed_object_reference(
    const ports::Digest256& object_id, std::uint64_t data_generation,
    std::uint64_t logical_bytes) {
  std::unique_lock lock(mutex_);
  referenced_objects_[{object_id, data_generation}] = logical_bytes;
}

void BootstrapMetadataStateMachine::remove_object_reference(
    const ports::Digest256& object_id, std::uint64_t data_generation) {
  std::unique_lock lock(mutex_);
  referenced_objects_.erase({object_id, data_generation});
}

void BootstrapMetadataStateMachine::advance_frozen_sequence(
    std::uint64_t seq) noexcept {
  std::unique_lock lock(mutex_);
  if (seq > frozen_seq_) {
    frozen_seq_ = seq;
  }
}

ports::RaftLogIndex BootstrapMetadataStateMachine::last_applied_index()
    const noexcept {
  std::shared_lock lock(mutex_);
  return last_applied_index_;
}

ports::Digest256 BootstrapMetadataStateMachine::state_digest() const noexcept {
  std::shared_lock lock(mutex_);
  return state_digest_;
}

bool BootstrapMetadataStateMachine::has_locator_epoch(
    std::uint64_t layout_epoch) const noexcept {
  std::shared_lock lock(mutex_);
  return locator_epochs_.contains(layout_epoch);
}

ports::Result<ports::Digest256>
BootstrapMetadataStateMachine::get_inode_manifest(ports::InodeId ino) const {
  std::shared_lock lock(mutex_);
  auto it = inodes_.find(ino);
  if (it == inodes_.end() || is_all_zero_digest(it->second.manifest_root)) {
    return ports::Result<ports::Digest256>::failure(
        ports::PortErrc::not_found, "inode manifest not found");
  }
  return ports::Result<ports::Digest256>::success(it->second.manifest_root);
}

ports::Result<ports::ManifestBlockLookup>
BootstrapMetadataStateMachine::read_manifest_block(
    const ports::Digest256& block_id, std::uint64_t expected_gen) const {
  std::shared_lock lock(mutex_);
  auto it = manifest_blocks_.find(block_id);
  if (it == manifest_blocks_.end()) {
    return ports::Result<ports::ManifestBlockLookup>::failure(
        ports::PortErrc::not_found, "manifest block not found");
  }
  if (expected_gen != 0 && it->second.generation != expected_gen) {
    return ports::Result<ports::ManifestBlockLookup>::failure(
        ports::PortErrc::stale_epoch, "manifest block generation mismatch");
  }
  return ports::Result<ports::ManifestBlockLookup>::success(it->second);
}

void BootstrapMetadataStateMachine::collect_extents_locked(
    const ports::Digest256& root_id, std::vector<ports::LiveObjectRef>& out,
    std::set<ports::Digest256>& visited) const {
  if (is_all_zero_digest(root_id) || !visited.insert(root_id).second) {
    return;
  }
  auto it = manifest_blocks_.find(root_id);
  if (it == manifest_blocks_.end()) {
    return;
  }
  const auto& blk = it->second.block;
  if (blk.kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : blk.extents) {
      out.push_back(ports::LiveObjectRef{
          ext.content_id, ext.object_generation, ext.logical_length});
    }
  } else {
    for (const auto& child : blk.children) {
      collect_extents_locked(child.object_id, out, visited);
    }
  }
}

ports::Result<std::vector<ports::LiveObjectRef>>
BootstrapMetadataStateMachine::list_live_extents(ports::InodeId ino) const {
  std::shared_lock lock(mutex_);
  auto it = inodes_.find(ino);
  if (it == inodes_.end()) {
    return ports::Result<std::vector<ports::LiveObjectRef>>::failure(
        ports::PortErrc::not_found, "inode not found");
  }
  std::vector<ports::LiveObjectRef> out;
  std::set<ports::Digest256> visited;
  collect_extents_locked(it->second.manifest_root, out, visited);
  return ports::Result<std::vector<ports::LiveObjectRef>>::success(
      std::move(out));
}

ports::Result<bool> BootstrapMetadataStateMachine::is_object_referenced(
    const ports::Digest256& object_id, std::uint64_t data_generation) const {
  std::shared_lock lock(mutex_);
  return ports::Result<bool>::success(
      referenced_objects_.contains({object_id, data_generation}));
}

ports::Result<std::vector<ports::LiveObjectRef>>
BootstrapMetadataStateMachine::diff_manifest_roots(
    const ports::Digest256& base_root,
    const ports::Digest256& target_root) const {
  std::shared_lock lock(mutex_);
  if (base_root == target_root) {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  std::vector<ports::LiveObjectRef> base_refs;
  std::vector<ports::LiveObjectRef> target_refs;
  std::set<ports::Digest256> v1;
  std::set<ports::Digest256> v2;
  collect_extents_locked(base_root, base_refs, v1);
  collect_extents_locked(target_root, target_refs, v2);
  std::set<ObjGenKey> base_keys;
  for (const auto& r : base_refs) {
    base_keys.insert({r.object_id, r.data_generation});
  }
  std::vector<ports::LiveObjectRef> diff;
  for (const auto& r : target_refs) {
    if (!base_keys.contains({r.object_id, r.data_generation})) {
      diff.push_back(r);
    }
  }
  return ports::Result<std::vector<ports::LiveObjectRef>>::success(
      std::move(diff));
}

ports::Result<ports::MetadataApplyResult>
BootstrapMetadataStateMachine::apply_committed(
    const ports::MetadataApplyRequest& request) {
  if (request.raft_index == 0 || is_all_zero_uuid(request.scope.cluster_uuid)) {
    return ports::Result<ports::MetadataApplyResult>::failure(
        ports::PortErrc::invalid_argument, "invalid metadata apply request");
  }
  std::unique_lock lock(mutex_);
  if (request.raft_index <= last_applied_index_) {
    return ports::Result<ports::MetadataApplyResult>::success(
        ports::MetadataApplyResult{last_applied_index_, state_digest_, {}});
  }
  auto hasher = platform::crypto::Blake3Hasher::derive_key("HFS-META-SM-v2");
  hasher.update(
      std::span<const platform::crypto::Byte>(state_digest_.data(),
                                              state_digest_.size()));
  hasher.update_le64(request.raft_index);
  hasher.update_le64(request.term);
  hasher.update_le32(request.command.opcode);
  if (!request.command.body.empty()) {
    hasher.update(std::span<const platform::crypto::Byte>(
        request.command.body.data(), request.command.body.size()));
  }
  state_digest_ = hasher.finalize();
  last_applied_index_ = request.raft_index;
  return ports::Result<ports::MetadataApplyResult>::success(
      ports::MetadataApplyResult{last_applied_index_, state_digest_, {}});
}

ports::Result<ports::InodeId> BootstrapMetadataStateMachine::lookup(
    ports::InodeId parent, std::string_view name) const {
  std::shared_lock lock(mutex_);
  auto it = dentries_.find({parent, std::string(name)});
  if (it == dentries_.end()) {
    return ports::Result<ports::InodeId>::failure(ports::PortErrc::not_found,
                                                  "dentry not found");
  }
  return ports::Result<ports::InodeId>::success(it->second);
}

ports::Result<ports::InodeMetadataView> BootstrapMetadataStateMachine::getattr(
    ports::InodeId ino) const {
  std::shared_lock lock(mutex_);
  auto it = inodes_.find(ino);
  if (it == inodes_.end()) {
    return ports::Result<ports::InodeMetadataView>::failure(
        ports::PortErrc::not_found, "inode not found");
  }
  return ports::Result<ports::InodeMetadataView>::success(it->second);
}

ports::Status BootstrapMetadataStateMachine::record_dirty_root(
    const ports::DirtyRootEntry& entry) {
  if (entry.ino == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "dirty root inode must be non-zero");
  }
  std::unique_lock lock(mutex_);
  dirty_roots_[entry.ino] = entry;
  return ports::Status::success();
}

ports::Result<bool> BootstrapMetadataStateMachine::check_tombstone_safe(
    const ports::Digest256& object_id, std::uint64_t data_generation,
    std::uint64_t frozen_seq) const {
  std::shared_lock lock(mutex_);
  if (referenced_objects_.contains({object_id, data_generation})) {
    return ports::Result<bool>::success(false);
  }
  return ports::Result<bool>::success(frozen_seq >= frozen_seq_);
}

ports::Status BootstrapMetadataStateMachine::register_locator_epoch(
    std::uint64_t layout_epoch) {
  if (layout_epoch == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "layout_epoch must be non-zero");
  }
  std::unique_lock lock(mutex_);
  locator_epochs_.insert(layout_epoch);
  return ports::Status::success();
}

ports::Status BootstrapQuotaReserve::register_device(
    const ports::QuotaDeviceConfig& config) {
  if (is_all_zero_uuid(config.device_uuid) || config.total_bytes == 0 ||
      config.urgent_repair_reserve_bytes > config.total_bytes ||
      config.critical_watermark_percent == 0 ||
      config.critical_watermark_percent > 100) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "invalid quota device configuration");
  }
  std::lock_guard lock(mutex_);
  auto& ledger = devices_[config.device_uuid];
  ledger.config = config;
  return ports::Status::success();
}

ports::Status BootstrapQuotaReserve::check_locked(
    const DeviceLedger& ledger,
    const ports::QuotaDeviceCharge& charge) const noexcept {
  if (charge.bytes > std::numeric_limits<std::uint64_t>::max() -
                         (ledger.committed_bytes + ledger.held_bytes)) {
    return ports::Status::failure(ports::PortErrc::no_space,
                                  "quota arithmetic overflow");
  }
  const std::uint64_t projected =
      ledger.committed_bytes + ledger.held_bytes + charge.bytes;
  if (projected > ledger.config.total_bytes) {
    return ports::Status::failure(ports::PortErrc::no_space,
                                  "device capacity exhausted");
  }
  if (charge.charge_class == ports::QuotaChargeClass::foreground) {
    const std::uint64_t fg_ceiling =
        ledger.config.total_bytes - ledger.config.urgent_repair_reserve_bytes;
    if (projected > fg_ceiling) {
      return ports::Status::failure(
          ports::PortErrc::repair_reserve_protected,
          "urgent repair reserve protects remaining capacity");
    }
    const __uint128_t lhs = static_cast<__uint128_t>(projected) * 100U;
    const __uint128_t rhs =
        static_cast<__uint128_t>(ledger.config.total_bytes) *
        ledger.config.critical_watermark_percent;
    if (lhs > rhs) {
      return ports::Status::failure(ports::PortErrc::repair_reserve_protected,
                                    "critical watermark reached");
    }
  }
  return ports::Status::success();
}

ports::Status BootstrapQuotaReserve::check_reserve(
    const ports::QuotaDeviceCharge& charge) const {
  std::lock_guard lock(mutex_);
  auto it = devices_.find(charge.device_uuid);
  if (it == devices_.end()) {
    return ports::Status::failure(ports::PortErrc::not_found,
                                  "quota device not registered");
  }
  return check_locked(it->second, charge);
}

ports::Result<std::uint64_t> BootstrapQuotaReserve::hold_reserve(
    const ports::QuotaDeviceCharge& charge) {
  std::lock_guard lock(mutex_);
  auto it = devices_.find(charge.device_uuid);
  if (it == devices_.end()) {
    return ports::Result<std::uint64_t>::failure(
        ports::PortErrc::not_found, "quota device not registered");
  }
  const auto st = check_locked(it->second, charge);
  if (!st) {
    return ports::Result<std::uint64_t>::failure(st.error());
  }
  const std::uint64_t id =
      charge.hold_id != 0 ? charge.hold_id : next_hold_id_;
  if (holds_.contains(id)) {
    return ports::Result<std::uint64_t>::failure(ports::PortErrc::conflict,
                                                 "duplicate hold_id");
  }
  if (id >= next_hold_id_ &&
      id < std::numeric_limits<std::uint64_t>::max()) {
    next_hold_id_ = id + 1;
  }
  it->second.held_bytes += charge.bytes;
  holds_[id] = ActiveHold{charge.device_uuid, charge.bytes};
  return ports::Result<std::uint64_t>::success(id);
}

ports::Status BootstrapQuotaReserve::commit_hold(std::uint64_t hold_id) {
  std::lock_guard lock(mutex_);
  auto h_it = holds_.find(hold_id);
  if (h_it == holds_.end()) {
    return ports::Status::failure(ports::PortErrc::not_found,
                                  "quota hold_id not found");
  }
  auto d_it = devices_.find(h_it->second.device_uuid);
  if (d_it == devices_.end()) {
    return ports::Status::failure(ports::PortErrc::internal_error,
                                  "quota device vanished");
  }
  const std::uint64_t bytes = h_it->second.bytes;
  d_it->second.held_bytes =
      d_it->second.held_bytes >= bytes ? d_it->second.held_bytes - bytes : 0;
  d_it->second.committed_bytes += bytes;
  holds_.erase(h_it);
  return ports::Status::success();
}

ports::Status BootstrapQuotaReserve::release_hold(std::uint64_t hold_id) {
  std::lock_guard lock(mutex_);
  auto h_it = holds_.find(hold_id);
  if (h_it == holds_.end()) {
    return ports::Status::failure(ports::PortErrc::not_found,
                                  "quota hold_id not found");
  }
  auto d_it = devices_.find(h_it->second.device_uuid);
  if (d_it != devices_.end()) {
    const std::uint64_t bytes = h_it->second.bytes;
    d_it->second.held_bytes =
        d_it->second.held_bytes >= bytes ? d_it->second.held_bytes - bytes : 0;
  }
  holds_.erase(h_it);
  return ports::Status::success();
}

ports::Status BootstrapQuotaReserve::reclaim_committed(
    const ports::QuotaDeviceCharge& charge) {
  std::lock_guard lock(mutex_);
  auto d_it = devices_.find(charge.device_uuid);
  if (d_it == devices_.end()) {
    return ports::Status::failure(ports::PortErrc::not_found,
                                  "quota device not registered");
  }
  if (charge.bytes > d_it->second.committed_bytes) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "reclaim exceeds committed bytes");
  }
  d_it->second.committed_bytes -= charge.bytes;
  return ports::Status::success();
}

ports::Result<ports::QuotaStatus> BootstrapQuotaReserve::device_status(
    const ports::Uuid& device_uuid) const {
  std::lock_guard lock(mutex_);
  auto d_it = devices_.find(device_uuid);
  if (d_it == devices_.end()) {
    return ports::Result<ports::QuotaStatus>::failure(
        ports::PortErrc::not_found, "quota device not registered");
  }
  const auto& l = d_it->second;
  const std::uint64_t used = l.committed_bytes + l.held_bytes;
  const __uint128_t lhs = static_cast<__uint128_t>(used) * 100U;
  const __uint128_t rhs =
      static_cast<__uint128_t>(l.config.total_bytes) *
      l.config.critical_watermark_percent;
  return ports::Result<ports::QuotaStatus>::success(ports::QuotaStatus{
      l.config.total_bytes,
      l.committed_bytes,
      l.held_bytes,
      l.config.urgent_repair_reserve_bytes,
      lhs >= rhs,
  });
}

topology::device::DeviceOpenStatus FileDeviceProbeOps::inspect_open_fd(
    int fd, const struct stat& st, topology::device::FdProbeInfo& out) const {
  if (allow_file_device_ && S_ISREG(st.st_mode)) {
    if (st.st_size <= 0) {
      return {topology::device::DeviceOpenErrc::zero_capacity, 0,
              "regular file device has zero capacity"};
    }
    out.stable_id = "test-file:" + std::to_string(st.st_dev) + ":" +
                    std::to_string(st.st_ino);
    out.capacity_bytes = static_cast<std::uint64_t>(st.st_size);
    out.is_block_device = false;
    return {};
  }
  return topology::device::default_device_probe_ops().inspect_open_fd(fd, st,
                                                                      out);
}

bool env_allows_file_device() noexcept {
  const char* val = std::getenv("HFS_ALLOW_FILE_DEVICE");
  return val != nullptr && std::string_view(val) == "1";
}

}  // namespace harnessfs::daemon::core
