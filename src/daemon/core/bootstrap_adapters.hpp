#pragma once

#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/topology/device/block_device.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::daemon::core {

// Minimal Wave-2 in-process MetadataStateMachinePort + ManifestReader adapter
// for L2 server composition until VER-001..008 replace it in PLT-009 (L4).
class BootstrapMetadataStateMachine final
    : public platform::ports::MetadataStateMachinePort {
 public:
  BootstrapMetadataStateMachine() = default;
  ~BootstrapMetadataStateMachine() override = default;

  void seed_inode(const platform::ports::InodeMetadataView& inode);
  void seed_dentry(platform::ports::InodeId parent, std::string name,
                   platform::ports::InodeId child);
  void seed_manifest_block(const platform::ports::ManifestBlockLookup& block);
  void seed_object_reference(const platform::ports::Digest256& object_id,
                             std::uint64_t data_generation,
                             std::uint64_t logical_bytes = 0);
  void remove_object_reference(const platform::ports::Digest256& object_id,
                               std::uint64_t data_generation);
  void advance_frozen_sequence(std::uint64_t seq) noexcept;

  [[nodiscard]] platform::ports::RaftLogIndex last_applied_index()
      const noexcept;
  [[nodiscard]] platform::ports::Digest256 state_digest() const noexcept;
  [[nodiscard]] bool has_locator_epoch(std::uint64_t layout_epoch) const noexcept;

  // ManifestReader overrides
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256>
  get_inode_manifest(platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::ManifestBlockLookup>
  read_manifest_block(const platform::ports::Digest256& block_id,
                      std::uint64_t expected_gen) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  list_live_extents(platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<bool> is_object_referenced(
      const platform::ports::Digest256& object_id,
      std::uint64_t data_generation) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  diff_manifest_roots(
      const platform::ports::Digest256& base_root,
      const platform::ports::Digest256& target_root) const override;

  // MetadataStateMachinePort overrides
  [[nodiscard]] platform::ports::Result<platform::ports::MetadataApplyResult>
  apply_committed(
      const platform::ports::MetadataApplyRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup(
      platform::ports::InodeId parent, std::string_view name) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeMetadataView>
  getattr(platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Status record_dirty_root(
      const platform::ports::DirtyRootEntry& entry) override;
  [[nodiscard]] platform::ports::Result<bool> check_tombstone_safe(
      const platform::ports::Digest256& object_id,
      std::uint64_t data_generation,
      std::uint64_t frozen_seq) const override;
  [[nodiscard]] platform::ports::Status register_locator_epoch(
      std::uint64_t layout_epoch) override;

 private:
  struct DigestHash {
    std::size_t operator()(
        const platform::ports::Digest256& d) const noexcept;
  };
  struct ObjGenKey {
    platform::ports::Digest256 object_id{};
    std::uint64_t data_generation{};
    friend auto operator<=>(const ObjGenKey&, const ObjGenKey&) = default;
  };

  void collect_extents_locked(
      const platform::ports::Digest256& root_id,
      std::vector<platform::ports::LiveObjectRef>& out,
      std::set<platform::ports::Digest256>& visited) const;

  mutable std::shared_mutex mutex_;
  platform::ports::RaftLogIndex last_applied_index_{0};
  platform::ports::Digest256 state_digest_{};
  std::uint64_t frozen_seq_{1};
  std::set<std::uint64_t> locator_epochs_;
  std::unordered_map<platform::ports::InodeId,
                     platform::ports::DirtyRootEntry>
      dirty_roots_;
  std::unordered_map<platform::ports::InodeId,
                     platform::ports::InodeMetadataView>
      inodes_;
  std::map<std::pair<platform::ports::InodeId, std::string>,
           platform::ports::InodeId>
      dentries_;
  std::unordered_map<platform::ports::Digest256,
                     platform::ports::ManifestBlockLookup, DigestHash>
      manifest_blocks_;
  std::map<ObjGenKey, std::uint64_t> referenced_objects_;
};

// Minimal Wave-2 in-process QuotaReservePort adapter enforcing capacity,
// critical watermark (default 90%), and urgent repair reserve protection.
class BootstrapQuotaReserve final : public platform::ports::QuotaReservePort {
 public:
  BootstrapQuotaReserve() = default;
  ~BootstrapQuotaReserve() override = default;

  [[nodiscard]] platform::ports::Status register_device(
      const platform::ports::QuotaDeviceConfig& config);

  [[nodiscard]] platform::ports::Status check_reserve(
      const platform::ports::QuotaDeviceCharge& charge) const override;
  [[nodiscard]] platform::ports::Result<std::uint64_t> hold_reserve(
      const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Status commit_hold(
      std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status release_hold(
      std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status reclaim_committed(
      const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Result<platform::ports::QuotaStatus>
  device_status(const platform::ports::Uuid& device_uuid) const override;

 private:
  struct DeviceLedger {
    platform::ports::QuotaDeviceConfig config{};
    std::uint64_t committed_bytes{0};
    std::uint64_t held_bytes{0};
  };
  struct ActiveHold {
    platform::ports::Uuid device_uuid{};
    std::uint64_t bytes{0};
  };

  [[nodiscard]] platform::ports::Status check_locked(
      const DeviceLedger& ledger,
      const platform::ports::QuotaDeviceCharge& charge) const noexcept;

  mutable std::mutex mutex_;
  std::map<platform::ports::Uuid, DeviceLedger> devices_;
  std::unordered_map<std::uint64_t, ActiveHold> holds_;
  std::uint64_t next_hold_id_{1};
};

// DeviceProbeOps allowing regular-file --disk images strictly when
// HFS_ALLOW_FILE_DEVICE=1 is set; otherwise delegates to default S_ISBLK checks.
class FileDeviceProbeOps final : public topology::device::DeviceProbeOps {
 public:
  explicit FileDeviceProbeOps(bool allow_file_device) noexcept
      : allow_file_device_(allow_file_device) {}

  [[nodiscard]] topology::device::DeviceOpenStatus inspect_open_fd(
      int fd, const struct stat& st,
      topology::device::FdProbeInfo& out) const override;

 private:
  bool allow_file_device_{false};
};

[[nodiscard]] bool env_allows_file_device() noexcept;

}  // namespace harnessfs::daemon::core
