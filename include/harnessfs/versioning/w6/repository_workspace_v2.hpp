#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/versioning/w6/hfdt_identity_resolver.hpp>

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::versioning::w6 {

using Uuid = platform::ports::Uuid;
using InodeId = platform::cluster::InodeId;

inline constexpr std::size_t kMaxWorkspaceCreateCmdBytes = 512U;

struct WorkspaceCreateRequestV22 {
  Uuid repository_id{};
  Uuid workspace_uuid{};
  std::optional<std::uint32_t> requested_slot_id{};
  std::uint64_t base_snapshot_id{1};
  std::uint64_t base_snapshot_seq{1};
  Digest256 base_commit_id{};
  Digest256 base_tree_id{};
  std::optional<NativeHardlinkAliasSidecarV21> hardlink_sidecar{};
  std::uint64_t raft_seq{1};
};

struct WorkspaceCreateResultV22 {
  namespace_core::OverlayDescriptorV21 descriptor{};
  namespace_core::w6::W6WorkspacePinRecordV22 pin_record{};
  format::Bytes create_command_body{};  // guaranteed <= 512 B
  std::uint64_t validated_occurrence_count{};
};

struct WorkspaceEntryAttrV22 {
  InodeId exposed_ino{};
  std::uint64_t exposed_generation{};
  InodeId backing_ino{0};       // 0 when cold lower-only; canonical 00:... after copy-up
  std::uint64_t backing_gen{0};
  namespace_core::OverlayResolverKind resolver_kind{namespace_core::OverlayResolverKind::hfdt_rank};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint32_t mode{0100644};
  std::uint32_t nlink{1};
  std::uint64_t size_bytes{0};
  Digest256 blob_cid{};
  std::uint64_t physical_layout_epoch{1};
  bool copied_up{false};
  friend bool operator==(const WorkspaceEntryAttrV22&, const WorkspaceEntryAttrV22&) = default;
};

struct WorkspaceDirEntryV22 {
  std::string name{};
  WorkspaceEntryAttrV22 attr{};
  friend bool operator==(const WorkspaceDirEntryV22&, const WorkspaceDirEntryV22&) = default;
};

struct WorkspaceOpenHandleV22 {
  std::uint64_t handle_id{};
  InodeId exposed_ino{};
  std::uint64_t exposed_generation{};
  std::uint64_t pin_id{0};
  bool acquired_durable_pin{false};
};

struct RepositoryWorkspaceV2Config {
  std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm{};
  const platform::cluster::HandleKeyRing* handle_key_ring{nullptr};
  Uuid session_id{};
  std::uint32_t max_slots{platform::cluster::kMaxOverlaySlots};
};

// Wave-6 RepositoryWorkspaceV2: O(1) lazy overlay over HFDT v2.1 DAGs with
// injective 01:20:42 exposed_ino, immutable resolver_kind, zero cold-lookup
// Raft/KV writes, mutation-only copy-up, physical restripe invariance, and
// cross-incarnation strictly monotonic non-zero exposed_generation.
class RepositoryWorkspaceV2 {
 public:
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<RepositoryWorkspaceV2>> open(
      RepositoryWorkspaceV2Config config);

  // Register logical blob bytes + physical layout epoch for read/restripe tests.
  void register_blob_storage(const Digest256& blob_cid, format::Bytes payload, std::uint64_t layout_epoch = 1);

  // Update ONLY physical Product-RAID layout epoch for a BlobCID during RESTRIPE:
  // proves zero shift in exposed_ino, exposed_generation, or logical BlobCID!
  void on_physical_restripe_layout_switch(
      const Digest256& blob_cid, std::uint64_t new_layout_epoch, const Digest256& new_geometry_id);

  // O(1) lazy workspace creation (<= 512 B command body; pre-validates <= 2^42-1 EOVERFLOW).
  [[nodiscard]] platform::ports::Result<WorkspaceCreateResultV22> create_workspace(
      const WorkspaceCreateRequestV22& req);

  // Enforces immutable resolver_kind: always fails closed on active incarnation!
  [[nodiscard]] platform::ports::Status attempt_change_resolver_kind(
      std::uint32_t slot_id, namespace_core::OverlayResolverKind new_kind);

  // ZERO-WRITE read-only operations (0 Raft writes, 0 KV writes).
  [[nodiscard]] platform::ports::Result<WorkspaceEntryAttrV22> lookup(
      std::uint32_t slot_id, std::string_view relative_path) const;

  [[nodiscard]] platform::ports::Result<WorkspaceEntryAttrV22> getattr(
      InodeId exposed_ino, std::string_view relative_path) const;

  [[nodiscard]] platform::ports::Result<std::vector<WorkspaceDirEntryV22>> readdir(
      std::uint32_t slot_id, std::string_view dir_relative_path) const;

  // Read-only open: 0 writes when protected by active workspace lease; acquires
  // durable OpenVersionPin BEFORE exposing handle when `unprotected_historical` is true.
  [[nodiscard]] platform::ports::Result<WorkspaceOpenHandleV22> open_readonly(
      std::uint32_t slot_id, std::string_view relative_path, bool unprotected_historical, std::uint64_t seq);

  [[nodiscard]] platform::ports::Status close_handle(std::uint64_t handle_id);

  [[nodiscard]] platform::ports::Result<format::Bytes> read_file_data(
      std::uint32_t slot_id, std::string_view relative_path) const;

  // Mutation-only copy-up: allocates canonical backing_ino (00:...), preserves
  // IDENTICAL exposed_ino and cross-incarnation monotonic exposed_generation!
  [[nodiscard]] platform::ports::Result<WorkspaceEntryAttrV22> copy_up_on_write(
      std::uint32_t slot_id, std::string_view relative_path, std::span<const format::Byte> new_payload,
      std::uint64_t seq);

  // O(1) lower-directory rename redirect (preserving child identities; depth==16 collapse/ELOOP).
  [[nodiscard]] platform::ports::Status rename_lower_dir(
      std::uint32_t slot_id, std::string_view old_dir_path, std::string_view new_dir_path,
      std::uint8_t current_depth, std::size_t sparse_delta_bytes, std::uint64_t seq);

  // Slot retirement & cross-incarnation strictly monotonic slot reuse.
  [[nodiscard]] platform::ports::Status retire_workspace(
      std::uint32_t slot_id, std::uint64_t grace_seq);

  [[nodiscard]] platform::ports::Result<WorkspaceCreateResultV22> reuse_slot_for_workspace(
      std::uint32_t slot_id, const WorkspaceCreateRequestV22& req, std::uint64_t current_seq);

  // Explicit test helper to set a persisted exposed_generation (e.g. testing UINT64_MAX EOVERFLOW).
  [[nodiscard]] platform::ports::Status seed_exposed_generation_for_test(
      InodeId exposed_ino, std::uint64_t generation);

  // Scoped 72-byte EncodedHandle mint & verification (rejecting stale recycled slot handles!).
  [[nodiscard]] platform::ports::Result<platform::cluster::EncodedHandle> mint_scoped_handle(
      InodeId exposed_ino, std::string_view relative_path) const;

  [[nodiscard]] platform::ports::Result<platform::cluster::FileHandleClaims> verify_scoped_handle(
      const platform::cluster::EncodedHandle& handle) const;

  [[nodiscard]] platform::ports::Result<namespace_core::OverlayDescriptorV21> get_descriptor(
      std::uint32_t slot_id) const;

  [[nodiscard]] std::uint64_t raft_write_count() const noexcept {
    return raft_writes_.load(std::memory_order_acquire);
  }
  [[nodiscard]] std::uint64_t kv_write_count() const noexcept {
    return kv_writes_.load(std::memory_order_acquire);
  }
  void reset_write_counters() noexcept {
    raft_writes_.store(0, std::memory_order_release);
    kv_writes_.store(0, std::memory_order_release);
  }

 private:
  explicit RepositoryWorkspaceV2(RepositoryWorkspaceV2Config config);

  struct BlobStorageEntry {
    format::Bytes payload{};
    std::uint64_t physical_layout_epoch{1};
    Digest256 geometry_id{};
  };

  struct OpenHandleState {
    std::uint32_t slot_id{};
    InodeId exposed_ino{};
    std::uint64_t pin_id{};
    bool has_durable_pin{false};
  };

  struct SlotAuxState {
    Uuid repository_id{};
    Uuid workspace_uuid{};
    Digest256 base_commit_id{};
    std::optional<NativeHardlinkAliasSidecarV21> hardlink_sidecar{};
    std::map<std::string, std::string> dir_redirects{};
  };

  [[nodiscard]] platform::ports::Status reload_persisted_state_locked();
  [[nodiscard]] HfdtNodeLookupFn make_hfdt_lookup_locked() const;
  [[nodiscard]] std::string apply_redirects_locked(std::uint32_t slot_id, std::string_view path) const;
  [[nodiscard]] platform::ports::Result<std::uint64_t> compute_effective_exposed_gen_locked(
      InodeId exposed_ino, std::uint64_t slot_generation) const;
  [[nodiscard]] platform::ports::Result<InodeId> alloc_canonical_backing_ino_locked(
      namespace_core::KvWriteBatch& batch);
  [[nodiscard]] format::Bytes encode_create_cmd_v22(
      const WorkspaceCreateRequestV22& req, const namespace_core::OverlayDescriptorV21& desc) const;

  RepositoryWorkspaceV2Config cfg_;
  namespace_core::OverlayDirManager overlay_mgr_{};
  mutable std::shared_mutex mu_;
  std::uint32_t next_slot_hint_{1};
  std::uint64_t next_backing_ino_{1000};
  std::uint64_t next_handle_id_{1};
  std::uint64_t next_pin_id_{1};
  std::map<std::uint32_t, SlotAuxState> slot_aux_{};
  std::map<std::uint64_t, OpenHandleState> open_handles_{};
  std::map<Digest256, BlobStorageEntry> blob_storage_{};
  std::map<InodeId, format::Bytes> copied_up_payloads_{};
  std::atomic<std::uint64_t> raft_writes_{0};
  std::atomic<std::uint64_t> kv_writes_{0};
};

}  // namespace harnessfs::versioning::w6
