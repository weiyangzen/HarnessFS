#pragma once

#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/cluster/version_shadow_hook.hpp>

#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace harnessfs::versioning::w6 {

inline constexpr std::uint8_t kW6ShadowVirtualKind = 6U;
inline constexpr std::size_t kDefaultW6MaxVirtualNodes = 16384U;

enum class W6ShadowSubkind : std::uint8_t {
  hfs_root = 1,
  repository_root = 2,
  repo_refs_dir = 3,
  repo_ref_file = 4,
  repo_commits_dir = 5,
  repo_commit_file = 6,
  repo_mrs_dir = 7,
  repo_mr_file = 8,
  repo_checks_dir = 9,
  repo_check_file = 10,
  repo_artifacts_dir = 11,
  repo_artifact_file = 12,
  topology_root = 13,
  topo_geometry_dir = 14,
  topo_geometry_file = 15,
  topo_transitions_dir = 16,
  topo_transition_file = 17,
};

struct W6VirtualNodeKey {
  std::uint8_t virtual_kind{kW6ShadowVirtualKind};  // frozen kind=6 for Wave-6 views
  W6ShadowSubkind subkind{W6ShadowSubkind::hfs_root};
  platform::cluster::InodeId anchor_dir_ino{};
  platform::ports::Uuid repository_id{};
  std::string primary_name{};
  std::string secondary_name{};
  friend bool operator==(const W6VirtualNodeKey&, const W6VirtualNodeKey&) = default;
};

struct W6VirtualTableStats {
  std::size_t capacity{};
  std::size_t active_entries{};
  std::size_t pinned_entries{};
  std::size_t open_handles{};
  std::uint64_t total_evictions{};
  std::uint64_t collision_probes{};
  std::uint64_t next_generation{};
  std::uint64_t kv_writes_performed{0};
};

struct W6ShadowViewConfig {
  namespace_core::w6::Wave6MetadataStateMachine* w6_sm{nullptr};
  platform::ports::Uuid default_repository_id{};
  platform::cluster::VersionShadowHook* inner_v20_hook{nullptr};
  platform::cluster::InodeId mount_root_ino{1};
  std::size_t max_virtual_nodes{kDefaultW6MaxVirtualNodes};
  std::uint64_t virtual_inode_payload_mask{(1ULL << 63U) - 1ULL};
};

// Wave-6 `kind=6` read-only `.hfs/repository/{refs,commits,merge-requests,checks,artifacts}`
// and `.hfs/topology/{geometry,transitions}` shadow tree backed by a bounded per-mount
// in-memory virtual-node table (`0` cf_overlays/Raft writes, strictly `is_virtual(ino)`).
class W6MountShadowHook final : public platform::cluster::VersionShadowHook {
 public:
  [[nodiscard]] static platform::cluster::Result<std::shared_ptr<W6MountShadowHook>> open(
      W6ShadowViewConfig config);

  ~W6MountShadowHook() override = default;
  W6MountShadowHook(const W6MountShadowHook&) = delete;
  W6MountShadowHook& operator=(const W6MountShadowHook&) = delete;

  [[nodiscard]] bool is_shadow_entry_name(std::string_view name) const noexcept override;
  [[nodiscard]] bool handles_inode(platform::cluster::InodeId ino) const noexcept override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr> lookup(
      const platform::cluster::CallerIdentity& caller, platform::cluster::InodeId parent_ino,
      std::string_view name) override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr> getattr(
      const platform::cluster::CallerIdentity& caller, platform::cluster::InodeId ino) override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowOpenResult> open(
      const platform::cluster::CallerIdentity& caller, platform::cluster::InodeId ino,
      bool write_requested) override;

  [[nodiscard]] platform::cluster::Result<std::vector<platform::cluster::Byte>> read(
      std::uint64_t handle, std::uint64_t offset, std::size_t size) override;

  [[nodiscard]] platform::cluster::Result<std::vector<platform::cluster::ShadowDirEntry>> readdir(
      const platform::cluster::CallerIdentity& caller, platform::cluster::InodeId dir_ino) override;

  [[nodiscard]] platform::cluster::Status release(std::uint64_t handle) override;

  [[nodiscard]] platform::cluster::Status ficlone(
      const platform::cluster::CallerIdentity& caller, platform::cluster::InodeId src_ino,
      platform::cluster::InodeId dst_ino) override;

  [[nodiscard]] platform::cluster::Result<std::size_t> copy_file_range(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::CopyFileRangeRequest& req) override;

  [[nodiscard]] W6VirtualTableStats stats() const;

 private:
  explicit W6MountShadowHook(W6ShadowViewConfig config);

  struct KeyHasher {
    std::size_t operator()(const W6VirtualNodeKey& k) const noexcept;
  };

  struct VirtualEntry {
    platform::cluster::InodeId ino{};
    std::uint64_t generation{};
    W6VirtualNodeKey key{};
    std::size_t open_pins{0};
    std::list<platform::cluster::InodeId>::iterator lru_it{};
  };

  struct OpenVirtualHandle {
    platform::cluster::InodeId ino{};
    std::vector<platform::cluster::Byte> materialized_bytes{};
    bool delegated_to_inner{false};
    std::uint64_t inner_handle{0};
  };

  [[nodiscard]] platform::cluster::Result<VirtualEntry*> intern_virtual_node_locked(const W6VirtualNodeKey& key);
  [[nodiscard]] VirtualEntry* find_virtual_node_locked(platform::cluster::InodeId ino);
  [[nodiscard]] platform::cluster::Result<std::string> render_virtual_file_locked(const W6VirtualNodeKey& key) const;
  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr> build_attr_locked(
      const VirtualEntry& entry) const;

  W6ShadowViewConfig cfg_;
  mutable std::mutex mu_;
  std::list<platform::cluster::InodeId> lru_{};
  std::unordered_map<platform::cluster::InodeId, VirtualEntry> by_ino_{};
  std::unordered_map<W6VirtualNodeKey, platform::cluster::InodeId, KeyHasher> by_key_{};
  std::map<std::uint64_t, OpenVirtualHandle> handles_{};
  std::uint64_t next_generation_{1};
  std::uint64_t next_handle_id_{1};
  std::uint64_t total_evictions_{0};
  std::uint64_t collision_probes_{0};
};

}  // namespace harnessfs::versioning::w6
