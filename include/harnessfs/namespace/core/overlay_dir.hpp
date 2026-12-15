#pragma once

#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/ver003_hooks.hpp>
#include <harnessfs/platform/cluster/types.hpp>

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_core {

inline constexpr std::uint8_t kOverlayMaxRedirectDepth = 16;
inline constexpr std::size_t kOverlayCollapseMaxBytes = 512U * 1024U;

enum class OverlayState : std::uint8_t { active = 1, retiring = 2, retired = 3 };
enum class OverlayResolverKind : std::uint8_t { native_rank = 1, native_direct_lt42 = 2, hfdt_rank = 3 };
enum class OverlayCopyState : std::uint8_t { copied_up = 1, whiteout = 2, redirected = 3 };
enum class OverlayDeltaOp : std::uint8_t { whiteout = 1, create = 2, redirect = 3 };

struct OverlayDescriptorV21 {
  std::uint32_t slot_id{}; std::uint64_t slot_generation{1}; OverlayState state{OverlayState::active};
  platform::ports::InodeId overlay_root_ino{}; std::uint64_t base_snapshot_id{}; std::uint64_t base_snapshot_seq{};
  OverlayResolverKind resolver_kind{OverlayResolverKind::native_direct_lt42}; std::uint32_t resolver_version{1};
  std::uint64_t lower_identity_count{}; platform::ports::Digest256 identity_index_root{};
  platform::ports::InodeId upper_backing_root_ino{}; std::uint64_t created_seq{}; std::uint64_t retire_grace_seq{};
  friend bool operator==(const OverlayDescriptorV21&, const OverlayDescriptorV21&) = default;
};

struct OverlayCopyUpEntry {
  platform::ports::InodeId exposed_ino{}; std::uint64_t exposed_gen{};
  platform::ports::InodeId backing_ino{}; std::uint64_t backing_gen{};
  OverlayCopyState state{OverlayCopyState::copied_up};
  friend bool operator==(const OverlayCopyUpEntry&, const OverlayCopyUpEntry&) = default;
};

struct OverlayDirDelta {
  OverlayDeltaOp op{OverlayDeltaOp::create};
  platform::ports::InodeId child_exposed_ino{}; platform::ports::InodeId target_backing_ino{};
  std::uint64_t redirect_lower_id{}; OverlayResolverKind redirect_kind{OverlayResolverKind::native_direct_lt42};
  std::uint8_t depth{0}; KvBytes collapsed_delta{};
  friend bool operator==(const OverlayDirDelta&, const OverlayDirDelta&) = default;
};

struct OverlayDirEntry {
  std::string name{}; platform::ports::InodeId exposed_ino{}; InodeKindV2 kind{InodeKindV2::regular};
  friend bool operator==(const OverlayDirEntry&, const OverlayDirEntry&) = default;
};

struct OverlayOpenResult {
  platform::ports::InodeId exposed_ino{}; std::uint64_t exposed_generation{};
  std::uint64_t pin_id{}; bool acquired_new_pin{false};
};

class OverlayDirManager {
 public:
  using AllocCanonicalFn = std::function<platform::ports::Result<std::pair<platform::ports::InodeId, std::uint64_t>>(KvWriteBatch&)>;
  OverlayDirManager() = default;

  [[nodiscard]] platform::ports::Result<OverlayDescriptorV21> create_overlay(
      const KvReader& reader, std::uint32_t slot_id, platform::ports::InodeId lower_root_ino,
      std::uint64_t base_snapshot_id, std::uint64_t base_snapshot_seq, OverlayResolverKind resolver_kind,
      std::uint64_t lower_identity_count, const platform::ports::Digest256& identity_index_root,
      std::uint64_t seq, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Status retire_overlay(
      const KvReader& reader, std::uint32_t slot_id, std::uint64_t grace_seq, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Result<OverlayDescriptorV21> reuse_slot(
      const KvReader& reader, std::uint32_t slot_id, platform::ports::InodeId new_lower_root_ino,
      std::uint64_t base_snapshot_id, std::uint64_t base_snapshot_seq, OverlayResolverKind resolver_kind,
      std::uint64_t lower_identity_count, const platform::ports::Digest256& identity_index_root,
      std::uint64_t current_seq, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup(
      const KvReader& reader, const OverlaySnapshotResolver& resolver,
      platform::ports::InodeId parent_exposed_ino, std::string_view name) const;

  [[nodiscard]] platform::ports::Result<InodeRecordV2> getattr(
      const KvReader& reader, const OverlaySnapshotResolver& resolver, platform::ports::InodeId exposed_ino) const;

  [[nodiscard]] platform::ports::Result<std::vector<OverlayDirEntry>> readdir(
      const KvReader& reader, const OverlaySnapshotResolver& resolver, platform::ports::InodeId dir_exposed_ino) const;

  [[nodiscard]] platform::ports::Result<OverlayOpenResult> open_entry(
      const KvReader& reader, const OverlaySnapshotResolver& resolver, const platform::ports::Uuid& session_id,
      platform::ports::InodeId exposed_ino, bool historical_or_unlink_sensitive, std::uint64_t pin_id_alloc,
      std::uint64_t seq, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Status verify_handle(
      const KvReader& reader, platform::ports::InodeId exposed_ino, std::uint64_t handle_generation) const;

  [[nodiscard]] platform::ports::Result<OverlayCopyUpEntry> ensure_copy_up(
      const KvReader& reader, const OverlaySnapshotResolver& resolver, platform::ports::InodeId exposed_ino,
      std::uint64_t seq, const AllocCanonicalFn& alloc_canonical, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Result<OverlayCopyUpEntry> hardlink_entry(
      const KvReader& reader, const OverlaySnapshotResolver& resolver, platform::ports::InodeId target_exposed_ino,
      platform::ports::InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t seq,
      const AllocCanonicalFn& alloc_canonical, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Status rename_lower_dir(
      const KvReader& reader, const OverlaySnapshotResolver& resolver,
      platform::ports::InodeId old_parent_exposed_ino, std::string_view old_name,
      platform::ports::InodeId new_parent_exposed_ino, std::string_view new_name,
      std::uint64_t seq, KvWriteBatch& batch) const;

  [[nodiscard]] platform::ports::Result<OverlayDescriptorV21> get_descriptor(const KvReader& reader, std::uint32_t slot_id) const;
  [[nodiscard]] platform::ports::Result<std::uint64_t> read_exposed_generation(const KvReader& reader, platform::ports::InodeId exposed_ino) const;

  [[nodiscard]] static KvBytes encode_descriptor(const OverlayDescriptorV21& d);
  [[nodiscard]] static platform::ports::Result<OverlayDescriptorV21> decode_descriptor(std::span<const std::byte> data);
  [[nodiscard]] static KvBytes encode_copy_up(const OverlayCopyUpEntry& e);
  [[nodiscard]] static platform::ports::Result<OverlayCopyUpEntry> decode_copy_up(std::span<const std::byte> data);
  [[nodiscard]] static KvBytes encode_delta(const OverlayDirDelta& d);
  [[nodiscard]] static platform::ports::Result<OverlayDirDelta> decode_delta(std::span<const std::byte> data);
  [[nodiscard]] static KvBytes descriptor_key(std::uint32_t slot_id);
  [[nodiscard]] static KvBytes copy_up_key(std::uint32_t slot_id, std::uint64_t slot_gen, std::uint64_t lower_id);
  [[nodiscard]] static KvBytes delta_key(std::uint32_t slot_id, std::uint64_t slot_gen, std::uint64_t parent_lower_id, std::string_view name);
  [[nodiscard]] static KvBytes backref_key(platform::ports::InodeId backing_ino);
  [[nodiscard]] static KvBytes exposed_gen_key(platform::ports::InodeId exposed_ino);
};

}  // namespace harnessfs::namespace_core
