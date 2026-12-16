#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/ver003_hooks.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::snapshot {

struct SnapshotRecordV2 {
  std::uint64_t snapshot_id{}, namespace_seq{};
  bool is_internal{false};
  std::uint64_t refcount{1}, created_ns{};
  std::string name{};
  friend bool operator==(const SnapshotRecordV2&, const SnapshotRecordV2&) = default;
};

struct SnapshotCreateCommandV2 {
  std::uint64_t expected_sequence{}, created_ns{};
  std::string name{};
};

struct SnapshotDeleteCommandV2 { std::string name{}; };

class SnapshotCatalogV2 final : public namespace_core::OverlaySnapshotResolver {
 public:
  SnapshotCatalogV2() = default;
  ~SnapshotCatalogV2() override = default;

  [[nodiscard]] platform::ports::Result<std::uint64_t> pin_internal_snapshot(
      std::uint64_t namespace_seq, namespace_core::ScopedKvAccessor& kv) override;
  [[nodiscard]] platform::ports::Status unpin_internal_snapshot(
      std::uint64_t snapshot_id, namespace_core::ScopedKvAccessor& kv) override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup_at_snapshot(
      std::uint64_t snapshot_id, std::uint64_t snapshot_seq,
      platform::ports::InodeId parent, std::string_view name,
      const namespace_core::KvReader& reader) const override;
  [[nodiscard]] platform::ports::Result<namespace_core::InodeRecordV2> getattr_at_snapshot(
      std::uint64_t snapshot_id, std::uint64_t snapshot_seq,
      platform::ports::InodeId ino, const namespace_core::KvReader& reader) const override;
  [[nodiscard]] bool is_snapshot_alive(
      std::uint64_t snapshot_id, const namespace_core::KvReader& reader) const override;

  [[nodiscard]] platform::ports::Result<SnapshotRecordV2> create_snapshot(
      namespace_core::ScopedKvAccessor& kv, std::string_view name,
      std::uint64_t expected_sequence, std::uint64_t current_ns_seq,
      std::uint64_t created_ns = 0);
  [[nodiscard]] platform::ports::Status delete_snapshot(
      namespace_core::ScopedKvAccessor& kv, std::string_view name);
  [[nodiscard]] platform::ports::Result<SnapshotRecordV2> get_snapshot(
      const namespace_core::KvReader& reader, std::string_view name) const;
  [[nodiscard]] platform::ports::Result<SnapshotRecordV2> get_snapshot_by_id(
      const namespace_core::KvReader& reader, std::uint64_t snapshot_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<SnapshotRecordV2>> list_snapshots(
      const namespace_core::KvReader& reader, bool include_internal = false) const;
  [[nodiscard]] platform::ports::Result<std::vector<std::uint64_t>> pinned_sequences(
      const namespace_core::KvReader& reader) const;
  [[nodiscard]] bool is_sequence_pinned(
      std::uint64_t seq, const namespace_core::KvReader& reader) const;

  void register_handlers(namespace_core::UnifiedMetadataStateMachine& sm);

  [[nodiscard]] static platform::ports::Bytes encode_create_body(const SnapshotCreateCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<SnapshotCreateCommandV2> decode_create_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_delete_body(const SnapshotDeleteCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<SnapshotDeleteCommandV2> decode_delete_body(
      std::span<const std::uint8_t> body);

  [[nodiscard]] static namespace_core::KvBytes record_key(std::uint64_t snapshot_id);
  [[nodiscard]] static namespace_core::KvBytes name_key(std::string_view name);
  [[nodiscard]] static namespace_core::KvBytes meta_key();
  [[nodiscard]] static namespace_core::KvBytes seq_index_key(
      std::uint64_t namespace_seq, std::uint64_t snapshot_id);
};

}  // namespace harnessfs::snapshot
