#pragma once

#include <harnessfs/upgrade/feature_gate.hpp>

#include <harnessfs/format/codec.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/wal/checkpoint.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::upgrade {

inline constexpr std::array<format::Byte, 4> kUpgradeRecordStoreMagic{'H', 'F', 'U', 'R'};
inline constexpr format::SchemaVersion kUpgradeRecordStoreSchemaVersion{2, 0};
inline constexpr std::size_t kMaximumArchivedUpgradeRecords = 64;

struct PersistedUpgradeSnapshot {
  std::uint64_t revision{0};
  std::optional<UpgradeRecord> active_record{};
  std::vector<UpgradeRecord> archived_records{};
  FeatureActivationState feature_state{};
  friend bool operator==(const PersistedUpgradeSnapshot&, const PersistedUpgradeSnapshot&) = default;
};

[[nodiscard]] Result<format::Bytes> encode_upgrade_snapshot(const PersistedUpgradeSnapshot& snapshot);
[[nodiscard]] Result<PersistedUpgradeSnapshot> decode_upgrade_snapshot(std::span<const format::Byte> bytes);

struct RaftRecordStoreConfig {
  platform::ports::AuthorityScope authority_scope{};
  format::Uuid client_uuid{};
  std::uint64_t session_epoch{1};
  platform::wal::SyncMode sync_mode{platform::wal::SyncMode::standard};
};

class RaftUpgradeRecordStore final : public RecordStore {
 public:
  [[nodiscard]] static Result<std::unique_ptr<RaftUpgradeRecordStore>> open(
      const std::filesystem::path& state_dir, platform::ports::RaftLogPort* raft_port = nullptr,
      RaftRecordStoreConfig config = {});

  explicit RaftUpgradeRecordStore(
      platform::ports::RaftLogPort* raft_port = nullptr, RaftRecordStoreConfig config = {});

  [[nodiscard]] Result<std::optional<UpgradeRecord>> load() override;
  [[nodiscard]] bool store(const UpgradeRecord& record) override;

  [[nodiscard]] Result<std::size_t> archive_completed();
  [[nodiscard]] std::vector<UpgradeRecord> archived_records() const;
  [[nodiscard]] FeatureActivationState feature_state() const;
  [[nodiscard]] Result<FeatureActivationState> store_feature_state(const FeatureActivationState& state);
  [[nodiscard]] std::uint64_t revision() const noexcept;
  [[nodiscard]] std::uint64_t raft_commits() const noexcept;

 private:
  RaftUpgradeRecordStore(std::unique_ptr<platform::wal::CheckpointStore> checkpoint,
                         platform::ports::RaftLogPort* raft_port, RaftRecordStoreConfig config,
                         PersistedUpgradeSnapshot initial);
  [[nodiscard]] bool commit_snapshot_locked(const PersistedUpgradeSnapshot& next_snapshot);

  mutable std::mutex mutex_{};
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint_{};
  platform::ports::RaftLogPort* raft_port_{nullptr};
  RaftRecordStoreConfig config_{};
  PersistedUpgradeSnapshot snapshot_{};
  std::uint64_t next_request_seq_{1};
  std::uint64_t raft_commits_{0};
};

}  // namespace harnessfs::upgrade
