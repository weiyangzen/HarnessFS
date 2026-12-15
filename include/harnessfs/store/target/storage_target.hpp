#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/store/recovery/recovery.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>

namespace harnessfs::store::target {

struct LocalStorageTargetConfig {
  std::filesystem::path segment_directory;
  std::filesystem::path index_state_directory;
  std::filesystem::path locator_state_directory;
  recovery::RecoveryLimits recovery_limits{};
  locator::JournalLimits locator_limits{};
  std::uint32_t pg_count{1};
  std::uint64_t next_segment_id{1};
  std::size_t max_staged_shards{4096};
  std::size_t max_staged_bytes{256ULL * 1024ULL * 1024ULL};
  std::uint64_t committed_features{format::kCommunityV2FullMask};
  std::uint64_t signer_key_epoch{1};
  std::optional<std::array<platform::ports::Byte, 32>> local_signing_seed{};
  std::optional<platform::ports::Ed25519PublicKey> local_public_key{};
  platform::ports::CapabilityAuthPort* auth{nullptr};
  platform::ports::RaftLogPort* raft_log{nullptr};
  std::optional<platform::ports::AuthorityScope> authority_scope{};
  std::optional<format::ResolvedVoterConfig> old_voter_config{};
  std::optional<format::ResolvedVoterConfig> new_voter_config{};
  std::uint64_t now_boottime_ns{1};
};

class LocalStorageTarget final : public platform::ports::StorageTargetPort {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<LocalStorageTarget>>
  open(LocalStorageTargetConfig config);

  ~LocalStorageTarget() override;
  LocalStorageTarget(const LocalStorageTarget&) = delete;
  LocalStorageTarget& operator=(const LocalStorageTarget&) = delete;

  [[nodiscard]] platform::ports::Status stage_shard(
      const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::SealedShardInfo>
  seal_shard(const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::ReadShardResult>
  read_shard(const platform::ports::ReadShardRequest& request) const override;
  [[nodiscard]] platform::ports::Status verify_receipt(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status publish_locator(
      const platform::ports::LocatorRecord& record) override;
  [[nodiscard]] platform::ports::Result<platform::ports::LocatorRecord>
  lookup_locator(const platform::ports::StorageObjectKey& key) const override;
  [[nodiscard]] platform::ports::Status erase(
      const platform::ports::EraseProofRequest& request) override;
  [[nodiscard]] platform::ports::Status forget_segment(
      std::uint64_t segment_id) override;

  [[nodiscard]] const recovery::RestartStore& store() const noexcept;
  [[nodiscard]] std::size_t staged_count() const noexcept;
  [[nodiscard]] platform::ports::Status checkpoint_all();
  void set_voter_configs(
      format::ResolvedVoterConfig old_cfg,
      std::optional<format::ResolvedVoterConfig> new_cfg = std::nullopt);
  void set_now_boottime_ns(std::uint64_t now_ns) noexcept;

 private:
  struct Impl;
  explicit LocalStorageTarget(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::store::target
