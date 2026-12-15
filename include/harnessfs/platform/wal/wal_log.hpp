#pragma once

#include "harnessfs/platform/wal/posix_io.hpp"
#include "harnessfs/platform/wal/types.hpp"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::platform::wal {

inline constexpr std::size_t kWalFileHeaderBytes = 64;
inline constexpr std::size_t kWalFrameHeaderBytes = 32;
inline constexpr std::size_t kWalFrameTrailerBytes = 36;
inline constexpr std::size_t kWalFrameOverheadBytes =
    kWalFrameHeaderBytes + kWalFrameTrailerBytes;
inline constexpr std::uint16_t kWalFormatVersion = 2;
inline constexpr std::uint16_t kWalFlagBatchMember = 0x0001u;

struct GroupCommitConfig {
  CoalesceMode mode{CoalesceMode::adaptive};
  std::uint32_t min_window_us{50};
  std::uint32_t max_window_us{200};
  std::uint32_t step_us{25};
  std::size_t max_batch_entries{256};
  std::size_t max_batch_bytes{4ull * 1024ull * 1024ull};
};

struct WalFaultHooks {
  std::function<Status()> on_before_pwrite{};
  std::function<Status()> on_before_sync{};
  std::function<void()> on_after_pwrite_before_sync{};
};

struct WalOptions {
  std::string lock_filename{"wal.lock"};
  std::string wal_filename{"wal.log"};
  LockMode lock_mode{LockMode::exclusive_nonblocking};
  SyncMode sync_mode{SyncMode::standard};
  RecoveryPolicy recovery_policy{RecoveryPolicy::strict_structural_tail};
  std::uint32_t max_record_bytes{kDefaultMaxRecordBytes};
  std::uint64_t initial_base_lsn{0};
  std::uint64_t initial_generation{1};
  bool sweep_orphans_on_open{true};
  GroupCommitConfig group_commit{};
  WalFaultHooks fault_hooks{};
};

struct WalWriteRequest {
  std::uint32_t record_type{0};
  std::span<const std::byte> payload{};
};

struct WalRecordView {
  std::uint64_t lsn{0};
  std::uint32_t record_type{0};
  std::uint16_t flags{0};
  std::span<const std::byte> payload{};
};

struct CommitReceipt {
  std::uint64_t lsn{0};
  std::uint64_t file_offset{0};
  std::uint64_t generation{0};
};

struct WalRecoveryInfo {
  std::uint64_t wal_generation{1};
  std::uint64_t base_lsn{0};
  std::uint64_t last_lsn{0};
  std::uint64_t valid_records{0};
  std::uint64_t valid_file_bytes{kWalFileHeaderBytes};
  std::size_t orphans_swept{0};
  bool created_new{false};
  bool torn_tail_truncated{false};
  std::uint64_t torn_bytes_discarded{0};
};

struct GroupCommitStats {
  std::uint64_t total_batches{0};
  std::uint64_t total_entries{0};
  std::uint64_t total_bytes{0};
  std::uint64_t total_syncs{0};
  std::size_t max_batch_entries_seen{0};
  std::uint32_t current_window_us{50};
};

class WalLog {
 public:
  // ReplayCallback must NOT call methods on the same WalLog instance
  // (replay() holds io_mu_ across the callback while mutators lock mu_->io_mu_).
  using ReplayCallback = std::function<Status(const WalRecordView&)>;

  [[nodiscard]] static Result<std::unique_ptr<WalLog>> open(
      const std::filesystem::path& dir, WalOptions options = {},
      ReplayCallback replay_cb = {});

  ~WalLog();

  WalLog(const WalLog&) = delete;
  WalLog& operator=(const WalLog&) = delete;
  WalLog(WalLog&&) = delete;
  WalLog& operator=(WalLog&&) = delete;

  [[nodiscard]] Result<CommitReceipt> append(std::uint32_t record_type,
                                             std::span<const std::byte> payload);

  [[nodiscard]] Result<CommitReceipt> append(std::uint32_t record_type,
                                             std::string_view payload);

  [[nodiscard]] Result<std::vector<CommitReceipt>> append_batch(
      std::span<const WalWriteRequest> requests);

  // Replays committed records. replay_cb must not re-enter *this.
  [[nodiscard]] Status replay(const ReplayCallback& replay_cb) const;

  [[nodiscard]] Status truncate_suffix(std::uint64_t keep_through_lsn);
  [[nodiscard]] Status reset_for_checkpoint(std::uint64_t new_base_lsn);

  Status close() noexcept;

  [[nodiscard]] bool is_healthy() const noexcept;
  [[nodiscard]] WalRecoveryInfo recovery_info() const noexcept;
  [[nodiscard]] GroupCommitStats stats() const noexcept;
  [[nodiscard]] std::uint64_t last_lsn() const noexcept;
  [[nodiscard]] std::uint64_t wal_generation() const noexcept;
  [[nodiscard]] std::uint64_t file_size() const noexcept;

 private:
  struct PendingBatch {
    std::vector<std::uint32_t> record_types{};
    std::vector<std::vector<std::byte>> payloads{};
    std::size_t total_payload_bytes{0};
    std::vector<CommitReceipt> receipts{};
    Status status{Status::success()};
    bool done{false};
  };

  WalLog(UniqueFd dir_fd, FileLock lock, UniqueFd wal_fd, WalOptions options,
         WalRecoveryInfo recovery, Digest256 tail_chain_digest);

  [[nodiscard]] Status recover_locked(const ReplayCallback& replay_cb);
  [[nodiscard]] Status flush_batch_unlocked(
      const std::vector<PendingBatch*>& batch,
      std::uint64_t& committed_lsn_out, std::uint64_t& committed_size_out,
      Digest256& next_digest_out, std::uint64_t& sync_duration_us_out,
      std::size_t& total_entries_out, std::uint64_t& total_bytes_out);

  UniqueFd dir_fd_{};
  FileLock lock_{};
  UniqueFd wal_fd_{};
  WalOptions options_{};

  mutable std::mutex mu_{};
  std::condition_variable cv_{};
  mutable std::mutex io_mu_{};

  bool writer_active_{false};
  bool closed_{false};
  bool healthy_{true};
  std::deque<PendingBatch*> pending_queue_{};
  std::size_t pending_entries_{0};
  std::size_t pending_bytes_{0};

  std::uint64_t generation_{1};
  std::uint64_t base_lsn_{0};
  std::uint64_t next_lsn_{1};
  std::uint64_t file_size_{kWalFileHeaderBytes};
  Digest256 tail_chain_digest_{};
  std::uint32_t current_window_us_{50};
  std::uint32_t recent_multi_streak_{0};

  WalRecoveryInfo recovery_{};
  GroupCommitStats stats_{};
};

}  // namespace harnessfs::platform::wal
