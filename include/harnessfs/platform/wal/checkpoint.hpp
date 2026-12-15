#pragma once

#include "harnessfs/platform/wal/posix_io.hpp"
#include "harnessfs/platform/wal/types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::platform::wal {

inline constexpr std::size_t kCheckpointHeaderBytes = 80;
inline constexpr std::uint16_t kCheckpointFormatVersion = 2;

struct CheckpointOptions {
  std::string lock_filename{"checkpoint.lock"};
  std::string checkpoint_filename{"checkpoint.bin"};
  LockMode lock_mode{LockMode::exclusive_nonblocking};
  SyncMode sync_mode{SyncMode::standard};
  std::uint64_t max_checkpoint_bytes{kDefaultMaxCheckpointBytes};
  bool acquire_lock{true};
  bool sweep_orphans_on_open{true};
};

struct CheckpointImage {
  std::uint64_t lsn{0};
  std::uint64_t epoch{0};
  std::vector<std::byte> payload{};
  std::size_t orphans_swept{0};
};

class CheckpointStore {
 public:
  [[nodiscard]] static Result<std::unique_ptr<CheckpointStore>> open(
      const std::filesystem::path& dir, CheckpointOptions options = {});

  ~CheckpointStore();

  CheckpointStore(const CheckpointStore&) = delete;
  CheckpointStore& operator=(const CheckpointStore&) = delete;
  CheckpointStore(CheckpointStore&&) = delete;
  CheckpointStore& operator=(CheckpointStore&&) = delete;

  [[nodiscard]] Status store(std::uint64_t lsn, std::uint64_t epoch,
                             std::span<const std::byte> payload);

  [[nodiscard]] Status store(std::uint64_t lsn, std::uint64_t epoch,
                             std::string_view payload);

  [[nodiscard]] Result<std::optional<CheckpointImage>> load() const;
  [[nodiscard]] Result<bool> exists() const;
  [[nodiscard]] Status remove();
  Status close() noexcept;

 private:
  CheckpointStore(UniqueFd dir_fd, FileLock lock, CheckpointOptions options,
                  std::size_t orphans_swept);

  UniqueFd dir_fd_{};
  FileLock lock_{};
  CheckpointOptions options_{};
  mutable std::mutex mu_{};
  bool closed_{false};
  std::size_t orphans_swept_{0};
};

}  // namespace harnessfs::platform::wal
