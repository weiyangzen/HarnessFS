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

inline constexpr std::size_t kSuperblockHeaderBytes = 64;
inline constexpr std::uint16_t kSuperblockFormatVersion = 2;

struct SuperblockOptions {
  std::string lock_filename{"superblock.lock"};
  std::string slot_a_filename{"superblock.a"};
  std::string slot_b_filename{"superblock.b"};
  LockMode lock_mode{LockMode::exclusive_nonblocking};
  SyncMode sync_mode{SyncMode::standard};
  std::uint32_t max_payload_bytes{kDefaultMaxSuperblockBytes};
  bool acquire_lock{true};
  bool sweep_orphans_on_open{true};
};

struct SuperblockState {
  std::uint64_t generation{0};
  std::uint32_t active_slot{0};
  std::vector<std::byte> payload{};
  bool fallback_used{false};
  std::optional<std::uint32_t> corrupt_slot{};
  std::optional<std::uint32_t> missing_slot{};
  std::size_t orphans_swept{0};
};

class DualSlotSuperblock {
 public:
  [[nodiscard]] static Result<std::unique_ptr<DualSlotSuperblock>> open(
      const std::filesystem::path& dir, SuperblockOptions options = {});

  ~DualSlotSuperblock();

  DualSlotSuperblock(const DualSlotSuperblock&) = delete;
  DualSlotSuperblock& operator=(const DualSlotSuperblock&) = delete;
  DualSlotSuperblock(DualSlotSuperblock&&) = delete;
  DualSlotSuperblock& operator=(DualSlotSuperblock&&) = delete;

  [[nodiscard]] Result<std::optional<SuperblockState>> load();

  [[nodiscard]] Result<SuperblockState> commit(
      std::uint64_t next_generation, std::span<const std::byte> payload);

  [[nodiscard]] Result<SuperblockState> commit(std::uint64_t next_generation,
                                               std::string_view payload);

  [[nodiscard]] std::uint64_t current_generation() const noexcept;
  [[nodiscard]] std::uint32_t active_slot() const noexcept;
  Status close() noexcept;

 private:
  DualSlotSuperblock(UniqueFd dir_fd, FileLock lock, SuperblockOptions options,
                     std::size_t orphans_swept);

  UniqueFd dir_fd_{};
  FileLock lock_{};
  SuperblockOptions options_{};
  mutable std::mutex mu_{};
  bool closed_{false};
  bool has_active_{false};
  std::uint64_t current_generation_{0};
  std::uint32_t active_slot_{0};
  std::optional<std::uint32_t> known_repair_slot_{};
  std::size_t orphans_swept_{0};
};

}  // namespace harnessfs::platform::wal
