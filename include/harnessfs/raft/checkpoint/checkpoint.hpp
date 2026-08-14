#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <harnessfs/raft/core/core.hpp>

namespace harnessfs::raft::checkpoint {

using core::Bytes;
using core::LogEntry;
using core::LogIndex;
using core::Term;

enum class CheckpointErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  not_found,
  io_error,
  corrupt_checkpoint,
  unsupported_version,
  stale_checkpoint,
  tail_mismatch,
  size_limit,
};

[[nodiscard]] constexpr std::string_view to_string(
    CheckpointErrc error) noexcept {
  switch (error) {
    case CheckpointErrc::none: return "none";
    case CheckpointErrc::invalid_argument: return "invalid_argument";
    case CheckpointErrc::not_found: return "not_found";
    case CheckpointErrc::io_error: return "io_error";
    case CheckpointErrc::corrupt_checkpoint: return "corrupt_checkpoint";
    case CheckpointErrc::unsupported_version: return "unsupported_version";
    case CheckpointErrc::stale_checkpoint: return "stale_checkpoint";
    case CheckpointErrc::tail_mismatch: return "tail_mismatch";
    case CheckpointErrc::size_limit: return "size_limit";
  }
  return "unknown";
}

struct CheckpointError {
  CheckpointErrc code{CheckpointErrc::none};
  int system_error{};
  std::uint64_t detail{};
  std::string message;
};

struct Status {
  CheckpointError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == CheckpointErrc::none;
  }
};

template <class T>
class Result {
 public:
  [[nodiscard]] static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  [[nodiscard]] static Result failure(CheckpointErrc code, std::string message,
                                      int system_error = 0,
                                      std::uint64_t detail = 0) {
    Result result;
    result.error_ = {code, system_error, detail, std::move(message)};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const CheckpointError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  CheckpointError error_{};
};

// Opaque state-machine bytes captured exactly after last_included_index.  The
// term and membership epoch bind the checkpoint to the Raft history and voter
// configuration that produced it.
struct Checkpoint {
  LogIndex last_included_index{};
  Term last_included_term{};
  std::uint64_t membership_epoch{};
  Bytes state;

  friend bool operator==(const Checkpoint&, const Checkpoint&) = default;
};

struct RecoveryImage {
  Checkpoint checkpoint;
  std::vector<LogEntry> committed_tail;
  LogIndex commit_index{};
};

// Owns one checksummed, versioned checkpoint file.  Installation writes and
// fsyncs a same-directory temporary file, atomically renames it, and fsyncs the
// directory.  Restart therefore observes the old or new complete checkpoint,
// never a partially installed image.
class DurableCheckpoint {
 public:
  static constexpr std::size_t kMaximumStateBytes = 64U * 1024U * 1024U;

  [[nodiscard]] static Result<std::unique_ptr<DurableCheckpoint>> open(
      const std::filesystem::path& path);
  ~DurableCheckpoint();

  DurableCheckpoint(const DurableCheckpoint&) = delete;
  DurableCheckpoint& operator=(const DurableCheckpoint&) = delete;

  [[nodiscard]] const std::optional<Checkpoint>& installed() const noexcept;

  // committed_index/term prove that the state-machine snapshot does not run
  // ahead of the local durable Raft commit point.
  [[nodiscard]] Status install(const Checkpoint& checkpoint,
                               LogIndex committed_index,
                               Term committed_term);

  // Reconstructs the state from the installed checkpoint plus the exact
  // contiguous Raft suffix.  Only entries at or below durable_commit are
  // returned for application; a missing committed entry fails closed.
  [[nodiscard]] Result<RecoveryImage> recover(
      const std::vector<LogEntry>& raft_tail,
      LogIndex durable_commit) const;

 private:
  struct Impl;
  explicit DurableCheckpoint(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::raft::checkpoint
