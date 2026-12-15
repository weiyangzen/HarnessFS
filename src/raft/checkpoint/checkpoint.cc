#include <harnessfs/raft/checkpoint/checkpoint.hpp>

#include <harnessfs/platform/wal/checkpoint.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <system_error>

namespace harnessfs::raft::checkpoint {
namespace {

void put_u64(std::vector<std::byte>& bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    bytes.push_back(static_cast<std::byte>((value >> shift) & 0xffU));
  }
}

std::uint64_t get_u64(std::span<const std::byte> bytes, std::size_t offset) {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(
                 std::to_integer<std::uint8_t>(bytes[offset + shift / 8]))
             << shift;
  }
  return value;
}

Status failure(CheckpointErrc code, std::string message, int system_error = 0,
               std::uint64_t detail = 0) {
  return {{code, system_error, detail, std::move(message)}};
}

CheckpointErrc map_wal_errc(platform::wal::WalErrc errc) noexcept {
  switch (errc) {
    case platform::wal::WalErrc::corrupt_checkpoint:
    case platform::wal::WalErrc::corrupt_superblock:
    case platform::wal::WalErrc::corrupt_wal:
    case platform::wal::WalErrc::unexpected_eof:
    case platform::wal::WalErrc::stale_generation:
      return CheckpointErrc::corrupt_checkpoint;
    case platform::wal::WalErrc::record_too_large:
      return CheckpointErrc::size_limit;
    case platform::wal::WalErrc::invalid_argument:
      return CheckpointErrc::invalid_argument;
    case platform::wal::WalErrc::not_found:
      return CheckpointErrc::not_found;
    default:
      return CheckpointErrc::io_error;
  }
}

bool valid_checkpoint(const Checkpoint& checkpoint) {
  return checkpoint.membership_epoch != 0 &&
         checkpoint.state.size() <= DurableCheckpoint::kMaximumStateBytes &&
         ((checkpoint.last_included_index == 0 &&
           checkpoint.last_included_term == 0) ||
          (checkpoint.last_included_index != 0 &&
           checkpoint.last_included_term != 0));
}

}  // namespace

struct DurableCheckpoint::Impl {
  std::filesystem::path path;
  std::unique_ptr<platform::wal::CheckpointStore> store;
  std::optional<Checkpoint> installed;
};

DurableCheckpoint::DurableCheckpoint(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

DurableCheckpoint::~DurableCheckpoint() = default;

Result<std::unique_ptr<DurableCheckpoint>> DurableCheckpoint::open(
    const std::filesystem::path& path) {
  if (path.empty() || path.filename().empty()) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        CheckpointErrc::invalid_argument, "checkpoint path is empty");
  }
  std::error_code error;
  const auto absolute_path = std::filesystem::absolute(path, error);
  if (error) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        CheckpointErrc::io_error, "checkpoint path resolution failed",
        error.value());
  }

  platform::wal::CheckpointOptions opts;
  opts.checkpoint_filename = absolute_path.filename().string();
  opts.lock_filename = opts.checkpoint_filename + ".lock";
  opts.lock_mode = platform::wal::LockMode::exclusive_nonblocking;
  opts.sync_mode = platform::wal::SyncMode::standard;
  opts.max_checkpoint_bytes = kMaximumStateBytes + 8;
  opts.acquire_lock = true;
  opts.sweep_orphans_on_open = true;

  auto store_res =
      platform::wal::CheckpointStore::open(absolute_path.parent_path(), opts);
  if (!store_res) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        map_wal_errc(store_res.error().code), store_res.error().message,
        store_res.error().sys_errno);
  }

  auto loaded = store_res.value()->load();
  if (!loaded) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        map_wal_errc(loaded.error().code), loaded.error().message,
        loaded.error().sys_errno);
  }

  auto impl = std::make_unique<Impl>();
  impl->path = absolute_path;
  impl->store = std::move(store_res.value());

  if (loaded.value()) {
    const auto& img = *loaded.value();
    if (img.payload.size() < 8 ||
        img.payload.size() - 8 > kMaximumStateBytes) {
      return Result<std::unique_ptr<DurableCheckpoint>>::failure(
          CheckpointErrc::corrupt_checkpoint,
          "invalid checkpoint payload size");
    }
    Checkpoint cp;
    cp.last_included_index = img.lsn;
    cp.membership_epoch = img.epoch;
    cp.last_included_term = get_u64(img.payload, 0);
    cp.state.resize(img.payload.size() - 8);
    for (std::size_t i = 0; i < cp.state.size(); ++i) {
      cp.state[i] = std::to_integer<std::uint8_t>(img.payload[8 + i]);
    }
    if (!valid_checkpoint(cp)) {
      return Result<std::unique_ptr<DurableCheckpoint>>::failure(
          CheckpointErrc::corrupt_checkpoint,
          "invalid checkpoint metadata");
    }
    impl->installed.emplace(std::move(cp));
  }

  return Result<std::unique_ptr<DurableCheckpoint>>::success(
      std::unique_ptr<DurableCheckpoint>(
          new DurableCheckpoint(std::move(impl))));
}

const std::optional<Checkpoint>& DurableCheckpoint::installed() const noexcept {
  return impl_->installed;
}

Status DurableCheckpoint::install(const Checkpoint& checkpoint,
                                  LogIndex committed_index,
                                  Term committed_term) {
  if (!valid_checkpoint(checkpoint) ||
      checkpoint.last_included_index != committed_index ||
      checkpoint.last_included_term != committed_term) {
    return failure(CheckpointErrc::invalid_argument,
                   "checkpoint must match the proven durable commit point");
  }
  if (impl_->installed) {
    if (checkpoint.last_included_index <
        impl_->installed->last_included_index) {
      return failure(CheckpointErrc::stale_checkpoint,
                     "checkpoint installation would regress the log index");
    }
    if (checkpoint.last_included_index ==
        impl_->installed->last_included_index) {
      if (checkpoint == *impl_->installed) return {};
      return failure(CheckpointErrc::corrupt_checkpoint,
                     "checkpoint index has conflicting content");
    }
    if (checkpoint.last_included_term <
            impl_->installed->last_included_term ||
        checkpoint.membership_epoch < impl_->installed->membership_epoch) {
      return failure(
          CheckpointErrc::stale_checkpoint,
          "checkpoint would regress its term or membership epoch");
    }
  }

  std::vector<std::byte> payload;
  payload.reserve(8 + checkpoint.state.size());
  put_u64(payload, checkpoint.last_included_term);
  for (std::uint8_t b : checkpoint.state) {
    payload.push_back(static_cast<std::byte>(b));
  }
  auto st = impl_->store->store(checkpoint.last_included_index,
                                checkpoint.membership_epoch, payload);
  if (!st) {
    return failure(map_wal_errc(st.error().code), st.error().message,
                   st.error().sys_errno);
  }
  impl_->installed = checkpoint;
  return {};
}

Result<RecoveryImage> DurableCheckpoint::recover(
    const std::vector<LogEntry>& raft_tail,
    LogIndex durable_commit) const {
  if (!impl_->installed) {
    return Result<RecoveryImage>::failure(
        CheckpointErrc::not_found, "no installed checkpoint");
  }
  const auto& checkpoint = *impl_->installed;
  if (durable_commit < checkpoint.last_included_index) {
    return Result<RecoveryImage>::failure(
        CheckpointErrc::tail_mismatch,
        "durable commit index precedes the installed checkpoint");
  }
  LogIndex expected = checkpoint.last_included_index;
  Term previous_term = checkpoint.last_included_term;
  for (const auto& entry : raft_tail) {
    if (expected == std::numeric_limits<LogIndex>::max() ||
        entry.index != expected + 1 || entry.term == 0 ||
        entry.term < previous_term ||
        entry.command.size() > core::DurableLog::kMaximumCommandBytes) {
      return Result<RecoveryImage>::failure(
          CheckpointErrc::tail_mismatch,
          "Raft tail is not an exact contiguous checkpoint suffix");
    }
    expected = entry.index;
    previous_term = entry.term;
  }
  if (expected < durable_commit) {
    return Result<RecoveryImage>::failure(
        CheckpointErrc::tail_mismatch,
        "Raft tail omits a durable committed entry");
  }
  RecoveryImage image{checkpoint, {}, durable_commit};
  for (const auto& entry : raft_tail) {
    if (entry.index <= durable_commit) image.committed_tail.push_back(entry);
  }
  return Result<RecoveryImage>::success(std::move(image));
}

}  // namespace harnessfs::raft::checkpoint
