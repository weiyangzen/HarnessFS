#include <harnessfs/raft/checkpoint/checkpoint.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <system_error>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::raft::checkpoint {
namespace {

constexpr std::array<std::uint8_t, 8> kMagic{'H', 'F', 'S', 'C', 'K', 'P', 'T', '1'};
constexpr std::uint32_t kVersion = 1;
constexpr std::size_t kHeaderBytes = 48;
constexpr std::size_t kChecksumOffset = 44;

void put_u32(Bytes& bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u64(Bytes& bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

std::uint32_t get_u32(const Bytes& bytes, std::size_t offset) {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(bytes[offset + shift / 8]) << shift;
  }
  return value;
}

std::uint64_t get_u64(const Bytes& bytes, std::size_t offset) {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(bytes[offset + shift / 8]) << shift;
  }
  return value;
}

std::uint32_t crc32c(const std::uint8_t* data, std::size_t size) {
  std::uint32_t crc = ~std::uint32_t{0};
  for (std::size_t index = 0; index != size; ++index) {
    crc ^= data[index];
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f63b78U & mask);
    }
  }
  return ~crc;
}

Status failure(CheckpointErrc code, std::string message, int system_error = 0,
               std::uint64_t detail = 0) {
  return {{code, system_error, detail, std::move(message)}};
}

bool valid_checkpoint(const Checkpoint& checkpoint) {
  return checkpoint.membership_epoch != 0 &&
         checkpoint.state.size() <= DurableCheckpoint::kMaximumStateBytes &&
         ((checkpoint.last_included_index == 0 &&
           checkpoint.last_included_term == 0) ||
          (checkpoint.last_included_index != 0 &&
           checkpoint.last_included_term != 0));
}

Result<Checkpoint> decode(const Bytes& bytes) {
  if (bytes.size() < kHeaderBytes ||
      !std::equal(kMagic.begin(), kMagic.end(), bytes.begin())) {
    return Result<Checkpoint>::failure(CheckpointErrc::corrupt_checkpoint,
                                       "invalid checkpoint header");
  }
  if (get_u32(bytes, 8) != kVersion) {
    return Result<Checkpoint>::failure(CheckpointErrc::unsupported_version,
                                       "unsupported checkpoint version");
  }
  const auto state_size = get_u64(bytes, 36);
  if (state_size > DurableCheckpoint::kMaximumStateBytes ||
      state_size != bytes.size() - kHeaderBytes) {
    return Result<Checkpoint>::failure(CheckpointErrc::corrupt_checkpoint,
                                       "invalid checkpoint state length");
  }
  Bytes checked(bytes);
  const auto expected_checksum = get_u32(checked, kChecksumOffset);
  std::fill_n(checked.begin() + kChecksumOffset, 4, std::uint8_t{0});
  if (crc32c(checked.data(), checked.size()) != expected_checksum) {
    return Result<Checkpoint>::failure(CheckpointErrc::corrupt_checkpoint,
                                       "checkpoint checksum mismatch");
  }
  Checkpoint checkpoint;
  checkpoint.last_included_index = get_u64(bytes, 12);
  checkpoint.last_included_term = get_u64(bytes, 20);
  checkpoint.membership_epoch = get_u64(bytes, 28);
  checkpoint.state.assign(bytes.begin() + kHeaderBytes, bytes.end());
  if (!valid_checkpoint(checkpoint)) {
    return Result<Checkpoint>::failure(CheckpointErrc::corrupt_checkpoint,
                                       "invalid checkpoint metadata");
  }
  return Result<Checkpoint>::success(std::move(checkpoint));
}

Bytes encode(const Checkpoint& checkpoint) {
  Bytes bytes;
  bytes.reserve(kHeaderBytes + checkpoint.state.size());
  bytes.insert(bytes.end(), kMagic.begin(), kMagic.end());
  put_u32(bytes, kVersion);
  put_u64(bytes, checkpoint.last_included_index);
  put_u64(bytes, checkpoint.last_included_term);
  put_u64(bytes, checkpoint.membership_epoch);
  put_u64(bytes, checkpoint.state.size());
  put_u32(bytes, 0);
  bytes.insert(bytes.end(), checkpoint.state.begin(), checkpoint.state.end());
  const auto checksum = crc32c(bytes.data(), bytes.size());
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes[kChecksumOffset + shift / 8] =
        static_cast<std::uint8_t>(checksum >> shift);
  }
  return bytes;
}

Status write_all(int descriptor, const Bytes& bytes) {
  std::size_t done = 0;
  while (done != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + done,
                               bytes.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      return failure(CheckpointErrc::io_error,
                     "checkpoint write failed", errno);
    }
    done += static_cast<std::size_t>(count);
  }
  return {};
}

Result<Bytes> read_file(const std::filesystem::path& path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    const auto code = errno == ENOENT ? CheckpointErrc::not_found
                                      : CheckpointErrc::io_error;
    return Result<Bytes>::failure(code, "checkpoint open failed", errno);
  }
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
      metadata.st_size < static_cast<off_t>(kHeaderBytes) ||
      metadata.st_size > static_cast<off_t>(
                               kHeaderBytes +
                               DurableCheckpoint::kMaximumStateBytes)) {
    const int error = errno;
    ::close(descriptor);
    return Result<Bytes>::failure(CheckpointErrc::corrupt_checkpoint,
                                  "checkpoint is not a bounded regular file",
                                  error);
  }
  Bytes bytes(static_cast<std::size_t>(metadata.st_size));
  std::size_t done = 0;
  while (done != bytes.size()) {
    const auto count = ::read(descriptor, bytes.data() + done,
                              bytes.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      const int error = errno;
      ::close(descriptor);
      return Result<Bytes>::failure(CheckpointErrc::io_error,
                                    "checkpoint read failed", error);
    }
    done += static_cast<std::size_t>(count);
  }
  ::close(descriptor);
  return Result<Bytes>::success(std::move(bytes));
}

}  // namespace

struct DurableCheckpoint::Impl {
  std::filesystem::path path;
  std::filesystem::path lock_path;
  int lock_descriptor{-1};
  std::optional<Checkpoint> installed;

  ~Impl() {
    if (lock_descriptor >= 0) {
      ::flock(lock_descriptor, LOCK_UN);
      ::close(lock_descriptor);
    }
  }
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
  std::filesystem::create_directories(absolute_path.parent_path(), error);
  if (error) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        CheckpointErrc::io_error, "checkpoint directory creation failed",
        error.value());
  }
  auto impl = std::make_unique<Impl>();
  impl->path = absolute_path;
  impl->lock_path = absolute_path;
  impl->lock_path += ".lock";
  impl->lock_descriptor =
      ::open(impl->lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
             0600);
  if (impl->lock_descriptor < 0 ||
      ::flock(impl->lock_descriptor, LOCK_EX | LOCK_NB) != 0) {
    const int system_error = errno;
    if (impl->lock_descriptor >= 0) {
      ::close(impl->lock_descriptor);
      impl->lock_descriptor = -1;
    }
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        CheckpointErrc::io_error, "checkpoint already has a live writer",
        system_error);
  }

  auto bytes = read_file(absolute_path);
  if (bytes) {
    auto checkpoint = decode(bytes.value());
    if (!checkpoint) {
      return Result<std::unique_ptr<DurableCheckpoint>>::failure(
          checkpoint.error().code, checkpoint.error().message,
          checkpoint.error().system_error, checkpoint.error().detail);
    }
    impl->installed.emplace(std::move(checkpoint).value());
  } else if (bytes.error().code != CheckpointErrc::not_found) {
    return Result<std::unique_ptr<DurableCheckpoint>>::failure(
        bytes.error().code, bytes.error().message, bytes.error().system_error,
        bytes.error().detail);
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

  const Bytes bytes = encode(checkpoint);
  auto temporary = impl_->path;
  temporary += ".installing";
  const int descriptor = ::open(temporary.c_str(),
                                O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
                                    O_NOFOLLOW,
                                0600);
  if (descriptor < 0) {
    return failure(CheckpointErrc::io_error,
                   "temporary checkpoint open failed", errno);
  }
  auto status = write_all(descriptor, bytes);
  if (status && ::fdatasync(descriptor) != 0) {
    status = failure(CheckpointErrc::io_error,
                     "temporary checkpoint sync failed", errno);
  }
  const int close_error = ::close(descriptor);
  if (status && close_error != 0) {
    status = failure(CheckpointErrc::io_error,
                     "temporary checkpoint close failed", errno);
  }
  if (!status) {
    ::unlink(temporary.c_str());
    return status;
  }
  if (::rename(temporary.c_str(), impl_->path.c_str()) != 0) {
    const int system_error = errno;
    ::unlink(temporary.c_str());
    return failure(CheckpointErrc::io_error,
                   "checkpoint rename failed", system_error);
  }
  const int directory =
      ::open(impl_->path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory < 0 || ::fsync(directory) != 0) {
    const int system_error = errno;
    if (directory >= 0) ::close(directory);
    return failure(CheckpointErrc::io_error,
                   "checkpoint directory sync failed", system_error);
  }
  ::close(directory);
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
