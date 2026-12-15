#include "harnessfs/platform/wal/checkpoint.hpp"

#include "harnessfs/platform/crypto/blake3.hpp"
#include "harnessfs/platform/crypto/crc32c.hpp"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <limits>

namespace harnessfs::platform::wal {
namespace {

constexpr std::array<std::byte, 4> kCheckpointMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'C'}, std::byte{'P'}};
constexpr std::string_view kCheckpointDomain{"HFS-WAL-CKPT-v2\0", 16};

Digest256 compute_checkpoint_digest(
    std::span<const std::byte, 44> hdr_prefix,
    std::span<const std::byte> payload) noexcept {
  auto hasher = crypto::Blake3Hasher::derive_key(kCheckpointDomain);
  hasher.update(hdr_prefix);
  hasher.update(payload);
  return hasher.finalize();
}

}  // namespace

CheckpointStore::CheckpointStore(UniqueFd dir_fd, FileLock lock,
                                 CheckpointOptions options,
                                 std::size_t orphans_swept)
    : dir_fd_(std::move(dir_fd)),
      lock_(std::move(lock)),
      options_(std::move(options)),
      orphans_swept_(orphans_swept) {}

CheckpointStore::~CheckpointStore() { (void)close(); }

Result<std::unique_ptr<CheckpointStore>> CheckpointStore::open(
    const std::filesystem::path& dir, CheckpointOptions options) {
  if (!is_valid_entry_name(options.checkpoint_filename) ||
      options.max_checkpoint_bytes == 0) {
    return Result<std::unique_ptr<CheckpointStore>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid checkpoint options");
  }
  if (options.acquire_lock &&
      (!is_valid_entry_name(options.lock_filename) ||
       options.lock_filename == options.checkpoint_filename)) {
    return Result<std::unique_ptr<CheckpointStore>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid checkpoint lock filename");
  }

  auto dir_res =
      open_directory_nofollow(dir, /*create_if_missing=*/true, options.sync_mode);
  if (!dir_res) {
    return Result<std::unique_ptr<CheckpointStore>>::failure(dir_res.error());
  }
  UniqueFd dir_fd = std::move(dir_res.value());

  FileLock lock;
  if (options.acquire_lock) {
    auto lock_res = FileLock::acquire(dir_fd.get(), options.lock_filename,
                                      options.lock_mode);
    if (!lock_res) {
      return Result<std::unique_ptr<CheckpointStore>>::failure(
          lock_res.error());
    }
    lock = std::move(lock_res.value());
  }

  std::size_t orphans_swept = 0;
  if (options.acquire_lock && options.sweep_orphans_on_open) {
    auto sweep_res = sweep_temp_orphans(dir_fd.get(), options.sync_mode);
    if (!sweep_res) {
      return Result<std::unique_ptr<CheckpointStore>>::failure(
          sweep_res.error());
    }
    orphans_swept = sweep_res.value();
  }

  return Result<std::unique_ptr<CheckpointStore>>::success(
      std::unique_ptr<CheckpointStore>(
          new CheckpointStore(std::move(dir_fd), std::move(lock),
                              std::move(options), orphans_swept)));
}

Status CheckpointStore::store(std::uint64_t lsn, std::uint64_t epoch,
                              std::span<const std::byte> payload) {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Status::failure(WalErrc::closed, 0, "checkpoint store is closed");
  }
  if (static_cast<std::uint64_t>(payload.size()) >
      options_.max_checkpoint_bytes) {
    return Status::failure(WalErrc::record_too_large, EMSGSIZE,
                           "checkpoint payload exceeds max_checkpoint_bytes");
  }

  std::vector<std::byte> frame(kCheckpointHeaderBytes + payload.size());
  auto hdr = std::span<std::byte, kCheckpointHeaderBytes>(
      frame.data(), kCheckpointHeaderBytes);
  std::copy(kCheckpointMagic.begin(), kCheckpointMagic.end(), hdr.begin());
  encode_le16(hdr, 4, kCheckpointFormatVersion);
  encode_le16(hdr, 6, 0);
  encode_le64(hdr, 8, lsn);
  encode_le64(hdr, 16, epoch);
  encode_le64(hdr, 24, static_cast<std::uint64_t>(payload.size()));
  encode_le32(hdr, 32, crypto::crc32c(payload));
  encode_le32(hdr, 36, 0);
  const std::uint32_t hcrc =
      crypto::crc32c(std::span<const std::byte>(hdr.data(), 40));
  encode_le32(hdr, 40, hcrc);

  const Digest256 digest = compute_checkpoint_digest(
      std::span<const std::byte, 44>(hdr.data(), 44), payload);
  for (std::size_t i = 0; i < digest.size(); ++i) {
    hdr[44 + i] = static_cast<std::byte>(digest[i]);
  }
  encode_le32(hdr, 76, 0);

  if (!payload.empty()) {
    std::copy(payload.begin(), payload.end(),
              frame.begin() + kCheckpointHeaderBytes);
  }

  return write_atomic_file(dir_fd_.get(), options_.checkpoint_filename, frame,
                           "ckpt", options_.sync_mode);
}

Status CheckpointStore::store(std::uint64_t lsn, std::uint64_t epoch,
                              std::string_view payload) {
  return store(lsn, epoch, std::as_bytes(std::span<const char>(payload)));
}

Result<std::optional<CheckpointImage>> CheckpointStore::load() const {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::closed, 0, "checkpoint store is closed");
  }

  auto fd_res =
      openat_readonly_nofollow(dir_fd_.get(), options_.checkpoint_filename);
  if (!fd_res) {
    if (fd_res.error().code == WalErrc::not_found) {
      return Result<std::optional<CheckpointImage>>::success(std::nullopt);
    }
    return Result<std::optional<CheckpointImage>>::failure(fd_res.error());
  }
  UniqueFd fd = std::move(fd_res.value());

  auto sz_res = regular_file_size(fd.get());
  if (!sz_res) {
    return Result<std::optional<CheckpointImage>>::failure(sz_res.error());
  }
  const std::uint64_t sz = sz_res.value();
  if (sz < kCheckpointHeaderBytes) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0,
        "checkpoint file smaller than 80-byte header");
  }

  std::array<std::byte, kCheckpointHeaderBytes> hdr{};
  Status st = pread_all(fd.get(), hdr, 0);
  if (!st) {
    return Result<std::optional<CheckpointImage>>::failure(st.error());
  }

  if (!std::equal(kCheckpointMagic.begin(), kCheckpointMagic.end(),
                  hdr.begin()) ||
      decode_le16(hdr, 4) != kCheckpointFormatVersion ||
      decode_le16(hdr, 6) != 0 || decode_le32(hdr, 36) != 0 ||
      decode_le32(hdr, 76) != 0) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0, "bad checkpoint header fields");
  }

  const std::uint32_t expected_hcrc =
      crypto::crc32c(std::span<const std::byte>(hdr.data(), 40));
  if (decode_le32(hdr, 40) != expected_hcrc) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0, "checkpoint header crc32c mismatch");
  }

  const std::uint64_t lsn = decode_le64(hdr, 8);
  const std::uint64_t epoch = decode_le64(hdr, 16);
  const std::uint64_t payload_len = decode_le64(hdr, 24);
  const std::uint32_t expected_pcrc = decode_le32(hdr, 32);

  if (payload_len > options_.max_checkpoint_bytes ||
      payload_len > static_cast<std::uint64_t>(
                        std::numeric_limits<std::size_t>::max()) ||
      sz - kCheckpointHeaderBytes != payload_len) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0,
        "checkpoint payload length mismatches file size");
  }

  std::vector<std::byte> payload(static_cast<std::size_t>(payload_len));
  if (payload_len > 0) {
    st = pread_all(fd.get(), payload, kCheckpointHeaderBytes);
    if (!st) {
      return Result<std::optional<CheckpointImage>>::failure(st.error());
    }
  }

  if (crypto::crc32c(payload) != expected_pcrc) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0, "checkpoint payload crc32c mismatch");
  }

  const Digest256 expected_b3 = compute_checkpoint_digest(
      std::span<const std::byte, 44>(hdr.data(), 44), payload);
  Digest256 actual_b3{};
  for (std::size_t i = 0; i < actual_b3.size(); ++i) {
    actual_b3[i] = std::to_integer<crypto::Byte>(hdr[44 + i]);
  }
  if (!crypto::constant_time_equal(actual_b3, expected_b3)) {
    return Result<std::optional<CheckpointImage>>::failure(
        WalErrc::corrupt_checkpoint, 0, "checkpoint BLAKE3 digest mismatch");
  }

  CheckpointImage image;
  image.lsn = lsn;
  image.epoch = epoch;
  image.payload = std::move(payload);
  image.orphans_swept = orphans_swept_;
  return Result<std::optional<CheckpointImage>>::success(std::move(image));
}

Result<bool> CheckpointStore::exists() const {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Result<bool>::failure(WalErrc::closed, 0,
                                 "checkpoint store is closed");
  }
  struct stat st{};
  if (::fstatat(dir_fd_.get(), options_.checkpoint_filename.c_str(), &st,
                AT_SYMLINK_NOFOLLOW) != 0) {
    const int err = errno;
    if (err == ENOENT) {
      return Result<bool>::success(false);
    }
    return Result<bool>::failure(WalErrc::io_error, err,
                                 "fstatat checkpoint failed");
  }
  if (S_ISLNK(st.st_mode)) {
    return Result<bool>::failure(WalErrc::symlink_rejected, ELOOP,
                                 "checkpoint is a symlink");
  }
  if (!S_ISREG(st.st_mode)) {
    return Result<bool>::failure(WalErrc::not_a_regular_file, EINVAL,
                                 "checkpoint is not a regular file");
  }
  return Result<bool>::success(true);
}

Status CheckpointStore::remove() {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Status::failure(WalErrc::closed, 0, "checkpoint store is closed");
  }
  if (::unlinkat(dir_fd_.get(), options_.checkpoint_filename.c_str(), 0) != 0) {
    const int err = errno;
    if (err == ENOENT) {
      return Status::success();
    }
    return Status::failure(WalErrc::io_error, err,
                           "unlinkat checkpoint failed");
  }
  return sync_dir(dir_fd_.get(), options_.sync_mode);
}

Status CheckpointStore::close() noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Status::success();
  }
  closed_ = true;
  Status st = lock_.release();
  dir_fd_.reset();
  return st;
}

}  // namespace harnessfs::platform::wal
