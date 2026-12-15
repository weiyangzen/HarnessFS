#include "harnessfs/platform/wal/wal_log.hpp"

#include "harnessfs/platform/crypto/blake3.hpp"
#include "harnessfs/platform/crypto/crc32c.hpp"

#include <errno.h>
#include <fcntl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>

namespace harnessfs::platform::wal {
namespace {

constexpr std::array<std::byte, 4> kWalFileMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'W'}, std::byte{'H'}};
constexpr std::array<std::byte, 4> kWalFrameMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'W'}, std::byte{'L'}};

constexpr std::string_view kWalFileDomain{"HFS-WAL-FILE-v2\0", 16};
constexpr std::string_view kWalFrameDomain{"HFS-WAL-FRAME-v2\0", 17};

Digest256 compute_seed_chain_digest(std::uint64_t generation,
                                    std::uint64_t base_lsn) noexcept {
  auto hasher = crypto::Blake3Hasher::derive_key(kWalFileDomain);
  hasher.update_le64(generation);
  hasher.update_le64(base_lsn);
  return hasher.finalize();
}

Digest256 compute_frame_chain_digest(
    const Digest256& prev_digest,
    std::span<const std::byte, kWalFrameHeaderBytes> hdr,
    std::span<const std::byte> payload,
    std::span<const std::byte, 4> payload_crc_le) noexcept {
  auto hasher = crypto::Blake3Hasher::derive_key(kWalFrameDomain);
  hasher.update(std::span<const crypto::Byte>(prev_digest));
  hasher.update(hdr);
  hasher.update(payload);
  hasher.update(payload_crc_le);
  return hasher.finalize();
}

std::array<std::byte, kWalFileHeaderBytes> encode_wal_file_header(
    std::uint64_t generation, std::uint64_t base_lsn,
    const Digest256& seed_digest) noexcept {
  std::array<std::byte, kWalFileHeaderBytes> buf{};
  std::copy(kWalFileMagic.begin(), kWalFileMagic.end(), buf.begin());
  encode_le16(buf, 4, kWalFormatVersion);
  encode_le16(buf, 6, 0);
  encode_le64(buf, 8, generation);
  encode_le64(buf, 16, base_lsn);
  for (std::size_t i = 0; i < seed_digest.size(); ++i) {
    buf[24 + i] = static_cast<std::byte>(seed_digest[i]);
  }
  encode_le32(buf, 56, 0);
  const std::uint32_t hcrc =
      crypto::crc32c(std::span<const std::byte>(buf.data(), 60));
  encode_le32(buf, 60, hcrc);
  return buf;
}

struct ParsedWalFileHeader {
  std::uint64_t generation{0};
  std::uint64_t base_lsn{0};
  Digest256 seed_digest{};
};

Result<ParsedWalFileHeader> decode_wal_file_header(
    std::span<const std::byte, kWalFileHeaderBytes> buf) {
  if (!std::equal(kWalFileMagic.begin(), kWalFileMagic.end(), buf.begin())) {
    return Result<ParsedWalFileHeader>::failure(WalErrc::corrupt_wal, 0,
                                                "bad WAL file header magic");
  }
  if (decode_le16(buf, 4) != kWalFormatVersion || decode_le16(buf, 6) != 0 ||
      decode_le32(buf, 56) != 0) {
    return Result<ParsedWalFileHeader>::failure(WalErrc::corrupt_wal, 0,
                                                "unsupported WAL file header");
  }
  const std::uint32_t expected_crc =
      crypto::crc32c(std::span<const std::byte>(buf.data(), 60));
  if (decode_le32(buf, 60) != expected_crc) {
    return Result<ParsedWalFileHeader>::failure(
        WalErrc::corrupt_wal, 0, "WAL file header crc32c mismatch");
  }
  ParsedWalFileHeader out;
  out.generation = decode_le64(buf, 8);
  out.base_lsn = decode_le64(buf, 16);
  if (out.generation == 0) {
    return Result<ParsedWalFileHeader>::failure(WalErrc::corrupt_wal, 0,
                                                "WAL generation must be >= 1");
  }
  const Digest256 expected_seed =
      compute_seed_chain_digest(out.generation, out.base_lsn);
  for (std::size_t i = 0; i < out.seed_digest.size(); ++i) {
    out.seed_digest[i] = std::to_integer<crypto::Byte>(buf[24 + i]);
  }
  if (!crypto::constant_time_equal(out.seed_digest, expected_seed)) {
    return Result<ParsedWalFileHeader>::failure(
        WalErrc::corrupt_wal, 0, "WAL seed chain digest mismatch");
  }
  return Result<ParsedWalFileHeader>::success(out);
}

struct ParsedFrameHeader {
  std::uint16_t flags{0};
  std::uint64_t lsn{0};
  std::uint32_t record_type{0};
  std::uint32_t payload_len{0};
};

bool try_parse_frame_header(std::span<const std::byte, kWalFrameHeaderBytes> buf,
                            std::uint32_t max_record_bytes,
                            ParsedFrameHeader& out) noexcept {
  if (!std::equal(kWalFrameMagic.begin(), kWalFrameMagic.end(), buf.begin())) {
    return false;
  }
  if (decode_le16(buf, 4) != kWalFormatVersion) {
    return false;
  }
  const std::uint16_t flags = decode_le16(buf, 6);
  if ((flags & ~kWalFlagBatchMember) != 0) {
    return false;
  }
  if (decode_le32(buf, 24) != 0) {
    return false;
  }
  const std::uint32_t expected_crc =
      crypto::crc32c(std::span<const std::byte>(buf.data(), 28));
  if (decode_le32(buf, 28) != expected_crc) {
    return false;
  }
  const std::uint32_t payload_len = decode_le32(buf, 20);
  if (payload_len > max_record_bytes) {
    return false;
  }
  out.flags = flags;
  out.lsn = decode_le64(buf, 8);
  out.record_type = decode_le32(buf, 16);
  out.payload_len = payload_len;
  return true;
}

bool is_all_zero(std::span<const std::byte> data) noexcept {
  for (std::byte b : data) {
    if (b != std::byte{0}) {
      return false;
    }
  }
  return true;
}

Result<bool> tail_is_all_zero(int fd, std::uint64_t offset,
                              std::uint64_t disk_size) {
  std::array<std::byte, 4096> scratch{};
  std::uint64_t pos = offset;
  while (pos < disk_size) {
    const std::size_t want = static_cast<std::size_t>(
        std::min<std::uint64_t>(scratch.size(), disk_size - pos));
    Status st =
        pread_all(fd, std::span<std::byte>(scratch.data(), want), pos);
    if (!st) {
      return Result<bool>::failure(st.error());
    }
    if (!is_all_zero(std::span<const std::byte>(scratch.data(), want))) {
      return Result<bool>::success(false);
    }
    pos += want;
  }
  return Result<bool>::success(true);
}

Result<bool> tail_contains_valid_frame_header(int fd, std::uint64_t start_offset,
                                              std::uint64_t disk_size,
                                              std::uint32_t max_record_bytes) {
  if (disk_size <= start_offset + kWalFrameHeaderBytes) {
    return Result<bool>::success(false);
  }
  const std::uint64_t rem = disk_size - start_offset;
  if (rem > 8ull * 1024ull * 1024ull) {
    return Result<bool>::success(true);
  }
  std::vector<std::byte> buf(static_cast<std::size_t>(rem));
  Status st = pread_all(fd, buf, start_offset);
  if (!st) {
    return Result<bool>::failure(st.error());
  }
  ParsedFrameHeader parsed{};
  for (std::size_t i = 1; i + kWalFrameHeaderBytes <= buf.size(); ++i) {
    if (buf[i] == kWalFrameMagic[0] && buf[i + 1] == kWalFrameMagic[1] &&
        buf[i + 2] == kWalFrameMagic[2] && buf[i + 3] == kWalFrameMagic[3]) {
      const auto sub = std::span<const std::byte, kWalFrameHeaderBytes>(
          buf.data() + i, kWalFrameHeaderBytes);
      if (try_parse_frame_header(sub, max_record_bytes, parsed)) {
        return Result<bool>::success(true);
      }
    }
  }
  return Result<bool>::success(false);
}

}  // namespace

WalLog::WalLog(UniqueFd dir_fd, FileLock lock, UniqueFd wal_fd,
               WalOptions options, WalRecoveryInfo recovery,
               Digest256 tail_chain_digest)
    : dir_fd_(std::move(dir_fd)),
      lock_(std::move(lock)),
      wal_fd_(std::move(wal_fd)),
      options_(std::move(options)),
      generation_(recovery.wal_generation),
      base_lsn_(recovery.base_lsn),
      next_lsn_(recovery.last_lsn == UINT64_MAX ? UINT64_MAX
                                                : recovery.last_lsn + 1),
      file_size_(recovery.valid_file_bytes),
      tail_chain_digest_(tail_chain_digest),
      current_window_us_(options_.group_commit.min_window_us),
      recovery_(recovery) {
  stats_.current_window_us = current_window_us_;
}

WalLog::~WalLog() { (void)close(); }

Result<std::unique_ptr<WalLog>> WalLog::open(const std::filesystem::path& dir,
                                             WalOptions options,
                                             ReplayCallback replay_cb) {
  if (!is_valid_entry_name(options.lock_filename) ||
      !is_valid_entry_name(options.wal_filename) ||
      options.lock_filename == options.wal_filename) {
    return Result<std::unique_ptr<WalLog>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid lock/wal filenames");
  }
  if (options.initial_base_lsn == UINT64_MAX ||
      options.max_record_bytes == 0 ||
      options.group_commit.min_window_us == 0 ||
      options.group_commit.min_window_us > options.group_commit.max_window_us ||
      options.group_commit.max_batch_entries == 0 ||
      options.group_commit.max_batch_bytes == 0) {
    return Result<std::unique_ptr<WalLog>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid WAL or group-commit options");
  }

  auto dir_res =
      open_directory_nofollow(dir, /*create_if_missing=*/true, options.sync_mode);
  if (!dir_res) {
    return Result<std::unique_ptr<WalLog>>::failure(dir_res.error());
  }
  UniqueFd dir_fd = std::move(dir_res.value());

  auto lock_res = FileLock::acquire(dir_fd.get(), options.lock_filename,
                                    options.lock_mode);
  if (!lock_res) {
    return Result<std::unique_ptr<WalLog>>::failure(lock_res.error());
  }
  FileLock lock = std::move(lock_res.value());

  std::size_t orphans_swept = 0;
  if (options.sweep_orphans_on_open) {
    auto sweep_res = sweep_temp_orphans(dir_fd.get(), options.sync_mode);
    if (!sweep_res) {
      return Result<std::unique_ptr<WalLog>>::failure(sweep_res.error());
    }
    orphans_swept = sweep_res.value();
  }

  bool created_new = false;
  auto wal_res =
      openat_regular_nofollow(dir_fd.get(), options.wal_filename, O_RDWR);
  if (!wal_res) {
    if (wal_res.error().code != WalErrc::not_found) {
      return Result<std::unique_ptr<WalLog>>::failure(wal_res.error());
    }
    const std::uint64_t init_gen =
        std::max<std::uint64_t>(1, options.initial_generation);
    const Digest256 seed =
        compute_seed_chain_digest(init_gen, options.initial_base_lsn);
    const auto hdr =
        encode_wal_file_header(init_gen, options.initial_base_lsn, seed);
    Status init_st = write_atomic_file(dir_fd.get(), options.wal_filename, hdr,
                                       "walinit", options.sync_mode);
    if (!init_st) {
      return Result<std::unique_ptr<WalLog>>::failure(init_st.error());
    }
    wal_res = openat_regular_nofollow(dir_fd.get(), options.wal_filename, O_RDWR);
    if (!wal_res) {
      return Result<std::unique_ptr<WalLog>>::failure(wal_res.error());
    }
    created_new = true;
  }

  WalRecoveryInfo init_rec{};
  init_rec.created_new = created_new;
  init_rec.orphans_swept = orphans_swept;

  auto wal = std::unique_ptr<WalLog>(new WalLog(
      std::move(dir_fd), std::move(lock), std::move(wal_res.value()),
      std::move(options), init_rec, Digest256{}));

  Status rec_st = wal->recover_locked(replay_cb);
  if (!rec_st) {
    return Result<std::unique_ptr<WalLog>>::failure(rec_st.error());
  }
  return Result<std::unique_ptr<WalLog>>::success(std::move(wal));
}

Status WalLog::recover_locked(const ReplayCallback& replay_cb) {
  auto sz_res = regular_file_size(wal_fd_.get());
  if (!sz_res) {
    return Status::failure(sz_res.error());
  }
  const std::uint64_t disk_size = sz_res.value();
  if (disk_size < kWalFileHeaderBytes) {
    return Status::failure(WalErrc::corrupt_wal, 0,
                           "WAL file shorter than 64-byte file header");
  }

  std::array<std::byte, kWalFileHeaderBytes> fhdr_bytes{};
  Status st = pread_all(wal_fd_.get(), fhdr_bytes, 0);
  if (!st) {
    return st;
  }
  auto parsed_fhdr = decode_wal_file_header(fhdr_bytes);
  if (!parsed_fhdr) {
    return Status::failure(parsed_fhdr.error());
  }

  generation_ = parsed_fhdr.value().generation;
  base_lsn_ = parsed_fhdr.value().base_lsn;
  if (base_lsn_ == UINT64_MAX) {
    return Status::failure(WalErrc::invalid_argument, EINVAL,
                           "WAL base_lsn must be < UINT64_MAX");
  }
  Digest256 prev_digest = parsed_fhdr.value().seed_digest;
  std::uint64_t expected_lsn = base_lsn_ + 1;
  std::uint64_t offset = kWalFileHeaderBytes;
  std::uint64_t valid_records = 0;

  recovery_.wal_generation = generation_;
  recovery_.base_lsn = base_lsn_;

  auto truncate_torn = [&](std::uint64_t trunc_off,
                           std::uint64_t discarded) -> Status {
    Status tr = truncate_file(wal_fd_.get(), trunc_off);
    if (!tr) {
      return tr;
    }
    Status sy = sync_file(wal_fd_.get(), options_.sync_mode);
    if (!sy) {
      return sy;
    }
    recovery_.torn_tail_truncated = true;
    recovery_.torn_bytes_discarded = discarded;
    return Status::success();
  };

  std::vector<std::byte> payload_buf;
  while (offset < disk_size) {
    const std::uint64_t rem = disk_size - offset;
    if (rem < kWalFrameHeaderBytes) {
      Status tr = truncate_torn(offset, rem);
      if (!tr) {
        return tr;
      }
      break;
    }

    std::array<std::byte, kWalFrameHeaderBytes> frame_hdr{};
    st = pread_all(wal_fd_.get(), frame_hdr, offset);
    if (!st) {
      return st;
    }

    if (is_all_zero(frame_hdr)) {
      auto zero_res = tail_is_all_zero(wal_fd_.get(), offset, disk_size);
      if (!zero_res) {
        return Status::failure(zero_res.error());
      }
      if (zero_res.value()) {
        Status tr = truncate_torn(offset, rem);
        if (!tr) {
          return tr;
        }
        break;
      }
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "mid-log zero header followed by non-zero bytes");
    }

    ParsedFrameHeader parsed{};
    const bool hdr_ok = try_parse_frame_header(
        frame_hdr, options_.max_record_bytes, parsed);
    if (!hdr_ok || parsed.lsn != expected_lsn) {
      if (options_.recovery_policy == RecoveryPolicy::salvage_corrupt_tail &&
          rem <= kWalFrameOverheadBytes + options_.max_record_bytes) {
        auto has_later = tail_contains_valid_frame_header(
            wal_fd_.get(), offset, disk_size, options_.max_record_bytes);
        if (!has_later) {
          return Status::failure(has_later.error());
        }
        if (!has_later.value()) {
          Status tr = truncate_torn(offset, rem);
          if (!tr) {
            return tr;
          }
          break;
        }
      }
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "corrupt WAL frame header or LSN sequence");
    }

    const std::uint64_t frame_len =
        static_cast<std::uint64_t>(kWalFrameOverheadBytes) + parsed.payload_len;
    if (rem < frame_len) {
      Status tr = truncate_torn(offset, rem);
      if (!tr) {
        return tr;
      }
      break;
    }

    payload_buf.resize(parsed.payload_len);
    if (parsed.payload_len > 0) {
      st = pread_all(wal_fd_.get(), payload_buf, offset + kWalFrameHeaderBytes);
      if (!st) {
        return st;
      }
    }

    std::array<std::byte, kWalFrameTrailerBytes> trailer{};
    st = pread_all(wal_fd_.get(), trailer,
                   offset + kWalFrameHeaderBytes + parsed.payload_len);
    if (!st) {
      return st;
    }

    const std::uint32_t actual_pcrc = crypto::crc32c(payload_buf);
    const std::uint32_t expected_pcrc = decode_le32(trailer, 0);
    const auto crc_slice =
        std::span<const std::byte, 4>(trailer.data(), 4);
    const Digest256 expected_chain = compute_frame_chain_digest(
        prev_digest, frame_hdr, payload_buf, crc_slice);
    Digest256 actual_chain{};
    for (std::size_t i = 0; i < actual_chain.size(); ++i) {
      actual_chain[i] = std::to_integer<crypto::Byte>(trailer[4 + i]);
    }

    if (actual_pcrc != expected_pcrc ||
        !crypto::constant_time_equal(actual_chain, expected_chain)) {
      if (options_.recovery_policy == RecoveryPolicy::salvage_corrupt_tail &&
          offset + frame_len == disk_size) {
        Status tr = truncate_torn(offset, rem);
        if (!tr) {
          return tr;
        }
        break;
      }
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "WAL frame payload CRC32C or chain BLAKE3 mismatch");
    }

    if (replay_cb) {
      Status cb_st = replay_cb(WalRecordView{
          parsed.lsn, parsed.record_type, parsed.flags, payload_buf});
      if (!cb_st) {
        return cb_st;
      }
    }

    prev_digest = actual_chain;
    ++expected_lsn;
    ++valid_records;
    offset += frame_len;
  }

  next_lsn_ = expected_lsn;
  file_size_ = offset;
  tail_chain_digest_ = prev_digest;
  recovery_.last_lsn = expected_lsn - 1;
  recovery_.valid_records = valid_records;
  recovery_.valid_file_bytes = offset;
  return Status::success();
}

Result<CommitReceipt> WalLog::append(std::uint32_t record_type,
                                     std::span<const std::byte> payload) {
  const std::array<WalWriteRequest, 1> req{
      WalWriteRequest{record_type, payload}};
  auto res = append_batch(req);
  if (!res) {
    return Result<CommitReceipt>::failure(res.error());
  }
  return Result<CommitReceipt>::success(res.value().front());
}

Result<CommitReceipt> WalLog::append(std::uint32_t record_type,
                                     std::string_view payload) {
  const auto bytes = std::as_bytes(std::span<const char>(payload));
  return append(record_type, bytes);
}

Result<std::vector<CommitReceipt>> WalLog::append_batch(
    std::span<const WalWriteRequest> requests) {
  if (requests.empty()) {
    return Result<std::vector<CommitReceipt>>::failure(
        WalErrc::invalid_argument, EINVAL, "append_batch requires >= 1 request");
  }

  PendingBatch node;
  node.record_types.reserve(requests.size());
  node.payloads.reserve(requests.size());
  for (const auto& req : requests) {
    if (req.payload.size() > options_.max_record_bytes) {
      return Result<std::vector<CommitReceipt>>::failure(
          WalErrc::record_too_large, EMSGSIZE,
          "record payload exceeds max_record_bytes");
    }
    node.record_types.push_back(req.record_type);
    std::vector<std::byte> copy(req.payload.begin(), req.payload.end());
    node.total_payload_bytes += copy.size();
    node.payloads.push_back(std::move(copy));
  }

  std::unique_lock<std::mutex> lock(mu_);
  if (closed_) {
    return Result<std::vector<CommitReceipt>>::failure(WalErrc::closed, 0,
                                                       "WAL is closed");
  }
  if (!healthy_) {
    return Result<std::vector<CommitReceipt>>::failure(
        WalErrc::wal_poisoned, EIO, "WAL is poisoned after prior I/O failure");
  }

  pending_queue_.push_back(&node);
  pending_entries_ += requests.size();
  pending_bytes_ += node.total_payload_bytes;
  cv_.notify_all();

  while (!node.done && writer_active_) {
    cv_.wait(lock);
  }
  if (node.done) {
    if (!node.status) {
      return Result<std::vector<CommitReceipt>>::failure(node.status.error());
    }
    return Result<std::vector<CommitReceipt>>::success(
        std::move(node.receipts));
  }

  writer_active_ = true;
  std::vector<PendingBatch*> local_batch;
  struct WriterGuard {
    WalLog* self;
    std::unique_lock<std::mutex>& lock;
    std::vector<PendingBatch*>& batch;
    bool active{true};
    ~WriterGuard() noexcept {
      if (!active) return;
      if (!lock.owns_lock()) lock.lock();
      self->healthy_ = false;
      const Status err = Status::failure(WalErrc::io_error, EIO, "WAL aborted");
      for (PendingBatch* b : batch) {
        b->status = err;
        b->done = true;
      }
      while (!self->pending_queue_.empty()) {
        PendingBatch* b = self->pending_queue_.front();
        self->pending_queue_.pop_front();
        b->status = err;
        b->done = true;
      }
      self->pending_entries_ = 0;
      self->pending_bytes_ = 0;
      self->writer_active_ = false;
      self->cv_.notify_all();
    }
  } writer_guard{this, lock, local_batch};

  auto fail_pending = [&](Status err_st) {
    while (!pending_queue_.empty()) {
      PendingBatch* b = pending_queue_.front();
      pending_queue_.pop_front();
      b->status = err_st;
      b->done = true;
    }
    pending_entries_ = 0;
    pending_bytes_ = 0;
    writer_active_ = false;
    writer_guard.active = false;
    cv_.notify_all();
  };

  if (closed_) {
    fail_pending(Status::failure(WalErrc::closed, 0, "WAL is closed"));
    return Result<std::vector<CommitReceipt>>::failure(node.status.error());
  }
  if (!healthy_) {
    fail_pending(Status::failure(WalErrc::wal_poisoned, EIO,
                                 "WAL is poisoned after prior I/O failure"));
    return Result<std::vector<CommitReceipt>>::failure(node.status.error());
  }

  const auto& gc = options_.group_commit;
  if (gc.mode != CoalesceMode::immediate) {
    const std::uint32_t wait_us =
        (gc.mode == CoalesceMode::always_wait_window ||
         pending_queue_.size() > 1 || recent_multi_streak_ > 0)
            ? current_window_us_
            : gc.min_window_us;
    if (pending_entries_ < gc.max_batch_entries &&
        pending_bytes_ < gc.max_batch_bytes) {
      (void)cv_.wait_for(
          lock, std::chrono::microseconds(wait_us), [&]() {
            return closed_ || !healthy_ ||
                   pending_entries_ >= gc.max_batch_entries ||
                   pending_bytes_ >= gc.max_batch_bytes;
          });
    }
  }

  if (closed_) {
    fail_pending(Status::failure(WalErrc::closed, 0, "WAL is closed"));
    return Result<std::vector<CommitReceipt>>::failure(node.status.error());
  }
  if (!healthy_) {
    fail_pending(Status::failure(WalErrc::wal_poisoned, EIO,
                                 "WAL is poisoned after prior I/O failure"));
    return Result<std::vector<CommitReceipt>>::failure(node.status.error());
  }

  local_batch.reserve(pending_queue_.size());
  while (!pending_queue_.empty()) {
    local_batch.push_back(pending_queue_.front());
    pending_queue_.pop_front();
  }
  pending_entries_ = 0;
  pending_bytes_ = 0;

  lock.unlock();

  std::uint64_t next_lsn_out = next_lsn_;
  std::uint64_t next_size_out = file_size_;
  Digest256 next_digest_out = tail_chain_digest_;
  std::uint64_t sync_us = 0;
  std::size_t entries_written = 0;
  std::uint64_t bytes_written = 0;

  Status flush_st = flush_batch_unlocked(
      local_batch, next_lsn_out, next_size_out, next_digest_out, sync_us,
      entries_written, bytes_written);

  lock.lock();
  if (flush_st) {
    next_lsn_ = next_lsn_out;
    file_size_ = next_size_out;
    tail_chain_digest_ = next_digest_out;
    recovery_.last_lsn = next_lsn_ - 1;
    recovery_.valid_records += entries_written;
    recovery_.valid_file_bytes = file_size_;

    ++stats_.total_batches;
    stats_.total_entries += entries_written;
    stats_.total_bytes += bytes_written;
    ++stats_.total_syncs;
    stats_.max_batch_entries_seen =
        std::max(stats_.max_batch_entries_seen, entries_written);

    if (entries_written >= 2 ||
        (sync_us >= gc.max_window_us && !pending_queue_.empty())) {
      recent_multi_streak_ = std::min<std::uint32_t>(recent_multi_streak_ + 1, 16);
      const std::uint32_t grown = current_window_us_ + gc.step_us;
      current_window_us_ = std::min(gc.max_window_us, grown);
    } else {
      if (recent_multi_streak_ > 0) {
        --recent_multi_streak_;
      }
      const std::uint32_t shrunk =
          current_window_us_ > gc.step_us ? current_window_us_ - gc.step_us : 0;
      current_window_us_ = std::max(gc.min_window_us, shrunk);
    }
    stats_.current_window_us = current_window_us_;

    for (PendingBatch* b : local_batch) {
      b->status = Status::success();
      b->done = true;
    }
  } else {
    healthy_ = false;
    for (PendingBatch* b : local_batch) {
      b->status = flush_st;
      b->done = true;
    }
  }

  writer_active_ = false;
  writer_guard.active = false;
  cv_.notify_all();

  if (!node.status) {
    return Result<std::vector<CommitReceipt>>::failure(node.status.error());
  }
  return Result<std::vector<CommitReceipt>>::success(std::move(node.receipts));
}

Status WalLog::flush_batch_unlocked(const std::vector<PendingBatch*>& batch,
                                    std::uint64_t& committed_lsn_out,
                                    std::uint64_t& committed_size_out,
                                    Digest256& next_digest_out,
                                    std::uint64_t& sync_duration_us_out,
                                    std::size_t& total_entries_out,
                                    std::uint64_t& total_bytes_out) {
  std::lock_guard<std::mutex> io_lock(io_mu_);

  std::size_t total_entries = 0;
  std::size_t total_wire_bytes = 0;
  for (const PendingBatch* b : batch) {
    total_entries += b->payloads.size();
    total_wire_bytes += b->payloads.size() * kWalFrameOverheadBytes +
                        b->total_payload_bytes;
  }

  std::vector<std::byte> wire_buf(total_wire_bytes);
  std::size_t cursor = 0;
  std::uint64_t cur_lsn = next_lsn_;
  std::uint64_t cur_offset = file_size_;
  Digest256 cur_digest = tail_chain_digest_;
  const std::uint16_t frame_flags =
      total_entries > 1 ? kWalFlagBatchMember : std::uint16_t{0};

  for (PendingBatch* b : batch) {
    b->receipts.clear();
    b->receipts.reserve(b->payloads.size());
    for (std::size_t i = 0; i < b->payloads.size(); ++i) {
      const auto& payload = b->payloads[i];
      const std::uint32_t rec_type = b->record_types[i];
      const std::uint32_t plen = static_cast<std::uint32_t>(payload.size());
      const std::uint64_t rec_offset = cur_offset;

      auto hdr = std::span<std::byte, kWalFrameHeaderBytes>(
          wire_buf.data() + cursor, kWalFrameHeaderBytes);
      std::copy(kWalFrameMagic.begin(), kWalFrameMagic.end(), hdr.begin());
      encode_le16(hdr, 4, kWalFormatVersion);
      encode_le16(hdr, 6, frame_flags);
      encode_le64(hdr, 8, cur_lsn);
      encode_le32(hdr, 16, rec_type);
      encode_le32(hdr, 20, plen);
      encode_le32(hdr, 24, 0);
      const std::uint32_t hcrc =
          crypto::crc32c(std::span<const std::byte>(hdr.data(), 28));
      encode_le32(hdr, 28, hcrc);
      cursor += kWalFrameHeaderBytes;

      if (plen > 0) {
        std::copy(payload.begin(), payload.end(), wire_buf.begin() + cursor);
      }
      cursor += plen;

      auto tr = std::span<std::byte, kWalFrameTrailerBytes>(
          wire_buf.data() + cursor, kWalFrameTrailerBytes);
      const std::uint32_t pcrc = crypto::crc32c(payload);
      encode_le32(tr, 0, pcrc);
      const auto crc_slice = std::span<const std::byte, 4>(tr.data(), 4);
      cur_digest =
          compute_frame_chain_digest(cur_digest, hdr, payload, crc_slice);
      for (std::size_t d = 0; d < cur_digest.size(); ++d) {
        tr[4 + d] = static_cast<std::byte>(cur_digest[d]);
      }
      cursor += kWalFrameTrailerBytes;

      b->receipts.push_back(CommitReceipt{cur_lsn, rec_offset, generation_});
      cur_offset += kWalFrameOverheadBytes + plen;
      ++cur_lsn;
    }
  }

  const std::uint64_t start_offset = file_size_;
  if (options_.fault_hooks.on_before_pwrite) {
    Status hook_st = options_.fault_hooks.on_before_pwrite();
    if (!hook_st) {
      return hook_st;
    }
  }

  Status pw_st = pwrite_all(wal_fd_.get(), wire_buf, start_offset);
  if (!pw_st) {
    (void)truncate_file(wal_fd_.get(), start_offset);
    return pw_st;
  }

  if (options_.fault_hooks.on_after_pwrite_before_sync) {
    options_.fault_hooks.on_after_pwrite_before_sync();
  }

  if (options_.fault_hooks.on_before_sync) {
    Status hook_st = options_.fault_hooks.on_before_sync();
    if (!hook_st) {
      (void)truncate_file(wal_fd_.get(), start_offset);
      return hook_st;
    }
  }

  const auto t0 = std::chrono::steady_clock::now();
  Status sync_st = sync_file(wal_fd_.get(), options_.sync_mode);
  const auto t1 = std::chrono::steady_clock::now();
  if (!sync_st) {
    (void)truncate_file(wal_fd_.get(), start_offset);
    return sync_st;
  }

  sync_duration_us_out = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
  committed_lsn_out = cur_lsn;
  committed_size_out = cur_offset;
  next_digest_out = cur_digest;
  total_entries_out = total_entries;
  total_bytes_out = wire_buf.size();
  return Status::success();
}

Status WalLog::replay(const ReplayCallback& replay_cb) const {
  if (!replay_cb) {
    return Status::failure(WalErrc::invalid_argument, EINVAL,
                           "replay callback must be non-empty");
  }
  std::unique_lock<std::mutex> lock(mu_);
  if (closed_) {
    return Status::failure(WalErrc::closed, 0, "WAL is closed");
  }
  if (!healthy_) {
    return Status::failure(WalErrc::wal_poisoned, EIO, "WAL is poisoned");
  }
  std::unique_lock<std::mutex> io_lock(io_mu_);
  const std::uint64_t committed_end = file_size_;
  const std::uint64_t base_lsn_snap = base_lsn_;
  const std::uint64_t gen_snap = generation_;
  lock.unlock();

  std::array<std::byte, kWalFileHeaderBytes> fhdr{};
  Status st = pread_all(wal_fd_.get(), fhdr, 0);
  if (!st) {
    return st;
  }
  auto parsed_fhdr = decode_wal_file_header(fhdr);
  if (!parsed_fhdr) {
    return Status::failure(parsed_fhdr.error());
  }
  if (parsed_fhdr.value().generation != gen_snap ||
      parsed_fhdr.value().base_lsn != base_lsn_snap) {
    return Status::failure(WalErrc::corrupt_wal, 0,
                           "WAL header changed unexpectedly during replay");
  }

  Digest256 prev_digest = parsed_fhdr.value().seed_digest;
  std::uint64_t expected_lsn = base_lsn_snap + 1;
  std::uint64_t offset = kWalFileHeaderBytes;
  std::vector<std::byte> payload_buf;

  while (offset < committed_end) {
    std::array<std::byte, kWalFrameHeaderBytes> hdr{};
    st = pread_all(wal_fd_.get(), hdr, offset);
    if (!st) {
      return st;
    }
    ParsedFrameHeader parsed{};
    if (!try_parse_frame_header(hdr, options_.max_record_bytes, parsed) ||
        parsed.lsn != expected_lsn) {
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "corrupt WAL frame during replay");
    }
    const std::uint64_t frame_len =
        static_cast<std::uint64_t>(kWalFrameOverheadBytes) + parsed.payload_len;
    if (offset + frame_len > committed_end) {
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "truncated WAL frame in committed prefix");
    }
    payload_buf.resize(parsed.payload_len);
    if (parsed.payload_len > 0) {
      st = pread_all(wal_fd_.get(), payload_buf, offset + kWalFrameHeaderBytes);
      if (!st) {
        return st;
      }
    }
    std::array<std::byte, kWalFrameTrailerBytes> trailer{};
    st = pread_all(wal_fd_.get(), trailer,
                   offset + kWalFrameHeaderBytes + parsed.payload_len);
    if (!st) {
      return st;
    }
    if (crypto::crc32c(payload_buf) != decode_le32(trailer, 0)) {
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "payload crc32c mismatch during replay");
    }
    const Digest256 expected_chain = compute_frame_chain_digest(
        prev_digest, hdr, payload_buf,
        std::span<const std::byte, 4>(trailer.data(), 4));
    Digest256 actual_chain{};
    for (std::size_t i = 0; i < actual_chain.size(); ++i) {
      actual_chain[i] = std::to_integer<crypto::Byte>(trailer[4 + i]);
    }
    if (!crypto::constant_time_equal(actual_chain, expected_chain)) {
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "chain BLAKE3 mismatch during replay");
    }

    st = replay_cb(WalRecordView{
        parsed.lsn, parsed.record_type, parsed.flags, payload_buf});
    if (!st) {
      return st;
    }
    prev_digest = actual_chain;
    ++expected_lsn;
    offset += frame_len;
  }
  return Status::success();
}

Status WalLog::truncate_suffix(std::uint64_t keep_through_lsn) {
  std::unique_lock<std::mutex> lock(mu_);
  cv_.wait(lock, [&]() { return closed_ || !writer_active_; });
  if (closed_) {
    return Status::failure(WalErrc::closed, 0, "WAL is closed");
  }
  if (!healthy_) {
    return Status::failure(WalErrc::wal_poisoned, EIO, "WAL is poisoned");
  }
  if (keep_through_lsn < base_lsn_ || keep_through_lsn >= next_lsn_) {
    return Status::failure(WalErrc::invalid_argument, EINVAL,
                           "keep_through_lsn out of committed WAL range");
  }
  if (keep_through_lsn == next_lsn_ - 1) {
    return Status::success();
  }

  std::lock_guard<std::mutex> io_lock(io_mu_);
  Digest256 target_digest =
      compute_seed_chain_digest(generation_, base_lsn_);
  std::uint64_t target_offset = kWalFileHeaderBytes;
  std::uint64_t valid_count = 0;

  if (keep_through_lsn > base_lsn_) {
    std::uint64_t expected_lsn = base_lsn_ + 1;
    std::vector<std::byte> payload_buf;
    while (target_offset < file_size_ && expected_lsn <= keep_through_lsn) {
      std::array<std::byte, kWalFrameHeaderBytes> hdr{};
      Status st = pread_all(wal_fd_.get(), hdr, target_offset);
      if (!st) {
        return st;
      }
      ParsedFrameHeader parsed{};
      if (!try_parse_frame_header(hdr, options_.max_record_bytes, parsed) ||
          parsed.lsn != expected_lsn) {
        return Status::failure(WalErrc::corrupt_wal, 0,
                               "corrupt frame during truncate_suffix");
      }
      const std::uint64_t frame_len =
          static_cast<std::uint64_t>(kWalFrameOverheadBytes) +
          parsed.payload_len;
      payload_buf.resize(parsed.payload_len);
      if (parsed.payload_len > 0) {
        st = pread_all(wal_fd_.get(), payload_buf,
                       target_offset + kWalFrameHeaderBytes);
        if (!st) {
          return st;
        }
      }
      std::array<std::byte, kWalFrameTrailerBytes> trailer{};
      st = pread_all(wal_fd_.get(), trailer,
                     target_offset + kWalFrameHeaderBytes + parsed.payload_len);
      if (!st) {
        return st;
      }
      if (crypto::crc32c(payload_buf) != decode_le32(trailer, 0)) {
        return Status::failure(WalErrc::corrupt_wal, 0,
                               "crc32c mismatch during truncate_suffix");
      }
      const Digest256 expected_chain = compute_frame_chain_digest(
          target_digest, hdr, payload_buf,
          std::span<const std::byte, 4>(trailer.data(), 4));
      Digest256 actual_chain{};
      for (std::size_t i = 0; i < actual_chain.size(); ++i) {
        actual_chain[i] = std::to_integer<crypto::Byte>(trailer[4 + i]);
      }
      if (!crypto::constant_time_equal(actual_chain, expected_chain)) {
        return Status::failure(WalErrc::corrupt_wal, 0,
                               "chain BLAKE3 mismatch during truncate_suffix");
      }
      target_digest = actual_chain;
      target_offset += frame_len;
      ++expected_lsn;
      ++valid_count;
    }
    if (expected_lsn != keep_through_lsn + 1) {
      return Status::failure(WalErrc::corrupt_wal, 0,
                             "target LSN not reached during truncate_suffix");
    }
  }

  Status tr = truncate_file(wal_fd_.get(), target_offset);
  if (!tr) {
    healthy_ = false;
    return tr;
  }
  Status sy = sync_file(wal_fd_.get(), options_.sync_mode);
  if (!sy) {
    healthy_ = false;
    return sy;
  }

  next_lsn_ = keep_through_lsn + 1;
  file_size_ = target_offset;
  tail_chain_digest_ = target_digest;
  recovery_.last_lsn = keep_through_lsn;
  recovery_.valid_records = valid_count;
  recovery_.valid_file_bytes = target_offset;
  return Status::success();
}

Status WalLog::reset_for_checkpoint(std::uint64_t new_base_lsn) {
  if (new_base_lsn == UINT64_MAX) {
    return Status::failure(WalErrc::invalid_argument, EINVAL,
                           "new_base_lsn must be < UINT64_MAX");
  }
  std::unique_lock<std::mutex> lock(mu_);
  cv_.wait(lock, [&]() { return closed_ || !writer_active_; });
  if (closed_) {
    return Status::failure(WalErrc::closed, 0, "WAL is closed");
  }
  if (!pending_queue_.empty()) {
    return Status::failure(WalErrc::invalid_argument, EBUSY,
                           "cannot reset WAL while appends are queued");
  }

  std::lock_guard<std::mutex> io_lock(io_mu_);
  const std::uint64_t next_gen = generation_ + 1;
  const Digest256 seed = compute_seed_chain_digest(next_gen, new_base_lsn);
  const auto hdr = encode_wal_file_header(next_gen, new_base_lsn, seed);

  Status wr = write_atomic_file(dir_fd_.get(), options_.wal_filename, hdr,
                                "walrst", options_.sync_mode);
  if (!wr) {
    healthy_ = false;
    return wr;
  }

  auto reopen =
      openat_regular_nofollow(dir_fd_.get(), options_.wal_filename, O_RDWR);
  if (!reopen) {
    healthy_ = false;
    return Status::failure(reopen.error());
  }
  wal_fd_ = std::move(reopen.value());
  generation_ = next_gen;
  base_lsn_ = new_base_lsn;
  next_lsn_ = new_base_lsn + 1;
  file_size_ = kWalFileHeaderBytes;
  tail_chain_digest_ = seed;
  healthy_ = true;

  recovery_.wal_generation = generation_;
  recovery_.base_lsn = base_lsn_;
  recovery_.last_lsn = base_lsn_;
  recovery_.valid_records = 0;
  recovery_.valid_file_bytes = kWalFileHeaderBytes;
  recovery_.torn_tail_truncated = false;
  recovery_.torn_bytes_discarded = 0;
  return Status::success();
}

Status WalLog::close() noexcept {
  std::unique_lock<std::mutex> lock(mu_);
  if (closed_) {
    return Status::success();
  }
  closed_ = true;
  cv_.notify_all();
  cv_.wait(lock, [&]() { return !writer_active_; });
  while (!pending_queue_.empty()) {
    PendingBatch* b = pending_queue_.front();
    pending_queue_.pop_front();
    b->status = Status::failure(WalErrc::closed, 0, "WAL is closed");
    b->done = true;
  }
  pending_entries_ = 0;
  pending_bytes_ = 0;
  cv_.notify_all();
  lock.unlock();

  std::lock_guard<std::mutex> io_lock(io_mu_);
  Status st = wal_fd_.close_checked();
  Status lst = lock_.release();
  dir_fd_.reset();
  if (!st) {
    return st;
  }
  return lst;
}

bool WalLog::is_healthy() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return healthy_ && !closed_;
}

WalRecoveryInfo WalLog::recovery_info() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return recovery_;
}

GroupCommitStats WalLog::stats() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return stats_;
}

std::uint64_t WalLog::last_lsn() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return next_lsn_ - 1;
}

std::uint64_t WalLog::wal_generation() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return generation_;
}

std::uint64_t WalLog::file_size() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return file_size_;
}

}  // namespace harnessfs::platform::wal
