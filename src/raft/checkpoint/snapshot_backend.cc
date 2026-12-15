#include <harnessfs/raft/checkpoint/snapshot_backend.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <system_error>

#if defined(HFS_HAS_ROCKSDB)
#include <rocksdb/utilities/checkpoint.h>
#endif

namespace harnessfs::raft::checkpoint {
namespace {

std::array<std::uint8_t, 32> digest_bytes(std::span<const std::uint8_t> data) {
  return platform::crypto::blake3_256(data);
}

std::array<std::uint8_t, 32> compute_bundle_digest(const Checkpoint& cp) {
  platform::crypto::Blake3Hasher hasher;
  static constexpr std::string_view kDomain{"HFS-RAFT-SNAP-v2\0", 17};
  hasher.update(kDomain);
  hasher.update_le64(cp.last_included_index);
  hasher.update_le64(cp.last_included_term);
  hasher.update_le64(cp.membership_epoch);
  hasher.update_le64(cp.state.size());
  hasher.update(cp.state);
  return hasher.finalize();
}

}  // namespace

SerializedSnapshotBackend::SerializedSnapshotBackend(CaptureFn capture_fn, RestoreFn restore_fn)
    : capture_fn_(std::move(capture_fn)), restore_fn_(std::move(restore_fn)) {}

Result<SnapshotBundle> SerializedSnapshotBackend::create_snapshot(
    LogIndex last_included_index, Term last_included_term, std::uint64_t membership_epoch, const std::filesystem::path& staging_dir) {
  if (!capture_fn_) return Result<SnapshotBundle>::failure(CheckpointErrc::invalid_argument, "capture callback is null");
  auto captured = capture_fn_();
  if (!captured) return Result<SnapshotBundle>::failure(captured.error().code, captured.error().message, captured.error().system_error, captured.error().detail);
  if (captured.value().size() > DurableCheckpoint::kMaximumStateBytes) return Result<SnapshotBundle>::failure(CheckpointErrc::size_limit, "snapshot exceeds max bytes");
  if (!staging_dir.empty()) {
    auto dir_res = platform::wal::open_directory_nofollow(staging_dir, true);
    if (!dir_res) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, dir_res.error().message, dir_res.error().sys_errno);
    auto wr = platform::wal::write_atomic_file(dir_res.value().get(), "snapshot.bin", std::as_bytes(std::span<const std::uint8_t>(captured.value())), "snap");
    if (!wr) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, wr.error().message, wr.error().sys_errno);
  }
  SnapshotBundle bundle;
  bundle.checkpoint.last_included_index = last_included_index;
  bundle.checkpoint.last_included_term = last_included_term;
  bundle.checkpoint.membership_epoch = membership_epoch;
  bundle.checkpoint.state = std::move(captured).value();
  bundle.bundle_digest = compute_bundle_digest(bundle.checkpoint);
  bundle.files.push_back(SnapshotFileEntry{"snapshot.bin", bundle.checkpoint.state.size(), digest_bytes(bundle.checkpoint.state)});
  return Result<SnapshotBundle>::success(std::move(bundle));
}

Status SerializedSnapshotBackend::restore_snapshot(const SnapshotBundle& bundle, const std::filesystem::path& target_dir) {
  if (compute_bundle_digest(bundle.checkpoint) != bundle.bundle_digest) return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "snapshot bundle digest mismatch"}};
  if (!target_dir.empty()) {
    auto dir_res = platform::wal::open_directory_nofollow(target_dir, true);
    if (!dir_res) return {{CheckpointErrc::io_error, dir_res.error().sys_errno, 0, dir_res.error().message}};
    auto wr = platform::wal::write_atomic_file(dir_res.value().get(), "snapshot.bin", std::as_bytes(std::span<const std::uint8_t>(bundle.checkpoint.state)), "snaprst");
    if (!wr) return {{CheckpointErrc::io_error, wr.error().sys_errno, 0, wr.error().message}};
  }
  return restore_fn_ ? restore_fn_(bundle.checkpoint.state) : Status{};
}

#if defined(HFS_HAS_ROCKSDB)
RocksDbSnapshotBackend::RocksDbSnapshotBackend(rocksdb::DB* db) : db_(db) {}

Result<SnapshotBundle> RocksDbSnapshotBackend::create_snapshot(
    LogIndex last_included_index, Term last_included_term,
    std::uint64_t membership_epoch, const std::filesystem::path& staging_dir) {
  if (db_ == nullptr || staging_dir.empty()) {
    return Result<SnapshotBundle>::failure(CheckpointErrc::invalid_argument, "RocksDB and staging_dir required");
  }
  std::error_code ec;
  std::filesystem::remove_all(staging_dir, ec);
  rocksdb::Checkpoint* raw_cp = nullptr;
  auto s = rocksdb::Checkpoint::Create(db_, &raw_cp);
  if (!s.ok()) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, s.ToString());
  std::unique_ptr<rocksdb::Checkpoint> cp(raw_cp);
  s = cp->CreateCheckpoint(staging_dir.string());
  if (!s.ok()) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, s.ToString());

  SnapshotBundle bundle;
  bundle.checkpoint.last_included_index = last_included_index;
  bundle.checkpoint.last_included_term = last_included_term;
  bundle.checkpoint.membership_epoch = membership_epoch;
  std::vector<std::filesystem::path> rel_paths;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(staging_dir, ec)) {
    if (entry.is_regular_file()) rel_paths.push_back(std::filesystem::relative(entry.path(), staging_dir));
  }
  std::sort(rel_paths.begin(), rel_paths.end());
  auto put_u32 = [](Bytes& out, std::uint32_t v) {
    for (unsigned sh = 0; sh != 32; sh += 8) out.push_back(static_cast<std::uint8_t>(v >> sh));
  };
  auto put_u64 = [](Bytes& out, std::uint64_t v) {
    for (unsigned sh = 0; sh != 64; sh += 8) out.push_back(static_cast<std::uint8_t>(v >> sh));
  };
  put_u32(bundle.checkpoint.state, static_cast<std::uint32_t>(rel_paths.size()));
  for (const auto& rel : rel_paths) {
    const auto full = staging_dir / rel;
    const auto sz = std::filesystem::file_size(full, ec);
    if (ec) {
      return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, ec.message(), ec.value());
    }
    Bytes content(static_cast<std::size_t>(sz));
    auto dir_fd = platform::wal::open_directory_nofollow(full.parent_path(), false);
    if (!dir_fd) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, dir_fd.error().message);
    auto fd = platform::wal::openat_readonly_nofollow(dir_fd.value().get(), full.filename().string());
    if (!fd) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, fd.error().message);
    auto r = platform::wal::pread_all(fd.value().get(), std::as_writable_bytes(std::span<std::uint8_t>(content)), 0);
    if (!r) return Result<SnapshotBundle>::failure(CheckpointErrc::io_error, r.error().message);
    const auto rel_s = rel.generic_string();
    bundle.files.push_back(SnapshotFileEntry{rel_s, sz, digest_bytes(content)});
    put_u32(bundle.checkpoint.state, static_cast<std::uint32_t>(rel_s.size()));
    bundle.checkpoint.state.insert(bundle.checkpoint.state.end(), rel_s.begin(), rel_s.end());
    put_u64(bundle.checkpoint.state, sz);
    bundle.checkpoint.state.insert(bundle.checkpoint.state.end(), content.begin(), content.end());
  }
  bundle.bundle_digest = compute_bundle_digest(bundle.checkpoint);
  return Result<SnapshotBundle>::success(std::move(bundle));
}

Status RocksDbSnapshotBackend::restore_snapshot(
    const SnapshotBundle& bundle, const std::filesystem::path& target_dir) {
  if (compute_bundle_digest(bundle.checkpoint) != bundle.bundle_digest) {
    return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "RocksDB snapshot digest mismatch"}};
  }
  if (target_dir.empty()) return {{CheckpointErrc::invalid_argument, 0, 0, "target_dir required"}};
  auto dir_res = platform::wal::open_directory_nofollow(target_dir, true);
  if (!dir_res) return {{CheckpointErrc::io_error, dir_res.error().sys_errno, 0, dir_res.error().message}};
  std::size_t off = 0;
  const auto& buf = bundle.checkpoint.state;
  auto get_u32 = [&](std::uint32_t& out) -> bool {
    if (buf.size() - off < 4) return false;
    out = 0;
    for (unsigned sh = 0; sh != 32; sh += 8) out |= static_cast<std::uint32_t>(buf[off++]) << sh;
    return true;
  };
  auto get_u64 = [&](std::uint64_t& out) -> bool {
    if (buf.size() - off < 8) return false;
    out = 0;
    for (unsigned sh = 0; sh != 64; sh += 8) out |= static_cast<std::uint64_t>(buf[off++]) << sh;
    return true;
  };
  std::uint32_t count = 0;
  if (!get_u32(count)) return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "corrupt RocksDB header"}};
  for (std::uint32_t i = 0; i != count; ++i) {
    std::uint32_t name_len = 0;
    std::uint64_t sz = 0;
    if (!get_u32(name_len) || buf.size() - off < name_len) return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "corrupt filename"}};
    std::string rel(reinterpret_cast<const char*>(buf.data() + off), name_len);
    off += name_len;
    if (!get_u64(sz) || buf.size() - off < sz) return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "corrupt payload"}};
    const std::filesystem::path rel_p(rel);
    if (rel.empty() || rel.find('\0') != std::string::npos || rel_p.is_absolute() || rel_p.has_root_path()) {
      return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "invalid relative snapshot path"}};
    }
    for (const auto& comp : rel_p) {
      if (comp == ".." || comp == ".") {
        return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "path traversal in snapshot"}};
      }
    }
    const auto full = target_dir / rel_p;
    auto sub_dir = platform::wal::open_directory_nofollow(full.parent_path(), true);
    if (!sub_dir) return {{CheckpointErrc::io_error, sub_dir.error().sys_errno, 0, sub_dir.error().message}};
    auto wr = platform::wal::write_atomic_file(
        sub_dir.value().get(), full.filename().string(),
        std::as_bytes(std::span<const std::uint8_t>(buf.data() + off, static_cast<std::size_t>(sz))), "rdb");
    if (!wr) return {{CheckpointErrc::io_error, wr.error().sys_errno, 0, wr.error().message}};
    off += static_cast<std::size_t>(sz);
  }
  return {};
}
#endif

std::vector<SnapshotChunk> make_snapshot_chunks(const SnapshotBundle& bundle, std::size_t max_chunk_bytes) {
  if (max_chunk_bytes == 0) max_chunk_bytes = 262144U;
  const std::uint64_t total = bundle.checkpoint.state.size();
  const auto bundle_digest = compute_bundle_digest(bundle.checkpoint);
  std::vector<SnapshotChunk> chunks;
  if (total == 0) {
    chunks.push_back(SnapshotChunk{bundle.checkpoint.last_included_index, bundle.checkpoint.last_included_term,
                                   bundle.checkpoint.membership_epoch, 0, 0, true, digest_bytes({}), bundle_digest, {}});
    return chunks;
  }
  for (std::size_t off = 0; off < total;) {
    const std::size_t len = std::min<std::size_t>(max_chunk_bytes, static_cast<std::size_t>(total - off));
    SnapshotChunk chunk;
    chunk.snapshot_index = bundle.checkpoint.last_included_index;
    chunk.snapshot_term = bundle.checkpoint.last_included_term;
    chunk.membership_epoch = bundle.checkpoint.membership_epoch;
    chunk.total_bytes = total;
    chunk.offset = off;
    chunk.done = (off + len == total);
    chunk.data.assign(bundle.checkpoint.state.begin() + static_cast<std::ptrdiff_t>(off),
                      bundle.checkpoint.state.begin() + static_cast<std::ptrdiff_t>(off + len));
    chunk.chunk_digest = digest_bytes(chunk.data);
    chunk.bundle_digest = bundle_digest;
    chunks.push_back(std::move(chunk));
    off += len;
  }
  return chunks;
}

Status SnapshotChunkAssembler::accept_chunk(const SnapshotChunk& chunk) {
  if (chunk.snapshot_index == 0 || chunk.snapshot_term == 0 || chunk.membership_epoch == 0 ||
      chunk.total_bytes > DurableCheckpoint::kMaximumStateBytes) {
    return {{CheckpointErrc::invalid_argument, 0, 0, "invalid snapshot chunk metadata"}};
  }
  if (digest_bytes(chunk.data) != chunk.chunk_digest) {
    return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "snapshot chunk digest mismatch"}};
  }
  if (chunk.offset == 0) {
    reset();
    active_ = true;
    snapshot_index_ = chunk.snapshot_index;
    snapshot_term_ = chunk.snapshot_term;
    membership_epoch_ = chunk.membership_epoch;
    total_bytes_ = chunk.total_bytes;
    bundle_digest_ = chunk.bundle_digest;
    buffer_.reserve(static_cast<std::size_t>(total_bytes_));
  } else if (!active_ || chunk.snapshot_index != snapshot_index_ || chunk.snapshot_term != snapshot_term_ ||
             chunk.membership_epoch != membership_epoch_ || chunk.total_bytes != total_bytes_ ||
             chunk.bundle_digest != bundle_digest_ || chunk.offset != buffer_.size()) {
    return {{CheckpointErrc::tail_mismatch, 0, 0, "out-of-order snapshot chunk"}};
  }
  if (buffer_.size() + chunk.data.size() > total_bytes_) {
    return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "snapshot chunk overflows total_bytes"}};
  }
  buffer_.insert(buffer_.end(), chunk.data.begin(), chunk.data.end());
  if (chunk.done) {
    if (buffer_.size() != total_bytes_) return {{CheckpointErrc::corrupt_checkpoint, 0, 0, "incomplete snapshot"}};
    done_ = true;
  }
  return {};
}

bool SnapshotChunkAssembler::complete() const noexcept { return done_; }

Result<SnapshotBundle> SnapshotChunkAssembler::finalize() const {
  if (!done_) return Result<SnapshotBundle>::failure(CheckpointErrc::tail_mismatch, "incomplete snapshot");
  SnapshotBundle bundle;
  bundle.checkpoint.last_included_index = snapshot_index_;
  bundle.checkpoint.last_included_term = snapshot_term_;
  bundle.checkpoint.membership_epoch = membership_epoch_;
  bundle.checkpoint.state = buffer_;
  bundle.bundle_digest = compute_bundle_digest(bundle.checkpoint);
  if (bundle.bundle_digest != bundle_digest_) {
    return Result<SnapshotBundle>::failure(CheckpointErrc::corrupt_checkpoint, "bundle digest mismatch");
  }
  return Result<SnapshotBundle>::success(std::move(bundle));
}

void SnapshotChunkAssembler::reset() noexcept {
  snapshot_index_ = 0;
  snapshot_term_ = 0;
  membership_epoch_ = 0;
  total_bytes_ = 0;
  bundle_digest_.fill(0);
  buffer_.clear();
  active_ = false;
  done_ = false;
}

}  // namespace harnessfs::raft::checkpoint