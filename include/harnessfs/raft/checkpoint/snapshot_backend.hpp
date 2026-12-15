#pragma once

#include <harnessfs/raft/checkpoint/checkpoint.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#if defined(HFS_HAS_ROCKSDB)
#include <rocksdb/db.h>
#endif

namespace harnessfs::raft::checkpoint {

struct SnapshotFileEntry {
  std::string relative_path;
  std::uint64_t size_bytes{};
  std::array<std::uint8_t, 32> blake3_digest{};

  friend bool operator==(const SnapshotFileEntry&,
                         const SnapshotFileEntry&) = default;
};

struct SnapshotBundle {
  Checkpoint checkpoint;
  std::vector<SnapshotFileEntry> files;
  std::array<std::uint8_t, 32> bundle_digest{};
};

class StateMachineSnapshotBackend {
 public:
  virtual ~StateMachineSnapshotBackend() = default;

  [[nodiscard]] virtual Result<SnapshotBundle> create_snapshot(
      LogIndex last_included_index, Term last_included_term, std::uint64_t membership_epoch, const std::filesystem::path& staging_dir) = 0;
  [[nodiscard]] virtual Status restore_snapshot(const SnapshotBundle& bundle, const std::filesystem::path& target_dir) = 0;
};

class SerializedSnapshotBackend final : public StateMachineSnapshotBackend {
 public:
  using CaptureFn = std::function<Result<Bytes>()>;
  using RestoreFn = std::function<Status(std::span<const std::uint8_t>)>;
  SerializedSnapshotBackend(CaptureFn capture_fn, RestoreFn restore_fn);
  [[nodiscard]] Result<SnapshotBundle> create_snapshot(
      LogIndex last_included_index, Term last_included_term, std::uint64_t membership_epoch, const std::filesystem::path& staging_dir) override;
  [[nodiscard]] Status restore_snapshot(const SnapshotBundle& bundle, const std::filesystem::path& target_dir) override;
 private:
  CaptureFn capture_fn_;
  RestoreFn restore_fn_;
};

#if defined(HFS_HAS_ROCKSDB)
class RocksDbSnapshotBackend final : public StateMachineSnapshotBackend {
 public:
  explicit RocksDbSnapshotBackend(rocksdb::DB* db);
  [[nodiscard]] Result<SnapshotBundle> create_snapshot(
      LogIndex last_included_index, Term last_included_term, std::uint64_t membership_epoch, const std::filesystem::path& staging_dir) override;
  [[nodiscard]] Status restore_snapshot(const SnapshotBundle& bundle, const std::filesystem::path& target_dir) override;
 private:
  rocksdb::DB* db_{nullptr};
};
#endif

struct SnapshotChunk {
  LogIndex snapshot_index{};
  Term snapshot_term{};
  std::uint64_t membership_epoch{};
  std::uint64_t total_bytes{};
  std::uint64_t offset{};
  bool done{false};
  std::array<std::uint8_t, 32> chunk_digest{};
  std::array<std::uint8_t, 32> bundle_digest{};
  Bytes data;

  friend bool operator==(const SnapshotChunk&, const SnapshotChunk&) = default;
};

[[nodiscard]] std::vector<SnapshotChunk> make_snapshot_chunks(
    const SnapshotBundle& bundle, std::size_t max_chunk_bytes = 262144U);

class SnapshotChunkAssembler {
 public:
  [[nodiscard]] Status accept_chunk(const SnapshotChunk& chunk);
  [[nodiscard]] bool complete() const noexcept;
  [[nodiscard]] Result<SnapshotBundle> finalize() const;
  void reset() noexcept;

 private:
  LogIndex snapshot_index_{};
  Term snapshot_term_{};
  std::uint64_t membership_epoch_{};
  std::uint64_t total_bytes_{};
  std::array<std::uint8_t, 32> bundle_digest_{};
  Bytes buffer_;
  bool active_{false};
  bool done_{false};
};

}  // namespace harnessfs::raft::checkpoint