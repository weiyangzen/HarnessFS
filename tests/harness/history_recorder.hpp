#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::harness {

[[nodiscard]] std::string digest_to_hex(std::span<const std::uint8_t, 32> digest);
[[nodiscard]] std::string compute_receipt_digest_hex(
    const format::DurableReceiptV2& receipt);

class ClientHistoryRecorder {
 public:
  ClientHistoryRecorder() = default;

  void record_invoke(std::uint64_t op_id, std::uint64_t client,
                     std::uint64_t req_seq, std::string_view op,
                     std::string_view key, std::string_view value,
                     std::string_view expected, std::uint64_t epoch,
                     std::uint64_t term, std::uint32_t node,
                     std::uint64_t tick);

  void record_return(std::uint64_t op_id, std::uint64_t client,
                     std::uint64_t req_seq, std::string_view status,
                     std::string_view value, std::uint64_t epoch,
                     std::uint64_t term, std::uint64_t wal_lsn,
                     std::string_view receipt_digest_hex,
                     std::uint64_t generation, std::uint64_t tick);

  void record_epoch_fence(std::uint64_t epoch, std::uint64_t term,
                          std::uint32_t leader, std::uint64_t quorum_mask,
                          std::uint64_t tick);

  void record_fault(std::string_view fault, std::string_view target,
                    std::uint64_t reachable_mask, std::uint64_t epoch,
                    std::uint64_t term, std::uint64_t tick);

  void record_crash(std::uint32_t node, std::uint64_t epoch, std::uint64_t term,
                    std::uint64_t wal_lsn, bool clean, std::uint64_t tick);

  void record_recover(std::uint32_t node, std::uint64_t epoch,
                      std::uint64_t term, std::uint64_t wal_lsn, bool clean,
                      std::uint64_t tick);

  [[nodiscard]] std::string snapshot_ndjson() const;
  [[nodiscard]] platform::wal::Status flush_to_file(
      const std::filesystem::path& path) const;

 private:
  void append_line_locked(std::string_view body);

  mutable std::mutex mu_{};
  std::uint64_t next_seq_{1};
  std::vector<std::string> lines_{};
};

class FailoverHistoryRecorder {
 public:
  void set_meta(std::string_view key, std::string_view value);
  void set_meta(std::string_view key, std::uint64_t value);
  void set_meta_bool(std::string_view key, bool value);

  void add_event(std::string_view line);
  void add_attempt(std::string_view id, std::uint64_t client,
                   std::uint64_t sequence, std::uint64_t value,
                   std::uint64_t invoke, std::uint64_t finish,
                   std::string_view outcome, std::string_view side,
                   std::uint64_t credential_term, std::string_view callback,
                   std::uint64_t from_gen, std::uint64_t to_gen);
  void add_cache(std::uint64_t client, std::uint64_t at, std::string_view kind,
                 std::string_view side, std::uint64_t credential_term,
                 std::string_view callback, std::string_view outcome,
                 std::uint64_t generation);

  [[nodiscard]] std::string render() const;
  [[nodiscard]] platform::wal::Status flush_to_file(
      const std::filesystem::path& path) const;

 private:
  mutable std::mutex mu_{};
  std::vector<std::string> meta_lines_{};
  std::vector<std::string> record_lines_{};
};

[[nodiscard]] platform::wal::Status write_text_atomic(
    const std::filesystem::path& path, std::string_view content,
    std::string_view temp_tag = "rec");

}  // namespace harnessfs::harness
