#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/store/index/index.hpp>
#include <harnessfs/store/segment/segment.hpp>

namespace harnessfs::store::recovery {

enum class RecoveryErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  not_found,
  already_indexed,
  io_error,
  corrupt_checkpoint,
  corrupt_wal,
  corrupt_segment,
  missing_segment,
  unsupported_version,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(RecoveryErrc error) noexcept {
  switch (error) {
    case RecoveryErrc::none: return "none";
    case RecoveryErrc::invalid_argument: return "invalid_argument";
    case RecoveryErrc::not_found: return "not_found";
    case RecoveryErrc::already_indexed: return "already_indexed";
    case RecoveryErrc::io_error: return "io_error";
    case RecoveryErrc::corrupt_checkpoint: return "corrupt_checkpoint";
    case RecoveryErrc::corrupt_wal: return "corrupt_wal";
    case RecoveryErrc::corrupt_segment: return "corrupt_segment";
    case RecoveryErrc::missing_segment: return "missing_segment";
    case RecoveryErrc::unsupported_version: return "unsupported_version";
    case RecoveryErrc::resource_limit: return "resource_limit";
  }
  return "unknown";
}

struct RecoveryError {
  RecoveryErrc code{RecoveryErrc::none};
  int system_error{};
  std::uint64_t detail{};
  friend constexpr bool operator==(const RecoveryError&,
                                   const RecoveryError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(RecoveryErrc code, int system_error = 0,
                        std::uint64_t detail = 0) {
    Result result;
    result.error_ = {code, system_error, detail};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const RecoveryError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  RecoveryError error_{};
};

struct Status {
  RecoveryError error{};
  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == RecoveryErrc::none;
  }
};

struct RecoveryLimits {
  index::IndexLimits index_limits{};
  std::size_t maximum_segments_scanned{1'000'000};
  std::size_t maximum_records_per_segment{1'600'000};
  std::size_t maximum_records_scanned{4'000'000};
  std::size_t max_open_readers{256};
  bool checkpoint_after_scan{true};
  bool sweep_segment_tmp_orphans{true};
};

struct RecoveryInfo {
  bool checkpoint_restored{};
  bool torn_wal_tail_discarded{};
  std::uint64_t wal_transactions_replayed{};
  std::size_t segments_scanned{};
  std::size_t records_scanned{};
  std::size_t peak_scan_records{};
  std::size_t orphans_swept{};
};

// RestartStore restores the durable table, then scans only sealed segments not
// present in its durable catalog. A scan holds one fixed-size segment footer
// index at a time and refuses caller-configured segment, record, and aggregate
// limits before committing any records from that segment.
class RestartStore {
 public:
  RestartStore() noexcept;
  ~RestartStore();
  RestartStore(RestartStore&&) noexcept;
  RestartStore& operator=(RestartStore&&) noexcept;
  RestartStore(const RestartStore&) = delete;
  RestartStore& operator=(const RestartStore&) = delete;

  [[nodiscard]] static Result<RestartStore> open(
      const std::filesystem::path& segment_directory,
      const std::filesystem::path& state_directory,
      RecoveryLimits limits = {});

  // Admit validates a newly sealed segment from headers through footer before
  // the WAL can publish any of its locators.
  [[nodiscard]] Status admit(const std::filesystem::path& sealed_segment);
  [[nodiscard]] Status admit_with_receipts(
      const std::filesystem::path& sealed_segment,
      std::span<const format::DurableReceiptV2> receipts);
  [[nodiscard]] Status forget_segment(std::uint64_t segment_id);
  [[nodiscard]] Status checkpoint();
  [[nodiscard]] Result<index::Location> lookup(
      const segment::RecordId& id) const;
  [[nodiscard]] Result<format::DurableReceiptV2> lookup_receipt(
      const segment::RecordId& id) const;
  [[nodiscard]] Result<segment::Bytes> read(const segment::RecordId& id) const;
  [[nodiscard]] std::vector<index::Location> entries() const;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t open_reader_count() const noexcept;
  [[nodiscard]] const RecoveryInfo& recovery_info() const noexcept;

 private:
  struct Impl;
  explicit RestartStore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::store::recovery
