#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/store/segment/segment.hpp>

namespace harnessfs::store::index {

enum class IndexErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  already_indexed,
  not_found,
  io_error,
  corrupt_checkpoint,
  corrupt_wal,
  unsupported_version,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(IndexErrc error) noexcept {
  switch (error) {
    case IndexErrc::none: return "none";
    case IndexErrc::invalid_argument: return "invalid_argument";
    case IndexErrc::already_indexed: return "already_indexed";
    case IndexErrc::not_found: return "not_found";
    case IndexErrc::io_error: return "io_error";
    case IndexErrc::corrupt_checkpoint: return "corrupt_checkpoint";
    case IndexErrc::corrupt_wal: return "corrupt_wal";
    case IndexErrc::unsupported_version: return "unsupported_version";
    case IndexErrc::resource_limit: return "resource_limit";
  }
  return "unknown";
}

struct IndexError {
  IndexErrc code{IndexErrc::none};
  int system_error{};
  std::uint64_t offset{};
  friend constexpr bool operator==(const IndexError&, const IndexError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(IndexErrc code, int system_error = 0,
                        std::uint64_t offset = 0) {
    Result result;
    result.error_ = {code, system_error, offset};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const IndexError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  IndexError error_{};
};

struct Status {
  IndexError error{};
  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == IndexErrc::none;
  }
};

struct Location {
  std::uint64_t segment_id{};
  segment::RecordLocator record{};
  friend constexpr bool operator==(const Location&, const Location&) = default;
};

struct IndexLimits {
  std::size_t maximum_entries{4'000'000};
  std::size_t maximum_segments{1'000'000};
  std::size_t maximum_wal_transaction_bytes{128U * 1024U * 1024U};
  std::size_t maximum_wal_delta_records{1'000'000};
  std::size_t maximum_checkpoint_bytes{256U * 1024U * 1024U};
  bool full_sync_barrier{true};
};

struct OpenInfo {
  bool checkpoint_loaded{};
  bool torn_wal_tail_discarded{};
  std::uint64_t wal_transactions_replayed{};
  std::size_t orphans_swept{};
};

// DurableIndex is a concurrent-reader, single-writer locator table backed by
// hfs_wal and CheckpointStore. Each segment commit reaches durable sync in the
// WAL before becoming visible in memory. A checkpoint is written atomically and
// followed by a WAL reset.
class DurableIndex {
 public:
  DurableIndex() noexcept;
  ~DurableIndex();
  DurableIndex(DurableIndex&&) noexcept;
  DurableIndex& operator=(DurableIndex&&) noexcept;
  DurableIndex(const DurableIndex&) = delete;
  DurableIndex& operator=(const DurableIndex&) = delete;

  [[nodiscard]] static Result<DurableIndex> open(
      const std::filesystem::path& state_directory,
      IndexLimits limits = {});

  // A commit describes the complete validated footer index of one immutable
  // segment. Higher segment ids win duplicate record identities, making a
  // cleaner copy deterministic during both WAL replay and full rebuild.
  [[nodiscard]] Status commit_segment(
      std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records);

  [[nodiscard]] Status commit_segment_with_receipts(
      std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records,
      std::span<const format::DurableReceiptV2> receipts);

  // Forget is used only after no live locator points at the segment. If live
  // locators remain, they are removed (or promoted to older active segments)
  // rather than left dangling.
  [[nodiscard]] Status forget_segment(std::uint64_t segment_id);
  [[nodiscard]] Status checkpoint();

  [[nodiscard]] Result<Location> lookup(const segment::RecordId& id) const;
  [[nodiscard]] Result<format::DurableReceiptV2> lookup_receipt(
      const segment::RecordId& id) const;
  [[nodiscard]] std::vector<Location> entries() const;
  [[nodiscard]] std::vector<format::DurableReceiptV2> receipts() const;
  [[nodiscard]] std::vector<std::uint64_t> segments() const;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::uint64_t generation() const noexcept;
  [[nodiscard]] const OpenInfo& open_info() const noexcept;
  [[nodiscard]] const std::filesystem::path& state_directory() const noexcept;

 private:
  struct Impl;
  explicit DurableIndex(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::store::index
