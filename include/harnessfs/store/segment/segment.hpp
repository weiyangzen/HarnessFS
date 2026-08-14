#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::store::segment {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using RecordId = std::array<Byte, 32>;

inline constexpr std::uint64_t kMaximumSegmentSize =
    256ULL * 1024ULL * 1024ULL;
inline constexpr std::uint32_t kMaximumRecordSize = 4U * 1024U * 1024U;
inline constexpr std::size_t kSegmentHeaderSize = 64;
inline constexpr std::size_t kRecordHeaderSize = 64;
inline constexpr std::size_t kRecordFooterSize = 64;
inline constexpr std::size_t kIndexEntrySize = 48;
inline constexpr std::size_t kSegmentFooterSize = 64;

enum class SegmentErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  already_exists,
  io_error,
  already_sealed,
  duplicate_record,
  record_too_large,
  segment_full,
  not_found,
  incomplete_segment,
  bad_magic,
  unsupported_version,
  header_checksum_mismatch,
  footer_checksum_mismatch,
  index_checksum_mismatch,
  payload_checksum_mismatch,
  malformed_segment,
  not_immutable,
};

[[nodiscard]] constexpr std::string_view to_string(
    SegmentErrc error) noexcept {
  switch (error) {
    case SegmentErrc::none:
      return "none";
    case SegmentErrc::invalid_argument:
      return "invalid_argument";
    case SegmentErrc::already_exists:
      return "already_exists";
    case SegmentErrc::io_error:
      return "io_error";
    case SegmentErrc::already_sealed:
      return "already_sealed";
    case SegmentErrc::duplicate_record:
      return "duplicate_record";
    case SegmentErrc::record_too_large:
      return "record_too_large";
    case SegmentErrc::segment_full:
      return "segment_full";
    case SegmentErrc::not_found:
      return "not_found";
    case SegmentErrc::incomplete_segment:
      return "incomplete_segment";
    case SegmentErrc::bad_magic:
      return "bad_magic";
    case SegmentErrc::unsupported_version:
      return "unsupported_version";
    case SegmentErrc::header_checksum_mismatch:
      return "header_checksum_mismatch";
    case SegmentErrc::footer_checksum_mismatch:
      return "footer_checksum_mismatch";
    case SegmentErrc::index_checksum_mismatch:
      return "index_checksum_mismatch";
    case SegmentErrc::payload_checksum_mismatch:
      return "payload_checksum_mismatch";
    case SegmentErrc::malformed_segment:
      return "malformed_segment";
    case SegmentErrc::not_immutable:
      return "not_immutable";
  }
  return "unknown";
}

struct SegmentError {
  SegmentErrc code{SegmentErrc::none};
  int system_error{};
  std::uint64_t offset{};

  friend constexpr bool operator==(const SegmentError&,
                                   const SegmentError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(SegmentErrc code, int system_error = 0,
                        std::uint64_t offset = 0) {
    Result result;
    result.error_ = {code, system_error, offset};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const SegmentError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  SegmentError error_{};
};

struct Status {
  SegmentError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == SegmentErrc::none;
  }
};

struct RecordLocator {
  RecordId id{};
  std::uint64_t header_offset{};
  std::uint64_t payload_offset{};
  std::uint32_t payload_length{};
  std::uint32_t sequence{};

  friend constexpr bool operator==(const RecordLocator&,
                                   const RecordLocator&) = default;
};

struct SealInfo {
  std::filesystem::path path;
  std::uint64_t segment_id{};
  std::uint64_t size{};
  std::uint32_t record_count{};
};

// A writer owns one private temporary file. It is intentionally not thread
// safe. Destruction removes an unsealed temporary file during an orderly exit;
// crash remnants remain harmless because discovery only admits sealed names.
class SegmentWriter {
 public:
  SegmentWriter() noexcept;
  ~SegmentWriter();
  SegmentWriter(SegmentWriter&&) noexcept;
  SegmentWriter& operator=(SegmentWriter&&) noexcept;
  SegmentWriter(const SegmentWriter&) = delete;
  SegmentWriter& operator=(const SegmentWriter&) = delete;

  [[nodiscard]] static Result<SegmentWriter> create(
      const std::filesystem::path& directory, std::uint64_t segment_id);

  [[nodiscard]] Result<RecordLocator> append(
      const RecordId& id, std::span<const Byte> payload);

  // Verifies all temporary bytes, writes the checksummed index/footer,
  // fdatasyncs and makes the file read-only, then publishes without replacing
  // an existing segment and fsyncs the containing directory.
  [[nodiscard]] Result<SealInfo> seal();

  [[nodiscard]] Status abort() noexcept;
  [[nodiscard]] const std::filesystem::path& temporary_path() const noexcept;
  [[nodiscard]] std::filesystem::path sealed_path() const;
  [[nodiscard]] std::uint64_t segment_id() const noexcept;
  [[nodiscard]] bool sealed() const noexcept;

 private:
  struct Impl;
  explicit SegmentWriter(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

// A reader accepts only a complete, read-only segment. Opening validates the
// segment header/footer, the complete footer index, and both delimiters of
// every record before any lookup is exposed. Payload CRC32C is checked before
// a successful read returns bytes.
class SegmentReader {
 public:
  SegmentReader() noexcept;
  ~SegmentReader();
  SegmentReader(SegmentReader&&) noexcept;
  SegmentReader& operator=(SegmentReader&&) noexcept;
  SegmentReader(const SegmentReader&) = delete;
  SegmentReader& operator=(const SegmentReader&) = delete;

  [[nodiscard]] static Result<SegmentReader> open(
      const std::filesystem::path& path);

  // Only canonical *.hfsseg names are returned. Temporary and unrelated
  // objects are invisible even if they contain a valid segment prefix.
  [[nodiscard]] static Result<std::vector<std::filesystem::path>> discover(
      const std::filesystem::path& directory);

  [[nodiscard]] Result<RecordLocator> lookup(const RecordId& id) const;
  [[nodiscard]] Result<Bytes> read(const RecordId& id) const;
  [[nodiscard]] Result<Bytes> read(const RecordLocator& locator) const;

  [[nodiscard]] std::span<const RecordLocator> records() const noexcept;
  [[nodiscard]] std::uint64_t segment_id() const noexcept;
  [[nodiscard]] std::uint64_t size() const noexcept;
  [[nodiscard]] const std::filesystem::path& path() const noexcept;

 private:
  struct Impl;
  explicit SegmentReader(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::store::segment
