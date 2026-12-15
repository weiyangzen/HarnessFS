#pragma once

#include <harnessfs/platform/crypto/crc32c.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::format {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;

struct SchemaVersion {
  std::uint16_t major{};
  std::uint16_t minor{};

  friend constexpr bool operator==(const SchemaVersion&,
                                   const SchemaVersion&) = default;
};

enum class FormatErrc {
  none = 0,
  truncated,
  bad_magic,
  unsupported_version,
  unsupported_feature,
  size_limit,
  length_mismatch,
  checksum_mismatch,
  invalid_field,
  trailing_bytes,
  noncanonical,
  unknown_command,
};

constexpr std::string_view to_string(FormatErrc code) noexcept {
  switch (code) {
    case FormatErrc::none:
      return "none";
    case FormatErrc::truncated:
      return "truncated";
    case FormatErrc::bad_magic:
      return "bad_magic";
    case FormatErrc::unsupported_version:
      return "unsupported_version";
    case FormatErrc::unsupported_feature:
      return "unsupported_feature";
    case FormatErrc::size_limit:
      return "size_limit";
    case FormatErrc::length_mismatch:
      return "length_mismatch";
    case FormatErrc::checksum_mismatch:
      return "checksum_mismatch";
    case FormatErrc::invalid_field:
      return "invalid_field";
    case FormatErrc::trailing_bytes:
      return "trailing_bytes";
    case FormatErrc::noncanonical:
      return "noncanonical";
    case FormatErrc::unknown_command:
      return "unknown_command";
  }
  return "unknown";
}

struct FormatError {
  FormatErrc code{FormatErrc::none};
  std::size_t offset{};
  std::uint64_t context{};

  friend constexpr bool operator==(const FormatError&,
                                   const FormatError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(FormatErrc code, std::size_t offset = 0,
                        std::uint64_t context = 0) {
    Result result;
    result.error_ = {code, offset, context};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const FormatError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  FormatError error_{};
};

class Writer {
 public:
  Writer() = default;
  explicit Writer(std::size_t reserve_bytes) { reserve(reserve_bytes); }

  void reserve(std::size_t reserve_bytes) {
    if (reserve_bytes > bytes_.capacity()) {
      bytes_.reserve(reserve_bytes);
      ++allocation_count_;
    }
  }

  void u8(std::uint8_t value) {
    const auto old_cap = bytes_.capacity();
    bytes_.push_back(value);
    if (bytes_.capacity() != old_cap) {
      ++allocation_count_;
    }
  }

  void u16(std::uint16_t value) {
    const std::array<Byte, 2> buf{
        static_cast<Byte>(value),
        static_cast<Byte>(value >> 8U),
    };
    raw(buf);
  }

  void i16(std::int16_t value) { u16(static_cast<std::uint16_t>(value)); }

  void u32(std::uint32_t value) {
    const std::array<Byte, 4> buf{
        static_cast<Byte>(value),
        static_cast<Byte>(value >> 8U),
        static_cast<Byte>(value >> 16U),
        static_cast<Byte>(value >> 24U),
    };
    raw(buf);
  }

  void u64(std::uint64_t value) {
    std::array<Byte, 8> buf{};
    for (unsigned i = 0; i != 8; ++i) {
      buf[i] = static_cast<Byte>(value >> (i * 8U));
    }
    raw(buf);
  }

  void i64(std::int64_t value) { u64(static_cast<std::uint64_t>(value)); }

  template <std::size_t N>
  void fixed(const std::array<Byte, N>& value) {
    raw(std::span<const Byte>(value));
  }

  void raw(std::span<const Byte> value) {
    if (value.empty()) {
      return;
    }
    const auto old_cap = bytes_.capacity();
    bytes_.insert(bytes_.end(), value.begin(), value.end());
    if (bytes_.capacity() != old_cap) {
      ++allocation_count_;
    }
  }

  void var16(std::span<const Byte> value) {
    u16(static_cast<std::uint16_t>(value.size()));
    raw(value);
  }

  void var32(std::span<const Byte> value) {
    u32(static_cast<std::uint32_t>(value.size()));
    raw(value);
  }

  void opt_d32(const std::optional<std::array<Byte, 32>>& value) {
    if (!value.has_value()) {
      u8(0);
    } else {
      u8(1);
      fixed(*value);
    }
  }

  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }
  [[nodiscard]] const Byte* data() const noexcept { return bytes_.data(); }
  [[nodiscard]] std::size_t size() const noexcept { return bytes_.size(); }
  [[nodiscard]] std::size_t capacity() const noexcept {
    return bytes_.capacity();
  }
  [[nodiscard]] std::size_t allocation_count() const noexcept {
    return allocation_count_;
  }

 private:
  Bytes bytes_;
  std::size_t allocation_count_{0};
};

namespace detail {

inline constexpr std::size_t kFramePrefixSize = 12;
inline constexpr std::size_t kFrameChecksumSize = 4;

using Writer = format::Writer;

class Reader {
 public:
  explicit Reader(std::span<const Byte> bytes) : bytes_(bytes) {}

  bool u8(std::uint8_t& value) {
    if (remaining() < 1) {
      return false;
    }
    value = bytes_[offset_++];
    return true;
  }

  bool u16(std::uint16_t& value) {
    if (remaining() < 2) {
      return false;
    }
    value = static_cast<std::uint16_t>(bytes_[offset_]) |
            static_cast<std::uint16_t>(bytes_[offset_ + 1]) << 8U;
    offset_ += 2;
    return true;
  }

  bool i16(std::int16_t& value) {
    std::uint16_t raw_value{};
    if (!u16(raw_value)) {
      return false;
    }
    value = static_cast<std::int16_t>(raw_value);
    return true;
  }

  bool u32(std::uint32_t& value) {
    if (remaining() < 4) {
      return false;
    }
    value = 0;
    for (unsigned shift = 0; shift != 32; shift += 8) {
      value |= static_cast<std::uint32_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }

  bool u64(std::uint64_t& value) {
    if (remaining() < 8) {
      return false;
    }
    value = 0;
    for (unsigned shift = 0; shift != 64; shift += 8) {
      value |= static_cast<std::uint64_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }

  bool i64(std::int64_t& value) {
    std::uint64_t raw_value{};
    if (!u64(raw_value)) {
      return false;
    }
    value = static_cast<std::int64_t>(raw_value);
    return true;
  }

  template <std::size_t N>
  bool fixed(std::array<Byte, N>& value) {
    if (remaining() < N) {
      return false;
    }
    for (std::size_t index = 0; index != N; ++index) {
      value[index] = bytes_[offset_ + index];
    }
    offset_ += N;
    return true;
  }

  bool span(std::size_t size, std::span<const Byte>& out) {
    if (remaining() < size) {
      return false;
    }
    out = bytes_.subspan(offset_, size);
    offset_ += size;
    return true;
  }

  bool raw(std::size_t size, Bytes& value) {
    if (remaining() < size) {
      return false;
    }
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 bytes_.begin() +
                     static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return true;
  }

  bool var16(Bytes& value, std::size_t max_len = std::numeric_limits<std::uint16_t>::max()) {
    std::uint16_t len{};
    if (!u16(len) || len > max_len) {
      return false;
    }
    return raw(len, value);
  }

  bool var32(Bytes& value, std::size_t max_len) {
    std::uint32_t len{};
    if (!u32(len) || len > max_len) {
      return false;
    }
    return raw(len, value);
  }

  bool opt_d32(std::optional<std::array<Byte, 32>>& value,
               bool& noncanonical_flag) {
    std::uint8_t present{};
    if (!u8(present)) {
      return false;
    }
    if (present == 0) {
      value.reset();
      return true;
    }
    if (present == 1) {
      std::array<Byte, 32> digest{};
      if (!fixed(digest)) {
        return false;
      }
      value = digest;
      return true;
    }
    noncanonical_flag = true;
    return false;
  }

  [[nodiscard]] std::size_t position() const noexcept { return offset_; }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const Byte> bytes_;
  std::size_t offset_{};
};

struct VersionPolicy {
  std::uint16_t major;
  std::uint16_t oldest_minor;
  std::uint16_t newest_minor;
};

struct DecodedFrame {
  SchemaVersion version;
  std::span<const Byte> payload;
};

inline std::uint16_t read_u16(std::span<const Byte> bytes,
                              std::size_t offset) noexcept {
  return static_cast<std::uint16_t>(bytes[offset]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[offset + 1]) << 8U);
}

inline std::uint32_t read_u32(std::span<const Byte> bytes,
                              std::size_t offset) noexcept {
  return static_cast<std::uint32_t>(bytes[offset]) |
         static_cast<std::uint32_t>(bytes[offset + 1]) << 8U |
         static_cast<std::uint32_t>(bytes[offset + 2]) << 16U |
         static_cast<std::uint32_t>(bytes[offset + 3]) << 24U;
}

inline std::uint64_t read_u64(std::span<const Byte> bytes,
                              std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (unsigned i = 0; i != 8; ++i) {
    value |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8U);
  }
  return value;
}

inline Result<DecodedFrame> decode_frame(
    std::span<const Byte> input, const std::array<Byte, 4>& magic,
    VersionPolicy policy, std::size_t maximum_payload) {
  if (input.size() < 8) {
    return Result<DecodedFrame>::failure(FormatErrc::truncated, input.size());
  }
  for (std::size_t index = 0; index != magic.size(); ++index) {
    if (input[index] != magic[index]) {
      return Result<DecodedFrame>::failure(FormatErrc::bad_magic, index);
    }
  }

  const SchemaVersion version{read_u16(input, 4), read_u16(input, 6)};
  if (version.major != policy.major || version.minor < policy.oldest_minor ||
      version.minor > policy.newest_minor) {
    const auto packed = static_cast<std::uint64_t>(version.major) << 16U |
                        version.minor;
    return Result<DecodedFrame>::failure(FormatErrc::unsupported_version, 4,
                                         packed);
  }
  if (input.size() < kFramePrefixSize) {
    return Result<DecodedFrame>::failure(FormatErrc::truncated, input.size());
  }

  const std::uint32_t payload_size = read_u32(input, 8);
  if (payload_size > maximum_payload) {
    return Result<DecodedFrame>::failure(FormatErrc::size_limit, 8,
                                         payload_size);
  }
  const std::size_t expected =
      kFramePrefixSize + static_cast<std::size_t>(payload_size) +
      kFrameChecksumSize;
  if (input.size() < expected) {
    return Result<DecodedFrame>::failure(FormatErrc::truncated, input.size(),
                                         expected);
  }
  if (input.size() > expected) {
    return Result<DecodedFrame>::failure(FormatErrc::trailing_bytes, expected,
                                         input.size() - expected);
  }

  const auto covered = input.first(kFramePrefixSize + payload_size);
  const auto stored_crc = read_u32(input, kFramePrefixSize + payload_size);
  if (harnessfs::platform::crypto::crc32c(covered) != stored_crc) {
    return Result<DecodedFrame>::failure(FormatErrc::checksum_mismatch,
                                         kFramePrefixSize + payload_size);
  }
  return Result<DecodedFrame>::success(
      {version, input.subspan(kFramePrefixSize, payload_size)});
}

template <class Fn>
inline Bytes encode_framed_with(const std::array<Byte, 4>& magic,
                                SchemaVersion version,
                                std::size_t payload_size, Fn&& emit_payload) {
  Writer writer(kFramePrefixSize + payload_size + kFrameChecksumSize);
  writer.fixed(magic);
  writer.u16(version.major);
  writer.u16(version.minor);
  writer.u32(static_cast<std::uint32_t>(payload_size));
  emit_payload(writer);
  const auto crc = harnessfs::platform::crypto::crc32c(writer.bytes());
  writer.u32(crc);
  return std::move(writer).take();
}

inline Bytes encode_frame(const std::array<Byte, 4>& magic,
                          SchemaVersion version,
                          std::span<const Byte> payload) {
  return encode_framed_with(magic, version, payload.size(),
                            [&](Writer& writer) { writer.raw(payload); });
}

template <std::size_t N>
constexpr bool all_zero(const std::array<Byte, N>& value) noexcept {
  for (const Byte byte : value) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

template <std::size_t N>
constexpr int compare(const std::array<Byte, N>& left,
                      const std::array<Byte, N>& right) noexcept {
  for (std::size_t index = 0; index != N; ++index) {
    if (left[index] < right[index]) {
      return -1;
    }
    if (left[index] > right[index]) {
      return 1;
    }
  }
  return 0;
}

}  // namespace detail
}  // namespace harnessfs::format
