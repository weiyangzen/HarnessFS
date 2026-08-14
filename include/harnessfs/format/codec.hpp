#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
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

namespace detail {

inline constexpr std::size_t kFramePrefixSize = 12;
inline constexpr std::size_t kFrameChecksumSize = 4;

constexpr std::uint32_t crc32c(std::span<const Byte> input) noexcept {
  std::uint32_t crc = 0xffff'ffffU;
  for (const Byte byte : input) {
    crc ^= byte;
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f6'3b78U & mask);
    }
  }
  return ~crc;
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }

  void u16(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value));
    u8(static_cast<std::uint8_t>(value >> 8U));
  }

  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }

  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }

  template <std::size_t N>
  void fixed(const std::array<Byte, N>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  void raw(std::span<const Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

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

inline std::uint32_t read_u32(std::span<const Byte> bytes,
                              std::size_t offset) noexcept {
  return static_cast<std::uint32_t>(bytes[offset]) |
         static_cast<std::uint32_t>(bytes[offset + 1]) << 8U |
         static_cast<std::uint32_t>(bytes[offset + 2]) << 16U |
         static_cast<std::uint32_t>(bytes[offset + 3]) << 24U;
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

  const SchemaVersion version{
      static_cast<std::uint16_t>(static_cast<std::uint16_t>(input[4]) |
                                 static_cast<std::uint16_t>(input[5]) << 8U),
      static_cast<std::uint16_t>(static_cast<std::uint16_t>(input[6]) |
                                 static_cast<std::uint16_t>(input[7]) << 8U)};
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
  const std::size_t expected = kFramePrefixSize + payload_size +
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
  if (crc32c(covered) != stored_crc) {
    return Result<DecodedFrame>::failure(FormatErrc::checksum_mismatch,
                                         kFramePrefixSize + payload_size);
  }
  return Result<DecodedFrame>::success(
      {version, input.subspan(kFramePrefixSize, payload_size)});
}

inline Bytes encode_frame(const std::array<Byte, 4>& magic,
                          SchemaVersion version,
                          std::span<const Byte> payload) {
  Writer writer;
  writer.fixed(magic);
  writer.u16(version.major);
  writer.u16(version.minor);
  writer.u32(static_cast<std::uint32_t>(payload.size()));
  writer.raw(payload);
  const auto crc = crc32c(writer.bytes());
  writer.u32(crc);
  return std::move(writer).take();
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
