#pragma once

#include "harnessfs/rpc/version/version.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::rpc::frame {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using Identifier = std::array<Byte, 16>;

inline constexpr std::array<Byte, 4> kMagic{'H', 'F', 'S', 'R'};
inline constexpr std::size_t kHeaderSize = 88;
inline constexpr std::size_t kPayloadChecksumSize = 4;
inline constexpr std::size_t kMaximumPayload = 1024U * 1024U;
inline constexpr std::size_t kMaximumEncodedSize =
    kHeaderSize + kMaximumPayload + kPayloadChecksumSize;

enum class MessageType : std::uint16_t {
  hello = 1,
  hello_ack = 2,
  request = 3,
  response = 4,
  error = 5,
};

enum class FrameErrc {
  none = 0,
  truncated,
  bad_magic,
  bad_header_size,
  unsupported_version,
  invalid_message_type,
  invalid_flags,
  invalid_field,
  payload_too_large,
  length_mismatch,
  trailing_bytes,
  header_checksum_mismatch,
  payload_checksum_mismatch,
};

constexpr std::string_view to_string(FrameErrc error) noexcept {
  switch (error) {
    case FrameErrc::none:
      return "none";
    case FrameErrc::truncated:
      return "truncated";
    case FrameErrc::bad_magic:
      return "bad_magic";
    case FrameErrc::bad_header_size:
      return "bad_header_size";
    case FrameErrc::unsupported_version:
      return "unsupported_version";
    case FrameErrc::invalid_message_type:
      return "invalid_message_type";
    case FrameErrc::invalid_flags:
      return "invalid_flags";
    case FrameErrc::invalid_field:
      return "invalid_field";
    case FrameErrc::payload_too_large:
      return "payload_too_large";
    case FrameErrc::length_mismatch:
      return "length_mismatch";
    case FrameErrc::trailing_bytes:
      return "trailing_bytes";
    case FrameErrc::header_checksum_mismatch:
      return "header_checksum_mismatch";
    case FrameErrc::payload_checksum_mismatch:
      return "payload_checksum_mismatch";
  }
  return "unknown";
}

struct FrameError {
  FrameErrc code{FrameErrc::none};
  std::size_t offset{};
  std::uint64_t context{};

  friend constexpr bool operator==(const FrameError&, const FrameError&) =
      default;
};

struct Header {
  version::Version protocol{};
  MessageType message_type{MessageType::request};
  std::uint32_t flags{};
  std::uint64_t cluster_epoch{};
  Identifier operation_id{};
  std::uint64_t deadline_unix_nanos{};
  Identifier session_id{};
  std::uint64_t write_epoch{};
  std::uint64_t object_generation{};
  std::uint32_t payload_length{};
  std::uint32_t header_crc32c{};

  friend constexpr bool operator==(const Header&, const Header&) = default;
};

struct Frame {
  Header header{};
  Bytes payload;
  std::uint32_t payload_crc32c{};

  friend bool operator==(const Frame&, const Frame&) = default;
};

struct HeaderResult {
  std::optional<Header> header;
  FrameError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return header.has_value();
  }
};

struct EncodeResult {
  std::optional<Bytes> bytes;
  FrameError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return bytes.has_value();
  }
};

struct DecodeResult {
  std::optional<Frame> frame;
  FrameError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return frame.has_value();
  }
};

[[nodiscard]] std::uint32_t crc32c(std::span<const Byte> input) noexcept;

// Validates the fixed header, including its CRC and declared payload bound.
// Callers may use this before allocating storage for a stream payload.
[[nodiscard]] HeaderResult decode_header(
    std::span<const Byte> input,
    version::Range supported = version::kSupported,
    std::size_t maximum_payload = kMaximumPayload) noexcept;

[[nodiscard]] EncodeResult encode(
    const Frame& frame,
    std::size_t maximum_payload = kMaximumPayload);

[[nodiscard]] DecodeResult decode(
    std::span<const Byte> input,
    version::Range supported = version::kSupported,
    std::size_t maximum_payload = kMaximumPayload);

}  // namespace harnessfs::rpc::frame
