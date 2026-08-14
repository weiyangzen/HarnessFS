#include "harnessfs/rpc/frame/frame.hpp"

#include <algorithm>
#include <limits>

namespace harnessfs::rpc::frame {
namespace {

inline constexpr std::size_t kHeaderCrcOffset = 84;
inline constexpr std::uint32_t kKnownFlags = 0x1U;

void put_u16(Bytes& output, std::size_t offset, std::uint16_t value) {
  output[offset] = static_cast<Byte>(value);
  output[offset + 1] = static_cast<Byte>(value >> 8U);
}

void put_u32(Bytes& output, std::size_t offset, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}

void put_u64(Bytes& output, std::size_t offset, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}

std::uint16_t get_u16(std::span<const Byte> input, std::size_t offset) {
  return static_cast<std::uint16_t>(input[offset]) |
         static_cast<std::uint16_t>(input[offset + 1]) << 8U;
}

std::uint32_t get_u32(std::span<const Byte> input, std::size_t offset) {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(input[offset++]) << shift;
  }
  return value;
}

std::uint64_t get_u64(std::span<const Byte> input, std::size_t offset) {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(input[offset++]) << shift;
  }
  return value;
}

void put_identifier(Bytes& output, std::size_t offset,
                    const Identifier& identifier) {
  std::copy(identifier.begin(), identifier.end(), output.begin() + offset);
}

Identifier get_identifier(std::span<const Byte> input, std::size_t offset) {
  Identifier identifier{};
  std::copy_n(input.begin() + static_cast<std::ptrdiff_t>(offset),
              identifier.size(), identifier.begin());
  return identifier;
}

bool all_zero(const Identifier& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

bool known_message_type(MessageType type) noexcept {
  const auto value = static_cast<std::uint16_t>(type);
  return value >= static_cast<std::uint16_t>(MessageType::hello) &&
         value <= static_cast<std::uint16_t>(MessageType::error);
}

FrameError validate_fields(const Header& header) noexcept {
  if (!known_message_type(header.message_type)) {
    return {FrameErrc::invalid_message_type, 10,
            static_cast<std::uint16_t>(header.message_type)};
  }
  if ((header.flags & ~kKnownFlags) != 0) {
    return {FrameErrc::invalid_flags, 12, header.flags};
  }
  if (header.cluster_epoch == 0 || all_zero(header.operation_id) ||
      header.deadline_unix_nanos == 0 || all_zero(header.session_id) ||
      header.write_epoch == 0 || header.object_generation == 0) {
    return {FrameErrc::invalid_field, 16, 0};
  }
  return {};
}

}  // namespace

std::uint32_t crc32c(std::span<const Byte> input) noexcept {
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

HeaderResult decode_header(std::span<const Byte> input,
                           version::Range supported,
                           std::size_t maximum_payload) noexcept {
  if (input.size() < kMagic.size()) {
    return {std::nullopt, {FrameErrc::truncated, input.size(), kHeaderSize}};
  }
  if (!std::equal(kMagic.begin(), kMagic.end(), input.begin())) {
    return {std::nullopt, {FrameErrc::bad_magic, 0, 0}};
  }
  if (input.size() < kHeaderSize) {
    return {std::nullopt, {FrameErrc::truncated, input.size(), kHeaderSize}};
  }

  Header header;
  header.protocol = {get_u16(input, 4), get_u16(input, 6)};
  const auto header_size = get_u16(input, 8);
  header.message_type = static_cast<MessageType>(get_u16(input, 10));
  header.flags = get_u32(input, 12);
  header.cluster_epoch = get_u64(input, 16);
  header.operation_id = get_identifier(input, 24);
  header.deadline_unix_nanos = get_u64(input, 40);
  header.session_id = get_identifier(input, 48);
  header.write_epoch = get_u64(input, 64);
  header.object_generation = get_u64(input, 72);
  header.payload_length = get_u32(input, 80);
  header.header_crc32c = get_u32(input, kHeaderCrcOffset);

  if (header_size != kHeaderSize) {
    return {std::nullopt,
            {FrameErrc::bad_header_size, 8, header_size}};
  }
  const auto computed_header_crc = crc32c(input.first(kHeaderCrcOffset));
  if (header.header_crc32c != computed_header_crc) {
    return {std::nullopt,
            {FrameErrc::header_checksum_mismatch, kHeaderCrcOffset,
             computed_header_crc}};
  }
  if (!version::contains(supported, header.protocol)) {
    const auto packed = static_cast<std::uint64_t>(header.protocol.major)
                        << 16U | header.protocol.minor;
    return {std::nullopt, {FrameErrc::unsupported_version, 4, packed}};
  }
  if (header.payload_length > maximum_payload ||
      header.payload_length > kMaximumPayload) {
    return {std::nullopt,
            {FrameErrc::payload_too_large, 80, header.payload_length}};
  }
  if (const auto error = validate_fields(header);
      error.code != FrameErrc::none) {
    return {std::nullopt, error};
  }
  return {header, {}};
}

EncodeResult encode(const Frame& frame, std::size_t maximum_payload) {
  if (!version::contains(version::kSupported, frame.header.protocol)) {
    return {std::nullopt, {FrameErrc::unsupported_version, 4, 0}};
  }
  if (frame.payload.size() > maximum_payload ||
      frame.payload.size() > kMaximumPayload ||
      frame.payload.size() > std::numeric_limits<std::uint32_t>::max()) {
    return {std::nullopt,
            {FrameErrc::payload_too_large, 80, frame.payload.size()}};
  }
  if (frame.header.payload_length != frame.payload.size()) {
    return {std::nullopt,
            {FrameErrc::length_mismatch, 80, frame.payload.size()}};
  }
  if (const auto error = validate_fields(frame.header);
      error.code != FrameErrc::none) {
    return {std::nullopt, error};
  }

  Bytes output(kHeaderSize + frame.payload.size() + kPayloadChecksumSize);
  std::copy(kMagic.begin(), kMagic.end(), output.begin());
  put_u16(output, 4, frame.header.protocol.major);
  put_u16(output, 6, frame.header.protocol.minor);
  put_u16(output, 8, static_cast<std::uint16_t>(kHeaderSize));
  put_u16(output, 10, static_cast<std::uint16_t>(frame.header.message_type));
  put_u32(output, 12, frame.header.flags);
  put_u64(output, 16, frame.header.cluster_epoch);
  put_identifier(output, 24, frame.header.operation_id);
  put_u64(output, 40, frame.header.deadline_unix_nanos);
  put_identifier(output, 48, frame.header.session_id);
  put_u64(output, 64, frame.header.write_epoch);
  put_u64(output, 72, frame.header.object_generation);
  put_u32(output, 80, frame.header.payload_length);
  put_u32(output, kHeaderCrcOffset,
          crc32c(std::span<const Byte>(output).first(kHeaderCrcOffset)));
  std::copy(frame.payload.begin(), frame.payload.end(),
            output.begin() + static_cast<std::ptrdiff_t>(kHeaderSize));
  put_u32(output, kHeaderSize + frame.payload.size(), crc32c(frame.payload));
  return {std::move(output), {}};
}

DecodeResult decode(std::span<const Byte> input, version::Range supported,
                    std::size_t maximum_payload) {
  auto header_result = decode_header(input, supported, maximum_payload);
  if (!header_result) {
    return {std::nullopt, header_result.error};
  }
  const Header header = *header_result.header;
  const std::size_t expected =
      kHeaderSize + header.payload_length + kPayloadChecksumSize;
  if (input.size() < expected) {
    return {std::nullopt,
            {FrameErrc::truncated, input.size(), expected}};
  }
  if (input.size() > expected) {
    return {std::nullopt,
            {FrameErrc::trailing_bytes, expected, input.size() - expected}};
  }
  const auto payload = input.subspan(kHeaderSize, header.payload_length);
  const auto recorded_payload_crc = get_u32(input, expected - 4);
  const auto computed_payload_crc = crc32c(payload);
  if (recorded_payload_crc != computed_payload_crc) {
    return {std::nullopt,
            {FrameErrc::payload_checksum_mismatch, expected - 4,
             computed_payload_crc}};
  }

  Frame frame;
  frame.header = header;
  frame.payload.assign(payload.begin(), payload.end());
  frame.payload_crc32c = recorded_payload_crc;
  return {std::move(frame), {}};
}

}  // namespace harnessfs::rpc::frame
