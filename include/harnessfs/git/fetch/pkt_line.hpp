#pragma once

#include <harnessfs/format/codec.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::fetch {

using Byte = format::Byte;
using Bytes = format::Bytes;

inline constexpr std::size_t kMaxGitPktLineTotalBytes = 65520U;
inline constexpr std::size_t kMaxGitPktLineDataBytes = 65516U;
inline constexpr std::size_t kMaxSideband64kChunkBytes = 65515U;

enum class PktLineErrc : std::uint8_t {
  none = 0,
  truncated = 1,
  invalid_hex_length = 2,
  invalid_reserved_length = 3,
  oversized_packet = 4,
  pkt_line_count_exceeded = 5,
  invalid_sideband_channel = 6,
  remote_error_packet = 7,
  sink_write_failed = 8,
};

enum class PktKind : std::uint8_t {
  data = 0,
  flush = 1,         // 0000
  delim = 2,         // 0001
  response_end = 3,  // 0002
};

struct PktPacket {
  PktKind kind{PktKind::data};
  std::span<const Byte> payload{};

  [[nodiscard]] std::string_view text_trimmed_lf() const noexcept;
};

template <class T>
class PktResult {
 public:
  static PktResult success(T v) {
    PktResult r;
    r.val_.emplace(std::move(v));
    return r;
  }
  static PktResult failure(PktLineErrc e) noexcept {
    PktResult r;
    r.err_ = e;
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept { return val_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return val_.has_value(); }
  [[nodiscard]] T& value() & { return *val_; }
  [[nodiscard]] const T& value() const& { return *val_; }
  [[nodiscard]] T&& value() && { return std::move(*val_); }
  [[nodiscard]] PktLineErrc error() const noexcept { return err_; }

 private:
  std::optional<T> val_;
  PktLineErrc err_{PktLineErrc::none};
};

class PktLineReader {
 public:
  PktLineReader(std::span<const Byte> wire,
                std::uint32_t max_pkt_lines,
                std::uint32_t initial_count = 0U) noexcept
      : wire_(wire),
        max_pkt_lines_(max_pkt_lines),
        lines_read_(initial_count) {}

  [[nodiscard]] bool eof() const noexcept { return pos_ >= wire_.size(); }
  [[nodiscard]] std::size_t position() const noexcept { return pos_; }
  [[nodiscard]] std::uint32_t pkt_lines_read() const noexcept { return lines_read_; }
  [[nodiscard]] std::span<const Byte> remaining_bytes() const noexcept {
    return wire_.subspan(pos_);
  }

  [[nodiscard]] PktResult<PktPacket> next() noexcept;

 private:
  std::span<const Byte> wire_{};
  std::size_t pos_{0};
  std::uint32_t max_pkt_lines_{131072U};
  std::uint32_t lines_read_{0U};
};

using WireOutputSink = std::function<bool(std::span<const Byte>)>;

class PktLineWriter {
 public:
  explicit PktLineWriter(WireOutputSink sink) noexcept : sink_(std::move(sink)) {}

  [[nodiscard]] bool write_flush() const;
  [[nodiscard]] bool write_delim() const;
  [[nodiscard]] bool write_response_end() const;
  [[nodiscard]] bool write_data(std::span<const Byte> payload) const;
  [[nodiscard]] bool write_text(std::string_view text) const;
  [[nodiscard]] bool write_err_line(std::string_view message) const;
  [[nodiscard]] bool write_sideband_64k(std::uint8_t channel,
                                        std::span<const Byte> payload) const;

 private:
  WireOutputSink sink_{};
};

struct DemuxedSidebandStream {
  std::vector<std::string> control_lines{};
  Bytes pack_bytes{};
  Bytes progress_bytes{};
  std::string remote_error{};
};

[[nodiscard]] PktResult<DemuxedSidebandStream> demux_upload_pack_response(
    std::span<const Byte> wire, bool is_protocol_v2);

}  // namespace harnessfs::git::fetch
