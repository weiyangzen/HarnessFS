#include <harnessfs/git/fetch/pkt_line.hpp>

#include <algorithm>
#include <array>
#include <cstdio>

namespace harnessfs::git::fetch {
namespace {

[[nodiscard]] constexpr int parse_hex_nibble(Byte b) noexcept {
  if (b >= static_cast<Byte>('0') && b <= static_cast<Byte>('9')) {
    return static_cast<int>(b - static_cast<Byte>('0'));
  }
  if (b >= static_cast<Byte>('a') && b <= static_cast<Byte>('f')) {
    return 10 + static_cast<int>(b - static_cast<Byte>('a'));
  }
  if (b >= static_cast<Byte>('A') && b <= static_cast<Byte>('F')) {
    return 10 + static_cast<int>(b - static_cast<Byte>('A'));
  }
  return -1;
}

inline void format_hex4(std::size_t len, Byte out[4]) noexcept {
  static constexpr char kHex[] = "0123456789abcdef";
  out[0] = static_cast<Byte>(kHex[(len >> 12U) & 0x0FU]);
  out[1] = static_cast<Byte>(kHex[(len >> 8U) & 0x0FU]);
  out[2] = static_cast<Byte>(kHex[(len >> 4U) & 0x0FU]);
  out[3] = static_cast<Byte>(kHex[len & 0x0FU]);
}

}  // namespace

std::string_view PktPacket::text_trimmed_lf() const noexcept {
  std::string_view sv(reinterpret_cast<const char*>(payload.data()),
                      payload.size());
  if (!sv.empty() && sv.back() == '\n') sv.remove_suffix(1U);
  if (!sv.empty() && sv.back() == '\r') sv.remove_suffix(1U);
  return sv;
}

PktResult<PktPacket> PktLineReader::next() noexcept {
  if (pos_ + 4U > wire_.size()) {
    return PktResult<PktPacket>::failure(PktLineErrc::truncated);
  }
  if (lines_read_ >= max_pkt_lines_) {
    return PktResult<PktPacket>::failure(PktLineErrc::pkt_line_count_exceeded);
  }

  const int n0 = parse_hex_nibble(wire_[pos_]);
  const int n1 = parse_hex_nibble(wire_[pos_ + 1U]);
  const int n2 = parse_hex_nibble(wire_[pos_ + 2U]);
  const int n3 = parse_hex_nibble(wire_[pos_ + 3U]);
  if (n0 < 0 || n1 < 0 || n2 < 0 || n3 < 0) {
    return PktResult<PktPacket>::failure(PktLineErrc::invalid_hex_length);
  }

  const std::size_t pkt_len = static_cast<std::size_t>(
      (n0 << 12) | (n1 << 8) | (n2 << 4) | n3);

  if (pkt_len == 0U) {
    pos_ += 4U;
    ++lines_read_;
    return PktResult<PktPacket>::success({PktKind::flush, {}});
  }
  if (pkt_len == 1U) {
    pos_ += 4U;
    ++lines_read_;
    return PktResult<PktPacket>::success({PktKind::delim, {}});
  }
  if (pkt_len == 2U) {
    pos_ += 4U;
    ++lines_read_;
    return PktResult<PktPacket>::success({PktKind::response_end, {}});
  }
  if (pkt_len == 3U) {
    return PktResult<PktPacket>::failure(PktLineErrc::invalid_reserved_length);
  }
  if (pkt_len > kMaxGitPktLineTotalBytes) {
    return PktResult<PktPacket>::failure(PktLineErrc::oversized_packet);
  }
  if (pos_ + pkt_len > wire_.size()) {
    return PktResult<PktPacket>::failure(PktLineErrc::truncated);
  }

  const std::span<const Byte> data = wire_.subspan(pos_ + 4U, pkt_len - 4U);
  pos_ += pkt_len;
  ++lines_read_;
  return PktResult<PktPacket>::success({PktKind::data, data});
}

bool PktLineWriter::write_flush() const {
  static constexpr std::array<Byte, 4> kFlush{'0', '0', '0', '0'};
  return static_cast<bool>(sink_) && sink_(kFlush);
}

bool PktLineWriter::write_delim() const {
  static constexpr std::array<Byte, 4> kDelim{'0', '0', '0', '1'};
  return static_cast<bool>(sink_) && sink_(kDelim);
}

bool PktLineWriter::write_response_end() const {
  static constexpr std::array<Byte, 4> kEnd{'0', '0', '0', '2'};
  return static_cast<bool>(sink_) && sink_(kEnd);
}

bool PktLineWriter::write_data(std::span<const Byte> payload) const {
  if (!sink_ || payload.size() > kMaxGitPktLineDataBytes) {
    return false;
  }
  Bytes framed(4U + payload.size());
  format_hex4(framed.size(), framed.data());
  std::copy(payload.begin(), payload.end(), framed.begin() + 4);
  return sink_(framed);
}

bool PktLineWriter::write_text(std::string_view text) const {
  return write_data(std::span<const Byte>(
      reinterpret_cast<const Byte*>(text.data()), text.size()));
}

bool PktLineWriter::write_err_line(std::string_view message) const {
  std::string line = "ERR ";
  line.append(message);
  if (line.back() != '\n') line.push_back('\n');
  return write_text(line);
}

bool PktLineWriter::write_sideband_64k(std::uint8_t channel,
                                       std::span<const Byte> payload) const {
  if (!sink_ || channel < 1U || channel > 3U) return false;
  if (payload.empty()) return true;

  Bytes framed;
  std::size_t off = 0U;
  while (off < payload.size()) {
    const std::size_t take =
        std::min<std::size_t>(kMaxSideband64kChunkBytes, payload.size() - off);
    framed.resize(5U + take);
    format_hex4(framed.size(), framed.data());
    framed[4] = channel;
    std::copy_n(payload.data() + off, take, framed.data() + 5U);
    if (!sink_(framed)) return false;
    off += take;
  }
  return true;
}

PktResult<DemuxedSidebandStream> demux_upload_pack_response(
    std::span<const Byte> wire, bool is_protocol_v2) {
  PktLineReader reader(wire, 10'000'000U);
  DemuxedSidebandStream out;
  bool in_packfile_section = false;

  while (!reader.eof()) {
    auto pkt_res = reader.next();
    if (!pkt_res) return PktResult<DemuxedSidebandStream>::failure(pkt_res.error());
    const auto& pkt = pkt_res.value();

    if (pkt.kind == PktKind::flush || pkt.kind == PktKind::response_end) {
      in_packfile_section = false;
      continue;
    }
    if (pkt.kind == PktKind::delim) {
      in_packfile_section = false;
      continue;
    }

    const std::string_view line = pkt.text_trimmed_lf();
    if (line.starts_with("ERR ")) {
      out.remote_error = std::string(line.substr(4U));
      return PktResult<DemuxedSidebandStream>::failure(
          PktLineErrc::remote_error_packet);
    }

    if (is_protocol_v2 && !in_packfile_section) {
      out.control_lines.emplace_back(line);
      if (line == "packfile") in_packfile_section = true;
      continue;
    }

    if (!is_protocol_v2 && !in_packfile_section) {
      if (line == "NAK" || line.starts_with("ACK ") ||
          line.starts_with("shallow ") || line.starts_with("unshallow ")) {
        out.control_lines.emplace_back(line);
        continue;
      }
      in_packfile_section = true;
    }

    if (pkt.payload.empty()) {
      return PktResult<DemuxedSidebandStream>::failure(
          PktLineErrc::invalid_sideband_channel);
    }
    const Byte band = pkt.payload[0];
    const auto body = pkt.payload.subspan(1U);
    if (band == 1U) {
      out.pack_bytes.insert(out.pack_bytes.end(), body.begin(), body.end());
    } else if (band == 2U) {
      out.progress_bytes.insert(out.progress_bytes.end(), body.begin(),
                                body.end());
    } else if (band == 3U) {
      out.remote_error.assign(reinterpret_cast<const char*>(body.data()),
                              body.size());
      return PktResult<DemuxedSidebandStream>::failure(
          PktLineErrc::remote_error_packet);
    } else {
      return PktResult<DemuxedSidebandStream>::failure(
          PktLineErrc::invalid_sideband_channel);
    }
  }

  return PktResult<DemuxedSidebandStream>::success(std::move(out));
}

}  // namespace harnessfs::git::fetch
