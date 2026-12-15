#include "tests/harness/history_recorder.hpp"

#include <sstream>

namespace harnessfs::harness {

namespace {

std::string json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 2);
  out.push_back('"');
  for (unsigned char c : sv) {
    if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else if (c < 0x20) {
      static constexpr char kHex[] = "0123456789abcdef";
      out += "\\u00";
      out.push_back(kHex[(c >> 4U) & 0x0fU]);
      out.push_back(kHex[c & 0x0fU]);
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  out.push_back('"');
  return out;
}

}  // namespace

std::string digest_to_hex(std::span<const std::uint8_t, 32> digest) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (std::uint8_t b : digest) {
    out.push_back(kHex[(b >> 4U) & 0x0fU]);
    out.push_back(kHex[b & 0x0fU]);
  }
  return out;
}

std::string compute_receipt_digest_hex(const format::DurableReceiptV2& receipt) {
  const auto res = format::receipt_v2_signing_digest(receipt);
  if (!res) return digest_to_hex(platform::crypto::blake3_256(std::string_view("hfsr-invalid-receipt")));
  return digest_to_hex(res.value());
}

platform::wal::Status write_text_atomic(const std::filesystem::path& path, std::string_view content, std::string_view temp_tag) {
  const std::filesystem::path dir = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
  auto dir_fd = platform::wal::open_directory_nofollow(dir, true);
  if (!dir_fd) return platform::wal::Status::failure(dir_fd.error().code, dir_fd.error().sys_errno);
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte*>(content.data()), content.size());
  return platform::wal::write_atomic_file(dir_fd.value().get(), path.filename().string(), bytes, temp_tag);
}

void ClientHistoryRecorder::append_line_locked(std::string_view body) {
  std::ostringstream oss;
  oss << "{\"schema\":\"harnessfs.client_history.v1\",\"seq\":" << next_seq_++ << ',' << body << '}';
  lines_.push_back(std::move(oss).str());
}

void ClientHistoryRecorder::record_invoke(std::uint64_t op_id, std::uint64_t client, std::uint64_t req_seq,
                                          std::string_view op, std::string_view key, std::string_view value,
                                          std::string_view expected, std::uint64_t epoch, std::uint64_t term,
                                          std::uint32_t node, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"invoke\",\"op_id\":" << op_id << ",\"client\":" << client << ",\"req_seq\":" << req_seq
      << ",\"op\":" << json_escape(op) << ",\"key\":" << json_escape(key) << ",\"value\":" << json_escape(value)
      << ",\"expected\":" << json_escape(expected) << ",\"epoch\":" << epoch << ",\"term\":" << term
      << ",\"node\":" << node << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

void ClientHistoryRecorder::record_return(std::uint64_t op_id, std::uint64_t client, std::uint64_t req_seq,
                                          std::string_view status, std::string_view value, std::uint64_t epoch,
                                          std::uint64_t term, std::uint64_t wal_lsn, std::string_view receipt_digest_hex,
                                          std::uint64_t generation, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"return\",\"op_id\":" << op_id << ",\"client\":" << client << ",\"req_seq\":" << req_seq
      << ",\"status\":" << json_escape(status) << ",\"value\":" << json_escape(value) << ",\"epoch\":" << epoch
      << ",\"term\":" << term << ",\"wal_lsn\":" << wal_lsn << ",\"receipt_digest\":" << json_escape(receipt_digest_hex)
      << ",\"generation\":" << generation << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

void ClientHistoryRecorder::record_epoch_fence(std::uint64_t epoch, std::uint64_t term, std::uint32_t leader,
                                               std::uint64_t quorum_mask, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"epoch_fence\",\"epoch\":" << epoch << ",\"term\":" << term << ",\"leader\":" << leader
      << ",\"quorum_mask\":" << quorum_mask << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

void ClientHistoryRecorder::record_fault(std::string_view fault, std::string_view target, std::uint64_t reachable_mask,
                                         std::uint64_t epoch, std::uint64_t term, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"fault\",\"fault\":" << json_escape(fault) << ",\"target\":" << json_escape(target)
      << ",\"reachable_mask\":" << reachable_mask << ",\"epoch\":" << epoch << ",\"term\":" << term << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

void ClientHistoryRecorder::record_crash(std::uint32_t node, std::uint64_t epoch, std::uint64_t term,
                                         std::uint64_t wal_lsn, bool clean, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"crash\",\"node\":" << node << ",\"epoch\":" << epoch << ",\"term\":" << term
      << ",\"wal_lsn\":" << wal_lsn << ",\"clean\":" << (clean ? "true" : "false") << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

void ClientHistoryRecorder::record_recover(std::uint32_t node, std::uint64_t epoch, std::uint64_t term,
                                           std::uint64_t wal_lsn, bool clean, std::uint64_t tick) {
  std::ostringstream oss;
  oss << "\"kind\":\"recover\",\"node\":" << node << ",\"epoch\":" << epoch << ",\"term\":" << term
      << ",\"wal_lsn\":" << wal_lsn << ",\"clean\":" << (clean ? "true" : "false") << ",\"tick\":" << tick;
  std::lock_guard<std::mutex> lock(mu_);
  append_line_locked(oss.str());
}

std::string ClientHistoryRecorder::snapshot_ndjson() const {
  std::lock_guard<std::mutex> lock(mu_);
  std::string out;
  for (const auto& line : lines_) { out += line; out.push_back('\n'); }
  return out;
}

platform::wal::Status ClientHistoryRecorder::flush_to_file(const std::filesystem::path& path) const {
  return write_text_atomic(path, snapshot_ndjson(), "hist");
}

void FailoverHistoryRecorder::set_meta(std::string_view key, std::string_view value) {
  std::lock_guard<std::mutex> lock(mu_);
  meta_lines_.push_back("meta " + std::string(key) + "=" + std::string(value));
}
void FailoverHistoryRecorder::set_meta(std::string_view key, std::uint64_t value) { set_meta(key, std::to_string(value)); }
void FailoverHistoryRecorder::set_meta_bool(std::string_view key, bool value) { set_meta(key, value ? "true" : "false"); }
void FailoverHistoryRecorder::add_event(std::string_view line) {
  std::lock_guard<std::mutex> lock(mu_);
  record_lines_.push_back("event " + std::string(line));
}

void FailoverHistoryRecorder::add_attempt(std::string_view id, std::uint64_t client, std::uint64_t sequence,
                                          std::uint64_t value, std::uint64_t invoke, std::uint64_t finish,
                                          std::string_view outcome, std::string_view side, std::uint64_t credential_term,
                                          std::string_view callback, std::uint64_t from_gen, std::uint64_t to_gen) {
  std::ostringstream oss;
  oss << "attempt id=" << id << " client=" << client << " sequence=" << sequence << " value=" << value
      << " invoke=" << invoke << " finish=" << finish << " outcome=" << outcome << " side=" << side
      << " credential-term=" << credential_term << " callback=" << callback << " from=" << from_gen << " to=" << to_gen;
  std::lock_guard<std::mutex> lock(mu_);
  record_lines_.push_back(std::move(oss).str());
}

void FailoverHistoryRecorder::add_cache(std::uint64_t client, std::uint64_t at, std::string_view kind,
                                        std::string_view side, std::uint64_t credential_term, std::string_view callback,
                                        std::string_view outcome, std::uint64_t generation) {
  std::ostringstream oss;
  oss << "cache client=" << client << " at=" << at << " kind=" << kind << " side=" << side
      << " credential-term=" << credential_term << " callback=" << callback << " outcome=" << outcome
      << " generation=" << generation;
  std::lock_guard<std::mutex> lock(mu_);
  record_lines_.push_back(std::move(oss).str());
}

std::string FailoverHistoryRecorder::render() const {
  std::lock_guard<std::mutex> lock(mu_);
  std::string out = "HFS_FAILOVER_HISTORY_V1\n";
  for (const auto& line : meta_lines_) { out += line; out.push_back('\n'); }
  for (const auto& line : record_lines_) { out += line; out.push_back('\n'); }
  return out;
}

platform::wal::Status FailoverHistoryRecorder::flush_to_file(const std::filesystem::path& path) const {
  return write_text_atomic(path, render(), "fhv1");
}

}  // namespace harnessfs::harness
