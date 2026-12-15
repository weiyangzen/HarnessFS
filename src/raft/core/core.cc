#include "harnessfs/raft/core/core.hpp"

#include "harnessfs/platform/wal/superblock.hpp"
#include "harnessfs/platform/wal/wal_log.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <span>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace harnessfs::raft::core {
namespace {

enum class RecordType : std::uint32_t {
  identity = 1,
  hard_state = 2,
  append = 3,
  truncate = 4,
  commit = 5,
};

Errc map_wal_errc(platform::wal::WalErrc errc) noexcept {
  switch (errc) {
    case platform::wal::WalErrc::corrupt_wal:
    case platform::wal::WalErrc::corrupt_superblock:
    case platform::wal::WalErrc::corrupt_checkpoint:
    case platform::wal::WalErrc::stale_generation:
    case platform::wal::WalErrc::unexpected_eof:
      return Errc::corrupt_journal;
    case platform::wal::WalErrc::record_too_large:
      return Errc::size_limit;
    case platform::wal::WalErrc::invalid_argument:
      return Errc::invalid_argument;
    default:
      return Errc::io_error;
  }
}

Status from_wal_err(const platform::wal::WalError& err) {
  return Status::failure(map_wal_errc(err.code), err.message);
}

Status from_wal_status(const platform::wal::Status& st) {
  return st ? Status::success() : from_wal_err(st.error());
}

void put_u16(Bytes& bytes, std::uint16_t value) {
  bytes.push_back(static_cast<std::uint8_t>(value));
  bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
}

void put_u32(Bytes& bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u64(Bytes& bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

bool get_u16(std::span<const std::uint8_t> bytes, std::size_t& offset,
             std::uint16_t& value) {
  if (offset > bytes.size() || bytes.size() - offset < 2) {
    return false;
  }
  value = static_cast<std::uint16_t>(bytes[offset]) |
          static_cast<std::uint16_t>(bytes[offset + 1]) << 8U;
  offset += 2;
  return true;
}

bool get_u32(std::span<const std::uint8_t> bytes, std::size_t& offset,
             std::uint32_t& value) {
  if (offset > bytes.size() || bytes.size() - offset < 4) {
    return false;
  }
  value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(bytes[offset++]) << shift;
  }
  return true;
}

bool get_u64(std::span<const std::uint8_t> bytes, std::size_t& offset,
             std::uint64_t& value) {
  if (offset > bytes.size() || bytes.size() - offset < 8) {
    return false;
  }
  value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(bytes[offset++]) << shift;
  }
  return true;
}

Status malformed_record(std::uint64_t sequence, std::string_view detail) {
  return Status::failure(
      Errc::corrupt_journal,
      "Raft journal record " + std::to_string(sequence) + ": " +
          std::string(detail));
}

bool validate_identity(const JournalIdentity& id) {
  if (id.self_id == 0) {
    return false;
  }
  if (id.voters.empty()) {
    return id.peer_id != 0 && id.self_id != id.peer_id &&
           id.quorum_size == 2 && !id.edition_five_voter_admitted;
  }
  const std::size_t n = id.voters.size();
  if (n != 2 && n != 3 && n != 5) {
    return false;
  }
  if (n == 5 && !id.edition_five_voter_admitted) {
    return false;
  }
  if (id.quorum_size != static_cast<std::uint16_t>(n / 2U + 1U)) {
    return false;
  }
  std::vector<NodeId> sorted = id.voters;
  std::sort(sorted.begin(), sorted.end());
  if (sorted.front() == 0 ||
      std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) {
    return false;
  }
  return std::binary_search(sorted.begin(), sorted.end(), id.self_id);
}

Bytes encode_identity_payload(const JournalIdentity& id) {
  Bytes payload;
  if (id.voters.empty() && id.quorum_size == 2 &&
      !id.edition_five_voter_admitted) {
    put_u64(payload, id.self_id);
    put_u64(payload, id.peer_id);
    return payload;
  }
  put_u64(payload, id.self_id);
  put_u64(payload, id.peer_id);
  put_u16(payload, id.quorum_size);
  put_u16(payload, id.edition_five_voter_admitted ? 1 : 0);
  put_u32(payload, static_cast<std::uint32_t>(id.voters.size()));
  for (NodeId v : id.voters) {
    put_u64(payload, v);
  }
  return payload;
}

bool decode_identity_payload(std::span<const std::uint8_t> payload,
                             JournalIdentity& out) {
  std::size_t offset = 0;
  if (payload.size() == 16) {
    if (!get_u64(payload, offset, out.self_id) ||
        !get_u64(payload, offset, out.peer_id) || offset != payload.size()) {
      return false;
    }
    out.voters.clear();
    out.quorum_size = 2;
    out.edition_five_voter_admitted = false;
    return validate_identity(out);
  }
  std::uint16_t flags = 0;
  std::uint32_t count = 0;
  if (!get_u64(payload, offset, out.self_id) ||
      !get_u64(payload, offset, out.peer_id) ||
      !get_u16(payload, offset, out.quorum_size) ||
      !get_u16(payload, offset, flags) || !get_u32(payload, offset, count) ||
      count > 5 || payload.size() - offset != static_cast<std::size_t>(count) * 8) {
    return false;
  }
  out.edition_five_voter_admitted = (flags & 1U) != 0;
  out.voters.resize(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    if (!get_u64(payload, offset, out.voters[i])) {
      return false;
    }
  }
  return offset == payload.size() && validate_identity(out);
}

Bytes encode_append_payload(const std::vector<LogEntry>& entries) {
  std::size_t encoded_size = 4;
  for (const auto& entry : entries) {
    encoded_size += 20 + entry.command.size();
  }
  Bytes payload;
  payload.reserve(encoded_size);
  put_u32(payload, static_cast<std::uint32_t>(entries.size()));
  for (const auto& entry : entries) {
    put_u64(payload, entry.index);
    put_u64(payload, entry.term);
    put_u32(payload, static_cast<std::uint32_t>(entry.command.size()));
    payload.insert(payload.end(), entry.command.begin(), entry.command.end());
  }
  return payload;
}

}  // namespace

struct DurableLog::Impl {
  std::filesystem::path path;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::unique_ptr<platform::wal::DualSlotSuperblock> superblock;
  HardState hard_state;
  std::optional<JournalIdentity> identity;
  std::vector<LogEntry> entries;
  LogIndex base_index{};
  Term base_term{};
  LogIndex commit_index{};
  std::uint64_t applied_records{};

  Status write_record(RecordType type, const Bytes& payload) {
    if (payload.size() > DurableLog::kMaximumRecordBytes) {
      return Status::failure(Errc::size_limit, "Raft journal record is too large");
    }
    const auto span = std::as_bytes(std::span<const std::uint8_t>(payload));
    auto res = wal->append(static_cast<std::uint32_t>(type), span);
    if (!res) {
      return Status::failure(map_wal_errc(res.error().code),
                             res.error().message);
    }
    ++applied_records;
    return Status::success();
  }

  Status commit_superblock_snapshot(LogIndex new_base_index, Term new_base_term,
                                    LogIndex new_commit_index,
                                    const HardState& new_hard_state,
                                    const std::optional<JournalIdentity>& new_id) {
    Bytes sb_payload;
    put_u32(sb_payload, 1);  // schema version
    put_u64(sb_payload, new_base_index);
    put_u64(sb_payload, new_base_term);
    put_u64(sb_payload, new_commit_index);
    put_u64(sb_payload, new_hard_state.current_term);
    put_u64(sb_payload, new_hard_state.voted_for.value_or(0));
    if (new_id) {
      Bytes id_bytes = encode_identity_payload(*new_id);
      put_u32(sb_payload, static_cast<std::uint32_t>(id_bytes.size()));
      sb_payload.insert(sb_payload.end(), id_bytes.begin(), id_bytes.end());
    } else {
      put_u32(sb_payload, 0);
    }
    const std::uint64_t next_gen = superblock->current_generation() + 1;
    const auto span = std::as_bytes(std::span<const std::uint8_t>(sb_payload));
    auto res = superblock->commit(next_gen, span);
    if (!res) {
      return Status::failure(map_wal_errc(res.error().code),
                             res.error().message);
    }
    return Status::success();
  }

  static platform::wal::WalOptions make_wal_opts(const std::string& wal_name, const std::string& lock_name,
      std::uint64_t init_base = 0, std::uint64_t init_gen = 1, bool sweep = true) {
    platform::wal::WalOptions opts;
    opts.wal_filename = wal_name; opts.lock_filename = lock_name;
    opts.lock_mode = platform::wal::LockMode::exclusive_nonblocking;
    opts.sync_mode = platform::wal::SyncMode::standard;
    opts.recovery_policy = platform::wal::RecoveryPolicy::salvage_corrupt_tail;
    opts.max_record_bytes = static_cast<std::uint32_t>(kMaximumRecordBytes);
    opts.initial_base_lsn = init_base; opts.initial_generation = init_gen; opts.sweep_orphans_on_open = sweep;
    return opts;
  }

  static Result<std::uint64_t> read_sb_base_index(platform::wal::DualSlotSuperblock& sb) {
    auto loaded = sb.load();
    if (!loaded) return Result<std::uint64_t>::failure(map_wal_errc(loaded.error().code), loaded.error().message);
    if (!loaded.value()) return Result<std::uint64_t>::success(0);
    const auto& raw = loaded.value()->payload;
    if (raw.size() < 12) return Result<std::uint64_t>::failure(Errc::corrupt_journal, "corrupt Raft journal superblock");
    std::vector<std::uint8_t> bytes(12);
    for (std::size_t i = 0; i < 12; ++i) bytes[i] = std::to_integer<std::uint8_t>(raw[i]);
    std::size_t off = 0; std::uint32_t ver = 0; std::uint64_t b_idx = 0;
    if (!get_u32(bytes, off, ver) || ver != 1 || !get_u64(bytes, off, b_idx))
      return Result<std::uint64_t>::failure(Errc::corrupt_journal, "corrupt Raft journal superblock");
    return Result<std::uint64_t>::success(b_idx);
  }

  Status swap_compacted_wal(LogIndex new_base_index, Term new_base_term, LogIndex new_commit_index,
      const HardState& new_hs, const std::optional<JournalIdentity>& new_id, std::vector<LogEntry> suffix) {
    const auto wal_dir = path.has_parent_path() ? path.parent_path() : std::filesystem::path{"."};
    const std::string fname = path.filename().string(), stage_name = fname + ".staging", stage_lock = stage_name + ".lock";
    auto dir_res = platform::wal::open_directory_nofollow(wal_dir, false);
    if (!dir_res) return from_wal_err(dir_res.error());
    const int dfd = dir_res.value().get();
    (void)::unlinkat(dfd, stage_name.c_str(), 0); (void)::unlinkat(dfd, stage_lock.c_str(), 0);
    auto stage_res = platform::wal::WalLog::open(wal_dir, make_wal_opts(stage_name, stage_lock, new_base_index, wal->wal_generation() + 1, false));
    if (!stage_res) return from_wal_err(stage_res.error());
    auto stage_wal = std::move(stage_res.value());
    std::vector<Bytes> encoded_chunks;
    for (std::size_t pos = 0; pos < suffix.size();) {
      std::vector<LogEntry> chunk; std::size_t chunk_bytes = 4;
      while (pos < suffix.size() && chunk_bytes + 20 + suffix[pos].command.size() <= kMaximumRecordBytes) {
        chunk_bytes += 20 + suffix[pos].command.size(); chunk.push_back(suffix[pos++]);
      }
      encoded_chunks.push_back(encode_append_payload(chunk));
    }
    std::vector<platform::wal::WalWriteRequest> reqs;
    for (const auto& payload : encoded_chunks)
      reqs.push_back({static_cast<std::uint32_t>(RecordType::append), std::as_bytes(std::span<const std::uint8_t>(payload))});
    auto cleanup_stage = [&]() {
      if (stage_wal) { (void)stage_wal->close(); stage_wal.reset(); }
      (void)::unlinkat(dfd, stage_name.c_str(), 0); (void)::unlinkat(dfd, stage_lock.c_str(), 0);
    };
    if (!reqs.empty()) {
      if (auto app = stage_wal->append_batch(reqs); !app) { cleanup_stage(); return from_wal_err(app.error()); }
    }
    if (auto cl = stage_wal->close(); !cl) { stage_wal.reset(); cleanup_stage(); return from_wal_status(cl); }
    stage_wal.reset();
    if (auto sb_st = commit_superblock_snapshot(new_base_index, new_base_term, new_commit_index, new_hs, new_id); !sb_st) {
      cleanup_stage(); return sb_st;
    }
    if (::renameat(dfd, stage_name.c_str(), dfd, fname.c_str()) != 0) return Status::failure(Errc::io_error, std::strerror(errno));
    (void)::unlinkat(dfd, stage_lock.c_str(), 0);
    if (auto sd = platform::wal::sync_dir(dfd); !sd) return from_wal_status(sd);
    (void)wal->close(); wal.reset();
    auto reopened = platform::wal::WalLog::open(wal_dir, make_wal_opts(fname, fname + ".lock"));
    if (!reopened) return from_wal_err(reopened.error());
    wal = std::move(reopened.value());
    base_index = new_base_index; base_term = new_base_term; commit_index = new_commit_index; identity = new_id; entries = std::move(suffix);
    return Status::success();
  }

  Status load_superblock_snapshot() {
    auto loaded = superblock->load();
    if (!loaded) {
      return Status::failure(map_wal_errc(loaded.error().code),
                             loaded.error().message);
    }
    if (!loaded.value()) {
      return Status::failure(Errc::corrupt_journal,
                             "compacted Raft WAL is missing superblock anchor");
    }
    const auto& raw = loaded.value()->payload;
    std::vector<std::uint8_t> bytes(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
      bytes[i] = std::to_integer<std::uint8_t>(raw[i]);
    }
    std::size_t offset = 0;
    std::uint32_t ver = 0;
    std::uint64_t b_idx = 0;
    std::uint64_t b_term = 0;
    std::uint64_t c_idx = 0;
    std::uint64_t term = 0;
    std::uint64_t vote = 0;
    std::uint32_t id_len = 0;
    if (!get_u32(bytes, offset, ver) || ver != 1 ||
        !get_u64(bytes, offset, b_idx) || !get_u64(bytes, offset, b_term) ||
        !get_u64(bytes, offset, c_idx) || !get_u64(bytes, offset, term) ||
        !get_u64(bytes, offset, vote) || !get_u32(bytes, offset, id_len) ||
        bytes.size() - offset != id_len || c_idx < b_idx) {
      return Status::failure(Errc::corrupt_journal,
                             "corrupt Raft journal superblock");
    }
    if (id_len > 0) {
      JournalIdentity decoded;
      if (!decode_identity_payload(
              std::span<const std::uint8_t>(bytes.data() + offset, id_len),
              decoded)) {
        return Status::failure(Errc::corrupt_journal,
                               "corrupt identity in Raft superblock");
      }
      identity = std::move(decoded);
    }
    base_index = b_idx;
    base_term = b_term;
    commit_index = c_idx;
    hard_state.current_term = term;
    hard_state.voted_for =
        vote == 0 ? std::nullopt : std::optional<NodeId>{vote};
    return Status::success();
  }

  Status apply_record(RecordType type, std::span<const std::uint8_t> payload,
                      std::uint64_t sequence) {
    std::size_t offset = 0;
    if (type == RecordType::identity) {
      JournalIdentity decoded;
      if (sequence != 1 || identity ||
          !decode_identity_payload(payload, decoded)) {
        return malformed_record(sequence, "invalid journal identity");
      }
      identity = std::move(decoded);
      ++applied_records;
      return Status::success();
    }
    if (type == RecordType::hard_state) {
      std::uint64_t term = 0;
      std::uint64_t vote = 0;
      if (!get_u64(payload, offset, term) || !get_u64(payload, offset, vote) ||
          offset != payload.size() || term < hard_state.current_term ||
          (term == hard_state.current_term && hard_state.voted_for &&
           (!vote || *hard_state.voted_for != vote))) {
        return malformed_record(sequence, "invalid hard state");
      }
      hard_state.current_term = term;
      hard_state.voted_for = vote == 0 ? std::nullopt
                                       : std::optional<NodeId>{vote};
      ++applied_records;
      return Status::success();
    }
    if (type == RecordType::append) {
      std::uint32_t count = 0;
      if (!get_u32(payload, offset, count) || count == 0 ||
          count > (payload.size() - offset) / 20) {
        return malformed_record(sequence, "empty append");
      }
      std::vector<LogEntry> decoded;
      decoded.reserve(count);
      for (std::uint32_t i = 0; i != count; ++i) {
        LogEntry entry;
        std::uint32_t size = 0;
        if (!get_u64(payload, offset, entry.index) ||
            !get_u64(payload, offset, entry.term) ||
            !get_u32(payload, offset, size) ||
            size > DurableLog::kMaximumCommandBytes || offset > payload.size() ||
            payload.size() - offset < size) {
          return malformed_record(sequence, "invalid append payload");
        }
        entry.command.assign(payload.begin() + static_cast<std::ptrdiff_t>(offset),
                             payload.begin() +
                                 static_cast<std::ptrdiff_t>(offset + size));
        offset += size;
        const LogIndex expected = base_index + entries.size() + decoded.size() + 1;
        if (entry.index != expected || entry.term == 0 ||
            entry.term > hard_state.current_term) {
          return malformed_record(sequence, "non-contiguous append");
        }
        decoded.push_back(std::move(entry));
      }
      if (offset != payload.size()) {
        return malformed_record(sequence, "trailing append bytes");
      }
      entries.insert(entries.end(), std::make_move_iterator(decoded.begin()),
                     std::make_move_iterator(decoded.end()));
      ++applied_records;
      return Status::success();
    }
    std::uint64_t index = 0;
    if (!get_u64(payload, offset, index) || offset != payload.size()) {
      return malformed_record(sequence, "invalid index payload");
    }
    if (type == RecordType::truncate) {
      if (index <= commit_index || index <= base_index ||
          index > base_index + entries.size() + 1) {
        return malformed_record(sequence, "unsafe truncation");
      }
      entries.resize(static_cast<std::size_t>(index - 1 - base_index));
      ++applied_records;
      return Status::success();
    }
    if (type == RecordType::commit) {
      if (index < commit_index || index > base_index + entries.size()) {
        return malformed_record(sequence, "invalid commit index");
      }
      commit_index = index;
      ++applied_records;
      return Status::success();
    }
    return malformed_record(sequence, "unknown type");
  }
};

DurableLog::DurableLog(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DurableLog::~DurableLog() = default;

Result<std::unique_ptr<DurableLog>> DurableLog::open(
    const std::filesystem::path& path) {
  if (path.empty() || path.filename().empty()) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        Errc::invalid_argument, "journal path must name a file");
  }
  std::error_code error;
  if (path.has_parent_path() && !std::filesystem::exists(path.parent_path(), error)) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        Errc::io_error, "journal parent directory does not exist");
  }
  const auto wal_dir =
      path.has_parent_path() ? path.parent_path() : std::filesystem::path{"."};
  const std::string fname = path.filename().string();

  platform::wal::SuperblockOptions sb_opts;
  sb_opts.slot_a_filename = fname + ".sb.a";
  sb_opts.slot_b_filename = fname + ".sb.b";
  sb_opts.lock_filename = fname + ".sb.lock";
  sb_opts.acquire_lock = false;
  sb_opts.sweep_orphans_on_open = false;

  auto sb_res = platform::wal::DualSlotSuperblock::open(wal_dir, std::move(sb_opts));
  if (!sb_res) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        map_wal_errc(sb_res.error().code), sb_res.error().message);
  }

  {
    auto dir_res = platform::wal::open_directory_nofollow(wal_dir, false);
    if (!dir_res) {
      return Result<std::unique_ptr<DurableLog>>::failure(
          map_wal_errc(dir_res.error().code), dir_res.error().message);
    }
    const int dfd = dir_res.value().get();
    const std::string stage_name = fname + ".staging";
    const std::string stage_lock = stage_name + ".lock";
    struct stat st{};
    if (::fstatat(dfd, stage_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
      auto lk = platform::wal::FileLock::acquire(
          dfd, fname + ".lock", platform::wal::LockMode::exclusive_nonblocking);
      if (!lk) {
        return Result<std::unique_ptr<DurableLog>>::failure(
            map_wal_errc(lk.error().code), lk.error().message);
      }
      auto sb_base = Impl::read_sb_base_index(*sb_res.value());
      if (!sb_base) {
        return Result<std::unique_ptr<DurableLog>>::failure(
            sb_base.status.code, sb_base.status.message);
      }
      auto st_wal = platform::wal::WalLog::open(
          wal_dir, Impl::make_wal_opts(stage_name, stage_lock, 0, 1, false));
      const std::uint64_t stage_base =
          st_wal ? st_wal.value()->recovery_info().base_lsn : 0;
      if (st_wal) {
        (void)st_wal.value()->close();
        st_wal.value().reset();
      }
      if (sb_base.value > 0 && stage_base == sb_base.value) {
        if (::renameat(dfd, stage_name.c_str(), dfd, fname.c_str()) != 0) {
          return Result<std::unique_ptr<DurableLog>>::failure(
              Errc::io_error, std::strerror(errno));
        }
      } else {
        (void)::unlinkat(dfd, stage_name.c_str(), 0);
      }
      (void)::unlinkat(dfd, stage_lock.c_str(), 0);
      auto sd = platform::wal::sync_dir(dfd);
      if (!sd) {
        return Result<std::unique_ptr<DurableLog>>::failure(
            map_wal_errc(sd.error().code), sd.error().message);
      }
    }
  }

  auto wal_res = platform::wal::WalLog::open(
      wal_dir, Impl::make_wal_opts(fname, fname + ".lock"));
  if (!wal_res) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        map_wal_errc(wal_res.error().code), wal_res.error().message);
  }

  auto impl = std::make_unique<Impl>();
  impl->path = path;
  impl->wal = std::move(wal_res.value());
  impl->superblock = std::move(sb_res.value());

  if (impl->wal->recovery_info().base_lsn > 0) {
    auto sb_status = impl->load_superblock_snapshot();
    if (!sb_status) {
      return Result<std::unique_ptr<DurableLog>>::failure(sb_status.code,
                                                          sb_status.message);
    }
    if (impl->base_index != impl->wal->recovery_info().base_lsn) {
      return Result<std::unique_ptr<DurableLog>>::failure(
          Errc::corrupt_journal,
          "Raft superblock base index mismatches compacted WAL base LSN");
    }
  }

  Status replay_status = Status::success();
  auto wal_replay = impl->wal->replay(
      [&](const platform::wal::WalRecordView& rec) -> platform::wal::Status {
        std::vector<std::uint8_t> payload(rec.payload.size());
        for (std::size_t i = 0; i < rec.payload.size(); ++i) {
          payload[i] = std::to_integer<std::uint8_t>(rec.payload[i]);
        }
        replay_status = impl->apply_record(
            static_cast<RecordType>(rec.record_type), payload, rec.lsn);
        if (!replay_status) {
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal, 0, replay_status.message);
        }
        return platform::wal::Status::success();
      });
  if (!replay_status) {
    return Result<std::unique_ptr<DurableLog>>::failure(replay_status.code,
                                                        replay_status.message);
  }
  if (!wal_replay) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        map_wal_errc(wal_replay.error().code), wal_replay.error().message);
  }
  return Result<std::unique_ptr<DurableLog>>::success(
      std::unique_ptr<DurableLog>(new DurableLog(std::move(impl))));
}

const HardState& DurableLog::hard_state() const noexcept {
  return impl_->hard_state;
}

std::optional<JournalIdentity> DurableLog::identity() const noexcept {
  return impl_->identity;
}

const std::vector<LogEntry>& DurableLog::entries() const noexcept {
  return impl_->entries;
}

LogIndex DurableLog::base_index() const noexcept { return impl_->base_index; }
Term DurableLog::base_term() const noexcept { return impl_->base_term; }
LogIndex DurableLog::commit_index() const noexcept { return impl_->commit_index; }

LogIndex DurableLog::last_index() const noexcept {
  return impl_->base_index + impl_->entries.size();
}

Term DurableLog::last_term() const noexcept {
  return impl_->entries.empty() ? impl_->base_term : impl_->entries.back().term;
}

std::optional<Term> DurableLog::term_at(LogIndex index) const noexcept {
  if (index == 0) {
    return Term{0};
  }
  if (index < impl_->base_index ||
      index > impl_->base_index + impl_->entries.size()) {
    return std::nullopt;
  }
  if (index == impl_->base_index) {
    return impl_->base_term;
  }
  return impl_->entries[static_cast<std::size_t>(index - 1 - impl_->base_index)]
      .term;
}

std::optional<LogEntry> DurableLog::entry_at(LogIndex index) const noexcept {
  if (index <= impl_->base_index ||
      index > impl_->base_index + impl_->entries.size()) {
    return std::nullopt;
  }
  return impl_->entries[static_cast<std::size_t>(index - 1 - impl_->base_index)];
}

bool DurableLog::is_healthy() const noexcept {
  return impl_->wal && impl_->wal->is_healthy();
}

std::uint64_t DurableLog::wal_file_size() const noexcept {
  return impl_->wal ? impl_->wal->file_size() : 0;
}

Status DurableLog::persist_hard_state(const HardState& state) {
  if (state.current_term < impl_->hard_state.current_term ||
      (state.current_term == impl_->hard_state.current_term &&
       impl_->hard_state.voted_for &&
       (!state.voted_for || state.voted_for != impl_->hard_state.voted_for)) ||
      (state.voted_for && *state.voted_for == 0)) {
    return Status::failure(Errc::invalid_argument,
                           "hard state would forget or change a durable vote");
  }
  Bytes payload;
  put_u64(payload, state.current_term);
  put_u64(payload, state.voted_for.value_or(0));
  auto status = impl_->write_record(RecordType::hard_state, payload);
  if (status) {
    impl_->hard_state = state;
  }
  return status;
}

Status DurableLog::bind_identity(JournalIdentity identity) {
  if (!validate_identity(identity)) {
    return Status::failure(Errc::invalid_argument,
                           "journal identity requires valid distinct nonzero IDs");
  }
  if (impl_->identity) {
    if (*impl_->identity == identity) {
      return Status::success();
    }
    return Status::failure(Errc::invalid_argument,
                           "journal is bound to a different voter membership");
  }
  if (impl_->applied_records != 0 || impl_->hard_state.current_term != 0 ||
      !impl_->entries.empty() || impl_->commit_index != 0) {
    return Status::failure(Errc::corrupt_journal,
                           "nonempty Raft journal has no identity record");
  }
  Bytes payload = encode_identity_payload(identity);
  auto status = impl_->write_record(RecordType::identity, payload);
  if (status) {
    impl_->identity = std::move(identity);
  }
  return status;
}

Status DurableLog::append(const std::vector<LogEntry>& entries) {
  if (entries.empty()) {
    return Status::failure(Errc::invalid_argument, "cannot append an empty batch");
  }
  std::size_t encoded_size = 4;
  for (std::size_t i = 0; i != entries.size(); ++i) {
    const auto& entry = entries[i];
    if (entry.index != impl_->base_index + impl_->entries.size() + i + 1 ||
        entry.term == 0 || entry.term > impl_->hard_state.current_term) {
      return Status::failure(Errc::invalid_argument,
                             "log append is not contiguous or has an invalid term");
    }
    if (entry.command.size() > kMaximumCommandBytes ||
        encoded_size > kMaximumRecordBytes - 20 - entry.command.size()) {
      return Status::failure(Errc::size_limit, "Raft append batch is too large");
    }
    encoded_size += 20 + entry.command.size();
  }
  if (entries.size() > std::numeric_limits<std::uint32_t>::max()) {
    return Status::failure(Errc::size_limit, "too many Raft entries in one batch");
  }
  Bytes payload = encode_append_payload(entries);
  auto status = impl_->write_record(RecordType::append, payload);
  if (status) {
    impl_->entries.insert(impl_->entries.end(), entries.begin(), entries.end());
  }
  return status;
}

Status DurableLog::truncate_suffix(LogIndex first_removed) {
  if (first_removed <= impl_->commit_index || first_removed <= impl_->base_index ||
      first_removed > impl_->base_index + impl_->entries.size() + 1) {
    return Status::failure(Errc::committed_conflict,
                           "cannot truncate a committed or absent log suffix");
  }
  if (first_removed == impl_->base_index + impl_->entries.size() + 1) {
    return Status::success();
  }
  Bytes payload;
  put_u64(payload, first_removed);
  auto status = impl_->write_record(RecordType::truncate, payload);
  if (status) {
    impl_->entries.resize(
        static_cast<std::size_t>(first_removed - 1 - impl_->base_index));
  }
  return status;
}

Status DurableLog::persist_commit(LogIndex index) {
  if (index < impl_->commit_index ||
      index > impl_->base_index + impl_->entries.size()) {
    return Status::failure(Errc::invalid_argument,
                           "commit index must be monotonic and present");
  }
  if (index == impl_->commit_index) {
    return Status::success();
  }
  Bytes payload;
  put_u64(payload, index);
  auto status = impl_->write_record(RecordType::commit, payload);
  if (status) {
    impl_->commit_index = index;
  }
  return status;
}

Status DurableLog::compact_prefix(LogIndex compact_through_index,
                                  Term compact_through_term) {
  if (compact_through_index <= impl_->base_index ||
      compact_through_index > impl_->commit_index) {
    return Status::failure(
        Errc::invalid_argument,
        "compaction index must advance base_index and not exceed commit_index");
  }
  const auto term = term_at(compact_through_index);
  if (!term || *term != compact_through_term) {
    return Status::failure(Errc::invalid_argument,
                           "compaction term mismatches durable log");
  }
  const std::size_t cut =
      static_cast<std::size_t>(compact_through_index - impl_->base_index);
  std::vector<LogEntry> suffix(impl_->entries.begin() +
                                   static_cast<std::ptrdiff_t>(cut),
                               impl_->entries.end());
  return impl_->swap_compacted_wal(compact_through_index, compact_through_term,
                                   impl_->commit_index, impl_->hard_state,
                                   impl_->identity, std::move(suffix));
}

Status DurableLog::install_snapshot_state(
    LogIndex snapshot_index, Term snapshot_term,
    std::optional<JournalIdentity> updated_identity) {
  if (snapshot_index == 0 || snapshot_term == 0) {
    return Status::failure(Errc::invalid_argument,
                           "snapshot index and term must be nonzero");
  }
  if (snapshot_index <= impl_->base_index ||
      snapshot_index <= impl_->commit_index) {
    return Status::failure(Errc::invalid_argument,
                           "snapshot index must advance base and commit index");
  }
  if (updated_identity && !validate_identity(*updated_identity)) {
    return Status::failure(Errc::invalid_argument,
                           "snapshot identity is invalid");
  }
  const auto next_id = updated_identity ? updated_identity : impl_->identity;
  const LogIndex next_commit = std::max(impl_->commit_index, snapshot_index);
  return impl_->swap_compacted_wal(snapshot_index, snapshot_term, next_commit,
                                   impl_->hard_state, next_id, {});
}

struct Node::Impl {
  Configuration configuration;
  std::unique_ptr<DurableLog> log;
  Role role{Role::follower};
  bool peer_available{};
  bool peer_vote_granted{};
  LogIndex peer_match{};

  Status enter_term(Term term) {
    if (term <= log->hard_state().current_term) {
      return Status::failure(Errc::invalid_argument,
                             "new Raft term must increase");
    }
    auto status = log->persist_hard_state(HardState{term, std::nullopt});
    if (status) {
      role = Role::follower;
      peer_available = false;
      peer_vote_granted = false;
      peer_match = 0;
    }
    return status;
  }
};

Node::Node(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Node::~Node() = default;

Result<std::unique_ptr<Node>> Node::open(Configuration configuration) {
  if (configuration.self_id == 0 || configuration.peer_id == 0 ||
      configuration.self_id == configuration.peer_id) {
    return Result<std::unique_ptr<Node>>::failure(
        Errc::invalid_argument,
        "a two-voter configuration requires two distinct nonzero node IDs");
  }
  auto opened = DurableLog::open(configuration.journal_path);
  if (!opened) {
    return Result<std::unique_ptr<Node>>::failure(opened.status.code,
                                                  opened.status.message);
  }
  auto status = opened.value->bind_identity(
      JournalIdentity{configuration.self_id, configuration.peer_id});
  if (!status) {
    return Result<std::unique_ptr<Node>>::failure(status.code, status.message);
  }
  const auto vote = opened.value->hard_state().voted_for;
  if (vote && *vote != configuration.self_id && *vote != configuration.peer_id) {
    return Result<std::unique_ptr<Node>>::failure(
        Errc::corrupt_journal, "durable vote names a node outside membership");
  }
  auto impl = std::make_unique<Impl>();
  impl->configuration = std::move(configuration);
  impl->log = std::move(opened.value);
  return Result<std::unique_ptr<Node>>::success(
      std::unique_ptr<Node>(new Node(std::move(impl))));
}

NodeId Node::id() const noexcept { return impl_->configuration.self_id; }
NodeId Node::peer_id() const noexcept { return impl_->configuration.peer_id; }
Role Node::role() const noexcept { return impl_->role; }
Term Node::current_term() const noexcept {
  return impl_->log->hard_state().current_term;
}
std::optional<NodeId> Node::voted_for() const noexcept {
  return impl_->log->hard_state().voted_for;
}
LogIndex Node::last_log_index() const noexcept { return impl_->log->last_index(); }
Term Node::last_log_term() const noexcept { return impl_->log->last_term(); }
LogIndex Node::commit_index() const noexcept { return impl_->log->commit_index(); }
bool Node::peer_available() const noexcept { return impl_->peer_available; }
bool Node::has_quorum() const noexcept {
  return impl_->role == Role::leader && impl_->peer_available;
}

Result<VoteRequest> Node::begin_election() {
  if (current_term() == std::numeric_limits<Term>::max()) {
    return Result<VoteRequest>::failure(Errc::invalid_argument,
                                        "Raft term space is exhausted");
  }
  const Term term = current_term() + 1;
  auto status = impl_->log->persist_hard_state(
      HardState{term, impl_->configuration.self_id});
  if (!status) {
    return Result<VoteRequest>::failure(status.code, status.message);
  }
  impl_->role = Role::candidate;
  impl_->peer_available = false;
  impl_->peer_vote_granted = false;
  impl_->peer_match = 0;
  return Result<VoteRequest>::success(VoteRequest{
      term, impl_->configuration.self_id, last_log_index(), last_log_term()});
}

Result<VoteResponse> Node::handle_vote_request(const VoteRequest& request) {
  if (request.candidate_id != impl_->configuration.peer_id || request.term == 0) {
    return Result<VoteResponse>::failure(
        Errc::invalid_argument, "vote request is not from the configured peer");
  }
  if (request.term < current_term()) {
    return Result<VoteResponse>::success(
        VoteResponse{current_term(), id(), false});
  }
  if (request.term > current_term()) {
    auto status = impl_->enter_term(request.term);
    if (!status) {
      return Result<VoteResponse>::failure(status.code, status.message);
    }
  }
  impl_->peer_available = true;
  const bool up_to_date =
      request.last_log_term > last_log_term() ||
      (request.last_log_term == last_log_term() &&
       request.last_log_index >= last_log_index());
  const auto prior_vote = voted_for();
  const bool can_vote = !prior_vote || *prior_vote == request.candidate_id;
  if (!up_to_date || !can_vote) {
    return Result<VoteResponse>::success(
        VoteResponse{current_term(), id(), false});
  }
  auto status = impl_->log->persist_hard_state(
      HardState{current_term(), request.candidate_id});
  if (!status) {
    return Result<VoteResponse>::failure(status.code, status.message);
  }
  return Result<VoteResponse>::success(VoteResponse{current_term(), id(), true});
}

Status Node::handle_vote_response(const VoteResponse& response) {
  if (response.voter_id != impl_->configuration.peer_id || response.term == 0) {
    return Status::failure(Errc::invalid_argument,
                           "vote response is not from the configured peer");
  }
  if (response.term > current_term()) {
    auto status = impl_->enter_term(response.term);
    if (!status) {
      return status;
    }
    return Status::failure(Errc::stale_term,
                           "vote response advanced the local term");
  }
  if (response.term < current_term()) {
    return Status::failure(Errc::stale_term, "stale vote response");
  }
  impl_->peer_available = true;
  if (impl_->role != Role::candidate) {
    return Status::failure(Errc::vote_denied,
                           "node is not campaigning in this term");
  }
  if (!response.granted) {
    return Status::failure(Errc::vote_denied, "peer denied the vote");
  }
  impl_->peer_vote_granted = true;
  impl_->role = Role::leader;
  impl_->peer_match = 0;
  return Status::success();
}

Result<LogEntry> Node::propose(Bytes command) {
  if (impl_->role != Role::leader) {
    return Result<LogEntry>::failure(Errc::not_leader,
                                     "only a leader may propose an entry");
  }
  if (!impl_->peer_available) {
    return Result<LogEntry>::failure(
        Errc::quorum_unavailable,
        "both voters are required before staging a proposal");
  }
  if (command.size() > DurableLog::kMaximumCommandBytes) {
    return Result<LogEntry>::failure(Errc::size_limit,
                                     "Raft command is too large");
  }
  if (last_log_index() == std::numeric_limits<LogIndex>::max()) {
    return Result<LogEntry>::failure(Errc::invalid_argument,
                                     "Raft log index space is exhausted");
  }
  LogEntry entry{last_log_index() + 1, current_term(), std::move(command)};
  auto status = impl_->log->append({entry});
  if (!status) {
    return Result<LogEntry>::failure(status.code, status.message);
  }
  return Result<LogEntry>::success(std::move(entry));
}

Result<AppendRequest> Node::make_append_request(
    LogIndex next_index, std::size_t maximum_entries) const {
  if (impl_->role != Role::leader) {
    return Result<AppendRequest>::failure(
        Errc::not_leader, "only a leader may replicate its log");
  }
  if (next_index <= impl_->log->base_index() ||
      next_index > last_log_index() + 1 || maximum_entries == 0) {
    return Result<AppendRequest>::failure(
        Errc::invalid_argument, "invalid next index or append batch limit");
  }
  AppendRequest request;
  request.term = current_term();
  request.leader_id = id();
  request.previous_log_index = next_index - 1;
  request.previous_log_term = *impl_->log->term_at(request.previous_log_index);
  request.leader_commit = commit_index();
  const auto& log = impl_->log->entries();
  const std::size_t begin =
      static_cast<std::size_t>(next_index - 1 - impl_->log->base_index());
  const std::size_t count = std::min(maximum_entries, log.size() - begin);
  request.entries.insert(request.entries.end(), log.begin() + begin,
                         log.begin() + begin + count);
  return Result<AppendRequest>::success(std::move(request));
}

Result<AppendResponse> Node::handle_append_request(
    const AppendRequest& request) {
  if (request.leader_id != impl_->configuration.peer_id || request.term == 0) {
    return Result<AppendResponse>::failure(
        Errc::invalid_argument, "append request is not from the configured peer");
  }
  if (request.term < current_term()) {
    return Result<AppendResponse>::success(AppendResponse{
        current_term(), id(), false, 0, last_log_index() + 1, Errc::stale_term});
  }
  if (request.term > current_term()) {
    auto status = impl_->enter_term(request.term);
    if (!status) {
      return Result<AppendResponse>::failure(status.code, status.message);
    }
  } else {
    impl_->role = Role::follower;
  }
  impl_->peer_available = true;

  if (request.previous_log_index < impl_->log->base_index() ||
      request.previous_log_index > last_log_index()) {
    return Result<AppendResponse>::success(AppendResponse{
        current_term(), id(), false, 0, last_log_index() + 1,
        Errc::log_mismatch});
  }
  const auto previous_term = impl_->log->term_at(request.previous_log_index);
  if (!previous_term || *previous_term != request.previous_log_term) {
    LogIndex conflict = request.previous_log_index;
    if (previous_term) {
      while (conflict > impl_->log->base_index() + 1 &&
             impl_->log->term_at(conflict - 1) == previous_term) {
        --conflict;
      }
    }
    return Result<AppendResponse>::success(AppendResponse{
        current_term(), id(), false, 0, conflict, Errc::log_mismatch});
  }
  LogIndex expected = request.previous_log_index + 1;
  for (const auto& entry : request.entries) {
    if (entry.index != expected++ || entry.term == 0 ||
        entry.term > request.term ||
        entry.command.size() > DurableLog::kMaximumCommandBytes) {
      return Result<AppendResponse>::failure(
          Errc::invalid_argument, "append request contains invalid entries");
    }
  }

  std::size_t new_entries_begin = request.entries.size();
  for (std::size_t i = 0; i != request.entries.size(); ++i) {
    const auto& incoming = request.entries[i];
    if (incoming.index > last_log_index()) {
      new_entries_begin = i;
      break;
    }
    const auto present = impl_->log->entry_at(incoming.index);
    if (!present || present->term != incoming.term ||
        present->command != incoming.command) {
      if (incoming.index <= commit_index()) {
        return Result<AppendResponse>::success(AppendResponse{
            current_term(), id(), false, 0, incoming.index,
            Errc::committed_conflict});
      }
      auto status = impl_->log->truncate_suffix(incoming.index);
      if (!status) {
        return Result<AppendResponse>::failure(status.code, status.message);
      }
      new_entries_begin = i;
      break;
    }
  }
  if (new_entries_begin != request.entries.size()) {
    std::vector<LogEntry> suffix(request.entries.begin() +
                                     static_cast<std::ptrdiff_t>(new_entries_begin),
                                 request.entries.end());
    auto status = impl_->log->append(suffix);
    if (!status) {
      return Result<AppendResponse>::failure(status.code, status.message);
    }
  }
  const LogIndex matched =
      request.previous_log_index + request.entries.size();
  // A follower may have an uncommitted divergent suffix beyond `matched`.
  // The leader has proved agreement only through this request's last entry.
  const LogIndex new_commit = std::min(request.leader_commit, matched);
  if (new_commit > commit_index()) {
    auto status = impl_->log->persist_commit(new_commit);
    if (!status) {
      return Result<AppendResponse>::failure(status.code, status.message);
    }
  }
  return Result<AppendResponse>::success(AppendResponse{
      current_term(), id(), true, matched, 0, Errc::ok});
}

Result<std::vector<LogEntry>> Node::handle_append_response(
    const AppendResponse& response) {
  if (response.voter_id != impl_->configuration.peer_id || response.term == 0) {
    return Result<std::vector<LogEntry>>::failure(
        Errc::invalid_argument, "append response is not from the configured peer");
  }
  if (response.term > current_term()) {
    auto status = impl_->enter_term(response.term);
    if (!status) {
      return Result<std::vector<LogEntry>>::failure(status.code, status.message);
    }
    return Result<std::vector<LogEntry>>::failure(
        Errc::stale_term, "append response advanced the local term");
  }
  if (response.term < current_term()) {
    return Result<std::vector<LogEntry>>::failure(Errc::stale_term,
                                                   "stale append response");
  }
  if (impl_->role != Role::leader) {
    return Result<std::vector<LogEntry>>::failure(
        Errc::not_leader, "only a leader may process replication progress");
  }
  impl_->peer_available = true;
  if (!response.success) {
    const Errc reason =
        response.reason == Errc::ok ? Errc::log_mismatch : response.reason;
    return Result<std::vector<LogEntry>>::failure(reason,
                                                   "peer rejected append request");
  }
  if (response.match_index > last_log_index()) {
    return Result<std::vector<LogEntry>>::failure(
        Errc::invalid_argument, "peer acknowledged an absent log entry");
  }
  impl_->peer_match = std::max(impl_->peer_match, response.match_index);
  const LogIndex old_commit = commit_index();
  LogIndex candidate = impl_->peer_match;
  while (candidate > old_commit && impl_->log->term_at(candidate) != current_term()) {
    --candidate;
  }
  if (candidate <= old_commit) {
    return Result<std::vector<LogEntry>>::success({});
  }
  auto status = impl_->log->persist_commit(candidate);
  if (!status) {
    return Result<std::vector<LogEntry>>::failure(status.code, status.message);
  }
  std::vector<LogEntry> committed;
  for (LogIndex idx = old_commit + 1; idx <= candidate; ++idx) {
    if (auto e = impl_->log->entry_at(idx)) committed.push_back(std::move(*e));
  }
  return Result<std::vector<LogEntry>>::success(std::move(committed));
}

void Node::observe_peer_unavailable() noexcept {
  impl_->peer_available = false;
}

Result<std::vector<LogEntry>> Node::committed_entries_after(
    LogIndex applied_index) const {
  if (applied_index < impl_->log->base_index() || applied_index > commit_index()) {
    return Result<std::vector<LogEntry>>::failure(
        Errc::invalid_argument, "applied index is beyond the durable commit index");
  }
  std::vector<LogEntry> result;
  for (LogIndex idx = applied_index + 1; idx <= commit_index(); ++idx) {
    if (auto e = impl_->log->entry_at(idx)) result.push_back(std::move(*e));
  }
  return Result<std::vector<LogEntry>>::success(std::move(result));
}

}  // namespace harnessfs::raft::core
