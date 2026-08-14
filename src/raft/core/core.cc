#include "harnessfs/raft/core/core.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <system_error>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace harnessfs::raft::core {
namespace {

constexpr std::uint64_t kMagic = 0x314c414e52465348ULL;  // HSFRNAL1
constexpr std::uint16_t kVersion = 1;
constexpr std::size_t kHeaderSize = 32;

enum class RecordType : std::uint16_t {
  identity = 1,
  hard_state = 2,
  append = 3,
  truncate = 4,
  commit = 5,
};

Status system_failure(std::string_view operation) {
  return Status::failure(
      Errc::io_error,
      std::string(operation) + ": " + std::strerror(errno));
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

std::uint32_t crc32c(std::span<const std::uint8_t> bytes) {
  std::uint32_t crc = ~std::uint32_t{};
  for (const auto byte : bytes) {
    crc ^= byte;
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f63b78U & mask);
    }
  }
  return ~crc;
}

bool valid_type(std::uint16_t value) {
  return value >= static_cast<std::uint16_t>(RecordType::identity) &&
         value <= static_cast<std::uint16_t>(RecordType::commit);
}

Status write_all(int fd, std::span<const std::uint8_t> bytes,
                 std::uint64_t file_offset) {
  std::size_t written = 0;
  while (written != bytes.size()) {
    const auto result = ::pwrite(fd, bytes.data() + written,
                                 bytes.size() - written,
                                 static_cast<off_t>(file_offset + written));
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      return system_failure("write Raft journal");
    }
    if (result == 0) {
      return Status::failure(Errc::io_error, "short write to Raft journal");
    }
    written += static_cast<std::size_t>(result);
  }
  return Status::success();
}

Status read_all(int fd, std::span<std::uint8_t> bytes,
                std::uint64_t file_offset) {
  std::size_t consumed = 0;
  while (consumed != bytes.size()) {
    const auto result = ::pread(fd, bytes.data() + consumed,
                                bytes.size() - consumed,
                                static_cast<off_t>(file_offset + consumed));
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      return system_failure("read Raft journal");
    }
    if (result == 0) {
      return Status::failure(Errc::io_error, "short read from Raft journal");
    }
    consumed += static_cast<std::size_t>(result);
  }
  return Status::success();
}

Status sync_parent_directory(const std::filesystem::path& path) {
  const auto parent = path.has_parent_path() ? path.parent_path()
                                             : std::filesystem::path{"."};
  const int directory = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory < 0) {
    return system_failure("open Raft journal directory");
  }
  const int result = ::fsync(directory);
  const int saved_errno = errno;
  ::close(directory);
  if (result != 0) {
    errno = saved_errno;
    return system_failure("sync Raft journal directory");
  }
  return Status::success();
}

Status malformed_record(std::uint64_t sequence, std::string_view detail) {
  return Status::failure(
      Errc::corrupt_journal,
      "Raft journal record " + std::to_string(sequence) + ": " +
          std::string(detail));
}

}  // namespace

struct DurableLog::Impl {
  int fd{-1};
  std::filesystem::path path;
  HardState hard_state;
  std::optional<JournalIdentity> identity;
  std::vector<LogEntry> entries;
  LogIndex commit_index{};
  std::uint64_t next_sequence{1};
  std::uint64_t file_size{};

  ~Impl() {
    if (fd >= 0) {
      ::close(fd);
    }
  }

  Status write_record(RecordType type, const Bytes& payload) {
    if (payload.size() > DurableLog::kMaximumRecordBytes) {
      return Status::failure(Errc::size_limit, "Raft journal record is too large");
    }
    Bytes checksum_input;
    checksum_input.reserve(2 + 4 + 8 + payload.size());
    put_u16(checksum_input, static_cast<std::uint16_t>(type));
    put_u32(checksum_input, static_cast<std::uint32_t>(payload.size()));
    put_u64(checksum_input, next_sequence);
    checksum_input.insert(checksum_input.end(), payload.begin(), payload.end());

    Bytes record;
    record.reserve(kHeaderSize + payload.size());
    put_u64(record, kMagic);
    put_u16(record, kVersion);
    put_u16(record, static_cast<std::uint16_t>(type));
    put_u32(record, static_cast<std::uint32_t>(payload.size()));
    put_u64(record, next_sequence);
    put_u32(record, crc32c(checksum_input));
    put_u32(record, 0);
    record.insert(record.end(), payload.begin(), payload.end());

    auto status = write_all(fd, record, file_size);
    if (!status) {
      return status;
    }
    if (::fdatasync(fd) != 0) {
      return system_failure("sync Raft journal");
    }
    file_size += record.size();
    ++next_sequence;
    return Status::success();
  }

  Status apply_record(RecordType type, std::span<const std::uint8_t> payload,
                      std::uint64_t sequence) {
    std::size_t offset = 0;
    if (type == RecordType::identity) {
      JournalIdentity decoded;
      if (!get_u64(payload, offset, decoded.self_id) ||
          !get_u64(payload, offset, decoded.peer_id) ||
          offset != payload.size() || sequence != 1 || identity ||
          decoded.self_id == 0 || decoded.peer_id == 0 ||
          decoded.self_id == decoded.peer_id) {
        return malformed_record(sequence, "invalid journal identity");
      }
      identity = decoded;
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
        const LogIndex expected = entries.size() + decoded.size() + 1;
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
      return Status::success();
    }
    std::uint64_t index = 0;
    if (!get_u64(payload, offset, index) || offset != payload.size()) {
      return malformed_record(sequence, "invalid index payload");
    }
    if (type == RecordType::truncate) {
      if (index <= commit_index || index == 0 || index > entries.size() + 1) {
        return malformed_record(sequence, "unsafe truncation");
      }
      entries.resize(static_cast<std::size_t>(index - 1));
      return Status::success();
    }
    if (type == RecordType::commit) {
      if (index < commit_index || index > entries.size()) {
        return malformed_record(sequence, "invalid commit index");
      }
      commit_index = index;
      return Status::success();
    }
    return malformed_record(sequence, "unknown type");
  }

  Status recover() {
    struct stat metadata {};
    if (::fstat(fd, &metadata) != 0) {
      return system_failure("stat Raft journal");
    }
    if (metadata.st_size < 0) {
      return Status::failure(Errc::io_error, "negative Raft journal size");
    }
    const auto disk_size = static_cast<std::uint64_t>(metadata.st_size);
    std::uint64_t offset = 0;
    while (offset != disk_size) {
      if (disk_size - offset < kHeaderSize) {
        return repair_torn_tail(offset);
      }
      Bytes header(kHeaderSize);
      auto status = read_all(fd, header, offset);
      if (!status) {
        return status;
      }
      std::size_t cursor = 0;
      std::uint64_t magic = 0;
      std::uint16_t version = 0;
      std::uint16_t type_value = 0;
      std::uint32_t payload_size = 0;
      std::uint64_t sequence = 0;
      std::uint32_t checksum = 0;
      std::uint32_t reserved = 0;
      if (!get_u64(header, cursor, magic) || !get_u16(header, cursor, version) ||
          !get_u16(header, cursor, type_value) ||
          !get_u32(header, cursor, payload_size) ||
          !get_u64(header, cursor, sequence) ||
          !get_u32(header, cursor, checksum) ||
          !get_u32(header, cursor, reserved)) {
        return malformed_record(next_sequence, "invalid header");
      }
      if (magic != kMagic || version != kVersion || reserved != 0 ||
          !valid_type(type_value) || sequence != next_sequence ||
          payload_size > DurableLog::kMaximumRecordBytes) {
        return malformed_record(next_sequence, "invalid header");
      }
      const std::uint64_t record_size = kHeaderSize + payload_size;
      if (record_size > disk_size - offset) {
        return repair_torn_tail(offset);
      }
      Bytes payload(payload_size);
      status = read_all(fd, payload, offset + kHeaderSize);
      if (!status) {
        return status;
      }
      Bytes checksum_input;
      checksum_input.reserve(2 + 4 + 8 + payload.size());
      put_u16(checksum_input, type_value);
      put_u32(checksum_input, payload_size);
      put_u64(checksum_input, sequence);
      checksum_input.insert(checksum_input.end(), payload.begin(), payload.end());
      if (crc32c(checksum_input) != checksum) {
        if (offset + record_size == disk_size) {
          return repair_torn_tail(offset);
        }
        return malformed_record(sequence, "checksum mismatch");
      }
      status = apply_record(static_cast<RecordType>(type_value), payload, sequence);
      if (!status) {
        return status;
      }
      offset += record_size;
      ++next_sequence;
    }
    file_size = disk_size;
    return Status::success();
  }

  Status repair_torn_tail(std::uint64_t good_size) {
    if (::ftruncate(fd, static_cast<off_t>(good_size)) != 0) {
      return system_failure("truncate torn Raft journal tail");
    }
    if (::fsync(fd) != 0) {
      return system_failure("sync repaired Raft journal");
    }
    file_size = good_size;
    return Status::success();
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
  const bool existed = std::filesystem::exists(path, error);
  if (error) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        Errc::io_error, "cannot inspect journal path: " + error.message());
  }
  const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) {
    return Result<std::unique_ptr<DurableLog>>::failure(
        Errc::io_error, system_failure("open Raft journal").message);
  }
  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    const auto failure = system_failure("lock Raft journal");
    ::close(fd);
    return Result<std::unique_ptr<DurableLog>>::failure(failure.code,
                                                        failure.message);
  }
  auto impl = std::make_unique<Impl>();
  impl->fd = fd;
  impl->path = path;
  auto status = impl->recover();
  if (!status) {
    return Result<std::unique_ptr<DurableLog>>::failure(status.code,
                                                        status.message);
  }
  if (!existed) {
    if (::fsync(fd) != 0) {
      status = system_failure("sync new Raft journal");
    } else {
      status = sync_parent_directory(path);
    }
    if (!status) {
      return Result<std::unique_ptr<DurableLog>>::failure(status.code,
                                                          status.message);
    }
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

LogIndex DurableLog::commit_index() const noexcept { return impl_->commit_index; }

LogIndex DurableLog::last_index() const noexcept { return impl_->entries.size(); }

Term DurableLog::last_term() const noexcept {
  return impl_->entries.empty() ? 0 : impl_->entries.back().term;
}

std::optional<Term> DurableLog::term_at(LogIndex index) const noexcept {
  if (index == 0) {
    return Term{0};
  }
  if (index > impl_->entries.size()) {
    return std::nullopt;
  }
  return impl_->entries[static_cast<std::size_t>(index - 1)].term;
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
  if (identity.self_id == 0 || identity.peer_id == 0 ||
      identity.self_id == identity.peer_id) {
    return Status::failure(Errc::invalid_argument,
                           "journal identity requires two distinct nonzero IDs");
  }
  if (impl_->identity) {
    if (*impl_->identity == identity) {
      return Status::success();
    }
    return Status::failure(Errc::invalid_argument,
                           "journal is bound to a different voter membership");
  }
  if (impl_->next_sequence != 1 || impl_->hard_state.current_term != 0 ||
      !impl_->entries.empty() || impl_->commit_index != 0) {
    return Status::failure(Errc::corrupt_journal,
                           "nonempty Raft journal has no identity record");
  }
  Bytes payload;
  put_u64(payload, identity.self_id);
  put_u64(payload, identity.peer_id);
  auto status = impl_->write_record(RecordType::identity, payload);
  if (status) {
    impl_->identity = identity;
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
    if (entry.index != impl_->entries.size() + i + 1 || entry.term == 0 ||
        entry.term > impl_->hard_state.current_term) {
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
  Bytes payload;
  payload.reserve(encoded_size);
  put_u32(payload, static_cast<std::uint32_t>(entries.size()));
  for (const auto& entry : entries) {
    put_u64(payload, entry.index);
    put_u64(payload, entry.term);
    put_u32(payload, static_cast<std::uint32_t>(entry.command.size()));
    payload.insert(payload.end(), entry.command.begin(), entry.command.end());
  }
  auto status = impl_->write_record(RecordType::append, payload);
  if (status) {
    impl_->entries.insert(impl_->entries.end(), entries.begin(), entries.end());
  }
  return status;
}

Status DurableLog::truncate_suffix(LogIndex first_removed) {
  if (first_removed <= impl_->commit_index || first_removed == 0 ||
      first_removed > impl_->entries.size() + 1) {
    return Status::failure(Errc::committed_conflict,
                           "cannot truncate a committed or absent log suffix");
  }
  if (first_removed == impl_->entries.size() + 1) {
    return Status::success();
  }
  Bytes payload;
  put_u64(payload, first_removed);
  auto status = impl_->write_record(RecordType::truncate, payload);
  if (status) {
    impl_->entries.resize(static_cast<std::size_t>(first_removed - 1));
  }
  return status;
}

Status DurableLog::persist_commit(LogIndex index) {
  if (index < impl_->commit_index || index > impl_->entries.size()) {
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
  if (next_index == 0 || next_index > last_log_index() + 1 ||
      maximum_entries == 0) {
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
  const std::size_t begin = static_cast<std::size_t>(next_index - 1);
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

  if (request.previous_log_index > last_log_index()) {
    return Result<AppendResponse>::success(AppendResponse{
        current_term(), id(), false, 0, last_log_index() + 1,
        Errc::log_mismatch});
  }
  const auto previous_term = impl_->log->term_at(request.previous_log_index);
  if (!previous_term || *previous_term != request.previous_log_term) {
    LogIndex conflict = request.previous_log_index;
    if (previous_term) {
      while (conflict > 1 && impl_->log->term_at(conflict - 1) == previous_term) {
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
    const auto& present =
        impl_->log->entries()[static_cast<std::size_t>(incoming.index - 1)];
    if (present.term != incoming.term || present.command != incoming.command) {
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
  const auto& log = impl_->log->entries();
  committed.insert(committed.end(),
                   log.begin() + static_cast<std::ptrdiff_t>(old_commit),
                   log.begin() + static_cast<std::ptrdiff_t>(candidate));
  return Result<std::vector<LogEntry>>::success(std::move(committed));
}

void Node::observe_peer_unavailable() noexcept {
  impl_->peer_available = false;
}

Result<std::vector<LogEntry>> Node::committed_entries_after(
    LogIndex applied_index) const {
  if (applied_index > commit_index()) {
    return Result<std::vector<LogEntry>>::failure(
        Errc::invalid_argument, "applied index is beyond the durable commit index");
  }
  const auto& log = impl_->log->entries();
  std::vector<LogEntry> result;
  result.insert(result.end(),
                log.begin() + static_cast<std::ptrdiff_t>(applied_index),
                log.begin() + static_cast<std::ptrdiff_t>(commit_index()));
  return Result<std::vector<LogEntry>>::success(std::move(result));
}

}  // namespace harnessfs::raft::core
