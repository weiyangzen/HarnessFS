#include "harnessfs/session/session.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace harnessfs::session {
namespace {

constexpr std::uint32_t kCheckpointMagic = 0x53534648U;  // HFSS
constexpr std::uint16_t kCheckpointVersion = 1;
constexpr std::uint64_t kMaximumWindowCapacity = 65536;
constexpr std::size_t kMaximumPayloadBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaximumCheckpointBytes = 256U * 1024U * 1024U;
constexpr std::uint64_t kMaximumCheckpointRecords = 1024U * 1024U;

void put_u8(Bytes& output, std::uint8_t value) {
  output.push_back(static_cast<std::byte>(value));
}

void put_u16(Bytes& output, std::uint16_t value) {
  for (unsigned shift = 0; shift != 16; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u32(Bytes& output, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u64(Bytes& output, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

void put_client(Bytes& output, const ClientId& client) {
  for (const auto byte : client.bytes) put_u8(output, byte);
}

void put_bytes(Bytes& output, std::span<const std::byte> value) {
  put_u64(output, value.size());
  output.insert(output.end(), value.begin(), value.end());
}

std::uint32_t crc32c(std::span<const std::byte> bytes) {
  std::uint32_t crc = ~std::uint32_t{};
  for (const auto value : bytes) {
    crc ^= std::to_integer<std::uint8_t>(value);
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f63b78U & mask);
    }
  }
  return ~crc;
}

class Reader {
 public:
  explicit Reader(std::span<const std::byte> input) : input_(input) {}

  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = std::to_integer<std::uint8_t>(input_[offset_++]);
    return true;
  }

  bool u16(std::uint16_t& value) {
    std::uint64_t wide{};
    if (!integer(2, wide)) return false;
    value = static_cast<std::uint16_t>(wide);
    return true;
  }

  bool u32(std::uint32_t& value) {
    std::uint64_t wide{};
    if (!integer(4, wide)) return false;
    value = static_cast<std::uint32_t>(wide);
    return true;
  }

  bool u64(std::uint64_t& value) { return integer(8, value); }

  bool client(ClientId& value) {
    if (remaining() < value.bytes.size()) return false;
    for (auto& byte : value.bytes) {
      byte = std::to_integer<std::uint8_t>(input_[offset_++]);
    }
    return true;
  }

  bool bytes(Bytes& value, std::size_t limit) {
    std::uint64_t size{};
    if (!u64(size) || size > limit || size > remaining()) return false;
    const auto count = static_cast<std::size_t>(size);
    value.assign(input_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 input_.begin() +
                     static_cast<std::ptrdiff_t>(offset_ + count));
    offset_ += count;
    return true;
  }

  [[nodiscard]] bool empty() const noexcept { return offset_ == input_.size(); }

 private:
  [[nodiscard]] std::size_t remaining() const noexcept {
    return input_.size() - offset_;
  }

  bool integer(std::size_t count, std::uint64_t& value) {
    if (remaining() < count) return false;
    value = 0;
    for (std::size_t index = 0; index != count; ++index) {
      value |= static_cast<std::uint64_t>(
                   std::to_integer<std::uint8_t>(input_[offset_++]))
               << (index * 8U);
    }
    return true;
  }

  std::span<const std::byte> input_;
  std::size_t offset_{};
};

Status failure(Errc code, std::string_view message,
               std::uint64_t current = 0, std::uint64_t proposed = 0) {
  return Status::failure(code, std::string(message), current, proposed);
}

bool valid_reason(std::uint8_t value) {
  return value >= static_cast<std::uint8_t>(FenceReason::expired) &&
         value <= static_cast<std::uint8_t>(FenceReason::replaced);
}

Status corrupt(std::string_view detail) {
  return failure(Errc::corrupt_checkpoint, detail);
}

}  // namespace

bool ClientId::nil() const noexcept {
  return std::all_of(bytes.begin(), bytes.end(),
                     [](std::uint8_t value) { return value == 0; });
}

Result<StateMachine> StateMachine::create(Configuration configuration,
                                          Term initial_term,
                                          std::uint64_t initial_time) {
  if (configuration.result_window_capacity == 0 ||
      configuration.result_window_capacity > kMaximumWindowCapacity ||
      configuration.maximum_request_bytes == 0 ||
      configuration.maximum_request_bytes > kMaximumPayloadBytes ||
      configuration.maximum_result_bytes == 0 ||
      configuration.maximum_result_bytes > kMaximumPayloadBytes) {
    return Result<StateMachine>::failure(
        failure(Errc::invalid_configuration, "invalid session limits"));
  }
  if (initial_term == 0) {
    return Result<StateMachine>::failure(
        failure(Errc::invalid_term, "term zero is invalid"));
  }
  StateMachine machine;
  machine.configuration_ = configuration;
  machine.term_ = initial_term;
  machine.now_ = initial_time;
  return Result<StateMachine>::success(std::move(machine));
}

const Configuration& StateMachine::configuration() const noexcept {
  return configuration_;
}
Term StateMachine::term() const noexcept { return term_; }
std::uint64_t StateMachine::now() const noexcept { return now_; }
CommitIndex StateMachine::last_commit_index() const noexcept {
  return last_commit_index_;
}
std::size_t StateMachine::session_count() const noexcept {
  return sessions_.size();
}

Result<SessionView> StateMachine::session(SessionToken token) const {
  const auto found = sessions_.find(token);
  if (found == sessions_.end()) {
    return Result<SessionView>::failure(
        failure(Errc::unknown_session, "unknown session"));
  }
  const auto& value = found->second;
  return Result<SessionView>::success(
      {value.token, value.expires_at, value.state, value.fence_reason,
       value.fenced_at, value.ack_floor, value.committed_through,
       value.results.size()});
}

Status StateMachine::validate_commit(CommitIndex commit_index) const {
  if (commit_index == 0 || commit_index <= last_commit_index_) {
    return failure(Errc::invalid_commit_index,
                   "commit index must advance", last_commit_index_,
                   commit_index);
  }
  return Status::success();
}

Status StateMachine::validate_expiry(std::uint64_t expires_at) const {
  if (expires_at <= now_) {
    return failure(Errc::invalid_argument, "expiry is not in the future", now_,
                   expires_at);
  }
  return Status::success();
}

Status StateMachine::require_active(SessionToken token) const {
  const auto found = sessions_.find(token);
  if (found == sessions_.end()) {
    return failure(Errc::unknown_session, "unknown session");
  }
  if (found->second.state != SessionState::active) {
    return failure(Errc::session_fenced, "session is tombstoned",
                   found->second.committed_through,
                   static_cast<std::uint64_t>(found->second.fence_reason));
  }
  return Status::success();
}

void StateMachine::fence_internal(SessionRecord& session,
                                  FenceReason reason) {
  if (session.state == SessionState::active) {
    session.state = SessionState::tombstoned;
    session.fence_reason = reason;
    session.fenced_at = now_;
  }
}

Result<SessionToken> StateMachine::open_session(ClientId client,
                                                std::uint64_t expires_at,
                                                CommitIndex commit_index) {
  if (client.nil()) {
    return Result<SessionToken>::failure(
        failure(Errc::invalid_argument, "nil client identity"));
  }
  if (const auto status = validate_expiry(expires_at); !status) {
    return Result<SessionToken>::failure(status);
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<SessionToken>::failure(status);
  }
  const auto previous = client_epochs_.find(client);
  const auto previous_epoch =
      previous == client_epochs_.end() ? 0 : previous->second;
  if (previous_epoch == std::numeric_limits<std::uint64_t>::max()) {
    return Result<SessionToken>::failure(
        failure(Errc::counter_exhausted, "session epoch exhausted"));
  }
  if (previous_epoch != 0) {
    const SessionToken old{client, previous_epoch};
    auto found = sessions_.find(old);
    if (found != sessions_.end()) {
      fence_internal(found->second, FenceReason::replaced);
    }
  }
  const SessionToken token{client, previous_epoch + 1};
  SessionRecord record;
  record.token = token;
  record.expires_at = expires_at;
  client_epochs_[client] = token.fencing_epoch;
  sessions_.emplace(token, std::move(record));
  last_commit_index_ = commit_index;
  return Result<SessionToken>::success(token);
}

Status StateMachine::renew_session(SessionToken token,
                                   std::uint64_t expires_at,
                                   CommitIndex commit_index) {
  if (const auto status = validate_expiry(expires_at); !status) return status;
  if (const auto status = require_active(token); !status) return status;
  if (const auto status = validate_commit(commit_index); !status) return status;
  sessions_.find(token)->second.expires_at = expires_at;
  last_commit_index_ = commit_index;
  return Status::success();
}

Status StateMachine::advance_term(Term proposed, CommitIndex commit_index) {
  if (proposed <= term_) {
    return failure(Errc::invalid_term, "term must increase", term_, proposed);
  }
  if (const auto status = validate_commit(commit_index); !status) return status;
  term_ = proposed;
  last_commit_index_ = commit_index;
  return Status::success();
}

Result<std::vector<SessionToken>> StateMachine::advance_time(
    std::uint64_t proposed, CommitIndex commit_index) {
  if (proposed < now_) {
    return Result<std::vector<SessionToken>>::failure(failure(
        Errc::time_went_backwards, "logical time regressed", now_, proposed));
  }
  if (proposed == now_) {
    return Result<std::vector<SessionToken>>::success({});
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<std::vector<SessionToken>>::failure(status);
  }
  now_ = proposed;
  std::vector<SessionToken> expired;
  for (auto& [token, value] : sessions_) {
    if (value.state == SessionState::active && value.expires_at <= now_) {
      fence_internal(value, FenceReason::expired);
      expired.push_back(token);
    }
  }
  last_commit_index_ = commit_index;
  return Result<std::vector<SessionToken>>::success(std::move(expired));
}

Result<bool> StateMachine::fence_session(SessionToken token,
                                         FenceReason reason,
                                         CommitIndex commit_index) {
  if (!valid_reason(static_cast<std::uint8_t>(reason))) {
    return Result<bool>::failure(
        failure(Errc::invalid_argument, "invalid fence reason"));
  }
  auto found = sessions_.find(token);
  if (found == sessions_.end()) {
    return Result<bool>::failure(
        failure(Errc::unknown_session, "unknown session"));
  }
  if (found->second.state == SessionState::tombstoned) {
    return Result<bool>::success(false);
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<bool>::failure(status);
  }
  fence_internal(found->second, reason);
  last_commit_index_ = commit_index;
  return Result<bool>::success(true);
}

Result<Reply> StateMachine::apply(const Request& request,
                                  CommitIndex commit_index,
                                  const MutationExecutor& execute) {
  if (request.sequence == 0 || !execute) {
    return Result<Reply>::failure(
        failure(Errc::invalid_sequence, "invalid request identity"));
  }
  if (request.term == 0) {
    return Result<Reply>::failure(
        failure(Errc::invalid_term, "term zero is invalid"));
  }
  if (request.mutation.size() > configuration_.maximum_request_bytes) {
    return Result<Reply>::failure(
        failure(Errc::request_too_large, "request exceeds configured limit"));
  }
  auto found = sessions_.find(request.session);
  if (found == sessions_.end()) {
    return Result<Reply>::failure(
        failure(Errc::unknown_session, "unknown session"));
  }
  auto& session = found->second;
  const auto existing = session.results.find(request.sequence);
  if (existing != session.results.end()) {
    if (existing->second.mutation != request.mutation) {
      return Result<Reply>::failure(failure(
          Errc::conflicting_retry, "sequence reused for another request",
          request.sequence, request.sequence));
    }
    if (existing->second.outcome != Errc::ok) {
      return Result<Reply>::failure(failure(
          existing->second.outcome, "committed request result is unavailable",
          existing->second.commit_index, request.sequence));
    }
    return Result<Reply>::success(
        {request.sequence, existing->second.commit_index,
         Disposition::replayed, existing->second.result});
  }
  if (request.term != term_) {
    return Result<Reply>::failure(
        failure(Errc::stale_term, "request authority is from another term",
                term_, request.term));
  }
  if (request.sequence <= session.ack_floor) {
    return Result<Reply>::failure(
        failure(Errc::acknowledged, "result was durably acknowledged",
                session.ack_floor, request.sequence));
  }
  if (session.committed_through == std::numeric_limits<std::uint64_t>::max()) {
    return Result<Reply>::failure(
        failure(Errc::counter_exhausted, "request sequence exhausted"));
  }
  const auto expected = session.committed_through + 1;
  if (request.sequence != expected) {
    return Result<Reply>::failure(
        failure(Errc::out_of_order, "request sequence is not contiguous",
                expected, request.sequence));
  }
  if (session.state == SessionState::tombstoned) {
    return Result<Reply>::failure(
        failure(Errc::session_fenced, "session is tombstoned",
                session.committed_through,
                static_cast<std::uint64_t>(session.fence_reason)));
  }
  if (session.committed_through - session.ack_floor >=
      configuration_.result_window_capacity) {
    return Result<Reply>::failure(
        failure(Errc::window_full, "unacknowledged result window is full",
                session.ack_floor, configuration_.result_window_capacity));
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<Reply>::failure(status);
  }

  Bytes result = execute(request.mutation);
  const auto outcome = result.size() > configuration_.maximum_result_bytes
                           ? Errc::result_too_large
                           : Errc::ok;
  if (outcome != Errc::ok) result.clear();
  StoredResult stored{request.mutation, commit_index, outcome, result};
  session.results.emplace(request.sequence, std::move(stored));
  session.committed_through = request.sequence;
  last_commit_index_ = commit_index;
  if (outcome != Errc::ok) {
    return Result<Reply>::failure(
        failure(outcome, "result exceeds configured limit", commit_index,
                request.sequence));
  }
  return Result<Reply>::success(
      {request.sequence, commit_index, Disposition::committed,
       std::move(result)});
}

Result<bool> StateMachine::acknowledge(SessionToken token,
                                       std::uint64_t proposed_floor,
                                       CommitIndex commit_index) {
  if (const auto status = require_active(token); !status) {
    return Result<bool>::failure(status);
  }
  auto& value = sessions_.find(token)->second;
  if (proposed_floor < value.ack_floor) {
    return Result<bool>::failure(
        failure(Errc::ack_regressed, "ACK floor regressed", value.ack_floor,
                proposed_floor));
  }
  if (proposed_floor > value.committed_through) {
    return Result<bool>::failure(failure(
        Errc::ack_beyond_committed, "ACK exceeds contiguous commit floor",
        value.committed_through, proposed_floor));
  }
  if (proposed_floor == value.ack_floor) {
    return Result<bool>::success(false);
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<bool>::failure(status);
  }
  value.ack_floor = proposed_floor;
  last_commit_index_ = commit_index;
  return Result<bool>::success(true);
}

Result<std::size_t> StateMachine::compact_acked(SessionToken token,
                                                CommitIndex commit_index) {
  auto found = sessions_.find(token);
  if (found == sessions_.end()) {
    return Result<std::size_t>::failure(
        failure(Errc::unknown_session, "unknown session"));
  }
  auto& value = found->second;
  const auto end = value.results.upper_bound(value.ack_floor);
  const auto removable =
      static_cast<std::size_t>(std::distance(value.results.begin(), end));
  if (removable == 0) return Result<std::size_t>::success(0);
  if (const auto status = validate_commit(commit_index); !status) {
    return Result<std::size_t>::failure(status);
  }
  value.results.erase(value.results.begin(), end);
  last_commit_index_ = commit_index;
  return Result<std::size_t>::success(removable);
}

Bytes StateMachine::checkpoint() const {
  Bytes output;
  put_u32(output, kCheckpointMagic);
  put_u16(output, kCheckpointVersion);
  put_u16(output, 0);
  put_u64(output, configuration_.result_window_capacity);
  put_u64(output, configuration_.maximum_request_bytes);
  put_u64(output, configuration_.maximum_result_bytes);
  put_u64(output, term_);
  put_u64(output, now_);
  put_u64(output, last_commit_index_);
  put_u64(output, client_epochs_.size());
  for (const auto& [client, epoch] : client_epochs_) {
    put_client(output, client);
    put_u64(output, epoch);
  }
  put_u64(output, sessions_.size());
  for (const auto& [token, session] : sessions_) {
    (void)token;
    put_client(output, session.token.client);
    put_u64(output, session.token.fencing_epoch);
    put_u64(output, session.expires_at);
    put_u8(output, static_cast<std::uint8_t>(session.state));
    put_u8(output, static_cast<std::uint8_t>(session.fence_reason));
    put_u16(output, 0);
    put_u64(output, session.fenced_at);
    put_u64(output, session.ack_floor);
    put_u64(output, session.committed_through);
    put_u64(output, session.results.size());
    for (const auto& [sequence, result] : session.results) {
      put_u64(output, sequence);
      put_u64(output, result.commit_index);
      put_u32(output, static_cast<std::uint32_t>(result.outcome));
      put_bytes(output, result.mutation);
      put_bytes(output, result.result);
    }
  }
  put_u32(output, crc32c(output));
  return output;
}

Result<StateMachine> StateMachine::restore(
    std::span<const std::byte> checkpoint) {
  if (checkpoint.size() < 12 || checkpoint.size() > kMaximumCheckpointBytes) {
    return Result<StateMachine>::failure(corrupt("checkpoint size is invalid"));
  }
  const auto payload = checkpoint.first(checkpoint.size() - 4);
  Reader checksum_reader(checkpoint.last(4));
  std::uint32_t expected_crc{};
  if (!checksum_reader.u32(expected_crc) || expected_crc != crc32c(payload)) {
    return Result<StateMachine>::failure(corrupt("checkpoint CRC mismatch"));
  }
  Reader reader(payload);
  std::uint32_t magic{};
  std::uint16_t version{};
  std::uint16_t reserved{};
  std::uint64_t capacity{};
  std::uint64_t maximum_request{};
  std::uint64_t maximum_result{};
  std::uint64_t term{};
  std::uint64_t now{};
  std::uint64_t last_commit{};
  if (!reader.u32(magic) || !reader.u16(version) || !reader.u16(reserved) ||
      !reader.u64(capacity) || !reader.u64(maximum_request) ||
      !reader.u64(maximum_result) || !reader.u64(term) || !reader.u64(now) ||
      !reader.u64(last_commit) || magic != kCheckpointMagic ||
      version != kCheckpointVersion || reserved != 0 ||
      maximum_request > std::numeric_limits<std::size_t>::max() ||
      maximum_result > std::numeric_limits<std::size_t>::max()) {
    return Result<StateMachine>::failure(corrupt("checkpoint header is invalid"));
  }
  Configuration configuration{capacity, static_cast<std::size_t>(maximum_request),
                              static_cast<std::size_t>(maximum_result)};
  auto created = create(configuration, term, now);
  if (!created) {
    return Result<StateMachine>::failure(
        corrupt("checkpoint configuration is invalid"));
  }
  StateMachine machine = std::move(created.value);
  machine.last_commit_index_ = last_commit;

  std::uint64_t epoch_count{};
  if (!reader.u64(epoch_count) || epoch_count > kMaximumCheckpointRecords) {
    return Result<StateMachine>::failure(corrupt("client count is invalid"));
  }
  for (std::uint64_t index = 0; index != epoch_count; ++index) {
    ClientId client;
    std::uint64_t epoch{};
    if (!reader.client(client) || !reader.u64(epoch) || client.nil() ||
        epoch == 0 || !machine.client_epochs_.emplace(client, epoch).second) {
      return Result<StateMachine>::failure(corrupt("client epoch is invalid"));
    }
  }

  std::uint64_t session_count{};
  std::uint64_t total_results{};
  if (!reader.u64(session_count) ||
      session_count > kMaximumCheckpointRecords) {
    return Result<StateMachine>::failure(corrupt("session count is invalid"));
  }
  for (std::uint64_t index = 0; index != session_count; ++index) {
    SessionRecord session;
    std::uint8_t state{};
    std::uint8_t reason{};
    std::uint16_t session_reserved{};
    std::uint64_t result_count{};
    if (!reader.client(session.token.client) ||
        !reader.u64(session.token.fencing_epoch) ||
        !reader.u64(session.expires_at) || !reader.u8(state) ||
        !reader.u8(reason) || !reader.u16(session_reserved) ||
        !reader.u64(session.fenced_at) || !reader.u64(session.ack_floor) ||
        !reader.u64(session.committed_through) ||
        !reader.u64(result_count) || session.token.client.nil() ||
        session.token.fencing_epoch == 0 || session_reserved != 0 ||
        (state != static_cast<std::uint8_t>(SessionState::active) &&
         state != static_cast<std::uint8_t>(SessionState::tombstoned)) ||
        !valid_reason(reason) || session.ack_floor > session.committed_through ||
        result_count > kMaximumCheckpointRecords - total_results) {
      return Result<StateMachine>::failure(corrupt("session record is invalid"));
    }
    session.state = static_cast<SessionState>(state);
    session.fence_reason = static_cast<FenceReason>(reason);
    total_results += result_count;
    const auto epoch = machine.client_epochs_.find(session.token.client);
    if (epoch == machine.client_epochs_.end() ||
        epoch->second < session.token.fencing_epoch ||
        (session.state == SessionState::active &&
         (epoch->second != session.token.fencing_epoch ||
          session.expires_at <= machine.now_))) {
      return Result<StateMachine>::failure(
          corrupt("session fencing epoch is invalid"));
    }
    for (std::uint64_t result_index = 0; result_index != result_count;
         ++result_index) {
      std::uint64_t sequence{};
      StoredResult result;
      std::uint32_t outcome{};
      if (!reader.u64(sequence) || !reader.u64(result.commit_index) ||
          !reader.u32(outcome) ||
          !reader.bytes(result.mutation,
                        machine.configuration_.maximum_request_bytes) ||
          !reader.bytes(result.result,
                        machine.configuration_.maximum_result_bytes) ||
          sequence == 0 || sequence > session.committed_through ||
          result.commit_index == 0 || result.commit_index > machine.last_commit_index_ ||
          (outcome != static_cast<std::uint32_t>(Errc::ok) &&
           outcome != static_cast<std::uint32_t>(Errc::result_too_large)) ||
          (outcome == static_cast<std::uint32_t>(Errc::result_too_large) &&
           !result.result.empty()) ||
          !session.results.emplace(sequence, std::move(result)).second) {
        return Result<StateMachine>::failure(
            corrupt("stored result is invalid"));
      }
      session.results.find(sequence)->second.outcome =
          static_cast<Errc>(outcome);
    }
    const auto unacked = session.committed_through - session.ack_floor;
    const auto first_unacked = session.results.upper_bound(session.ack_floor);
    if (unacked > machine.configuration_.result_window_capacity ||
        static_cast<std::uint64_t>(
            std::distance(first_unacked, session.results.end())) != unacked ||
        !machine.sessions_.emplace(session.token, std::move(session)).second) {
      return Result<StateMachine>::failure(
          corrupt("result window is not contiguous"));
    }
  }
  if (!reader.empty()) {
    return Result<StateMachine>::failure(
        corrupt("checkpoint has trailing state"));
  }
  for (const auto& [client, epoch] : machine.client_epochs_) {
    if (!machine.sessions_.contains(SessionToken{client, epoch})) {
      return Result<StateMachine>::failure(
          corrupt("current client incarnation is missing"));
    }
  }
  return Result<StateMachine>::success(std::move(machine));
}

}  // namespace harnessfs::session
