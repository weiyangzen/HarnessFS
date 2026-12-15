#include "harnessfs/session/session.hpp"

#include "harnessfs/platform/crypto/crc32c.hpp"
#include "harnessfs/platform/crypto/random.hpp"
#include "harnessfs/platform/crypto/types.hpp"
#include "harnessfs/platform/wal/checkpoint.hpp"
#include "harnessfs/platform/wal/superblock.hpp"
#include "harnessfs/platform/wal/wal_log.hpp"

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

enum class WalOp : std::uint32_t {
  open_session = 1,
  renew_session = 2,
  advance_term = 3,
  advance_time = 4,
  fence_session = 5,
  apply_result = 6,
  acknowledge = 7,
  compact_acked = 8,
  init_meta = 9,
};

constexpr std::uint32_t kSuperblockMagic = 0x42534648U;  // HFSB
constexpr std::uint16_t kSuperblockVersion = 1;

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
  const auto rng = platform::crypto::random_u64();
  if (!rng) {
    return Result<SessionToken>::failure(
        failure(Errc::crypto_failure, "CSPRNG failure generating fencing epoch"));
  }
  const std::uint64_t delta = (rng.value() & 0xFFFFFFFFULL) | 1ULL;
  if (previous_epoch > std::numeric_limits<std::uint64_t>::max() - delta) {
    return Result<SessionToken>::failure(
        failure(Errc::counter_exhausted, "session epoch exhausted"));
  }
  return open_session_with_epoch(client, expires_at, commit_index,
                                 previous_epoch + delta);
}

Result<SessionToken> StateMachine::open_session_with_epoch(
    ClientId client, std::uint64_t expires_at, CommitIndex commit_index,
    std::uint64_t fencing_epoch) {
  if (client.nil() || fencing_epoch == 0) {
    return Result<SessionToken>::failure(
        failure(Errc::invalid_argument, "invalid session token parameters"));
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
  if (fencing_epoch <= previous_epoch) {
    return Result<SessionToken>::failure(
        failure(Errc::stale_term, "fencing epoch must strictly advance",
                previous_epoch, fencing_epoch));
  }
  if (previous_epoch != 0) {
    const SessionToken old{client, previous_epoch};
    auto found = sessions_.find(old);
    if (found != sessions_.end()) {
      fence_internal(found->second, FenceReason::replaced);
    }
  }
  const SessionToken token{client, fencing_epoch};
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
  // SEC-004: Enforce fencing, expiry liveness, and term monotonicity BEFORE
  // consulting the idempotency cache so a tombstoned, expired, or stale-term
  // session replaying a cached request_id fails closed.
  if (session.state == SessionState::tombstoned) {
    return Result<Reply>::failure(
        failure(Errc::session_fenced, "session is tombstoned",
                session.committed_through,
                static_cast<std::uint64_t>(session.fence_reason)));
  }
  if (now_ >= session.expires_at) {
    return Result<Reply>::failure(
        failure(Errc::session_fenced, "session is expired",
                session.committed_through, session.expires_at));
  }
  if (request.term != term_) {
    return Result<Reply>::failure(
        failure(Errc::stale_term, "request authority is from another term",
                term_, request.term));
  }
  const auto existing = session.results.find(request.sequence);
  if (existing != session.results.end()) {
    if (existing->second.mutation.size() != request.mutation.size() ||
        !platform::crypto::constant_time_equal(existing->second.mutation,
                                                 request.mutation)) {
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

Status StateMachine::apply_recorded_result(const Request& request,
                                           CommitIndex commit_index,
                                           Errc outcome, Bytes result) {
  auto found = sessions_.find(request.session);
  if (found == sessions_.end()) {
    return failure(Errc::unknown_session, "unknown session");
  }
  auto& session = found->second;
  if (session.state == SessionState::tombstoned || now_ >= session.expires_at) {
    return failure(Errc::session_fenced, "session is fenced");
  }
  if (request.term != term_) {
    return failure(Errc::stale_term, "request term mismatch");
  }
  if (request.sequence != session.committed_through + 1) {
    return failure(Errc::out_of_order, "sequence mismatch during replay");
  }
  if (const auto status = validate_commit(commit_index); !status) {
    return status;
  }
  StoredResult stored{request.mutation, commit_index, outcome, std::move(result)};
  session.results.emplace(request.sequence, std::move(stored));
  session.committed_through = request.sequence;
  last_commit_index_ = commit_index;
  return Status::success();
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
  put_u32(output, platform::crypto::crc32c(output));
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
  if (!checksum_reader.u32(expected_crc) ||
      expected_crc != platform::crypto::crc32c(payload)) {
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

struct WalSessionStore::Impl {
  StateMachine sm;
  std::unique_ptr<platform::wal::DualSlotSuperblock> superblock;
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::uint64_t sb_generation{0};
  std::uint64_t checkpoint_lsn{0};

  static Bytes encode_superblock(std::uint64_t ckpt_lsn) {
    Bytes out;
    put_u32(out, kSuperblockMagic);
    put_u16(out, kSuperblockVersion);
    put_u16(out, 0);
    put_u64(out, ckpt_lsn);
    return out;
  }

  static bool decode_superblock(std::span<const std::byte> data,
                                std::uint64_t& ckpt_lsn) {
    Reader r(data);
    std::uint32_t magic{};
    std::uint16_t ver{}, res{};
    return r.u32(magic) && magic == kSuperblockMagic && r.u16(ver) &&
           ver == kSuperblockVersion && r.u16(res) && res == 0 &&
           r.u64(ckpt_lsn) && r.empty();
  }

  bool append(WalOp op, const Bytes& payload) {
    return static_cast<bool>(
        wal->append(static_cast<std::uint32_t>(op), payload));
  }
};

WalSessionStore::WalSessionStore(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
WalSessionStore::~WalSessionStore() = default;
WalSessionStore::WalSessionStore(WalSessionStore&&) noexcept = default;
WalSessionStore& WalSessionStore::operator=(WalSessionStore&&) noexcept = default;

Result<std::unique_ptr<WalSessionStore>> WalSessionStore::open(
    const std::filesystem::path& dir, Configuration configuration,
    Term initial_term, std::uint64_t initial_time) {
  using Res = Result<std::unique_ptr<WalSessionStore>>;
  auto initial = StateMachine::create(configuration, initial_term, initial_time);
  if (!initial) return Res::failure(initial.status);
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return Res::failure(failure(Errc::io_error, "create dir failed"));

  auto impl = std::make_unique<Impl>();
  impl->sm = std::move(initial.value);
  auto sb_res = platform::wal::DualSlotSuperblock::open(dir);
  if (!sb_res) return Res::failure(failure(Errc::io_error, "open sb failed"));
  impl->superblock = std::move(sb_res.value());
  auto sb_state = impl->superblock->load();
  if (!sb_state) return Res::failure(failure(Errc::corrupt_checkpoint, "load sb"));
  if (sb_state.value().has_value()) {
    impl->sb_generation = sb_state.value()->generation;
    if (!Impl::decode_superblock(sb_state.value()->payload, impl->checkpoint_lsn)) {
      return Res::failure(failure(Errc::corrupt_checkpoint, "corrupt sb"));
    }
  }
  auto ckpt_res = platform::wal::CheckpointStore::open(dir);
  if (!ckpt_res) return Res::failure(failure(Errc::io_error, "open ckpt failed"));
  impl->checkpoint = std::move(ckpt_res.value());
  auto ckpt_img = impl->checkpoint->load();
  if (!ckpt_img) return Res::failure(failure(Errc::corrupt_checkpoint, "load ckpt"));
  if (ckpt_img.value().has_value()) {
    auto restored = StateMachine::restore(ckpt_img.value()->payload);
    if (!restored) return Res::failure(restored.status);
    impl->sm = std::move(restored.value);
    impl->checkpoint_lsn = std::max(impl->checkpoint_lsn, ckpt_img.value()->lsn);
  }

  platform::wal::WalOptions wal_opts;
  wal_opts.initial_base_lsn = impl->checkpoint_lsn;
  auto replay_cb = [&](const platform::wal::WalRecordView& rec)
      -> platform::wal::Status {
    if (rec.lsn <= impl->checkpoint_lsn) return platform::wal::Status::success();
    Reader r(rec.payload);
    bool ok = false;
    switch (static_cast<WalOp>(rec.record_type)) {
      case WalOp::open_session: {
        ClientId c;
        std::uint64_t exp{}, ci{}, ep{};
        ok = r.client(c) && r.u64(exp) && r.u64(ci) && r.u64(ep) &&
             r.empty() && static_cast<bool>(impl->sm.open_session_with_epoch(c, exp, ci, ep));
        break;
      }
      case WalOp::renew_session: {
        SessionToken t;
        std::uint64_t exp{}, ci{};
        ok = r.client(t.client) && r.u64(t.fencing_epoch) && r.u64(exp) &&
             r.u64(ci) && r.empty() && static_cast<bool>(impl->sm.renew_session(t, exp, ci));
        break;
      }
      case WalOp::advance_term: {
        Term term{};
        std::uint64_t ci{};
        ok = r.u64(term) && r.u64(ci) && r.empty() &&
             static_cast<bool>(impl->sm.advance_term(term, ci));
        break;
      }
      case WalOp::advance_time: {
        std::uint64_t prop{}, ci{};
        ok = r.u64(prop) && r.u64(ci) && r.empty() &&
             static_cast<bool>(impl->sm.advance_time(prop, ci));
        break;
      }
      case WalOp::fence_session: {
        SessionToken t;
        std::uint8_t reason{};
        std::uint64_t ci{};
        ok = r.client(t.client) && r.u64(t.fencing_epoch) && r.u8(reason) &&
             r.u64(ci) && r.empty() &&
             static_cast<bool>(impl->sm.fence_session(t, static_cast<FenceReason>(reason), ci));
        break;
      }
      case WalOp::apply_result: {
        Request req;
        std::uint64_t ci{};
        std::uint32_t out{};
        Bytes res;
        ok = r.client(req.session.client) && r.u64(req.session.fencing_epoch) &&
             r.u64(req.sequence) && r.u64(req.term) &&
             r.bytes(req.mutation, impl->sm.configuration().maximum_request_bytes) &&
             r.u64(ci) && r.u32(out) &&
             r.bytes(res, impl->sm.configuration().maximum_result_bytes) &&
             r.empty() &&
             static_cast<bool>(impl->sm.apply_recorded_result(
                 req, ci, static_cast<Errc>(out), std::move(res)));
        break;
      }
      case WalOp::acknowledge: {
        SessionToken t;
        std::uint64_t fl{}, ci{};
        ok = r.client(t.client) && r.u64(t.fencing_epoch) && r.u64(fl) &&
             r.u64(ci) && r.empty() &&
             static_cast<bool>(impl->sm.acknowledge(t, fl, ci));
        break;
      }
      case WalOp::compact_acked: {
        SessionToken t;
        std::uint64_t ci{};
        ok = r.client(t.client) && r.u64(t.fencing_epoch) && r.u64(ci) &&
             r.empty() && static_cast<bool>(impl->sm.compact_acked(t, ci));
        break;
      }
      case WalOp::init_meta: {
        Term init_term{};
        std::uint64_t init_now{};
        ok = r.u64(init_term) && r.u64(init_now) && r.empty() && init_term != 0;
        if (ok && !ckpt_img.value().has_value() &&
            impl->sm.last_commit_index() == 0 && impl->sm.session_count() == 0) {
          auto reinit = StateMachine::create(configuration, init_term, init_now);
          ok = static_cast<bool>(reinit);
          if (ok) impl->sm = std::move(reinit.value);
        }
        break;
      }
    }
    return ok ? platform::wal::Status::success()
              : platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal);
  };

  auto wal_res = platform::wal::WalLog::open(dir, wal_opts, replay_cb);
  if (!wal_res) return Res::failure(failure(Errc::io_error, "open wal failed"));
  impl->wal = std::move(wal_res.value());
  if (!ckpt_img.value().has_value() && impl->wal->recovery_info().valid_records == 0) {
    Bytes meta;
    put_u64(meta, initial_term);
    put_u64(meta, initial_time);
    if (!impl->append(WalOp::init_meta, meta)) {
      return Res::failure(failure(Errc::io_error, "WAL init meta failed"));
    }
  }
  return Res::success(
      std::unique_ptr<WalSessionStore>(new WalSessionStore(std::move(impl))));
}

const StateMachine& WalSessionStore::state() const noexcept { return impl_->sm; }

Result<SessionToken> WalSessionStore::open_session(ClientId client,
                                                   std::uint64_t expires_at,
                                                   CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  auto opened = candidate.open_session(client, expires_at, commit_index);
  if (!opened) return opened;
  Bytes payload;
  put_client(payload, client);
  put_u64(payload, expires_at);
  put_u64(payload, commit_index);
  put_u64(payload, opened.value.fencing_epoch);
  if (!impl_->append(WalOp::open_session, payload)) {
    return Result<SessionToken>::failure(failure(Errc::io_error, "WAL append failed"));
  }
  impl_->sm = std::move(candidate);
  return opened;
}

Status WalSessionStore::renew_session(SessionToken token,
                                      std::uint64_t expires_at,
                                      CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  if (auto st = candidate.renew_session(token, expires_at, commit_index); !st) return st;
  Bytes payload;
  put_client(payload, token.client);
  put_u64(payload, token.fencing_epoch);
  put_u64(payload, expires_at);
  put_u64(payload, commit_index);
  if (!impl_->append(WalOp::renew_session, payload)) return failure(Errc::io_error, "WAL append failed");
  impl_->sm = std::move(candidate);
  return Status::success();
}

Status WalSessionStore::advance_term(Term proposed, CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  if (auto st = candidate.advance_term(proposed, commit_index); !st) return st;
  Bytes payload;
  put_u64(payload, proposed);
  put_u64(payload, commit_index);
  if (!impl_->append(WalOp::advance_term, payload)) return failure(Errc::io_error, "WAL append failed");
  impl_->sm = std::move(candidate);
  return Status::success();
}

Result<std::vector<SessionToken>> WalSessionStore::advance_time(
    std::uint64_t proposed, CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  auto res = candidate.advance_time(proposed, commit_index);
  if (!res) return res;
  if (proposed > impl_->sm.now()) {
    Bytes payload;
    put_u64(payload, proposed);
    put_u64(payload, commit_index);
    if (!impl_->append(WalOp::advance_time, payload)) {
      return Result<std::vector<SessionToken>>::failure(failure(Errc::io_error, "WAL append failed"));
    }
    impl_->sm = std::move(candidate);
  }
  return res;
}

Result<bool> WalSessionStore::fence_session(SessionToken token, FenceReason reason,
                                            CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  auto res = candidate.fence_session(token, reason, commit_index);
  if (!res || !res.value) return res;
  Bytes payload;
  put_client(payload, token.client);
  put_u64(payload, token.fencing_epoch);
  put_u8(payload, static_cast<std::uint8_t>(reason));
  put_u64(payload, commit_index);
  if (!impl_->append(WalOp::fence_session, payload)) {
    return Result<bool>::failure(failure(Errc::io_error, "WAL append failed"));
  }
  impl_->sm = std::move(candidate);
  return res;
}

Result<Reply> WalSessionStore::apply(
    const Request& request, CommitIndex commit_index,
    const StateMachine::MutationExecutor& execute) {
  StateMachine candidate = impl_->sm;
  auto res = candidate.apply(request, commit_index, execute);
  const bool store_oversized =
      !res && res.status.code == Errc::result_too_large &&
      candidate.last_commit_index() > impl_->sm.last_commit_index();
  if ((res && res.value.disposition == Disposition::committed) || store_oversized) {
    Bytes payload;
    put_client(payload, request.session.client);
    put_u64(payload, request.session.fencing_epoch);
    put_u64(payload, request.sequence);
    put_u64(payload, request.term);
    put_bytes(payload, request.mutation);
    put_u64(payload, commit_index);
    put_u32(payload, static_cast<std::uint32_t>(
                         store_oversized ? Errc::result_too_large : Errc::ok));
    put_bytes(payload, store_oversized ? std::span<const std::byte>{}
                                       : std::span<const std::byte>{res.value.result});
    if (!impl_->append(WalOp::apply_result, payload)) {
      return Result<Reply>::failure(failure(Errc::io_error, "WAL append failed"));
    }
    impl_->sm = std::move(candidate);
  }
  return res;
}

Result<bool> WalSessionStore::acknowledge(SessionToken token,
                                          std::uint64_t proposed_floor,
                                          CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  auto res = candidate.acknowledge(token, proposed_floor, commit_index);
  if (!res || !res.value) return res;
  Bytes payload;
  put_client(payload, token.client);
  put_u64(payload, token.fencing_epoch);
  put_u64(payload, proposed_floor);
  put_u64(payload, commit_index);
  if (!impl_->append(WalOp::acknowledge, payload)) {
    return Result<bool>::failure(failure(Errc::io_error, "WAL append failed"));
  }
  impl_->sm = std::move(candidate);
  return res;
}

Result<std::size_t> WalSessionStore::compact_acked(SessionToken token,
                                                   CommitIndex commit_index) {
  StateMachine candidate = impl_->sm;
  auto res = candidate.compact_acked(token, commit_index);
  if (!res || res.value == 0) return res;
  Bytes payload;
  put_client(payload, token.client);
  put_u64(payload, token.fencing_epoch);
  put_u64(payload, commit_index);
  if (!impl_->append(WalOp::compact_acked, payload)) {
    return Result<std::size_t>::failure(failure(Errc::io_error, "WAL append failed"));
  }
  impl_->sm = std::move(candidate);
  return res;
}

Status WalSessionStore::checkpoint_and_compact() {
  const std::uint64_t lsn = impl_->wal->last_lsn();
  if (!impl_->checkpoint->store(lsn, impl_->sm.term(), impl_->sm.checkpoint())) {
    return failure(Errc::io_error, "failed to store session checkpoint");
  }
  const std::uint64_t next_gen = impl_->sb_generation + 1;
  if (!impl_->superblock->commit(next_gen, Impl::encode_superblock(lsn))) {
    return failure(Errc::io_error, "failed to commit session superblock");
  }
  impl_->sb_generation = next_gen;
  impl_->checkpoint_lsn = lsn;
  return impl_->wal->reset_for_checkpoint(lsn)
             ? Status::success()
             : failure(Errc::io_error, "failed to reset session WAL");
}

Status WalSessionStore::close() noexcept {
  if (!impl_) return Status::success();
  if (impl_->wal) (void)impl_->wal->close();
  if (impl_->checkpoint) (void)impl_->checkpoint->close();
  if (impl_->superblock) (void)impl_->superblock->close();
  return Status::success();
}

}  // namespace harnessfs::session
