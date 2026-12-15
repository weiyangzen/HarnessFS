#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::session {

using Bytes = std::vector<std::byte>;
using Term = std::uint64_t;
using CommitIndex = std::uint64_t;

struct ClientId {
  std::array<std::uint8_t, 16> bytes{};

  [[nodiscard]] bool nil() const noexcept;
  friend auto operator<=>(const ClientId&, const ClientId&) = default;
};

struct SessionToken {
  ClientId client;
  std::uint64_t fencing_epoch{};

  friend auto operator<=>(const SessionToken&, const SessionToken&) = default;
};

enum class FenceReason : std::uint8_t {
  expired = 1,
  callback_lost = 2,
  administrative = 3,
  replaced = 4,
};

enum class SessionState : std::uint8_t { active = 1, tombstoned = 2 };
enum class Disposition : std::uint8_t { committed = 1, replayed = 2 };

enum class Errc {
  ok = 0,
  invalid_argument,
  invalid_configuration,
  invalid_commit_index,
  invalid_term,
  time_went_backwards,
  counter_exhausted,
  unknown_session,
  session_fenced,
  stale_term,
  invalid_sequence,
  out_of_order,
  conflicting_retry,
  acknowledged,
  window_full,
  ack_regressed,
  ack_beyond_committed,
  request_too_large,
  result_too_large,
  corrupt_checkpoint,
  crypto_failure,
  io_error,
};

struct Status {
  Errc code{Errc::ok};
  std::string message;
  std::uint64_t current{};
  std::uint64_t proposed{};

  [[nodiscard]] static Status success() { return {}; }
  [[nodiscard]] static Status failure(Errc code, std::string message,
                                      std::uint64_t current = 0,
                                      std::uint64_t proposed = 0) {
    return {code, std::move(message), current, proposed};
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return code == Errc::ok;
  }
};

template <typename T>
struct Result {
  Status status;
  T value{};

  [[nodiscard]] static Result success(T value) {
    return {Status::success(), std::move(value)};
  }
  [[nodiscard]] static Result failure(Status status) {
    return {std::move(status), {}};
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(status);
  }
};

struct Configuration {
  std::uint64_t result_window_capacity{1024};
  std::size_t maximum_request_bytes{1024U * 1024U};
  std::size_t maximum_result_bytes{1024U * 1024U};
};

struct Request {
  SessionToken session;
  std::uint64_t sequence{};
  Term term{};
  Bytes mutation;

  friend bool operator==(const Request&, const Request&) = default;
};

struct Reply {
  std::uint64_t sequence{};
  CommitIndex commit_index{};
  Disposition disposition{Disposition::committed};
  Bytes result;

  friend bool operator==(const Reply&, const Reply&) = default;
};

struct SessionView {
  SessionToken token;
  std::uint64_t expires_at{};
  SessionState state{SessionState::active};
  FenceReason fence_reason{FenceReason::administrative};
  std::uint64_t fenced_at{};
  std::uint64_t ack_floor{};
  std::uint64_t committed_through{};
  std::size_t exact_result_count{};
};

// This is the deterministic session portion of the namespace Raft state
// machine. Each state-changing method is passed the index of the committed
// Raft entry that contains the transition. The mutation executor runs only for
// a new, authorized sequence; its result is retained in the same transition.
// Callers must include their namespace mutation in that enclosing transaction.
class StateMachine {
 public:
  using MutationExecutor =
      std::function<Bytes(std::span<const std::byte> mutation)>;

  [[nodiscard]] static Result<StateMachine> create(
      Configuration configuration, Term initial_term,
      std::uint64_t initial_time = 0);

  [[nodiscard]] const Configuration& configuration() const noexcept;
  [[nodiscard]] Term term() const noexcept;
  [[nodiscard]] std::uint64_t now() const noexcept;
  [[nodiscard]] CommitIndex last_commit_index() const noexcept;
  [[nodiscard]] std::size_t session_count() const noexcept;
  [[nodiscard]] Result<SessionView> session(SessionToken token) const;

  [[nodiscard]] Result<SessionToken> open_session(
      ClientId client, std::uint64_t expires_at, CommitIndex commit_index);
  [[nodiscard]] Status renew_session(SessionToken token,
                                     std::uint64_t expires_at,
                                     CommitIndex commit_index);
  [[nodiscard]] Status advance_term(Term proposed, CommitIndex commit_index);
  [[nodiscard]] Result<std::vector<SessionToken>> advance_time(
      std::uint64_t proposed, CommitIndex commit_index);
  [[nodiscard]] Result<bool> fence_session(SessionToken token,
                                           FenceReason reason,
                                           CommitIndex commit_index);

  // Liveness, fencing, and term monotonicity are enforced BEFORE consulting
  // the idempotency cache: a tombstoned, expired, or stale-term session
  // replaying a cached sequence fails closed (session_fenced / stale_term).
  [[nodiscard]] Result<Reply> apply(const Request& request,
                                    CommitIndex commit_index,
                                    const MutationExecutor& execute);

  // ACK only raises a contiguous floor and is itself a committed transition.
  // Physical compaction is separate so an acknowledged result remains exactly
  // replayable until compact_acked is also committed.
  [[nodiscard]] Result<bool> acknowledge(SessionToken token,
                                         std::uint64_t proposed_floor,
                                         CommitIndex commit_index);
  [[nodiscard]] Result<std::size_t> compact_acked(
      SessionToken token, CommitIndex commit_index);

  // Checkpoints contain active sessions, tombstones, ACK floors, and all exact
  // unacknowledged results. restore validates the complete image and fails
  // closed; this is the representation installed by a successor leader.
  [[nodiscard]] Bytes checkpoint() const;
  [[nodiscard]] static Result<StateMachine> restore(
      std::span<const std::byte> checkpoint);

 private:
  friend class WalSessionStore;

  struct StoredResult {
    Bytes mutation;
    CommitIndex commit_index{};
    Errc outcome{Errc::ok};
    Bytes result;
  };
  struct SessionRecord {
    SessionToken token;
    std::uint64_t expires_at{};
    SessionState state{SessionState::active};
    FenceReason fence_reason{FenceReason::administrative};
    std::uint64_t fenced_at{};
    std::uint64_t ack_floor{};
    std::uint64_t committed_through{};
    std::map<std::uint64_t, StoredResult> results;
  };

  Configuration configuration_;
  Term term_{};
  std::uint64_t now_{};
  CommitIndex last_commit_index_{};
  std::map<ClientId, std::uint64_t> client_epochs_;
  std::map<SessionToken, SessionRecord> sessions_;

  [[nodiscard]] Status validate_commit(CommitIndex commit_index) const;
  [[nodiscard]] Status validate_expiry(std::uint64_t expires_at) const;
  [[nodiscard]] Status require_active(SessionToken token) const;
  void fence_internal(SessionRecord& session, FenceReason reason);
  [[nodiscard]] Result<SessionToken> open_session_with_epoch(
      ClientId client, std::uint64_t expires_at, CommitIndex commit_index,
      std::uint64_t fencing_epoch);
  [[nodiscard]] Status apply_recorded_result(
      const Request& request, CommitIndex commit_index, Errc outcome,
      Bytes result);
};

// Crash-safe WAL + CheckpointStore + DualSlotSuperblock wrapper for
// StateMachine durability across daemon restarts.
class WalSessionStore final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<WalSessionStore>> open(
      const std::filesystem::path& dir, Configuration configuration,
      Term initial_term, std::uint64_t initial_time = 0);

  ~WalSessionStore();
  WalSessionStore(const WalSessionStore&) = delete;
  WalSessionStore& operator=(const WalSessionStore&) = delete;
  WalSessionStore(WalSessionStore&&) noexcept;
  WalSessionStore& operator=(WalSessionStore&&) noexcept;

  [[nodiscard]] const StateMachine& state() const noexcept;

  [[nodiscard]] Result<SessionToken> open_session(
      ClientId client, std::uint64_t expires_at, CommitIndex commit_index);
  [[nodiscard]] Status renew_session(SessionToken token,
                                     std::uint64_t expires_at,
                                     CommitIndex commit_index);
  [[nodiscard]] Status advance_term(Term proposed, CommitIndex commit_index);
  [[nodiscard]] Result<std::vector<SessionToken>> advance_time(
      std::uint64_t proposed, CommitIndex commit_index);
  [[nodiscard]] Result<bool> fence_session(SessionToken token,
                                           FenceReason reason,
                                           CommitIndex commit_index);
  [[nodiscard]] Result<Reply> apply(
      const Request& request, CommitIndex commit_index,
      const StateMachine::MutationExecutor& execute);
  [[nodiscard]] Result<bool> acknowledge(SessionToken token,
                                         std::uint64_t proposed_floor,
                                         CommitIndex commit_index);
  [[nodiscard]] Result<std::size_t> compact_acked(
      SessionToken token, CommitIndex commit_index);
  [[nodiscard]] Status checkpoint_and_compact();
  [[nodiscard]] Status close() noexcept;

 private:
  struct Impl;
  explicit WalSessionStore(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::session
