#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::raft::core {

using NodeId = std::uint64_t;
using Term = std::uint64_t;
using LogIndex = std::uint64_t;
using Bytes = std::vector<std::uint8_t>;

enum class Errc {
  ok = 0,
  invalid_argument,
  io_error,
  corrupt_journal,
  stale_term,
  not_leader,
  vote_denied,
  log_mismatch,
  committed_conflict,
  quorum_unavailable,
  size_limit,
};

struct Status {
  Errc code{Errc::ok};
  std::string message;

  [[nodiscard]] static Status success() { return {}; }
  [[nodiscard]] static Status failure(Errc code, std::string message) {
    return Status{code, std::move(message)};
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
    return Result{Status::success(), std::move(value)};
  }
  [[nodiscard]] static Result failure(Errc code, std::string message) {
    return Result{Status::failure(code, std::move(message)), {}};
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(status);
  }
};

struct LogEntry {
  LogIndex index{};
  Term term{};
  Bytes command;

  friend bool operator==(const LogEntry&, const LogEntry&) = default;
};

struct HardState {
  Term current_term{};
  std::optional<NodeId> voted_for;

  friend bool operator==(const HardState&, const HardState&) = default;
};

struct JournalIdentity {
  NodeId self_id{};
  NodeId peer_id{};
  std::vector<NodeId> voters{};
  std::uint16_t quorum_size{2};
  bool edition_five_voter_admitted{false};

  friend bool operator==(const JournalIdentity&, const JournalIdentity&) = default;
};

enum class Role { follower, pre_candidate, candidate, leader };

struct VoteRequest {
  Term term{};
  NodeId candidate_id{};
  LogIndex last_log_index{};
  Term last_log_term{};
};

struct VoteResponse {
  Term term{};
  NodeId voter_id{};
  bool granted{};
};

struct AppendRequest {
  Term term{};
  NodeId leader_id{};
  LogIndex previous_log_index{};
  Term previous_log_term{};
  std::vector<LogEntry> entries;
  LogIndex leader_commit{};
};

struct AppendResponse {
  Term term{};
  NodeId voter_id{};
  bool success{};
  LogIndex match_index{};
  LogIndex conflict_index{};
  Errc reason{Errc::ok};
};

// A single-node durable journal. Every successful mutating method has flushed
// its record to stable storage before returning. On open, an incomplete final
// record is removed; corruption before the final record fails closed.
class DurableLog {
 public:
  static constexpr std::size_t kMaximumCommandBytes = 4U * 1024U * 1024U;
  static constexpr std::size_t kMaximumRecordBytes = 16U * 1024U * 1024U;

  [[nodiscard]] static Result<std::unique_ptr<DurableLog>> open(
      const std::filesystem::path& path);
  ~DurableLog();

  DurableLog(const DurableLog&) = delete;
  DurableLog& operator=(const DurableLog&) = delete;

  [[nodiscard]] const HardState& hard_state() const noexcept;
  [[nodiscard]] std::optional<JournalIdentity> identity() const noexcept;
  [[nodiscard]] const std::vector<LogEntry>& entries() const noexcept;
  [[nodiscard]] LogIndex base_index() const noexcept;
  [[nodiscard]] Term base_term() const noexcept;
  [[nodiscard]] LogIndex commit_index() const noexcept;
  [[nodiscard]] LogIndex last_index() const noexcept;
  [[nodiscard]] Term last_term() const noexcept;
  [[nodiscard]] std::optional<Term> term_at(LogIndex index) const noexcept;
  [[nodiscard]] std::optional<LogEntry> entry_at(LogIndex index) const noexcept;
  [[nodiscard]] bool is_healthy() const noexcept;
  [[nodiscard]] std::uint64_t wal_file_size() const noexcept;

  [[nodiscard]] Status persist_hard_state(const HardState& state);
  // Permanently binds a pristine journal to one ordered voter membership.
  [[nodiscard]] Status bind_identity(JournalIdentity identity);
  [[nodiscard]] Status append(const std::vector<LogEntry>& entries);
  [[nodiscard]] Status truncate_suffix(LogIndex first_removed);
  [[nodiscard]] Status persist_commit(LogIndex index);
  [[nodiscard]] Status compact_prefix(LogIndex compact_through_index,
                                      Term compact_through_term);
  [[nodiscard]] Status install_snapshot_state(
      LogIndex snapshot_index, Term snapshot_term,
      std::optional<JournalIdentity> updated_identity = std::nullopt);

 private:
  struct Impl;
  explicit DurableLog(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

struct Configuration {
  NodeId self_id{};
  NodeId peer_id{};
  std::filesystem::path journal_path;
};

// Deterministic Raft protocol core for exactly two voters. It contains no
// timers or transport: callers deliver the returned RPCs. A proposal is only a
// durable, uncommitted log append; it becomes a mutation eligible for state-
// machine application only after handle_append_response durably advances the
// commit index using the peer's acknowledgement.
class Node {
 public:
  [[nodiscard]] static Result<std::unique_ptr<Node>> open(
      Configuration configuration);
  ~Node();

  Node(const Node&) = delete;
  Node& operator=(const Node&) = delete;

  [[nodiscard]] NodeId id() const noexcept;
  [[nodiscard]] NodeId peer_id() const noexcept;
  [[nodiscard]] Role role() const noexcept;
  [[nodiscard]] Term current_term() const noexcept;
  [[nodiscard]] std::optional<NodeId> voted_for() const noexcept;
  [[nodiscard]] LogIndex last_log_index() const noexcept;
  [[nodiscard]] Term last_log_term() const noexcept;
  [[nodiscard]] LogIndex commit_index() const noexcept;
  [[nodiscard]] bool peer_available() const noexcept;
  [[nodiscard]] bool has_quorum() const noexcept;

  [[nodiscard]] Result<VoteRequest> begin_election();
  [[nodiscard]] Result<VoteResponse> handle_vote_request(
      const VoteRequest& request);
  [[nodiscard]] Status handle_vote_response(const VoteResponse& response);

  [[nodiscard]] Result<LogEntry> propose(Bytes command);
  [[nodiscard]] Result<AppendRequest> make_append_request(
      LogIndex next_index, std::size_t maximum_entries = 256) const;
  [[nodiscard]] Result<AppendResponse> handle_append_request(
      const AppendRequest& request);
  [[nodiscard]] Result<std::vector<LogEntry>> handle_append_response(
      const AppendResponse& response);

  // Reports a transport/liveness failure. A known-lost second voter prevents
  // even staging a new local proposal until a current-term response is seen.
  void observe_peer_unavailable() noexcept;

  // Supplies the durable committed suffix used to replay a state machine.
  [[nodiscard]] Result<std::vector<LogEntry>> committed_entries_after(
      LogIndex applied_index) const;

 private:
  struct Impl;
  explicit Node(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::raft::core
