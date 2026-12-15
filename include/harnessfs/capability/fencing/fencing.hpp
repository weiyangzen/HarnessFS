#pragma once

#include "harnessfs/capability/token/token.hpp"
#include "harnessfs/platform/ports/raft_log_port.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::capability::fencing {

using WriteEpoch = std::uint64_t;

// V1 capability tokens carry the write epoch in the first eight bytes of the
// signed token ID and an issuer-chosen nonce in the remaining eight. This
// gives every action-specific token an explicit, authenticated epoch binding
// without widening the canonical capability format.
[[nodiscard]] token::TokenId epoch_token_id(WriteEpoch epoch,
                                            std::uint64_t nonce) noexcept;

enum class Action : std::uint8_t {
  cached_read = 1,
  write = 2,
  repair = 3,
  deletion = 4,
  publication = 5,
};

enum class Decision : std::uint8_t { deny = 0, allow = 1 };

enum class Errc : std::uint8_t {
  ok = 0,
  invalid_argument,
  invalid_configuration,
  invalid_commit_proof,
  stale_commit,
  stale_term,
  no_quorum,
  stale_session,
  session_expired,
  callback_unavailable,
  stale_callback_generation,
  lease_conflict,
  stale_epoch,
  lease_expired,
  counter_exhausted,
  corrupt_checkpoint,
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

template <class T>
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
  token::ClusterId cluster{};
  std::uint32_t voter_count{};
  std::uint64_t configuration_epoch{};
  std::uint64_t maximum_callback_silence_seconds{};
  platform::ports::AuthorityScope scope{};
};

// A CommitProof is authenticated against RaftLogPort::QuorumProver before
// any session or write-epoch authority is granted.
struct CommitProof {
  session::Term term{};
  session::CommitIndex index{};
  std::uint64_t configuration_epoch{};
  std::uint32_t voter_count{};
  std::uint32_t acknowledgements{};
  std::uint64_t lease_deadline_boottime_ns{};
};

struct Lease {
  token::ObjectId object{};
  session::SessionToken session{};
  session::Term term{};
  WriteEpoch epoch{};
  std::uint64_t expires_at_unix_seconds{};

  friend bool operator==(const Lease&, const Lease&) = default;
};

struct CallbackConnection {
  session::SessionToken session{};
  std::uint64_t generation{};

  friend bool operator==(const CallbackConnection&,
                         const CallbackConnection&) = default;
};

// The capability is signed by capability::token. The remaining fields bind it
// to the current Raft/session/write-epoch and callback-channel authority.
struct Credential {
  token::PrincipalId principal{};
  token::ObjectId object{};
  session::SessionToken session{};
  session::Term term{};
  WriteEpoch epoch{};
  std::uint64_t callback_generation{};
  Action action{};
  std::vector<std::byte> capability;
};

// Authority is a single-threaded deterministic Raft-state-machine component.
// observe_voters, callback methods, and advance_time are local fail-closed
// observations; they can remove authority but cannot grant it. Every granting
// transition requires a fresh CommitProof.
class Authority final {
 public:
  [[nodiscard]] static Result<Authority> create(
      Configuration configuration, token::Verifier verifier,
      const platform::ports::QuorumProver* prover,
      std::uint64_t initial_time_unix_seconds = 0,
      std::function<std::uint64_t()> boottime_clock_ns = {});

  [[nodiscard]] const Configuration& configuration() const noexcept;
  [[nodiscard]] session::Term term() const noexcept;
  [[nodiscard]] session::CommitIndex last_commit_index() const noexcept;
  [[nodiscard]] std::uint64_t now() const noexcept;
  [[nodiscard]] bool quorum_confirmed() const noexcept;

  // Seeing a minority immediately and permanently revokes current local
  // sessions, callbacks, cached-read authority, and write epochs. Merely seeing
  // peers again does not restore authority; a committed transition is needed.
  [[nodiscard]] Status observe_voters(std::uint32_t available_voters);
  [[nodiscard]] Status commit_barrier(const CommitProof& proof);

  [[nodiscard]] Status commit_session(
      session::SessionToken session, std::uint64_t expires_at_unix_seconds,
      const CommitProof& proof);
  [[nodiscard]] Status renew_session(
      session::SessionToken session, std::uint64_t expires_at_unix_seconds,
      const CommitProof& proof);

  [[nodiscard]] Result<CallbackConnection> connect_callbacks(
      session::SessionToken session, std::uint64_t generation);
  [[nodiscard]] Result<bool> receive_callback(
      CallbackConnection connection, std::uint64_t sequence);
  [[nodiscard]] Result<bool> report_callback_loss(
      CallbackConnection connection);
  [[nodiscard]] Status advance_time(std::uint64_t now_unix_seconds);

  [[nodiscard]] Result<Lease> commit_lease(
      session::SessionToken session, token::ObjectId object,
      std::uint64_t expires_at_unix_seconds, const CommitProof& proof);
  [[nodiscard]] Status commit_release(const Lease& lease,
                                      const CommitProof& proof);

  [[nodiscard]] Decision authorize(
      const Credential& credential) const noexcept;

  template <class Operation>
    requires std::invocable<Operation>
  Decision authorize_and_apply(const Credential& credential,
                               Operation&& operation) const {
    const auto decision = authorize(credential);
    if (decision == Decision::deny) return decision;
    std::invoke(std::forward<Operation>(operation));
    return Decision::allow;
  }

  // Durable state includes monotonic session and object-epoch counters. Local
  // quorum/callback authority is intentionally absent: restore starts fenced
  // and requires a newer committed session and epoch before granting access.
  [[nodiscard]] std::vector<std::byte> checkpoint() const;
  [[nodiscard]] static Result<Authority> restore(
      std::span<const std::byte> checkpoint, token::Verifier verifier,
      const platform::ports::QuorumProver* prover,
      std::function<std::uint64_t()> boottime_clock_ns = {});

 private:
  friend class WalFencingStore;

  struct SessionRecord {
    session::SessionToken token;
    std::uint64_t expires_at{};
    bool locally_fenced{true};
  };
  struct CallbackRecord {
    CallbackConnection connection;
    std::uint64_t maximum_generation{};
    std::uint64_t last_sequence{};
    std::uint64_t deadline{};
    bool healthy{};
  };
  struct LeaseRecord {
    WriteEpoch last_epoch{};
    std::optional<Lease> current;
    bool revoked{true};
  };

  Configuration configuration_;
  token::Verifier verifier_;
  const platform::ports::QuorumProver* prover_{nullptr};
  std::function<std::uint64_t()> boottime_clock_ns_{};
  session::Term term_{};
  session::CommitIndex last_commit_index_{};
  std::uint64_t now_{};
  bool quorum_confirmed_{};
  std::map<session::ClientId, SessionRecord> sessions_;
  std::map<session::ClientId, CallbackRecord> callbacks_;
  std::map<token::ObjectId, LeaseRecord> leases_;

  [[nodiscard]] platform::ports::AuthorityScope effective_scope() const noexcept;
  [[nodiscard]] Status validate_proof(const CommitProof& proof) const;
  void accept_proof(const CommitProof& proof);
  [[nodiscard]] Status require_session(
      session::SessionToken session) const;
  [[nodiscard]] Status require_callback(
      session::SessionToken session) const;
  void fence_session(session::ClientId client);
};

// Crash-safe WAL + CheckpointStore + DualSlotSuperblock wrapper for
// fencing::Authority durability across daemon restarts.
class WalFencingStore final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<WalFencingStore>> open(
      const std::filesystem::path& dir, Configuration configuration,
      token::Verifier verifier, const platform::ports::QuorumProver* prover,
      std::uint64_t initial_time_unix_seconds = 0,
      std::function<std::uint64_t()> boottime_clock_ns = {});

  ~WalFencingStore();
  WalFencingStore(const WalFencingStore&) = delete;
  WalFencingStore& operator=(const WalFencingStore&) = delete;
  WalFencingStore(WalFencingStore&&) noexcept;
  WalFencingStore& operator=(WalFencingStore&&) noexcept;

  [[nodiscard]] const Authority& authority() const noexcept;
  [[nodiscard]] Authority& mutable_authority() noexcept;

  [[nodiscard]] Status commit_barrier(const CommitProof& proof);
  [[nodiscard]] Status commit_session(session::SessionToken session,
                                      std::uint64_t expires_at_unix_seconds,
                                      const CommitProof& proof);
  [[nodiscard]] Status renew_session(session::SessionToken session,
                                     std::uint64_t expires_at_unix_seconds,
                                     const CommitProof& proof);
  [[nodiscard]] Result<Lease> commit_lease(
      session::SessionToken session, token::ObjectId object,
      std::uint64_t expires_at_unix_seconds, const CommitProof& proof);
  [[nodiscard]] Status commit_release(const Lease& lease,
                                      const CommitProof& proof);
  [[nodiscard]] Status advance_time(std::uint64_t now_unix_seconds);
  [[nodiscard]] Status checkpoint_and_compact();
  [[nodiscard]] Status close() noexcept;

 private:
  struct Impl;
  explicit WalFencingStore(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::capability::fencing
