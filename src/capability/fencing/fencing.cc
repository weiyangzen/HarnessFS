#include "harnessfs/capability/fencing/fencing.hpp"

#include "harnessfs/platform/crypto/crc32c.hpp"
#include "harnessfs/platform/crypto/types.hpp"
#include "harnessfs/platform/wal/checkpoint.hpp"
#include "harnessfs/platform/wal/superblock.hpp"
#include "harnessfs/platform/wal/wal_log.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <string_view>

namespace harnessfs::capability::fencing {
namespace {

constexpr std::uint32_t kCheckpointMagic = 0x46434648U;  // HFCF
constexpr std::uint16_t kCheckpointVersion = 2;
constexpr std::uint32_t kFencingSbMagic = 0x53464348U;  // HCFS
constexpr std::uint16_t kFencingSbVersion = 1;
constexpr std::size_t kMaximumCheckpointBytes = 64U * 1024U * 1024U;
constexpr std::uint64_t kMaximumRecords = 1024U * 1024U;

enum class WalOp : std::uint32_t {
  commit_barrier = 1,
  commit_session = 2,
  renew_session = 3,
  commit_lease = 4,
  commit_release = 5,
  advance_time = 6,
  init_meta = 7,
};

template <std::size_t N>
bool ct_equal_arr(const std::array<std::uint8_t, N>& a,
                  const std::array<std::uint8_t, N>& b) noexcept {
  return platform::crypto::constant_time_equal(
      std::span<const platform::crypto::Byte>(a),
      std::span<const platform::crypto::Byte>(b));
}

template <class T>
bool all_zero(const T& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](auto byte) { return byte == 0; });
}

bool valid_action(Action action) noexcept {
  const auto value = static_cast<std::uint8_t>(action);
  return value >= static_cast<std::uint8_t>(Action::cached_read) &&
         value <= static_cast<std::uint8_t>(Action::publication);
}

token::Operation operation_for(Action action) noexcept {
  switch (action) {
    case Action::cached_read:
      return token::Operation::read_data;
    case Action::write:
      return token::Operation::store_extent;
    case Action::repair:
      return token::Operation::repair_extent;
    case Action::deletion:
      return token::Operation::remove_extent;
    case Action::publication:
      return token::Operation::mutate_file;
  }
  return static_cast<token::Operation>(0);
}

WriteEpoch token_epoch(const token::TokenId& token_id) noexcept {
  WriteEpoch value{};
  for (std::size_t index = 0; index != sizeof(value); ++index) {
    value = (value << 8U) | token_id[index];
  }
  return value;
}

Status failure(Errc code, std::string_view message,
               std::uint64_t current = 0, std::uint64_t proposed = 0) {
  return Status::failure(code, std::string(message), current, proposed);
}

std::uint64_t steady_boottime_ns() noexcept {
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  return ns > 0 ? static_cast<std::uint64_t>(ns) : 1ULL;
}

void put_u8(std::vector<std::byte>& output, std::uint8_t value) {
  output.push_back(static_cast<std::byte>(value));
}

void put_u16(std::vector<std::byte>& output, std::uint16_t value) {
  for (unsigned shift = 0; shift != 16; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u32(std::vector<std::byte>& output, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

void put_u64(std::vector<std::byte>& output, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    put_u8(output, static_cast<std::uint8_t>(value >> shift));
  }
}

template <class T>
void put_bytes(std::vector<std::byte>& output, const T& value) {
  for (const auto byte : value) put_u8(output, static_cast<std::uint8_t>(byte));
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

  template <class T>
  bool bytes(T& value) {
    if (remaining() < value.size()) return false;
    for (auto& byte : value) {
      byte = std::to_integer<std::uint8_t>(input_[offset_++]);
    }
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

}  // namespace

token::TokenId epoch_token_id(WriteEpoch epoch,
                              std::uint64_t nonce) noexcept {
  token::TokenId result{};
  for (std::size_t index = 0; index != sizeof(epoch); ++index) {
    const auto shift = static_cast<unsigned>((sizeof(epoch) - index - 1) * 8U);
    result[index] = static_cast<std::uint8_t>(epoch >> shift);
    result[sizeof(epoch) + index] =
        static_cast<std::uint8_t>(nonce >> shift);
  }
  return result;
}

Result<Authority> Authority::create(
    Configuration configuration, token::Verifier verifier,
    const platform::ports::QuorumProver* prover,
    std::uint64_t initial_time_unix_seconds,
    std::function<std::uint64_t()> boottime_clock_ns) {
  if (all_zero(configuration.cluster) || configuration.voter_count < 2 ||
      configuration.voter_count > std::numeric_limits<std::uint16_t>::max() ||
      configuration.configuration_epoch == 0 ||
      configuration.maximum_callback_silence_seconds == 0) {
    return Result<Authority>::failure(
        failure(Errc::invalid_configuration, "invalid fencing configuration"));
  }
  if (prover == nullptr) {
    return Result<Authority>::failure(
        failure(Errc::no_quorum,
                "fencing::Authority requires a non-null QuorumProver"));
  }
  if (all_zero(configuration.scope.cluster_uuid)) {
    configuration.scope.cluster_uuid = configuration.cluster;
  } else if (!ct_equal_arr(configuration.scope.cluster_uuid,
                           configuration.cluster)) {
    return Result<Authority>::failure(failure(
        Errc::invalid_configuration,
        "configuration.scope.cluster_uuid must match configuration.cluster"));
  }
  Authority authority;
  authority.configuration_ = configuration;
  authority.verifier_ = std::move(verifier);
  authority.prover_ = prover;
  authority.boottime_clock_ns_ =
      boottime_clock_ns ? std::move(boottime_clock_ns)
                        : std::function<std::uint64_t()>(steady_boottime_ns);
  authority.now_ = initial_time_unix_seconds;
  return Result<Authority>::success(std::move(authority));
}

platform::ports::AuthorityScope Authority::effective_scope() const noexcept {
  auto scope = configuration_.scope;
  if (all_zero(scope.cluster_uuid)) {
    scope.cluster_uuid = configuration_.cluster;
  }
  return scope;
}

const Configuration& Authority::configuration() const noexcept {
  return configuration_;
}
session::Term Authority::term() const noexcept { return term_; }
session::CommitIndex Authority::last_commit_index() const noexcept {
  return last_commit_index_;
}
std::uint64_t Authority::now() const noexcept { return now_; }
bool Authority::quorum_confirmed() const noexcept { return quorum_confirmed_; }

Status Authority::validate_proof(const CommitProof& proof) const {
  if (prover_ == nullptr) {
    return failure(Errc::no_quorum, "QuorumProver is absent");
  }
  const auto majority = configuration_.voter_count / 2U + 1U;
  if (proof.voter_count != configuration_.voter_count ||
      proof.configuration_epoch != configuration_.configuration_epoch ||
      proof.acknowledgements < majority ||
      proof.acknowledgements > proof.voter_count || proof.term == 0 ||
      proof.index == 0) {
    return failure(Errc::invalid_commit_proof,
                   "proof is not a majority commit for this configuration");
  }
  if (proof.term < term_) {
    return failure(Errc::stale_term, "commit proof term is stale", term_,
                   proof.term);
  }
  if (proof.index <= last_commit_index_) {
    return failure(Errc::stale_commit, "commit index did not advance",
                   last_commit_index_, proof.index);
  }
  const auto scope = effective_scope();
  const platform::ports::QuorumProof port_proof{
      scope,
      proof.term,
      proof.index,
      proof.configuration_epoch,
      static_cast<std::uint16_t>(proof.voter_count),
      static_cast<std::uint16_t>(proof.acknowledgements),
      proof.lease_deadline_boottime_ns,
  };
  const std::uint64_t now_ns =
      boottime_clock_ns_ ? boottime_clock_ns_() : steady_boottime_ns();
  if (!prover_->verify_quorum_proof(port_proof, now_ns).ok()) {
    return failure(Errc::no_quorum,
                   "CommitProof failed QuorumProver::verify_quorum_proof");
  }
  if (!prover_->verify_read_barrier(scope, now_ns).ok()) {
    return failure(Errc::no_quorum,
                   "CommitProof failed QuorumProver::verify_read_barrier");
  }
  return Status::success();
}

void Authority::accept_proof(const CommitProof& proof) {
  if (proof.term > term_) {
    for (auto& [object, lease] : leases_) {
      (void)object;
      lease.revoked = true;
    }
  }
  term_ = proof.term;
  last_commit_index_ = proof.index;
  quorum_confirmed_ = true;
}

Status Authority::observe_voters(std::uint32_t available_voters) {
  if (available_voters > configuration_.voter_count) {
    return failure(Errc::invalid_argument, "available voters exceed membership",
                   configuration_.voter_count, available_voters);
  }
  const auto majority = configuration_.voter_count / 2U + 1U;
  if (available_voters < majority) {
    quorum_confirmed_ = false;
    for (auto& [client, session] : sessions_) {
      (void)session;
      fence_session(client);
    }
    for (auto& [object, lease] : leases_) {
      (void)object;
      lease.revoked = true;
    }
  }
  return Status::success();
}

Status Authority::commit_barrier(const CommitProof& proof) {
  if (const auto status = validate_proof(proof); !status) return status;
  accept_proof(proof);
  return Status::success();
}

Status Authority::commit_session(session::SessionToken session,
                                 std::uint64_t expires_at_unix_seconds,
                                 const CommitProof& proof) {
  if (session.client.nil() || session.fencing_epoch == 0 ||
      expires_at_unix_seconds <= now_) {
    return failure(Errc::invalid_argument, "invalid session grant");
  }
  if (const auto status = validate_proof(proof); !status) return status;
  const auto found = sessions_.find(session.client);
  if (found != sessions_.end() &&
      session.fencing_epoch <= found->second.token.fencing_epoch) {
    return failure(Errc::stale_session, "session epoch did not advance",
                   found->second.token.fencing_epoch, session.fencing_epoch);
  }
  accept_proof(proof);
  for (auto& [object, lease] : leases_) {
    (void)object;
    if (lease.current && lease.current->session.client == session.client) {
      lease.revoked = true;
    }
  }
  sessions_[session.client] = {session, expires_at_unix_seconds, false};
  auto& callback = callbacks_[session.client];
  callback.connection = {session, 0};
  callback.last_sequence = 0;
  callback.deadline = 0;
  callback.healthy = false;
  return Status::success();
}

Status Authority::renew_session(session::SessionToken session,
                                std::uint64_t expires_at_unix_seconds,
                                const CommitProof& proof) {
  if (expires_at_unix_seconds <= now_) {
    return failure(Errc::invalid_argument, "session expiry is not in the future");
  }
  if (const auto status = validate_proof(proof); !status) return status;
  if (const auto status = require_session(session); !status) return status;
  accept_proof(proof);
  sessions_.find(session.client)->second.expires_at = expires_at_unix_seconds;
  return Status::success();
}

Status Authority::require_session(session::SessionToken session) const {
  const auto found = sessions_.find(session.client);
  if (found == sessions_.end() || found->second.token != session ||
      found->second.locally_fenced) {
    return failure(Errc::stale_session, "session has no current authority");
  }
  if (now_ >= found->second.expires_at) {
    return failure(Errc::session_expired, "session authority expired");
  }
  return Status::success();
}

Status Authority::require_callback(session::SessionToken session) const {
  const auto found = callbacks_.find(session.client);
  if (found == callbacks_.end() || found->second.connection.session != session ||
      !found->second.healthy || found->second.connection.generation == 0 ||
      now_ >= found->second.deadline) {
    return failure(Errc::callback_unavailable,
                   "callback recall channel is not authoritative");
  }
  return Status::success();
}

Result<CallbackConnection> Authority::connect_callbacks(
    session::SessionToken session, std::uint64_t generation) {
  if (!quorum_confirmed_) {
    return Result<CallbackConnection>::failure(
        failure(Errc::no_quorum, "quorum has not been committed locally"));
  }
  if (const auto status = require_session(session); !status) {
    return Result<CallbackConnection>::failure(status);
  }
  auto& callback = callbacks_[session.client];
  if (generation == 0 || generation <= callback.maximum_generation) {
    return Result<CallbackConnection>::failure(failure(
        Errc::stale_callback_generation,
        "callback connection generation did not advance",
        callback.maximum_generation, generation));
  }
  if (now_ > std::numeric_limits<std::uint64_t>::max() -
                 configuration_.maximum_callback_silence_seconds) {
    return Result<CallbackConnection>::failure(
        failure(Errc::counter_exhausted, "callback deadline overflow"));
  }
  callback.connection = {session, generation};
  callback.maximum_generation = generation;
  callback.last_sequence = 0;
  callback.deadline =
      now_ + configuration_.maximum_callback_silence_seconds;
  callback.healthy = true;
  return Result<CallbackConnection>::success(callback.connection);
}

Result<bool> Authority::receive_callback(CallbackConnection connection,
                                         std::uint64_t sequence) {
  const auto found = callbacks_.find(connection.session.client);
  if (found == callbacks_.end() ||
      found->second.connection != connection || sequence == 0 ||
      sequence <= found->second.last_sequence) {
    return Result<bool>::failure(failure(
        Errc::stale_callback_generation, "stale or replayed callback"));
  }
  if (const auto status = require_session(connection.session); !status) {
    return Result<bool>::failure(status);
  }
  if (!found->second.healthy || now_ >= found->second.deadline) {
    fence_session(connection.session.client);
    return Result<bool>::failure(
        failure(Errc::callback_unavailable, "callback channel was lost"));
  }
  if (now_ > std::numeric_limits<std::uint64_t>::max() -
                 configuration_.maximum_callback_silence_seconds) {
    return Result<bool>::failure(
        failure(Errc::counter_exhausted, "callback deadline overflow"));
  }
  found->second.last_sequence = sequence;
  found->second.deadline =
      now_ + configuration_.maximum_callback_silence_seconds;
  return Result<bool>::success(true);
}

Result<bool> Authority::report_callback_loss(CallbackConnection connection) {
  const auto found = callbacks_.find(connection.session.client);
  if (found == callbacks_.end() || found->second.connection != connection) {
    return Result<bool>::success(false);
  }
  if (!found->second.healthy) return Result<bool>::success(false);
  fence_session(connection.session.client);
  return Result<bool>::success(true);
}

void Authority::fence_session(session::ClientId client) {
  const auto session_found = sessions_.find(client);
  if (session_found != sessions_.end()) session_found->second.locally_fenced = true;
  const auto callback_found = callbacks_.find(client);
  if (callback_found != callbacks_.end()) callback_found->second.healthy = false;
  for (auto& [object, lease] : leases_) {
    (void)object;
    if (lease.current && lease.current->session.client == client) {
      lease.revoked = true;
    }
  }
}

Status Authority::advance_time(std::uint64_t now_unix_seconds) {
  if (now_unix_seconds < now_) {
    return failure(Errc::invalid_argument, "time moved backwards", now_,
                   now_unix_seconds);
  }
  now_ = now_unix_seconds;
  std::vector<session::ClientId> fenced;
  for (const auto& [client, value] : sessions_) {
    const auto callback = callbacks_.find(client);
    if (!value.locally_fenced &&
        (now_ >= value.expires_at ||
         (callback != callbacks_.end() && callback->second.healthy &&
          now_ >= callback->second.deadline))) {
      fenced.push_back(client);
    }
  }
  for (const auto& client : fenced) fence_session(client);
  return Status::success();
}

Result<Lease> Authority::commit_lease(
    session::SessionToken session, token::ObjectId object,
    std::uint64_t expires_at_unix_seconds, const CommitProof& proof) {
  if (all_zero(object) || expires_at_unix_seconds <= now_) {
    return Result<Lease>::failure(
        failure(Errc::invalid_argument, "invalid write-epoch grant"));
  }
  if (const auto status = validate_proof(proof); !status) {
    return Result<Lease>::failure(status);
  }
  if (const auto status = require_session(session); !status) {
    return Result<Lease>::failure(status);
  }
  if (const auto status = require_callback(session); !status) {
    return Result<Lease>::failure(status);
  }
  const auto session_expiry = sessions_.find(session.client)->second.expires_at;
  if (expires_at_unix_seconds > session_expiry) {
    return Result<Lease>::failure(failure(
        Errc::invalid_argument, "write epoch outlives its session",
        session_expiry, expires_at_unix_seconds));
  }
  auto& record = leases_[object];
  const bool current_in_proposed_term =
      record.current && !record.revoked &&
      record.current->term == proof.term &&
      now_ < record.current->expires_at_unix_seconds;
  if (current_in_proposed_term && record.current->session != session) {
    return Result<Lease>::failure(
        failure(Errc::lease_conflict, "another session owns this write epoch",
                record.current->epoch, record.current->epoch));
  }
  if (record.last_epoch == std::numeric_limits<WriteEpoch>::max()) {
    return Result<Lease>::failure(
        failure(Errc::counter_exhausted, "write epoch exhausted"));
  }
  accept_proof(proof);
  Lease lease{object, session, term_, record.last_epoch + 1,
              expires_at_unix_seconds};
  record.last_epoch = lease.epoch;
  record.current = lease;
  record.revoked = false;
  return Result<Lease>::success(lease);
}

Status Authority::commit_release(const Lease& lease,
                                 const CommitProof& proof) {
  if (const auto status = validate_proof(proof); !status) return status;
  const auto found = leases_.find(lease.object);
  if (found == leases_.end() || !found->second.current ||
      *found->second.current != lease || found->second.revoked ||
      lease.term != proof.term) {
    return failure(Errc::stale_epoch, "write epoch is not current");
  }
  accept_proof(proof);
  found->second.revoked = true;
  return Status::success();
}

Decision Authority::authorize(const Credential& credential) const noexcept {
  if (!quorum_confirmed_ || prover_ == nullptr || !valid_action(credential.action) ||
      credential.term != term_) {
    return Decision::deny;
  }
  const auto scope = effective_scope();
  const std::uint64_t now_ns =
      boottime_clock_ns_ ? boottime_clock_ns_() : steady_boottime_ns();
  if (!prover_->is_leader(scope) ||
      !prover_->verify_read_barrier(scope, now_ns).ok()) {
    return Decision::deny;
  }
  const auto session_found = sessions_.find(credential.session.client);
  if (session_found == sessions_.end() ||
      session_found->second.token != credential.session ||
      session_found->second.locally_fenced ||
      now_ >= session_found->second.expires_at) {
    return Decision::deny;
  }
  const auto callback_found = callbacks_.find(credential.session.client);
  if (callback_found == callbacks_.end() || !callback_found->second.healthy ||
      callback_found->second.connection.session != credential.session ||
      callback_found->second.connection.generation !=
          credential.callback_generation ||
      now_ >= callback_found->second.deadline) {
    return Decision::deny;
  }
  const auto lease_found = leases_.find(credential.object);
  if (lease_found == leases_.end() || !lease_found->second.current ||
      lease_found->second.revoked ||
      lease_found->second.current->object != credential.object ||
      lease_found->second.current->session != credential.session ||
      lease_found->second.current->term != credential.term ||
      lease_found->second.current->epoch != credential.epoch ||
      now_ >= lease_found->second.current->expires_at_unix_seconds) {
    return Decision::deny;
  }
  const auto capability =
      verifier_.verify_checked(credential.capability, now_, &scope);
  if (!capability) return Decision::deny;
  const auto& grant = capability.value().grant;
  return ct_equal_arr(grant.cluster, configuration_.cluster) &&
                 ct_equal_arr(grant.principal, credential.principal) &&
                 ct_equal_arr(grant.object, credential.object) &&
                 grant.operation == operation_for(credential.action) &&
                 grant.term == credential.term &&
                 grant.session == credential.session &&
                 token_epoch(grant.token_id) == credential.epoch
             ? Decision::allow
             : Decision::deny;
}

std::vector<std::byte> Authority::checkpoint() const {
  std::vector<std::byte> output;
  put_u32(output, kCheckpointMagic);
  put_u16(output, kCheckpointVersion);
  put_u16(output, 0);
  put_bytes(output, configuration_.cluster);
  put_u32(output, configuration_.voter_count);
  put_u64(output, configuration_.configuration_epoch);
  put_u64(output, configuration_.maximum_callback_silence_seconds);
  put_bytes(output, configuration_.scope.cluster_uuid);
  put_bytes(output, configuration_.scope.cell_uuid);
  put_bytes(output, configuration_.scope.authority_scope_id);
  put_u64(output, configuration_.scope.authority_epoch);
  put_u64(output, term_);
  put_u64(output, last_commit_index_);
  put_u64(output, now_);
  put_u64(output, sessions_.size());
  for (const auto& [client, value] : sessions_) {
    put_bytes(output, client.bytes);
    put_u64(output, value.token.fencing_epoch);
    put_u64(output, value.expires_at);
  }
  put_u64(output, leases_.size());
  for (const auto& [object, value] : leases_) {
    put_bytes(output, object);
    put_u64(output, value.last_epoch);
  }
  put_u32(output, platform::crypto::crc32c(output));
  return output;
}

Result<Authority> Authority::restore(
    std::span<const std::byte> checkpoint, token::Verifier verifier,
    const platform::ports::QuorumProver* prover,
    std::function<std::uint64_t()> boottime_clock_ns) {
  auto corrupt = [](std::string_view detail) {
    return Result<Authority>::failure(
        failure(Errc::corrupt_checkpoint, detail));
  };
  if (prover == nullptr) {
    return Result<Authority>::failure(
        failure(Errc::no_quorum,
                "fencing::Authority::restore requires a non-null QuorumProver"));
  }
  if (checkpoint.size() < 4 || checkpoint.size() > kMaximumCheckpointBytes) {
    return corrupt("invalid checkpoint length");
  }
  const auto payload = checkpoint.first(checkpoint.size() - 4);
  Reader checksum_reader(checkpoint.last(4));
  std::uint32_t checksum{};
  if (!checksum_reader.u32(checksum) ||
      checksum != platform::crypto::crc32c(payload)) {
    return corrupt("checkpoint checksum mismatch");
  }
  Reader reader(payload);
  std::uint32_t magic{};
  std::uint16_t version{};
  std::uint16_t reserved{};
  Configuration configuration;
  session::Term term{};
  session::CommitIndex commit_index{};
  std::uint64_t now{};
  std::uint64_t session_count{};
  if (!reader.u32(magic) || magic != kCheckpointMagic ||
      !reader.u16(version) || version != kCheckpointVersion ||
      !reader.u16(reserved) || reserved != 0 ||
      !reader.bytes(configuration.cluster) ||
      !reader.u32(configuration.voter_count) ||
      !reader.u64(configuration.configuration_epoch) ||
      !reader.u64(configuration.maximum_callback_silence_seconds) ||
      !reader.bytes(configuration.scope.cluster_uuid) ||
      !reader.bytes(configuration.scope.cell_uuid) ||
      !reader.bytes(configuration.scope.authority_scope_id) ||
      !reader.u64(configuration.scope.authority_epoch) ||
      !reader.u64(term) || !reader.u64(commit_index) || !reader.u64(now) ||
      !reader.u64(session_count) || session_count > kMaximumRecords) {
    return corrupt("invalid checkpoint header");
  }
  auto created = create(configuration, std::move(verifier), prover, now,
                        std::move(boottime_clock_ns));
  if (!created) return corrupt("invalid checkpoint configuration");
  auto authority = std::move(created.value);
  authority.term_ = term;
  authority.last_commit_index_ = commit_index;
  for (std::uint64_t index = 0; index != session_count; ++index) {
    session::ClientId client;
    std::uint64_t epoch{};
    std::uint64_t expiry{};
    if (!reader.bytes(client.bytes) || !reader.u64(epoch) ||
        !reader.u64(expiry) || client.nil() || epoch == 0 ||
        !authority.sessions_
             .emplace(client,
                      SessionRecord{{client, epoch}, expiry, true})
             .second) {
      return corrupt("invalid session record");
    }
  }
  std::uint64_t lease_count{};
  if (!reader.u64(lease_count) || lease_count > kMaximumRecords) {
    return corrupt("invalid lease count");
  }
  for (std::uint64_t index = 0; index != lease_count; ++index) {
    token::ObjectId object{};
    std::uint64_t epoch{};
    if (!reader.bytes(object) || !reader.u64(epoch) || all_zero(object) ||
        epoch == 0 ||
        !authority.leases_
             .emplace(object, LeaseRecord{epoch, std::nullopt, true})
             .second) {
      return corrupt("invalid lease record");
    }
  }
  if (!reader.empty() || (term == 0) != (commit_index == 0)) {
    return corrupt("inconsistent checkpoint tail");
  }
  return Result<Authority>::success(std::move(authority));
}

namespace {

void encode_proof_payload(std::vector<std::byte>& out, const CommitProof& p) {
  put_u64(out, p.term);
  put_u64(out, p.index);
  put_u64(out, p.configuration_epoch);
  put_u32(out, p.voter_count);
  put_u32(out, p.acknowledgements);
  put_u64(out, p.lease_deadline_boottime_ns);
}

bool decode_proof_payload(Reader& r, CommitProof& p) {
  return r.u64(p.term) && r.u64(p.index) && r.u64(p.configuration_epoch) &&
         r.u32(p.voter_count) && r.u32(p.acknowledgements) &&
         r.u64(p.lease_deadline_boottime_ns);
}

}  // namespace

struct WalFencingStore::Impl {
  Authority auth;
  std::unique_ptr<platform::wal::DualSlotSuperblock> superblock;
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::uint64_t sb_generation{0};
  std::uint64_t checkpoint_lsn{0};

  static std::vector<std::byte> encode_sb(std::uint64_t ckpt_lsn) {
    std::vector<std::byte> out;
    put_u32(out, kFencingSbMagic);
    put_u16(out, kFencingSbVersion);
    put_u16(out, 0);
    put_u64(out, ckpt_lsn);
    return out;
  }

  static bool decode_sb(std::span<const std::byte> data,
                        std::uint64_t& ckpt_lsn) {
    Reader r(data);
    std::uint32_t magic{};
    std::uint16_t ver{}, res{};
    return r.u32(magic) && magic == kFencingSbMagic && r.u16(ver) &&
           ver == kFencingSbVersion && r.u16(res) && res == 0 &&
           r.u64(ckpt_lsn) && r.empty();
  }

  bool append(WalOp op, const std::vector<std::byte>& payload) {
    return static_cast<bool>(
        wal->append(static_cast<std::uint32_t>(op), payload));
  }
};

WalFencingStore::WalFencingStore(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
WalFencingStore::~WalFencingStore() = default;
WalFencingStore::WalFencingStore(WalFencingStore&&) noexcept = default;
WalFencingStore& WalFencingStore::operator=(WalFencingStore&&) noexcept = default;

Result<std::unique_ptr<WalFencingStore>> WalFencingStore::open(
    const std::filesystem::path& dir, Configuration configuration,
    token::Verifier verifier, const platform::ports::QuorumProver* prover,
    std::uint64_t initial_time_unix_seconds,
    std::function<std::uint64_t()> boottime_clock_ns) {
  using Res = Result<std::unique_ptr<WalFencingStore>>;
  auto initial = Authority::create(configuration, verifier, prover,
                                   initial_time_unix_seconds, boottime_clock_ns);
  if (!initial) return Res::failure(initial.status);
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return Res::failure(failure(Errc::io_error, "create dir failed"));

  auto impl = std::make_unique<Impl>(Impl{std::move(initial.value), {}, {}, {}, 0, 0});
  auto sb_res = platform::wal::DualSlotSuperblock::open(dir);
  if (!sb_res) return Res::failure(failure(Errc::io_error, "open sb failed"));
  impl->superblock = std::move(sb_res.value());
  auto sb_loaded = impl->superblock->load();
  if (!sb_loaded) return Res::failure(failure(Errc::corrupt_checkpoint, "load sb failed"));
  if (sb_loaded.value().has_value()) {
    impl->sb_generation = sb_loaded.value()->generation;
    if (!Impl::decode_sb(sb_loaded.value()->payload, impl->checkpoint_lsn)) {
      return Res::failure(failure(Errc::corrupt_checkpoint, "corrupt sb"));
    }
  }
  auto ckpt_res = platform::wal::CheckpointStore::open(dir);
  if (!ckpt_res) return Res::failure(failure(Errc::io_error, "open ckpt failed"));
  impl->checkpoint = std::move(ckpt_res.value());
  auto ckpt_img = impl->checkpoint->load();
  if (!ckpt_img) return Res::failure(failure(Errc::corrupt_checkpoint, "load ckpt failed"));
  if (ckpt_img.value().has_value()) {
    auto restored = Authority::restore(ckpt_img.value()->payload, verifier,
                                       prover, boottime_clock_ns);
    if (!restored) return Res::failure(restored.status);
    impl->auth = std::move(restored.value);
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
      case WalOp::commit_barrier: {
        CommitProof p{};
        ok = decode_proof_payload(r, p) && r.empty();
        if (ok) impl->auth.accept_proof(p);
        break;
      }
      case WalOp::commit_session: {
        session::SessionToken tok;
        std::uint64_t exp{};
        CommitProof p{};
        ok = r.bytes(tok.client.bytes) && r.u64(tok.fencing_epoch) && r.u64(exp) &&
             decode_proof_payload(r, p) && r.empty();
        if (ok) {
          impl->auth.accept_proof(p);
          impl->auth.sessions_[tok.client] = Authority::SessionRecord{tok, exp, true};
        }
        break;
      }
      case WalOp::renew_session: {
        session::SessionToken tok;
        std::uint64_t exp{};
        CommitProof p{};
        ok = r.bytes(tok.client.bytes) && r.u64(tok.fencing_epoch) && r.u64(exp) &&
             decode_proof_payload(r, p) && r.empty();
        if (ok) {
          impl->auth.accept_proof(p);
          if (auto it = impl->auth.sessions_.find(tok.client);
              it != impl->auth.sessions_.end() && it->second.token == tok) {
            it->second.expires_at = exp;
          }
        }
        break;
      }
      case WalOp::commit_lease: {
        session::SessionToken tok;
        token::ObjectId obj{};
        std::uint64_t exp{}, we{};
        CommitProof p{};
        ok = r.bytes(tok.client.bytes) && r.u64(tok.fencing_epoch) &&
             r.bytes(obj) && r.u64(exp) && r.u64(we) &&
             decode_proof_payload(r, p) && r.empty();
        if (ok) {
          impl->auth.accept_proof(p);
          auto& lrec = impl->auth.leases_[obj];
          lrec.last_epoch = std::max(lrec.last_epoch, we);
          lrec.current = std::nullopt;
          lrec.revoked = true;
        }
        break;
      }
      case WalOp::commit_release: {
        token::ObjectId obj{};
        CommitProof p{};
        ok = r.bytes(obj) && decode_proof_payload(r, p) && r.empty();
        if (ok) {
          impl->auth.accept_proof(p);
          if (auto it = impl->auth.leases_.find(obj); it != impl->auth.leases_.end()) {
            it->second.revoked = true;
          }
        }
        break;
      }
      case WalOp::advance_time: {
        std::uint64_t now_s{};
        ok = r.u64(now_s) && r.empty() && static_cast<bool>(impl->auth.advance_time(now_s));
        break;
      }
      case WalOp::init_meta: {
        std::uint64_t init_now{};
        ok = r.u64(init_now) && r.empty();
        if (ok && !ckpt_img.value().has_value() && impl->auth.term() == 0 &&
            impl->auth.last_commit_index() == 0 &&
            impl->auth.sessions_.empty() && impl->auth.leases_.empty()) {
          auto reinit = Authority::create(configuration, verifier, prover,
                                          init_now, boottime_clock_ns);
          ok = static_cast<bool>(reinit);
          if (ok) impl->auth = std::move(reinit.value);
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
    std::vector<std::byte> meta;
    put_u64(meta, initial_time_unix_seconds);
    if (!impl->append(WalOp::init_meta, meta)) {
      return Res::failure(failure(Errc::io_error, "WAL init meta failed"));
    }
  }
  impl->auth.quorum_confirmed_ = false;
  impl->auth.callbacks_.clear();
  return Res::success(
      std::unique_ptr<WalFencingStore>(new WalFencingStore(std::move(impl))));
}

const Authority& WalFencingStore::authority() const noexcept { return impl_->auth; }
Authority& WalFencingStore::mutable_authority() noexcept { return impl_->auth; }

Status WalFencingStore::commit_barrier(const CommitProof& proof) {
  Authority candidate = impl_->auth;
  if (auto st = candidate.commit_barrier(proof); !st) return st;
  std::vector<std::byte> payload;
  encode_proof_payload(payload, proof);
  if (!impl_->append(WalOp::commit_barrier, payload)) return failure(Errc::io_error, "WAL append");
  impl_->auth = std::move(candidate);
  return Status::success();
}

Status WalFencingStore::commit_session(session::SessionToken session,
                                       std::uint64_t expires_at_unix_seconds,
                                       const CommitProof& proof) {
  Authority candidate = impl_->auth;
  if (auto st = candidate.commit_session(session, expires_at_unix_seconds, proof); !st) return st;
  std::vector<std::byte> payload;
  put_bytes(payload, session.client.bytes);
  put_u64(payload, session.fencing_epoch);
  put_u64(payload, expires_at_unix_seconds);
  encode_proof_payload(payload, proof);
  if (!impl_->append(WalOp::commit_session, payload)) return failure(Errc::io_error, "WAL append");
  impl_->auth = std::move(candidate);
  return Status::success();
}

Status WalFencingStore::renew_session(session::SessionToken session,
                                      std::uint64_t expires_at_unix_seconds,
                                      const CommitProof& proof) {
  Authority candidate = impl_->auth;
  if (auto st = candidate.renew_session(session, expires_at_unix_seconds, proof); !st) return st;
  std::vector<std::byte> payload;
  put_bytes(payload, session.client.bytes);
  put_u64(payload, session.fencing_epoch);
  put_u64(payload, expires_at_unix_seconds);
  encode_proof_payload(payload, proof);
  if (!impl_->append(WalOp::renew_session, payload)) return failure(Errc::io_error, "WAL append");
  impl_->auth = std::move(candidate);
  return Status::success();
}

Result<Lease> WalFencingStore::commit_lease(
    session::SessionToken session, token::ObjectId object,
    std::uint64_t expires_at_unix_seconds, const CommitProof& proof) {
  Authority candidate = impl_->auth;
  auto res = candidate.commit_lease(session, object, expires_at_unix_seconds, proof);
  if (!res) return res;
  std::vector<std::byte> payload;
  put_bytes(payload, session.client.bytes);
  put_u64(payload, session.fencing_epoch);
  put_bytes(payload, object);
  put_u64(payload, expires_at_unix_seconds);
  put_u64(payload, res.value.epoch);
  encode_proof_payload(payload, proof);
  if (!impl_->append(WalOp::commit_lease, payload)) {
    return Result<Lease>::failure(failure(Errc::io_error, "WAL append"));
  }
  impl_->auth = std::move(candidate);
  return res;
}

Status WalFencingStore::commit_release(const Lease& lease, const CommitProof& proof) {
  Authority candidate = impl_->auth;
  if (auto st = candidate.commit_release(lease, proof); !st) return st;
  std::vector<std::byte> payload;
  put_bytes(payload, lease.object);
  encode_proof_payload(payload, proof);
  if (!impl_->append(WalOp::commit_release, payload)) return failure(Errc::io_error, "WAL append");
  impl_->auth = std::move(candidate);
  return Status::success();
}

Status WalFencingStore::advance_time(std::uint64_t now_unix_seconds) {
  Authority candidate = impl_->auth;
  if (auto st = candidate.advance_time(now_unix_seconds); !st) return st;
  if (now_unix_seconds > impl_->auth.now()) {
    std::vector<std::byte> payload;
    put_u64(payload, now_unix_seconds);
    if (!impl_->append(WalOp::advance_time, payload)) return failure(Errc::io_error, "WAL append");
    impl_->auth = std::move(candidate);
  }
  return Status::success();
}

Status WalFencingStore::checkpoint_and_compact() {
  const std::uint64_t lsn = impl_->wal->last_lsn();
  if (!impl_->checkpoint->store(lsn, impl_->auth.term(), impl_->auth.checkpoint())) {
    return failure(Errc::io_error, "store fencing checkpoint failed");
  }
  const std::uint64_t next_gen = impl_->sb_generation + 1;
  if (!impl_->superblock->commit(next_gen, Impl::encode_sb(lsn))) {
    return failure(Errc::io_error, "commit fencing superblock failed");
  }
  impl_->sb_generation = next_gen;
  impl_->checkpoint_lsn = lsn;
  return impl_->wal->reset_for_checkpoint(lsn)
             ? Status::success()
             : failure(Errc::io_error, "reset fencing WAL failed");
}

Status WalFencingStore::close() noexcept {
  if (!impl_) return Status::success();
  if (impl_->wal) (void)impl_->wal->close();
  if (impl_->checkpoint) (void)impl_->checkpoint->close();
  if (impl_->superblock) (void)impl_->superblock->close();
  return Status::success();
}

}  // namespace harnessfs::capability::fencing
