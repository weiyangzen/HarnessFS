#include "harnessfs/capability/fencing/fencing.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace harnessfs::capability::fencing {
namespace {

constexpr std::uint32_t kCheckpointMagic = 0x46434648U;  // HFCF
constexpr std::uint16_t kCheckpointVersion = 1;
constexpr std::size_t kMaximumCheckpointBytes = 64U * 1024U * 1024U;
constexpr std::uint64_t kMaximumRecords = 1024U * 1024U;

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

Result<Authority> Authority::create(Configuration configuration,
                                    token::Verifier verifier,
                                    std::uint64_t initial_time_unix_seconds) {
  if (all_zero(configuration.cluster) || configuration.voter_count < 2 ||
      configuration.configuration_epoch == 0 ||
      configuration.maximum_callback_silence_seconds == 0) {
    return Result<Authority>::failure(
        failure(Errc::invalid_configuration, "invalid fencing configuration"));
  }
  Authority authority;
  authority.configuration_ = configuration;
  authority.verifier_ = std::move(verifier);
  authority.now_ = initial_time_unix_seconds;
  return Result<Authority>::success(std::move(authority));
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
  if (!quorum_confirmed_ || !valid_action(credential.action) ||
      credential.term != term_) {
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
  const auto capability = verifier_.verify(credential.capability, now_);
  if (!capability) return Decision::deny;
  const auto& grant = capability->grant;
  return grant.cluster == configuration_.cluster &&
                 grant.principal == credential.principal &&
                 grant.object == credential.object &&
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
  put_u32(output, crc32c(output));
  return output;
}

Result<Authority> Authority::restore(std::span<const std::byte> checkpoint,
                                     token::Verifier verifier) {
  auto corrupt = [](std::string_view detail) {
    return Result<Authority>::failure(
        failure(Errc::corrupt_checkpoint, detail));
  };
  if (checkpoint.size() < 4 || checkpoint.size() > kMaximumCheckpointBytes) {
    return corrupt("invalid checkpoint length");
  }
  const auto payload = checkpoint.first(checkpoint.size() - 4);
  Reader checksum_reader(checkpoint.last(4));
  std::uint32_t checksum{};
  if (!checksum_reader.u32(checksum) || checksum != crc32c(payload)) {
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
      !reader.u64(term) || !reader.u64(commit_index) || !reader.u64(now) ||
      !reader.u64(session_count) || session_count > kMaximumRecords) {
    return corrupt("invalid checkpoint header");
  }
  auto created = create(configuration, std::move(verifier), now);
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

}  // namespace harnessfs::capability::fencing
