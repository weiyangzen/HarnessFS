#include "harnessfs/security/ca/ca.hpp"

#include <algorithm>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <type_traits>
#include <utility>

namespace harnessfs::security::ca {
namespace {

constexpr std::array<std::uint8_t, 4> kCommandMagic{'H', 'C', 'A', 1};
constexpr std::uint8_t kBootstrap = 1;
constexpr std::uint8_t kRotate = 2;
constexpr std::uint8_t kRetire = 3;

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

void put_u64(raft::core::Bytes& output, std::uint64_t value) {
  for (unsigned shift = 0; shift < 64; shift += 8) {
    output.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

template <std::size_t Size>
void put_array(raft::core::Bytes& output,
               const std::array<std::uint8_t, Size>& value) {
  output.insert(output.end(), value.begin(), value.end());
}

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> input) : input_(input) {}

  bool u8(std::uint8_t& value) {
    if (position_ == input_.size()) return false;
    value = input_[position_++];
    return true;
  }

  bool u64(std::uint64_t& value) {
    if (input_.size() - position_ < 8) return false;
    value = 0;
    for (unsigned shift = 0; shift < 64; shift += 8) {
      value |= static_cast<std::uint64_t>(input_[position_++]) << shift;
    }
    return true;
  }

  template <std::size_t Size>
  bool array(std::array<std::uint8_t, Size>& value) {
    if (input_.size() - position_ < Size) return false;
    std::copy_n(input_.begin() + static_cast<std::ptrdiff_t>(position_), Size,
                value.begin());
    position_ += Size;
    return true;
  }

  [[nodiscard]] bool empty() const noexcept {
    return position_ == input_.size();
  }

 private:
  std::span<const std::uint8_t> input_;
  std::size_t position_{};
};

void put_authority(raft::core::Bytes& output, const Authority& authority) {
  put_u64(output, authority.generation);
  put_array(output, authority.fingerprint);
}

bool read_authority(Reader& reader, Authority& authority) {
  return reader.u64(authority.generation) &&
         reader.array(authority.fingerprint);
}

std::optional<Command> decode_command(
    std::span<const std::uint8_t> encoded) {
  Reader reader(encoded);
  std::array<std::uint8_t, 4> magic{};
  std::uint8_t type = 0;
  if (!reader.array(magic) || magic != kCommandMagic || !reader.u8(type)) {
    return std::nullopt;
  }
  if (type == kBootstrap) {
    BootstrapCommand command;
    if (!reader.array(command.cluster_id) ||
        !read_authority(reader, command.authority) ||
        !reader.u64(command.maximum_certificate_lifetime_seconds) ||
        !reader.u64(command.maximum_rotation_overlap_seconds) ||
        !reader.empty()) {
      return std::nullopt;
    }
    return command;
  }
  if (type == kRotate) {
    RotateCommand command;
    if (!reader.array(command.cluster_id) ||
        !reader.u64(command.expected_active_generation) ||
        !read_authority(reader, command.next_authority) ||
        !reader.u64(command.activated_at_unix_seconds) ||
        !reader.u64(command.old_accepted_before_unix_seconds) ||
        !reader.empty()) {
      return std::nullopt;
    }
    return command;
  }
  if (type == kRetire) {
    RetireCommand command;
    if (!reader.array(command.cluster_id) ||
        !reader.u64(command.expected_active_generation) ||
        !reader.u64(command.retiring_generation) ||
        !reader.u64(command.effective_at_unix_seconds) || !reader.empty()) {
      return std::nullopt;
    }
    return command;
  }
  return std::nullopt;
}

StateStatus failure(StateErrc code) { return {code}; }

StateStatus apply(TrustSnapshot& state, bool& bootstrapped,
                  const BootstrapCommand& command) {
  if (bootstrapped) return failure(StateErrc::already_bootstrapped);
  TrustSnapshot candidate{command.cluster_id,
                          command.authority,
                          std::nullopt,
                          command.maximum_certificate_lifetime_seconds,
                          command.maximum_rotation_overlap_seconds,
                          1};
  if (!valid(candidate)) return failure(StateErrc::invalid_command);
  state = std::move(candidate);
  bootstrapped = true;
  return {};
}

StateStatus require_cluster(const TrustSnapshot& state,
                            const Identity& cluster_id) {
  if (cluster_id != state.cluster_id) return failure(StateErrc::wrong_cluster);
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RotateCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (state.retiring_authority) {
    return failure(StateErrc::rotation_in_progress);
  }
  if (command.expected_active_generation !=
      state.active_authority.generation) {
    return failure(StateErrc::authority_generation_mismatch);
  }
  if (!valid(command.next_authority) ||
      state.active_authority.generation ==
          std::numeric_limits<std::uint64_t>::max() ||
      command.next_authority.generation !=
          state.active_authority.generation + 1 ||
      command.next_authority.fingerprint ==
          state.active_authority.fingerprint) {
    return failure(StateErrc::invalid_command);
  }
  if (command.activated_at_unix_seconds == 0 ||
      command.old_accepted_before_unix_seconds <=
          command.activated_at_unix_seconds ||
      command.old_accepted_before_unix_seconds -
              command.activated_at_unix_seconds >
          state.maximum_rotation_overlap_seconds) {
    return failure(StateErrc::overlap_out_of_bounds);
  }
  state.retiring_authority = RetiringAuthority{
      state.active_authority, command.activated_at_unix_seconds,
      command.old_accepted_before_unix_seconds};
  state.active_authority = command.next_authority;
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RetireCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (!state.retiring_authority) {
    return failure(StateErrc::no_rotation_in_progress);
  }
  if (command.expected_active_generation !=
          state.active_authority.generation ||
      command.retiring_generation !=
          state.retiring_authority->authority.generation) {
    return failure(StateErrc::authority_generation_mismatch);
  }
  if (command.effective_at_unix_seconds <
      state.retiring_authority->accepted_before_unix_seconds) {
    return failure(StateErrc::overlap_out_of_bounds);
  }
  state.retiring_authority.reset();
  return {};
}

}  // namespace

bool valid(const Authority& authority) noexcept {
  return authority.generation != 0 && !all_zero(authority.fingerprint);
}

bool valid(const TrustSnapshot& snapshot) noexcept {
  if (all_zero(snapshot.cluster_id) || !valid(snapshot.active_authority) ||
      snapshot.maximum_certificate_lifetime_seconds == 0 ||
      snapshot.maximum_rotation_overlap_seconds == 0 ||
      snapshot.commit_index == 0) {
    return false;
  }
  if (!snapshot.retiring_authority) return true;
  return valid(snapshot.retiring_authority->authority) &&
         snapshot.retiring_authority->authority.generation !=
             snapshot.active_authority.generation &&
         snapshot.retiring_authority->authority.fingerprint !=
             snapshot.active_authority.fingerprint &&
         snapshot.retiring_authority->activated_at_unix_seconds != 0 &&
         snapshot.retiring_authority->accepted_before_unix_seconds >
             snapshot.retiring_authority->activated_at_unix_seconds &&
         snapshot.retiring_authority->accepted_before_unix_seconds -
                 snapshot.retiring_authority->activated_at_unix_seconds <=
             snapshot.maximum_rotation_overlap_seconds;
}

CertificateStatus verify_certificate(
    const TrustSnapshot& snapshot,
    const CertificateEvidence& certificate,
    std::uint64_t now_unix_seconds) noexcept {
  if (!valid(snapshot)) return {CertificateErrc::invalid_trust_snapshot};
  if (!certificate.presented) return {CertificateErrc::certificate_absent};
  if (!certificate.chain_verified) {
    return {CertificateErrc::certificate_chain_unverified};
  }
  if (all_zero(certificate.cluster_id) ||
      all_zero(certificate.subject_id) || all_zero(certificate.serial) ||
      !valid(certificate.issuer) ||
      certificate.not_after_unix_seconds <=
          certificate.not_before_unix_seconds) {
    return {CertificateErrc::malformed_certificate};
  }
  if (certificate.cluster_id != snapshot.cluster_id) {
    return {CertificateErrc::wrong_cluster};
  }
  if (now_unix_seconds < certificate.not_before_unix_seconds) {
    return {CertificateErrc::certificate_not_yet_valid};
  }
  if (now_unix_seconds >= certificate.not_after_unix_seconds) {
    return {CertificateErrc::certificate_expired};
  }
  if (certificate.not_after_unix_seconds -
          certificate.not_before_unix_seconds >
      snapshot.maximum_certificate_lifetime_seconds) {
    return {CertificateErrc::certificate_lifetime_too_long};
  }
  if (certificate.issuer == snapshot.active_authority) return {};
  if (!snapshot.retiring_authority ||
      certificate.issuer != snapshot.retiring_authority->authority) {
    return {CertificateErrc::untrusted_authority};
  }
  if (now_unix_seconds >=
      snapshot.retiring_authority->accepted_before_unix_seconds) {
    return {CertificateErrc::retired_authority};
  }
  return {};
}

raft::core::Bytes encode_command(const Command& command) {
  raft::core::Bytes output(kCommandMagic.begin(), kCommandMagic.end());
  std::visit(
      [&output](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, BootstrapCommand>) {
          output.push_back(kBootstrap);
          put_array(output, value.cluster_id);
          put_authority(output, value.authority);
          put_u64(output, value.maximum_certificate_lifetime_seconds);
          put_u64(output, value.maximum_rotation_overlap_seconds);
        } else if constexpr (std::is_same_v<T, RotateCommand>) {
          output.push_back(kRotate);
          put_array(output, value.cluster_id);
          put_u64(output, value.expected_active_generation);
          put_authority(output, value.next_authority);
          put_u64(output, value.activated_at_unix_seconds);
          put_u64(output, value.old_accepted_before_unix_seconds);
        } else {
          output.push_back(kRetire);
          put_array(output, value.cluster_id);
          put_u64(output, value.expected_active_generation);
          put_u64(output, value.retiring_generation);
          put_u64(output, value.effective_at_unix_seconds);
        }
      },
      command);
  return output;
}

struct StateMachine::Impl {
  mutable std::shared_mutex mutex;
  TrustSnapshot state;
  bool bootstrapped{};
  raft::core::LogIndex last_applied{};
};

StateMachine::StateMachine() : impl_(std::make_unique<Impl>()) {}
StateMachine::~StateMachine() = default;
StateMachine::StateMachine(StateMachine&&) noexcept = default;
StateMachine& StateMachine::operator=(StateMachine&&) noexcept = default;

StateStatus StateMachine::apply_committed(
    const raft::core::LogEntry& entry,
    raft::core::LogIndex durable_commit_index) {
  std::unique_lock lock(impl_->mutex);
  if (entry.index == 0 || entry.term == 0 ||
      entry.index > durable_commit_index) {
    return failure(StateErrc::uncommitted_entry);
  }
  if (entry.index <= impl_->last_applied) {
    return failure(StateErrc::stale_entry);
  }
  const auto command = decode_command(entry.command);
  if (!command) return failure(StateErrc::malformed_command);

  TrustSnapshot candidate = impl_->state;
  bool bootstrapped = impl_->bootstrapped;
  StateStatus status = std::visit(
      [&](const auto& value) { return apply(candidate, bootstrapped, value); },
      *command);
  if (!status) return status;

  candidate.commit_index = entry.index;
  impl_->state = std::move(candidate);
  impl_->bootstrapped = bootstrapped;
  impl_->last_applied = entry.index;
  return {};
}

std::optional<TrustSnapshot> StateMachine::snapshot() const {
  std::shared_lock lock(impl_->mutex);
  if (!impl_->bootstrapped) return std::nullopt;
  return impl_->state;
}

std::optional<rpc::tls::AuthenticationPolicy>
StateMachine::authentication_policy() const {
  const auto current = snapshot();
  if (!current) return std::nullopt;
  std::optional<rpc::tls::RetiringAuthority> retiring;
  if (current->retiring_authority) {
    retiring = rpc::tls::RetiringAuthority{
        current->retiring_authority->authority.generation,
        current->retiring_authority->accepted_before_unix_seconds};
  }
  return rpc::tls::AuthenticationPolicy{
      current->cluster_id,
      current->active_authority.generation,
      retiring,
      current->maximum_certificate_lifetime_seconds,
      current->commit_index};
}

raft::core::LogIndex StateMachine::last_applied_index() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->last_applied;
}

}  // namespace harnessfs::security::ca
