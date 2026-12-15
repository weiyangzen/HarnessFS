#include <harnessfs/raft/membership/membership.hpp>

#include <harnessfs/edition/decision.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <set>

namespace harnessfs::raft::membership {
namespace {

bool valid_domain(std::string_view value) {
  if (value.empty() || value.size() > VoterSet::kMaximumDomainBytes) {
    return false;
  }
  return std::all_of(value.begin(), value.end(), [](unsigned char character) {
    return character >= 0x21 && character <= 0x7e;
  });
}

template <class Projection>
bool distinct_domains(const std::vector<Voter>& voters, Projection projection) {
  std::set<std::string_view> values;
  for (const auto& voter : voters) {
    const std::string_view value = projection(voter.domains);
    if (!valid_domain(value) || !values.insert(value).second) {
      return false;
    }
  }
  return true;
}

void put_u16(core::Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v));
  out.push_back(static_cast<std::uint8_t>(v >> 8U));
}

void put_u64(core::Bytes& out, std::uint64_t v) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    out.push_back(static_cast<std::uint8_t>(v >> shift));
  }
}

void put_str(core::Bytes& out, const std::string& s) {
  put_u16(out, static_cast<std::uint16_t>(s.size()));
  out.insert(out.end(), s.begin(), s.end());
}

bool get_u8(std::span<const std::uint8_t> in, std::size_t& off,
            std::uint8_t& out) {
  if (off >= in.size()) return false;
  out = in[off++];
  return true;
}

bool get_u16(std::span<const std::uint8_t> in, std::size_t& off,
             std::uint16_t& out) {
  if (in.size() - off < 2) return false;
  out = static_cast<std::uint16_t>(in[off]) |
        static_cast<std::uint16_t>(in[off + 1]) << 8U;
  off += 2;
  return true;
}

bool get_u64(std::span<const std::uint8_t> in, std::size_t& off,
             std::uint64_t& out) {
  if (in.size() - off < 8) return false;
  out = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    out |= static_cast<std::uint64_t>(in[off++]) << shift;
  }
  return true;
}

bool get_str(std::span<const std::uint8_t> in, std::size_t& off,
             std::string& out) {
  std::uint16_t len = 0;
  if (!get_u16(in, off, len) || len > VoterSet::kMaximumDomainBytes ||
      in.size() - off < len) {
    return false;
  }
  out.assign(reinterpret_cast<const char*>(in.data() + off), len);
  off += len;
  return true;
}

void encode_voter_set(core::Bytes& out, const VoterSet& vs) {
  out.push_back(static_cast<std::uint8_t>(vs.voters().size()));
  for (const auto& v : vs.voters()) {
    put_u64(out, v.id);
    out.push_back(static_cast<std::uint8_t>(v.role));
    put_str(out, v.domains.host);
    put_str(out, v.domains.power);
    put_str(out, v.domains.persistent_storage);
  }
}

Result<VoterSet> decode_voter_set(std::span<const std::uint8_t> in,
                                  std::size_t& off,
                                  bool edition_five_voter_admitted) {
  std::uint8_t count = 0;
  if (!get_u8(in, off, count) || count == 0 || count > VoterSet::kMaxVoterCount) {
    return Result<VoterSet>::failure(MembershipErrc::invalid_argument,
                                     "invalid voter count in binary config");
  }
  std::vector<Voter> voters;
  voters.reserve(count);
  for (std::uint8_t i = 0; i != count; ++i) {
    Voter v;
    std::uint8_t role_raw = 0;
    if (!get_u64(in, off, v.id) || !get_u8(in, off, role_raw) ||
        !get_str(in, off, v.domains.host) ||
        !get_str(in, off, v.domains.power) ||
        !get_str(in, off, v.domains.persistent_storage)) {
      return Result<VoterSet>::failure(MembershipErrc::invalid_argument,
                                       "truncated voter entry in binary config");
    }
    v.role = static_cast<VoterRole>(role_raw);
    voters.push_back(std::move(v));
  }
  return VoterSet::create_for_mode(std::move(voters),
                                   edition_five_voter_admitted);
}

}  // namespace

VoterSet::VoterSet(std::vector<Voter> voters, ClusterMode mode)
    : voters_(std::move(voters)), mode_(mode) {}

Result<VoterSet> VoterSet::create(std::vector<Voter> voters) {
  if (voters.size() != kVoterCount) {
    return Result<VoterSet>::failure(
        MembershipErrc::invalid_argument,
        "a Community HA voter set contains exactly three voters");
  }
  return create_for_mode(std::move(voters), /*edition_five_voter_admitted=*/false);
}

Result<VoterSet> VoterSet::create_for_mode(std::vector<Voter> voters,
                                           bool edition_five_voter_admitted) {
  if (voters.size() != 2 && voters.size() != 3 && voters.size() != 5) {
    return Result<VoterSet>::failure(
        MembershipErrc::invalid_argument,
        "voter set must contain 2, 3, or 5 voters");
  }
  std::sort(voters.begin(), voters.end(),
            [](const Voter& left, const Voter& right) {
              return left.id < right.id;
            });
  if (voters.front().id == 0 ||
      std::adjacent_find(voters.begin(), voters.end(),
                         [](const Voter& left, const Voter& right) {
                           return left.id == right.id;
                         }) != voters.end()) {
    return Result<VoterSet>::failure(
        MembershipErrc::invalid_argument,
        "voter IDs must be distinct and nonzero");
  }

  std::size_t storage = 0;
  std::size_t witnesses = 0;
  for (const auto& voter : voters) {
    if (voter.role == VoterRole::storage) {
      ++storage;
    } else if (voter.role == VoterRole::external_witness) {
      ++witnesses;
    } else {
      return Result<VoterSet>::failure(MembershipErrc::unsupported_mode,
                                       "unknown voter role");
    }
  }

  ClusterMode mode;
  if (voters.size() == 2 && storage == 2 && witnesses == 0) {
    mode = ClusterMode::two_voter_cp;
  } else if (voters.size() == 3 && storage == 3 && witnesses == 0) {
    mode = ClusterMode::three_storage_voters;
  } else if (voters.size() == 3 && storage == 2 && witnesses == 1) {
    mode = ClusterMode::two_storage_and_witness;
  } else if (voters.size() == 5 &&
             ((storage == 5 && witnesses == 0) ||
              (storage == 4 && witnesses == 1))) {
    if (!edition_five_voter_admitted) {
      return Result<VoterSet>::failure(
          MembershipErrc::unsupported_mode,
          "5-voter membership requires edition admission");
    }
    mode = storage == 5 ? ClusterMode::five_storage_voters
                        : ClusterMode::four_storage_and_witness;
  } else {
    return Result<VoterSet>::failure(
        MembershipErrc::unsupported_mode,
        "unsupported storage/witness voter distribution");
  }

  const bool independent =
      distinct_domains(voters, [](const FailureDomains& value)
                                  -> const std::string& { return value.host; }) &&
      distinct_domains(voters, [](const FailureDomains& value)
                                  -> const std::string& { return value.power; }) &&
      distinct_domains(voters, [](const FailureDomains& value)
                                  -> const std::string& {
        return value.persistent_storage;
      });
  if (!independent) {
    return Result<VoterSet>::failure(
        MembershipErrc::unsafe_topology,
        "service-HA voters require independent host, power, and persistent-storage domains");
  }
  return Result<VoterSet>::success(VoterSet(std::move(voters), mode));
}

Result<VoterSet> VoterSet::create_edition_gated(
    std::vector<Voter> voters,
    const edition::ExtensionCandidate& extension) {
  bool five_admitted = false;
  if (voters.size() == 5) {
    edition::Proposal proposal;
    proposal.operation = edition::Operation::join;
    proposal.topology_epoch = 1;
    for (std::size_t i = 0; i < 4; ++i) {
      proposal.current_nodes.push_back(
          edition::Node{"voter-" + std::to_string(i + 1),
                        edition::NodeRole::storage});
    }
    proposal.target_identity = "voter-5";
    proposal.target_role = edition::NodeRole::storage;
    edition::DecisionEngine engine;
    const auto decision = engine.decide(proposal, extension);
    if (!decision.admitted()) {
      return Result<VoterSet>::failure(
          MembershipErrc::unsupported_mode,
          "edition engine denied 5-voter expansion: " + decision.detail);
    }
    five_admitted = true;
  }
  return create_for_mode(std::move(voters), five_admitted);
}

const std::vector<Voter>& VoterSet::voters() const noexcept { return voters_; }
ClusterMode VoterSet::mode() const noexcept { return mode_; }
std::size_t VoterSet::voter_count() const noexcept { return voters_.size(); }
std::size_t VoterSet::quorum_size() const noexcept {
  return voters_.size() / 2U + 1U;
}
bool VoterSet::service_ha_certified() const noexcept {
  return mode_ != ClusterMode::two_voter_cp;
}

bool VoterSet::contains(NodeId id) const noexcept { return find(id) != nullptr; }

const Voter* VoterSet::find(NodeId id) const noexcept {
  const auto found = std::lower_bound(
      voters_.begin(), voters_.end(), id,
      [](const Voter& voter, NodeId candidate) { return voter.id < candidate; });
  return found == voters_.end() || found->id != id ? nullptr : &*found;
}

bool VoterSet::has_quorum(
    const std::vector<NodeId>& acknowledgements) const noexcept {
  std::array<bool, kMaxVoterCount> seen{};
  std::size_t count = 0;
  for (NodeId id : acknowledgements) {
    for (std::size_t index = 0; index != voters_.size(); ++index) {
      if (voters_[index].id == id && !seen[index]) {
        seen[index] = true;
        ++count;
      }
    }
  }
  return count >= quorum_size();
}

LogIndex VoterSet::replication_quorum_index(
    const std::vector<std::pair<NodeId, LogIndex>>& matches) const noexcept {
  std::array<LogIndex, kMaxVoterCount> progress{};
  const std::size_t n = voters_.size();
  for (const auto& [id, match] : matches) {
    for (std::size_t index = 0; index != n; ++index) {
      if (voters_[index].id == id) {
        progress[index] = std::max(progress[index], match);
      }
    }
  }
  std::sort(progress.begin(), progress.begin() + static_cast<std::ptrdiff_t>(n));
  return progress[n - quorum_size()];
}

std::array<std::uint8_t, 32> VoterSet::config_digest() const noexcept {
  platform::crypto::Blake3Hasher hasher;
  static constexpr std::string_view kDomain{"HFS-VOTER-CFG-v2\0", 17};
  hasher.update(kDomain);
  hasher.update_le64(static_cast<std::uint64_t>(mode_));
  hasher.update_le64(voters_.size());
  for (const auto& v : voters_) {
    hasher.update_le64(v.id);
    hasher.update_le16(static_cast<std::uint16_t>(v.role));
    hasher.update_le16(static_cast<std::uint16_t>(v.domains.host.size()));
    hasher.update(v.domains.host);
    hasher.update_le16(static_cast<std::uint16_t>(v.domains.power.size()));
    hasher.update(v.domains.power);
    hasher.update_le16(
        static_cast<std::uint16_t>(v.domains.persistent_storage.size()));
    hasher.update(v.domains.persistent_storage);
  }
  return hasher.finalize();
}

core::JournalIdentity VoterSet::to_journal_identity(
    NodeId self_id) const noexcept {
  core::JournalIdentity out;
  out.self_id = self_id;
  for (const auto& v : voters_) {
    if (v.id != self_id && out.peer_id == 0) {
      out.peer_id = v.id;
    }
    out.voters.push_back(v.id);
  }
  out.quorum_size = static_cast<std::uint16_t>(quorum_size());
  out.edition_five_voter_admitted = (voters_.size() == 5);
  return out;
}

Membership::Membership(VoterSet initial, std::uint64_t epoch)
    : current_(std::move(initial)), epoch_(epoch) {}

Result<Membership> Membership::create(VoterSet initial, std::uint64_t epoch) {
  if (epoch == 0) {
    return Result<Membership>::failure(MembershipErrc::invalid_argument,
                                       "membership epoch must be nonzero");
  }
  return Result<Membership>::success(Membership(std::move(initial), epoch));
}

const VoterSet& Membership::current() const noexcept { return current_; }
const VoterSet* Membership::pending() const noexcept {
  return pending_ ? &*pending_ : nullptr;
}
std::uint64_t Membership::epoch() const noexcept { return epoch_; }
MembershipPhase Membership::phase() const noexcept {
  return pending_ ? MembershipPhase::joint : MembershipPhase::stable;
}
bool Membership::joint_configuration_committed() const noexcept {
  return joint_committed_;
}

Status Membership::begin_change(VoterSet replacement,
                                const ChangeReview& review,
                                LogIndex committed_index) {
  if (pending_) {
    return Status::failure(MembershipErrc::change_in_progress,
                           "a membership change is already in progress");
  }
  if (review.change_id.empty() || !current_.contains(review.reviewer_id)) {
    return Status::failure(
        MembershipErrc::invalid_argument,
        "change review must name an existing voter and a nonempty review ID");
  }
  if (review.expected_epoch != epoch_) {
    return Status::failure(MembershipErrc::stale_review,
                           "change review does not bind the current epoch");
  }
  if (epoch_ == UINT64_MAX) {
    return Status::failure(MembershipErrc::unsafe_change,
                           "membership epoch space is exhausted");
  }

  std::size_t common = 0;
  NodeId added = 0;
  for (const auto& voter : replacement.voters()) {
    if (const auto* old = current_.find(voter.id)) {
      if (*old != voter) {
        return Status::failure(
            MembershipErrc::unsafe_change,
            "a surviving voter cannot change role or failure-domain identity in place");
      }
      ++common;
    } else {
      added = voter.id;
    }
  }
  if (common + 1 != current_.voter_count() ||
      replacement.voter_count() != current_.voter_count() || added == 0) {
    return Status::failure(
        MembershipErrc::unsafe_change,
        "a reviewed transition must replace exactly one voter");
  }
  if (review.replacement_match_index < committed_index) {
    return Status::failure(
        MembershipErrc::replacement_not_caught_up,
        "replacement voter is behind the committed log");
  }
  pending_.emplace(std::move(replacement));
  joint_committed_ = false;
  return Status::success();
}

Status Membership::begin_joint_transition(VoterSet replacement,
                                          std::uint64_t expected_epoch) {
  if (pending_) {
    return Status::failure(MembershipErrc::change_in_progress,
                           "a membership change is already in progress");
  }
  if (expected_epoch != epoch_) {
    return Status::failure(MembershipErrc::stale_review,
                           "joint transition does not bind the current epoch");
  }
  if (epoch_ == UINT64_MAX) {
    return Status::failure(MembershipErrc::unsafe_change,
                           "membership epoch space is exhausted");
  }
  for (const auto& voter : replacement.voters()) {
    if (const auto* old = current_.find(voter.id)) {
      if (*old != voter) {
        return Status::failure(
            MembershipErrc::unsafe_change,
            "surviving voter cannot mutate role or failure domains");
      }
    }
  }
  pending_.emplace(std::move(replacement));
  joint_committed_ = false;
  return Status::success();
}

bool Membership::can_commit(
    const std::vector<NodeId>& acknowledgements) const noexcept {
  return current_.has_quorum(acknowledgements) &&
         (!pending_ || pending_->has_quorum(acknowledgements));
}

LogIndex Membership::replication_quorum_index(
    const std::vector<std::pair<NodeId, LogIndex>>& matches) const noexcept {
  const LogIndex current = current_.replication_quorum_index(matches);
  return pending_ ? std::min(current, pending_->replication_quorum_index(matches))
                  : current;
}

Status Membership::commit_joint_configuration(
    const std::vector<NodeId>& acknowledgements) {
  if (!pending_) {
    return Status::failure(MembershipErrc::no_change_in_progress,
                           "there is no joint configuration to commit");
  }
  if (!can_commit(acknowledgements)) {
    return Status::failure(
        MembershipErrc::quorum_unavailable,
        "joint consensus requires a majority of both voter sets");
  }
  joint_committed_ = true;
  return Status::success();
}

Status Membership::finalize_change(
    const std::vector<NodeId>& acknowledgements) {
  if (!pending_) {
    return Status::failure(MembershipErrc::no_change_in_progress,
                           "there is no membership change to finalize");
  }
  if (!joint_committed_) {
    return Status::failure(
        MembershipErrc::unsafe_change,
        "the joint configuration must commit before finalization");
  }
  if (!can_commit(acknowledgements)) {
    return Status::failure(
        MembershipErrc::quorum_unavailable,
        "final configuration requires a majority of both voter sets");
  }
  current_ = std::move(*pending_);
  pending_.reset();
  joint_committed_ = false;
  ++epoch_;
  return Status::success();
}

Status Membership::abort_uncommitted_change() {
  if (!pending_) {
    return Status::failure(MembershipErrc::no_change_in_progress,
                           "there is no membership change to abort");
  }
  if (joint_committed_) {
    return Status::failure(
        MembershipErrc::unsafe_change,
        "a committed joint configuration cannot be abandoned");
  }
  pending_.reset();
  return Status::success();
}

core::Bytes Membership::encode_binary() const {
  core::Bytes out;
  out.push_back(1);  // version
  put_u64(out, epoch_);
  const std::uint8_t flags =
      (pending_ ? 1U : 0U) | (joint_committed_ ? 2U : 0U);
  out.push_back(flags);
  encode_voter_set(out, current_);
  if (pending_) {
    encode_voter_set(out, *pending_);
  }
  return out;
}

Result<Membership> Membership::decode_binary(
    std::span<const std::uint8_t> bytes, bool edition_five_voter_admitted) {
  std::size_t off = 0;
  std::uint8_t version = 0;
  std::uint64_t epoch = 0;
  std::uint8_t flags = 0;
  if (!get_u8(bytes, off, version) || version != 1 ||
      !get_u64(bytes, off, epoch) || epoch == 0 ||
      !get_u8(bytes, off, flags)) {
    return Result<Membership>::failure(MembershipErrc::invalid_argument,
                                       "corrupt membership binary header");
  }
  auto cur = decode_voter_set(bytes, off, edition_five_voter_admitted);
  if (!cur) {
    return Result<Membership>::failure(cur.error().code, cur.error().message);
  }
  Membership m(std::move(cur).value(), epoch);
  if ((flags & 1U) != 0) {
    auto pend = decode_voter_set(bytes, off, edition_five_voter_admitted);
    if (!pend) {
      return Result<Membership>::failure(pend.error().code,
                                         pend.error().message);
    }
    m.pending_.emplace(std::move(pend).value());
    m.joint_committed_ = (flags & 2U) != 0;
  }
  if (off != bytes.size()) {
    return Result<Membership>::failure(MembershipErrc::invalid_argument,
                                       "trailing bytes in membership binary");
  }
  return Result<Membership>::success(std::move(m));
}

}  // namespace harnessfs::raft::membership
