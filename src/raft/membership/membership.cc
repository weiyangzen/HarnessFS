#include <harnessfs/raft/membership/membership.hpp>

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

}  // namespace

VoterSet::VoterSet(std::vector<Voter> voters, ClusterMode mode)
    : voters_(std::move(voters)), mode_(mode) {}

Result<VoterSet> VoterSet::create(std::vector<Voter> voters) {
  if (voters.size() != kVoterCount) {
    return Result<VoterSet>::failure(
        MembershipErrc::invalid_argument,
        "a Community HA voter set contains exactly three voters");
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
  if (storage == 3 && witnesses == 0) {
    mode = ClusterMode::three_storage_voters;
  } else if (storage == 2 && witnesses == 1) {
    mode = ClusterMode::two_storage_and_witness;
  } else {
    return Result<VoterSet>::failure(
        MembershipErrc::unsupported_mode,
        "supported Community HA modes are three storage voters or two storage voters plus one witness");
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

const std::vector<Voter>& VoterSet::voters() const noexcept { return voters_; }
ClusterMode VoterSet::mode() const noexcept { return mode_; }
bool VoterSet::service_ha_certified() const noexcept { return true; }

bool VoterSet::contains(NodeId id) const noexcept { return find(id) != nullptr; }

const Voter* VoterSet::find(NodeId id) const noexcept {
  const auto found = std::lower_bound(
      voters_.begin(), voters_.end(), id,
      [](const Voter& voter, NodeId candidate) { return voter.id < candidate; });
  return found == voters_.end() || found->id != id ? nullptr : &*found;
}

bool VoterSet::has_quorum(
    const std::vector<NodeId>& acknowledgements) const noexcept {
  std::array<bool, kVoterCount> seen{};
  std::size_t count = 0;
  for (NodeId id : acknowledgements) {
    for (std::size_t index = 0; index != voters_.size(); ++index) {
      if (voters_[index].id == id && !seen[index]) {
        seen[index] = true;
        ++count;
      }
    }
  }
  return count >= kQuorum;
}

LogIndex VoterSet::replication_quorum_index(
    const std::vector<std::pair<NodeId, LogIndex>>& matches) const noexcept {
  std::array<LogIndex, kVoterCount> progress{};
  for (const auto& [id, match] : matches) {
    for (std::size_t index = 0; index != voters_.size(); ++index) {
      if (voters_[index].id == id) {
        progress[index] = std::max(progress[index], match);
      }
    }
  }
  std::sort(progress.begin(), progress.end());
  return progress[kVoterCount - kQuorum];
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
  if (common != VoterSet::kVoterCount - 1 || added == 0) {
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

}  // namespace harnessfs::raft::membership
