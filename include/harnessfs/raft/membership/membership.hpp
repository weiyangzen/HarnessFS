#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <harnessfs/raft/core/core.hpp>

namespace harnessfs::edition {
struct ExtensionCandidate;
}  // namespace harnessfs::edition

namespace harnessfs::raft::membership {

using core::LogIndex;
using core::NodeId;

enum class MembershipErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsafe_topology,
  unsupported_mode,
  change_in_progress,
  no_change_in_progress,
  stale_review,
  replacement_not_caught_up,
  unsafe_change,
  quorum_unavailable,
};

[[nodiscard]] constexpr std::string_view to_string(
    MembershipErrc error) noexcept {
  switch (error) {
    case MembershipErrc::none: return "none";
    case MembershipErrc::invalid_argument: return "invalid_argument";
    case MembershipErrc::unsafe_topology: return "unsafe_topology";
    case MembershipErrc::unsupported_mode: return "unsupported_mode";
    case MembershipErrc::change_in_progress: return "change_in_progress";
    case MembershipErrc::no_change_in_progress: return "no_change_in_progress";
    case MembershipErrc::stale_review: return "stale_review";
    case MembershipErrc::replacement_not_caught_up:
      return "replacement_not_caught_up";
    case MembershipErrc::unsafe_change: return "unsafe_change";
    case MembershipErrc::quorum_unavailable: return "quorum_unavailable";
  }
  return "unknown";
}

struct MembershipError {
  MembershipErrc code{MembershipErrc::none};
  std::string message;
};

struct Status {
  MembershipError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == MembershipErrc::none;
  }
  [[nodiscard]] static Status success() { return {}; }
  [[nodiscard]] static Status failure(MembershipErrc code,
                                      std::string message) {
    return {{code, std::move(message)}};
  }
};

template <class T>
class Result {
 public:
  [[nodiscard]] static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  [[nodiscard]] static Result failure(MembershipErrc code,
                                      std::string message) {
    Result result;
    result.error_ = {code, std::move(message)};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const MembershipError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  MembershipError error_{};
};

enum class VoterRole : std::uint8_t { storage = 1, external_witness = 2 };
enum class ClusterMode : std::uint8_t {
  three_storage_voters = 1,
  two_storage_and_witness = 2,
  two_voter_cp = 3,
  five_storage_voters = 4,
  four_storage_and_witness = 5,
};

// These are physical failure-domain identities, not display labels.  A set is
// eligible for the service-HA claim only when all three dimensions are
// nonempty and pairwise independent across voters.
struct FailureDomains {
  std::string host;
  std::string power;
  std::string persistent_storage;

  friend bool operator==(const FailureDomains&, const FailureDomains&) = default;
};

struct Voter {
  NodeId id{};
  VoterRole role{VoterRole::storage};
  FailureDomains domains;

  friend bool operator==(const Voter&, const Voter&) = default;
};

class VoterSet {
 public:
  static constexpr std::size_t kVoterCount = 3;
  static constexpr std::size_t kMaxVoterCount = 5;
  static constexpr std::size_t kQuorum = 2;
  static constexpr std::size_t kMaximumDomainBytes = 255;

  [[nodiscard]] static Result<VoterSet> create(std::vector<Voter> voters);
  [[nodiscard]] static Result<VoterSet> create_for_mode(
      std::vector<Voter> voters, bool edition_five_voter_admitted = false);
  [[nodiscard]] static Result<VoterSet> create_edition_gated(
      std::vector<Voter> voters,
      const edition::ExtensionCandidate& extension);

  [[nodiscard]] const std::vector<Voter>& voters() const noexcept;
  [[nodiscard]] ClusterMode mode() const noexcept;
  [[nodiscard]] std::size_t voter_count() const noexcept;
  [[nodiscard]] std::size_t quorum_size() const noexcept;
  [[nodiscard]] bool service_ha_certified() const noexcept;
  [[nodiscard]] bool contains(NodeId id) const noexcept;
  [[nodiscard]] const Voter* find(NodeId id) const noexcept;
  [[nodiscard]] bool has_quorum(
      const std::vector<NodeId>& acknowledgements) const noexcept;
  [[nodiscard]] LogIndex replication_quorum_index(
      const std::vector<std::pair<NodeId, LogIndex>>& matches) const noexcept;
  [[nodiscard]] std::array<std::uint8_t, 32> config_digest() const noexcept;
  [[nodiscard]] core::JournalIdentity to_journal_identity(
      NodeId self_id) const noexcept;

  friend bool operator==(const VoterSet&, const VoterSet&) = default;

 private:
  VoterSet(std::vector<Voter> voters, ClusterMode mode);
  std::vector<Voter> voters_;
  ClusterMode mode_{ClusterMode::three_storage_voters};
};

struct ChangeReview {
  std::string change_id;
  NodeId reviewer_id{};
  std::uint64_t expected_epoch{};
  LogIndex replacement_match_index{};
};

enum class MembershipPhase : std::uint8_t { stable = 1, joint = 2 };

// Membership transitions use joint consensus.  Exactly one voter may be
// replaced per transition, the survivor descriptors are immutable, and both
// the old and new majorities are required until the final configuration is
// durable.  This makes overlapping and one-step remove/add changes impossible.
class Membership {
 public:
  [[nodiscard]] static Result<Membership> create(VoterSet initial,
                                                  std::uint64_t epoch = 1);

  [[nodiscard]] const VoterSet& current() const noexcept;
  [[nodiscard]] const VoterSet* pending() const noexcept;
  [[nodiscard]] std::uint64_t epoch() const noexcept;
  [[nodiscard]] MembershipPhase phase() const noexcept;
  [[nodiscard]] bool joint_configuration_committed() const noexcept;

  [[nodiscard]] Status begin_change(VoterSet replacement,
                                    const ChangeReview& review,
                                    LogIndex committed_index);
  [[nodiscard]] Status begin_joint_transition(VoterSet replacement,
                                              std::uint64_t expected_epoch);
  [[nodiscard]] bool can_commit(
      const std::vector<NodeId>& acknowledgements) const noexcept;
  [[nodiscard]] LogIndex replication_quorum_index(
      const std::vector<std::pair<NodeId, LogIndex>>& matches) const noexcept;
  [[nodiscard]] Status commit_joint_configuration(
      const std::vector<NodeId>& acknowledgements);
  [[nodiscard]] Status finalize_change(
      const std::vector<NodeId>& acknowledgements);
  [[nodiscard]] Status abort_uncommitted_change();

  [[nodiscard]] core::Bytes encode_binary() const;
  [[nodiscard]] static Result<Membership> decode_binary(
      std::span<const std::uint8_t> bytes,
      bool edition_five_voter_admitted = true);

 private:
  Membership(VoterSet initial, std::uint64_t epoch);
  VoterSet current_;
  std::optional<VoterSet> pending_;
  std::uint64_t epoch_{};
  bool joint_committed_{};
};

}  // namespace harnessfs::raft::membership
