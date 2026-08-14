#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <harnessfs/edition/decision.hpp>

namespace harnessfs::edition {

// Proofs remain Community-owned. An edition extension never sees or overrides
// them. Quorum is additionally queried from the mutation port at apply time.
struct SafetyProof {
  bool mutual_tls_authenticated{};
  bool checksum_policy_preserved{};
  bool fencing_current{};
  bool repair_reserve_preserved{};
  bool backup_recovery_preserved{};
  bool plan_first_confirmation{};

  [[nodiscard]] bool complete() const noexcept;
};

struct AdmissionPlan {
  std::uint32_t schema_version{1};
  Proposal proposal;
  Decision decision;
  std::string id;
};

struct ApplyResult {
  Decision decision;
  bool membership_committed{};
  bool devices_formatted{};
  bool shard_placement_enabled{};
};

class MutationPort {
 public:
  virtual ~MutationPort() = default;
  [[nodiscard]] virtual bool raft_quorum_available(
      std::uint64_t expected_topology_epoch) const noexcept = 0;
  [[nodiscard]] virtual bool commit_raft_membership(
      const Proposal& proposal) = 0;
  [[nodiscard]] virtual bool format_storage_devices(const Proposal& proposal) = 0;
  [[nodiscard]] virtual bool enable_shard_placement(
      const Proposal& proposal) = 0;
};

class AdmissionCoordinator {
 public:
  explicit AdmissionCoordinator(const DecisionEngine& decisions) noexcept;

  [[nodiscard]] AdmissionPlan plan(
      const Proposal& proposal,
      ExtensionCandidate extension = {}) const noexcept;
  [[nodiscard]] ApplyResult apply(
      const AdmissionPlan& plan, std::string_view confirmation,
      const SafetyProof& proof, MutationPort& mutations,
      ExtensionCandidate extension = {}) const noexcept;

 private:
  const DecisionEngine& decisions_;
};

}  // namespace harnessfs::edition
