#include <harnessfs/edition/admission.hpp>

#include <iomanip>
#include <sstream>

namespace harnessfs::edition {
namespace {

std::string plan_id(const Proposal& proposal) {
  std::ostringstream canonical;
  canonical << "edition-admission-v1\n"
            << static_cast<unsigned>(proposal.operation) << '\n'
            << proposal.topology_epoch << '\n'
            << proposal.current_nodes.size() << '\n';
  for (const auto& node : proposal.current_nodes) {
    canonical << node.identity.size() << ':' << node.identity << ':'
              << static_cast<unsigned>(node.role) << '\n';
  }
  canonical << proposal.target_identity.size() << ':'
            << proposal.target_identity << ':'
            << static_cast<unsigned>(proposal.target_role) << '\n'
            << proposal.replaced_identity.size() << ':'
            << proposal.replaced_identity << ':'
            << (proposal.replaced_identity_fenced ? 1 : 0) << '\n';
  const auto bytes = canonical.str();
  std::ostringstream output;
  output << "edition-plan-v1:" << std::hex << std::setfill('0');
  for (unsigned char byte : bytes) {
    output << std::setw(2) << static_cast<unsigned>(byte);
  }
  return output.str();
}

Decision rejected(Outcome outcome, const Decision& original,
                  std::string detail) {
  Decision result = original;
  result.outcome = outcome;
  result.plan_only = true;
  result.detail = std::move(detail);
  return result;
}

bool adds_or_refreshes_storage(const Proposal& proposal) {
  if (proposal.target_role != NodeRole::storage) return false;
  return proposal.operation == Operation::join ||
         proposal.operation == Operation::rejoin ||
         proposal.operation == Operation::replace ||
         proposal.operation == Operation::role_conversion;
}

}  // namespace

bool SafetyProof::complete() const noexcept {
  return mutual_tls_authenticated && checksum_policy_preserved &&
         fencing_current && repair_reserve_preserved &&
         backup_recovery_preserved && plan_first_confirmation;
}

AdmissionCoordinator::AdmissionCoordinator(
    const DecisionEngine& decisions) noexcept
    : decisions_(decisions) {}

AdmissionPlan AdmissionCoordinator::plan(
    const Proposal& proposal, ExtensionCandidate extension) const noexcept {
  AdmissionPlan result;
  result.proposal = proposal;
  result.decision = decisions_.decide(proposal, extension);
  try {
    result.id = plan_id(proposal);
  } catch (...) {
    result.decision = rejected(Outcome::invalid_request, result.decision,
                               "unable to create bounded admission plan");
  }
  return result;
}

ApplyResult AdmissionCoordinator::apply(
    const AdmissionPlan& requested, std::string_view confirmation,
    const SafetyProof& proof, MutationPort& mutations,
    ExtensionCandidate extension) const noexcept {
  ApplyResult result;
  const auto current = plan(requested.proposal, extension);
  result.decision = current.decision;
  if (requested.schema_version != 1 || requested.id.empty() ||
      requested.id != current.id || confirmation != current.id ||
      requested.proposal != current.proposal) {
    result.decision = rejected(Outcome::stale_plan, current.decision,
                               "plan confirmation does not bind this topology");
    return result;
  }
  if (!current.decision.admitted()) return result;
  if (!proof.complete()) {
    result.decision = rejected(
        Outcome::invariant_rejected, current.decision,
        "Community mTLS, checksum, fencing, repair, backup, and plan-first proofs are mandatory");
    return result;
  }
  if (!mutations.raft_quorum_available(
          requested.proposal.topology_epoch)) {
    result.decision = rejected(
        Outcome::invariant_rejected, current.decision,
        "Raft quorum is required before admission mutation");
    return result;
  }
  try {
    if (!mutations.commit_raft_membership(requested.proposal)) {
      result.decision = rejected(Outcome::mutation_failed, current.decision,
                                 "Raft membership commit failed");
      return result;
    }
    result.membership_committed = true;
    if (adds_or_refreshes_storage(requested.proposal)) {
      if (!mutations.format_storage_devices(requested.proposal)) {
        result.decision = rejected(Outcome::mutation_failed, current.decision,
                                   "storage device formatting failed");
        return result;
      }
      result.devices_formatted = true;
      if (!mutations.enable_shard_placement(requested.proposal)) {
        result.decision = rejected(Outcome::mutation_failed, current.decision,
                                   "shard placement activation failed");
        return result;
      }
      result.shard_placement_enabled = true;
    }
  } catch (...) {
    result.decision = rejected(Outcome::mutation_failed, current.decision,
                               "mutation implementation failed closed");
    return result;
  }
  result.decision.plan_only = false;
  result.decision.detail = "quorum-enforced admission committed";
  return result;
}

}  // namespace harnessfs::edition
