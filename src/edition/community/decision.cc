#include <harnessfs/edition/decision.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <new>
#include <set>
#include <type_traits>

namespace harnessfs::edition {
namespace {

static_assert(std::is_standard_layout_v<hfs_edition_request_v1>);
static_assert(std::is_standard_layout_v<hfs_edition_extension_decision_v1>);
static_assert(std::is_standard_layout_v<hfs_edition_extension_v1>);
static_assert(sizeof(std::uint32_t) == 4);
static_assert(sizeof(std::uint64_t) == 8);

bool valid_role(NodeRole role) noexcept {
  switch (role) {
    case NodeRole::client:
    case NodeRole::metadata_witness:
    case NodeRole::storage: return true;
  }
  return false;
}

bool valid_operation(Operation operation) noexcept {
  switch (operation) {
    case Operation::join:
    case Operation::rejoin:
    case Operation::replace:
    case Operation::role_conversion:
    case Operation::remove: return true;
  }
  return false;
}

bool valid_policy_override(StoragePolicyOverride override) noexcept {
  switch (override) {
    case StoragePolicyOverride::none:
    case StoragePolicyOverride::legacy_raid6:
    case StoragePolicyOverride::raid5: return true;
  }
  return false;
}

std::int32_t invoke_decide(const hfs_edition_extension_v1* extension,
                           const hfs_edition_request_v1* request,
                           hfs_edition_extension_decision_v1* answer) noexcept {
  return extension->decide(extension->context, request, answer);
}

bool valid_identity(std::string_view identity) noexcept {
  return !identity.empty() && identity.size() <= kMaximumIdentityBytes &&
         std::all_of(identity.begin(), identity.end(), [](unsigned char value) {
           return value >= 0x21 && value <= 0x7e;
         });
}

bool all_zero(std::span<const std::uint8_t> bytes) noexcept {
  return std::all_of(bytes.begin(), bytes.end(),
                     [](std::uint8_t value) { return value == 0; });
}

hfs_edition_operation_v1 abi_operation(Operation operation) noexcept {
  switch (operation) {
    case Operation::join: return HFS_EDITION_OPERATION_JOIN;
    case Operation::rejoin: return HFS_EDITION_OPERATION_REJOIN;
    case Operation::replace: return HFS_EDITION_OPERATION_REPLACE;
    case Operation::role_conversion:
      return HFS_EDITION_OPERATION_ROLE_CONVERSION;
    case Operation::remove: return HFS_EDITION_OPERATION_REMOVE;
  }
  return 0;
}

Decision invalid(std::string detail) {
  Decision decision;
  decision.outcome = Outcome::invalid_request;
  decision.detail = std::move(detail);
  return decision;
}

struct EvaluatedProposal {
  Decision decision;
  Operation operation{Operation::join};
  std::uint64_t topology_epoch{};
  std::string old_identity;
  std::string new_identity;
};

std::optional<EvaluatedProposal> evaluate(const Proposal& proposal,
                                          Decision& error) {
  if (!valid_operation(proposal.operation) ||
      !valid_policy_override(proposal.policy_override) ||
      proposal.topology_epoch == 0 ||
      proposal.current_nodes.size() > kMaximumNodes ||
      !valid_identity(proposal.target_identity) ||
      !valid_role(proposal.target_role)) {
    error = invalid("invalid operation, epoch, role, identity, or roster size");
    return std::nullopt;
  }

  std::set<std::string_view> identities;
  std::uint32_t current_storage = 0;
  const Node* target = nullptr;
  const Node* replaced = nullptr;
  for (const auto& node : proposal.current_nodes) {
    if (!valid_identity(node.identity) || !valid_role(node.role) ||
        !identities.insert(node.identity).second) {
      error = invalid("the current roster has an invalid or duplicate identity");
      return std::nullopt;
    }
    if (node.role == NodeRole::storage) ++current_storage;
    if (node.identity == proposal.target_identity) target = &node;
    if (!proposal.replaced_identity.empty() &&
        node.identity == proposal.replaced_identity) {
      replaced = &node;
    }
  }

  std::uint32_t proposed_storage = current_storage;
  bool continuity = false;
  std::string old_identity;
  std::string new_identity = proposal.target_identity;
  switch (proposal.operation) {
    case Operation::join:
      if (target != nullptr || !proposal.replaced_identity.empty()) {
        error = invalid("a join requires a new identity and no replacement");
        return std::nullopt;
      }
      if (proposal.target_role == NodeRole::storage) ++proposed_storage;
      break;
    case Operation::rejoin:
      if (target == nullptr || target->role != proposal.target_role ||
          !proposal.replaced_identity.empty() ||
          !proposal.replaced_identity_fenced) {
        error = invalid(
            "a rejoin requires the same fenced identity and unchanged role");
        return std::nullopt;
      }
      continuity = true;
      old_identity = target->identity;
      break;
    case Operation::replace:
      if (target != nullptr || replaced == nullptr ||
          replaced->role != NodeRole::storage ||
          proposal.target_role != NodeRole::storage ||
          proposal.replaced_identity == proposal.target_identity ||
          !proposal.replaced_identity_fenced) {
        error = invalid(
            "replacement requires one existing fenced storage identity and one new storage identity");
        return std::nullopt;
      }
      continuity = true;
      old_identity = replaced->identity;
      break;
    case Operation::role_conversion:
      if (target == nullptr || target->role == proposal.target_role ||
          !proposal.replaced_identity.empty()) {
        error = invalid(
            "role conversion requires one existing identity and a different role");
        return std::nullopt;
      }
      old_identity = target->identity;
      if (target->role == NodeRole::storage) --proposed_storage;
      if (proposal.target_role == NodeRole::storage) ++proposed_storage;
      break;
    case Operation::remove:
      if (target == nullptr || !proposal.replaced_identity.empty()) {
        error = invalid("remove requires one existing identity");
        return std::nullopt;
      }
      old_identity = target->identity;
      if (target->role == NodeRole::storage) --proposed_storage;
      break;
  }

  const bool expansion = proposed_storage > current_storage;
  if (expansion && proposed_storage < kCommunityMinimumStorageNodes) {
    error = invalid("the storage admission path begins with storage node two");
    return std::nullopt;
  }
  if (proposal.policy_override == StoragePolicyOverride::legacy_raid6 &&
      proposed_storage == kCommunityMinimumStorageNodes) {
    error = invalid("legacy RAID-6 override requires at least 3 storage nodes");
    return std::nullopt;
  }
  Decision decision;
  decision.outcome = Outcome::admitted;
  decision.extension = ExtensionDisposition::not_needed;
  decision.current_storage_nodes = current_storage;
  decision.proposed_storage_nodes = proposed_storage;
  decision.net_expansion = expansion;
  decision.continuity_operation = continuity;
  decision.plan_only = true;
  decision.community_storage_profile = resolve_community_storage_profile(
      proposed_storage, proposal.policy_override);
  decision.detail = continuity ? "identity-safe continuity operation"
                               : "Community edition admission";
  return EvaluatedProposal{std::move(decision), proposal.operation,
                           proposal.topology_epoch, std::move(old_identity),
                           std::move(new_identity)};
}

Decision enterprise_decision(EvaluatedProposal evaluated,
                             ExtensionCandidate candidate) noexcept {
  auto& result = evaluated.decision;
  result.outcome = Outcome::enterprise_required;
  result.extension = ExtensionDisposition::absent;
  result.detail = "net storage expansion requires Enterprise";
  const auto* extension = candidate.descriptor;
  if (extension == nullptr) return result;
  if (candidate.trust != ExtensionTrust::trusted) {
    result.extension = ExtensionDisposition::untrusted;
    return result;
  }
  if (extension->struct_size != HFS_EDITION_EXTENSION_V1_SIZE ||
      extension->abi_version != HFS_EDITION_EXTENSION_ABI_V1 ||
      extension->flags != 0 || extension->reserved0 != 0 ||
      extension->decide == nullptr ||
      !all_zero(extension->reserved)) {
    result.extension = ExtensionDisposition::incompatible;
    return result;
  }

  hfs_edition_request_v1 request{};
  request.struct_size = HFS_EDITION_REQUEST_V1_SIZE;
  request.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  request.operation = abi_operation(evaluated.operation);
  request.current_storage_nodes = result.current_storage_nodes;
  request.proposed_storage_nodes = result.proposed_storage_nodes;
  request.net_expansion = result.net_expansion ? 1U : 0U;
  request.continuity_operation = result.continuity_operation ? 1U : 0U;
  request.topology_epoch = evaluated.topology_epoch;
  request.old_identity_length =
      static_cast<std::uint32_t>(evaluated.old_identity.size());
  request.new_identity_length =
      static_cast<std::uint32_t>(evaluated.new_identity.size());
  std::copy(evaluated.old_identity.begin(), evaluated.old_identity.end(),
            request.old_identity);
  std::copy(evaluated.new_identity.begin(), evaluated.new_identity.end(),
            request.new_identity);

  hfs_edition_extension_decision_v1 answer{};
  answer.struct_size = HFS_EDITION_DECISION_V1_SIZE;
  answer.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  const std::int32_t status = invoke_decide(extension, &request, &answer);
  if (status != 0) {
    result.extension = ExtensionDisposition::failed;
    return result;
  }
  const bool known_reason =
      answer.reason == HFS_EDITION_EXTENSION_REASON_NONE ||
      answer.reason == HFS_EDITION_EXTENSION_REASON_ENTITLEMENT ||
      answer.reason == HFS_EDITION_EXTENSION_REASON_RELEASE_CEILING;
  const bool known_outcome =
      answer.outcome == HFS_EDITION_EXTENSION_ADMITTED ||
      answer.outcome == HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED;
  if (answer.struct_size != HFS_EDITION_DECISION_V1_SIZE ||
      answer.abi_version != HFS_EDITION_EXTENSION_ABI_V1 ||
      answer.reserved0 != 0 || !all_zero(answer.reserved) || !known_reason ||
      !known_outcome ||
      (answer.outcome == HFS_EDITION_EXTENSION_ADMITTED &&
       (answer.validated_storage_node_ceiling <
            result.proposed_storage_nodes ||
        answer.validated_storage_node_ceiling <=
            kCommunityMaximumStorageNodes ||
        answer.validated_storage_node_ceiling > kMaximumNodes))) {
    result.extension = ExtensionDisposition::malformed;
    return result;
  }
  if (answer.outcome == HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED) {
    result.extension = ExtensionDisposition::denied;
    return result;
  }
  result.outcome = Outcome::admitted;
  result.extension = ExtensionDisposition::admitted;
  result.detail = "trusted Enterprise extension admitted validated expansion";
  return result;
}

}  // namespace

std::optional<CommunityStorageProfile> resolve_community_storage_profile(
    std::uint32_t storage_nodes,
    StoragePolicyOverride policy_override) noexcept {
  if (storage_nodes < kCommunityMinimumStorageNodes ||
      storage_nodes > kCommunityMaximumStorageNodes ||
      !valid_policy_override(policy_override)) {
    return std::nullopt;
  }
  if (policy_override == StoragePolicyOverride::legacy_raid6) {
    if (storage_nodes == 2) return std::nullopt;
    if (storage_nodes == 3) {
      return CommunityStorageProfile{platform::ports::PlacementPolicy::raid6,
                                     1, 2, 3, format::kCommunityV2FullMask, true};
    }
    return CommunityStorageProfile{platform::ports::PlacementPolicy::raid6,
                                   2, 2, 3, format::kCommunityV2FullMask, true};
  }
  const std::uint8_t k = static_cast<std::uint8_t>(storage_nodes - 1);
  return CommunityStorageProfile{platform::ports::PlacementPolicy::raid5,
                                 k, 1, 2, format::kCommunityV2FullMask, false};
}

std::string_view Decision::stable_code() const noexcept {
  return to_string(outcome);
}

Decision DecisionEngine::decide(const Proposal& proposal,
                                ExtensionCandidate extension) const noexcept {
  try {
    Decision error;
    auto evaluated = evaluate(proposal, error);
    if (!evaluated) return error;
    if (!evaluated->decision.net_expansion ||
        evaluated->decision.proposed_storage_nodes <=
            kCommunityMaximumStorageNodes) {
      return std::move(evaluated->decision);
    }
    return enterprise_decision(std::move(*evaluated), extension);
  } catch (const std::bad_alloc&) {
    return invalid("unable to evaluate bounded admission request");
  }
}

std::string_view to_string(NodeRole role) noexcept {
  switch (role) {
    case NodeRole::client: return "client";
    case NodeRole::metadata_witness: return "metadata_witness";
    case NodeRole::storage: return "storage";
  }
  return "unknown";
}

std::string_view to_string(Operation operation) noexcept {
  switch (operation) {
    case Operation::join: return "join";
    case Operation::rejoin: return "rejoin";
    case Operation::replace: return "replace";
    case Operation::role_conversion: return "role_conversion";
    case Operation::remove: return "remove";
  }
  return "unknown";
}

std::string_view to_string(Outcome outcome) noexcept {
  switch (outcome) {
    case Outcome::admitted: return "admitted";
    case Outcome::enterprise_required: return "enterprise_required";
    case Outcome::invalid_request: return "invalid_request";
    case Outcome::invariant_rejected: return "invariant_rejected";
    case Outcome::stale_plan: return "stale_plan";
    case Outcome::mutation_failed: return "mutation_failed";
  }
  return "invalid_request";
}

std::string_view to_string(ExtensionDisposition disposition) noexcept {
  switch (disposition) {
    case ExtensionDisposition::not_needed: return "not_needed";
    case ExtensionDisposition::absent: return "absent";
    case ExtensionDisposition::untrusted: return "untrusted";
    case ExtensionDisposition::incompatible: return "incompatible";
    case ExtensionDisposition::failed: return "failed";
    case ExtensionDisposition::malformed: return "malformed";
    case ExtensionDisposition::denied: return "denied";
    case ExtensionDisposition::admitted: return "admitted";
  }
  return "malformed";
}

}  // namespace harnessfs::edition
