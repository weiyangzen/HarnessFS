#include <harnessfs/edition/rpc.hpp>

#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs::edition;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

std::vector<Node> roster(std::uint32_t storage) {
  std::vector<Node> nodes;
  for (std::uint32_t index = 1; index <= storage; ++index) {
    nodes.push_back(
        {"storage-" + std::to_string(index), NodeRole::storage});
  }
  return nodes;
}

Proposal join(std::uint32_t current, std::string identity,
              NodeRole role = NodeRole::storage) {
  return {Operation::join, roster(current), std::move(identity), role, {},
          false, 9};
}

Decision decide(const Proposal& proposal, ExtensionCandidate extension = {}) {
  return DecisionEngine{}.decide(proposal, extension);
}

struct ExtensionContext {
  unsigned calls{};
  hfs_edition_request_v1 request{};
  std::uint32_t ceiling{8};
};

extern "C" std::int32_t allow_extension(
    void* opaque, const hfs_edition_request_v1* request,
    hfs_edition_extension_decision_v1* decision) {
  auto& context = *static_cast<ExtensionContext*>(opaque);
  ++context.calls;
  context.request = *request;
  decision->outcome = HFS_EDITION_EXTENSION_ADMITTED;
  decision->reason = HFS_EDITION_EXTENSION_REASON_ENTITLEMENT;
  decision->validated_storage_node_ceiling = context.ceiling;
  return 0;
}

extern "C" std::int32_t deny_extension(
    void* opaque, const hfs_edition_request_v1*,
    hfs_edition_extension_decision_v1* decision) {
  auto& calls = *static_cast<unsigned*>(opaque);
  ++calls;
  decision->outcome = HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED;
  decision->reason = HFS_EDITION_EXTENSION_REASON_ENTITLEMENT;
  return 0;
}

extern "C" std::int32_t failed_extension(
    void*, const hfs_edition_request_v1*,
    hfs_edition_extension_decision_v1*) {
  return 17;
}

extern "C" std::int32_t malformed_extension(
    void*, const hfs_edition_request_v1*,
    hfs_edition_extension_decision_v1* decision) {
  decision->struct_size = 1;
  decision->outcome = UINT32_MAX;
  return 0;
}

hfs_edition_extension_v1 descriptor(hfs_edition_decide_v1_fn function,
                                    void* context = nullptr) {
  hfs_edition_extension_v1 result{};
  result.struct_size = HFS_EDITION_EXTENSION_V1_SIZE;
  result.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  result.context = context;
  result.decide = function;
  return result;
}

ExtensionCandidate trusted(const hfs_edition_extension_v1& extension) {
  return {&extension, ExtensionTrust::trusted};
}

void community_counts_roles_and_continuity() {
  for (std::uint32_t proposed = 2; proposed <= 4; ++proposed) {
    const auto result = decide(join(proposed - 1, "new-" +
                                                      std::to_string(proposed)));
    REQUIRE(result.admitted());
    REQUIRE(result.current_storage_nodes == proposed - 1);
    REQUIRE(result.proposed_storage_nodes == proposed);
    REQUIRE(result.extension == ExtensionDisposition::not_needed);
    REQUIRE(result.community_storage_profile.has_value());
    REQUIRE(result.community_storage_profile->policy ==
            harnessfs::platform::ports::PlacementPolicy::raid5);
    REQUIRE(result.community_storage_profile->data_shards == proposed - 1);
    REQUIRE(result.community_storage_profile->parity_shards == 1);
    REQUIRE(result.community_storage_profile->hot_replicas == 2);
    REQUIRE(result.community_storage_profile->required_format_features ==
            harnessfs::format::kCommunityV2FullMask);
    REQUIRE(!result.community_storage_profile->legacy_raid6_override);
  }

  // Explicit legacy_raid6 compatibility vs default RAID-5 matrix.
  REQUIRE(!resolve_community_storage_profile(1).has_value());
  REQUIRE(!resolve_community_storage_profile(5).has_value());
  const auto p2 = resolve_community_storage_profile(2);
  REQUIRE(p2.has_value() && p2->data_shards == 1 && p2->parity_shards == 1 &&
          p2->hot_replicas == 2);
  REQUIRE(!resolve_community_storage_profile(
               2, StoragePolicyOverride::legacy_raid6)
               .has_value());
  const auto p3_r6 =
      resolve_community_storage_profile(3, StoragePolicyOverride::legacy_raid6);
  REQUIRE(p3_r6.has_value() &&
          p3_r6->policy == harnessfs::platform::ports::PlacementPolicy::raid6 &&
          p3_r6->data_shards == 1 && p3_r6->parity_shards == 2 &&
          p3_r6->hot_replicas == 3 && p3_r6->legacy_raid6_override);
  const auto p4_r6 =
      resolve_community_storage_profile(4, StoragePolicyOverride::legacy_raid6);
  REQUIRE(p4_r6.has_value() &&
          p4_r6->policy == harnessfs::platform::ports::PlacementPolicy::raid6 &&
          p4_r6->data_shards == 2 && p4_r6->parity_shards == 2 &&
          p4_r6->hot_replicas == 3 && p4_r6->legacy_raid6_override);

  auto two_node_legacy_r6 = join(1, "storage-2");
  two_node_legacy_r6.policy_override = StoragePolicyOverride::legacy_raid6;
  REQUIRE(decide(two_node_legacy_r6).outcome == Outcome::invalid_request);

  auto four_node_legacy_r6 = join(3, "storage-4");
  four_node_legacy_r6.policy_override = StoragePolicyOverride::legacy_raid6;
  const auto four_r6_dec = decide(four_node_legacy_r6);
  REQUIRE(four_r6_dec.admitted());
  REQUIRE(four_r6_dec.community_storage_profile == p4_r6);

  auto client_join = join(4, "client-900", NodeRole::client);
  client_join.current_nodes.push_back(
      {"witness-1", NodeRole::metadata_witness});
  client_join.current_nodes.push_back({"client-1", NodeRole::client});
  const auto client = decide(client_join);
  REQUIRE(client.admitted());
  REQUIRE(client.current_storage_nodes == 4);
  REQUIRE(client.proposed_storage_nodes == 4);

  auto witness_join = join(4, "witness-2", NodeRole::metadata_witness);
  const auto witness = decide(witness_join);
  REQUIRE(witness.admitted());
  REQUIRE(witness.proposed_storage_nodes == 4);

  Proposal replacement{Operation::replace, roster(5), "storage-new",
                       NodeRole::storage, "storage-2", true, 10};
  const auto replaced = decide(replacement);
  REQUIRE(replaced.admitted());
  REQUIRE(replaced.continuity_operation);
  REQUIRE(!replaced.net_expansion);
  REQUIRE(replaced.current_storage_nodes == 5);
  REQUIRE(replaced.proposed_storage_nodes == 5);

  replacement.replaced_identity_fenced = false;
  REQUIRE(decide(replacement).outcome == Outcome::invalid_request);

  Proposal rejoin{Operation::rejoin, roster(5), "storage-3",
                  NodeRole::storage, {}, true, 11};
  REQUIRE(decide(rejoin).admitted());
  rejoin.target_identity = "different-identity";
  REQUIRE(decide(rejoin).outcome == Outcome::invalid_request);

  Proposal shrink{Operation::remove, roster(5), "storage-5",
                  NodeRole::storage, {}, false, 12};
  const auto shrunk = decide(shrink);
  REQUIRE(shrunk.admitted());
  REQUIRE(shrunk.proposed_storage_nodes == 4);
}

void every_net_expansion_has_one_stable_default_deny_result() {
  const auto fifth = decide(join(4, "storage-5"));
  REQUIRE(fifth.outcome == Outcome::enterprise_required);
  REQUIRE(fifth.stable_code() == "enterprise_required");
  REQUIRE(fifth.plan_only);

  const auto later = decide(join(5, "storage-6"));
  REQUIRE(later.outcome == Outcome::enterprise_required);

  Proposal conversion{Operation::role_conversion, roster(4), "client-1",
                      NodeRole::storage, {}, false, 13};
  conversion.current_nodes.push_back({"client-1", NodeRole::client});
  const auto converted = decide(conversion);
  REQUIRE(converted.outcome == Outcome::enterprise_required);
  REQUIRE(converted.proposed_storage_nodes == 5);
}

void abi_negotiation_and_failures_default_deny() {
  const auto proposal = join(4, "storage-5");

  ExtensionContext allowed_context;
  auto allowed = descriptor(allow_extension, &allowed_context);
  const auto admitted = decide(proposal, trusted(allowed));
  REQUIRE(admitted.admitted());
  REQUIRE(admitted.extension == ExtensionDisposition::admitted);
  REQUIRE(allowed_context.calls == 1);
  REQUIRE(allowed_context.request.struct_size == HFS_EDITION_REQUEST_V1_SIZE);
  REQUIRE(allowed_context.request.abi_version ==
          HFS_EDITION_EXTENSION_ABI_V1);
  REQUIRE(allowed_context.request.operation == HFS_EDITION_OPERATION_JOIN);
  REQUIRE(allowed_context.request.current_storage_nodes == 4);
  REQUIRE(allowed_context.request.proposed_storage_nodes == 5);
  REQUIRE(allowed_context.request.net_expansion == 1);
  REQUIRE(allowed_context.request.topology_epoch == 9);
  REQUIRE(allowed_context.request.old_identity_length == 0);
  REQUIRE(allowed_context.request.new_identity_length == 9);
  REQUIRE(std::string_view(
              reinterpret_cast<const char*>(
                  allowed_context.request.new_identity),
              allowed_context.request.new_identity_length) == "storage-5");
  REQUIRE(!admitted.community_storage_profile.has_value());

  auto epoch_proposal = proposal;
  epoch_proposal.topology_epoch = 42;
  ExtensionContext epoch_ctx;
  auto epoch_ext = descriptor(allow_extension, &epoch_ctx);
  REQUIRE(decide(epoch_proposal, trusted(epoch_ext)).admitted());
  REQUIRE(epoch_ctx.request.topology_epoch == 42);

  ExtensionContext untrusted_context;
  auto untrusted_descriptor = descriptor(allow_extension, &untrusted_context);
  const auto untrusted = decide(
      proposal, {&untrusted_descriptor, ExtensionTrust::untrusted});
  REQUIRE(untrusted.outcome == Outcome::enterprise_required);
  REQUIRE(untrusted.extension == ExtensionDisposition::untrusted);
  REQUIRE(untrusted_context.calls == 0);

  auto incompatible = descriptor(allow_extension, &allowed_context);
  incompatible.abi_version = HFS_EDITION_EXTENSION_ABI_V1 + 1;
  const auto wrong_version = decide(proposal, trusted(incompatible));
  REQUIRE(wrong_version.outcome == Outcome::enterprise_required);
  REQUIRE(wrong_version.extension == ExtensionDisposition::incompatible);

  incompatible = descriptor(allow_extension, &allowed_context);
  incompatible.struct_size = 4;
  REQUIRE(decide(proposal, trusted(incompatible)).extension ==
          ExtensionDisposition::incompatible);
  incompatible = descriptor(allow_extension, &allowed_context);
  incompatible.struct_size = HFS_EDITION_EXTENSION_V1_SIZE + 32U;
  REQUIRE(decide(proposal, trusted(incompatible)).extension ==
          ExtensionDisposition::incompatible);
  incompatible = descriptor(allow_extension, &allowed_context);
  incompatible.reserved[0] = 1;
  REQUIRE(decide(proposal, trusted(incompatible)).extension ==
          ExtensionDisposition::incompatible);

  auto failed = descriptor(failed_extension);
  REQUIRE(decide(proposal, trusted(failed)).extension ==
          ExtensionDisposition::failed);
  auto malformed = descriptor(malformed_extension);
  REQUIRE(decide(proposal, trusted(malformed)).extension ==
          ExtensionDisposition::malformed);

  ExtensionContext low_ceiling_context;
  low_ceiling_context.ceiling = 4;
  auto low_ceiling = descriptor(allow_extension, &low_ceiling_context);
  REQUIRE(decide(proposal, trusted(low_ceiling)).extension ==
          ExtensionDisposition::malformed);

  unsigned deny_calls = 0;
  auto denying = descriptor(deny_extension, &deny_calls);
  const auto denied = decide(proposal, trusted(denying));
  REQUIRE(denied.outcome == Outcome::enterprise_required);
  REQUIRE(denied.extension == ExtensionDisposition::denied);
  REQUIRE(deny_calls == 1);

  // An extension cannot withhold the Community range.
  const auto fourth = decide(join(3, "storage-4"), trusted(denying));
  REQUIRE(fourth.admitted());
  REQUIRE(deny_calls == 1);
}

class RecordingMutations final : public MutationPort {
 public:
  bool raft_quorum_available(std::uint64_t epoch) const noexcept override {
    ++quorum_checks;
    last_epoch = epoch;
    return quorum;
  }
  bool commit_raft_membership(const Proposal&) override {
    stages.emplace_back("raft");
    return membership_result;
  }
  bool format_storage_devices(const Proposal&) override {
    stages.emplace_back("format");
    return format_result;
  }
  bool enable_shard_placement(const Proposal&) override {
    stages.emplace_back("placement");
    return placement_result;
  }

  mutable unsigned quorum_checks{};
  mutable std::uint64_t last_epoch{};
  bool quorum{true};
  bool membership_result{true};
  bool format_result{true};
  bool placement_result{true};
  std::vector<std::string> stages;
};

SafetyProof safe() {
  return {true, true, true, true, true, true};
}

void extension_cannot_weaken_community_invariants() {
  DecisionEngine decisions;
  AdmissionCoordinator coordinator(decisions);
  ExtensionContext context;
  auto extension = descriptor(allow_extension, &context);
  const auto candidate = trusted(extension);
  const auto plan = coordinator.plan(join(4, "storage-5"), candidate);
  REQUIRE(plan.decision.admitted());

  for (unsigned missing = 0; missing != 6; ++missing) {
    auto proof = safe();
    switch (missing) {
      case 0: proof.mutual_tls_authenticated = false; break;
      case 1: proof.checksum_policy_preserved = false; break;
      case 2: proof.fencing_current = false; break;
      case 3: proof.repair_reserve_preserved = false; break;
      case 4: proof.backup_recovery_preserved = false; break;
      case 5: proof.plan_first_confirmation = false; break;
    }
    RecordingMutations mutations;
    const auto applied = coordinator.apply(plan, plan.id, proof, mutations,
                                           candidate);
    REQUIRE(applied.decision.outcome == Outcome::invariant_rejected);
    REQUIRE(applied.decision.plan_only);
    REQUIRE(mutations.quorum_checks == 0);
    REQUIRE(mutations.stages.empty());
  }

  RecordingMutations no_quorum;
  no_quorum.quorum = false;
  const auto rejected =
      coordinator.apply(plan, plan.id, safe(), no_quorum, candidate);
  REQUIRE(rejected.decision.outcome == Outcome::invariant_rejected);
  REQUIRE(no_quorum.quorum_checks == 1);
  REQUIRE(no_quorum.stages.empty());

  RecordingMutations stale;
  const auto stale_result =
      coordinator.apply(plan, "edition-plan-v1:wrong", safe(), stale,
                        candidate);
  REQUIRE(stale_result.decision.outcome == Outcome::stale_plan);
  REQUIRE(stale.quorum_checks == 0);
  REQUIRE(stale.stages.empty());
}

void cli_and_direct_rpc_share_plan_only_denial_before_mutation() {
  DecisionEngine decisions;
  AdmissionCoordinator coordinator(decisions);
  RecordingMutations mutations;
  AdmissionRpcService rpc(coordinator, mutations);

  RpcRequest request;
  request.proposal = join(4, "storage-5");
  const auto planned = rpc.handle(request);
  REQUIRE(planned.plan.decision.stable_code() == "enterprise_required");
  REQUIRE(planned.plan.decision.plan_only);
  REQUIRE(!planned.changed);
  REQUIRE(mutations.quorum_checks == 0);
  REQUIRE(mutations.stages.empty());

  request.mode = RpcMode::apply;
  request.confirmation = planned.plan.id;
  const auto direct = rpc.handle(request, safe());
  REQUIRE(direct.plan.decision.stable_code() == "enterprise_required");
  REQUIRE(!direct.changed);
  REQUIRE(mutations.quorum_checks == 0);
  REQUIRE(mutations.stages.empty());

  for (auto blocked : {join(5, "storage-6"),
                       Proposal{Operation::role_conversion,
                                {{"storage-1", NodeRole::storage},
                                 {"storage-2", NodeRole::storage},
                                 {"storage-3", NodeRole::storage},
                                 {"storage-4", NodeRole::storage},
                                 {"client-1", NodeRole::client}},
                                "client-1", NodeRole::storage, {}, false, 9}}) {
    request = {};
    request.mode = RpcMode::apply;
    request.proposal = std::move(blocked);
    const auto blocked_plan = coordinator.plan(request.proposal);
    request.confirmation = blocked_plan.id;
    const auto response = rpc.handle(request, safe());
    REQUIRE(response.plan.decision.stable_code() == "enterprise_required");
    REQUIRE(response.plan.decision.plan_only);
    REQUIRE(!response.changed);
  }
  REQUIRE(mutations.quorum_checks == 0);
  REQUIRE(mutations.stages.empty());
}

void admitted_rpc_is_quorum_enforced_and_ordered() {
  DecisionEngine decisions;
  AdmissionCoordinator coordinator(decisions);
  RecordingMutations mutations;
  AdmissionRpcService rpc(coordinator, mutations);

  RpcRequest request;
  request.proposal = join(1, "storage-2");
  const auto planned = rpc.handle(request);
  REQUIRE(planned.plan.decision.admitted());
  request.mode = RpcMode::apply;
  request.confirmation = planned.plan.id;
  const auto applied = rpc.handle(request, safe());
  REQUIRE(applied.changed);
  REQUIRE(!applied.apply.decision.plan_only);
  REQUIRE(applied.apply.membership_committed);
  REQUIRE(applied.apply.devices_formatted);
  REQUIRE(applied.apply.shard_placement_enabled);
  REQUIRE(mutations.quorum_checks == 1);
  REQUIRE(mutations.last_epoch == 9);
  REQUIRE(mutations.stages ==
          std::vector<std::string>({"raft", "format", "placement"}));
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests{
      {"Community counts and continuity",
       community_counts_roles_and_continuity},
      {"stable default deny",
       every_net_expansion_has_one_stable_default_deny_result},
      {"ABI fail closed", abi_negotiation_and_failures_default_deny},
      {"invariant ownership", extension_cannot_weaken_community_invariants},
      {"RPC plan-only denial",
       cli_and_direct_rpc_share_plan_only_denial_before_mutation},
      {"quorum enforced apply", admitted_rpc_is_quorum_enforced_and_ordered},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& error) {
      std::cerr << name << ": " << error.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " Community edition contract tests passed\n";
  return 0;
}
