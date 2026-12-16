#include <harnessfs/edition/rpc.hpp>

namespace harnessfs::edition {

AdmissionRpcService::AdmissionRpcService(
    const AdmissionCoordinator& coordinator, MutationPort& mutations,
    ExtensionCandidate extension) noexcept
    : coordinator_(coordinator), mutations_(mutations), extension_(extension) {}

RpcResponse AdmissionRpcService::handle(const RpcRequest& request,
                                        const SafetyProof& host_safety) const noexcept {
  RpcResponse response;
  response.plan = coordinator_.plan(request.proposal, extension_);
  response.apply.decision = response.plan.decision;
  if (request.mode == RpcMode::plan_only || !response.plan.decision.admitted()) {
    return response;
  }
  response.apply = coordinator_.apply(response.plan, request.confirmation,
                                      host_safety, mutations_, extension_);
  response.changed = response.apply.membership_committed ||
                     response.apply.devices_formatted ||
                     response.apply.shard_placement_enabled;
  return response;
}

}  // namespace harnessfs::edition
