#pragma once

#include <string>

#include <harnessfs/edition/admission.hpp>

namespace harnessfs::edition {

enum class RpcMode : std::uint8_t { plan_only = 1, apply = 2 };

struct RpcRequest {
  RpcMode mode{RpcMode::plan_only};
  Proposal proposal;
  std::string confirmation;
};

struct RpcResponse {
  AdmissionPlan plan;
  ApplyResult apply;
  bool changed{};
};

// The CLI and a direct RPC handler share this exact service. Denials are data,
// not transport errors, and always carry the stable decision plus a plan ID.
class AdmissionRpcService {
 public:
  AdmissionRpcService(const AdmissionCoordinator& coordinator,
                      MutationPort& mutations,
                      ExtensionCandidate extension = {}) noexcept;

  // Safety proof is host-derived connection/control state, never RPC payload.
  [[nodiscard]] RpcResponse handle(
      const RpcRequest& request,
      const SafetyProof& host_safety = {}) const noexcept;

 private:
  const AdmissionCoordinator& coordinator_;
  MutationPort& mutations_;
  ExtensionCandidate extension_;
};

}  // namespace harnessfs::edition
