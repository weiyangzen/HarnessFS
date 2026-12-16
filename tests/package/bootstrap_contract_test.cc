#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unistd.h>

namespace {

using namespace harnessfs;
using namespace harnessfs::community::bootstrap;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                    \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

class MemoryStore final : public StateStore {
 public:
  std::optional<State> load() const override { return state; }
  bool create(const State& value) override {
    if (state) return false;
    state = value;
    return true;
  }
  bool compare_exchange(std::uint64_t revision,
                        const State& replacement) override {
    if (!state || state->revision != revision ||
        replacement.revision != revision + 1) {
      return false;
    }
    state = replacement;
    return true;
  }
  bool erase_pending(std::uint64_t revision,
                     std::string_view cluster) override {
    if (!state || state->revision != revision ||
        state->cluster_id != cluster || state->phase != Phase::pending) {
      return false;
    }
    state.reset();
    return true;
  }
  std::optional<State> state;
};

class Mutations final : public edition::MutationPort {
 public:
  bool raft_quorum_available(std::uint64_t) const noexcept override {
    ++quorum_checks;
    return true;
  }
  bool commit_raft_membership(const edition::Proposal&) override {
    stages.emplace_back("raft");
    return true;
  }
  bool format_storage_devices(const edition::Proposal&) override {
    stages.emplace_back("format");
    return true;
  }
  bool enable_shard_placement(const edition::Proposal&) override {
    stages.emplace_back("shards");
    return true;
  }
  mutable unsigned quorum_checks{};
  std::vector<std::string> stages;
};

edition::SafetyProof safe() { return {true, true, true, true, true, true}; }

std::string secret(unsigned value) {
  return std::string(48, static_cast<char>('a' + value));
}

std::string psk_secret(unsigned value) {
  return std::string(48, static_cast<char>('A' + value));
}

IssuedToken issue(Service& service, unsigned value, std::uint64_t now = 100) {
  auto issued = service.issue_token(
      {"token-" + std::to_string(value), secret(value), now, now + 300,
       psk_secret(value)});
  REQUIRE(issued);
  return *issued.value;
}

JoinResponse join(Service& service, const IssuedToken& token,
                  std::string identity, edition::NodeRole role,
                  std::uint64_t now = 101) {
  JoinRequest request;
  request.target_identity = std::move(identity);
  request.target_role = role;
  request.token = token.encoded;
  request.now_unix_seconds = now;
  auto plan = service.plan_join(request);
  REQUIRE(plan);
  REQUIRE(plan.value->admission.decision.admitted());
  REQUIRE(plan.value->admission.decision.plan_only);
  auto applied = service.apply_join(*plan.value, plan.value->id, safe());
  REQUIRE(applied.error.code == Errc::none);
  REQUIRE(applied.changed);
  REQUIRE(applied.token_consumed);
  REQUIRE(!applied.apply.decision.plan_only);
  return applied;
}

void pending_to_serving_and_two_through_four_join() {
  MemoryStore store;
  Mutations mutations;
  const edition::DecisionEngine decisions;
  Service service(store, decisions, mutations, []() { return 101ULL; });
  REQUIRE(service.initialize_pending("cluster-1", "storage-1").code ==
          Errc::none);
  REQUIRE(store.state->phase == Phase::pending);

  const auto second = issue(service, 1);
  JoinRequest second_request{edition::Operation::join, "storage-2",
                             edition::NodeRole::storage, {}, false,
                             second.encoded, 101};
  auto planned = service.plan_join(second_request);
  REQUIRE(planned && planned.value->phase_before == Phase::pending);
  REQUIRE(planned.value->phase_after == Phase::serving);
  REQUIRE(mutations.stages.empty());
  DirectRpc rpc(service);
  auto rpc_plan = rpc.handle({RpcMode::plan_only, second_request, {}});
  REQUIRE(rpc_plan.plan && !rpc_plan.changed && mutations.stages.empty());
  auto unsafe = service.apply_join(*planned.value, planned.value->id, {});
  REQUIRE(unsafe.error.code == Errc::mutation_failed);
  REQUIRE(!unsafe.token_consumed && mutations.stages.empty());
  auto applied = rpc.handle(
      {RpcMode::apply, second_request, planned.value->id}, safe());
  REQUIRE(applied.changed && store.state->phase == Phase::serving);
  REQUIRE(store.state->nodes.size() == 2);

  second_request.target_identity = "storage-replay";
  auto replay = service.plan_join(second_request);
  REQUIRE(!replay && replay.error.code == Errc::token_consumed);
  join(service, issue(service, 2), "storage-3", edition::NodeRole::storage);
  join(service, issue(service, 3), "storage-4", edition::NodeRole::storage);
  REQUIRE(store.state->nodes.size() == 4);
}

void edition_boundary_precedes_tokens_and_mutation() {
  MemoryStore store;
  Mutations mutations;
  const edition::DecisionEngine decisions;
  Service service(store, decisions, mutations, []() { return 101ULL; });
  REQUIRE(service.initialize_pending("cluster-2", "storage-1").code ==
          Errc::none);
  join(service, issue(service, 1), "storage-2", edition::NodeRole::storage);
  join(service, issue(service, 2), "storage-3", edition::NodeRole::storage);
  join(service, issue(service, 3), "storage-4", edition::NodeRole::storage);

  const auto client_token = issue(service, 4);
  join(service, client_token, "client-1", edition::NodeRole::client);
  join(service, issue(service, 5), "witness-1",
       edition::NodeRole::metadata_witness);
  REQUIRE(store.state->nodes.size() == 6);

  JoinRequest fifth{edition::Operation::join, "storage-5",
                    edition::NodeRole::storage, {}, false,
                    "deliberately-invalid-token", 101};
  auto plan = service.plan_join(fifth);
  REQUIRE(plan);
  REQUIRE(plan.value->admission.decision.outcome ==
          edition::Outcome::enterprise_required);
  REQUIRE(plan.value->admission.decision.stable_code() ==
          "enterprise_required");
  DirectRpc rpc(service);
  const auto before = store.state;
  const auto stage_count = mutations.stages.size();
  auto response = rpc.handle({RpcMode::apply, fifth, "stale-or-absent"}, safe());
  REQUIRE(response.plan);
  REQUIRE(response.apply.decision.outcome ==
          edition::Outcome::enterprise_required);
  REQUIRE(response.plan->id == plan.value->id);
  REQUIRE(!response.changed && !response.token_consumed);
  REQUIRE(store.state == before && mutations.stages.size() == stage_count);

  JoinRequest conversion{edition::Operation::role_conversion, "client-1",
                         edition::NodeRole::storage, {}, false,
                         "also-invalid", 101};
  auto conversion_plan = service.plan_join(conversion);
  REQUIRE(conversion_plan);
  REQUIRE(conversion_plan.value->admission.decision.outcome ==
          edition::Outcome::enterprise_required);
  REQUIRE(store.state == before);
}

void expiry_restart_and_abandoned_cleanup() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-bootstrap-contract-" + std::to_string(::getpid()));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  Mutations mutations;
  const edition::DecisionEngine decisions;
  FileStateStore first(root);
  Service service(first, decisions, mutations, []() { return 500ULL; });
  REQUIRE(service.initialize_pending("cluster-3", "storage-1").code ==
          Errc::none);
  const auto expiring = issue(service, 1, 500);

  FileStateStore restarted_store(root);
  Service restarted(restarted_store, decisions, mutations,
                    []() { return 801ULL; });
  JoinRequest late{edition::Operation::join, "storage-2",
                   edition::NodeRole::storage, {}, false, expiring.encoded,
                   1};
  const auto expired = restarted.plan_join(late);
  REQUIRE(!expired && expired.error.code == Errc::token_expired);

  auto wipe = restarted.plan_abandon();
  REQUIRE(wipe);
  REQUIRE(restarted.apply_abandon(*wipe.value, "wrong").code ==
          Errc::stale_plan);
  REQUIRE(restarted_store.load());
  REQUIRE(restarted.apply_abandon(*wipe.value, wipe.value->id).code ==
          Errc::none);
  REQUIRE(!restarted_store.load());
  REQUIRE(!std::filesystem::exists(root / "bootstrap.state"));
  std::filesystem::remove_all(root, ignored);
}

}  // namespace

int main() {
  try {
    pending_to_serving_and_two_through_four_join();
    edition_boundary_precedes_tokens_and_mutation();
    expiry_restart_and_abandoned_cleanup();
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
