#include <harnessfs/plan/operation_plan.hpp>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include <unistd.h>

namespace {

using namespace harnessfs::plan;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

constexpr std::string_view digest_a =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
constexpr std::string_view digest_b =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

PlanSpec specification() {
  PlanSpec spec;
  spec.operation = "disk.replace";
  spec.cluster = {"cluster-3c6c", 71};
  // Deliberately reversed: creation must canonicalize set-like bindings.
  spec.devices = {{"node-b", "wwn-target", 4'000'000, 9},
                  {"node-a", "wwn-source", 3'000'000, 4}};
  spec.baseline = {55, std::string(digest_a)};
  spec.expected_movement = {
      {std::string(digest_b), "wwn-source", "wwn-target", 1'048'576}};
  spec.issued_at_unix_seconds = 1'000;
  spec.expires_at_unix_seconds = 1'100;
  return spec;
}

OperationPlan make_plan() {
  auto created = OperationPlan::create(specification());
  CHECK(created);
  return *created.plan;
}

void content_address_and_schema_bind_every_safety_input() {
  const auto plan = make_plan();
  CHECK(valid_sha256(plan.id()));
  CHECK(plan.id() ==
        "sha256:2a2d00c8489c53210b73e0e7d0e32543e56a9f693a542542fce5925d33d4561a");
  CHECK(plan.devices().front().stable_id == "wwn-source");
  CHECK(plan.canonical_json().find("\"cluster_id\":\"cluster-3c6c\"") !=
        std::string_view::npos);
  CHECK(plan.canonical_json().find("\"config_epoch\":71") !=
        std::string_view::npos);
  CHECK(plan.canonical_json().find("\"capacity_bytes\":3000000") !=
        std::string_view::npos);
  CHECK(plan.canonical_json().find("\"topology_epoch\":55") !=
        std::string_view::npos);
  CHECK(plan.canonical_json().find(std::string(digest_b)) !=
        std::string_view::npos);
  CHECK(plan.canonical_json().find("\"bytes\":1048576") !=
        std::string_view::npos);

  auto reordered = specification();
  std::reverse(reordered.devices.begin(), reordered.devices.end());
  auto same = OperationPlan::create(std::move(reordered));
  CHECK(same && same.plan->id() == plan.id());

  auto changed = specification();
  ++changed.devices.front().capacity_bytes;
  auto different = OperationPlan::create(std::move(changed));
  CHECK(different && different.plan->id() != plan.id());

  changed = specification();
  ++changed.baseline.topology_epoch;
  different = OperationPlan::create(std::move(changed));
  CHECK(different && different.plan->id() != plan.id());

  changed = specification();
  ++changed.expected_movement.front().bytes;
  different = OperationPlan::create(std::move(changed));
  CHECK(different && different.plan->id() != plan.id());
}

void malformed_specs_fail_closed() {
  auto invalid = specification();
  invalid.schema_version = 2;
  CHECK(!OperationPlan::create(std::move(invalid)));

  invalid = specification();
  invalid.devices.front().stable_id = invalid.devices.back().stable_id;
  CHECK(!OperationPlan::create(std::move(invalid)));

  invalid = specification();
  invalid.expected_movement.front().destination_device_id = "not-planned";
  CHECK(!OperationPlan::create(std::move(invalid)));

  invalid = specification();
  invalid.baseline.state_digest[7] = 'A';
  CHECK(!OperationPlan::create(std::move(invalid)));

  invalid = specification();
  invalid.expires_at_unix_seconds = invalid.issued_at_unix_seconds;
  CHECK(!OperationPlan::create(std::move(invalid)));
}

void every_rejection_precedes_mutation_and_ledger_claim() {
  const auto plan = make_plan();
  PlanCatalog catalog;
  CHECK(catalog.stage(plan).code == Errc::none);
  CHECK(catalog.stage(plan).code == Errc::none);
  CHECK(catalog.size() == 1);
  MemoryReplayLedger ledger;
  ExecutionGate gate(catalog, ledger);
  int mutations = 0;
  const Mutation mutate = [&](const OperationPlan&) {
    ++mutations;
    return MutationResult{true, "should not run"};
  };

  auto confirmation = confirmation_for(plan);
  confirmation.plan_id = std::string(digest_a);
  auto result = gate.apply(confirmation, 1'050, mutate);
  CHECK(!result && result.error.code == Errc::unplanned);

  confirmation = confirmation_for(plan);
  result = gate.apply(confirmation, 999, mutate);
  CHECK(!result && result.error.code == Errc::stale);
  result = gate.apply(confirmation, 1'100, mutate);
  CHECK(!result && result.error.code == Errc::stale);

  confirmation = confirmation_for(plan);
  ++confirmation.cluster.config_epoch;
  result = gate.apply(confirmation, 1'050, mutate);
  CHECK(!result && result.error.code == Errc::cluster_mismatch);

  confirmation = confirmation_for(plan);
  ++confirmation.devices.front().capacity_bytes;
  result = gate.apply(confirmation, 1'050, mutate);
  CHECK(!result && result.error.code == Errc::device_mismatch);

  confirmation = confirmation_for(plan);
  ++confirmation.baseline.topology_epoch;
  result = gate.apply(confirmation, 1'050, mutate);
  CHECK(!result && result.error.code == Errc::baseline_mismatch);

  confirmation = confirmation_for(plan);
  ++confirmation.expected_movement.front().bytes;
  result = gate.apply(confirmation, 1'050, mutate);
  CHECK(!result && result.error.code == Errc::movement_mismatch);

  CHECK(mutations == 0);
  CHECK(ledger.size() == 0);
}

void a_fresh_matching_plan_executes_once() {
  const auto plan = make_plan();
  PlanCatalog catalog;
  CHECK(catalog.stage(plan).code == Errc::none);
  MemoryReplayLedger ledger;
  ExecutionGate gate(catalog, ledger);
  std::atomic<int> mutations{};
  const auto confirmation = confirmation_for(plan);
  std::vector<ApplyResult> results(12);
  std::vector<std::thread> contenders;
  for (std::size_t index = 0; index != results.size(); ++index) {
    contenders.emplace_back([&, index] {
      results[index] = gate.apply(
          confirmation, 1'050, [&](const OperationPlan& applied) {
            ++mutations;
            CHECK(applied.id() == plan.id());
            return MutationResult{true, "replacement committed"};
          });
    });
  }
  for (auto& contender : contenders) contender.join();
  int committed = 0;
  int replayed = 0;
  for (const auto& result : results) {
    if (result) {
      ++committed;
      CHECK(result.receipt->plan_id == plan.id());
      CHECK(result.receipt->operation == "disk.replace");
    } else if (result.error.code == Errc::replayed) {
      ++replayed;
    }
  }
  CHECK(committed == 1);
  CHECK(replayed == 11);
  CHECK(mutations == 1);
  CHECK(ledger.size() == 1);
}

void a_started_mutation_cannot_be_replayed_after_failure() {
  const auto plan = make_plan();
  PlanCatalog catalog;
  CHECK(catalog.stage(plan).code == Errc::none);
  MemoryReplayLedger ledger;
  ExecutionGate gate(catalog, ledger);
  int mutations = 0;
  auto result = gate.apply(
      confirmation_for(plan), 1'050, [&](const OperationPlan&) {
        ++mutations;
        return MutationResult{false, "injected commit uncertainty"};
      });
  CHECK(!result && result.error.code == Errc::mutation_failed);
  result = gate.apply(
      confirmation_for(plan), 1'050, [&](const OperationPlan&) {
        ++mutations;
        return MutationResult{true, {}};
      });
  CHECK(!result && result.error.code == Errc::replayed);
  CHECK(mutations == 1);
}

void file_ledger_rejects_replay_across_instances() {
  const auto plan = make_plan();
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-operation-plan-" + std::to_string(::getpid()));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  const auto ledger_path = root / "execution" / "consumed.v1";
  {
    FileReplayLedger first(ledger_path);
    const auto claimed = first.claim(plan.id());
    CHECK(claimed.disposition == ClaimDisposition::claimed);
  }
  {
    FileReplayLedger restarted(ledger_path);
    const auto replayed = restarted.claim(plan.id());
    CHECK(replayed.disposition == ClaimDisposition::replayed);
  }
  std::filesystem::remove_all(root, ignored);
}

void durable_catalog_requires_the_exact_staged_plan() {
  const auto plan = make_plan();
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-operation-catalog-" + std::to_string(::getpid()));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  const auto catalog_path = root / "plans" / "staged.v1";
  DurablePlanCatalog catalog(catalog_path);
  CHECK(catalog.check_staged(plan).code == Errc::unplanned);
  CHECK(catalog.stage(plan).code == Errc::none);
  CHECK(catalog.stage(plan).code == Errc::none);
  DurablePlanCatalog restarted(catalog_path);
  CHECK(restarted.check_staged(plan).code == Errc::none);
  auto changed = specification();
  ++changed.devices.front().capacity_bytes;
  auto other = OperationPlan::create(std::move(changed));
  CHECK(other);
  CHECK(restarted.check_staged(*other.plan).code == Errc::unplanned);
  std::filesystem::remove_all(root, ignored);
}

}  // namespace

int main() {
  content_address_and_schema_bind_every_safety_input();
  malformed_specs_fail_closed();
  every_rejection_precedes_mutation_and_ledger_claim();
  a_fresh_matching_plan_executes_once();
  a_started_mutation_cannot_be_replayed_after_failure();
  file_ledger_rejects_replay_across_instances();
  durable_catalog_requires_the_exact_staged_plan();
  return failures == 0 ? 0 : 1;
}
