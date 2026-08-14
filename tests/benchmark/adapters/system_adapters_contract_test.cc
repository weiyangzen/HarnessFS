#include "../../../benchmarks/adapters/system_adapter.hpp"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <cstdlib>

namespace {

using namespace harnessfs::benchmark;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) check(static_cast<bool>(expression), #expression, __LINE__)

RunEvidence passing_evidence(const AdapterRecipe& recipe,
                             const FixtureEvidence& fixture) {
  return {.system_id = recipe.id,
          .version = recipe.version,
          .configuration_sha256 = recipe.configuration_sha256,
          .command_plan_sha256 = recipe.command_plan_sha256,
          .observed_resources = recipe.ceiling,
          .fixture = fixture,
          .cache_reset_exit_code = 0,
          .cache_generation_before = 41,
          .cache_generation_after = 42,
          .stable_write_verified = true,
          .stable_member_acks = recipe.required_stable_members,
          .observed_protection = recipe.protection,
          .observed_durability = recipe.durability,
          .protection_verified = true,
          .metadata_durability_verified = true,
          .hidden_retune_detected = false,
          .host_allowlist_enforced = true,
          .device_allowlist_enforced = true,
          .network_ceiling_enforced = true,
          .cpu_ceiling_enforced = true,
          .memory_ceiling_enforced = true,
          .scratch_ceiling_enforced = true};
}

bool has_reason(const Assessment& assessment, std::string_view reason) {
  return std::find(assessment.reasons.begin(), assessment.reasons.end(), reason) !=
         assessment.reasons.end();
}

void prove_positive_fixtures(const std::filesystem::path& root) {
  const auto& recipes = adapter_registry();
  CHECK(recipes.size() == 5);
  const std::set<std::string> expected_ids = {
      "harnessfs-community", "local-nvme", "nfsv4.2", "beegfs", "cephfs"};
  std::set<std::string> observed_ids;
  for (const auto& recipe : recipes) {
    observed_ids.insert(recipe.id);
    CHECK(!recipe.version.empty());
    CHECK(recipe.configuration_sha256.size() == 64);
    CHECK(recipe.command_plan_sha256.size() == 64);
    CHECK(recipe.required_stable_members >= 2);
    CHECK(recipe.commands.size() >= 5);
    CHECK(recipe.ceiling.memory_bytes > 0);
    CHECK(recipe.ceiling.network_bits_per_second > 0);
    CHECK(!recipe.ceiling.host_ids.empty());
    CHECK(recipe.ceiling.device_ids.size() == 2);
    const auto fixture = run_durable_fixture(root / recipe.id, recipe.id);
    CHECK(fixture.bytes > 0);
    CHECK(fixture.content_matches);
    CHECK(fixture.stable_file_sync);
    CHECK(fixture.metadata_directory_sync);
    const auto assessment = assess_for_scoring(recipe,
                                                passing_evidence(recipe, fixture));
    CHECK(assessment.may_enter_scored_cell());
    CHECK(std::string(disposition_name(assessment.disposition)) == "scored");
  }
  CHECK(observed_ids == expected_ids);
  CHECK(find_adapter("missing-system") == nullptr);
}

void prove_fail_closed(const std::filesystem::path& root) {
  const auto& recipe = *find_adapter("cephfs");
  const auto fixture = run_durable_fixture(root / "negative", recipe.id);

  auto evidence = passing_evidence(recipe, fixture);
  evidence.observed_protection = "ceph-size-1";
  auto assessment = assess_for_scoring(recipe, evidence);
  CHECK(!assessment.may_enter_scored_cell());
  CHECK(has_reason(assessment, "protection-layout-not-equivalent"));

  evidence = passing_evidence(recipe, fixture);
  evidence.configuration_sha256[0] =
      evidence.configuration_sha256[0] == '0' ? '1' : '0';
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "configuration-drift"));

  evidence = passing_evidence(recipe, fixture);
  evidence.cache_reset_exit_code = 1;
  evidence.cache_generation_after = evidence.cache_generation_before;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "cache-reset-command-failed"));
  CHECK(has_reason(assessment, "cache-reset-not-positively-verified"));

  evidence = passing_evidence(recipe, fixture);
  evidence.hidden_retune_detected = true;
  evidence.command_plan_sha256[0] = evidence.command_plan_sha256[0] == '0' ? '1' : '0';
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "hidden-retune-detected"));
  CHECK(has_reason(assessment, "hidden-retune-or-command-drift"));

  evidence = passing_evidence(recipe, fixture);
  ++evidence.observed_resources.memory_bytes;
  evidence.memory_ceiling_enforced = false;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "resource-envelope-drift"));
  CHECK(has_reason(assessment, "memory-ceiling-not-enforced"));

  evidence = passing_evidence(recipe, fixture);
  evidence.observed_durability.server_write_cache = "unsafe-enabled";
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "durability-contract-not-equivalent"));

  evidence = passing_evidence(recipe, fixture);
  evidence.stable_write_verified = false;
  evidence.stable_member_acks = 1;
  evidence.metadata_durability_verified = false;
  assessment = assess_for_scoring(recipe, evidence);
  CHECK(has_reason(assessment, "stable-write-not-positively-verified"));
  CHECK(has_reason(assessment, "required-stable-member-acks-mismatch"));
  CHECK(has_reason(assessment, "metadata-durability-not-positively-verified"));
  CHECK(std::string(disposition_name(assessment.disposition)) ==
        "diagnostic_non_equivalent");
}

}  // namespace

int main() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-adapter-contract-" + std::to_string(std::rand()));
  try {
    std::filesystem::remove_all(root);
    prove_positive_fixtures(root);
    prove_fail_closed(root);
    std::filesystem::remove_all(root);
  } catch (const std::exception& error) {
    std::cerr << "adapter contract exception: " << error.what() << '\n';
    std::filesystem::remove_all(root);
    return 1;
  }
  return failures == 0 ? 0 : 1;
}
