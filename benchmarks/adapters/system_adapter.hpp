#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::benchmark {

struct ResourceEnvelope {
  std::string cpu_set;
  std::string numa_nodes;
  std::uint64_t memory_bytes{};
  std::uint64_t scratch_bytes{};
  std::uint64_t network_bits_per_second{};
  std::uint32_t process_limit{};
  std::vector<std::string> host_ids;
  std::vector<std::string> device_ids;

  friend bool operator==(const ResourceEnvelope&, const ResourceEnvelope&) =
      default;
};

struct Command {
  std::string phase;
  std::vector<std::string> argv;
};

struct DurabilityContract {
  std::string acknowledgement_point;
  std::string flush_primitive;
  bool stable_media_required{};
  std::uint32_t tolerated_storage_failures{};
  std::string degraded_write_policy;
  std::string client_write_cache;
  std::string server_write_cache;

  friend bool operator==(const DurabilityContract&, const DurabilityContract&) =
      default;
};

struct AdapterRecipe {
  std::string id;
  std::string role;
  std::string version;
  std::string configuration_path;
  std::string configuration_sha256;
  std::string command_plan_sha256;
  std::string protection;
  std::uint32_t required_stable_members{};
  DurabilityContract durability;
  ResourceEnvelope ceiling;
  std::vector<Command> commands;
};

struct FixtureEvidence {
  std::size_t bytes{};
  bool content_matches{};
  bool stable_file_sync{};
  bool metadata_directory_sync{};
};

struct RunEvidence {
  std::string system_id;
  std::string version;
  std::string configuration_sha256;
  std::string command_plan_sha256;
  ResourceEnvelope observed_resources;
  FixtureEvidence fixture;
  int cache_reset_exit_code{-1};
  std::uint64_t cache_generation_before{};
  std::uint64_t cache_generation_after{};
  bool stable_write_verified{};
  std::uint32_t stable_member_acks{};
  std::string observed_protection;
  DurabilityContract observed_durability;
  bool protection_verified{};
  bool metadata_durability_verified{};
  bool hidden_retune_detected{};
  bool host_allowlist_enforced{};
  bool device_allowlist_enforced{};
  bool network_ceiling_enforced{};
  bool cpu_ceiling_enforced{};
  bool memory_ceiling_enforced{};
  bool scratch_ceiling_enforced{};
};

enum class Disposition { scored, diagnostic };

struct Assessment {
  Disposition disposition{Disposition::diagnostic};
  std::vector<std::string> reasons;

  [[nodiscard]] bool may_enter_scored_cell() const {
    return disposition == Disposition::scored && reasons.empty();
  }
};

// Returns the immutable five-system registry. Unknown IDs fail closed.
[[nodiscard]] const std::vector<AdapterRecipe>& adapter_registry();
[[nodiscard]] const AdapterRecipe* find_adapter(std::string_view id);

// Runs the common nonempty fixture: write, fsync, atomic rename, directory
// fsync, reopen, and exact readback. It never fabricates system-specific proof.
[[nodiscard]] FixtureEvidence run_durable_fixture(
    const std::filesystem::path& mount_root, std::string_view system_id);

// Combines the common fixture with independently captured system proof. Every
// failed or absent assertion produces diagnostic evidence, never a scored run.
[[nodiscard]] Assessment assess_for_scoring(const AdapterRecipe& expected,
                                            const RunEvidence& observed);

[[nodiscard]] const char* disposition_name(Disposition disposition);

struct AdapterVariables {
  std::string server;
  std::string device0;
  std::string device1;
  std::string mount;
  std::string config;
  std::string fixture;
  std::string capture;
  std::string cache_proof;
  std::string plan_sha256;
  std::string monitors;
  std::string storage_identity;
  std::string hfs_bin;
};

struct ExpandedCommandPlan {
  bool ok{false};
  std::string error_reason;
  std::vector<Command> commands;
};

struct HfsCliProof {
  bool serving{false};
  bool write_admitted{false};
  bool fsck_clean{false};
  std::uint32_t healthy_nodes{0};
  std::uint32_t total_nodes{0};
};

[[nodiscard]] bool has_unresolved_token(std::string_view text) noexcept;

[[nodiscard]] ExpandedCommandPlan expand_adapter_commands(
    const AdapterRecipe& recipe, const AdapterVariables& vars);

[[nodiscard]] ExpandedCommandPlan fault_repair_commands(
    std::string_view system_id, std::string_view condition,
    const AdapterVariables& vars);

[[nodiscard]] std::string extract_hfs_plan_hash(std::string_view plan_output);

[[nodiscard]] HfsCliProof parse_hfs_cli_proof(std::string_view status_output,
                                              std::string_view fsck_output);

}  // namespace harnessfs::benchmark
