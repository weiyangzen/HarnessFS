#pragma once

#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>
#include <harnessfs/raid/advisor/advisor_json.hpp>
#include <harnessfs/raid/append_q/append_q.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::raid::advisor {

inline constexpr std::string_view kAdvisorSpecVersion = "harnessfs.v2.2.topology_advisor.v3";
inline constexpr std::uint32_t kMaxDefaultCellNodes = 512U;
inline constexpr std::uint32_t kMaxMathematicalCellNodes = 65536U;

inline constexpr std::array<std::string_view, 13> kTruthSourceFiles = {
    "Docs/refactor/blueprint_stack.json",
    "Docs/refactor/00_Master_Refactor_Blueprint.md",
    "Docs/refactor/01_Platform_Foundation_Blueprint.md",
    "Docs/refactor/02_HA_Distributed_Storage_Blueprint.md",
    "Docs/refactor/03_Performance_FastPath_Blueprint.md",
    "Docs/refactor/04_Security_Hardening_Blueprint.md",
    "Docs/refactor/05_File_Version_Control_Blueprint.md",
    "Docs/refactor/06_Monorepo_GitLab_Blueprint.md",
    "Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md",
    "Docs/refactor/specs/wire_and_ports_v2.md",
    "Docs/refactor/specs/monorepo_gitlab_v21.md",
    "Docs/refactor/specs/verification_and_handoff_v2.md",
    "Docs/refactor/specs/hypercube_product_raid_v22.md",
};

inline constexpr std::array<std::uint64_t, 7> kAdmissibleShardBytes = {
    4096ULL, 16384ULL, 65536ULL, 262144ULL, 1048576ULL, 4194304ULL, 16777216ULL,
};

struct CodeDescriptionEntry { std::string_view code; std::string_view detail; };

[[nodiscard]] const std::vector<CodeDescriptionEntry>& mandatory_rejection_codes();
[[nodiscard]] const std::vector<CodeDescriptionEntry>& extra_validation_codes();
[[nodiscard]] const std::vector<std::string_view>& agent_antipatterns();

struct WorkloadProfileV22 {
  std::string_view name, prefer, avoid;
  int hot_replication{3};
  double hot_fraction_h{0.90}, direct_cold_fraction_b{0.10}, coldify_ratio_c{0.75};
  double stripe_fill_ub{0.99}, stripe_fill_uc{0.94};
  std::string_view default_objective;
};

[[nodiscard]] const std::vector<WorkloadProfileV22>& all_workload_profiles();
[[nodiscard]] const WorkloadProfileV22* find_workload_profile(std::string_view name);

struct EvalGeometryParamsV22 {
  std::vector<int> sides{}, parities{};
  std::uint64_t cells{1ULL};
  std::string edition{"enterprise"}, workload{"mixed"};
  int hot_replication{3}, metadata_replication{3};
  double hot_fraction_h{0.90}, direct_cold_fraction_b{0.10}, coldify_ratio_c{0.75};
  double stripe_fill_ub{0.99}, stripe_fill_uc{0.94};
  std::uint64_t spare_nodes{0ULL}, shard_bytes{4194304ULL};
  std::string federation_note{};
  std::optional<std::vector<double>> node_capacities_tb{};
  bool node_capacities_all_int{false};
  Int128 node_capacities_int_sum{};
  const AdvisorJsonValue* manifest{nullptr};
  bool manifest_crypto_verified{false};
  std::string domain_layout_sig{"any"};
  bool sync_coded_staging{false}, has_switch{false}, is_legacy_1d{false};
};

struct QualificationManifestVerificationV22 {
  std::optional<AdvisorJsonValue> manifest{};
  bool crypto_verified{false};
  std::optional<std::string> error{};
};

struct CatalogIntegrityResultV22 { bool ok{false}; std::string truth_json_sha256{}, error{}; };

struct TruthRegenerationOutputV22 {
  AdvisorJsonValue catalog{};
  std::string truth_json_bytes{}, truth_json_sha256{}, truth_markdown{};
};

struct NonPowerOfTwoPartitionPlanV22 {
  std::vector<std::uint32_t> cell_sizes_desc{};
  std::uint64_t active_nodes{0ULL}, spare_nodes{0ULL};
  bool heterogeneous{false};
};

struct SwitchPlanInputV22 {
  AdvisorJsonValue src_sides{AdvisorJsonValue::make_array()};
  AdvisorJsonValue src_parities{AdvisorJsonValue::make_array()};
  AdvisorJsonValue dst_sides{AdvisorJsonValue::make_array()};
  AdvisorJsonValue dst_parities{AdvisorJsonValue::make_array()};
  AdvisorJsonValue logical_bytes{nullptr};
  AdvisorJsonValue shard_bytes{static_cast<std::int64_t>(4194304)};
  AdvisorJsonValue free_target_bytes{nullptr};
  AdvisorJsonValue per_device_free_bytes{nullptr};
  bool removed_planes_zero_padded{false}, all_six_stripe_proofs_certified{false};
  std::optional<std::string> requested_fast_path{};
  bool allow_legacy_src{true};
};

[[nodiscard]] NonPowerOfTwoPartitionPlanV22 compute_bounded_dp_non_p2_partition(
    std::uint64_t total_nodes, std::uint32_t max_cell_nodes = kMaxDefaultCellNodes);
[[nodiscard]] std::string sha256_hex_bytes(std::string_view data);
[[nodiscard]] platform::ports::Result<std::string> sha256_hex_file(const std::filesystem::path& path);
[[nodiscard]] QualificationManifestVerificationV22 load_and_verify_qualification_manifest(
    const std::optional<std::string>& manifest_path,
    const std::optional<std::string>& public_key_pem_path = std::nullopt);
[[nodiscard]] std::vector<AdvisorJsonValue> validate_hfpr_geometry_json(
    const AdvisorJsonValue& sides_val, const AdvisorJsonValue& parities_val,
    const AdvisorJsonValue& shard_bytes_val, bool allow_legacy_hfsp = false);
[[nodiscard]] AdvisorJsonValue eval_geometry_json(const EvalGeometryParamsV22& p);
[[nodiscard]] AdvisorJsonValue evaluate_switch_plan_json(const SwitchPlanInputV22& input);
[[nodiscard]] AdvisorJsonValue query_advisor_json(
    const AdvisorJsonValue& req, std::string_view truth_json_sha256 = "", bool catalog_verified = false);
[[nodiscard]] CatalogIntegrityResultV22 verify_catalog_integrity(
    const std::filesystem::path& truth_json_path, const std::filesystem::path& repo_root);
[[nodiscard]] platform::ports::Result<AdvisorJsonValue> build_truth_catalog(const std::filesystem::path& repo_root);
[[nodiscard]] std::string render_truth_markdown(const AdvisorJsonValue& catalog, std::string_view json_sha256);
[[nodiscard]] platform::ports::Result<TruthRegenerationOutputV22> regenerate_truth_artifacts_in_memory(
    const std::filesystem::path& repo_root);
[[nodiscard]] int run_advisor_cli(int argc, const char* const* argv,
                                  std::istream& in, std::ostream& out, std::ostream& err);

class TopologyAdvisorEngineV22 final : public platform::ports::w6::TopologyAdvisorPort {
 public:
  TopologyAdvisorEngineV22() = default;
  explicit TopologyAdvisorEngineV22(std::filesystem::path repo_root, std::filesystem::path truth_json_path = {});

  [[nodiscard]] platform::ports::Result<platform::ports::w6::TopologyAdvisorRecommendationV22>
  recommend(const platform::ports::w6::TopologyAdvisorQueryV22& query) const override;
  [[nodiscard]] platform::ports::Result<std::string>
  explain_json(const platform::ports::w6::TopologyAdvisorQueryV22& query) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::w6::TopologySwitchPlanAdviceV22>
  plan_switch(const format::w6::ProductRaidGeometryV22& source_geometry,
              const format::w6::ProductRaidGeometryV22& target_geometry,
              std::uint64_t live_logical_bytes, std::uint64_t min_target_device_free_bytes,
              bool explicit_append_or_drop_q_requested) const override;

 private:
  std::filesystem::path repo_root_{}, truth_json_path_{};
};

}  // namespace harnessfs::raid::advisor
