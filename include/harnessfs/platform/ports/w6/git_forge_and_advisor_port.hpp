#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/rpc_transport_port.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace harnessfs::platform::ports::w6 {

struct GitLimitsV21 {
  std::uint32_t max_wants{4096}, max_haves{65536}, max_pkt_lines{131072}, max_neg_rounds{32};
  std::uint32_t max_visited_commits{262144}, max_deepen{1024};
  std::uint64_t max_pack_compressed{2ULL * 1024ULL * 1024ULL * 1024ULL};
  std::uint64_t max_pack_inflated{8ULL * 1024ULL * 1024ULL * 1024ULL};
  std::uint64_t max_pack_reconstructed{8ULL * 1024ULL * 1024ULL * 1024ULL};
  std::uint32_t max_delta_depth{50};
  std::uint64_t max_delta_work_units{10'000'000ULL};
  std::uint32_t max_objects_per_push{250'000}, max_concurrent_ingest{16};
  std::uint64_t global_quarantine_disk_cap{16ULL * 1024ULL * 1024ULL * 1024ULL};
  std::uint64_t per_principal_neg_deadline_ns{30'000'000'000ULL};
  friend constexpr bool operator==(const GitLimitsV21&, const GitLimitsV21&) = default;
};

enum class GitEmptyDirExportPolicy : std::uint8_t { preserve_sidecar = 1, drop_on_git_export = 2, reject_empty_dir = 3 };
enum class DrPathInventoryStatus : std::uint8_t { complete = 1, degraded = 2, unavailable = 3, unverified = 4 };

struct ThreeLayerDurabilityReport {
  std::uint32_t f_cold{}, f_e2e{};
  std::uint16_t f_raft_quorum_online{};
  double wa_cold{1.0}, wa_lifecycle{1.0};
  friend bool operator==(const ThreeLayerDurabilityReport&, const ThreeLayerDurabilityReport&) = default;
};

struct RepositoryWorkspaceDescriptorV21 {
  Uuid repository_id{}, workspace_uuid{};
  std::uint32_t overlay_slot_id{};
  std::uint64_t slot_generation{};
  Digest256 base_commit_id{}, base_tree_id{};
  friend bool operator==(const RepositoryWorkspaceDescriptorV21&, const RepositoryWorkspaceDescriptorV21&) = default;
};

class GitForgePort {
 public:
  virtual ~GitForgePort() = default;
  [[nodiscard]] virtual GitLimitsV21 active_limits() const noexcept = 0;
  [[nodiscard]] virtual Result<RepositoryWorkspaceDescriptorV21> create_workspace(
      const AuthorityScope& scope, const Uuid& repository_id, const Digest256& base_commit_id) = 0;
  [[nodiscard]] virtual Result<Digest256> commit_tree(
      const AuthorityScope& scope, const format::w6::CommitRecordV21& commit) = 0;
  [[nodiscard]] virtual Result<Digest256> append_collab_event(
      const AuthorityScope& scope, const format::w6::CollabEventV21& event) = 0;
};

struct TopologyAdvisorQueryV22 {
  std::string edition{"enterprise"};
  std::uint64_t storage_nodes{8};
  std::string workload{"mixed"}, objective{"balanced"};
  std::vector<std::uint16_t> rack_occupancy{};
  std::uint16_t required_rack_failures{1};
  std::optional<double> target_repair_window_sec{};
  friend bool operator==(const TopologyAdvisorQueryV22&, const TopologyAdvisorQueryV22&) = default;
};

struct TopologyAdvisorRecommendationV22 {
  TopologyRejectionCode rejection{TopologyRejectionCode::none};
  std::uint64_t cells{1};
  format::w6::ProductRaidGeometryV22 geometry{};
  ThreeLayerDurabilityReport durability{};
  bool qualified_release_profile{false};
  std::string explanation{};
  friend bool operator==(const TopologyAdvisorRecommendationV22&, const TopologyAdvisorRecommendationV22&) = default;
};

struct TopologySwitchPlanAdviceV22 {
  TopologyRejectionCode rejection{TopologyRejectionCode::none};
  format::w6::HfptOperation recommended_operation{format::w6::HfptOperation::restripe};
  bool conditional_needs_stripe_proof{false};
  std::uint64_t per_device_target_headroom_bytes{};
  friend bool operator==(const TopologySwitchPlanAdviceV22&, const TopologySwitchPlanAdviceV22&) = default;
};

[[nodiscard]] inline constexpr Result<std::uint64_t> compute_target_stripe_count_ceil(
    std::uint64_t logical_bytes, std::uint32_t target_data_positions, std::uint32_t shard_bytes) noexcept {
  const std::uint64_t denom = static_cast<std::uint64_t>(target_data_positions) * shard_bytes;
  if (denom == 0U) return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "zero stripe data capacity");
  return Result<std::uint64_t>::success(logical_bytes == 0U ? 0U : ((logical_bytes - 1ULL) / denom + 1ULL));
}

class TopologyAdvisorPort {
 public:
  virtual ~TopologyAdvisorPort() = default;
  [[nodiscard]] virtual Result<TopologyAdvisorRecommendationV22> recommend(const TopologyAdvisorQueryV22& query) const = 0;
  [[nodiscard]] virtual Result<std::string> explain_json(const TopologyAdvisorQueryV22& query) const = 0;
  [[nodiscard]] virtual Result<TopologySwitchPlanAdviceV22> plan_switch(
      const format::w6::ProductRaidGeometryV22& source_geometry,
      const format::w6::ProductRaidGeometryV22& target_geometry,
      std::uint64_t live_logical_bytes, std::uint64_t min_target_device_free_bytes,
      bool explicit_append_or_drop_q_requested) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
