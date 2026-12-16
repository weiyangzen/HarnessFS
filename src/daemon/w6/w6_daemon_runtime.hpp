#pragma once

#include <harnessfs/edition/w6/scale_admission.hpp>
#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/gc/proof/w6/hfgp_v21_coordinator.hpp>
#include <harnessfs/git/gateway/smart_http_gateway.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/raid/advisor/topology_advisor_engine.hpp>
#include <harnessfs/raid/transition/online_transition_engine.hpp>
#include <harnessfs/versioning/w6/w6_shadow_views.hpp>

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <memory>
#include <string>
#include <string_view>

namespace harnessfs::daemon::w6 {

struct W6DaemonConfig {
  std::filesystem::path state_dir{};
  std::string cluster_id{"harnessfs-w6"};
  std::string node_id{"node-1"};
  // MUST default to false: hfsd --git-gateway is strictly opt-in!
  bool enable_git_gateway{false};
  bool git_gateway_tls13{false};
  bool git_gateway_require_mtls{false};
  std::string git_gateway_bind{"127.0.0.1"};
  std::uint16_t git_gateway_port{0};
  std::string git_gateway_repo_path{"/monorepo/core.git"};
  std::string git_gateway_bearer_token{};
  std::uint64_t initial_committed_feature_mask{format::w6::kCommunityMask};
  std::uint64_t supported_feature_mask{format::w6::kFullV22Mask};
};

struct W6UpgradeDrainReport {
  bool refused_while_v20_erases_pending{false};
  bool rejected_retired_bits_0x01c0{false};
  bool rejected_uncommitted_w6_gc_before_activation{false};
  bool activation_committed{false};
  bool hfgp_v21_freeze_after_activation_ok{false};
  bool persisted_across_reopen{false};
  std::uint64_t committed_mask{0};
  std::uint64_t activation_epoch{0};
  std::string detail{};

  [[nodiscard]] bool all_passed() const noexcept {
    return refused_while_v20_erases_pending && rejected_retired_bits_0x01c0 &&
           rejected_uncommitted_w6_gc_before_activation && activation_committed &&
           hfgp_v21_freeze_after_activation_ok && persisted_across_reopen &&
           committed_mask == format::w6::kFullV22Mask;
  }
};

struct W6ContinuityLawReport {
  bool expired_existing_write_allowed{false};
  bool expired_replace_1_for_1_allowed{false};
  bool expired_repair_scrub_allowed{false};
  bool expired_backup_restore_allowed{false};
  bool expired_shrink_allowed{false};
  bool expired_net_expansion_denied{false};
  bool expired_activate_raid_bits_denied{false};
  bool expired_add_federated_cell_denied{false};
  bool active_signed_expansion_allowed{false};
  bool u64_counters_at_u32_max_and_above_ok{false};
  std::string detail{};

  [[nodiscard]] bool all_passed() const noexcept {
    return expired_existing_write_allowed && expired_replace_1_for_1_allowed &&
           expired_repair_scrub_allowed && expired_backup_restore_allowed &&
           expired_shrink_allowed && expired_net_expansion_denied &&
           expired_activate_raid_bits_denied && expired_add_federated_cell_denied &&
           active_signed_expansion_allowed && u64_counters_at_u32_max_and_above_ok;
  }
};

struct W6HfptCutpointReport {
  bool all_9_phases_verified{false};
  bool pre_commit_aborts_0_to_4_verified{false};
  bool crash_recovery_cutpoints_0_to_7_verified{false};
  bool uncertain_cas_reconciled{false};
  bool mixed_geometry_reads_verified{false};
  bool reader_pin_blocked_premature_source_erase{false};
  bool wrong_tag2_rejected_and_tag6_succeeded{false};
  bool logical_identities_invariant{false};
  bool append_q_and_drop_q_verified{false};
  std::uint32_t cutpoints_verified{0};
  std::string detail{};

  [[nodiscard]] bool all_passed() const noexcept {
    return all_9_phases_verified && pre_commit_aborts_0_to_4_verified &&
           crash_recovery_cutpoints_0_to_7_verified && uncertain_cas_reconciled &&
           mixed_geometry_reads_verified &&
           reader_pin_blocked_premature_source_erase &&
           wrong_tag2_rejected_and_tag6_succeeded &&
           logical_identities_invariant && append_q_and_drop_q_verified;
  }
};

struct W6LeafCompositionSummary {
  std::uint64_t committed_feature_mask{0};
  std::uint64_t activation_epoch{0};
  bool git_gateway_enabled{false};
  std::uint16_t git_gateway_port{0};
  bool shadow_views_zero_kv_writes{false};
  bool sec_domain_tags_disjoint{false};
  bool ha_small_group_voters_validated{false};
  bool ha_dr_diagnostic_active{false};
};

// Parses HOST:PORT into host and numeric port (0..65535).
[[nodiscard]] bool parse_host_port(std::string_view spec, std::string& host_out,
                                   std::uint16_t& port_out) noexcept;

// Harvested Wave-6 unified daemon runtime composed inside the single `hfsd`
// executable (zero 3rd daemon, zero external database).
class W6DaemonRuntime final {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>
  create(W6DaemonConfig config);

  ~W6DaemonRuntime();
  W6DaemonRuntime(const W6DaemonRuntime&) = delete;
  W6DaemonRuntime& operator=(const W6DaemonRuntime&) = delete;

  // Starts opt-in Smart HTTP Git Gateway ONLY when config.enable_git_gateway is
  // true. Writes `<state_dir>/w6/git_gateway.json` atomically without secrets.
  [[nodiscard]] bool start_git_gateway(std::string& err_out);
  void stop_git_gateway() noexcept;

  [[nodiscard]] bool git_gateway_enabled() const noexcept {
    return config_.enable_git_gateway;
  }
  [[nodiscard]] bool git_gateway_running() const noexcept {
    return gateway_running_;
  }
  [[nodiscard]] std::uint16_t git_gateway_port() const noexcept {
    return git_gateway_ ? git_gateway_->bound_port() : 0U;
  }

  [[nodiscard]] git::gateway::SmartHttpGitGateway* git_gateway() noexcept {
    return git_gateway_.get();
  }
  [[nodiscard]] git::gateway::GatewayRepositoryRouter& git_router() noexcept {
    return git_router_;
  }
  [[nodiscard]] git::gateway::ExternalDeveloperAuthRegistry&
  git_auth() noexcept {
    return git_auth_;
  }
  [[nodiscard]] const std::shared_ptr<
      namespace_core::w6::Wave6MetadataStateMachine>&
  state_machine() const noexcept {
    return w6_sm_;
  }
  [[nodiscard]] const std::shared_ptr<versioning::w6::W6MountShadowHook>&
  shadow_hook() const noexcept {
    return shadow_hook_;
  }
  [[nodiscard]] const raid::advisor::TopologyAdvisorEngineV22&
  topology_advisor() const noexcept {
    return advisor_;
  }
  [[nodiscard]] const edition::w6::ScaleAdmissionEngineV22&
  scale_admission() const noexcept {
    return scale_admission_;
  }

  // Executes monotonic v2.0 -> v2.2 rolling upgrade & 0x0083 feature-activation
  // drain, refusing premature commit while v2.0 delete intents remain pending,
  // rejecting retired bits 0x01C0, activating 0x0E3F, and verifying persistence.
  [[nodiscard]] W6UpgradeDrainReport run_v20_to_v22_upgrade_drain_and_activate(
      std::uint64_t target_mask = format::w6::kFullV22Mask);

  // Verifies PLT-018 Entitlement Continuity Law & uint64_t boundary counters.
  [[nodiscard]] W6ContinuityLawReport verify_entitlement_continuity_law(
      std::uint64_t now_unix_s = 1750000000ULL);

  // Verifies live HFPT 9-phase crash cutpoints (0..8), uncertain Raft CAS
  // reconciliation, mixed-geometry reads during restripe, reader-pin protection,
  // APPEND_Q/DROP_Q, and 4-identity Forge invariance.
  [[nodiscard]] W6HfptCutpointReport
  verify_hfpt_9phase_crash_cutpoints_and_mixed_reads();

  // Summarizes live Wave-6 leaf composition across git, raid, ver, ha, sec, plt.
  [[nodiscard]] W6LeafCompositionSummary verify_leaf_composition() const;

  // Atomically persists `<state_dir>/w6/runtime_status.json`.
  [[nodiscard]] bool persist_runtime_status(std::string& err_out) const;

  // Runs the full unified Wave-6 self-test inside shipped `hfsd`.
  [[nodiscard]] static int run_w6_self_test(std::ostream& out,
                                            std::ostream& err);

 private:
  explicit W6DaemonRuntime(W6DaemonConfig config);

  W6DaemonConfig config_{};
  platform::ports::Uuid cluster_uuid_{};
  platform::ports::CellUuid cell_uuid_{};
  platform::ports::AuthorityScope authority_scope_{};
  platform::ports::Uuid default_repo_id_{};

  std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm_{};
  std::shared_ptr<gc::proof::w6::W6RootInventoryScanner> gc_scanner_{};
  std::shared_ptr<gc::proof::w6::W6GcCoordinatorV21> gc_coord_{};
  std::shared_ptr<versioning::w6::W6MountShadowHook> shadow_hook_{};

  edition::w6::ScaleAdmissionEngineV22 scale_admission_{};
  raid::advisor::TopologyAdvisorEngineV22 advisor_{};

  git::gateway::ExternalDeveloperAuthRegistry git_auth_{};
  git::gateway::GatewayRepositoryRouter git_router_;
  std::unique_ptr<git::gateway::SmartHttpGitGateway> git_gateway_{};
  bool gateway_running_{false};
};

}  // namespace harnessfs::daemon::w6
