#pragma once

#include <harnessfs/control/control.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::control {

struct MtlsControlCredentials {
  std::string ca_cert_pem;
  std::string cert_pem;
  std::string private_key_pem;
};

struct MtlsControlAuthPolicy {
  std::array<std::uint8_t, 16> expected_cluster_id{};
  bool verify_cluster_id{false};
};

struct MtlsControlConfig {
  std::filesystem::path state_directory;
  std::string endpoint;
  std::optional<MtlsControlCredentials> credentials_override{};
  std::optional<MtlsControlAuthPolicy> policy_override{};
  std::uint32_t timeout_ms{5000};
};

struct ControlRpcOutcome {
  bool ok{false};
  int exit_code{2};
  std::string error_code;
  std::string detail;
  std::string cluster_uuid{"00000000-0000-0000-0000-000000000000"};
  std::uint64_t cluster_epoch{0};
  std::uint64_t raft_index{0};
  std::map<std::string, std::string> fields;
  bool via_mtls{false};
};

class MtlsControlService {
 public:
  explicit MtlsControlService(MtlsControlConfig config);

  [[nodiscard]] ControlRpcOutcome call(
      const std::map<std::string, std::string>& request) const;

  [[nodiscard]] ControlRpcOutcome query_status() const;
  [[nodiscard]] ControlRpcOutcome explain(
      std::string_view subject = "cluster") const;
  [[nodiscard]] ControlRpcOutcome disk_add(
      std::string_view node_id, std::string_view disk_path,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome disk_replace(
      std::string_view slot_id, std::string_view new_disk_path,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome policy_get(
      std::string_view path = "/") const;
  [[nodiscard]] ControlRpcOutcome policy_set(
      std::string_view path, std::string_view policy,
      std::string_view cold_layout = {},
      std::string_view hot_layout = {}) const;
  [[nodiscard]] ControlRpcOutcome scrub(
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome fsck(
      bool repair = false, std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome backup_create(
      std::string_view destination, std::uint64_t sequence, bool incremental,
      std::string_view parent_digest = {},
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome restore_verify(
      std::string_view source, std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome restore_bootstrap(
      std::string_view source, std::uint32_t topology, bool force_new,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome force_new_cluster(
      std::string_view source, std::uint32_t topology,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome recover_quorum(
      const std::vector<std::string>& disks,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome upgrade(
      std::string_view package_id, std::string_view canary_node,
      std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome migrate_v01_to_v2(
      std::string_view disk_path, std::string_view cluster_name,
      std::string_view advertise, std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome security_rotate_ca(
      bool emergency = false, std::string_view apply_hash = {}) const;
  [[nodiscard]] ControlRpcOutcome security_revoke_issuer(
      std::string_view issuer_id) const;
  [[nodiscard]] ControlRpcOutcome security_rotate_handle_key() const;

  [[nodiscard]] ControlRpcOutcome version_list(std::string_view path) const;
  [[nodiscard]] ControlRpcOutcome version_commit(
      std::string_view path, std::string_view content = {}) const;
  [[nodiscard]] ControlRpcOutcome version_rollback(
      std::string_view path, std::string_view version_id) const;
  [[nodiscard]] ControlRpcOutcome version_diff(
      std::string_view path, std::string_view base_vid,
      std::string_view target_vid) const;
  [[nodiscard]] ControlRpcOutcome version_tag(
      std::string_view path, std::string_view name,
      std::string_view version_id = {}) const;
  [[nodiscard]] ControlRpcOutcome version_branch(
      std::string_view path, std::string_view name,
      std::string_view version_id = {}) const;
  [[nodiscard]] ControlRpcOutcome version_prune(
      std::string_view path, std::uint64_t max_to_prune = 0) const;
  [[nodiscard]] ControlRpcOutcome version_fork(
      std::string_view src_path, std::string_view dst_path = {}) const;
  [[nodiscard]] ControlRpcOutcome version_policy(
      std::string_view path, std::string_view mode,
      std::uint64_t max_versions = 0,
      bool archive_on_unlink = false) const;

  [[nodiscard]] ControlRpcOutcome snapshot_create(std::string_view name) const;
  [[nodiscard]] ControlRpcOutcome snapshot_list() const;
  [[nodiscard]] ControlRpcOutcome snapshot_delete(std::string_view name) const;

 private:
  MtlsControlConfig config_;
};

}  // namespace harnessfs::control
