#pragma once
#include <harnessfs/format/v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/ports/ports.hpp>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::one_host {
enum class MigrateErrc : std::uint8_t { none = 0, invalid_argument, not_found, legacy_v01_one_host_format_detected, corrupt, io_error, plan_mismatch, target_error, unauthenticated, resource_limit };
[[nodiscard]] constexpr std::string_view to_string(MigrateErrc code) noexcept {
  switch (code) {
    case MigrateErrc::none: return "none"; case MigrateErrc::invalid_argument: return "invalid_argument"; case MigrateErrc::not_found: return "not_found";
    case MigrateErrc::legacy_v01_one_host_format_detected: return "legacy_v01_one_host_format_detected"; case MigrateErrc::corrupt: return "corrupt";
    case MigrateErrc::io_error: return "io_error"; case MigrateErrc::plan_mismatch: return "plan_mismatch"; case MigrateErrc::target_error: return "target_error";
    case MigrateErrc::unauthenticated: return "unauthenticated"; case MigrateErrc::resource_limit: return "resource_limit";
  }
  return "unknown";
}
struct MigrateError { MigrateErrc code{MigrateErrc::none}; std::uint64_t offset{}; int system_error{}; std::string detail; [[nodiscard]] explicit operator bool() const noexcept { return code != MigrateErrc::none; } };
template <class T> class MigrateResult {
 public:
  static MigrateResult success(T v) { MigrateResult r; r.value_.emplace(std::move(v)); return r; }
  static MigrateResult failure(MigrateErrc c, std::string d = {}, std::uint64_t off = 0, int se = 0) { MigrateResult r; r.error_ = {c, off, se, std::move(d)}; return r; }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); } [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; } [[nodiscard]] const T& value() const& { return *value_; } [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const MigrateError& error() const noexcept { return error_; }
 private:
  std::optional<T> value_; MigrateError error_{};
};
struct V01FileEntry {
  std::uint64_t inode_number{}, parent_inode{1}; std::string name; std::uint64_t generation{}, data_generation{}, size{};
  std::uint32_t mode{}, uid{}, gid{}, links{}; std::int64_t atime_ns{}, mtime_ns{}, ctime_ns{}; format::Bytes data;
  std::vector<std::pair<std::string, format::Bytes>> xattrs; std::vector<std::pair<std::uint64_t, std::string>> aliases;
  friend bool operator==(const V01FileEntry&, const V01FileEntry&) = default;
};
struct V01Snapshot {
  std::string cluster_id; Phase phase{Phase::pending}; std::uint64_t sequence{}, next_inode{2}; unsigned active_slot{}; bool used_fallback_slot{false}; std::vector<V01FileEntry> entries;
  friend bool operator==(const V01Snapshot&, const V01Snapshot&) = default;
};
struct MigrationPlan {
  std::filesystem::path device; std::string cluster_id; std::uint64_t source_sequence{}; Phase source_phase{Phase::pending};
  std::uint64_t next_inode{}, inode_count{}, directory_count{}, regular_file_count{}, symlink_count{}, hardlink_count{}, xattr_count{}, total_payload_bytes{}; format::Digest256 plan_hash{};
  friend bool operator==(const MigrationPlan&, const MigrationPlan&) = default;
};
struct MigrationTargetPorts {
  platform::ports::Uuid cluster_uuid{}; platform::ports::AuthorityScope scope{}; std::uint64_t layout_epoch{1}, committed_features{format::kCommunityV2FullMask};
  std::vector<platform::ports::StorageTargetPort*> storage_targets; platform::ports::MetadataStateMachinePort* metadata{nullptr}; platform::ports::RaftLogPort* raft{nullptr};
  platform::ports::PlacementResolverPort* placement{nullptr}; platform::ports::CapabilityAuthPort* auth{nullptr}; platform::ports::ErasureCodecPort* codec{nullptr}; platform::ports::MetricsAndBudgetPort* metrics_budget{nullptr};
};
struct MigrationReport {
  MigrationPlan plan; std::uint64_t imported_inodes{}, imported_extents{}, sealed_shards{}, committed_raft_entries{};
  std::vector<format::VersionRecordV2> version_records; std::vector<format::ManifestBlockV2> manifest_blocks; format::Digest256 final_state_digest{};
  friend bool operator==(const MigrationReport&, const MigrationReport&) = default;
};
[[nodiscard]] MigrateResult<bool> probe_legacy_v01_device(const std::filesystem::path& device);
[[nodiscard]] MigrateResult<V01Snapshot> read_v01_snapshot(const std::filesystem::path& device, std::string_view expected_cluster_id);
[[nodiscard]] MigrateResult<MigrationPlan> plan_migrate_v01_to_v2(const std::filesystem::path& device, std::string_view expected_cluster_id);
[[nodiscard]] MigrateResult<MigrationReport> apply_migrate_v01_to_v2(const MigrationPlan& plan, const MigrationTargetPorts& ports);
}  // namespace harnessfs::one_host
