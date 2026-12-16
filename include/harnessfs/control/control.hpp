#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::control {

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  not_initialized,
  already_initialized,
  not_serving,
  device_not_found,
  stable_identity_unavailable,
  signatures_present,
  identity_changed,
  stale_plan,
  corrupt_state,
  conflict,
  io_error,
};

[[nodiscard]] std::string_view to_string(Errc error) noexcept;

struct Error {
  Errc code{Errc::none};
  int system_error{};
  std::string detail;
  friend bool operator==(const Error&, const Error&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::string detail = {},
                        int system_error = 0) {
    Result result;
    result.error_ = {code, system_error, std::move(detail)};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

enum class ClusterPhase : std::uint8_t { pending = 1, serving = 2 };
enum class PlanAction : std::uint8_t {
  initialize = 1,
  scrub = 2,
  fsck_repair = 3,
};

[[nodiscard]] std::string_view to_string(ClusterPhase phase) noexcept;
[[nodiscard]] std::string_view to_string(PlanAction action) noexcept;

struct DeviceIdentity {
  std::string path;
  std::string stable_id;
  std::uint64_t capacity_bytes{};
  std::vector<std::string> signatures;
  friend bool operator==(const DeviceIdentity&, const DeviceIdentity&) = default;
};

struct ClusterStatus {
  std::string cluster_id;
  std::string node_id;
  std::string name;
  std::string advertise;
  ClusterPhase phase{ClusterPhase::pending};
  std::uint64_t topology_epoch{};
  std::uint32_t healthy_nodes{};
  std::uint32_t total_nodes{};
  std::uint32_t healthy_voters{};
  std::uint32_t total_voters{};
  std::string policy{"raid5"};
  std::string cold_layout{"2+1"};
  std::string hot_layout{"REP2"};
  bool writable{};
  bool self_healing{};
  std::string self_healing_reason;
  DeviceIdentity device;
  friend bool operator==(const ClusterStatus&, const ClusterStatus&) = default;
};

struct InitRequest {
  std::string name;
  std::string advertise;
  std::string disk;
  bool allow_existing_signatures{};
  friend bool operator==(const InitRequest&, const InitRequest&) = default;
};

struct Plan {
  std::uint32_t schema_version{1};
  PlanAction action{PlanAction::initialize};
  std::string intent;
  bool destructive{};
  std::string cluster_id;
  std::uint64_t topology_epoch{};
  DeviceIdentity device;
  std::map<std::string, std::string> parameters;
  std::string hash;
  friend bool operator==(const Plan&, const Plan&) = default;
};

struct Receipt {
  std::string action;
  std::string identity;
  bool changed{};
  std::string detail;
  friend bool operator==(const Receipt&, const Receipt&) = default;
};

// A ControlPlane implementation must re-read the bound identity and epoch in
// apply().  This makes the plan hash a concurrency guard, not a confirmation
// string checked only by the CLI.
class ControlPlane {
 public:
  virtual ~ControlPlane() = default;
  [[nodiscard]] virtual Result<ClusterStatus> status() = 0;
  [[nodiscard]] virtual Result<Plan> plan_initialize(
      const InitRequest& request) = 0;
  [[nodiscard]] virtual Result<Plan> plan_scrub() = 0;
  [[nodiscard]] virtual Result<Plan> plan_fsck_repair() = 0;
  [[nodiscard]] virtual Result<Receipt> apply(const Plan& plan) = 0;
  [[nodiscard]] virtual Result<Receipt> mount(std::string_view mountpoint) = 0;
  [[nodiscard]] virtual Result<Receipt> unmount() {
    return Result<Receipt>::failure(Errc::not_initialized,
                                    "no mounted filesystem");
  }
  [[nodiscard]] virtual Result<Receipt> fsck_check() = 0;
};

// State is local control metadata, never data content.  Production block
// devices require a serial/WWN from sysfs.  HFS_ALLOW_FILE_DEVICE=1 admits
// regular files with a dev/inode identity solely for hermetic tests.
[[nodiscard]] std::unique_ptr<ControlPlane> make_local_control_plane(
    std::filesystem::path state_directory);

// Commits the membership projection produced by the authenticated bootstrap
// coordinator into the local operator status.  It never creates a cluster and
// accepts only a monotonic epoch for the same initialized identity.
[[nodiscard]] Error synchronize_membership_status(
    const std::filesystem::path& state_directory, std::string_view cluster_id,
    std::uint64_t topology_epoch, std::uint32_t healthy_nodes,
    std::uint32_t total_nodes);

// Persist the local control identity after an authenticated remote join.  The
// device must already contain the serving one-host store for cluster_id; this
// helper only creates/updates local control metadata and is idempotent for the
// same node and device identity.
[[nodiscard]] Error persist_joined_member_status(
    const std::filesystem::path& state_directory, std::string_view cluster_id,
    std::string_view node_id, std::string_view name,
    std::string_view advertise, std::string_view disk,
    std::uint64_t topology_epoch, std::uint32_t healthy_nodes,
    std::uint32_t total_nodes);

[[nodiscard]] bool valid_plan_hash(std::string_view hash) noexcept;
[[nodiscard]] std::string canonical_plan(const Plan& plan);
[[nodiscard]] std::string hash_plan(const Plan& plan);
[[nodiscard]] std::string format_plan(const Plan& plan);
[[nodiscard]] std::string format_status(const ClusterStatus& status);
[[nodiscard]] std::string format_cluster_uuid_v2(std::string_view cluster_id);

inline constexpr std::string_view kTrustedHfsdPath = "/usr/bin/hfsd";
inline constexpr std::string_view kTrustedFusermount3Primary = "/usr/bin/fusermount3";
inline constexpr std::string_view kTrustedFusermount3Fallback = "/bin/fusermount3";

enum class TrustedBinaryRole : std::uint8_t { hfsd = 1, fusermount3 = 2 };

// Verifies path is an allowlisted fixed trusted absolute path (when
// require_allowlist is true), a non-symlink regular executable (O_NOFOLLOW /
// lstat), and neither group-writable nor world-writable. Never consults PATH
// or HFS_HFSD.
[[nodiscard]] Error validate_trusted_executable(
    const std::filesystem::path& path, TrustedBinaryRole role,
    bool require_allowlist = true);

[[nodiscard]] Result<std::filesystem::path> resolve_trusted_hfsd();
[[nodiscard]] Result<std::filesystem::path> resolve_trusted_fusermount3();

// Forks and runs ::execve with a minimal sanitized environment (stripping
// HFS_HFSD, caller PATH, LD_PRELOAD, DYLD_INSERT_LIBRARIES, etc.).
[[nodiscard]] Result<int> safe_execve_wait(
    const std::filesystem::path& executable,
    std::span<const std::string> args, TrustedBinaryRole role,
    bool require_allowlist = true);

using Arguments = std::span<const std::string_view>;
using CommandHandler =
    std::function<int(Arguments, std::ostream&, std::ostream&)>;

class CommandRegistry {
 public:
  [[nodiscard]] bool add(std::string name, std::string summary,
                         CommandHandler handler);
  [[nodiscard]] int dispatch(Arguments arguments, std::ostream& output,
                             std::ostream& error) const;
  [[nodiscard]] std::string help() const;

 private:
  friend bool install_registered_extensions(CommandRegistry&, ControlPlane&,
                                             std::string*);
  struct Command {
    std::string summary;
    CommandHandler handler;
  };
  std::map<std::string, Command> commands_;
  bool registration_valid_{true};
};

using ExtensionInstaller =
    void (*)(CommandRegistry& registry, ControlPlane& control);

// Construct one in an item-local translation unit.  The generic dispatcher
// installs every registered extension and never contains a command-name list.
class ExtensionRegistration {
 public:
  ExtensionRegistration(std::string_view identity,
                        ExtensionInstaller installer);
};

[[nodiscard]] bool install_registered_extensions(CommandRegistry& registry,
                                                 ControlPlane& control,
                                                 std::string* error = nullptr);
void install_operator_commands(CommandRegistry& registry, ControlPlane& control);

}  // namespace harnessfs::control
