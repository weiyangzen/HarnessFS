#include <harnessfs/plan/operation_plan.hpp>

#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <iomanip>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <tuple>

namespace harnessfs::plan {
namespace {

namespace wal = harnessfs::platform::wal;
namespace crypto = harnessfs::platform::crypto;

std::optional<std::string> compute_plan_sha256(std::string_view input) {
  const auto digest = crypto::sha256(input);
  if (!digest) return std::nullopt;
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(7 + 64);
  out.append("sha256:");
  for (const auto byte : digest.value()) {
    out.push_back(kHex[(byte >> 4U) & 0x0fU]);
    out.push_back(kHex[byte & 0x0fU]);
  }
  return out;
}

std::string json_string(std::string_view value) {
  std::ostringstream output;
  output << '"' << std::hex << std::setfill('0');
  for (const unsigned char byte : value) {
    switch (byte) {
      case '"': output << "\\\""; break;
      case '\\': output << "\\\\"; break;
      case '\b': output << "\\b"; break;
      case '\f': output << "\\f"; break;
      case '\n': output << "\\n"; break;
      case '\r': output << "\\r"; break;
      case '\t': output << "\\t"; break;
      default:
        if (byte < 0x20U) {
          output << "\\u" << std::setw(4) << static_cast<unsigned>(byte);
        } else {
          output << static_cast<char>(byte);
        }
    }
  }
  output << '"';
  return output.str();
}

bool valid_name(std::string_view value) {
  return !value.empty() && value.size() <= 128 &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return (byte >= 'a' && byte <= 'z') ||
                  (byte >= '0' && byte <= '9') || byte == '-' || byte == '.';
         });
}

bool valid_identity(std::string_view value) {
  return !value.empty() && value.size() <= 512 &&
         std::none_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte < 0x20U || byte > 0x7eU;
         });
}

bool device_less(const DeviceIdentity& left, const DeviceIdentity& right) {
  return std::tie(left.stable_id, left.node_id, left.identity_epoch,
                  left.capacity_bytes) <
         std::tie(right.stable_id, right.node_id, right.identity_epoch,
                  right.capacity_bytes);
}

bool movement_less(const Movement& left, const Movement& right) {
  return std::tie(left.content_digest, left.source_device_id,
                  left.destination_device_id, left.bytes) <
         std::tie(right.content_digest, right.source_device_id,
                  right.destination_device_id, right.bytes);
}

std::vector<DeviceIdentity> normalized_devices(
    std::vector<DeviceIdentity> devices) {
  std::sort(devices.begin(), devices.end(), device_less);
  return devices;
}

std::vector<Movement> normalized_movement(std::vector<Movement> movement) {
  std::sort(movement.begin(), movement.end(), movement_less);
  return movement;
}

std::string encode_plan_json(const PlanSpec& plan) {
  std::ostringstream output;
  output << "{\"schema_version\":" << plan.schema_version
         << ",\"operation\":" << json_string(plan.operation)
         << ",\"cluster\":{\"cluster_id\":"
         << json_string(plan.cluster.cluster_id)
         << ",\"config_epoch\":" << plan.cluster.config_epoch << "}"
         << ",\"devices\":[";
  for (std::size_t index = 0; index != plan.devices.size(); ++index) {
    if (index != 0) output << ',';
    const auto& device = plan.devices[index];
    output << "{\"node_id\":" << json_string(device.node_id)
           << ",\"stable_id\":" << json_string(device.stable_id)
           << ",\"capacity_bytes\":" << device.capacity_bytes
           << ",\"identity_epoch\":" << device.identity_epoch << '}';
  }
  output << "],\"baseline\":{\"topology_epoch\":"
         << plan.baseline.topology_epoch << ",\"state_digest\":"
         << json_string(plan.baseline.state_digest)
         << "},\"expected_movement\":[";
  for (std::size_t index = 0; index != plan.expected_movement.size(); ++index) {
    if (index != 0) output << ',';
    const auto& movement = plan.expected_movement[index];
    output << "{\"content_digest\":" << json_string(movement.content_digest)
           << ",\"source_device_id\":"
           << json_string(movement.source_device_id)
           << ",\"destination_device_id\":"
           << json_string(movement.destination_device_id)
           << ",\"bytes\":" << movement.bytes << '}';
  }
  output << "],\"issued_at_unix_seconds\":"
         << plan.issued_at_unix_seconds << ",\"expires_at_unix_seconds\":"
         << plan.expires_at_unix_seconds << '}';
  return output.str();
}

Error validate(PlanSpec& plan) {
  if (plan.schema_version != 1) {
    return {Errc::invalid_plan, 0, "schema_version must be 1"};
  }
  if (!valid_name(plan.operation)) {
    return {Errc::invalid_plan, 0, "invalid operation name"};
  }
  if (!valid_identity(plan.cluster.cluster_id)) {
    return {Errc::invalid_plan, 0, "cluster identity is required"};
  }
  if (!valid_sha256(plan.baseline.state_digest)) {
    return {Errc::invalid_plan, 0, "baseline state digest is invalid"};
  }
  if (plan.issued_at_unix_seconds >= plan.expires_at_unix_seconds) {
    return {Errc::invalid_plan, 0,
            "plan expiry must be later than issue time"};
  }
  if (plan.devices.empty() || plan.devices.size() > 256) {
    return {Errc::invalid_plan, 0,
            "one to 256 stable device identities are required"};
  }
  plan.devices = normalized_devices(std::move(plan.devices));
  std::set<std::string, std::less<>> stable_ids;
  for (const auto& device : plan.devices) {
    if (!valid_identity(device.node_id) ||
        !valid_identity(device.stable_id) || device.capacity_bytes == 0) {
      return {Errc::invalid_plan, 0, "invalid device identity"};
    }
    if (!stable_ids.insert(device.stable_id).second) {
      return {Errc::invalid_plan, 0, "duplicate stable device identity"};
    }
  }
  plan.expected_movement =
      normalized_movement(std::move(plan.expected_movement));
  if (plan.expected_movement.size() > 65'536) {
    return {Errc::invalid_plan, 0, "expected movement is too large"};
  }
  std::optional<Movement> previous;
  for (const auto& movement : plan.expected_movement) {
    if (!valid_sha256(movement.content_digest) || movement.bytes == 0 ||
        movement.source_device_id == movement.destination_device_id ||
        !stable_ids.contains(movement.source_device_id) ||
        !stable_ids.contains(movement.destination_device_id)) {
      return {Errc::invalid_plan, 0,
              "movement must bind content and two planned devices"};
    }
    if (previous && *previous == movement) {
      return {Errc::invalid_plan, 0, "duplicate expected movement"};
    }
    previous = movement;
  }
  return {};
}

ApplyResult failure(Errc code, std::string detail = {}, int system_error = 0) {
  return {{}, {code, system_error, std::move(detail)}};
}

bool split_parent_and_name(const std::filesystem::path& path,
                           std::filesystem::path& parent_dir,
                           std::string& target_name) {
  if (path.empty()) return false;
  const std::string raw = path.native();
  if (raw.find('\0') != std::string::npos || raw.back() == '/') return false;
  const std::string name = path.filename().string();
  if (!wal::is_valid_entry_name(name) ||
      !wal::is_valid_entry_name(name + ".lock")) {
    return false;
  }
  parent_dir =
      path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
  target_name = name;
  return true;
}

std::optional<std::string> read_bounded(int fd, std::size_t max_bytes,
                                        int& failure_errno,
                                        std::string& failure_detail) {
  const auto size_res = wal::regular_file_size(fd);
  if (!size_res) {
    failure_errno =
        size_res.error().sys_errno == 0 ? EINVAL : size_res.error().sys_errno;
    failure_detail = size_res.error().message;
    return std::nullopt;
  }
  const std::uint64_t size = size_res.value();
  if (size > max_bytes) {
    failure_errno = EFBIG;
    failure_detail = "plan file exceeds maximum size limit";
    return std::nullopt;
  }
  std::string bytes(static_cast<std::size_t>(size), '\0');
  if (!bytes.empty()) {
    const auto pread_st = wal::pread_all(
        fd, std::as_writable_bytes(std::span<char>(bytes.data(), bytes.size())),
        0);
    if (!pread_st) {
      failure_errno =
          pread_st.error().sys_errno == 0 ? EIO : pread_st.error().sys_errno;
      failure_detail = pread_st.error().message;
      return std::nullopt;
    }
  }
  std::array<std::byte, 1> tail_probe{};
  const auto tail_res = wal::pread_up_to(fd, tail_probe, size);
  if (!tail_res) {
    failure_errno =
        tail_res.error().sys_errno == 0 ? EIO : tail_res.error().sys_errno;
    failure_detail = tail_res.error().message;
    return std::nullopt;
  }
  if (tail_res.value() != 0) {
    failure_errno = EFBIG;
    failure_detail = "plan file grew past maximum size limit";
    return std::nullopt;
  }
  return bytes;
}

struct LockedPlanDir {
  wal::UniqueFd dir_fd;
  wal::FileLock lock;
  std::string target_name;
  std::string bytes;
};

bool open_locked_plan_dir(const std::filesystem::path& path,
                          std::size_t max_bytes, LockedPlanDir& out,
                          int& err_no, std::string& err_detail) {
  std::filesystem::path parent_dir;
  if (!split_parent_and_name(path, parent_dir, out.target_name)) {
    err_no = EINVAL;
    err_detail = "invalid plan file path";
    return false;
  }
  auto dir_res = wal::open_directory_nofollow(
      parent_dir, /*create_if_missing=*/true, wal::SyncMode::full_barrier);
  if (!dir_res) {
    err_no = dir_res.error().sys_errno;
    err_detail = dir_res.error().message;
    return false;
  }
  out.dir_fd = std::move(dir_res.value());
  const std::string lock_name = out.target_name + ".lock";
  for (int attempt = 0;; ++attempt) {
    auto lock_res = wal::FileLock::acquire(
        out.dir_fd.get(), lock_name, wal::LockMode::exclusive_blocking);
    if (lock_res) {
      out.lock = std::move(lock_res.value());
      break;
    }
    const auto& err = lock_res.error();
    if ((err.code != wal::WalErrc::not_found && err.sys_errno != ENOENT) ||
        attempt >= 63) {
      err_no = err.sys_errno;
      err_detail = err.message;
      return false;
    }
    if (attempt < 4) std::this_thread::yield();
    else std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto sweep_res =
      wal::sweep_temp_orphans(out.dir_fd.get(), wal::SyncMode::full_barrier);
  if (!sweep_res) {
    err_no = sweep_res.error().sys_errno;
    err_detail = sweep_res.error().message;
    return false;
  }
  auto fd_res = wal::openat_readonly_nofollow(out.dir_fd.get(), out.target_name);
  if (fd_res) {
    auto read_res =
        read_bounded(fd_res.value().get(), max_bytes, err_no, err_detail);
    (void)fd_res.value().close_checked();
    if (!read_res) return false;
    out.bytes = std::move(*read_res);
  } else if (fd_res.error().code != wal::WalErrc::not_found) {
    err_no = fd_res.error().sys_errno;
    err_detail = fd_res.error().message;
    return false;
  }
  return true;
}

Error validate_and_scan_catalog(std::string_view bytes,
                                std::string_view wanted_line,
                                std::string_view wanted_id,
                                bool& already_staged) {
  already_staged = false;
  if (bytes.empty()) return {};
  if (bytes.find('\0') != std::string_view::npos ||
      bytes.find('\r') != std::string_view::npos) {
    return {Errc::ledger_error, EINVAL, "plan catalog contains invalid bytes"};
  }
  if (bytes.back() != '\n') {
    return {Errc::ledger_error, EINVAL, "plan catalog has a torn final record"};
  }
  std::size_t pos = 0;
  while (pos < bytes.size()) {
    const std::size_t nl = bytes.find('\n', pos);
    const std::string_view line = bytes.substr(pos, nl - pos);
    pos = nl + 1;
    const std::size_t sep = line.find('\t');
    if (line.empty() || sep == std::string_view::npos) {
      return {Errc::ledger_error, EINVAL, "plan catalog contains an invalid record"};
    }
    const std::string_view id_part = line.substr(0, sep);
    const std::string_view json_part = line.substr(sep + 1);
    const auto computed = compute_plan_sha256(json_part);
    if (!valid_sha256(id_part) || !computed || *computed != id_part) {
      return {Errc::ledger_error, EINVAL, "plan catalog contains an invalid record"};
    }
    if (line == wanted_line) {
      already_staged = true;
    } else if (id_part == wanted_id) {
      return {Errc::ledger_error, EINVAL, "plan catalog contains a digest collision"};
    }
  }
  return {};
}

}  // namespace

struct OperationPlan::Data {
  PlanSpec specification;
  std::string canonical;
  std::string id;
};

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_plan: return "invalid_plan";
    case Errc::unplanned: return "unplanned";
    case Errc::stale: return "stale";
    case Errc::cluster_mismatch: return "cluster_mismatch";
    case Errc::device_mismatch: return "device_mismatch";
    case Errc::baseline_mismatch: return "baseline_mismatch";
    case Errc::movement_mismatch: return "movement_mismatch";
    case Errc::replayed: return "replayed";
    case Errc::ledger_error: return "ledger_error";
    case Errc::mutation_failed: return "mutation_failed";
  }
  return "unknown";
}

OperationPlan::OperationPlan(std::shared_ptr<const Data> data) noexcept
    : data_(std::move(data)) {}

PlanResult OperationPlan::create(PlanSpec specification) {
  const auto error = validate(specification);
  if (error.code != Errc::none) return {{}, error};
  auto data = std::make_shared<Data>();
  data->specification = std::move(specification);
  data->canonical = encode_plan_json(data->specification);
  const auto digest = compute_plan_sha256(data->canonical);
  if (!digest) {
    return {{}, {Errc::ledger_error, 0, "failed to compute plan sha256"}};
  }
  data->id = *digest;
  return {OperationPlan{std::move(data)}, {}};
}

std::uint32_t OperationPlan::schema_version() const noexcept {
  return data_->specification.schema_version;
}
std::string_view OperationPlan::operation() const noexcept {
  return data_->specification.operation;
}
const ClusterIdentity& OperationPlan::cluster() const noexcept {
  return data_->specification.cluster;
}
const std::vector<DeviceIdentity>& OperationPlan::devices() const noexcept {
  return data_->specification.devices;
}
const Baseline& OperationPlan::baseline() const noexcept {
  return data_->specification.baseline;
}
const std::vector<Movement>& OperationPlan::expected_movement() const noexcept {
  return data_->specification.expected_movement;
}
std::uint64_t OperationPlan::issued_at_unix_seconds() const noexcept {
  return data_->specification.issued_at_unix_seconds;
}
std::uint64_t OperationPlan::expires_at_unix_seconds() const noexcept {
  return data_->specification.expires_at_unix_seconds;
}
std::string_view OperationPlan::id() const noexcept { return data_->id; }
std::string_view OperationPlan::canonical_json() const noexcept {
  return data_->canonical;
}

Error PlanCatalog::stage(const OperationPlan& plan) {
  const auto digest = compute_plan_sha256(plan.canonical_json());
  if (!valid_sha256(plan.id()) || !digest || *digest != plan.id()) {
    return {Errc::invalid_plan, 0, "plan content address is invalid"};
  }
  std::lock_guard lock(mutex_);
  const auto [found, inserted] =
      plans_.emplace(std::string(plan.id()), plan);
  if (!inserted && found->second != plan) {
    return {Errc::invalid_plan, 0, "plan ID collision"};
  }
  return {};
}

std::optional<OperationPlan> PlanCatalog::find(std::string_view plan_id) const {
  std::lock_guard lock(mutex_);
  const auto found = plans_.find(plan_id);
  if (found == plans_.end()) return std::nullopt;
  return found->second;
}

std::size_t PlanCatalog::size() const {
  std::lock_guard lock(mutex_);
  return plans_.size();
}

ClaimResult MemoryReplayLedger::claim(std::string_view plan_id) {
  std::lock_guard lock(mutex_);
  if (claimed_.contains(plan_id)) {
    return {ClaimDisposition::replayed, 0, "plan was already claimed"};
  }
  claimed_.emplace(std::string(plan_id), true);
  return {ClaimDisposition::claimed, 0, {}};
}

std::size_t MemoryReplayLedger::size() const {
  std::lock_guard lock(mutex_);
  return claimed_.size();
}

FileReplayLedger::FileReplayLedger(std::filesystem::path path,
                                   std::size_t max_bytes)
    : path_(std::move(path)), max_bytes_(max_bytes) {}

ClaimResult FileReplayLedger::claim(std::string_view plan_id) {
  if (!valid_sha256(plan_id)) {
    return {ClaimDisposition::failed, EINVAL, "invalid plan ID"};
  }
  std::lock_guard process_lock(process_mutex_);
  LockedPlanDir locked;
  int err_no = 0;
  std::string err_detail;
  if (!open_locked_plan_dir(path_, max_bytes_, locked, err_no, err_detail)) {
    return {ClaimDisposition::failed, err_no, std::move(err_detail)};
  }
  bool already_claimed = false;
  if (!locked.bytes.empty()) {
    if (locked.bytes.find('\0') != std::string::npos ||
        locked.bytes.find('\r') != std::string::npos) {
      return {ClaimDisposition::failed, EINVAL,
              "replay ledger contains invalid bytes"};
    }
    if (locked.bytes.back() != '\n') {
      return {ClaimDisposition::failed, EINVAL,
              "replay ledger has a torn final record"};
    }
    const std::string_view sv(locked.bytes);
    std::size_t pos = 0;
    while (pos < sv.size()) {
      const std::size_t nl = sv.find('\n', pos);
      const std::string_view existing = sv.substr(pos, nl - pos);
      pos = nl + 1;
      if (existing.empty() || !valid_sha256(existing)) {
        return {ClaimDisposition::failed, EINVAL,
                "replay ledger contains an invalid record"};
      }
      if (existing == plan_id) already_claimed = true;
    }
  }
  if (already_claimed) {
    const auto unlock_st = locked.lock.release();
    if (!unlock_st) {
      return {ClaimDisposition::failed, unlock_st.error().sys_errno,
              unlock_st.error().message};
    }
    return {ClaimDisposition::replayed, 0, "plan was already claimed"};
  }
  const std::string append_line = std::string(plan_id) + "\n";
  if (append_line.size() > max_bytes_ ||
      locked.bytes.size() > max_bytes_ - append_line.size()) {
    return {ClaimDisposition::failed, EFBIG,
            "replay ledger exceeds maximum size limit"};
  }
  locked.bytes.append(append_line);
  const auto write_st = wal::write_atomic_file(
      locked.dir_fd.get(), locked.target_name,
      std::as_bytes(std::span<const char>(locked.bytes.data(), locked.bytes.size())),
      "plan", wal::SyncMode::full_barrier);
  if (!write_st) {
    return {ClaimDisposition::failed, write_st.error().sys_errno,
            write_st.error().message};
  }
  const auto unlock_st = locked.lock.release();
  if (!unlock_st) {
    return {ClaimDisposition::failed, unlock_st.error().sys_errno,
            unlock_st.error().message};
  }
  return {ClaimDisposition::claimed, 0, {}};
}

DurablePlanCatalog::DurablePlanCatalog(std::filesystem::path path,
                                       std::size_t max_bytes)
    : path_(std::move(path)), max_bytes_(max_bytes) {}

Error DurablePlanCatalog::stage(const OperationPlan& plan) {
  const auto digest = compute_plan_sha256(plan.canonical_json());
  if (!valid_sha256(plan.id()) || !digest || *digest != plan.id()) {
    return {Errc::invalid_plan, 0, "plan content address is invalid"};
  }
  std::lock_guard process_lock(process_mutex_);
  LockedPlanDir locked;
  int err_no = 0;
  std::string err_detail;
  if (!open_locked_plan_dir(path_, max_bytes_, locked, err_no, err_detail)) {
    return {Errc::ledger_error, err_no, std::move(err_detail)};
  }
  const std::string wanted =
      std::string(plan.id()) + '\t' + std::string(plan.canonical_json());
  bool already_staged = false;
  const Error scan_err = validate_and_scan_catalog(
      locked.bytes, wanted, plan.id(), already_staged);
  if (scan_err.code != Errc::none) return scan_err;
  if (already_staged) {
    const auto unlock_st = locked.lock.release();
    if (!unlock_st) {
      return {Errc::ledger_error, unlock_st.error().sys_errno,
              unlock_st.error().message};
    }
    return {};
  }
  const std::string append_line = wanted + "\n";
  if (append_line.size() > max_bytes_ ||
      locked.bytes.size() > max_bytes_ - append_line.size()) {
    return {Errc::ledger_error, EFBIG, "plan catalog exceeds maximum size limit"};
  }
  locked.bytes.append(append_line);
  const auto write_st = wal::write_atomic_file(
      locked.dir_fd.get(), locked.target_name,
      std::as_bytes(std::span<const char>(locked.bytes.data(), locked.bytes.size())),
      "plan", wal::SyncMode::full_barrier);
  if (!write_st) {
    return {Errc::ledger_error, write_st.error().sys_errno,
            write_st.error().message};
  }
  const auto unlock_st = locked.lock.release();
  if (!unlock_st) {
    return {Errc::ledger_error, unlock_st.error().sys_errno,
            unlock_st.error().message};
  }
  return {};
}

Error DurablePlanCatalog::check_staged(const OperationPlan& plan) {
  const auto digest = compute_plan_sha256(plan.canonical_json());
  if (!valid_sha256(plan.id()) || !digest || *digest != plan.id()) {
    return {Errc::invalid_plan, 0, "plan content address is invalid"};
  }
  std::lock_guard process_lock(process_mutex_);
  std::filesystem::path parent_dir;
  std::string target_name;
  if (!split_parent_and_name(path_, parent_dir, target_name)) {
    return {Errc::ledger_error, EINVAL, "invalid plan-catalog path"};
  }
  auto dir_res = wal::open_directory_nofollow(
      parent_dir, /*create_if_missing=*/false, wal::SyncMode::full_barrier);
  if (!dir_res) {
    return dir_res.error().code == wal::WalErrc::not_found
               ? Error{Errc::unplanned, 0, "plan was never durably staged"}
               : Error{Errc::ledger_error, dir_res.error().sys_errno,
                       dir_res.error().message};
  }
  auto fd_res = wal::openat_readonly_nofollow(dir_res.value().get(), target_name);
  if (!fd_res) {
    return fd_res.error().code == wal::WalErrc::not_found
               ? Error{Errc::unplanned, 0, "plan was never durably staged"}
               : Error{Errc::ledger_error, fd_res.error().sys_errno,
                       fd_res.error().message};
  }
  int failure_errno = 0;
  std::string failure_detail;
  const auto bytes =
      read_bounded(fd_res.value().get(), max_bytes_, failure_errno, failure_detail);
  (void)fd_res.value().close_checked();
  if (!bytes) {
    return {Errc::ledger_error, failure_errno, std::move(failure_detail)};
  }
  const std::string wanted =
      std::string(plan.id()) + '\t' + std::string(plan.canonical_json());
  bool found_staged = false;
  const Error scan_err =
      validate_and_scan_catalog(*bytes, wanted, plan.id(), found_staged);
  if (scan_err.code != Errc::none) return scan_err;
  return found_staged
             ? Error{}
             : Error{Errc::unplanned, 0, "plan was never durably staged"};
}

ApplyResult ExecutionGate::apply(const Confirmation& confirmation,
                                 std::uint64_t now_unix_seconds,
                                 Mutation mutation) const {
  if (!valid_sha256(confirmation.plan_id)) {
    return failure(Errc::unplanned, "request does not name a plan digest");
  }
  const auto plan = catalog_.find(confirmation.plan_id);
  if (!plan) {
    return failure(Errc::unplanned, "plan digest was never staged");
  }
  if (now_unix_seconds < plan->issued_at_unix_seconds() ||
      now_unix_seconds >= plan->expires_at_unix_seconds()) {
    return failure(Errc::stale, "plan is outside its validity interval");
  }
  if (confirmation.cluster != plan->cluster()) {
    return failure(Errc::cluster_mismatch,
                   "cluster identity or config epoch changed");
  }
  if (normalized_devices(confirmation.devices) != plan->devices()) {
    return failure(Errc::device_mismatch,
                   "stable device identity, capacity, or epoch changed");
  }
  if (confirmation.baseline != plan->baseline()) {
    return failure(Errc::baseline_mismatch,
                   "topology epoch or baseline state changed");
  }
  if (normalized_movement(confirmation.expected_movement) !=
      plan->expected_movement()) {
    return failure(Errc::movement_mismatch,
                   "confirmed movement differs from the plan");
  }
  if (!mutation) {
    return failure(Errc::invalid_plan, "mutation callback is missing");
  }
  const auto claimed = ledger_.claim(plan->id());
  if (claimed.disposition == ClaimDisposition::replayed) {
    return failure(Errc::replayed, claimed.detail);
  }
  if (claimed.disposition != ClaimDisposition::claimed) {
    return failure(Errc::ledger_error, claimed.detail,
                   claimed.system_error);
  }
  try {
    auto result = mutation(*plan);
    if (!result.committed) {
      return failure(Errc::mutation_failed,
                     result.detail.empty() ? "mutation did not commit"
                                           : std::move(result.detail));
    }
    return {Receipt{std::string(plan->id()), std::string(plan->operation()),
                    std::move(result.detail)},
            {}};
  } catch (const std::exception& exception) {
    return failure(Errc::mutation_failed, exception.what());
  } catch (...) {
    return failure(Errc::mutation_failed, "mutation threw an unknown error");
  }
}

bool valid_sha256(std::string_view value) noexcept {
  if (!value.starts_with("sha256:") || value.size() != 71) return false;
  return std::all_of(value.begin() + 7, value.end(), [](char byte) {
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
  });
}

Confirmation confirmation_for(const OperationPlan& plan) {
  return {std::string(plan.id()), plan.cluster(), plan.devices(),
          plan.baseline(), plan.expected_movement()};
}

}  // namespace harnessfs::plan
