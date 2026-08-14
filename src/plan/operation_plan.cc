#include <harnessfs/plan/operation_plan.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <tuple>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>

namespace harnessfs::plan {
namespace {

constexpr std::uint32_t rotate_right(std::uint32_t value,
                                     unsigned count) noexcept {
  return (value >> count) | (value << (32U - count));
}

class Sha256 {
 public:
  void update(std::string_view input) {
    for (const unsigned char byte : input) {
      buffer_[buffer_size_++] = byte;
      ++byte_count_;
      if (buffer_size_ == buffer_.size()) {
        transform(buffer_.data());
        buffer_size_ = 0;
      }
    }
  }

  [[nodiscard]] std::string finish() {
    const std::uint64_t bit_count = byte_count_ * 8U;
    buffer_[buffer_size_++] = 0x80U;
    if (buffer_size_ > 56U) {
      std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_size_),
                buffer_.end(), 0U);
      transform(buffer_.data());
      buffer_size_ = 0;
    }
    std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_size_),
              buffer_.begin() + 56, 0U);
    for (unsigned index = 0; index != 8U; ++index) {
      buffer_[63U - index] =
          static_cast<std::uint8_t>(bit_count >> (index * 8U));
    }
    transform(buffer_.data());
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (const auto word : state_) output << std::setw(8) << word;
    return output.str();
  }

 private:
  void transform(const std::uint8_t* block) {
    static constexpr std::array<std::uint32_t, 64> constants{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
    std::array<std::uint32_t, 64> words{};
    for (std::size_t index = 0; index != 16; ++index) {
      const auto offset = index * 4;
      words[index] = (static_cast<std::uint32_t>(block[offset]) << 24U) |
                     (static_cast<std::uint32_t>(block[offset + 1]) << 16U) |
                     (static_cast<std::uint32_t>(block[offset + 2]) << 8U) |
                     static_cast<std::uint32_t>(block[offset + 3]);
    }
    for (std::size_t index = 16; index != words.size(); ++index) {
      const auto x = words[index - 15];
      const auto y = words[index - 2];
      const auto s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3U);
      const auto s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10U);
      words[index] = words[index - 16] + s0 + words[index - 7] + s1;
    }
    auto [a, b, c, d, e, f, g, h] = state_;
    for (std::size_t index = 0; index != words.size(); ++index) {
      const auto s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^
                      rotate_right(e, 25);
      const auto choice = (e & f) ^ ((~e) & g);
      const auto first = h + s1 + choice + constants[index] + words[index];
      const auto s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^
                      rotate_right(a, 22);
      const auto majority = (a & b) ^ (a & c) ^ (b & c);
      h = g;
      g = f;
      f = e;
      e = d + first;
      d = c;
      c = b;
      b = a;
      a = first + s0 + majority;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::array<std::uint32_t, 8> state_{
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  std::array<std::uint8_t, 64> buffer_{};
  std::size_t buffer_size_{};
  std::uint64_t byte_count_{};
};

std::string sha256(std::string_view input) {
  Sha256 hash;
  hash.update(input);
  return "sha256:" + hash.finish();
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

bool write_all(int file, std::string_view value) {
  std::size_t offset = 0;
  while (offset != value.size()) {
    const auto written =
        ::write(file, value.data() + offset, value.size() - offset);
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) return false;
    offset += static_cast<std::size_t>(written);
  }
  return true;
}

std::optional<std::string> read_all(int file, int& failure_errno) {
  if (::lseek(file, 0, SEEK_SET) < 0) {
    failure_errno = errno;
    return std::nullopt;
  }
  std::string bytes;
  std::array<char, 4096> buffer{};
  for (;;) {
    const auto count = ::read(file, buffer.data(), buffer.size());
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) {
      failure_errno = errno;
      return std::nullopt;
    }
    if (count == 0) return bytes;
    bytes.append(buffer.data(), static_cast<std::size_t>(count));
  }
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
  data->id = sha256(data->canonical);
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
  if (!valid_sha256(plan.id()) || sha256(plan.canonical_json()) != plan.id()) {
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

FileReplayLedger::FileReplayLedger(std::filesystem::path path)
    : path_(std::move(path)) {}

ClaimResult FileReplayLedger::claim(std::string_view plan_id) {
  if (!valid_sha256(plan_id)) {
    return {ClaimDisposition::failed, EINVAL, "invalid plan ID"};
  }
  std::lock_guard process_lock(process_mutex_);
  std::error_code directory_error;
  const auto parent = path_.parent_path();
  if (!parent.empty()) std::filesystem::create_directories(parent,
                                                            directory_error);
  if (directory_error) {
    return {ClaimDisposition::failed, directory_error.value(),
            "cannot create replay-ledger directory"};
  }
  const int file = ::open(path_.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  if (file < 0) {
    return {ClaimDisposition::failed, errno, "cannot open replay ledger"};
  }
  const auto close_file = [&]() { (void)::close(file); };
  while (::flock(file, LOCK_EX) != 0) {
    if (errno == EINTR) continue;
    const int failure_errno = errno;
    close_file();
    return {ClaimDisposition::failed, failure_errno,
            "cannot lock replay ledger"};
  }
  int failure_errno = 0;
  const auto bytes = read_all(file, failure_errno);
  if (!bytes) {
    (void)::flock(file, LOCK_UN);
    close_file();
    return {ClaimDisposition::failed, failure_errno,
            "cannot read replay ledger"};
  }
  if (!bytes->empty() && bytes->back() != '\n') {
    (void)::flock(file, LOCK_UN);
    close_file();
    return {ClaimDisposition::failed, EINVAL,
            "replay ledger has a torn final record"};
  }
  std::istringstream lines(*bytes);
  std::string existing;
  while (std::getline(lines, existing)) {
    if (existing == plan_id) {
      (void)::flock(file, LOCK_UN);
      close_file();
      return {ClaimDisposition::replayed, 0, "plan was already claimed"};
    }
    if (!existing.empty() && !valid_sha256(existing)) {
      (void)::flock(file, LOCK_UN);
      close_file();
      return {ClaimDisposition::failed, EINVAL,
              "replay ledger contains an invalid record"};
    }
  }
  if (::lseek(file, 0, SEEK_END) < 0 ||
      !write_all(file, std::string(plan_id) + "\n") ||
      ::fdatasync(file) != 0) {
    failure_errno = errno == 0 ? EIO : errno;
    (void)::flock(file, LOCK_UN);
    close_file();
    return {ClaimDisposition::failed, failure_errno,
            "cannot durably claim plan"};
  }
  (void)::flock(file, LOCK_UN);
  close_file();
  return {ClaimDisposition::claimed, 0, {}};
}

DurablePlanCatalog::DurablePlanCatalog(std::filesystem::path path)
    : path_(std::move(path)) {}

Error DurablePlanCatalog::stage(const OperationPlan& plan) {
  if (!valid_sha256(plan.id()) || sha256(plan.canonical_json()) != plan.id()) {
    return {Errc::invalid_plan, 0, "plan content address is invalid"};
  }
  std::lock_guard process_lock(process_mutex_);
  std::error_code directory_error;
  const auto parent = path_.parent_path();
  if (!parent.empty()) std::filesystem::create_directories(parent,
                                                            directory_error);
  if (directory_error) {
    return {Errc::ledger_error, directory_error.value(),
            "cannot create plan-catalog directory"};
  }
  const int file = ::open(path_.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  if (file < 0) {
    return {Errc::ledger_error, errno, "cannot open plan catalog"};
  }
  const auto close_file = [&]() { (void)::close(file); };
  while (::flock(file, LOCK_EX) != 0) {
    if (errno == EINTR) continue;
    const int failure_errno = errno;
    close_file();
    return {Errc::ledger_error, failure_errno, "cannot lock plan catalog"};
  }
  int failure_errno = 0;
  const auto bytes = read_all(file, failure_errno);
  if (!bytes) {
    (void)::flock(file, LOCK_UN);
    close_file();
    return {Errc::ledger_error, failure_errno, "cannot read plan catalog"};
  }
  if (!bytes->empty() && bytes->back() != '\n') {
    (void)::flock(file, LOCK_UN);
    close_file();
    return {Errc::ledger_error, EINVAL,
            "plan catalog has a torn final record"};
  }
  const std::string wanted =
      std::string(plan.id()) + '\t' + std::string(plan.canonical_json());
  std::istringstream lines(*bytes);
  std::string existing;
  while (std::getline(lines, existing)) {
    const auto separator = existing.find('\t');
    if (separator == std::string::npos ||
        !valid_sha256(std::string_view(existing).substr(0, separator))) {
      (void)::flock(file, LOCK_UN);
      close_file();
      return {Errc::ledger_error, EINVAL,
              "plan catalog contains an invalid record"};
    }
    if (existing == wanted) {
      (void)::flock(file, LOCK_UN);
      close_file();
      return {};
    }
    if (std::string_view(existing).substr(0, separator) == plan.id()) {
      (void)::flock(file, LOCK_UN);
      close_file();
      return {Errc::ledger_error, EINVAL,
              "plan catalog contains a digest collision"};
    }
  }
  if (::lseek(file, 0, SEEK_END) < 0 ||
      !write_all(file, wanted + "\n") || ::fdatasync(file) != 0) {
    failure_errno = errno == 0 ? EIO : errno;
    (void)::flock(file, LOCK_UN);
    close_file();
    return {Errc::ledger_error, failure_errno,
            "cannot durably stage plan"};
  }
  (void)::flock(file, LOCK_UN);
  close_file();
  return {};
}

Error DurablePlanCatalog::check_staged(const OperationPlan& plan) {
  if (!valid_sha256(plan.id()) || sha256(plan.canonical_json()) != plan.id()) {
    return {Errc::invalid_plan, 0, "plan content address is invalid"};
  }
  std::lock_guard process_lock(process_mutex_);
  const int file = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC);
  if (file < 0) {
    return errno == ENOENT
               ? Error{Errc::unplanned, 0, "plan was never durably staged"}
               : Error{Errc::ledger_error, errno, "cannot open plan catalog"};
  }
  const auto close_file = [&]() { (void)::close(file); };
  while (::flock(file, LOCK_SH) != 0) {
    if (errno == EINTR) continue;
    const int failure_errno = errno;
    close_file();
    return {Errc::ledger_error, failure_errno, "cannot lock plan catalog"};
  }
  int failure_errno = 0;
  const auto bytes = read_all(file, failure_errno);
  (void)::flock(file, LOCK_UN);
  close_file();
  if (!bytes) {
    return {Errc::ledger_error, failure_errno, "cannot read plan catalog"};
  }
  if (!bytes->empty() && bytes->back() != '\n') {
    return {Errc::ledger_error, EINVAL,
            "plan catalog has a torn final record"};
  }
  const std::string wanted =
      std::string(plan.id()) + '\t' + std::string(plan.canonical_json());
  std::istringstream lines(*bytes);
  std::string existing;
  while (std::getline(lines, existing)) {
    const auto separator = existing.find('\t');
    if (separator == std::string::npos ||
        !valid_sha256(std::string_view(existing).substr(0, separator))) {
      return {Errc::ledger_error, EINVAL,
              "plan catalog contains an invalid record"};
    }
    if (existing == wanted) return {};
    if (std::string_view(existing).substr(0, separator) == plan.id()) {
      return {Errc::ledger_error, EINVAL,
              "plan catalog contains a digest collision"};
    }
  }
  return {Errc::unplanned, 0, "plan was never durably staged"};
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
