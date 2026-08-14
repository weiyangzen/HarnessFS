#include <harnessfs/quota/admission/admission.hpp>

#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <utility>

namespace harnessfs::quota::admission {
namespace {

constexpr std::uint64_t kMaximum =
    std::numeric_limits<std::uint64_t>::max();

bool all_zero(const OperationId& operation) {
  for (const auto byte : operation) {
    if (byte != 0) return false;
  }
  return true;
}

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > kMaximum - left;
}

Errc map_reserve_error(reserve::Errc error) {
  switch (error) {
    case reserve::Errc::none: return Errc::none;
    case reserve::Errc::no_space: return Errc::no_space;
    case reserve::Errc::critical_watermark:
      return Errc::critical_watermark;
    case reserve::Errc::repair_reserve: return Errc::repair_reserve;
    case reserve::Errc::cluster_reserve_frozen:
      return Errc::cluster_reserve_frozen;
    case reserve::Errc::capacity_overflow: return Errc::capacity_overflow;
    case reserve::Errc::accounting_underflow:
      return Errc::accounting_underflow;
    case reserve::Errc::invalid_configuration:
    case reserve::Errc::invalid_charge:
    case reserve::Errc::duplicate_device:
    case reserve::Errc::unknown_device: return Errc::invalid_request;
  }
  return Errc::invalid_request;
}

Decision rejected(Errc error, reserve::Status capacity = {}) {
  Decision result;
  result.error = error;
  result.capacity = std::move(capacity);
  return result;
}

struct QuotaState {
  QuotaAccount account;
  Amounts held;
};

struct Record {
  WriteRequest request;
  Lifecycle lifecycle{Lifecycle::held};
};

struct ReclaimRecord {
  ReclaimRequest request;
};

Decision reply(const Record& record, bool replayed) {
  const auto retained = record.lifecycle != Lifecycle::released;
  return {Errc::none,
          record.lifecycle,
          replayed,
          record.lifecycle == Lifecycle::held ||
              record.lifecycle == Lifecycle::staging,
          retained,
          record.request.charge,
          {}};
}

Errc validate_raw_sum(std::uint64_t expected,
                      const std::vector<reserve::DeviceCharge>& charges) {
  if (expected == 0 || charges.empty()) return Errc::invalid_request;
  std::uint64_t sum = 0;
  std::set<std::string> devices;
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.bytes == 0 ||
        !devices.insert(charge.device_id).second ||
        add_overflows(sum, charge.bytes)) {
      return Errc::invalid_request;
    }
    sum += charge.bytes;
  }
  return sum == expected ? Errc::none : Errc::invalid_request;
}

std::uint64_t used(const QuotaState& quota, bool logical) {
  const auto committed = logical ? quota.account.committed.logical_bytes
                                 : quota.account.committed.raw_bytes;
  const auto held = logical ? quota.held.logical_bytes : quota.held.raw_bytes;
  return committed + held;
}

Errc check_quota(const QuotaState& quota, Amounts charge) {
  if (add_overflows(quota.account.committed.logical_bytes,
                    quota.held.logical_bytes) ||
      add_overflows(quota.account.committed.raw_bytes,
                    quota.held.raw_bytes)) {
    return Errc::capacity_overflow;
  }
  const auto logical_used = used(quota, true);
  const auto raw_used = used(quota, false);
  if (add_overflows(logical_used, charge.logical_bytes) ||
      add_overflows(raw_used, charge.raw_bytes)) {
    return Errc::capacity_overflow;
  }
  if (quota.account.limits.logical_bytes &&
      (logical_used > *quota.account.limits.logical_bytes ||
       charge.logical_bytes >
           *quota.account.limits.logical_bytes - logical_used)) {
    return Errc::logical_quota;
  }
  if (quota.account.limits.raw_bytes &&
      (raw_used > *quota.account.limits.raw_bytes ||
       charge.raw_bytes > *quota.account.limits.raw_bytes - raw_used)) {
    return Errc::raw_quota;
  }
  return Errc::none;
}

}  // namespace

struct Coordinator::Impl {
  mutable std::mutex mutex;
  std::map<DirectoryId, QuotaState> quotas;
  std::shared_ptr<reserve::Ledger> capacity;
  std::map<OperationId, Record> writes;
  std::map<OperationId, ReclaimRecord> reclaims;
};

Coordinator::Coordinator(std::unique_ptr<Impl> implementation)
    : impl_(std::move(implementation)) {}

Coordinator::~Coordinator() = default;

OpenResult Coordinator::open(std::vector<QuotaAccount> quotas,
                             std::vector<reserve::DeviceConfig> devices) {
  if (quotas.empty()) return {{}, Errc::invalid_configuration};
  auto opened_capacity = reserve::Ledger::open(std::move(devices));
  if (!opened_capacity) return {{}, Errc::invalid_configuration};
  auto implementation = std::make_unique<Impl>();
  implementation->capacity = std::move(opened_capacity.ledger);
  for (auto& quota : quotas) {
    if (!namespace_handles::structurally_valid(quota.directory) ||
        quota.generation == 0 ||
        !implementation->quotas
             .emplace(quota.directory, QuotaState{std::move(quota), {}})
             .second) {
      return {{}, Errc::invalid_configuration};
    }
  }
  return {std::shared_ptr<Coordinator>(
              new Coordinator(std::move(implementation))),
          Errc::none};
}

Decision Coordinator::admit(const WriteRequest& request) {
  std::lock_guard lock(impl_->mutex);
  if (all_zero(request.operation) ||
      !namespace_handles::structurally_valid(request.directory) ||
      request.expected_quota_generation == 0 ||
      validate_raw_sum(request.charge.raw_bytes,
                       request.physical_charges) != Errc::none) {
    return rejected(Errc::invalid_request);
  }
  if (impl_->reclaims.contains(request.operation)) {
    return rejected(Errc::operation_conflict);
  }
  const auto existing = impl_->writes.find(request.operation);
  if (existing != impl_->writes.end()) {
    return existing->second.request == request
               ? reply(existing->second, true)
               : rejected(Errc::operation_conflict);
  }

  const auto found = impl_->quotas.find(request.directory);
  if (found == impl_->quotas.end()) return rejected(Errc::unknown_directory);
  auto& quota = found->second;
  if (request.expected_quota_generation != quota.account.generation) {
    return rejected(Errc::stale_quota);
  }
  const auto quota_error = check_quota(quota, request.charge);
  if (quota_error != Errc::none) return rejected(quota_error);

  auto capacity = impl_->capacity->hold(reserve::ChargeClass::foreground,
                                        request.physical_charges);
  if (!capacity) return rejected(map_reserve_error(capacity.error), capacity);
  quota.held.logical_bytes += request.charge.logical_bytes;
  quota.held.raw_bytes += request.charge.raw_bytes;
  const auto [inserted, unique] = impl_->writes.emplace(
      request.operation, Record{request, Lifecycle::held});
  if (!unique) {
    (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground,
                                        request.physical_charges);
    quota.held.logical_bytes -= request.charge.logical_bytes;
    quota.held.raw_bytes -= request.charge.raw_bytes;
    return rejected(Errc::operation_conflict);
  }
  return reply(inserted->second, false);
}

Decision Coordinator::begin_staging(OperationId operation) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  if (found == impl_->writes.end()) return rejected(Errc::unknown_operation);
  auto& record = found->second;
  if (record.lifecycle == Lifecycle::held) {
    record.lifecycle = Lifecycle::staging;
    return reply(record, false);
  }
  if (record.lifecycle == Lifecycle::staging) return reply(record, true);
  return rejected(Errc::terminal_operation);
}

Decision Coordinator::resolve(OperationId operation, Outcome outcome) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  if (found == impl_->writes.end()) return rejected(Errc::unknown_operation);
  auto& record = found->second;
  if (outcome == Outcome::unknown) return reply(record, false);
  if (record.lifecycle == Lifecycle::committed) {
    return outcome == Outcome::committed
               ? reply(record, true)
               : rejected(Errc::operation_conflict);
  }
  if (record.lifecycle == Lifecycle::released) {
    return outcome == Outcome::definitive_failure
               ? reply(record, true)
               : rejected(Errc::operation_conflict);
  }
  if (outcome == Outcome::committed &&
      record.lifecycle != Lifecycle::staging) {
    return rejected(Errc::terminal_operation);
  }

  auto& quota = impl_->quotas.at(record.request.directory);
  if (outcome == Outcome::committed) {
    auto settled = impl_->capacity->commit_hold(
        reserve::ChargeClass::foreground, record.request.physical_charges);
    if (!settled) return rejected(map_reserve_error(settled.error), settled);
    quota.held.logical_bytes -= record.request.charge.logical_bytes;
    quota.held.raw_bytes -= record.request.charge.raw_bytes;
    quota.account.committed.logical_bytes +=
        record.request.charge.logical_bytes;
    quota.account.committed.raw_bytes += record.request.charge.raw_bytes;
    record.lifecycle = Lifecycle::committed;
  } else {
    auto released = impl_->capacity->release_hold(
        reserve::ChargeClass::foreground, record.request.physical_charges);
    if (!released) {
      return rejected(map_reserve_error(released.error), released);
    }
    quota.held.logical_bytes -= record.request.charge.logical_bytes;
    quota.held.raw_bytes -= record.request.charge.raw_bytes;
    record.lifecycle = Lifecycle::released;
  }
  return reply(record, false);
}

ReclaimDecision Coordinator::reclaim(const ReclaimRequest& request) {
  std::lock_guard lock(impl_->mutex);
  if (all_zero(request.operation) ||
      !namespace_handles::structurally_valid(request.directory) ||
      request.expected_quota_generation == 0 ||
      validate_raw_sum(request.release.raw_bytes,
                       request.physical_charges) != Errc::none) {
    return {Errc::invalid_request, false};
  }
  if (impl_->writes.contains(request.operation)) {
    return {Errc::operation_conflict, false};
  }
  const auto replay = impl_->reclaims.find(request.operation);
  if (replay != impl_->reclaims.end()) {
    return {replay->second.request == request ? Errc::none
                                             : Errc::operation_conflict,
            replay->second.request == request};
  }
  const auto found = impl_->quotas.find(request.directory);
  if (found == impl_->quotas.end()) return {Errc::unknown_directory, false};
  auto& quota = found->second;
  if (request.expected_quota_generation != quota.account.generation) {
    return {Errc::stale_quota, false};
  }
  if (request.release.logical_bytes > quota.account.committed.logical_bytes ||
      request.release.raw_bytes > quota.account.committed.raw_bytes) {
    return {Errc::accounting_underflow, false};
  }
  auto reclaimed =
      impl_->capacity->reclaim_committed(request.physical_charges);
  if (!reclaimed) return {map_reserve_error(reclaimed.error), false};
  quota.account.committed.logical_bytes -= request.release.logical_bytes;
  quota.account.committed.raw_bytes -= request.release.raw_bytes;
  impl_->reclaims.emplace(request.operation, ReclaimRecord{request});
  return {Errc::none, false};
}

Errc Coordinator::replace_quota(QuotaAccount authoritative) {
  std::lock_guard lock(impl_->mutex);
  if (!namespace_handles::structurally_valid(authoritative.directory) ||
      authoritative.generation == 0) {
    return Errc::invalid_request;
  }
  const auto found = impl_->quotas.find(authoritative.directory);
  if (found == impl_->quotas.end()) return Errc::unknown_directory;
  if (authoritative.generation <= found->second.account.generation) {
    return Errc::stale_quota;
  }
  found->second.account = std::move(authoritative);
  return Errc::none;
}

std::optional<QuotaSnapshot> Coordinator::quota(
    DirectoryId directory) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->quotas.find(directory);
  if (found == impl_->quotas.end()) return std::nullopt;
  return QuotaSnapshot{found->second.account, found->second.held};
}

std::optional<Lifecycle> Coordinator::operation(OperationId operation) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  return found == impl_->writes.end()
             ? std::nullopt
             : std::optional{found->second.lifecycle};
}

std::vector<reserve::DeviceSnapshot> Coordinator::devices() const {
  return impl_->capacity->snapshot();
}

reserve::Status Coordinator::hold_urgent_repair(
    const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->hold(reserve::ChargeClass::urgent_repair, charges);
}

reserve::Status Coordinator::commit_urgent_repair(
    const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->commit_hold(reserve::ChargeClass::urgent_repair,
                                      charges);
}

reserve::Status Coordinator::release_urgent_repair(
    const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->release_hold(reserve::ChargeClass::urgent_repair,
                                       charges);
}

int to_errno(Errc error) noexcept {
  switch (error) {
    case Errc::none: return 0;
    case Errc::logical_quota:
    case Errc::raw_quota: return EDQUOT;
    case Errc::no_space:
    case Errc::critical_watermark:
    case Errc::repair_reserve:
    case Errc::cluster_reserve_frozen: return ENOSPC;
    case Errc::stale_quota: return ESTALE;
    case Errc::operation_conflict: return EALREADY;
    case Errc::unknown_operation: return ENOENT;
    case Errc::capacity_overflow: return EOVERFLOW;
    case Errc::terminal_operation: return ECANCELED;
    case Errc::invalid_configuration:
    case Errc::invalid_request:
    case Errc::unknown_directory:
    case Errc::accounting_underflow: return EINVAL;
  }
  return EINVAL;
}

}  // namespace harnessfs::quota::admission
