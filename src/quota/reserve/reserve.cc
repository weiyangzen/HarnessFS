#include <harnessfs/quota/reserve/reserve.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <utility>

namespace harnessfs::quota::reserve {
namespace {

constexpr std::uint64_t kMaximum =
    std::numeric_limits<std::uint64_t>::max();

std::uint64_t percent_floor(std::uint64_t total, std::uint8_t percent) {
  return (total / 100U) * percent +
         ((total % 100U) * percent) / 100U;
}

std::uint64_t percent_ceil(std::uint64_t total, std::uint8_t percent) {
  const auto floor = percent_floor(total, percent);
  return ((total % 100U) * percent) % 100U == 0 ? floor : floor + 1U;
}

Watermark classify(std::uint64_t used, std::uint64_t total) {
  if (used >= total) return Watermark::full;
  if (used >= percent_ceil(total, kCriticalPercent)) {
    return Watermark::critical;
  }
  if (used >= percent_ceil(total, kHighPercent)) return Watermark::high;
  if (used >= percent_ceil(total, kSoftPressurePercent)) {
    return Watermark::soft_pressure;
  }
  if (used >= percent_ceil(total, kRebalancePercent)) {
    return Watermark::rebalance;
  }
  return Watermark::below_rebalance;
}

struct Account {
  DeviceConfig config;
  std::uint64_t foreground_held{};
  std::uint64_t urgent_held{};
};

std::uint64_t held(const Account& account) {
  return account.foreground_held + account.urgent_held;
}

std::uint64_t occupied(const Account& account) {
  return account.config.committed_bytes + held(account);
}

std::uint64_t watermark_ceiling(const Account& account) {
  return percent_floor(account.config.total_bytes, kCriticalPercent);
}

std::uint64_t reserve_ceiling(const Account& account) {
  return account.config.total_bytes -
         account.config.urgent_repair_reserve_bytes;
}

std::uint64_t foreground_ceiling(const Account& account) {
  return std::min(watermark_ceiling(account), reserve_ceiling(account));
}

Status failure(Errc error, std::string id, std::uint64_t requested,
               std::uint64_t available) {
  return {error, std::move(id), requested, available};
}

template <class Accounts>
Status validate_charges(const Accounts& accounts,
                        const std::vector<DeviceCharge>& charges) {
  if (charges.empty()) return failure(Errc::invalid_charge, {}, 0, 0);
  std::set<std::string> seen;
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.bytes == 0) {
      return failure(Errc::invalid_charge, charge.device_id, charge.bytes, 0);
    }
    if (!seen.insert(charge.device_id).second) {
      return failure(Errc::duplicate_device, charge.device_id, charge.bytes,
                     0);
    }
    if (accounts.find(charge.device_id) == accounts.end()) {
      return failure(Errc::unknown_device, charge.device_id, charge.bytes, 0);
    }
  }
  return Status::success();
}

Status check_locked(const std::map<std::string, Account>& accounts,
                    ChargeClass charge_class,
                    const std::vector<DeviceCharge>& charges) {
  auto valid = validate_charges(accounts, charges);
  if (!valid) return valid;

  if (charge_class == ChargeClass::foreground) {
    for (const auto& [id, account] : accounts) {
      const auto used = occupied(account);
      const auto ceiling = reserve_ceiling(account);
      if (used > ceiling) {
        return failure(Errc::cluster_reserve_frozen, id, 0, 0);
      }
    }
  }

  for (const auto& charge : charges) {
    const auto& account = accounts.at(charge.device_id);
    const auto used = occupied(account);
    const auto physical = account.config.total_bytes - used;
    if (charge.bytes > physical) {
      return failure(Errc::no_space, charge.device_id, charge.bytes,
                     physical);
    }
    if (charge_class == ChargeClass::urgent_repair) continue;

    const auto critical = watermark_ceiling(account);
    const auto reserved = reserve_ceiling(account);
    const auto ordinary = std::min(critical, reserved);
    const auto available = used >= ordinary ? 0 : ordinary - used;
    if (charge.bytes <= available) continue;
    if (reserved <= critical) {
      return failure(Errc::repair_reserve, charge.device_id, charge.bytes,
                     available);
    }
    return failure(Errc::critical_watermark, charge.device_id, charge.bytes,
                   available);
  }
  return Status::success();
}

}  // namespace

struct Ledger::Impl {
  mutable std::mutex mutex;
  std::map<std::string, Account> accounts;
};

Ledger::Ledger(std::unique_ptr<Impl> implementation)
    : impl_(std::move(implementation)) {}

Ledger::~Ledger() = default;

OpenResult Ledger::open(std::vector<DeviceConfig> devices) {
  if (devices.empty()) return {{}, Errc::invalid_configuration};
  auto implementation = std::make_unique<Impl>();
  for (auto& device : devices) {
    if (device.device_id.empty() || device.total_bytes == 0 ||
        device.committed_bytes > device.total_bytes ||
        device.urgent_repair_reserve_bytes > device.total_bytes) {
      return {{}, Errc::invalid_configuration};
    }
    auto id = device.device_id;
    if (!implementation->accounts
             .emplace(std::move(id), Account{std::move(device), 0, 0})
             .second) {
      return {{}, Errc::duplicate_device};
    }
  }
  return {std::shared_ptr<Ledger>(
              new Ledger(std::move(implementation))),
          Errc::none};
}

Status Ledger::check(ChargeClass charge_class,
                     const std::vector<DeviceCharge>& charges) const {
  std::lock_guard lock(impl_->mutex);
  return check_locked(impl_->accounts, charge_class, charges);
}

Status Ledger::hold(ChargeClass charge_class,
                    const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  auto checked = check_locked(impl_->accounts, charge_class, charges);
  if (!checked) return checked;
  for (const auto& charge : charges) {
    auto& account = impl_->accounts.at(charge.device_id);
    auto& target = charge_class == ChargeClass::foreground
                       ? account.foreground_held
                       : account.urgent_held;
    if (charge.bytes > kMaximum - target) {
      return failure(Errc::capacity_overflow, charge.device_id, charge.bytes,
                     kMaximum - target);
    }
  }
  for (const auto& charge : charges) {
    auto& account = impl_->accounts.at(charge.device_id);
    auto& target = charge_class == ChargeClass::foreground
                       ? account.foreground_held
                       : account.urgent_held;
    target += charge.bytes;
  }
  return Status::success();
}

Status Ledger::commit_hold(ChargeClass charge_class,
                           const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  auto valid = validate_charges(impl_->accounts, charges);
  if (!valid) return valid;
  for (const auto& charge : charges) {
    const auto& account = impl_->accounts.at(charge.device_id);
    const auto source = charge_class == ChargeClass::foreground
                            ? account.foreground_held
                            : account.urgent_held;
    if (charge.bytes > source) {
      return failure(Errc::accounting_underflow, charge.device_id,
                     charge.bytes, source);
    }
  }
  for (const auto& charge : charges) {
    auto& account = impl_->accounts.at(charge.device_id);
    auto& source = charge_class == ChargeClass::foreground
                       ? account.foreground_held
                       : account.urgent_held;
    source -= charge.bytes;
    account.config.committed_bytes += charge.bytes;
  }
  return Status::success();
}

Status Ledger::release_hold(ChargeClass charge_class,
                            const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  auto valid = validate_charges(impl_->accounts, charges);
  if (!valid) return valid;
  for (const auto& charge : charges) {
    const auto& account = impl_->accounts.at(charge.device_id);
    const auto source = charge_class == ChargeClass::foreground
                            ? account.foreground_held
                            : account.urgent_held;
    if (charge.bytes > source) {
      return failure(Errc::accounting_underflow, charge.device_id,
                     charge.bytes, source);
    }
  }
  for (const auto& charge : charges) {
    auto& account = impl_->accounts.at(charge.device_id);
    auto& source = charge_class == ChargeClass::foreground
                       ? account.foreground_held
                       : account.urgent_held;
    source -= charge.bytes;
  }
  return Status::success();
}

Status Ledger::reclaim_committed(
    const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  auto valid = validate_charges(impl_->accounts, charges);
  if (!valid) return valid;
  for (const auto& charge : charges) {
    const auto& account = impl_->accounts.at(charge.device_id);
    if (charge.bytes > account.config.committed_bytes) {
      return failure(Errc::accounting_underflow, charge.device_id,
                     charge.bytes, account.config.committed_bytes);
    }
  }
  for (const auto& charge : charges) {
    impl_->accounts.at(charge.device_id).config.committed_bytes -=
        charge.bytes;
  }
  return Status::success();
}

std::vector<DeviceSnapshot> Ledger::snapshot() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<DeviceSnapshot> result;
  result.reserve(impl_->accounts.size());
  for (const auto& [_, account] : impl_->accounts) {
    const auto used = occupied(account);
    const auto watermark_limit = watermark_ceiling(account);
    const auto ordinary_limit = foreground_ceiling(account);
    const auto watermark = classify(used, account.config.total_bytes);
    result.push_back(
        {account.config,
         account.foreground_held,
         account.urgent_held,
         used,
         watermark_limit,
         ordinary_limit,
         account.config.total_bytes - used,
         used >= ordinary_limit ? 0 : ordinary_limit - used,
         watermark,
         policy_for(watermark),
         used <= reserve_ceiling(account)});
  }
  return result;
}

bool Ledger::foreground_reserve_invariant() const noexcept {
  try {
    std::lock_guard lock(impl_->mutex);
    return std::all_of(impl_->accounts.begin(), impl_->accounts.end(),
                       [](const auto& entry) {
                         return occupied(entry.second) <=
                                reserve_ceiling(entry.second);
                       });
  } catch (...) {
    return false;
  }
}

}  // namespace harnessfs::quota::reserve
