#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>

#include <harnessfs/platform/cluster/types.hpp>

#include <algorithm>
#include <limits>
#include <utility>

namespace harnessfs::quota::reserve {
namespace {

using platform::ports::PortErrc;
using PortStatus = platform::ports::Status;
template <typename T>
using PortResult = platform::ports::Result<T>;
using platform::ports::QuotaChargeClass;
using platform::ports::QuotaDeviceCharge;
using platform::ports::QuotaDeviceConfig;
using platform::ports::QuotaStatus;
using platform::ports::Uuid;

constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();

bool add_overflows(std::uint64_t a, std::uint64_t b) noexcept { return b > kMaxU64 - a; }
std::uint64_t pct_floor(std::uint64_t total, std::uint8_t pct) noexcept {
  return (total / 100ULL) * pct + ((total % 100ULL) * pct) / 100ULL;
}
std::uint64_t pct_ceil(std::uint64_t total, std::uint8_t pct) noexcept {
  const auto fl = pct_floor(total, pct);
  return ((total % 100ULL) * pct) % 100ULL == 0ULL ? fl : fl + 1ULL;
}
Watermark classify_usage(std::uint64_t used, std::uint64_t total, std::uint8_t critical_pct) noexcept {
  if (used >= total) return Watermark::full;
  if (used >= pct_ceil(total, critical_pct)) return Watermark::critical;
  if (used >= pct_ceil(total, kHighPercent)) return Watermark::high;
  if (used >= pct_ceil(total, kSoftPressurePercent)) return Watermark::soft_pressure;
  if (used >= pct_ceil(total, kRebalancePercent)) return Watermark::rebalance;
  return Watermark::below_rebalance;
}
std::uint64_t committed_total(std::uint64_t live, std::uint64_t retained) noexcept {
  return add_overflows(live, retained) ? kMaxU64 : (live + retained);
}
std::uint64_t held_total(std::uint64_t fg, std::uint64_t urg) noexcept {
  return add_overflows(fg, urg) ? kMaxU64 : (fg + urg);
}
std::uint64_t occupied_total(std::uint64_t live, std::uint64_t retained, std::uint64_t fg, std::uint64_t urg) noexcept {
  const auto c = committed_total(live, retained), h = held_total(fg, urg);
  return add_overflows(c, h) ? kMaxU64 : (c + h);
}

}  // namespace

PortResult<std::shared_ptr<QuotaReserveAdapter>> QuotaReserveAdapter::open(
    std::span<const QuotaDeviceConfig> devices) {
  if (devices.empty())
    return PortResult<std::shared_ptr<QuotaReserveAdapter>>::failure(
        PortErrc::invalid_argument, "device list must not be empty");
  auto adapter = std::make_shared<QuotaReserveAdapter>();
  for (const auto& cfg : devices)
    if (auto st = adapter->register_device(cfg); !st)
      return PortResult<std::shared_ptr<QuotaReserveAdapter>>::failure(st.error());
  return PortResult<std::shared_ptr<QuotaReserveAdapter>>::success(std::move(adapter));
}

PortStatus QuotaReserveAdapter::register_device(
    const QuotaDeviceConfig& config, std::uint64_t initial_live_committed_bytes,
    std::uint64_t initial_version_retained_bytes) {
  if (platform::cluster::is_all_zero(config.device_uuid) || config.total_bytes == 0 ||
      config.urgent_repair_reserve_bytes > config.total_bytes ||
      config.critical_watermark_percent == 0 || config.critical_watermark_percent > kCriticalPercent ||
      add_overflows(initial_live_committed_bytes, initial_version_retained_bytes) ||
      initial_live_committed_bytes + initial_version_retained_bytes > config.total_bytes)
    return PortStatus::failure(PortErrc::invalid_argument, "invalid quota device configuration");
  std::lock_guard lock(mu_);
  if (devices_.contains(config.device_uuid))
    return PortStatus::failure(PortErrc::already_exists, "duplicate quota device uuid");
  devices_.emplace(config.device_uuid,
                   DeviceAccount{config, initial_live_committed_bytes, initial_version_retained_bytes, 0, 0});
  return PortStatus::success();
}

void QuotaReserveAdapter::set_auto_version_shed_callback(AutoVersionShedCallback cb) {
  std::lock_guard lock(mu_);
  shed_cb_ = std::move(cb);
}

std::uint64_t QuotaReserveAdapter::deficit_for_foreground_locked(
    const DeviceAccount& dev, std::uint64_t requested_bytes) const noexcept {
  const auto used = occupied_total(dev.live_committed_bytes, dev.version_retained_bytes,
                                   dev.foreground_held_bytes, dev.urgent_held_bytes);
  const auto fg_ceil = std::min(pct_floor(dev.config.total_bytes, dev.config.critical_watermark_percent),
                                dev.config.total_bytes - dev.config.urgent_repair_reserve_bytes);
  const auto avail = used >= fg_ceil ? 0ULL : (fg_ceil - used);
  if (requested_bytes <= avail) return 0ULL;
  const auto used_over = used > fg_ceil ? (used - fg_ceil) : 0ULL;
  return add_overflows(used_over, requested_bytes - avail) ? kMaxU64 : (used_over + (requested_bytes - avail));
}

PortStatus QuotaReserveAdapter::check_locked(
    const DeviceAccount& dev, const QuotaDeviceCharge& charge) const {
  if (charge.bytes == 0 || (charge.charge_class != QuotaChargeClass::foreground &&
                            charge.charge_class != QuotaChargeClass::urgent_repair))
    return PortStatus::failure(PortErrc::invalid_argument, "charge bytes and class must be valid");
  if (charge.charge_class == QuotaChargeClass::foreground) {
    for (const auto& [_, acct] : devices_) {
      const auto occ = occupied_total(acct.live_committed_bytes, acct.version_retained_bytes,
                                      acct.foreground_held_bytes, acct.urgent_held_bytes);
      if (occ > acct.config.total_bytes - acct.config.urgent_repair_reserve_bytes)
        return PortStatus::failure(PortErrc::repair_reserve_protected,
                                   "cluster foreground frozen while repair reserve is occupied");
    }
  }
  const auto used = occupied_total(dev.live_committed_bytes, dev.version_retained_bytes,
                                   dev.foreground_held_bytes, dev.urgent_held_bytes);
  const auto phys_free = used >= dev.config.total_bytes ? 0ULL : (dev.config.total_bytes - used);
  if (charge.bytes > phys_free)
    return PortStatus::failure(PortErrc::no_space, "device physical capacity exhausted");
  if (charge.charge_class == QuotaChargeClass::urgent_repair) return PortStatus::success();

  const auto wm_ceil = pct_floor(dev.config.total_bytes, dev.config.critical_watermark_percent);
  const auto res_ceil = dev.config.total_bytes - dev.config.urgent_repair_reserve_bytes;
  const auto fg_ceil = std::min(wm_ceil, res_ceil);
  const auto avail = used >= fg_ceil ? 0ULL : (fg_ceil - used);
  if (charge.bytes <= avail) return PortStatus::success();
  if (res_ceil <= wm_ceil)
    return PortStatus::failure(PortErrc::repair_reserve_protected, "foreground write blocked by urgent repair reserve");
  return PortStatus::failure(PortErrc::no_space, "foreground write blocked at 90% critical watermark");
}

PortStatus QuotaReserveAdapter::check_reserve(const QuotaDeviceCharge& charge) const {
  std::lock_guard lock(mu_);
  const auto it = devices_.find(charge.device_uuid);
  return it == devices_.end() ? PortStatus::failure(PortErrc::not_found, "unknown quota device")
                              : check_locked(it->second, charge);
}

PortResult<std::uint64_t> QuotaReserveAdapter::hold_reserve(const QuotaDeviceCharge& charge) {
  AutoVersionShedCallback cb;
  std::uint64_t deficit = 0, prev_retained = 0;
  {
    std::lock_guard lock(mu_);
    const auto it = devices_.find(charge.device_uuid);
    if (it == devices_.end())
      return PortResult<std::uint64_t>::failure(PortErrc::not_found, "unknown quota device");
    auto st = check_locked(it->second, charge);
    if (!st && charge.charge_class == QuotaChargeClass::foreground &&
        shed_cb_ && it->second.version_retained_bytes > 0) {
      cb = shed_cb_;
      deficit = deficit_for_foreground_locked(it->second, charge.bytes);
      prev_retained = it->second.version_retained_bytes;
    } else if (!st) {
      return PortResult<std::uint64_t>::failure(st.error());
    }
  }
  if (cb && deficit > 0) {
    const std::uint64_t freed = cb(charge.device_uuid, deficit);
    std::lock_guard lock(mu_);
    const auto it = devices_.find(charge.device_uuid);
    if (it != devices_.end() && freed > 0) {
      const std::uint64_t already = prev_retained >= it->second.version_retained_bytes
                                        ? (prev_retained - it->second.version_retained_bytes) : 0ULL;
      if (freed > already)
        it->second.version_retained_bytes -= std::min(it->second.version_retained_bytes, freed - already);
    }
  }
  std::lock_guard lock(mu_);
  const auto it = devices_.find(charge.device_uuid);
  if (it == devices_.end()) return PortResult<std::uint64_t>::failure(PortErrc::not_found, "unknown quota device");
  if (auto st = check_locked(it->second, charge); !st) return PortResult<std::uint64_t>::failure(st.error());
  if (next_hold_id_ == kMaxU64) return PortResult<std::uint64_t>::failure(PortErrc::overloaded, "hold id space exhausted");
  auto& target = charge.charge_class == QuotaChargeClass::foreground ? it->second.foreground_held_bytes : it->second.urgent_held_bytes;
  if (add_overflows(target, charge.bytes))
    return PortResult<std::uint64_t>::failure(PortErrc::invalid_argument, "held bytes overflow");
  target += charge.bytes;
  const std::uint64_t id = next_hold_id_++;
  holds_.emplace(id, ActiveHold{charge.device_uuid, charge.bytes, charge.charge_class});
  return PortResult<std::uint64_t>::success(id);
}

PortStatus QuotaReserveAdapter::commit_hold(std::uint64_t hold_id) {
  std::lock_guard lock(mu_);
  const auto hit = holds_.find(hold_id);
  if (hit == holds_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota hold id");
  const auto dit = devices_.find(hit->second.device_uuid);
  if (dit == devices_.end()) return PortStatus::failure(PortErrc::internal_error, "missing device for hold");
  auto& held_slot = hit->second.charge_class == QuotaChargeClass::foreground
                        ? dit->second.foreground_held_bytes : dit->second.urgent_held_bytes;
  if (hit->second.bytes > held_slot || add_overflows(dit->second.live_committed_bytes, hit->second.bytes))
    return PortStatus::failure(PortErrc::internal_error, "hold commit underflow");
  held_slot -= hit->second.bytes;
  dit->second.live_committed_bytes += hit->second.bytes;
  holds_.erase(hit);
  return PortStatus::success();
}

PortStatus QuotaReserveAdapter::release_hold(std::uint64_t hold_id) {
  std::lock_guard lock(mu_);
  const auto hit = holds_.find(hold_id);
  if (hit == holds_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota hold id");
  const auto dit = devices_.find(hit->second.device_uuid);
  if (dit == devices_.end()) return PortStatus::failure(PortErrc::internal_error, "missing device for hold");
  auto& held_slot = hit->second.charge_class == QuotaChargeClass::foreground
                        ? dit->second.foreground_held_bytes : dit->second.urgent_held_bytes;
  if (hit->second.bytes > held_slot) return PortStatus::failure(PortErrc::internal_error, "hold release underflow");
  held_slot -= hit->second.bytes;
  holds_.erase(hit);
  return PortStatus::success();
}

PortStatus QuotaReserveAdapter::reclaim_committed(const QuotaDeviceCharge& charge) {
  if (charge.bytes == 0) return PortStatus::failure(PortErrc::invalid_argument, "reclaim bytes must be positive");
  std::lock_guard lock(mu_);
  const auto it = devices_.find(charge.device_uuid);
  if (it == devices_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota device");
  if (charge.bytes > committed_total(it->second.live_committed_bytes, it->second.version_retained_bytes))
    return PortStatus::failure(PortErrc::invalid_argument, "reclaim exceeds committed bytes");
  if (charge.bytes <= it->second.live_committed_bytes) {
    it->second.live_committed_bytes -= charge.bytes;
  } else {
    const auto spill = charge.bytes - it->second.live_committed_bytes;
    it->second.live_committed_bytes = 0;
    it->second.version_retained_bytes -= spill;
  }
  return PortStatus::success();
}

PortStatus QuotaReserveAdapter::retain_version_bytes(
    const Uuid& device_uuid, std::uint64_t bytes, bool allow_auto_shed) {
  if (bytes == 0) return PortStatus::success();
  QuotaDeviceCharge charge{device_uuid, bytes, QuotaChargeClass::foreground, 0};
  if (allow_auto_shed) {
    auto hr = hold_reserve(charge);
    if (!hr) return PortStatus::failure(hr.error());
    std::lock_guard lock(mu_);
    const auto hit = holds_.find(hr.value());
    auto& dev = devices_.at(device_uuid);
    dev.foreground_held_bytes -= bytes;
    dev.version_retained_bytes += bytes;
    if (hit != holds_.end()) holds_.erase(hit);
    return PortStatus::success();
  }
  std::lock_guard lock(mu_);
  const auto it = devices_.find(device_uuid);
  if (it == devices_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota device");
  if (auto st = check_locked(it->second, charge); !st) return st;
  it->second.version_retained_bytes += bytes;
  return PortStatus::success();
}

PortStatus QuotaReserveAdapter::convert_live_to_version_retained(const Uuid& device_uuid, std::uint64_t bytes) {
  if (bytes == 0) return PortStatus::success();
  std::lock_guard lock(mu_);
  const auto it = devices_.find(device_uuid);
  if (it == devices_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota device");
  if (bytes > it->second.live_committed_bytes || add_overflows(it->second.version_retained_bytes, bytes))
    return PortStatus::failure(PortErrc::invalid_argument, "live->retained conversion exceeds live bytes");
  it->second.live_committed_bytes -= bytes;
  it->second.version_retained_bytes += bytes;
  return PortStatus::success();
}

PortStatus QuotaReserveAdapter::reclaim_version_retained(const Uuid& device_uuid, std::uint64_t bytes) {
  if (bytes == 0) return PortStatus::success();
  std::lock_guard lock(mu_);
  const auto it = devices_.find(device_uuid);
  if (it == devices_.end()) return PortStatus::failure(PortErrc::not_found, "unknown quota device");
  if (bytes > it->second.version_retained_bytes)
    return PortStatus::failure(PortErrc::invalid_argument, "reclaim exceeds version_retained_raw_bytes");
  it->second.version_retained_bytes -= bytes;
  return PortStatus::success();
}

PortResult<QuotaStatus> QuotaReserveAdapter::device_status(const Uuid& device_uuid) const {
  std::lock_guard lock(mu_);
  const auto it = devices_.find(device_uuid);
  if (it == devices_.end()) return PortResult<QuotaStatus>::failure(PortErrc::not_found, "unknown quota device");
  const auto& d = it->second;
  const auto committed = committed_total(d.live_committed_bytes, d.version_retained_bytes);
  const auto held = held_total(d.foreground_held_bytes, d.urgent_held_bytes);
  const auto used = occupied_total(d.live_committed_bytes, d.version_retained_bytes, d.foreground_held_bytes, d.urgent_held_bytes);
  const auto wm = classify_usage(used, d.config.total_bytes, d.config.critical_watermark_percent);
  const bool crit = static_cast<std::uint8_t>(wm) >= static_cast<std::uint8_t>(Watermark::critical);
  return PortResult<QuotaStatus>::success(
      QuotaStatus{d.config.total_bytes, committed, held, d.config.urgent_repair_reserve_bytes, crit});
}

PortResult<DeviceUsageDetail> QuotaReserveAdapter::device_detail(const Uuid& device_uuid) const {
  std::lock_guard lock(mu_);
  const auto it = devices_.find(device_uuid);
  if (it == devices_.end()) return PortResult<DeviceUsageDetail>::failure(PortErrc::not_found, "unknown quota device");
  const auto& d = it->second;
  const auto used = occupied_total(d.live_committed_bytes, d.version_retained_bytes, d.foreground_held_bytes, d.urgent_held_bytes);
  const auto wm_ceil = pct_floor(d.config.total_bytes, d.config.critical_watermark_percent);
  const auto res_ceil = d.config.total_bytes - d.config.urgent_repair_reserve_bytes;
  const auto wm = classify_usage(used, d.config.total_bytes, d.config.critical_watermark_percent);
  return PortResult<DeviceUsageDetail>::success(DeviceUsageDetail{
      d.config, d.live_committed_bytes, d.version_retained_bytes, d.foreground_held_bytes,
      d.urgent_held_bytes, used, std::min(wm_ceil, res_ceil), wm, used <= res_ceil});
}

bool QuotaReserveAdapter::foreground_reserve_invariant() const noexcept {
  try {
    std::lock_guard lock(mu_);
    for (const auto& [_, d] : devices_)
      if (occupied_total(d.live_committed_bytes, d.version_retained_bytes, d.foreground_held_bytes, d.urgent_held_bytes) >
          d.config.total_bytes - d.config.urgent_repair_reserve_bytes) return false;
    return true;
  } catch (...) {
    return false;
  }
}

}  // namespace harnessfs::quota::reserve
