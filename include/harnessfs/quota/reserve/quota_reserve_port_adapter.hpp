#pragma once

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/quota/reserve/reserve.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <unordered_map>
#include <vector>

namespace harnessfs::quota::reserve {

using AutoVersionShedCallback = std::function<std::uint64_t(
    const platform::ports::Uuid& device_uuid, std::uint64_t bytes_needed)>;

struct DeviceUsageDetail {
  platform::ports::QuotaDeviceConfig config{};
  std::uint64_t live_committed_bytes{}, version_retained_raw_bytes{};
  std::uint64_t foreground_held_bytes{}, urgent_repair_held_bytes{};
  std::uint64_t total_used_bytes{}, foreground_ceiling_bytes{};
  Watermark watermark{Watermark::below_rebalance};
  bool repair_reserve_intact{true};
  friend bool operator==(const DeviceUsageDetail&, const DeviceUsageDetail&) = default;
};

// Concrete PLT-011 MetricsAndBudgetPort::QuotaReserve (QuotaReservePort) adapter.
class QuotaReserveAdapter final : public platform::ports::QuotaReservePort {
 public:
  QuotaReserveAdapter() = default;
  ~QuotaReserveAdapter() override = default;
  QuotaReserveAdapter(const QuotaReserveAdapter&) = delete;
  QuotaReserveAdapter& operator=(const QuotaReserveAdapter&) = delete;

  [[nodiscard]] static platform::ports::Result<std::shared_ptr<QuotaReserveAdapter>>
  open(std::span<const platform::ports::QuotaDeviceConfig> devices);

  [[nodiscard]] platform::ports::Status register_device(
      const platform::ports::QuotaDeviceConfig& config,
      std::uint64_t initial_live_committed_bytes = 0,
      std::uint64_t initial_version_retained_bytes = 0);

  void set_auto_version_shed_callback(AutoVersionShedCallback cb);

  [[nodiscard]] platform::ports::Status retain_version_bytes(
      const platform::ports::Uuid& device_uuid, std::uint64_t bytes, bool allow_auto_shed = true);
  [[nodiscard]] platform::ports::Status convert_live_to_version_retained(
      const platform::ports::Uuid& device_uuid, std::uint64_t bytes);
  [[nodiscard]] platform::ports::Status reclaim_version_retained(
      const platform::ports::Uuid& device_uuid, std::uint64_t bytes);
  [[nodiscard]] platform::ports::Result<DeviceUsageDetail> device_detail(
      const platform::ports::Uuid& device_uuid) const;
  [[nodiscard]] bool foreground_reserve_invariant() const noexcept;

  [[nodiscard]] platform::ports::Status check_reserve(const platform::ports::QuotaDeviceCharge& charge) const override;
  [[nodiscard]] platform::ports::Result<std::uint64_t> hold_reserve(const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Status commit_hold(std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status release_hold(std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status reclaim_committed(const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Result<platform::ports::QuotaStatus> device_status(const platform::ports::Uuid& device_uuid) const override;

 private:
  struct DeviceAccount {
    platform::ports::QuotaDeviceConfig config{};
    std::uint64_t live_committed_bytes{0}, version_retained_bytes{0};
    std::uint64_t foreground_held_bytes{0}, urgent_held_bytes{0};
  };
  struct ActiveHold {
    platform::ports::Uuid device_uuid{};
    std::uint64_t bytes{0};
    platform::ports::QuotaChargeClass charge_class{platform::ports::QuotaChargeClass::foreground};
  };

  [[nodiscard]] platform::ports::Status check_locked(
      const DeviceAccount& dev, const platform::ports::QuotaDeviceCharge& charge) const;
  [[nodiscard]] std::uint64_t deficit_for_foreground_locked(
      const DeviceAccount& dev, std::uint64_t requested_bytes) const noexcept;

  mutable std::mutex mu_;
  std::map<platform::ports::Uuid, DeviceAccount> devices_;
  std::unordered_map<std::uint64_t, ActiveHold> holds_;
  std::uint64_t next_hold_id_{1};
  AutoVersionShedCallback shed_cb_{};
};

}  // namespace harnessfs::quota::reserve
