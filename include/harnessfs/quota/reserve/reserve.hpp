#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::quota::reserve {

inline constexpr std::uint8_t kRebalancePercent = 70;
inline constexpr std::uint8_t kSoftPressurePercent = 80;
inline constexpr std::uint8_t kHighPercent = 85;
inline constexpr std::uint8_t kCriticalPercent = 90;

enum class Watermark : std::uint8_t {
  below_rebalance = 0,
  rebalance,
  soft_pressure,
  high,
  critical,
  full,
};

[[nodiscard]] constexpr std::string_view to_string(
    Watermark watermark) noexcept {
  switch (watermark) {
    case Watermark::below_rebalance: return "below-rebalance";
    case Watermark::rebalance: return "rebalance";
    case Watermark::soft_pressure: return "soft-pressure";
    case Watermark::high: return "high";
    case Watermark::critical: return "critical";
    case Watermark::full: return "full";
  }
  return "unknown";
}

struct WatermarkPolicy {
  bool rebalance_required{};
  bool prefer_emptier_devices{};
  bool throttle_background{};
  bool allow_wide_allocation{true};
  bool allow_ordinary_write{true};

  friend constexpr bool operator==(const WatermarkPolicy&,
                                   const WatermarkPolicy&) = default;
};

[[nodiscard]] constexpr WatermarkPolicy policy_for(
    Watermark watermark) noexcept {
  const auto level = static_cast<std::uint8_t>(watermark);
  return {level >= static_cast<std::uint8_t>(Watermark::rebalance),
          level >= static_cast<std::uint8_t>(Watermark::soft_pressure),
          level >= static_cast<std::uint8_t>(Watermark::high),
          level < static_cast<std::uint8_t>(Watermark::high),
          level < static_cast<std::uint8_t>(Watermark::critical)};
}

enum class ChargeClass : std::uint8_t {
  foreground = 0,
  urgent_repair,
};

struct DeviceConfig {
  std::string device_id;
  std::uint64_t total_bytes{};
  std::uint64_t committed_bytes{};
  // Frozen, topology-derived bytes. This is not a tunable percentage and is
  // excluded from foreground headroom for the lifetime of a ledger.
  std::uint64_t urgent_repair_reserve_bytes{};

  friend bool operator==(const DeviceConfig&, const DeviceConfig&) = default;
};

struct DeviceCharge {
  std::string device_id;
  std::uint64_t bytes{};

  friend bool operator==(const DeviceCharge&, const DeviceCharge&) = default;
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_configuration,
  invalid_charge,
  duplicate_device,
  unknown_device,
  capacity_overflow,
  no_space,
  critical_watermark,
  repair_reserve,
  cluster_reserve_frozen,
  accounting_underflow,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_configuration: return "invalid-configuration";
    case Errc::invalid_charge: return "invalid-charge";
    case Errc::duplicate_device: return "duplicate-device";
    case Errc::unknown_device: return "unknown-device";
    case Errc::capacity_overflow: return "capacity-overflow";
    case Errc::no_space: return "no-space";
    case Errc::critical_watermark: return "critical-watermark";
    case Errc::repair_reserve: return "repair-reserve";
    case Errc::cluster_reserve_frozen: return "cluster-reserve-frozen";
    case Errc::accounting_underflow: return "accounting-underflow";
  }
  return "unknown";
}

struct Status {
  Errc error{Errc::none};
  std::string device_id;
  std::uint64_t requested_bytes{};
  std::uint64_t available_bytes{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none;
  }
  [[nodiscard]] static Status success() { return {}; }
};

struct DeviceSnapshot {
  DeviceConfig config;
  std::uint64_t foreground_held_bytes{};
  std::uint64_t urgent_repair_held_bytes{};
  std::uint64_t occupied_bytes{};
  std::uint64_t watermark_ceiling_bytes{};
  std::uint64_t foreground_ceiling_bytes{};
  std::uint64_t physical_headroom_bytes{};
  std::uint64_t foreground_headroom_bytes{};
  Watermark watermark{Watermark::below_rebalance};
  WatermarkPolicy policy;
  bool reserve_invariant_preserved{};

  friend bool operator==(const DeviceSnapshot&, const DeviceSnapshot&) =
      default;
};

struct OpenResult {
  std::shared_ptr<class Ledger> ledger;
  Errc error{Errc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

// Ledger is the exact physical-capacity oracle used before staging. Holds are
// visible to later admission checks, so concurrent writes cannot overbook the
// same byte. Foreground checks use min(critical watermark, total-reserve),
// while urgent repair checks physical free space and may cross both boundaries.
class Ledger final {
 public:
  [[nodiscard]] static OpenResult open(std::vector<DeviceConfig> devices);
  ~Ledger();

  Ledger(const Ledger&) = delete;
  Ledger& operator=(const Ledger&) = delete;

  [[nodiscard]] Status check(ChargeClass charge_class,
                             const std::vector<DeviceCharge>& charges) const;
  [[nodiscard]] Status hold(ChargeClass charge_class,
                            const std::vector<DeviceCharge>& charges);
  [[nodiscard]] Status commit_hold(
      ChargeClass charge_class, const std::vector<DeviceCharge>& charges);
  [[nodiscard]] Status release_hold(
      ChargeClass charge_class, const std::vector<DeviceCharge>& charges);
  [[nodiscard]] Status reclaim_committed(
      const std::vector<DeviceCharge>& charges);

  [[nodiscard]] std::vector<DeviceSnapshot> snapshot() const;
  [[nodiscard]] bool foreground_reserve_invariant() const noexcept;

 private:
  struct Impl;
  explicit Ledger(std::unique_ptr<Impl> implementation);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::quota::reserve
