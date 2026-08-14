#include <harnessfs/quota/admission/admission.hpp>

namespace harnessfs::quota::admission {

QuotaAccount from_namespace_quota(
    const namespace_quota::QuotaStatus& status,
    std::uint64_t quota_generation) {
  return {status.directory,
          quota_generation,
          {status.usage.logical_bytes, status.usage.raw_bytes},
          {status.limits.logical_bytes, status.limits.raw_bytes}};
}

OpenResult Coordinator::open(
    DirectoryId directory,
    const client::statfs::CapacitySnapshot& capacity) {
  std::vector<reserve::DeviceConfig> devices;
  devices.reserve(capacity.topology.devices.size());
  for (const auto& device : capacity.topology.devices) {
    // V1 admission has one frozen critical boundary. A capacity producer that
    // advertises a different boundary cannot silently weaken that contract.
    if (device.eligible &&
        device.critical_watermark_percent == reserve::kCriticalPercent) {
      devices.push_back({device.device_id, device.total_bytes,
                         device.used_bytes, device.repair_reserved_bytes});
    } else if (device.eligible) {
      return {{}, Errc::invalid_configuration};
    }
  }
  QuotaAccount quota{directory,
                     capacity.quota.generation,
                     {capacity.quota.logical_used_bytes,
                      capacity.quota.raw_used_bytes},
                     {capacity.quota.logical_limit_bytes,
                      capacity.quota.raw_limit_bytes}};
  return open({std::move(quota)}, std::move(devices));
}

}  // namespace harnessfs::quota::admission
