#pragma once

#include <harnessfs/placement/planner.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace harnessfs::topology::device {

// Usable bytes are the post-format bytes made available to HarnessFS. Device
// eligibility is deliberately separate: taking a device out of placement must
// not make its capacity disappear from operator diagnostics.
struct Device {
  std::string id;
  std::uint64_t usable_bytes{};
  bool eligible{true};

  friend bool operator==(const Device&, const Device&) = default;
};

// A host is the coding failure domain. Its devices only add capacity and never
// create additional failure domains for one placement-group row.
struct Host {
  std::string id;
  std::vector<Device> devices;

  friend bool operator==(const Host&, const Host&) = default;
};

struct CompileRequest {
  placement::Policy policy{placement::Policy::raid6};
  std::vector<Host> hosts;

  friend bool operator==(const CompileRequest&, const CompileRequest&) =
      default;
};

struct CapacityAccount {
  std::uint64_t usable_bytes{};
  std::uint64_t consumed_bytes{};
  std::uint64_t stranded_bytes{};

  friend bool operator==(const CapacityAccount&, const CapacityAccount&) =
      default;
};

struct DeviceAccount {
  std::string host_id;
  std::string device_id;
  bool eligible{};
  CapacityAccount capacity;

  friend bool operator==(const DeviceAccount&, const DeviceAccount&) =
      default;
};

struct HostAccount {
  std::string host_id;
  CapacityAccount capacity;

  friend bool operator==(const HostAccount&, const HostAccount&) = default;
};

struct Authority {
  bool calculation_only{true};
  bool community_topology_certified{};
  bool pg_certificate_valid{};

  friend bool operator==(const Authority&, const Authority&) = default;
};

// The report is also the device-accounting certificate. The embedded planner
// table is retained so a consumer can verify every PG row, rather than trusting
// aggregate counters that happen to add up.
struct Report {
  std::uint32_t schema_version{1};
  CompileRequest request;
  placement::PlacementTable placement_certificate;
  CapacityAccount capacity;
  std::uint64_t planner_stranded_bytes{};
  std::uint64_t ineligible_stranded_bytes{};
  std::vector<HostAccount> hosts;
  std::vector<DeviceAccount> devices;
  Authority authority;

  friend bool operator==(const Report&, const Report&) = default;
};

enum class TopologyErrc : std::uint8_t {
  none = 0,
  too_few_hosts,
  empty_host_id,
  empty_device_id,
  duplicate_host_id,
  duplicate_device_id,
  host_without_devices,
  host_without_eligible_device,
  zero_usable_capacity,
  capacity_overflow,
  planner_rejected,
  invalid_pg_certificate,
  pg_certificate_mismatch,
  accounting_invariant,
};

struct CompileResult {
  Report report;
  TopologyErrc error{TopologyErrc::none};
  placement::PlanErrc planner_error{placement::PlanErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == TopologyErrc::none;
  }
};

[[nodiscard]] const char* to_string(TopologyErrc error) noexcept;

// Compiles an exact placement certificate from all eligible devices and then
// audits it into per-device and per-host accounting.
[[nodiscard]] CompileResult compile(const CompileRequest& request);

// Audits an externally supplied planner/PG certificate. The certificate must
// be the canonical table for this exact inventory and eligibility set; a valid
// table for a different topology is rejected.
[[nodiscard]] CompileResult audit(
    const CompileRequest& request,
    const placement::PlacementTable& placement_certificate);

// Recomputes the canonical report, including the full placement certificate.
[[nodiscard]] bool validate(const Report& report) noexcept;

// Canonical JSON. Host/device input order cannot change the output bytes.
[[nodiscard]] std::string to_json(const Report& report);

}  // namespace harnessfs::topology::device
