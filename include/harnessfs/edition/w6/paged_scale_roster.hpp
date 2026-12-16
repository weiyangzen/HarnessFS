#pragma once

#include <harnessfs/edition/w6/extension_v22.h>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::edition::w6 {

using Byte = platform::ports::Byte;
using Bytes = platform::ports::Bytes;
using Uuid = platform::ports::Uuid;
using CellUuid = platform::ports::CellUuid;
using Digest256 = platform::ports::Digest256;
using PortErrc = platform::ports::PortErrc;
using Status = platform::ports::Status;
template <class T>
using Result = platform::ports::Result<T>;
using RosterLookupTelemetry = platform::ports::w6::RosterLookupTelemetry;

inline constexpr std::size_t kRosterPageMaxBytes = platform::ports::w6::kMaxRosterPageBytes;   // 64 KiB
inline constexpr std::size_t kRosterPageMaxFanout = platform::ports::w6::kMaxRosterPageFanout; // 256

// Portable 128-bit unsigned integer accumulator under strict ISO C++20 -Wpedantic.
struct CheckedU128 {
  std::uint64_t lo{};
  std::uint64_t hi{};

  [[nodiscard]] static constexpr CheckedU128 from_u64(std::uint64_t v) noexcept { return {v, 0}; }
  [[nodiscard]] static constexpr CheckedU128 mul64(std::uint64_t a, std::uint64_t b) noexcept {
    const std::uint64_t a_lo = a & 0xFFFFFFFFULL, a_hi = a >> 32U;
    const std::uint64_t b_lo = b & 0xFFFFFFFFULL, b_hi = b >> 32U;
    const std::uint64_t p0 = a_lo * b_lo, p1 = a_lo * b_hi, p2 = a_hi * b_lo, p3 = a_hi * b_hi;
    const std::uint64_t mid = (p0 >> 32U) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    return {(p0 & 0xFFFFFFFFULL) | (mid << 32U), p3 + (p1 >> 32U) + (p2 >> 32U) + (mid >> 32U)};
  }
  [[nodiscard]] static Result<CheckedU128> add(CheckedU128 a, CheckedU128 b) noexcept;
  [[nodiscard]] constexpr bool fits_u64() const noexcept { return hi == 0; }
  [[nodiscard]] Result<std::uint64_t> to_u64() const noexcept;
  friend constexpr bool operator==(const CheckedU128&, const CheckedU128&) = default;
};

[[nodiscard]] Result<std::uint64_t> checked_add_u64(std::uint64_t a, std::uint64_t b) noexcept;
[[nodiscard]] Result<std::uint64_t> checked_sub_u64(std::uint64_t a, std::uint64_t b) noexcept;
[[nodiscard]] Result<std::uint64_t> checked_mul_u64(std::uint64_t a, std::uint64_t b) noexcept;
[[nodiscard]] Result<std::uint64_t> checked_aggregate_sum_u64(std::span<const std::uint64_t> terms) noexcept;
[[nodiscard]] Result<std::uint64_t> checked_federated_scale_u64(std::uint64_t federated_cells_m,
                                                                std::uint64_t nodes_per_cell) noexcept;

struct ScopedCellScaleSummaryV22 {
  CellUuid cell_uuid{};
  std::uint64_t roster_epoch{}, storage_nodes{}, scoped_devices{}, scoped_objects{};
  Digest256 cell_membership_root{};
  friend bool operator==(const ScopedCellScaleSummaryV22&, const ScopedCellScaleSummaryV22&) = default;
};

struct AggregateClusterScaleV22 {
  std::uint64_t federated_cells{}, total_storage_nodes{}, total_devices{}, total_objects{};
  CheckedU128 total_objects_u128{};
  Digest256 federation_directory_root{};
  friend bool operator==(const AggregateClusterScaleV22&, const AggregateClusterScaleV22&) = default;
};

[[nodiscard]] Result<AggregateClusterScaleV22> compute_aggregate_cluster_scale(
    const Uuid& cluster_uuid, std::uint64_t directory_epoch, std::span<const ScopedCellScaleSummaryV22> cells);

enum class RosterPageKind : std::uint8_t {
  federation_root = 1, cell_directory = 2, cell_roster_root = 3,
  domain_page = 4, node_page = 5, device_page = 6,
};

struct RosterDeviceEntryV22 {
  std::uint64_t cell_scoped_device_id{}, cell_scoped_node_id{};
  Uuid device_uuid{}, device_incarnation{};
  std::uint64_t key_epoch{};
  Digest256 domain_path_digest{};
  std::uint64_t scoped_object_count{}, capacity_bytes{}, free_bytes{};
  bool fenced{false};
  friend bool operator==(const RosterDeviceEntryV22&, const RosterDeviceEntryV22&) = default;
};

struct AuthenticatedRosterDeltaV22 {
  CellUuid cell_uuid{};
  std::uint64_t old_roster_epoch{}, new_roster_epoch{};
  std::uint64_t old_storage_nodes{}, new_storage_nodes{};
  std::uint64_t old_scoped_devices{}, new_scoped_devices{};
  std::uint64_t old_scoped_objects{}, new_scoped_objects{};
  Digest256 old_membership_root{}, new_membership_root{};
  friend bool operator==(const AuthenticatedRosterDeltaV22&, const AuthenticatedRosterDeltaV22&) = default;
};

class PagedScaleRosterV22 final {
 public:
  struct Config {
    Uuid cluster_uuid{};
    CellUuid cell_uuid{};
    std::uint64_t federated_cell_count{1}, roster_epoch{1};
    std::uint64_t baseline_storage_nodes{0}, baseline_scoped_devices{0}, baseline_scoped_objects{0};
  };

  [[nodiscard]] static Result<PagedScaleRosterV22> create(
      const Config& config, std::span<const RosterDeviceEntryV22> explicit_devices = {});

  [[nodiscard]] const Uuid& cluster_uuid() const noexcept { return cluster_uuid_; }
  [[nodiscard]] const CellUuid& cell_uuid() const noexcept { return cell_uuid_; }
  [[nodiscard]] std::uint64_t federated_cell_count() const noexcept { return federated_cell_count_; }
  [[nodiscard]] std::uint64_t roster_epoch() const noexcept { return roster_epoch_; }
  [[nodiscard]] std::uint64_t storage_nodes() const noexcept { return storage_nodes_; }
  [[nodiscard]] std::uint64_t scoped_devices() const noexcept { return scoped_devices_; }
  [[nodiscard]] std::uint64_t scoped_objects() const noexcept { return scoped_objects_; }
  [[nodiscard]] const Digest256& membership_root() const noexcept { return membership_root_; }
  [[nodiscard]] std::size_t stored_page_count() const noexcept { return pages_by_digest_.size(); }
  [[nodiscard]] std::size_t max_serialized_page_bytes() const noexcept { return max_page_bytes_; }

  [[nodiscard]] Result<std::pair<RosterDeviceEntryV22, RosterLookupTelemetry>> lookup_device(
      std::uint64_t cell_scoped_device_id, bool allow_warm_digest_cache) const;
  [[nodiscard]] Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>> apply_one_for_one_replacement(
      std::uint64_t replaced_device_id, const RosterDeviceEntryV22& replacement_device,
      std::uint64_t next_roster_epoch) const;
  [[nodiscard]] Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>> apply_device_addition(
      const RosterDeviceEntryV22& added_device, std::uint64_t added_storage_nodes,
      std::uint64_t next_roster_epoch) const;
  [[nodiscard]] Result<std::pair<PagedScaleRosterV22, AuthenticatedRosterDeltaV22>> apply_device_removal(
      std::uint64_t removed_device_id, std::uint64_t removed_storage_nodes,
      std::uint64_t next_roster_epoch) const;
  [[nodiscard]] ScopedCellScaleSummaryV22 cell_summary() const noexcept;

 private:
  struct DigestHash {
    std::size_t operator()(const Digest256& d) const noexcept;
  };
  [[nodiscard]] Status rebuild_authenticated_pages();

  Uuid cluster_uuid_{};
  CellUuid cell_uuid_{};
  std::uint64_t federated_cell_count_{1}, roster_epoch_{1};
  std::uint64_t storage_nodes_{0}, scoped_devices_{0}, scoped_objects_{0};
  std::map<std::uint64_t, RosterDeviceEntryV22> explicit_devices_;
  std::unordered_map<Digest256, Bytes, DigestHash> pages_by_digest_;
  Digest256 root_page_digest_{}, domain_page_digest_{}, node_page_digest_{}, device_page_digest_{};
  Digest256 membership_root_{};
  std::size_t max_page_bytes_{0};
};

[[nodiscard]] Status verify_roster_transition_roots(
    const AuthenticatedRosterDeltaV22& delta, const Digest256& expected_old_root) noexcept;

}  // namespace harnessfs::edition::w6
