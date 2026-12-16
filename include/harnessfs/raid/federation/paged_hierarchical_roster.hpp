#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace harnessfs::raid::federation {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;

enum class RosterPageKind : std::uint8_t {
  federation_root = 1,
  cell_directory = 2,
  cell_roster_root = 3,
  domain_page = 4,
  node_page = 5,
};

struct RosterCellTemplateSpec {
  Uuid cell_uuid{};
  std::uint64_t cell_roster_epoch{1ULL};
  std::uint64_t base_node_id{1000ULL};
  std::uint64_t base_cell_scoped_device_id{1ULL};
  std::uint16_t domain_count{4U};       // <= 256
  std::uint16_t nodes_per_domain{4U};   // <= 256
  std::uint16_t devices_per_node{1U};   // <= 256
};

struct PagedRosterLookupResult {
  platform::ports::w6::ProductShardPlacementTargetV22 target{};
  platform::ports::w6::RosterLookupTelemetry telemetry{};
  std::uint8_t actual_binary_pages_read{0U};
};

// Copy-on-Write Paged Hierarchical Roster (V22-GRILL-R2-25, HRAID-007):
//   Federation Root
//     -> Cell Directory [depth = ceil(log_256(max(1, M))), fanout <= 256]
//       -> Cell Roster Root [fanout <= 256]
//         -> Domain Page [fanout <= 256]
//           -> Node Page [fanout <= 256]
//             -> Device Record (uint64_t cell-scoped storage IDs)
// Every page is an immutable serialized binary page <= 64 KiB addressed by
// BLAKE3(HFS-ROSTER-PAGE-v2.2 || page_bytes).
// Cold uncached lookup reads exact 4 + ceil(log_256(max(1, M))) pages;
// Warm steady-state lookup (directory digests cached) reads <= 2 pages
// (Domain -> Node -> Device).
class CowPagedHierarchicalRosterV22 final {
 public:
  CowPagedHierarchicalRosterV22() = default;

  // Builds an M-cell federated roster (supporting 1,024 to >= 1,048,576
  // simulated devices via content-addressed immutable <= 64 KiB binary pages).
  // When homogeneous_subtree_sharing is true and cells share identical per-cell
  // device shapes, subtrees share immutable content-addressed pages until
  // Copy-on-Write mutated!
  [[nodiscard]] platform::ports::Result<Digest256> build_federated_roster(
      const Uuid& cluster_uuid, std::uint64_t federation_roster_epoch,
      std::span<const RosterCellTemplateSpec> cells,
      bool share_homogeneous_domain_pages = false);

  // Copy-on-Write updates or inserts a single device record inside cell_index
  // (0 <= cell_index < M) at (domain_slot, node_slot), minting ONLY O(depth)
  // new <= 64 KiB pages and returning the new federation_root_digest while
  // preserving the old root 100% immutable!
  [[nodiscard]] platform::ports::Result<Digest256> cow_upsert_device(
      const Digest256& base_federation_root_digest,
      std::uint64_t new_federation_roster_epoch, std::uint64_t cell_index,
      std::uint16_t domain_slot, std::uint16_t node_slot,
      std::uint64_t cell_scoped_device_id,
      const platform::ports::w6::ProductShardPlacementTargetV22& new_target);

  // Resolves (cell_index, cell_scoped_device_id) from federation_root_digest.
  // When allow_warm_digest_cache == false: performs full cold uncached binary
  // page walk from Federation Root (4 + ceil(log_256(max(1, M))) page reads).
  // When allow_warm_digest_cache == true: warms directory digests on first
  // miss and resolves subsequent lookups in <= 2 binary page reads
  // (Domain Page -> Node Page -> Device Record)!
  [[nodiscard]] platform::ports::Result<PagedRosterLookupResult> lookup_device(
      const Digest256& federation_root_digest, std::uint64_t cell_index,
      std::uint64_t cell_scoped_device_id,
      bool allow_warm_digest_cache) const;

  void clear_warm_directory_cache() const;

  [[nodiscard]] std::size_t stored_page_count() const noexcept;
  [[nodiscard]] std::size_t max_stored_page_bytes() const noexcept;

 private:
  struct WarmCellDirectoryEntry {
    Uuid cell_uuid{};
    std::uint64_t cell_roster_epoch{0ULL};
    std::uint64_t federated_cell_count{0ULL};
    std::uint64_t cell_device_count{0ULL};
    std::uint16_t nodes_per_domain{0U};
    std::uint16_t devices_per_node{0U};
    std::uint64_t base_device_id{0ULL};
    Digest256 membership_root{};
    std::vector<Digest256> domain_page_digests{};
    std::map<std::uint64_t, std::pair<std::uint16_t, std::uint16_t>>
        custom_device_slots{};
  };

  [[nodiscard]] platform::ports::Result<Digest256> store_verified_page(
      Bytes page_bytes);
  [[nodiscard]] platform::ports::Result<Bytes> fetch_and_verify_page(
      const Digest256& page_digest) const;

  mutable std::mutex mu_{};
  std::map<Digest256, Bytes> page_store_{};
  std::size_t max_page_bytes_seen_{0U};
  mutable std::map<std::pair<Digest256, std::uint64_t>, WarmCellDirectoryEntry>
      warm_dir_cache_{};
};

}  // namespace harnessfs::raid::federation
