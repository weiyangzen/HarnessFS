#pragma once

#include <harnessfs/raid/codec/product_erasure_codec.hpp>
#include <harnessfs/raid/coldify/durability_and_wa_telemetry.hpp>
#include <harnessfs/raid/coldify/hfpc_liveness_tracker.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

namespace harnessfs::raid::coldify {

struct ColdPublishedStripeSummaryV22 {
  format::w6::HfpxContainerKind container_kind{
      format::w6::HfpxContainerKind::single_object};
  format::Digest256 object_or_container_id{};
  format::Digest256 layout_digest{};
  format::Digest256 receipt_merkle_root{};
  format::Digest256 packed_index_root{};
  std::uint32_t distinct_receipt_count{0U};
  std::size_t raft_publish_command_bytes{0U};
  std::uint64_t logical_bytes{0ULL};
};

struct ForegroundWriteResultV22 {
  std::uint64_t direct_cold_bypassed_bytes{0ULL};
  std::uint64_t hot_logged_bytes{0ULL};  // includes unaligned tail protection!
  std::uint64_t foreground_product_rmw_ops{0ULL};  // strictly 0!
  std::vector<ColdPublishedStripeSummaryV22> direct_cold_stripes{};
};

struct ColdifyFlushResultV22 {
  std::vector<ColdPublishedStripeSummaryV22> single_object_stripes{};
  std::vector<ColdPublishedStripeSummaryV22> packed_hfpc_stripes{};
  std::uint64_t coldified_logical_bytes{0ULL};
  std::uint64_t overwritten_coalesced_away_bytes{0ULL};
};

struct CoalescerConfigV22 {
  geometry::ProductGeometryDescriptor geometry{};
  layout::LiveStripeFreshnessContext freshness{};
  ThreeLayerDurabilityInput durability_policy{};
  std::uint32_t pg_index{0U};
  std::uint64_t hfpc_extent_alignment{1ULL};
  bool enable_direct_full_stripe_bypass{true};
};

// Hot-Log to Cold-Hypercube Batching Engine (HRAID-006):
//   - Foreground 4 KiB / sub-stripe random writes land in replicated HOT-Log
//     with ZERO foreground product parity RMWs (eliminating d_min = prod(p_i+1)
//     in-place write amplification!).
//   - Aligned sequential writes >= D * B_shard bypass HOT directly into
//     complete-N_c verified COLD stripes while routing unaligned tails to HOT
//     (V22-GRILL-R2-43).
//   - Background flush coalesces latest live HOT extents (dropping overwritten
//     generations/extents) into either single-object HFPX (container_kind=1) or
//     multi-object packed HFPC containers (container_kind=2, V22-GRILL-R2-12)
//     with mandatory complete-N_c HFWR v2.2 receipt verification before publish
//     (zero degraded publication, V22-GRILL-R2-13!).
class HotToColdHypercubeCoalescerV22 final {
 public:
  HotToColdHypercubeCoalescerV22(
      CoalescerConfigV22 config,
      const placement::OrthogonalDomainPlacementResolverV22& placement_resolver,
      const layout::NodeReceiptSignerRegistry& signer_registry,
      layout::PagedProductLayoutStoreV22& layout_store,
      HfpcSharedStripeLivenessTracker& liveness_tracker);

  // Validates 3-layer durability & HOT-vs-COLD SLA policy before accepting writes.
  [[nodiscard]] ThreeLayerDurabilityVerdict evaluate_durability_honesty() const;

  // Ingests a foreground write:
  //   - Rejects with permission_denied / invalid_argument if unified SLA is
  //     violated (E_HOT_WEAKER_THAN_SLA).
  //   - Routes full aligned D*B_shard multiples via direct COLD bypass (when
  //     enabled) and routes sub-stripe writes + unaligned tails to HOT-Log.
  [[nodiscard]] platform::ports::Result<ForegroundWriteResultV22>
  ingest_write(const format::Digest256& object_id,
               std::uint64_t object_generation, std::uint64_t logical_offset,
               std::span<const format::Byte> payload,
               bool allow_direct_bypass_for_stream = false);

  // Flushes buffered HOT-Log extents into COLD Product-RAID stripes:
  //   - Extents >= single_object_threshold_bytes emit container_kind=1 HFPX
  //   - Smaller extents across multiple objects pack into container_kind=2 HFPC
  [[nodiscard]] platform::ports::Result<ColdifyFlushResultV22>
  flush_hot_log_to_cold(std::uint64_t single_object_threshold_bytes);

  // Reads any live extent transparently from either unflushed HOT-Log, a
  // published single-object HFPX stripe, or a shared HFPC packed container!
  [[nodiscard]] platform::ports::Result<format::Bytes> read_extent(
      const format::Digest256& object_id, std::uint64_t object_generation,
      std::uint64_t logical_offset, std::uint64_t expected_length) const;

  // Records GC / metadata physical write overhead and computes exact disjoint
  // WA_lifecycle telemetry (V22-GRILL-R2-11).
  void record_gc_and_meta_overhead(std::uint64_t gc_bytes,
                                   std::uint64_t meta_bytes) noexcept;

  [[nodiscard]] platform::ports::Result<LifecycleWaReport>
  snapshot_wa_telemetry() const;

  [[nodiscard]] std::size_t pending_hot_extent_count() const noexcept;

 private:
  using LogicalKey = std::tuple<format::Digest256, std::uint64_t>;

  struct HotExtentRecord {
    format::Digest256 object_id{};
    std::uint64_t object_generation{0ULL};
    std::uint64_t logical_offset{0ULL};
    format::Bytes payload{};
  };

  struct ColdExtentLocator {
    format::w6::HfpxContainerKind kind{
        format::w6::HfpxContainerKind::single_object};
    format::Digest256 stripe_or_container_id{};
    std::uint64_t stripe_generation{0ULL};
    std::uint64_t stripe_index{0ULL};
    std::uint64_t logical_bytes{0ULL};
  };

  [[nodiscard]] platform::ports::Result<ColdPublishedStripeSummaryV22>
  encode_seal_verify_and_publish_stripe(
      format::w6::HfpxContainerKind kind,
      const format::Digest256& object_or_container_id,
      std::uint64_t object_generation, std::uint64_t stripe_index,
      std::uint64_t logical_offset,
      std::span<const format::Byte> stripe_logical_payload,
      const format::Digest256& packed_index_root,
      const std::optional<format::w6::PackedContainerV22>& hfpc_container);

  mutable std::mutex mu_{};
  CoalescerConfigV22 config_{};
  const placement::OrthogonalDomainPlacementResolverV22& placement_resolver_;
  const layout::NodeReceiptSignerRegistry& signer_registry_;
  layout::PagedProductLayoutStoreV22& layout_store_;
  HfpcSharedStripeLivenessTracker& liveness_tracker_;
  codec::ProductErasureCodecV22 codec_{};

  std::uint64_t next_layout_epoch_{1ULL};
  std::uint64_t next_container_seq_{1ULL};
  std::map<format::Digest256, std::uint64_t> latest_gen_by_obj_{};
  std::map<LogicalKey, HotExtentRecord> hot_log_latest_{};
  std::map<ExtentKeyV22, ColdExtentLocator> cold_directory_{};
  std::uint64_t overwritten_hot_bytes_{0ULL};
  LifecycleWaCounters counters_{};
};

}  // namespace harnessfs::raid::coldify
