#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/ports/ports.hpp>

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::distributed::cold {

using Byte = format::Byte;
using Bytes = format::Bytes;
using CodecFamily = platform::ports::CodecFamily;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;
using DurableReceiptV2 = format::DurableReceiptV2;
using PlacementMap = format::PlacementMap;
using Policy = platform::ports::PlacementPolicy;
using Uuid = format::Uuid;

enum class GeometryId : std::uint8_t {
  cold_2_1 = 1,
  cold_3_1 = 2,
  cold_2_2 = 3,
};

struct Geometry {
  GeometryId id{GeometryId::cold_2_1};
  CodecFamily family{CodecFamily::xor_p};
  std::uint8_t k{2};
  std::uint8_t m{1};

  [[nodiscard]] constexpr std::size_t width() const noexcept {
    return static_cast<std::size_t>(k) + m;
  }
  [[nodiscard]] constexpr bool readable_with(
      std::size_t verified_shards) const noexcept {
    return verified_shards >= k;
  }
  [[nodiscard]] constexpr bool writable_with(
      std::size_t eligible_distinct_nodes) const noexcept {
    return eligible_distinct_nodes >= width();
  }
  [[nodiscard]] platform::ports::CodecGeometry to_codec_geometry()
      const noexcept {
    return {family, k, m, {}, {}};
  }

  friend constexpr bool operator==(const Geometry&, const Geometry&) = default;
};

inline constexpr Geometry kCold2Plus1{GeometryId::cold_2_1, CodecFamily::xor_p,
                                      2, 1};
inline constexpr Geometry kCold3Plus1{GeometryId::cold_3_1, CodecFamily::xor_p,
                                      3, 1};
inline constexpr Geometry kCold2Plus2{GeometryId::cold_2_2,
                                      CodecFamily::reed_solomon_pq, 2, 2};

enum class ColdErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_placement_map,
  unsupported_topology,
  cold_geometry_unavailable,
  under_policy,
  target_unavailable,
  invalid_argument,
  resource_limit,
  immutable_conflict,
  unknown_stage,
  invalid_receipt,
  receipt_mismatch,
  receipt_conflict,
  stale_layout_epoch,
  placement_epoch_not_increasing,
  incomplete_receipts,
  no_published_record,
  shard_count_mismatch,
  insufficient_verified_shards,
  reconstruction_failed,
  checksum_mismatch,
  counter_exhausted,
  unsupported_feature,
  unauthenticated_placement,
  repair_reserve_protected,
  unreferenced_object,
  invalid_transition,
};

[[nodiscard]] constexpr std::string_view to_string(ColdErrc error) noexcept {
  switch (error) {
    case ColdErrc::none: return "none";
    case ColdErrc::invalid_config: return "invalid_config";
    case ColdErrc::invalid_placement_map: return "invalid_placement_map";
    case ColdErrc::unsupported_topology: return "unsupported_topology";
    case ColdErrc::cold_geometry_unavailable:
      return "cold_geometry_unavailable";
    case ColdErrc::under_policy: return "under_policy";
    case ColdErrc::target_unavailable: return "target_unavailable";
    case ColdErrc::invalid_argument: return "invalid_argument";
    case ColdErrc::resource_limit: return "resource_limit";
    case ColdErrc::immutable_conflict: return "immutable_conflict";
    case ColdErrc::unknown_stage: return "unknown_stage";
    case ColdErrc::invalid_receipt: return "invalid_receipt";
    case ColdErrc::receipt_mismatch: return "receipt_mismatch";
    case ColdErrc::receipt_conflict: return "receipt_conflict";
    case ColdErrc::stale_layout_epoch: return "stale_layout_epoch";
    case ColdErrc::placement_epoch_not_increasing:
      return "placement_epoch_not_increasing";
    case ColdErrc::incomplete_receipts: return "incomplete_receipts";
    case ColdErrc::no_published_record: return "no_published_record";
    case ColdErrc::shard_count_mismatch: return "shard_count_mismatch";
    case ColdErrc::insufficient_verified_shards:
      return "insufficient_verified_shards";
    case ColdErrc::reconstruction_failed: return "reconstruction_failed";
    case ColdErrc::checksum_mismatch: return "checksum_mismatch";
    case ColdErrc::counter_exhausted: return "counter_exhausted";
    case ColdErrc::unsupported_feature: return "unsupported_feature";
    case ColdErrc::unauthenticated_placement:
      return "unauthenticated_placement";
    case ColdErrc::repair_reserve_protected:
      return "repair_reserve_protected";
    case ColdErrc::unreferenced_object: return "unreferenced_object";
    case ColdErrc::invalid_transition: return "invalid_transition";
  }
  return "unknown";
}

struct RecordKey {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};

  friend constexpr bool operator==(const RecordKey&, const RecordKey&) =
      default;
  friend constexpr auto operator<=>(const RecordKey&, const RecordKey&) =
      default;
};

struct ShardTarget {
  Uuid storage_node_uuid{};
  Uuid device_uuid{};

  friend constexpr bool operator==(const ShardTarget&, const ShardTarget&) =
      default;
  friend constexpr auto operator<=>(const ShardTarget&, const ShardTarget&) =
      default;
};

struct ColdError {
  ColdErrc code{ColdErrc::none};
  RecordKey record{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  std::vector<std::uint8_t> missing_shards;

  friend bool operator==(const ColdError&, const ColdError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(ColdErrc code, RecordKey record = {},
                        std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        std::vector<std::uint8_t> missing = {}) {
    Result result;
    result.error_ = {code, record, expected, actual, std::move(missing)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ColdError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ColdError error_{};
};

struct Status {
  ColdError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == ColdErrc::none;
  }
};

// Returns only the three fixed Community COLD records. Two-node raid5 and
// three-node raid6 use HOT replication, while two-node raid6 is unavailable;
// all three therefore fail explicitly instead of fabricating degenerate EC.
[[nodiscard]] Result<Geometry> community_geometry(
    Policy policy, std::size_t storage_nodes);

struct ColdPorts {
  platform::ports::ErasureCodecPort* codec{nullptr};
  platform::ports::PlacementResolverPort* placement{nullptr};
  platform::ports::CapabilityAuthPort* auth{nullptr};
  platform::ports::MetricsAndBudgetPort* metrics_budget{nullptr};
  platform::ports::StorageTargetPort* storage{nullptr};
  platform::ports::RpcTransportPort* rpc{nullptr};
  platform::ports::ManifestReader* manifest{nullptr};
  std::function<platform::ports::StorageTargetPort*(const ShardTarget&)>
      target_resolver{};
};

struct ColdConfig {
  Policy policy{Policy::raid5};
  PlacementMap placement;
  std::size_t maximum_staged_records{65'536};
  std::size_t maximum_published_records{4'000'000};
  ColdPorts ports{};
  std::optional<platform::ports::Ed25519PublicKey>
      placement_signer_public_key{};
  bool require_signed_placement{true};
  bool require_authenticated_receipts{true};
  bool require_manifest_reference{false};
  std::uint64_t supported_format_features{format::kCommunityV2FullMask};
  std::uint64_t committed_format_features{format::kCommunityV2FullMask};
  Uuid local_node_uuid{};
};

struct ColdLayout {
  std::uint32_t pg_index{};
  std::uint64_t layout_epoch{};
  Geometry geometry{};
  std::vector<ShardTarget> targets;

  [[nodiscard]] std::size_t width() const noexcept { return targets.size(); }

  friend bool operator==(const ColdLayout&, const ColdLayout&) = default;
};

struct StageRequest {
  RecordKey key;
  std::uint32_t pg_index{};
  Bytes payload;
  platform::ports::QuotaChargeClass charge_class{
      platform::ports::QuotaChargeClass::foreground};

  friend bool operator==(const StageRequest&, const StageRequest&) = default;
};

struct PreparedShard {
  ShardTarget target;
  Bytes payload;
  Digest256 payload_blake3{};
  std::optional<DurableReceiptV2> receipt;

  friend bool operator==(const PreparedShard&, const PreparedShard&) = default;
};

struct PreparedRecord {
  std::uint64_t stage{};
  RecordKey key;
  ColdLayout layout;
  std::uint32_t logical_length{};
  Digest256 logical_blake3{};
  std::vector<PreparedShard> shards;

  [[nodiscard]] bool fully_protected() const noexcept;
  [[nodiscard]] std::vector<std::uint8_t> missing_shards() const;

  friend bool operator==(const PreparedRecord&, const PreparedRecord&) =
      default;
};

struct PublishedShard {
  ShardTarget target;
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};

  friend bool operator==(const PublishedShard&, const PublishedShard&) =
      default;
};

struct PublishedRecord {
  RecordKey key;
  ColdLayout layout;
  std::uint32_t logical_length{};
  Digest256 logical_blake3{};
  std::vector<PublishedShard> shards;
  std::uint64_t published_at_sequence{};

  [[nodiscard]] bool readable_with(std::size_t verified_shards) const noexcept {
    return layout.geometry.readable_with(verified_shards);
  }
  [[nodiscard]] bool fully_writable_with(
      std::size_t eligible_distinct_nodes) const noexcept {
    return layout.geometry.writable_with(eligible_distinct_nodes);
  }

  friend bool operator==(const PublishedRecord&, const PublishedRecord&) =
      default;
};

// A read candidate carries its sealed receipt beside the bytes. This prevents
// positional shard substitution: epoch, geometry, object generation, target,
// payload length, and digest must all bind to the published record before the
// candidate is counted toward k.
struct ReadShard {
  DurableReceiptV2 receipt;
  Bytes payload;

  friend bool operator==(const ReadShard&, const ReadShard&) = default;
};

// Thread-safe Community COLD admission and verified-read gate. A stage always
// uses the topology's frozen k+m geometry on distinct nodes/failure domains.
// Publication requires exact durable receipts for every shard at the current
// layout epoch. Reads checksum every supplied shard before the codec sees it
// and return bytes only after the reconstructed logical checksum also matches.
class ColdRecordStore {
 public:
  ColdRecordStore() noexcept;
  ~ColdRecordStore();
  ColdRecordStore(ColdRecordStore&&) noexcept;
  ColdRecordStore& operator=(ColdRecordStore&&) noexcept;
  ColdRecordStore(const ColdRecordStore&) = delete;
  ColdRecordStore& operator=(const ColdRecordStore&) = delete;

  [[nodiscard]] static Result<ColdRecordStore> create(ColdConfig config);

  [[nodiscard]] Geometry geometry() const noexcept;
  [[nodiscard]] std::uint64_t layout_epoch() const noexcept;
  [[nodiscard]] Result<ColdLayout> layout_for(
      std::uint32_t pg_index, std::uint32_t shard_bytes = 1) const;

  [[nodiscard]] Result<PreparedRecord> stage(StageRequest request);
  [[nodiscard]] Result<PreparedRecord> stage_on(
      StageRequest request, std::span<const ShardTarget> targets);
  [[nodiscard]] Result<bool> record_receipt(
      std::uint64_t stage, const DurableReceiptV2& receipt);
  [[nodiscard]] Result<bool> record_receipt(
      std::uint64_t stage, std::span<const Byte> encoded_receipt);
  [[nodiscard]] Result<bool> record_sealed(
      std::uint64_t stage, const platform::ports::SealedShardInfo& sealed);
  [[nodiscard]] Result<bool> seal_with_targets(std::uint64_t stage);
  [[nodiscard]] Result<PublishedRecord> publish(
      std::uint64_t stage, std::uint64_t expected_layout_epoch);
  [[nodiscard]] Result<PreparedRecord> discard(std::uint64_t stage);

  [[nodiscard]] std::optional<PreparedRecord> stage_state(
      std::uint64_t stage) const;
  [[nodiscard]] std::optional<PublishedRecord> published(
      const RecordKey& key) const;

  [[nodiscard]] Result<Bytes> read(
      const RecordKey& key,
      std::span<const std::uint8_t> unavailable_shards = {}) const;
  [[nodiscard]] Result<Bytes> read_from(
      const RecordKey& key,
      std::span<const std::optional<ReadShard>> candidate_shards) const;

  [[nodiscard]] Status install_placement(PlacementMap placement);
  [[nodiscard]] std::uint64_t publication_sequence() const noexcept;

 private:
  struct Impl;
  explicit ColdRecordStore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::distributed::cold
