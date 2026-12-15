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

namespace harnessfs::distributed::hot {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;
using DurableReceiptV2 = format::DurableReceiptV2;
using PlacementMap = format::PlacementMap;
using Policy = platform::ports::PlacementPolicy;
using Uuid = format::Uuid;

enum class Protection : std::uint8_t {
  rep2 = 2,
  rep3 = 3,
};

enum class HotErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_placement_map,
  unsupported_topology,
  policy_unavailable,
  under_policy,
  target_unavailable,
  invalid_argument,
  resource_limit,
  immutable_conflict,
  unknown_stage,
  invalid_receipt,
  unexpected_receipt,
  receipt_mismatch,
  receipt_conflict,
  stale_layout_epoch,
  placement_epoch_not_increasing,
  incomplete_receipts,
  no_published_record,
  checksum_mismatch,
  counter_exhausted,
  unsupported_feature,
  unauthenticated_placement,
  repair_reserve_protected,
  unreferenced_object,
  invalid_transition,
};

[[nodiscard]] constexpr std::string_view to_string(HotErrc error) noexcept {
  switch (error) {
    case HotErrc::none: return "none";
    case HotErrc::invalid_config: return "invalid_config";
    case HotErrc::invalid_placement_map: return "invalid_placement_map";
    case HotErrc::unsupported_topology: return "unsupported_topology";
    case HotErrc::policy_unavailable: return "policy_unavailable";
    case HotErrc::under_policy: return "under_policy";
    case HotErrc::target_unavailable: return "target_unavailable";
    case HotErrc::invalid_argument: return "invalid_argument";
    case HotErrc::resource_limit: return "resource_limit";
    case HotErrc::immutable_conflict: return "immutable_conflict";
    case HotErrc::unknown_stage: return "unknown_stage";
    case HotErrc::invalid_receipt: return "invalid_receipt";
    case HotErrc::unexpected_receipt: return "unexpected_receipt";
    case HotErrc::receipt_mismatch: return "receipt_mismatch";
    case HotErrc::receipt_conflict: return "receipt_conflict";
    case HotErrc::stale_layout_epoch: return "stale_layout_epoch";
    case HotErrc::placement_epoch_not_increasing:
      return "placement_epoch_not_increasing";
    case HotErrc::incomplete_receipts: return "incomplete_receipts";
    case HotErrc::no_published_record: return "no_published_record";
    case HotErrc::checksum_mismatch: return "checksum_mismatch";
    case HotErrc::counter_exhausted: return "counter_exhausted";
    case HotErrc::unsupported_feature: return "unsupported_feature";
    case HotErrc::unauthenticated_placement:
      return "unauthenticated_placement";
    case HotErrc::repair_reserve_protected:
      return "repair_reserve_protected";
    case HotErrc::unreferenced_object: return "unreferenced_object";
    case HotErrc::invalid_transition: return "invalid_transition";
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

struct ReplicaTarget {
  Uuid storage_node_uuid{};
  Uuid device_uuid{};

  friend constexpr bool operator==(const ReplicaTarget&,
                                   const ReplicaTarget&) = default;
  friend constexpr auto operator<=>(const ReplicaTarget&,
                                    const ReplicaTarget&) = default;
};

struct HotError {
  HotErrc code{HotErrc::none};
  RecordKey record{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  std::vector<std::uint8_t> missing_replicas;

  friend bool operator==(const HotError&, const HotError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(HotErrc code, RecordKey record = {},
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
  [[nodiscard]] const HotError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  HotError error_{};
};

struct Status {
  HotError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == HotErrc::none;
  }
};

struct HotPorts {
  platform::ports::PlacementResolverPort* placement{nullptr};
  platform::ports::CapabilityAuthPort* auth{nullptr};
  platform::ports::MetricsAndBudgetPort* metrics_budget{nullptr};
  platform::ports::StorageTargetPort* storage{nullptr};
  platform::ports::RpcTransportPort* rpc{nullptr};
  platform::ports::ManifestReader* manifest{nullptr};
  platform::ports::ErasureCodecPort* codec{nullptr};
  std::function<platform::ports::StorageTargetPort*(const ReplicaTarget&)>
      target_resolver{};
};

struct HotConfig {
  Policy policy{Policy::raid5};
  PlacementMap placement;
  std::size_t maximum_staged_records{65'536};
  std::size_t maximum_published_records{4'000'000};
  HotPorts ports{};
  std::optional<platform::ports::Ed25519PublicKey>
      placement_signer_public_key{};
  bool require_signed_placement{true};
  bool require_authenticated_receipts{true};
  bool require_manifest_reference{false};
  std::uint64_t supported_format_features{format::kCommunityV2FullMask};
  std::uint64_t committed_format_features{format::kCommunityV2FullMask};
  Uuid local_node_uuid{};
};

struct HotLayout {
  std::uint32_t pg_index{};
  std::uint64_t layout_epoch{};
  Protection protection{Protection::rep2};
  std::vector<ReplicaTarget> targets;

  [[nodiscard]] constexpr std::uint8_t k() const noexcept { return 1; }
  [[nodiscard]] constexpr std::uint8_t m() const noexcept {
    return protection == Protection::rep2 ? 1 : 2;
  }
  [[nodiscard]] std::size_t width() const noexcept { return targets.size(); }

  friend bool operator==(const HotLayout&, const HotLayout&) = default;
};

struct StageRequest {
  RecordKey key;
  std::uint32_t pg_index{};
  Bytes payload;
  platform::ports::QuotaChargeClass charge_class{
      platform::ports::QuotaChargeClass::foreground};

  friend bool operator==(const StageRequest&, const StageRequest&) = default;
};

struct PreparedRecord {
  std::uint64_t stage{};
  RecordKey key;
  HotLayout layout;
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  std::vector<std::optional<DurableReceiptV2>> receipts;

  [[nodiscard]] bool fully_protected() const noexcept;
  [[nodiscard]] std::vector<std::uint8_t> missing_replicas() const;

  friend bool operator==(const PreparedRecord&, const PreparedRecord&) =
      default;
};

struct ReadReplica {
  DurableReceiptV2 receipt;
  Bytes payload;

  friend bool operator==(const ReadReplica&, const ReadReplica&) = default;
};

struct PublishedRecord {
  RecordKey key;
  HotLayout layout;
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  std::uint64_t published_at_sequence{};

  friend bool operator==(const PublishedRecord&, const PublishedRecord&) =
      default;
};

// Thread-safe HOT record admission gate. The policy and full Community
// membership select REP2/REP3; callers cannot request a smaller width. Staged
// bytes are not readable, and publish() succeeds only while the layout epoch is
// current and every exact replica target has supplied its durable receipt.
class HotRecordStore {
 public:
  HotRecordStore() noexcept;
  ~HotRecordStore();
  HotRecordStore(HotRecordStore&&) noexcept;
  HotRecordStore& operator=(HotRecordStore&&) noexcept;
  HotRecordStore(const HotRecordStore&) = delete;
  HotRecordStore& operator=(const HotRecordStore&) = delete;

  [[nodiscard]] static Result<HotRecordStore> create(HotConfig config);

  [[nodiscard]] Protection protection() const noexcept;
  [[nodiscard]] std::size_t required_replicas() const noexcept;
  [[nodiscard]] std::uint64_t layout_epoch() const noexcept;

  // Selects a deterministic, topology-appropriate PG layout from eligible
  // devices with at least payload_bytes available on distinct storage nodes.
  [[nodiscard]] Result<HotLayout> layout_for(
      std::uint32_t pg_index, std::uint32_t payload_bytes = 1) const;

  [[nodiscard]] Result<PreparedRecord> stage(StageRequest request);
  // Integration point for a certified PG compiler. The supplied set is still
  // checked for exact width, unique failure domains, eligibility, and space.
  [[nodiscard]] Result<PreparedRecord> stage_on(
      StageRequest request, std::span<const ReplicaTarget> targets);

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
  [[nodiscard]] Result<Bytes> read(const RecordKey& key) const;
  [[nodiscard]] Result<Bytes> read(
      const RecordKey& key,
      std::span<const std::uint8_t> unavailable_replicas) const;
  [[nodiscard]] Result<Bytes> read_from(
      const RecordKey& key,
      std::span<const std::optional<ReadReplica>> candidate_replicas) const;

  // Installs only a structurally valid, same-cluster, strictly newer map.
  // Existing published records remain readable; old staged layouts are fenced.
  [[nodiscard]] Status install_placement(PlacementMap placement);

  [[nodiscard]] std::uint64_t publication_sequence() const noexcept;

 private:
  struct Impl;
  explicit HotRecordStore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::distributed::hot
