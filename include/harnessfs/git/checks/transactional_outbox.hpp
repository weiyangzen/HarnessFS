#pragma once

#include <harnessfs/git/checks/ci_receipts_and_leases.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::checks {

inline constexpr Byte kWebhookOutboxPrefix0x48 = 0x48U;

enum class OutboxDeliveryState : std::uint8_t {
  pending = 1,
  retry_scheduled = 2,
  delivered = 3,
  dead_letter = 4,
};

// Trusted-policy destination URL allowlist (HTTPS-only, SSRF/non-allowlist blocked).
class TrustedWebhookAllowlistV21 {
 public:
  [[nodiscard]] ChecksError add_allowed_https_prefix(
      std::string_view https_url_prefix);

  [[nodiscard]] bool is_url_allowed(std::string_view candidate_url) const noexcept;

 private:
  std::vector<std::string> allowed_prefixes_;
};

struct OutboxEndpointConfigV21 {
  Uuid endpoint_id{};
  std::uint64_t config_version{1};
  std::string destination_url{};
  std::uint32_t max_delivery_attempts{5};
  std::uint64_t base_backoff_ms{1000};
  std::uint64_t max_backoff_ms{60000};
  bool enabled{true};

  friend bool operator==(const OutboxEndpointConfigV21&,
                         const OutboxEndpointConfigV21&) = default;
};

struct OutboxMessageV21 {
  Uuid repository_id{};
  std::uint64_t outbox_sequence{0};
  Digest256 stable_event_id{};
  Uuid endpoint_id{};
  std::uint64_t endpoint_config_version{1};
  std::string destination_url{};
  Bytes signed_payload{};
  Digest256 payload_digest{};
  OutboxDeliveryState state{OutboxDeliveryState::pending};
  std::uint32_t attempt_count{0};
  std::uint32_t max_attempts{5};
  std::uint64_t next_visible_unix_ms{0};
  std::int32_t last_http_status{0};
  std::string dead_letter_reason{};

  friend bool operator==(const OutboxMessageV21&,
                         const OutboxMessageV21&) = default;
};

[[nodiscard]] Bytes make_cf_outbox_key_0x48(const Uuid& repository_id,
                                            std::uint64_t outbox_sequence);
[[nodiscard]] ChecksResult<Bytes> encode_outbox_message_v21(
    const OutboxMessageV21& msg);
[[nodiscard]] ChecksResult<OutboxMessageV21> decode_outbox_message_v21(
    std::span<const Byte> bytes);

struct OutboxEnqueueOutcome {
  OutboxMessageV21 message{};
  bool deduplicated_existing{false};
  format::w6::ApplyKvDeltaV22 kv_delta_0x48{};
};

struct OutboxAttemptOutcome {
  OutboxMessageV21 updated_message{};
  format::w6::ApplyKvDeltaV22 kv_delta_0x48{};
};

// Explicit at-least-once transactional webhook outbox persisted in
// cf_version_refs (0x48) with stable event_id dedup, trusted allowlist,
// versioned endpoint configs, bounded exponential backoff, and dead-lettering.
class TransactionalWebhookOutbox {
 public:
  explicit TransactionalWebhookOutbox(
      const TrustedWebhookAllowlistV21& allowlist,
      HfgpD4ArtifactPinTracker* pin_tracker = nullptr) noexcept;

  [[nodiscard]] ChecksError upsert_endpoint_config(
      const OutboxEndpointConfigV21& config);

  [[nodiscard]] ChecksResult<OutboxEnqueueOutcome> enqueue_event(
      const Uuid& repository_id, const Digest256& stable_event_id,
      const Uuid& endpoint_id, std::span<const Byte> signed_payload,
      std::uint64_t now_unix_ms, std::uint64_t raft_seq = 1);

  [[nodiscard]] std::vector<OutboxMessageV21> poll_due_deliveries(
      const Uuid& repository_id, std::uint64_t now_unix_ms,
      std::size_t max_batch = 64) const;

  [[nodiscard]] ChecksResult<OutboxAttemptOutcome> record_delivery_attempt(
      const Uuid& repository_id, std::uint64_t outbox_sequence,
      std::int32_t http_status, std::uint64_t now_unix_ms,
      std::string_view failure_detail = {});

  [[nodiscard]] std::optional<OutboxMessageV21> get_message(
      const Uuid& repository_id, std::uint64_t outbox_sequence) const;
  [[nodiscard]] std::uint64_t acked_contiguous_watermark(
      const Uuid& repository_id) const;

  [[nodiscard]] std::map<Bytes, Bytes> snapshot_0x48_kv() const;
  [[nodiscard]] ChecksError recover_from_0x48_kv(
      const std::map<Bytes, Bytes>& cf_version_refs_kv,
      std::uint64_t raft_seq = 1);

 private:
  const TrustedWebhookAllowlistV21& allowlist_;
  HfgpD4ArtifactPinTracker* pin_tracker_{nullptr};

  mutable std::mutex mu_;
  std::map<Uuid, OutboxEndpointConfigV21> endpoints_;
  std::map<Uuid, std::uint64_t> next_seq_by_repo_;
  std::map<std::pair<Uuid, std::uint64_t>, OutboxMessageV21> messages_;
  std::map<std::tuple<Uuid, Uuid, Digest256>, std::uint64_t> dedup_index_;
  std::map<Bytes, Bytes> cf_kv_0x48_;
};

}  // namespace harnessfs::git::checks
