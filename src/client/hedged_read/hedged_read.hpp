#pragma once

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/rpc_transport_port.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::client::hedged_read {

using Byte = std::byte;
using Bytes = std::vector<Byte>;

enum class Layout : std::uint8_t {
  hot = 1,
  cold = 2,
  cold_product_raid = 3,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_request,
  duplicate_candidate,
  duplicate_shard,
  callback_missing,
  callback_failed,
  amplification_budget,
  no_verified_result,
  insufficient_shards,
  assembly_failed,
  result_size_mismatch,
  arithmetic_overflow,
  overloaded,
  cancelled,
  deadline_exceeded,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_config: return "invalid_config";
    case Errc::invalid_request: return "invalid_request";
    case Errc::duplicate_candidate: return "duplicate_candidate";
    case Errc::duplicate_shard: return "duplicate_shard";
    case Errc::callback_missing: return "callback_missing";
    case Errc::callback_failed: return "callback_failed";
    case Errc::amplification_budget: return "amplification_budget";
    case Errc::no_verified_result: return "no_verified_result";
    case Errc::insufficient_shards: return "insufficient_shards";
    case Errc::assembly_failed: return "assembly_failed";
    case Errc::result_size_mismatch: return "result_size_mismatch";
    case Errc::arithmetic_overflow: return "arithmetic_overflow";
    case Errc::overloaded: return "overloaded";
    case Errc::cancelled: return "cancelled";
    case Errc::deadline_exceeded: return "deadline_exceeded";
  }
  return "unknown";
}

enum class ProductDecodeReadiness : std::uint8_t {
  pending = 0,
  systematic_verified = 1,
  peeling_resolved = 2,
  full_rank_certificate = 3,
  unrecoverable = 4,
};

struct Error {
  Errc code{Errc::none};
  std::uint64_t expected{};
  std::uint64_t actual{};
  std::size_t attempts{};
  std::uint64_t physical_bytes{};

  friend bool operator==(const Error&, const Error&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(Errc code, std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        std::size_t attempts = 0,
                        std::uint64_t physical_bytes = 0) {
    Result result;
    result.error_ = {code, expected, actual, attempts, physical_bytes};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

// A callback is invoked at the supplied logical start time. It may model a
// real RPC or a deterministic test transport; service_time_us is measured
// service time, not the time spent waiting for a hedge to be launched.
struct AttemptReply {
  Bytes payload;
  std::uint64_t service_time_us{};
  std::uint64_t physical_bytes{};
  bool transport_ok{true};
};

struct Candidate {
  std::string identity;
  // HOT candidates use shard_index 0. COLD candidates identify the shard they
  // serve, and a shard may be counted only once.
  std::uint8_t shard_index{};
  // Zero selects the layout-derived default (logical bytes for HOT, or the
  // ceil(logical / required_shards) shard size for COLD).
  std::uint64_t expected_bytes{};
  std::function<AttemptReply(std::uint64_t start_time_us)> read;
  // Optional fields for async RpcTransportPort dispatch (appended with
  // defaults to preserve 4-argument positional aggregate initialization).
  platform::ports::Uuid peer_uuid{};
  platform::ports::RpcLane lane{platform::ports::RpcLane::data};
  std::uint16_t message_type{1};
  std::uint64_t required_features{1};
  Bytes request_payload{};
};

// Verification is deliberately separate from transport. A callback must
// authenticate the immutable generation/receipt and checksum the payload.
// For HOT it returns the logical bytes. For COLD it returns one verified shard
// and its shard index; no bytes from an unaccepted callback are ever exposed.
struct Verification {
  bool accepted{};
  Bytes payload;
  std::uint8_t shard_index{};
  std::uint64_t physical_bytes{};
};

using Verify = std::function<Verification(const Candidate&, const AttemptReply&)>;
using Assemble = std::function<std::optional<Bytes>(
    std::span<const Verification> verified_shards)>;
using CheckProductCertificate =
    std::function<ProductDecodeReadiness(std::span<const Verification>)>;

struct ReadRequest {
  Layout layout{Layout::hot};
  std::uint64_t logical_bytes{};
  std::uint8_t required_shards{1};
  std::vector<Candidate> candidates;
  Verify verify;
  // Required for COLD / COLD_PRODUCT_RAID. The assembler must verify the
  // reconstructed logical checksum before returning a value.
  Assemble assemble;
  // Required for Layout::cold_product_raid (V22-GRILL-R2-06): cancels in-flight
  // reads ONLY after systematic verify, peeling resolution, or full-rank cert.
  CheckProductCertificate check_product_certificate{};
  platform::ports::RpcTransportPort* transport{nullptr};
  platform::ports::Uuid client_id{};
  std::uint64_t request_timeout_us{5'000'000};
  bool concurrent_callbacks{false};
};

struct Policy {
  // Physical bytes issued by all attempts may not exceed this multiple of the
  // logical request.  1,000,000 is one logical read; 2,000,000 permits one
  // additional full-size HOT hedge.
  std::uint32_t amplification_limit_ppm{2'000'000};
  std::size_t max_candidates{16};
  std::size_t max_hedges{1};
  std::uint64_t initial_hedge_delay_us{250};
  std::uint64_t minimum_hedge_delay_us{25};
  std::uint64_t maximum_hedge_delay_us{50'000};
  // Fraction of the primary EWMA used as the next hedge delay.
  std::uint32_t ewma_delay_fraction_ppm{500'000};
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  platform::ports::RpcTransportPort* transport{nullptr};
  bool concurrent_callbacks{false};
};

struct ReadResult {
  Bytes payload;
  std::string winner;
  std::uint64_t completion_time_us{};
  std::uint64_t hedge_delay_us{};
  std::size_t attempts{};
  std::uint64_t physical_bytes{};
  bool hedged{};

  friend bool operator==(const ReadResult&, const ReadResult&) = default;
};

// Schedules a bounded set of duplicate reads and records per-target latency
// EWMAs. The coordinator is safe to use from multiple callers; callbacks are
// invoked without holding its internal statistics lock.
class Coordinator {
 public:
  explicit Coordinator(Policy policy = {});
  ~Coordinator();
  Coordinator(Coordinator&&) noexcept;
  Coordinator& operator=(Coordinator&&) noexcept;
  Coordinator(const Coordinator&) = delete;
  Coordinator& operator=(const Coordinator&) = delete;

  [[nodiscard]] const Policy& policy() const noexcept;
  [[nodiscard]] Result<ReadResult> read(const ReadRequest& request);
  [[nodiscard]] std::optional<std::uint64_t> latency_ewma(
      std::string_view identity) const;
  void reset_latency_history();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::hedged_read
