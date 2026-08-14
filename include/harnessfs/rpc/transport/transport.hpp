#pragma once

#include "harnessfs/rpc/frame/frame.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

namespace harnessfs::rpc::transport {

enum class Lane {
  control,
  data,
};

struct RequestIdentity {
  frame::Identifier client{};
  std::uint64_t sequence{};

  friend constexpr bool operator==(const RequestIdentity&,
                                   const RequestIdentity&) = default;
};

enum class TransportErrc {
  none = 0,
  invalid_request,
  duplicate_request,
  request_too_large,
  control_overloaded,
  data_overloaded,
  deadline_exceeded,
  retry_exhausted,
  peer_overloaded,
  invalid_reply,
  unavailable,
  cancelled,
};

constexpr std::string_view to_string(TransportErrc error) noexcept {
  switch (error) {
    case TransportErrc::none:
      return "none";
    case TransportErrc::invalid_request:
      return "invalid_request";
    case TransportErrc::duplicate_request:
      return "duplicate_request";
    case TransportErrc::request_too_large:
      return "request_too_large";
    case TransportErrc::control_overloaded:
      return "control_overloaded";
    case TransportErrc::data_overloaded:
      return "data_overloaded";
    case TransportErrc::deadline_exceeded:
      return "deadline_exceeded";
    case TransportErrc::retry_exhausted:
      return "retry_exhausted";
    case TransportErrc::peer_overloaded:
      return "peer_overloaded";
    case TransportErrc::invalid_reply:
      return "invalid_reply";
    case TransportErrc::unavailable:
      return "unavailable";
    case TransportErrc::cancelled:
      return "cancelled";
  }
  return "unknown";
}

struct Completion {
  RequestIdentity identity{};
  TransportErrc error{TransportErrc::none};
  std::span<const frame::Byte> response;
  std::uint32_t attempts{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == TransportErrc::none;
  }
};

// The sink and request bytes are owned by the caller. Request bytes are copied
// only after admission succeeds; the sink must outlive the terminal callback.
class CompletionSink {
 public:
  virtual ~CompletionSink() = default;
  virtual void complete(Completion completion) noexcept = 0;
};

struct RequestView {
  RequestIdentity identity{};
  Lane lane{Lane::control};
  std::span<const frame::Byte> wire;
  std::uint64_t deadline_unix_nanos{};
  CompletionSink* sink{};
};

struct QueueConfig {
  std::size_t maximum_requests{};
  std::size_t maximum_bytes{};
  std::size_t initial_credits{};
  std::size_t maximum_credits{};

  [[nodiscard]] constexpr bool valid() const noexcept {
    return maximum_requests != 0 && maximum_bytes != 0 &&
           maximum_credits != 0 && initial_credits <= maximum_credits;
  }
};

struct RetryPolicy {
  std::uint32_t maximum_attempts{3};
  std::uint64_t initial_backoff_nanos{1'000'000};
  std::uint64_t maximum_backoff_nanos{100'000'000};

  [[nodiscard]] constexpr bool valid() const noexcept {
    return maximum_attempts != 0 &&
           initial_backoff_nanos <= maximum_backoff_nanos;
  }
};

struct Config {
  QueueConfig control{128, 2U * 1024U * 1024U, 32, 128};
  QueueConfig data{32, 32U * 1024U * 1024U, 8, 32};
  RetryPolicy retry{};
  std::size_t maximum_payload{frame::kMaximumPayload};
  std::uint32_t maximum_control_burst{8};

  [[nodiscard]] constexpr bool valid() const noexcept {
    return control.valid() && data.valid() && retry.valid() &&
           maximum_payload != 0 && maximum_payload <= frame::kMaximumPayload &&
           maximum_control_burst != 0;
  }
};

enum class AttemptStatus {
  reply,
  would_block,
  unavailable,
  connection_lost,
  reply_lost,
  overloaded,
  fatal,
};

struct Reply {
  RequestIdentity identity{};
  frame::Bytes wire;
};

struct AttemptResult {
  AttemptStatus status{AttemptStatus::unavailable};
  std::optional<Reply> reply;
  // Includes the credit used for this completed exchange step. A peer may
  // return more when its receive window grows; the transport caps the grant.
  std::size_t returned_credits{1};
};

// Peer operations are nonblocking reactor steps. `would_block` means no bytes
// were accepted by the peer and therefore does not consume a retry attempt or
// send credit, even if returned_credits is zero.
class Peer {
 public:
  virtual ~Peer() = default;
  [[nodiscard]] virtual bool connect(std::uint64_t now_unix_nanos) noexcept = 0;
  virtual void disconnect() noexcept = 0;
  [[nodiscard]] virtual AttemptResult exchange(
      RequestIdentity identity, Lane lane,
      std::span<const frame::Byte> request,
      std::uint64_t deadline_unix_nanos,
      std::uint64_t now_unix_nanos) noexcept = 0;
};

struct SubmitResult {
  TransportErrc error{TransportErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == TransportErrc::none;
  }
};

struct PumpResult {
  std::size_t work{};
  std::size_t attempts{};
  std::size_t completions{};
  std::size_t retries{};
  bool connected{};
};

// PersistentTransport is intentionally reactor-owned rather than internally
// threaded. Every pump call does bounded work, making memory and scheduling
// behavior deterministic under a stalled or disconnected peer.
class PersistentTransport {
 public:
  explicit PersistentTransport(Peer& peer, Config config = {});
  ~PersistentTransport();

  PersistentTransport(const PersistentTransport&) = delete;
  PersistentTransport& operator=(const PersistentTransport&) = delete;
  PersistentTransport(PersistentTransport&&) noexcept;
  PersistentTransport& operator=(PersistentTransport&&) noexcept;

  [[nodiscard]] SubmitResult submit(RequestView request,
                                    std::uint64_t now_unix_nanos);
  [[nodiscard]] PumpResult pump(std::uint64_t now_unix_nanos,
                                std::size_t maximum_work);
  [[nodiscard]] bool cancel(RequestIdentity identity) noexcept;

  void force_disconnect() noexcept;
  [[nodiscard]] std::size_t grant_credits(Lane lane,
                                           std::size_t credits) noexcept;

  [[nodiscard]] bool connected() const noexcept;
  [[nodiscard]] std::size_t queued_requests(Lane lane) const noexcept;
  [[nodiscard]] std::size_t allocated_bytes(Lane lane) const noexcept;
  [[nodiscard]] std::size_t available_credits(Lane lane) const noexcept;

 private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::rpc::transport
