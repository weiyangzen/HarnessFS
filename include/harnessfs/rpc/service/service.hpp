#pragma once

#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string_view>
#include <vector>

namespace harnessfs::rpc::tls {
class ServerGate;
}  // namespace harnessfs::rpc::tls

namespace harnessfs::rpc::service {

// Private passkey minted exclusively by authenticated TLS 1.3 sessions via
// rpc::tls::ServerGate. Unconstructible and unmovable by any other caller.
class DispatchPasskey {
 public:
  ~DispatchPasskey() noexcept {}
  DispatchPasskey(const DispatchPasskey&) = delete;
  DispatchPasskey& operator=(const DispatchPasskey&) = delete;
  DispatchPasskey& operator=(DispatchPasskey&&) = delete;

 private:
  explicit DispatchPasskey() noexcept = default;
  DispatchPasskey(DispatchPasskey&&) noexcept {}

  friend class harnessfs::rpc::tls::ServerGate;
};

enum class ServiceErrc {
  none = 0,
  unavailable,
  overloaded,
  no_common_version,
  not_connected,
  malformed_frame,
  deadline_exceeded,
  unknown_operation,
  handler_failed,
  shutting_down,
  invalid_response,
};

constexpr std::string_view to_string(ServiceErrc error) noexcept {
  switch (error) {
    case ServiceErrc::none:
      return "none";
    case ServiceErrc::unavailable:
      return "unavailable";
    case ServiceErrc::overloaded:
      return "overloaded";
    case ServiceErrc::no_common_version:
      return "no_common_version";
    case ServiceErrc::not_connected:
      return "not_connected";
    case ServiceErrc::malformed_frame:
      return "malformed_frame";
    case ServiceErrc::deadline_exceeded:
      return "deadline_exceeded";
    case ServiceErrc::unknown_operation:
      return "unknown_operation";
    case ServiceErrc::handler_failed:
      return "handler_failed";
    case ServiceErrc::shutting_down:
      return "shutting_down";
    case ServiceErrc::invalid_response:
      return "invalid_response";
  }
  return "unknown";
}

struct ServiceError {
  ServiceErrc code{ServiceErrc::none};
  frame::FrameError frame_error{};
};

struct HandlerResult {
  std::optional<frame::Bytes> payload;
  ServiceErrc error{ServiceErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return payload.has_value();
  }

  static HandlerResult success(frame::Bytes value);
  static HandlerResult failure(ServiceErrc error);
};

using Handler = std::function<HandlerResult(
    const frame::Frame&, std::stop_token)>;

class Dispatcher {
 public:
  explicit Dispatcher(std::size_t maximum_handlers = 256);

  [[nodiscard]] bool register_handler(frame::Identifier operation,
                                      Handler handler);
  [[nodiscard]] HandlerResult dispatch(const frame::Frame& request,
                                       std::stop_token stop) const;
  [[nodiscard]] std::size_t size() const noexcept;

 private:
  struct Entry {
    frame::Identifier operation;
    Handler handler;
  };

  std::size_t maximum_handlers_;
  std::vector<Entry> entries_;
};

struct WireResult {
  std::optional<frame::Bytes> bytes;
  ServiceError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return bytes.has_value();
  }
};

struct ConnectResult {
  std::optional<version::Version> selected;
  ServiceError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return selected.has_value();
  }
};

class Endpoint {
 public:
  virtual ~Endpoint() = default;
  [[nodiscard]] virtual ConnectResult connect(version::Range peer) = 0;
  [[nodiscard]] virtual WireResult exchange(frame::Bytes request) = 0;
};

class Server {
 public:
  Server(Dispatcher dispatcher,
         version::Range supported = version::kSupported,
         std::size_t maximum_payload = frame::kMaximumPayload);

  [[nodiscard]] ConnectResult negotiate(version::Range peer) const noexcept;
  [[nodiscard]] WireResult dispatch(DispatchPasskey passkey,
                                    std::span<const frame::Byte> request,
                                    std::uint64_t now_unix_nanos,
                                    std::stop_token stop = {}) const;
  [[nodiscard]] version::Range supported_versions() const noexcept;
  [[nodiscard]] std::size_t maximum_payload() const noexcept;

 private:
  Dispatcher dispatcher_;
  version::Range supported_;
  std::size_t maximum_payload_;
};

struct CallResult {
  std::optional<frame::Frame> response;
  ServiceError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return response.has_value();
  }
};

class LoopbackClient {
 public:
  explicit LoopbackClient(Endpoint& endpoint,
                          version::Range supported = version::kSupported);

  [[nodiscard]] ConnectResult connect();
  [[nodiscard]] bool connected() const noexcept;
  [[nodiscard]] std::optional<version::Version> selected_version() const
      noexcept;
  [[nodiscard]] CallResult call(frame::Frame request);

 private:
  Endpoint& endpoint_;
  version::Range supported_;
  std::optional<version::Version> selected_;
};

[[nodiscard]] std::uint64_t system_now_unix_nanos() noexcept;

}  // namespace harnessfs::rpc::service
