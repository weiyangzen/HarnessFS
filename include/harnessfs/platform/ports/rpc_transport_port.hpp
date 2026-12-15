#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace harnessfs::platform::ports {

enum class RpcLane : std::uint8_t {
  control = 1,
  data = 2,
  external_ingress_isolated = 3,
};

struct RpcRequestIdentity {
  Uuid peer_uuid{};
  Uuid client_id{};
  std::uint64_t sequence{};

  friend constexpr bool operator==(const RpcRequestIdentity&,
                                   const RpcRequestIdentity&) = default;
};

struct RpcRequestView {
  RpcRequestIdentity identity{};
  RpcLane lane{RpcLane::control};
  std::uint16_t message_type{};
  std::uint64_t required_features{};
  std::uint64_t deadline_ns{};
  std::span<const Byte> payload{};
};

struct RpcCompletion {
  RpcRequestIdentity identity{};
  PortErrc status{PortErrc::none};
  std::uint16_t message_type{};
  Bytes response_payload{};

  friend bool operator==(const RpcCompletion&, const RpcCompletion&) = default;
};

struct RpcPeerStats {
  std::uint64_t active_control_streams{};
  std::uint64_t active_data_streams{};
  std::uint64_t control_credits{};
  std::uint64_t data_credits{};
  bool connected{false};
  bool mtls_verified{false};

  friend constexpr bool operator==(const RpcPeerStats&,
                                   const RpcPeerStats&) = default;
};

class RpcCompletionSink {
 public:
  virtual ~RpcCompletionSink() = default;
  virtual void on_rpc_completion(RpcCompletion completion) noexcept = 0;
};

class RpcTransportPort {
 public:
  virtual ~RpcTransportPort() = default;

  [[nodiscard]] virtual Status submit(const RpcRequestView& request,
                                      RpcCompletionSink* sink) = 0;
  [[nodiscard]] virtual Status cancel(const RpcRequestIdentity& identity) = 0;
  [[nodiscard]] virtual Result<std::size_t> pump(std::uint64_t now_ns,
                                                 std::size_t max_work) = 0;
  [[nodiscard]] virtual bool is_peer_connected(
      const Uuid& peer_uuid) const noexcept = 0;
  [[nodiscard]] virtual Result<RpcPeerStats> peer_stats(
      const Uuid& peer_uuid) const = 0;
  [[nodiscard]] virtual Status grant_credits(const Uuid& peer_uuid,
                                             RpcLane lane,
                                             std::size_t credits) = 0;
  [[nodiscard]] virtual Status close_connections_for_issuer(
      const Digest256& issuer_id) = 0;
  [[nodiscard]] virtual Status close_connections_for_serial(
      std::span<const Byte> cert_serial) = 0;
};

}  // namespace harnessfs::platform::ports
