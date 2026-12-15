#pragma once

#include "harnessfs/platform/ports/metrics_and_budget_port.hpp"
#include "harnessfs/platform/ports/port_types.hpp"
#include "harnessfs/platform/ports/rpc_transport_port.hpp"
#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/tls/mtls.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::rpc::transport {

struct LaneBudgetConfig {
  std::size_t maximum_requests{128};
  std::size_t maximum_bytes{2U * 1024U * 1024U};
  std::size_t initial_credits{32};
  std::size_t maximum_credits{128};
  bool replenish_credit_on_reply{true};
};

struct MtlsTransportConfig {
  LaneBudgetConfig control{128, 2U * 1024U * 1024U, 32, 128, true};
  LaneBudgetConfig data{32, 32U * 1024U * 1024U, 8, 32, true};
  LaneBudgetConfig external_ingress_isolated{16, 4U * 1024U * 1024U, 4, 16, true};
  std::uint32_t maximum_control_burst{8};
  std::size_t maximum_payload{frame::kMaximumPayload};
  std::uint32_t io_timeout_ms{5000};
  tls::MtlsCredentials credentials{};
  tls::AuthenticationPolicy policy{};
  version::Range supported_versions{version::kSupported};
  std::function<frame::Identifier(std::uint16_t)> operation_mapper{};
  std::function<std::uint64_t()> clock_unix_seconds{};
};

// Concrete implementation of platform::ports::RpcTransportPort backed by real
// OpenSSL 3 mTLS 1.3 TCP sockets, lane-isolated queues and credit pools,
// MetricsAndBudgetPort pre-allocation overload enforcement, and immediate
// issuer/serial socket teardown.
class MtlsRpcTransport final : public platform::ports::RpcTransportPort {
 public:
  explicit MtlsRpcTransport(
      MtlsTransportConfig config,
      platform::ports::MetricsAndBudgetPort* budget_port = nullptr);
  ~MtlsRpcTransport() override;

  MtlsRpcTransport(const MtlsRpcTransport&) = delete;
  MtlsRpcTransport& operator=(const MtlsRpcTransport&) = delete;

  void register_peer(const platform::ports::Uuid& peer_uuid, std::string host,
                     std::uint16_t port);
  void attach_server(tls::MtlsServer* server);
  [[nodiscard]] bool commit_policy(tls::AuthenticationPolicy policy);

  [[nodiscard]] platform::ports::Status submit(
      const platform::ports::RpcRequestView& request,
      platform::ports::RpcCompletionSink* sink) override;
  [[nodiscard]] platform::ports::Status cancel(
      const platform::ports::RpcRequestIdentity& identity) override;
  [[nodiscard]] platform::ports::Result<std::size_t> pump(
      std::uint64_t now_ns, std::size_t max_work) override;
  [[nodiscard]] bool is_peer_connected(
      const platform::ports::Uuid& peer_uuid) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RpcPeerStats>
  peer_stats(const platform::ports::Uuid& peer_uuid) const override;
  [[nodiscard]] platform::ports::Status grant_credits(
      const platform::ports::Uuid& peer_uuid, platform::ports::RpcLane lane,
      std::size_t credits) override;
  [[nodiscard]] platform::ports::Status close_connections_for_issuer(
      const platform::ports::Digest256& issuer_id) override;
  [[nodiscard]] platform::ports::Status close_connections_for_serial(
      std::span<const platform::ports::Byte> cert_serial) override;

  [[nodiscard]] std::size_t queued_requests(
      const platform::ports::Uuid& peer_uuid,
      platform::ports::RpcLane lane) const noexcept;
  [[nodiscard]] std::size_t reserved_bytes() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::rpc::transport
