#pragma once

#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/tls/tls.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::rpc::tls {

inline constexpr std::size_t kMaxWirePacketSize =
    frame::kMaximumEncodedSize + 256U;

struct MtlsCredentials {
  std::string ca_cert_pem;
  std::string cert_pem;
  std::string private_key_pem;
  std::vector<std::string> extra_ca_certs_pem{};
  std::vector<std::string> crl_pems{};
};

struct MtlsSessionInfo {
  std::string tls_version;
  std::string cipher_name;
  std::string alpn;
  bool session_reused{false};
  std::uint64_t tickets_received{0};
  PeerCertificate peer_cert{};
  version::Version negotiated_version{};
};

enum class MtlsErrc {
  none = 0,
  invalid_config,
  io_error,
  timeout,
  closed,
  tls_handshake_failed,
  auth_failed,
  protocol_error,
  revoked,
};

[[nodiscard]] constexpr std::string_view to_string(MtlsErrc code) noexcept {
  switch (code) {
    case MtlsErrc::none:
      return "none";
    case MtlsErrc::invalid_config:
      return "invalid_config";
    case MtlsErrc::io_error:
      return "io_error";
    case MtlsErrc::timeout:
      return "timeout";
    case MtlsErrc::closed:
      return "closed";
    case MtlsErrc::tls_handshake_failed:
      return "tls_handshake_failed";
    case MtlsErrc::auth_failed:
      return "auth_failed";
    case MtlsErrc::protocol_error:
      return "protocol_error";
    case MtlsErrc::revoked:
      return "revoked";
  }
  return "unknown";
}

struct MtlsError {
  MtlsErrc code{MtlsErrc::none};
  AuthErrc auth_code{AuthErrc::none};
  std::string detail{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return code == MtlsErrc::none;
  }
};

// Live OpenSSL 3 mTLS 1.3 connection over a non-blocking POSIX TCP socket.
// OpenSSL handles and headers are strictly encapsulated inside mtls_socket.cc.
class MtlsConnection {
 public:
  struct Impl;

  explicit MtlsConnection(std::shared_ptr<Impl> impl);
  ~MtlsConnection();

  MtlsConnection(const MtlsConnection&) = delete;
  MtlsConnection& operator=(const MtlsConnection&) = delete;
  MtlsConnection(MtlsConnection&&) noexcept = default;
  MtlsConnection& operator=(MtlsConnection&&) noexcept = default;

  [[nodiscard]] bool is_open() const noexcept;
  [[nodiscard]] const MtlsSessionInfo& info() const noexcept;
  [[nodiscard]] std::array<std::uint8_t, 32> issuer_fingerprint()
      const noexcept;
  [[nodiscard]] std::span<const std::uint8_t> serial() const noexcept;
  [[nodiscard]] int socket_fd() const noexcept;

  [[nodiscard]] MtlsError send_packet(std::span<const frame::Byte> packet,
                                      std::uint32_t timeout_ms = 5000);
  [[nodiscard]] std::pair<std::optional<frame::Bytes>, MtlsError> recv_packet(
      std::uint32_t timeout_ms = 5000);
  [[nodiscard]] std::pair<std::optional<frame::Bytes>, MtlsError>
  exchange_packet(std::span<const frame::Byte> request,
                  std::uint32_t timeout_ms = 5000);

  // Thread-safe immediate teardown: marks connection closed/revoked, wakes
  // any blocked poll() via self-pipe, and calls ::shutdown(fd, SHUT_RDWR).
  void request_close(bool revoked = false) noexcept;
  void close() noexcept;

 private:
  std::shared_ptr<Impl> impl_;
};

class MtlsClient {
 public:
  struct Config {
    MtlsCredentials credentials{};
    AuthenticationPolicy policy{};
    version::Range supported_versions{version::kSupported};
    std::uint32_t connect_timeout_ms{5000};
  };

  [[nodiscard]] static std::pair<std::shared_ptr<MtlsConnection>, MtlsError>
  connect(const std::string& host, std::uint16_t port, const Config& config,
          std::uint64_t now_unix_seconds);

  [[nodiscard]] static std::pair<std::shared_ptr<MtlsConnection>, MtlsError>
  connect(const std::string& host, std::uint16_t port, const Config& config);
};

// Real OpenSSL 3 mTLS 1.3 TCP server whose only path into
// service::Server::dispatch is ServerGate + AuthenticatedConnection.
class MtlsServer {
 public:
  struct Config {
    std::string bind_host{"127.0.0.1"};
    std::uint16_t bind_port{0};
    MtlsCredentials credentials{};
    AuthenticationPolicy policy{};
    PeerPurpose expected_peer{PeerPurpose::rpc_client};
    std::uint32_t io_timeout_ms{5000};
    std::function<std::uint64_t()> clock_unix_nanos{};
  };

  MtlsServer(service::Server& server, Config config);
  ~MtlsServer();

  MtlsServer(const MtlsServer&) = delete;
  MtlsServer& operator=(const MtlsServer&) = delete;

  [[nodiscard]] bool start();
  void stop();

  [[nodiscard]] std::uint16_t port() const noexcept;
  [[nodiscard]] bool commit_policy(AuthenticationPolicy policy);
  [[nodiscard]] AuthenticationPolicy policy() const;

  std::size_t close_connections_for_issuer(
      const std::array<std::uint8_t, 32>& issuer_id);
  std::size_t close_connections_for_serial(
      std::span<const std::uint8_t> cert_serial);

  [[nodiscard]] std::size_t active_connections() const noexcept;
  [[nodiscard]] std::uint64_t handshake_failures() const noexcept;

 private:
  struct ServerImpl;
  std::unique_ptr<ServerImpl> impl_;
};

}  // namespace harnessfs::rpc::tls
