#include "harnessfs/rpc/transport/mtls_transport.hpp"

#include "harnessfs/platform/crypto/types.hpp"
#include "harnessfs/rpc/service/service.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <iterator>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace harnessfs::rpc::transport {
namespace {

namespace ports = harnessfs::platform::ports;

bool is_all_zero(const ports::Uuid& id) noexcept {
  return std::all_of(id.begin(), id.end(),
                     [](ports::Byte b) { return b == 0; });
}

bool valid_lane_cfg(const LaneBudgetConfig& cfg) noexcept {
  return cfg.maximum_requests != 0 && cfg.maximum_bytes != 0 &&
         cfg.maximum_credits != 0 &&
         cfg.initial_credits <= cfg.maximum_credits;
}

frame::Identifier default_op_id(std::uint16_t message_type,
                                ports::RpcLane lane) noexcept {
  frame::Identifier id{'h', 'f', 's', '-', 'r', 'p', 'c', '-',
                       static_cast<frame::Byte>(message_type & 0xFFU),
                       static_cast<frame::Byte>((message_type >> 8U) & 0xFFU),
                       static_cast<frame::Byte>(lane), 0, 0, 0, 0, 1};
  return id;
}

ports::PortErrc map_service_errc(service::ServiceErrc err) noexcept {
  switch (err) {
    case service::ServiceErrc::none:
      return ports::PortErrc::none;
    case service::ServiceErrc::overloaded:
      return ports::PortErrc::overloaded;
    case service::ServiceErrc::deadline_exceeded:
      return ports::PortErrc::deadline_exceeded;
    case service::ServiceErrc::unavailable:
    case service::ServiceErrc::shutting_down:
    case service::ServiceErrc::not_connected:
      return ports::PortErrc::unavailable;
    case service::ServiceErrc::malformed_frame:
    case service::ServiceErrc::invalid_response:
      return ports::PortErrc::corrupt_data;
    case service::ServiceErrc::no_common_version:
      return ports::PortErrc::unsupported_feature;
    case service::ServiceErrc::unknown_operation:
    case service::ServiceErrc::handler_failed:
      return ports::PortErrc::io_error;
  }
  return ports::PortErrc::io_error;
}

}  // namespace

struct MtlsRpcTransport::Impl {
  struct PendingRequest {
    ports::RpcRequestIdentity identity{};
    ports::RpcLane lane{ports::RpcLane::control};
    std::uint16_t message_type{};
    std::uint64_t required_features{};
    std::uint64_t deadline_ns{};
    std::size_t reserved_charge{};
    frame::Bytes wire;
    ports::RpcCompletionSink* sink{nullptr};
  };

  struct LaneQueue {
    explicit LaneQueue(const LaneBudgetConfig& cfg)
        : config(cfg), credits(cfg.initial_credits) {}

    LaneBudgetConfig config{};
    std::size_t credits{};
    std::size_t queued_bytes{};
    std::deque<PendingRequest> pending;
    std::shared_ptr<tls::MtlsConnection> conn;
  };

  struct PeerEntry {
    PeerEntry(std::string h, std::uint16_t p, const MtlsTransportConfig& cfg)
        : host(std::move(h)),
          port(p),
          control(cfg.control),
          data(cfg.data),
          external(cfg.external_ingress_isolated) {}

    std::string host;
    std::uint16_t port{0};
    LaneQueue control;
    LaneQueue data;
    LaneQueue external;

    LaneQueue& lane_state(ports::RpcLane lane) noexcept {
      switch (lane) {
        case ports::RpcLane::control:
          return control;
        case ports::RpcLane::data:
          return data;
        case ports::RpcLane::external_ingress_isolated:
          return external;
      }
      return data;
    }

    const LaneQueue& lane_state(ports::RpcLane lane) const noexcept {
      switch (lane) {
        case ports::RpcLane::control:
          return control;
        case ports::RpcLane::data:
          return data;
        case ports::RpcLane::external_ingress_isolated:
          return external;
      }
      return data;
    }
  };

  struct CompletionCallback {
    ports::RpcCompletionSink* sink{nullptr};
    ports::RpcCompletion completion{};
  };

  Impl(MtlsTransportConfig cfg, ports::MetricsAndBudgetPort* budget)
      : config_(std::move(cfg)), budget_port_(budget) {}

  ~Impl() {
    std::vector<CompletionCallback> callbacks;
    std::vector<std::shared_ptr<tls::MtlsConnection>> to_close;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      for (auto& [uuid, peer] : peers_) {
        for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                          ports::RpcLane::external_ingress_isolated}) {
          auto& lq = peer.lane_state(lane);
          if (lq.conn) {
            to_close.push_back(std::move(lq.conn));
          }
          drain_lane_locked(lq, ports::PortErrc::cancelled, callbacks);
        }
      }
    }
    for (auto& c : to_close) {
      c->request_close(false);
    }
    dispatch_callbacks(callbacks);
  }

  static void dispatch_callbacks(std::vector<CompletionCallback>& callbacks) {
    for (auto& cb : callbacks) {
      if (cb.sink != nullptr) {
        cb.sink->on_rpc_completion(std::move(cb.completion));
      }
    }
  }

  void release_charge(std::size_t charge) noexcept {
    if (charge == 0) return;
    if (budget_port_ != nullptr) budget_port_->memory_budget().release_bytes(charge);
    total_reserved_bytes_ = total_reserved_bytes_ >= charge ? total_reserved_bytes_ - charge : 0;
  }

  void drain_lane_locked(LaneQueue& lq, ports::PortErrc status,
                         std::vector<CompletionCallback>& callbacks) {
    while (!lq.pending.empty()) {
      auto req = std::move(lq.pending.front());
      lq.pending.pop_front();
      lq.queued_bytes = lq.queued_bytes >= req.reserved_charge ? lq.queued_bytes - req.reserved_charge : 0;
      release_charge(req.reserved_charge);
      callbacks.push_back({req.sink, {req.identity, status, req.message_type, {}}});
    }
  }

  bool is_revoked_locked(const std::array<std::uint8_t, 32>& issuer_fp,
                         std::span<const std::uint8_t> serial) const noexcept {
    for (const auto& fp : config_.policy.revoked_issuers) {
      if (platform::crypto::constant_time_equal(issuer_fp, fp)) return true;
    }
    if (!serial.empty()) {
      for (const auto& s : config_.policy.revoked_serials) {
        if (s.size() == serial.size() && platform::crypto::constant_time_equal(serial, s)) return true;
      }
    }
    return false;
  }

  ports::Status submit(const ports::RpcRequestView& request,
                       ports::RpcCompletionSink* sink) {
    if (sink == nullptr || request.identity.sequence == 0 ||
        is_all_zero(request.identity.peer_uuid) ||
        is_all_zero(request.identity.client_id) || request.deadline_ns == 0) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid RPC request view");
    }
    if (!valid_lane_cfg(config_.control) || !valid_lane_cfg(config_.data) ||
        !valid_lane_cfg(config_.external_ingress_isolated) ||
        config_.maximum_payload == 0 || config_.maximum_payload > frame::kMaximumPayload) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid transport config");
    }
    if (request.payload.size() > config_.maximum_payload) {
      return ports::Status::failure(ports::PortErrc::invalid_argument,
                                    "payload exceeds maximum_payload", request.payload.size());
    }
    const std::size_t charge = frame::kHeaderSize + request.payload.size() + frame::kPayloadChecksumSize;
    std::unique_lock<std::mutex> lock(mutex_);
    auto peer_it = peers_.find(request.identity.peer_uuid);
    if (peer_it == peers_.end()) {
      return ports::Status::failure(ports::PortErrc::not_found, "unregistered peer");
    }
    auto& peer = peer_it->second;
    for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                      ports::RpcLane::external_ingress_isolated}) {
      for (const auto& existing : peer.lane_state(lane).pending) {
        if (existing.identity == request.identity) {
          return ports::Status::failure(ports::PortErrc::already_exists, "duplicate request identity");
        }
      }
    }
    LaneQueue& lq = peer.lane_state(request.lane);
    if (lq.pending.size() >= lq.config.maximum_requests ||
        lq.queued_bytes + charge > lq.config.maximum_bytes) {
      return ports::Status::failure(ports::PortErrc::overloaded, "lane queue budget exhausted");
    }
    // Reserve memory budget STRICTLY BEFORE allocating any buffer or frame.
    if (budget_port_ != nullptr) {
      const auto mem_res = budget_port_->memory_budget().try_reserve_bytes(charge);
      if (!mem_res.ok()) {
        return ports::Status::failure(ports::PortErrc::overloaded, "memory budget overloaded", charge);
      }
    }
    frame::Frame f;
    f.header.protocol = version::kCurrent;
    f.header.message_type = frame::MessageType::request;
    f.header.flags = 0;
    f.header.cluster_epoch = request.required_features != 0 ? request.required_features : 1ULL;
    f.header.operation_id = config_.operation_mapper
                                ? config_.operation_mapper(request.message_type)
                                : default_op_id(request.message_type, request.lane);
    f.header.deadline_unix_nanos = request.deadline_ns;
    f.header.session_id = request.identity.client_id;
    f.header.write_epoch = request.identity.sequence;
    f.header.object_generation = static_cast<std::uint64_t>(request.lane);
    f.header.payload_length = static_cast<std::uint32_t>(request.payload.size());
    f.payload.assign(request.payload.begin(), request.payload.end());

    const auto encoded = frame::encode(f, config_.maximum_payload);
    if (!encoded) {
      if (budget_port_ != nullptr) budget_port_->memory_budget().release_bytes(charge);
      return ports::Status::failure(ports::PortErrc::invalid_argument, "failed to encode HFSR frame");
    }
    PendingRequest pending{request.identity, request.lane, request.message_type,
                           request.required_features, request.deadline_ns, charge,
                           std::move(*encoded.bytes), sink};
    lq.queued_bytes += charge;
    total_reserved_bytes_ += charge;
    lq.pending.push_back(std::move(pending));
    return ports::Status::success();
  }

  ports::Status cancel(const ports::RpcRequestIdentity& identity) {
    CompletionCallback cb{};
    bool found = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      auto it = peers_.find(identity.peer_uuid);
      if (it == peers_.end()) return ports::Status::failure(ports::PortErrc::not_found, "unknown peer");
      for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                        ports::RpcLane::external_ingress_isolated}) {
        auto& lq = it->second.lane_state(lane);
        for (auto rit = lq.pending.begin(); rit != lq.pending.end(); ++rit) {
          if (rit->identity == identity) {
            auto req = std::move(*rit);
            lq.pending.erase(rit);
            lq.queued_bytes = lq.queued_bytes >= req.reserved_charge ? lq.queued_bytes - req.reserved_charge : 0;
            release_charge(req.reserved_charge);
            cb = {req.sink, {req.identity, ports::PortErrc::cancelled, req.message_type, {}}};
            found = true;
            break;
          }
        }
        if (found) break;
      }
    }
    if (!found) return ports::Status::failure(ports::PortErrc::not_found, "request not found");
    if (cb.sink != nullptr) cb.sink->on_rpc_completion(std::move(cb.completion));
    return ports::Status::success();
  }

  ports::Result<std::size_t> pump(std::uint64_t now_ns, std::size_t max_work) {
    std::size_t work = 0;
    std::vector<CompletionCallback> callbacks;

    // Step 1: Expire deadlines and drop any revoked connections.
    {
      std::lock_guard<std::mutex> lock(mutex_);
      for (auto& [uuid, peer] : peers_) {
        for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                          ports::RpcLane::external_ingress_isolated}) {
          auto& lq = peer.lane_state(lane);
          if (lq.conn) {
            if (is_revoked_locked(lq.conn->issuer_fingerprint(),
                                  lq.conn->serial())) {
              lq.conn->request_close(true);
              lq.conn.reset();
              drain_lane_locked(lq, ports::PortErrc::revoked_key, callbacks);
            } else if (!lq.conn->is_open()) {
              lq.conn.reset();
            }
          }
          for (auto it = lq.pending.begin();
               it != lq.pending.end() && work < max_work;) {
            if (it->deadline_ns <= now_ns) {
              auto req = std::move(*it);
              it = lq.pending.erase(it);
              if (lq.queued_bytes >= req.reserved_charge) {
                lq.queued_bytes -= req.reserved_charge;
              } else {
                lq.queued_bytes = 0;
              }
              release_charge(req.reserved_charge);
              callbacks.push_back(
                  {req.sink,
                   {req.identity, ports::PortErrc::deadline_exceeded,
                    req.message_type, {}}});
              ++work;
            } else {
              ++it;
            }
          }
        }
      }
    }
    dispatch_callbacks(callbacks);
    callbacks.clear();

    // Step 2: Execute bounded mTLS 1.3 RPC work across peers, enforcing strict
    // control-lane priority and bounded control burst.
    while (work < max_work) {
      std::optional<PendingRequest> chosen;
      std::string host;
      std::uint16_t port = 0;
      std::shared_ptr<tls::MtlsConnection> conn;
      tls::MtlsClient::Config client_cfg;
      std::uint64_t now_sec = 0;

      {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::size_t n = peers_.size();
        if (n > 0) {
          bool any_bulk_ready = false;
          for (const auto& [uuid, peer] : peers_) {
            (void)uuid;
            if ((!peer.data.pending.empty() && peer.data.credits > 0) ||
                (!peer.external.pending.empty() && peer.external.credits > 0)) {
              any_bulk_ready = true;
              break;
            }
          }
          struct Pick {
            std::map<ports::Uuid, PeerEntry>::iterator it;
            std::optional<ports::RpcLane> lane;
          };
          auto select_rr = [&](std::size_t& cursor, bool want_ctrl) -> Pick {
            const std::size_t start = cursor % n;
            auto it = peers_.begin();
            std::advance(it, static_cast<std::ptrdiff_t>(start));
            for (std::size_t step = 0; step < n; ++step) {
              const std::size_t idx = (start + step) % n;
              auto& p = it->second;
              if (want_ctrl) {
                if (!p.control.pending.empty() && p.control.credits > 0) {
                  cursor = (idx + 1U) % n;
                  return {it, ports::RpcLane::control};
                }
              } else {
                if (!p.data.pending.empty() && p.data.credits > 0) {
                  cursor = (idx + 1U) % n;
                  return {it, ports::RpcLane::data};
                }
                if (!p.external.pending.empty() && p.external.credits > 0) {
                  cursor = (idx + 1U) % n;
                  return {it, ports::RpcLane::external_ingress_isolated};
                }
              }
              if (++it == peers_.end()) it = peers_.begin();
            }
            return {peers_.end(), std::nullopt};
          };

          Pick pick{peers_.end(), std::nullopt};
          const std::uint32_t burst_cap =
              std::max<std::uint32_t>(1U, config_.maximum_control_burst);
          if (!any_bulk_ready || consecutive_control_ < burst_cap) {
            pick = select_rr(rr_ctrl_cursor_, true);
          }
          if (!pick.lane && any_bulk_ready) {
            pick = select_rr(rr_bulk_cursor_, false);
          }
          if (pick.lane) {
            auto& peer = pick.it->second;
            LaneQueue& lq = peer.lane_state(*pick.lane);
            chosen = std::move(lq.pending.front());
            lq.pending.pop_front();
            if (lq.queued_bytes >= chosen->reserved_charge) {
              lq.queued_bytes -= chosen->reserved_charge;
            } else {
              lq.queued_bytes = 0;
            }
            --lq.credits;
            if (*pick.lane == ports::RpcLane::control) {
              ++consecutive_control_;
            } else {
              consecutive_control_ = 0;
            }
            host = peer.host;
            port = peer.port;
            conn = lq.conn;
            client_cfg.credentials = config_.credentials;
            client_cfg.policy = config_.policy;
            client_cfg.supported_versions = config_.supported_versions;
            client_cfg.connect_timeout_ms = config_.io_timeout_ms;
            now_sec = config_.clock_unix_seconds
                          ? config_.clock_unix_seconds()
                          : (now_ns / 1'000'000'000ULL);
          }
        }
      }

      if (!chosen) {
        break;
      }

      ++work;
      const auto t0 = std::chrono::steady_clock::now();
      ports::PortErrc final_status = ports::PortErrc::none;
      ports::Bytes response_payload;

      if (!conn || !conn->is_open()) {
        auto [new_conn, conn_err] =
            tls::MtlsClient::connect(host, port, client_cfg, now_sec);
        if (!conn_err || !new_conn) {
          if (conn_err.code == tls::MtlsErrc::auth_failed &&
              (conn_err.auth_code == tls::AuthErrc::revoked_certificate ||
               conn_err.auth_code ==
                   tls::AuthErrc::untrusted_certificate_authority ||
               conn_err.auth_code ==
                   tls::AuthErrc::retired_certificate_authority)) {
            final_status = ports::PortErrc::revoked_key;
          } else if (conn_err.code == tls::MtlsErrc::auth_failed ||
                     conn_err.code == tls::MtlsErrc::tls_handshake_failed) {
            final_status = ports::PortErrc::unauthenticated;
          } else if (conn_err.code == tls::MtlsErrc::timeout) {
            final_status = ports::PortErrc::deadline_exceeded;
          } else {
            final_status = ports::PortErrc::unavailable;
          }
        } else {
          conn = std::move(new_conn);
          std::lock_guard<std::mutex> lock(mutex_);
          if (is_revoked_locked(conn->issuer_fingerprint(), conn->serial())) {
            conn->request_close(true);
            conn.reset();
            final_status = ports::PortErrc::revoked_key;
          } else {
            auto pit = peers_.find(chosen->identity.peer_uuid);
            if (pit != peers_.end()) {
              pit->second.lane_state(chosen->lane).conn = conn;
            }
          }
        }
      }

      if (final_status == ports::PortErrc::none && conn) {
        auto [reply_bytes, ex_err] =
            conn->exchange_packet(chosen->wire, config_.io_timeout_ms);
        if (!ex_err || !reply_bytes) {
          std::lock_guard<std::mutex> lock(mutex_);
          auto pit = peers_.find(chosen->identity.peer_uuid);
          if (pit != peers_.end()) {
            auto& lq = pit->second.lane_state(chosen->lane);
            if (lq.conn == conn) {
              lq.conn.reset();
            }
          }
          conn->request_close(ex_err.code == tls::MtlsErrc::revoked);
          if (ex_err.code == tls::MtlsErrc::revoked) {
            final_status = ports::PortErrc::revoked_key;
          } else if (ex_err.code == tls::MtlsErrc::timeout) {
            final_status = ports::PortErrc::deadline_exceeded;
          } else {
            final_status = ports::PortErrc::unavailable;
          }
        } else {
          const auto decoded =
              frame::decode(*reply_bytes, config_.supported_versions,
                            config_.maximum_payload);
          if (!decoded) {
            final_status = ports::PortErrc::corrupt_data;
          } else {
            const auto& rh = decoded.frame->header;
            if (rh.session_id != chosen->identity.client_id ||
                rh.write_epoch != chosen->identity.sequence ||
                rh.object_generation != static_cast<std::uint64_t>(chosen->lane)) {
              final_status = ports::PortErrc::corrupt_data;
            } else if (rh.message_type == frame::MessageType::error) {
              const auto svc_code =
                  decoded.frame->payload.empty()
                      ? service::ServiceErrc::handler_failed
                      : static_cast<service::ServiceErrc>(
                            decoded.frame->payload[0]);
              final_status = map_service_errc(svc_code);
            } else if (rh.message_type != frame::MessageType::response) {
              final_status = ports::PortErrc::corrupt_data;
            } else {
              response_payload = std::move(decoded.frame->payload);
              final_status = ports::PortErrc::none;
            }
          }
        }
      }

      const auto t1 = std::chrono::steady_clock::now();
      const auto elapsed_ns = static_cast<std::uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
              .count());

      {
        std::lock_guard<std::mutex> lock(mutex_);
        release_charge(chosen->reserved_charge);
        auto pit = peers_.find(chosen->identity.peer_uuid);
        if (pit != peers_.end()) {
          auto& lq = pit->second.lane_state(chosen->lane);
          if (final_status == ports::PortErrc::none &&
              lq.config.replenish_credit_on_reply &&
              lq.credits < lq.config.maximum_credits) {
            ++lq.credits;
          }
        }
      }

      if (budget_port_ != nullptr) {
        (void)budget_port_->metrics().observe_workload(
            chosen->lane == ports::RpcLane::control
                ? ports::WorkloadKind::metadata
                : ports::WorkloadKind::write,
            elapsed_ns, chosen->wire.size(), response_payload.size());
      }

      if (chosen->sink != nullptr) {
        chosen->sink->on_rpc_completion(
            {chosen->identity, final_status, chosen->message_type,
             std::move(response_payload)});
      }
    }

    return ports::Result<std::size_t>::success(work);
  }

  bool is_peer_connected(const ports::Uuid& peer_uuid) const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.find(peer_uuid);
    if (it == peers_.end()) {
      return false;
    }
    const auto& p = it->second;
    return (p.control.conn && p.control.conn->is_open()) ||
           (p.data.conn && p.data.conn->is_open()) ||
           (p.external.conn && p.external.conn->is_open());
  }

  ports::Result<ports::RpcPeerStats> peer_stats(
      const ports::Uuid& peer_uuid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.find(peer_uuid);
    if (it == peers_.end()) {
      return ports::Result<ports::RpcPeerStats>::failure(
          ports::PortErrc::not_found, "unknown peer");
    }
    const auto& p = it->second;
    ports::RpcPeerStats stats;
    stats.active_control_streams = p.control.pending.size();
    stats.active_data_streams = p.data.pending.size();
    stats.control_credits = p.control.credits;
    stats.data_credits = p.data.credits;
    const bool ctrl_open = p.control.conn && p.control.conn->is_open();
    const bool data_open = p.data.conn && p.data.conn->is_open();
    const bool ext_open = p.external.conn && p.external.conn->is_open();
    stats.connected = ctrl_open || data_open || ext_open;
    stats.mtls_verified = stats.connected;
    return ports::Result<ports::RpcPeerStats>::success(stats);
  }

  ports::Status grant_credits(const ports::Uuid& peer_uuid,
                              ports::RpcLane lane, std::size_t credits) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.find(peer_uuid);
    if (it == peers_.end()) {
      return ports::Status::failure(ports::PortErrc::not_found, "unknown peer");
    }
    auto& lq = it->second.lane_state(lane);
    const std::size_t room = lq.config.maximum_credits - lq.credits;
    lq.credits += std::min(room, credits);
    return ports::Status::success();
  }

  ports::Status close_connections_for_issuer(const ports::Digest256& issuer_id) {
    std::vector<std::shared_ptr<tls::MtlsConnection>> to_close;
    std::vector<CompletionCallback> callbacks;
    tls::MtlsServer* srv = nullptr;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      config_.policy.revoked_issuers.push_back(issuer_id);
      srv = attached_server_;
      for (auto& [uuid, peer] : peers_) {
        for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                          ports::RpcLane::external_ingress_isolated}) {
          auto& lq = peer.lane_state(lane);
          if (lq.conn &&
              platform::crypto::constant_time_equal(lq.conn->issuer_fingerprint(), issuer_id)) {
            to_close.push_back(std::move(lq.conn));
            drain_lane_locked(lq, ports::PortErrc::revoked_key, callbacks);
          }
        }
      }
    }
    for (auto& c : to_close) c->request_close(true);
    if (srv != nullptr) (void)srv->close_connections_for_issuer(issuer_id);
    dispatch_callbacks(callbacks);
    return ports::Status::success();
  }

  ports::Status close_connections_for_serial(std::span<const ports::Byte> cert_serial) {
    if (cert_serial.empty()) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "empty cert serial");
    }
    std::vector<std::shared_ptr<tls::MtlsConnection>> to_close;
    std::vector<CompletionCallback> callbacks;
    tls::MtlsServer* srv = nullptr;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      config_.policy.revoked_serials.emplace_back(cert_serial.begin(), cert_serial.end());
      srv = attached_server_;
      for (auto& [uuid, peer] : peers_) {
        for (auto lane : {ports::RpcLane::control, ports::RpcLane::data,
                          ports::RpcLane::external_ingress_isolated}) {
          auto& lq = peer.lane_state(lane);
          if (lq.conn) {
            const auto s = lq.conn->serial();
            if (s.size() == cert_serial.size() &&
                platform::crypto::constant_time_equal(s, cert_serial)) {
              to_close.push_back(std::move(lq.conn));
              drain_lane_locked(lq, ports::PortErrc::revoked_key, callbacks);
            }
          }
        }
      }
    }
    for (auto& c : to_close) c->request_close(true);
    if (srv != nullptr) (void)srv->close_connections_for_serial(cert_serial);
    dispatch_callbacks(callbacks);
    return ports::Status::success();
  }

  MtlsTransportConfig config_;
  ports::MetricsAndBudgetPort* budget_port_{nullptr};
  tls::MtlsServer* attached_server_{nullptr};
  mutable std::mutex mutex_;
  std::map<ports::Uuid, PeerEntry> peers_;
  std::size_t rr_ctrl_cursor_{0};
  std::size_t rr_bulk_cursor_{0};
  std::uint32_t consecutive_control_{0};
  std::size_t total_reserved_bytes_{0};
};

MtlsRpcTransport::MtlsRpcTransport(MtlsTransportConfig config,
                                   ports::MetricsAndBudgetPort* budget_port)
    : impl_(std::make_unique<Impl>(std::move(config), budget_port)) {}

MtlsRpcTransport::~MtlsRpcTransport() = default;

void MtlsRpcTransport::register_peer(const ports::Uuid& peer_uuid,
                                     std::string host, std::uint16_t port) {
  std::lock_guard<std::mutex> lock(impl_->mutex_);
  auto it = impl_->peers_.find(peer_uuid);
  if (it != impl_->peers_.end()) {
    it->second.host = std::move(host);
    it->second.port = port;
  } else {
    impl_->peers_.emplace(peer_uuid,
                          Impl::PeerEntry(std::move(host), port, impl_->config_));
  }
}

void MtlsRpcTransport::attach_server(tls::MtlsServer* server) {
  std::lock_guard<std::mutex> lock(impl_->mutex_);
  impl_->attached_server_ = server;
}

bool MtlsRpcTransport::commit_policy(tls::AuthenticationPolicy policy) {
  if (!tls::valid(policy)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(impl_->mutex_);
  if (policy.cluster_id != impl_->config_.policy.cluster_id ||
      policy.commit_index <= impl_->config_.policy.commit_index) {
    return false;
  }
  impl_->config_.policy = std::move(policy);
  return true;
}

ports::Status MtlsRpcTransport::submit(
    const ports::RpcRequestView& request, ports::RpcCompletionSink* sink) {
  return impl_->submit(request, sink);
}

ports::Status MtlsRpcTransport::cancel(
    const ports::RpcRequestIdentity& identity) {
  return impl_->cancel(identity);
}

ports::Result<std::size_t> MtlsRpcTransport::pump(std::uint64_t now_ns,
                                                  std::size_t max_work) {
  return impl_->pump(now_ns, max_work);
}

bool MtlsRpcTransport::is_peer_connected(
    const ports::Uuid& peer_uuid) const noexcept {
  return impl_->is_peer_connected(peer_uuid);
}

ports::Result<ports::RpcPeerStats> MtlsRpcTransport::peer_stats(
    const ports::Uuid& peer_uuid) const {
  return impl_->peer_stats(peer_uuid);
}

ports::Status MtlsRpcTransport::grant_credits(const ports::Uuid& peer_uuid,
                                              ports::RpcLane lane,
                                              std::size_t credits) {
  return impl_->grant_credits(peer_uuid, lane, credits);
}

ports::Status MtlsRpcTransport::close_connections_for_issuer(
    const ports::Digest256& issuer_id) {
  return impl_->close_connections_for_issuer(issuer_id);
}

ports::Status MtlsRpcTransport::close_connections_for_serial(
    std::span<const ports::Byte> cert_serial) {
  return impl_->close_connections_for_serial(cert_serial);
}

std::size_t MtlsRpcTransport::queued_requests(
    const ports::Uuid& peer_uuid, ports::RpcLane lane) const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex_);
  const auto it = impl_->peers_.find(peer_uuid);
  if (it == impl_->peers_.end()) {
    return 0;
  }
  return it->second.lane_state(lane).pending.size();
}

std::size_t MtlsRpcTransport::reserved_bytes() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex_);
  return impl_->total_reserved_bytes_;
}

}  // namespace harnessfs::rpc::transport
