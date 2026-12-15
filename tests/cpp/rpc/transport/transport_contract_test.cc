#include "harnessfs/platform/ports/metrics_and_budget_port.hpp"
#include "harnessfs/platform/ports/rpc_transport_port.hpp"
#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/tls/mtls.hpp"
#include "harnessfs/rpc/transport/mtls_transport.hpp"
#include "harnessfs/rpc/transport/transport.hpp"
#include "../tls/test_pki.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <iostream>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace frame = harnessfs::rpc::frame;
namespace transport = harnessfs::rpc::transport;

constexpr frame::Identifier kOperation{
    'h', 'f', 's', '-', 't', 'r', 'a', 'n', 's', 'p', 'o', 'r', 't', 0, 0, 1};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expect(transport::SubmitResult result, std::string_view message) {
  expect(static_cast<bool>(result), message);
}

frame::Identifier client_id(frame::Byte seed) {
  frame::Identifier result{};
  result.fill(seed);
  return result;
}

transport::RequestIdentity identity(frame::Byte client,
                                    std::uint64_t sequence) {
  return {client_id(client), sequence};
}

frame::Bytes request_wire(transport::RequestIdentity request,
                          std::uint64_t deadline,
                          frame::Bytes payload = {1, 2, 3, 4}) {
  frame::Frame value;
  value.header.protocol = harnessfs::rpc::version::kCurrent;
  value.header.message_type = frame::MessageType::request;
  value.header.cluster_epoch = 17;
  value.header.operation_id = kOperation;
  value.header.deadline_unix_nanos = deadline;
  value.header.session_id = request.client;
  value.header.write_epoch = 23;
  value.header.object_generation = 29;
  value.header.payload_length = static_cast<std::uint32_t>(payload.size());
  value.payload = std::move(payload);
  const auto encoded = frame::encode(value);
  if (!encoded) {
    std::cerr << "FAIL: test request did not encode\n";
    ++failures;
    return {};
  }
  return *encoded.bytes;
}

frame::Bytes response_wire(std::span<const frame::Byte> request) {
  auto decoded = frame::decode(request);
  if (!decoded) {
    return {};
  }
  decoded.frame->header.message_type = frame::MessageType::response;
  const auto encoded = frame::encode(*decoded.frame);
  return encoded ? std::move(*encoded.bytes) : frame::Bytes{};
}

transport::Config test_config() {
  transport::Config config;
  config.control = {3, 4096, 1, 4};
  config.data = {3, 4096, 1, 4};
  config.retry = {3, 1, 4};
  config.maximum_payload = 256;
  config.maximum_control_burst = 1;
  return config;
}

struct CompletionRecord {
  transport::RequestIdentity identity{};
  transport::TransportErrc error{};
  frame::Bytes response;
  std::uint32_t attempts{};
};

class Collector final : public transport::CompletionSink {
 public:
  void complete(transport::Completion completion) noexcept override {
    records.push_back({completion.identity, completion.error,
                       frame::Bytes(completion.response.begin(),
                                    completion.response.end()),
                       completion.attempts});
  }

  std::vector<CompletionRecord> records;
};

struct PeerStep {
  transport::AttemptStatus status{transport::AttemptStatus::reply};
  std::size_t returned_credits{1};
  std::optional<transport::RequestIdentity> reply_identity;
};

struct ObservedAttempt {
  transport::RequestIdentity identity{};
  transport::Lane lane{};
  frame::Bytes wire;
};

class ScriptedPeer final : public transport::Peer {
 public:
  bool connect(std::uint64_t) noexcept override {
    ++connect_calls;
    if (connect_results.empty()) {
      return true;
    }
    const bool result = connect_results.front();
    connect_results.pop_front();
    return result;
  }

  void disconnect() noexcept override { ++disconnect_calls; }

  transport::AttemptResult exchange(
      transport::RequestIdentity request_identity, transport::Lane lane,
      std::span<const frame::Byte> request, std::uint64_t,
      std::uint64_t) noexcept override {
    attempts.push_back(
        {request_identity, lane, frame::Bytes(request.begin(), request.end())});
    PeerStep step;
    if (!steps.empty()) {
      step = steps.front();
      steps.pop_front();
    } else {
      step.status = transport::AttemptStatus::fatal;
      step.returned_credits = 0;
    }
    transport::AttemptResult result;
    result.status = step.status;
    result.returned_credits = step.returned_credits;
    if (step.status == transport::AttemptStatus::reply) {
      result.reply = transport::Reply{
          step.reply_identity.value_or(request_identity), response_wire(request)};
    }
    return result;
  }

  std::deque<bool> connect_results;
  std::deque<PeerStep> steps;
  std::vector<ObservedAttempt> attempts;
  std::size_t connect_calls{};
  std::size_t disconnect_calls{};
};

transport::SubmitResult submit(transport::PersistentTransport& client,
                               transport::RequestIdentity request_identity,
                               transport::Lane lane,
                               const frame::Bytes& wire,
                               std::uint64_t deadline, Collector& collector,
                               std::uint64_t now = 10) {
  return client.submit(
      {request_identity, lane, wire, deadline, &collector}, now);
}

void put_u32(frame::Bytes& bytes, std::size_t offset, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes[offset++] = static_cast<frame::Byte>(value >> shift);
  }
}

void repair_header_crc(frame::Bytes& bytes) {
  put_u32(bytes, 84,
          frame::crc32c(std::span<const frame::Byte>(bytes).first(84)));
}

void test_reconnect_preserves_identity() {
  ScriptedPeer peer;
  peer.connect_results = {false, true};
  peer.steps = {{transport::AttemptStatus::reply, 1, std::nullopt}};
  Collector collector;
  transport::PersistentTransport client(peer, test_config());
  const auto id = identity(1, 101);
  const auto wire = request_wire(id, 100);

  expect(submit(client, id, transport::Lane::control, wire, 100, collector),
         "reconnect request is admitted");
  const auto disconnected = client.pump(10, 1);
  expect(!disconnected.connected && peer.attempts.empty(),
         "failed connect leaves request pending without an attempt");
  const auto reconnected = client.pump(11, 2);
  expect(reconnected.connected && peer.connect_calls == 2,
         "next pump reconnects persistently");
  expect(peer.attempts.size() == 1 && peer.attempts[0].identity == id &&
             peer.attempts[0].wire == wire,
         "reconnect sends the original identity and bytes");
  expect(collector.records.size() == 1 &&
             collector.records[0].error == transport::TransportErrc::none &&
             collector.records[0].identity == id,
         "reconnected request completes under its original identity");
}

void test_lost_reply_retries_same_request() {
  ScriptedPeer peer;
  peer.steps = {
      {transport::AttemptStatus::reply_lost, 1, std::nullopt},
      {transport::AttemptStatus::reply, 1, std::nullopt},
  };
  Collector collector;
  transport::PersistentTransport client(peer, test_config());
  const auto id = identity(2, 202);
  const auto wire = request_wire(id, 100);

  expect(submit(client, id, transport::Lane::control, wire, 100, collector),
         "lost-reply request is admitted");
  const auto first = client.pump(10, 2);
  expect(first.retries == 1 && collector.records.empty(),
         "unknown outcome remains pending for retry");
  const auto second = client.pump(11, 1);
  expect(second.completions == 1 && peer.attempts.size() == 2,
         "lost reply is retried once eligible");
  expect(peer.attempts[0].identity == id && peer.attempts[1].identity == id &&
             peer.attempts[0].wire == peer.attempts[1].wire,
         "lost-reply retry is byte-identical and identity-stable");
  expect(collector.records.size() == 1 &&
             collector.records[0].attempts == 2,
         "completion reports both execution attempts");
}

void test_deadline_expires_without_credit() {
  auto config = test_config();
  config.data.initial_credits = 0;
  ScriptedPeer peer;
  Collector collector;
  transport::PersistentTransport client(peer, config);
  const auto id = identity(3, 303);
  const auto wire = request_wire(id, 12);

  expect(submit(client, id, transport::Lane::data, wire, 12, collector),
         "deadline request queues while credits are exhausted");
  const auto expired = client.pump(12, 1);
  expect(expired.completions == 1 && peer.connect_calls == 0 &&
             peer.attempts.empty(),
         "deadline is enforced without connection or send credit");
  expect(collector.records.size() == 1 &&
             collector.records[0].error ==
                 transport::TransportErrc::deadline_exceeded &&
             collector.records[0].attempts == 0,
         "expired unsent request has a terminal deadline result");
  expect(client.allocated_bytes(transport::Lane::data) == 0,
         "deadline completion releases queue memory");
}

void test_disconnect_retry_and_bound() {
  ScriptedPeer peer;
  peer.steps = {
      {transport::AttemptStatus::connection_lost, 1, std::nullopt},
      {transport::AttemptStatus::reply, 1, std::nullopt},
  };
  Collector collector;
  transport::PersistentTransport client(peer, test_config());
  const auto id = identity(4, 404);
  const auto wire = request_wire(id, 100);

  expect(submit(client, id, transport::Lane::control, wire, 100, collector),
         "disconnect retry request is admitted");
  (void)client.pump(10, 2);
  expect(!client.connected() && peer.disconnect_calls == 1,
         "connection-loss result tears down the persistent connection");
  (void)client.pump(11, 2);
  expect(peer.connect_calls == 2 && collector.records.size() == 1 &&
             collector.records[0].error == transport::TransportErrc::none,
         "retry reconnects and completes after pressure clears");
  expect(peer.attempts.size() == 2 && peer.attempts[0].identity == id &&
             peer.attempts[1].identity == id,
         "disconnect retry preserves request identity");

  ScriptedPeer exhausting_peer;
  exhausting_peer.steps = {
      {transport::AttemptStatus::reply_lost, 1, std::nullopt},
      {transport::AttemptStatus::reply_lost, 1, std::nullopt},
      {transport::AttemptStatus::reply_lost, 1, std::nullopt},
  };
  Collector exhausted;
  transport::PersistentTransport bounded(exhausting_peer, test_config());
  const auto bounded_id = identity(5, 405);
  const auto bounded_wire = request_wire(bounded_id, 100);
  expect(submit(bounded, bounded_id, transport::Lane::control, bounded_wire,
                100, exhausted),
         "bounded retry request is admitted");
  (void)bounded.pump(10, 2);
  (void)bounded.pump(11, 1);
  (void)bounded.pump(13, 1);
  expect(exhausted.records.size() == 1 &&
             exhausted.records[0].error ==
                 transport::TransportErrc::retry_exhausted &&
             exhausted.records[0].attempts == 3,
         "retry policy terminates at the configured attempt bound");
}

void test_queue_saturation_rejects_before_growth() {
  const auto first_id = identity(6, 601);
  const auto second_id = identity(7, 602);
  const auto first_wire = request_wire(first_id, 100);
  const auto second_wire = request_wire(second_id, 100);
  auto config = test_config();
  config.control.maximum_requests = 1;
  config.control.maximum_bytes = first_wire.size() + second_wire.size();
  config.control.initial_credits = 0;
  ScriptedPeer peer;
  Collector collector;
  transport::PersistentTransport client(peer, config);

  expect(submit(client, first_id, transport::Lane::control, first_wire, 100,
                collector),
         "first bounded-queue request is admitted");
  const std::size_t bytes_before =
      client.allocated_bytes(transport::Lane::control);
  const auto saturated = submit(client, second_id, transport::Lane::control,
                                second_wire, 100, collector);
  expect(!saturated && saturated.error ==
                           transport::TransportErrc::control_overloaded,
         "full control queue rejects overload");
  expect(client.queued_requests(transport::Lane::control) == 1 &&
             client.allocated_bytes(transport::Lane::control) == bytes_before,
         "queue rejection performs no transport allocation growth");
  expect(client.cancel(first_id), "saturation fixture request can be cancelled");

  auto byte_config = test_config();
  byte_config.data.maximum_requests = 3;
  byte_config.data.maximum_bytes = first_wire.size();
  byte_config.data.initial_credits = 0;
  ScriptedPeer byte_peer;
  Collector byte_collector;
  transport::PersistentTransport byte_bounded(byte_peer, byte_config);
  expect(submit(byte_bounded, first_id, transport::Lane::data, first_wire, 100,
                byte_collector),
         "first byte-bounded request is admitted");
  const std::size_t byte_limit_before =
      byte_bounded.allocated_bytes(transport::Lane::data);
  const auto byte_saturated = submit(byte_bounded, second_id,
                                     transport::Lane::data, second_wire, 100,
                                     byte_collector);
  expect(!byte_saturated && byte_saturated.error ==
                                transport::TransportErrc::data_overloaded &&
             byte_bounded.allocated_bytes(transport::Lane::data) ==
                 byte_limit_before,
         "byte saturation rejects data before allocation growth");
  expect(byte_bounded.cancel(first_id),
         "byte-saturation fixture request can be cancelled");
}

void test_credit_exhaustion_is_lane_local() {
  auto config = test_config();
  config.data.initial_credits = 0;
  ScriptedPeer peer;
  peer.steps = {
      {transport::AttemptStatus::reply, 1, std::nullopt},
      {transport::AttemptStatus::reply, 1, std::nullopt},
  };
  Collector collector;
  transport::PersistentTransport client(peer, config);
  const auto data_id = identity(8, 801);
  const auto control_id = identity(9, 901);
  const auto data_wire = request_wire(data_id, 100);
  const auto control_wire = request_wire(control_id, 100);

  expect(submit(client, data_id, transport::Lane::data, data_wire, 100,
                collector) &&
             submit(client, control_id, transport::Lane::control, control_wire,
                    100, collector),
         "requests in both credit domains are admitted");
  (void)client.pump(10, 2);
  expect(peer.attempts.size() == 1 &&
             peer.attempts[0].lane == transport::Lane::control &&
             client.queued_requests(transport::Lane::data) == 1,
         "data credit exhaustion cannot stall the control queue");
  expect(client.grant_credits(transport::Lane::data, 1) == 1,
         "data credit grant clears send pressure");
  (void)client.pump(10, 1);
  expect(peer.attempts.size() == 2 &&
             peer.attempts[1].lane == transport::Lane::data &&
             collector.records.size() == 2,
         "queued data makes bounded progress after a credit grant");
}

void test_oversized_declared_length_rejects_before_copy() {
  auto config = test_config();
  config.maximum_payload = 16;
  ScriptedPeer peer;
  Collector collector;
  transport::PersistentTransport client(peer, config);
  const auto id = identity(10, 1001);
  auto hostile = request_wire(id, 100);
  put_u32(hostile, 80, 17);
  repair_header_crc(hostile);

  const std::size_t before = client.allocated_bytes(transport::Lane::data);
  const auto rejected =
      submit(client, id, transport::Lane::data, hostile, 100, collector);
  expect(!rejected && rejected.error ==
                          transport::TransportErrc::request_too_large,
         "oversized fixed-header length is rejected");
  expect(client.queued_requests(transport::Lane::data) == 0 &&
             client.allocated_bytes(transport::Lane::data) == before &&
             peer.connect_calls == 0,
         "oversized declaration is rejected before queue allocation or I/O");
}

void test_slow_data_peer_does_not_block_control() {
  ScriptedPeer peer;
  peer.steps = {
      {transport::AttemptStatus::would_block, 0, std::nullopt},
      {transport::AttemptStatus::reply, 1, std::nullopt},
      {transport::AttemptStatus::reply, 1, std::nullopt},
  };
  Collector collector;
  transport::PersistentTransport client(peer, test_config());
  const auto data_id = identity(11, 1101);
  const auto control_id = identity(12, 1201);
  const auto data_wire = request_wire(data_id, 100);
  const auto control_wire = request_wire(control_id, 100);

  expect(submit(client, data_id, transport::Lane::data, data_wire, 100,
                collector),
         "slow-peer data request is admitted");
  (void)client.pump(10, 2);
  expect(peer.attempts.size() == 1 && collector.records.empty() &&
             client.queued_requests(transport::Lane::data) == 1,
         "would-block peer keeps data queued without consuming retry budget");
  expect(submit(client, control_id, transport::Lane::control, control_wire, 100,
                collector),
         "control request is admitted beside stalled data");
  (void)client.pump(10, 2);
  expect(peer.attempts.size() == 3 &&
             peer.attempts[1].lane == transport::Lane::control &&
             peer.attempts[2].lane == transport::Lane::data,
         "separate scheduler advances control before revisiting slow data");
  expect(collector.records.size() == 2 &&
             collector.records[0].identity == control_id &&
             collector.records[1].identity == data_id &&
             collector.records[1].attempts == 1,
         "both lanes make bounded forward progress after slow-peer pressure");
}

void test_reply_identity_is_checked() {
  ScriptedPeer peer;
  const auto id = identity(13, 1301);
  peer.steps = {{transport::AttemptStatus::reply, 1, identity(13, 9999)}};
  Collector collector;
  transport::PersistentTransport client(peer, test_config());
  const auto wire = request_wire(id, 100);

  expect(submit(client, id, transport::Lane::control, wire, 100, collector),
         "reply-identity request is admitted");
  (void)client.pump(10, 2);
  expect(collector.records.size() == 1 &&
             collector.records[0].error ==
                 transport::TransportErrc::invalid_reply,
         "reply for a different request identity fails closed");
}

namespace ports = harnessfs::platform::ports;
namespace service = harnessfs::rpc::service;
namespace tls = harnessfs::rpc::tls;

class TestMetricsSink final : public ports::MetricsSink {
 public:
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t,
                        std::uint64_t) override {
    observations.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override {
    return {};
  }
  bool replace_protection(const ports::ProtectionObservation&) override {
    return true;
  }
  bool replace_capacity(const ports::CapacityObservation&) override {
    return true;
  }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override {
    return true;
  }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }

  std::atomic<std::uint64_t> observations{0};
};

class TestQuotaPort final : public ports::QuotaReservePort {
 public:
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override {
    return ports::Status::success();
  }
  ports::Result<std::uint64_t> hold_reserve(
      const ports::QuotaDeviceCharge&) override {
    return ports::Result<std::uint64_t>::success(1);
  }
  ports::Status commit_hold(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Status release_hold(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override {
    return ports::Status::success();
  }
  ports::Result<ports::QuotaStatus> device_status(
      const ports::Uuid&) const override {
    return ports::Result<ports::QuotaStatus>::success({});
  }
};

class TestMemoryBudgetPort final : public ports::MemoryBudgetPort {
 public:
  explicit TestMemoryBudgetPort(std::size_t limit) : limit_(limit) {}

  std::size_t limit_bytes() const noexcept override { return limit_; }
  std::size_t reserved_bytes() const noexcept override {
    return reserved_.load(std::memory_order_acquire);
  }
  std::size_t peak_bytes() const noexcept override {
    return peak_.load(std::memory_order_acquire);
  }
  ports::Status try_reserve_bytes(std::size_t bytes) noexcept override {
    std::size_t cur = reserved_.load(std::memory_order_acquire);
    while (true) {
      if (bytes > limit_ - cur) {
        overload_rejections.fetch_add(1, std::memory_order_relaxed);
        return ports::Status::failure(ports::PortErrc::overloaded,
                                      "memory limit reached", bytes);
      }
      if (reserved_.compare_exchange_weak(cur, cur + bytes,
                                          std::memory_order_acq_rel)) {
        std::size_t p = peak_.load(std::memory_order_acquire);
        while (cur + bytes > p &&
               !peak_.compare_exchange_weak(p, cur + bytes,
                                            std::memory_order_acq_rel)) {
        }
        return ports::Status::success();
      }
    }
  }
  void release_bytes(std::size_t bytes) noexcept override {
    reserved_.fetch_sub(bytes, std::memory_order_acq_rel);
  }

  std::size_t limit_{0};
  std::atomic<std::size_t> reserved_{0};
  std::atomic<std::size_t> peak_{0};
  std::atomic<std::uint64_t> overload_rejections{0};
};

class TestSchedulerBudgetPort final : public ports::SchedulerBudgetPort {
 public:
  ports::Result<ports::BudgetGrant> try_acquire_budget(
      const ports::BudgetGrantRequest& req) override {
    return ports::Result<ports::BudgetGrant>::success(
        {1, req.tier, req.bytes, req.ops});
  }
  ports::Status release_budget(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&,
      const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
};

class TestMetricsAndBudget final : public ports::MetricsAndBudgetPort {
 public:
  explicit TestMetricsAndBudget(std::size_t mem_limit) : memory_(mem_limit) {}

  ports::MetricsSink& metrics() noexcept override { return metrics_; }
  const ports::MetricsSink& metrics() const noexcept override {
    return metrics_;
  }
  ports::QuotaReservePort& quota() noexcept override { return quota_; }
  const ports::QuotaReservePort& quota() const noexcept override {
    return quota_;
  }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return memory_; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override {
    return memory_;
  }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override {
    return sched_;
  }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override {
    return sched_;
  }

  TestMetricsSink metrics_;
  TestQuotaPort quota_;
  TestMemoryBudgetPort memory_;
  TestSchedulerBudgetPort sched_;
};

class PortCollector final : public ports::RpcCompletionSink {
 public:
  void on_rpc_completion(ports::RpcCompletion completion) noexcept override {
    records.push_back(std::move(completion));
  }
  std::vector<ports::RpcCompletion> records;
};

constexpr std::uint16_t kPortEchoMsg = 0x0042U;
constexpr frame::Identifier kPortEchoOp{'h', 'f', 's', '-', 'p', 'o', 'r', 't',
                                        '-', 'e', 'c', 'h', 'o', 0, 0, 1};

service::Server make_port_echo_server(std::atomic<int>& dispatches) {
  service::Dispatcher dispatcher;
  expect(dispatcher.register_handler(
             kPortEchoOp,
             [&](const frame::Frame& f, std::stop_token) {
               dispatches.fetch_add(1, std::memory_order_relaxed);
               return service::HandlerResult::success(f.payload);
             }),
         "register RpcTransportPort echo handler");
  return service::Server(std::move(dispatcher));
}

void test_mtls_rpc_transport_port_lanes_budget_and_teardown() {
  const auto cluster = client_id(0xA1);
  const auto srv_id = client_id(0xB1);
  const auto cli_id = client_id(0xC1);
  const auto peer_uuid = client_id(0xD1);

  const auto ca = tls::test_pki::create_ca("hfs-port-ca", 1, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(
      ca, cluster, srv_id, 501, "serverAuth");
  const auto cli_leaf = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 502, "clientAuth");
  tls::AuthenticationPolicy pol{
      cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  std::atomic<int> dispatches{0};
  auto srv = make_port_echo_server(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}};
  srv_cfg.policy = pol;
  tls::MtlsServer mtls_server(srv, std::move(srv_cfg));
  expect(mtls_server.start(), "RpcTransportPort test MtlsServer starts");

  // 1. Pre-allocation MetricsAndBudgetPort overload + real mTLS 1.3 round-trip.
  {
    TestMetricsAndBudget budget(210U);  // Fits 2x 96 B frames (192 B), rejects 3rd BEFORE alloc.
    transport::MtlsTransportConfig tcfg;
    tcfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
    tcfg.policy = pol;
    tcfg.operation_mapper = [](std::uint16_t) { return kPortEchoOp; };

    transport::MtlsRpcTransport port(tcfg, &budget);
    port.register_peer(peer_uuid, "127.0.0.1", mtls_server.port());
    port.attach_server(&mtls_server);
    ports::RpcTransportPort& iface = port;

    PortCollector collector;
    const std::vector<ports::Byte> payload{10, 20, 30, 40};
    const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
    const auto now_ns = service::system_now_unix_nanos();

    const auto s1 = iface.submit(
        {{peer_uuid, cli_id, 1}, ports::RpcLane::control, kPortEchoMsg, 1, deadline, payload},
        &collector);
    const auto s2 = iface.submit(
        {{peer_uuid, cli_id, 2}, ports::RpcLane::data, kPortEchoMsg, 1, deadline, payload},
        &collector);
    expect(s1.ok() && s2.ok(), "first two requests fit memory budget");

    const std::size_t reserved_before = budget.memory_budget().reserved_bytes();
    const std::size_t transport_before = port.reserved_bytes();
    const auto s3 = iface.submit(
        {{peer_uuid, cli_id, 3}, ports::RpcLane::data, kPortEchoMsg, 1, deadline, payload},
        &collector);
    expect(!s3.ok() && s3.error().code == ports::PortErrc::overloaded,
           "MetricsAndBudgetPort rejects overload with PortErrc::overloaded");
    expect(budget.memory_budget().reserved_bytes() == reserved_before &&
               port.reserved_bytes() == transport_before &&
               budget.memory_.overload_rejections.load() == 1,
           "overload rejection occurs strictly before allocation");

    const auto pumped = iface.pump(now_ns, 8);
    expect(pumped && pumped.value() == 2, "pump dispatches both queued requests");
    expect(collector.records.size() == 2 &&
               collector.records[0].status == ports::PortErrc::none &&
               collector.records[1].status == ports::PortErrc::none &&
               collector.records[0].response_payload == payload &&
               collector.records[1].response_payload == payload,
           "RpcTransportPort completes real mTLS 1.3 requests");
    expect(budget.memory_budget().reserved_bytes() == 0 &&
               port.reserved_bytes() == 0 &&
               budget.metrics_.observations.load() == 2,
           "completions release memory budget and record metrics");
    expect(iface.is_peer_connected(peer_uuid),
           "peer reports connected after mTLS 1.3 handshake");
    const auto stats = iface.peer_stats(peer_uuid);
    expect(stats && stats.value().connected && stats.value().mtls_verified,
           "peer_stats reports verified mTLS connection");
  }

  // 2. Control vs bulk/data lane credit isolation & non-starvation under data flood.
  {
    TestMetricsAndBudget budget(1024U * 1024U);
    transport::MtlsTransportConfig tcfg;
    tcfg.control = {8, 65536, 4, 8, true};
    tcfg.data = {2, 65536, 0, 4, true};  // 2 data queue slots, 0 initial data credits.
    tcfg.maximum_control_burst = 4;
    tcfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
    tcfg.policy = pol;
    tcfg.operation_mapper = [](std::uint16_t) { return kPortEchoOp; };

    transport::MtlsRpcTransport port(tcfg, &budget);
    port.register_peer(peer_uuid, "127.0.0.1", mtls_server.port());
    ports::RpcTransportPort& iface = port;
    PortCollector collector;
    const std::vector<ports::Byte> bulk_payload(64, 0x7A);
    const std::vector<ports::Byte> hb_payload{0x01, 0x02};
    const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
    const auto now_ns = service::system_now_unix_nanos();

    expect(iface.submit({{peer_uuid, cli_id, 10},
                         ports::RpcLane::data,
                         kPortEchoMsg,
                         1,
                         deadline,
                         bulk_payload},
                        &collector)
               .ok() &&
               iface.submit({{peer_uuid, cli_id, 11},
                             ports::RpcLane::data,
                             kPortEchoMsg,
                             1,
                             deadline,
                             bulk_payload},
                            &collector)
                   .ok(),
           "data lane admits up to its bounded queue limit");
    const auto data_flood = iface.submit(
        {{peer_uuid, cli_id, 12}, ports::RpcLane::data, kPortEchoMsg, 1, deadline, bulk_payload},
        &collector);
    expect(!data_flood.ok() && data_flood.error().code == ports::PortErrc::overloaded,
           "saturated data lane rejects bulk flood before allocation");

    const auto ctrl_sub = iface.submit(
        {{peer_uuid, cli_id, 13}, ports::RpcLane::control, kPortEchoMsg, 1, deadline, hb_payload},
        &collector);
    expect(ctrl_sub.ok(),
           "control lane accepts heartbeat despite saturated data lane");
    const auto pumped = iface.pump(now_ns, 4);
    expect(pumped && pumped.value() == 1 && collector.records.size() == 1 &&
               collector.records[0].identity.sequence == 13 &&
               collector.records[0].status == ports::PortErrc::none,
           "control heartbeat completes immediately without data starvation");
    expect(port.queued_requests(peer_uuid, ports::RpcLane::data) == 2,
           "stalled data items remain queued while control proceeds");

    expect(iface.grant_credits(peer_uuid, ports::RpcLane::data, 2).ok(),
           "granting data credits unblocks data lane");
    const auto pumped2 = iface.pump(now_ns, 4);
    expect(pumped2 && pumped2.value() == 2 && collector.records.size() == 3,
           "data lane drains once granted credits");
  }

  // 3. Immediate socket teardown (< 500 ms) on close_connections_for_serial & issuer.
  {
    TestMetricsAndBudget budget(1024U * 1024U);
    transport::MtlsTransportConfig tcfg;
    tcfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
    tcfg.policy = pol;
    tcfg.operation_mapper = [](std::uint16_t) { return kPortEchoOp; };

    transport::MtlsRpcTransport port(tcfg, &budget);
    port.register_peer(peer_uuid, "127.0.0.1", mtls_server.port());
    port.attach_server(&mtls_server);
    ports::RpcTransportPort& iface = port;
    PortCollector collector;
    const std::vector<ports::Byte> payload{5, 6, 7, 8};
    const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
    const auto now_ns = service::system_now_unix_nanos();

    // Establish live mTLS 1.3 control + data sockets.
    expect(iface.submit({{peer_uuid, cli_id, 20},
                         ports::RpcLane::control,
                         kPortEchoMsg,
                         1,
                         deadline,
                         payload},
                        &collector)
               .ok() &&
               iface.submit({{peer_uuid, cli_id, 21},
                             ports::RpcLane::data,
                             kPortEchoMsg,
                             1,
                             deadline,
                             payload},
                            &collector)
                   .ok(),
           "setup requests admit");
    (void)iface.pump(now_ns, 4);
    expect(iface.is_peer_connected(peer_uuid) &&
               mtls_server.active_connections() >= 2,
           "both control and data mTLS sockets are live");

    // Queue a new pending request, then immediately revoke by server cert serial.
    expect(iface.submit({{peer_uuid, cli_id, 22},
                         ports::RpcLane::control,
                         kPortEchoMsg,
                         1,
                         deadline,
                         payload},
                        &collector)
               .ok(),
           "pending request queued before revocation");
    const auto t0 = std::chrono::steady_clock::now();
    expect(iface.close_connections_for_serial(srv_leaf.serial).ok(),
           "close_connections_for_serial succeeds");
    // Also tear down server-side connections matching client cert serial.
    (void)mtls_server.close_connections_for_serial(cli_leaf.serial);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
    expect(elapsed_ms < 500,
           "close_connections_for_serial tears down active sockets in < 500 ms");
    expect(!iface.is_peer_connected(peer_uuid) &&
               budget.memory_budget().reserved_bytes() == 0,
           "peer disconnected and memory budget released immediately");
    expect(collector.records.size() == 3 &&
               collector.records[2].status == ports::PortErrc::revoked_key,
           "pending request fails immediately with PortErrc::revoked_key");
  }

  {
    // Re-test close_connections_for_issuer with a fresh server/client CA.
    const auto ca2 = tls::test_pki::create_ca("hfs-issuer-rev-ca", 10, 3);
    const auto srv2 = tls::test_pki::create_leaf(
        ca2, cluster, srv_id, 601, "serverAuth");
    const auto cli2 = tls::test_pki::create_leaf(
        ca2, cluster, cli_id, 602, "clientAuth");
    tls::AuthenticationPolicy pol2{
        cluster, 3, std::nullopt, 7200, 20, ca2.fingerprint, {}, {}};

    std::atomic<int> dispatches2{0};
    auto s2_obj = make_port_echo_server(dispatches2);
    tls::MtlsServer::Config srv2_cfg;
    srv2_cfg.credentials = {ca2.cert_pem, srv2.cert_pem, srv2.key_pem, {}, {}};
    srv2_cfg.policy = pol2;
    tls::MtlsServer mtls_srv2(s2_obj, std::move(srv2_cfg));
    expect(mtls_srv2.start(), "issuer teardown test MtlsServer starts");

    TestMetricsAndBudget budget2(1024U * 1024U);
    transport::MtlsTransportConfig tcfg2;
    tcfg2.credentials = {ca2.cert_pem, cli2.cert_pem, cli2.key_pem, {}, {}};
    tcfg2.policy = pol2;
    tcfg2.operation_mapper = [](std::uint16_t) { return kPortEchoOp; };

    transport::MtlsRpcTransport port2(tcfg2, &budget2);
    port2.register_peer(peer_uuid, "127.0.0.1", mtls_srv2.port());
    port2.attach_server(&mtls_srv2);
    ports::RpcTransportPort& iface2 = port2;
    PortCollector col2;
    const std::vector<ports::Byte> payload{9, 8, 7};
    const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
    const auto now_ns = service::system_now_unix_nanos();

    expect(iface2.submit({{peer_uuid, cli_id, 30},
                          ports::RpcLane::control,
                          kPortEchoMsg,
                          1,
                          deadline,
                          payload},
                         &col2)
               .ok(),
           "issuer-revocation setup request admits");
    (void)iface2.pump(now_ns, 2);
    expect(iface2.is_peer_connected(peer_uuid),
           "issuer-revocation peer connected");

    expect(iface2.submit({{peer_uuid, cli_id, 31},
                          ports::RpcLane::control,
                          kPortEchoMsg,
                          1,
                          deadline,
                          payload},
                         &col2)
               .ok(),
           "issuer-revocation pending request admits");
    const auto t0 = std::chrono::steady_clock::now();
    expect(iface2.close_connections_for_issuer(ca2.fingerprint).ok(),
           "close_connections_for_issuer succeeds");
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
    expect(elapsed_ms < 500 && !iface2.is_peer_connected(peer_uuid) &&
               col2.records.size() == 2 &&
               col2.records[1].status == ports::PortErrc::revoked_key,
           "close_connections_for_issuer tears down sockets and fails pending in < 500 ms");

    // Wait briefly for server worker threads to notice wakeup pipe shutdown.
    for (int i = 0; i < 40 && mtls_srv2.active_connections() > 0; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    expect(mtls_srv2.active_connections() == 0,
           "server-side connections for revoked issuer tore down promptly");
    mtls_srv2.stop();
  }

  // 4. Multi-peer control-lane priority & round-robin non-starvation.
  {
    const auto peer1 = client_id(0x01), peer2 = client_id(0x02);
    TestMetricsAndBudget budget(1024U * 1024U);
    transport::MtlsTransportConfig tcfg;
    tcfg.control = {8, 65536, 8, 8, true};
    tcfg.data = {8, 65536, 8, 8, true};
    tcfg.maximum_control_burst = 4;
    tcfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
    tcfg.policy = pol;
    tcfg.operation_mapper = [](std::uint16_t) { return kPortEchoOp; };

    transport::MtlsRpcTransport port(tcfg, &budget);
    port.register_peer(peer1, "127.0.0.1", mtls_server.port());
    port.register_peer(peer2, "127.0.0.1", mtls_server.port());
    ports::RpcTransportPort& iface = port;
    PortCollector col;
    const std::vector<ports::Byte> payload{1, 2, 3};
    const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
    const auto now_ns = service::system_now_unix_nanos();
    expect(iface.submit({{peer1, cli_id, 701}, ports::RpcLane::data, kPortEchoMsg, 1, deadline, payload}, &col).ok() &&
               iface.submit({{peer2, cli_id, 702}, ports::RpcLane::control, kPortEchoMsg, 1, deadline, payload}, &col).ok(),
           "multi-peer requests admit");
    const auto p1 = iface.pump(now_ns, 1);
    expect(p1 && p1.value() == 1 && col.records.size() == 1 &&
               col.records[0].identity.peer_uuid == peer2 && col.records[0].identity.sequence == 702,
           "pump(1) services peer2 control ahead of lower-UUID peer1 data");
    const auto p2 = iface.pump(now_ns, 1);
    expect(p2 && p2.value() == 1 && col.records.size() == 2 &&
               col.records[1].identity.peer_uuid == peer1 && col.records[1].identity.sequence == 701,
           "subsequent pump drains peer1 data");
  }

  mtls_server.stop();
}

}  // namespace

int main() {
  test_reconnect_preserves_identity();
  test_lost_reply_retries_same_request();
  test_deadline_expires_without_credit();
  test_disconnect_retry_and_bound();
  test_queue_saturation_rejects_before_growth();
  test_credit_exhaustion_is_lane_local();
  test_oversized_declared_length_rejects_before_copy();
  test_slow_data_peer_does_not_block_control();
  test_reply_identity_is_checked();
  test_mtls_rpc_transport_port_lanes_budget_and_teardown();

  if (failures != 0) {
    std::cerr << failures << " transport contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "persistent transport contract passed\n";
  return 0;
}
