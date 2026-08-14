#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/transport/transport.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <iostream>
#include <optional>
#include <string_view>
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

  if (failures != 0) {
    std::cerr << failures << " transport contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "persistent transport contract passed\n";
  return 0;
}
