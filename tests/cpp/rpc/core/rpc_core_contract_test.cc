#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/tls/tls.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <future>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>

namespace {

namespace frame = harnessfs::rpc::frame;
namespace service = harnessfs::rpc::service;
namespace tls = harnessfs::rpc::tls;
namespace version = harnessfs::rpc::version;

// Compile-time invariants for private TLS passkey gating of Server::dispatch.
static_assert(!std::is_default_constructible_v<service::DispatchPasskey>);
static_assert(!std::is_copy_constructible_v<service::DispatchPasskey>);
static_assert(!std::is_move_constructible_v<service::DispatchPasskey>);
static_assert(!std::is_trivially_copyable_v<service::DispatchPasskey>);

template <typename S>
concept DirectDispatchWithoutPasskey =
    requires(S& s, std::span<const frame::Byte> req, std::uint64_t now) {
      s.dispatch(req, now);
    };
static_assert(!DirectDispatchWithoutPasskey<service::Server>);

constexpr frame::Identifier kEchoOperation{
    'h', 'a', 'r', 'n', 'e', 's', 's', 'f', 's', '-', 'e', 'c', 'h', 'o', 1, 0};
constexpr frame::Identifier kSlowOperation{
    'h', 'a', 'r', 'n', 'e', 's', 's', 'f', 's', '-', 's', 'l', 'o', 'w', 1, 0};
constexpr frame::Identifier kUnknownOperation{
    'h', 'a', 'r', 'n', 'e', 's', 's', 'f', 's', '-', 'n', 'o', 'p', 'e', 1, 0};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

frame::Identifier filled(frame::Byte value) {
  frame::Identifier result{};
  result.fill(value);
  return result;
}

frame::Frame request_for(frame::Identifier operation = kEchoOperation) {
  frame::Frame request;
  request.header.protocol = version::kCurrent;
  request.header.message_type = frame::MessageType::request;
  request.header.cluster_epoch = 0x0102'0304'0506'0708ULL;
  request.header.operation_id = operation;
  request.header.deadline_unix_nanos =
      std::numeric_limits<std::uint64_t>::max();
  request.header.session_id = filled(0x5a);
  request.header.write_epoch = 0x1112'1314'1516'1718ULL;
  request.header.object_generation = 0x2122'2324'2526'2728ULL;
  request.payload = {0, 1, 2, 3, 0xfd, 0xfe, 0xff};
  request.header.payload_length =
      static_cast<std::uint32_t>(request.payload.size());
  return request;
}

void put_u16(frame::Bytes& bytes, std::size_t offset, std::uint16_t value) {
  bytes[offset] = static_cast<frame::Byte>(value);
  bytes[offset + 1] = static_cast<frame::Byte>(value >> 8U);
}

void put_u32(frame::Bytes& bytes, std::size_t offset, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes[offset++] = static_cast<frame::Byte>(value >> shift);
  }
}

void repair_header_crc(frame::Bytes& bytes) {
  put_u32(bytes, 84, frame::crc32c(
                         std::span<const frame::Byte>(bytes).first(84)));
}

service::Dispatcher echo_dispatcher() {
  service::Dispatcher dispatcher;
  expect(dispatcher.register_handler(
             kEchoOperation,
             [](const frame::Frame& request, std::stop_token) {
               return service::HandlerResult::success(request.payload);
             }),
         "register echo handler");
  return dispatcher;
}

class GatedEndpoint final : public service::Endpoint {
 public:
  explicit GatedEndpoint(service::Dispatcher dispatcher)
      : server_(std::move(dispatcher)),
        gate_(server_, make_policy()) {}

  service::ConnectResult connect(version::Range peer) override {
    if (stopped_.load(std::memory_order_acquire)) {
      return {std::nullopt, {service::ServiceErrc::unavailable, {}}};
    }
    const auto negotiated = server_.negotiate(peer);
    if (!negotiated) {
      return negotiated;
    }
    tls::HandshakeEvidence ev;
    ev.transport = tls::TransportSecurity::tls;
    ev.tls_version = tls::TlsVersion::tls_1_3;
    ev.handshake_complete = true;
    ev.mutual_authentication = true;
    ev.peer_certificate = {
        true,
        true,
        filled(0x11),
        filled(0x22),
        tls::ExtendedKeyUsage::client_auth,
        100,
        10'000,
        1,
    };
    ev.negotiated_rpc_version = *negotiated.selected;
    ev.negotiated_alpn = tls::alpn_for(*negotiated.selected);
    auto accepted = gate_.accept(std::move(ev), peer, 200);
    if (!accepted) {
      return {std::nullopt, {service::ServiceErrc::unavailable, {}}};
    }
    conn_.emplace(std::move(*accepted.connection));
    return negotiated;
  }

  service::WireResult exchange(frame::Bytes request) override {
    if (stopped_.load(std::memory_order_acquire) || !conn_) {
      return {std::nullopt, {service::ServiceErrc::unavailable, {}}};
    }
    const auto res = conn_->dispatch(
        request, 200ULL * 1'000'000'000ULL, stop_source_.get_token());
    if (res) {
      return {res.bytes, {}};
    }
    if (res.service_error.code != service::ServiceErrc::none) {
      return {std::nullopt, res.service_error};
    }
    return {std::nullopt, {service::ServiceErrc::unavailable, {}}};
  }

  void stop() {
    stopped_.store(true, std::memory_order_release);
    stop_source_.request_stop();
  }

 private:
  static tls::AuthenticationPolicy make_policy() {
    return {filled(0x11), 1, std::nullopt, 20'000, 1};
  }

  service::Server server_;
  tls::ServerGate gate_;
  std::optional<tls::AuthenticatedConnection> conn_;
  std::stop_source stop_source_;
  std::atomic<bool> stopped_{false};
};

void test_version_negotiation() {
  const auto current = version::negotiate({{1, 0}, {1, 5}}, {{1, 2}, {1, 4}});
  expect(current && *current.selected == version::Version{1, 4},
         "negotiation selects highest common minor");
  const auto different_major =
      version::negotiate({{1, 0}, {1, 1}}, {{2, 0}, {2, 1}});
  expect(!different_major &&
             different_major.error == version::NegotiationErrc::no_common_version,
         "different major versions fail closed");
  const auto disjoint =
      version::negotiate({{1, 0}, {1, 1}}, {{1, 2}, {1, 3}});
  expect(!disjoint &&
             disjoint.error == version::NegotiationErrc::no_common_version,
         "disjoint minor ranges fail closed");
  const auto invalid =
      version::negotiate({{1, 3}, {1, 2}}, version::kSupported);
  expect(!invalid && invalid.error == version::NegotiationErrc::invalid_range,
         "invalid range is rejected");
  const auto legacy = version::negotiate(version::kSupported, {{1, 0}, {1, 0}});
  expect(legacy && *legacy.selected == version::Version{1, 0},
         "negotiation retains previous-minor compatibility");
}

void test_frame_round_trip() {
  auto original = request_for();
  const auto encoded = frame::encode(original);
  expect(static_cast<bool>(encoded), "complete frame encodes");
  if (!encoded) {
    return;
  }
  expect(encoded.bytes->size() == frame::kHeaderSize + original.payload.size() + 4,
         "encoded length is canonical");
  expect(std::equal(frame::kMagic.begin(), frame::kMagic.end(),
                    encoded.bytes->begin()),
         "frame magic is canonical");
  expect((*encoded.bytes)[4] == 1 && (*encoded.bytes)[5] == 0 &&
             (*encoded.bytes)[6] == 1 && (*encoded.bytes)[7] == 0,
         "version is little endian");
  expect((*encoded.bytes)[8] == frame::kHeaderSize && (*encoded.bytes)[9] == 0,
         "header size is encoded");

  const auto header = frame::decode_header(*encoded.bytes);
  expect(header && header.header->cluster_epoch == original.header.cluster_epoch &&
             header.header->operation_id == original.header.operation_id &&
             header.header->deadline_unix_nanos ==
                 original.header.deadline_unix_nanos &&
             header.header->session_id == original.header.session_id &&
             header.header->write_epoch == original.header.write_epoch &&
             header.header->object_generation ==
                 original.header.object_generation &&
             header.header->payload_length == original.payload.size(),
         "fixed header contains every routing and fencing field");
  const auto decoded = frame::decode(*encoded.bytes);
  expect(decoded && decoded.frame->payload == original.payload,
         "complete frame round trips");
  if (decoded) {
    expect(decoded.frame->payload_crc32c == frame::crc32c(original.payload),
           "payload CRC32C is retained");
  }
  expect(frame::crc32c(frame::Bytes{'1', '2', '3', '4', '5', '6', '7', '8', '9'}) ==
             0xe306'9283U,
         "CRC32C matches the standard check vector");

  auto legacy = original;
  legacy.header.protocol = {1, 0};
  const auto legacy_encoded = frame::encode(legacy);
  expect(legacy_encoded && frame::decode(*legacy_encoded.bytes),
         "previous-minor frames remain canonical and decodable");
}

void test_malformed_frames() {
  const auto encoded_result = frame::encode(request_for());
  if (!encoded_result) {
    expect(false, "malformed tests need an encoded frame");
    return;
  }
  const auto canonical = *encoded_result.bytes;
  for (std::size_t size = 0; size != canonical.size(); ++size) {
    const auto decoded = frame::decode(
        std::span<const frame::Byte>(canonical).first(size));
    expect(!decoded, "every truncation is rejected");
  }

  auto bad = canonical;
  bad[0] ^= 1U;
  expect(frame::decode(bad).error.code == frame::FrameErrc::bad_magic,
         "bad magic is rejected");

  bad = canonical;
  put_u16(bad, 8, 87);
  repair_header_crc(bad);
  expect(frame::decode(bad).error.code == frame::FrameErrc::bad_header_size,
         "noncanonical header size is rejected");

  bad = canonical;
  put_u16(bad, 4, 2);
  repair_header_crc(bad);
  expect(frame::decode(bad).error.code == frame::FrameErrc::unsupported_version,
         "unsupported protocol version is rejected");

  bad = canonical;
  put_u16(bad, 10, 99);
  repair_header_crc(bad);
  expect(frame::decode(bad).error.code == frame::FrameErrc::invalid_message_type,
         "unknown message type is rejected");

  bad = canonical;
  bad[84] ^= 1U;
  expect(frame::decode(bad).error.code ==
             frame::FrameErrc::header_checksum_mismatch,
         "corrupt header is rejected");

  bad = canonical;
  bad[frame::kHeaderSize] ^= 1U;
  expect(frame::decode(bad).error.code ==
             frame::FrameErrc::payload_checksum_mismatch,
         "corrupt payload is rejected");

  bad = canonical;
  bad.push_back(0);
  expect(frame::decode(bad).error.code == frame::FrameErrc::trailing_bytes,
         "trailing bytes are rejected");

  bad = canonical;
  put_u32(bad, 80, std::numeric_limits<std::uint32_t>::max());
  repair_header_crc(bad);
  const auto oversized = frame::decode(bad);
  expect(!oversized && oversized.error.code == frame::FrameErrc::payload_too_large,
         "hostile declared length is rejected before payload allocation");

  auto missing = request_for();
  missing.header.session_id = {};
  expect(frame::encode(missing).error.code == frame::FrameErrc::invalid_field,
         "zero session identity is rejected");
  auto mismatch = request_for();
  ++mismatch.header.payload_length;
  expect(frame::encode(mismatch).error.code == frame::FrameErrc::length_mismatch,
         "mismatched payload length is rejected");
  auto future = request_for();
  future.header.protocol = {2, 0};
  expect(frame::encode(future).error.code ==
             frame::FrameErrc::unsupported_version,
         "encoder refuses an unknown protocol schema");
}

void test_loopback_and_orderly_shutdown() {
  GatedEndpoint endpoint(echo_dispatcher());
  service::LoopbackClient client(endpoint, {{1, 0}, {1, 3}});
  const auto connected = client.connect();
  expect(connected && *connected.selected == version::kCurrent,
         "loopback negotiates a protocol version");
  const auto response = client.call(request_for());
  expect(response && response.response->payload == request_for().payload,
         "loopback dispatch returns the handler response");
  if (response) {
    expect(response.response->header.cluster_epoch ==
                   request_for().header.cluster_epoch &&
               response.response->header.operation_id == kEchoOperation &&
               response.response->header.session_id ==
                   request_for().header.session_id,
           "response preserves request identity and fencing metadata");
  }

  endpoint.stop();
  const auto stopped_call = client.call(request_for());
  expect(!stopped_call && stopped_call.error.code ==
                              service::ServiceErrc::unavailable,
         "stopped gated endpoint rejects calls");
}

void test_dispatch_failures() {
  GatedEndpoint endpoint(echo_dispatcher());
  service::LoopbackClient client(endpoint);
  expect(static_cast<bool>(client.connect()), "dispatch failure client connects");

  auto expired = request_for();
  expired.header.deadline_unix_nanos = 1;
  const auto expired_result = client.call(std::move(expired));
  expect(!expired_result &&
             expired_result.error.code == service::ServiceErrc::deadline_exceeded,
         "expired request is rejected before dispatch");
  const auto unknown_result = client.call(request_for(kUnknownOperation));
  expect(!unknown_result &&
             unknown_result.error.code == service::ServiceErrc::unknown_operation,
         "unknown operation is rejected");
  service::LoopbackClient incompatible(endpoint, {{2, 0}, {2, 0}});
  const auto incompatible_result = incompatible.connect();
  expect(!incompatible_result &&
             incompatible_result.error.code ==
                 service::ServiceErrc::no_common_version,
         "service rejects incompatible peer version");
  endpoint.stop();
}

void test_forced_shutdown() {
  std::promise<void> entered_promise;
  auto entered = entered_promise.get_future();
  std::atomic<bool> signaled{false};
  service::Dispatcher dispatcher;
  expect(dispatcher.register_handler(
             kSlowOperation,
             [&](const frame::Frame&, std::stop_token stop) {
               if (!signaled.exchange(true)) {
                 entered_promise.set_value();
               }
               while (!stop.stop_requested()) {
                 std::this_thread::yield();
               }
               return service::HandlerResult::failure(
                   service::ServiceErrc::shutting_down);
             }),
         "register cancellable handler");
  GatedEndpoint endpoint(std::move(dispatcher));
  service::LoopbackClient client(endpoint);
  expect(static_cast<bool>(client.connect()), "forced-shutdown client connects");
  auto call = std::async(std::launch::async,
                         [&] { return client.call(request_for(kSlowOperation)); });
  expect(entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
         "slow handler enters");
  const auto before = std::chrono::steady_clock::now();
  endpoint.stop();
  const auto elapsed = std::chrono::steady_clock::now() - before;
  expect(elapsed < std::chrono::seconds(2),
         "forced shutdown cancels active dispatch promptly");
  const auto result = call.get();
  expect(!result && (result.error.code == service::ServiceErrc::shutting_down ||
                     result.error.code == service::ServiceErrc::unavailable),
         "cancelled dispatch reports shutdown");
}

}  // namespace

int main() {
  test_version_negotiation();
  test_frame_round_trip();
  test_malformed_frames();
  test_loopback_and_orderly_shutdown();
  test_dispatch_failures();
  test_forced_shutdown();
  if (failures != 0) {
    std::cerr << failures << " RPC core contract checks failed\n";
    return 1;
  }
  std::cout << "RPC core contract checks passed\n";
  return 0;
}
