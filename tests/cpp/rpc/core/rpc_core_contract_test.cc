#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/service/daemon.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <stop_token>
#include <string_view>
#include <thread>
#include <utility>

namespace {

namespace frame = harnessfs::rpc::frame;
namespace service = harnessfs::rpc::service;
namespace version = harnessfs::rpc::version;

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
  service::Daemon daemon(echo_dispatcher());
  expect(daemon.state() == service::LifecycleState::created,
         "daemon begins in created state");
  expect(daemon.start(), "daemon starts");
  expect(!daemon.start(), "daemon cannot start twice");
  expect(daemon.state() == service::LifecycleState::running,
         "daemon reaches running state");

  service::LoopbackClient client(daemon, {{1, 0}, {1, 3}});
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

  daemon.shutdown(service::ShutdownMode::orderly);
  expect(daemon.state() == service::LifecycleState::stopped,
         "orderly shutdown drains and stops");
  const auto stopped_call = client.call(request_for());
  expect(!stopped_call && stopped_call.error.code ==
                              service::ServiceErrc::unavailable,
         "stopped daemon rejects calls");
}

void test_dispatch_failures() {
  service::Daemon daemon(echo_dispatcher());
  expect(daemon.start(), "dispatch failure daemon starts");
  service::LoopbackClient client(daemon);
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
  service::LoopbackClient incompatible(daemon, {{2, 0}, {2, 0}});
  const auto incompatible_result = incompatible.connect();
  expect(!incompatible_result &&
             incompatible_result.error.code ==
                 service::ServiceErrc::no_common_version,
         "service rejects incompatible peer version");
  daemon.shutdown();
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
  service::Daemon daemon(std::move(dispatcher));
  expect(daemon.start(), "forced-shutdown daemon starts");
  service::LoopbackClient client(daemon);
  expect(static_cast<bool>(client.connect()), "forced-shutdown client connects");
  auto call = std::async(std::launch::async,
                         [&] { return client.call(request_for(kSlowOperation)); });
  expect(entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
         "slow handler enters");
  const auto before = std::chrono::steady_clock::now();
  daemon.shutdown(service::ShutdownMode::forced);
  const auto elapsed = std::chrono::steady_clock::now() - before;
  expect(elapsed < std::chrono::seconds(2),
         "forced shutdown cancels active dispatch promptly");
  const auto result = call.get();
  expect(!result && result.error.code == service::ServiceErrc::shutting_down,
         "cancelled dispatch reports shutdown");
  expect(daemon.state() == service::LifecycleState::stopped,
         "forced shutdown reaches stopped state");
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
