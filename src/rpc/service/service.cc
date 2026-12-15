#include "harnessfs/rpc/service/service.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <utility>

namespace harnessfs::rpc::service {
namespace {

bool all_zero(const frame::Identifier& identifier) noexcept {
  return std::all_of(identifier.begin(), identifier.end(),
                     [](frame::Byte byte) { return byte == 0; });
}

ServiceError simple_error(ServiceErrc code) {
  return {code, {}};
}

}  // namespace

HandlerResult HandlerResult::success(frame::Bytes value) {
  return {std::move(value), ServiceErrc::none};
}

HandlerResult HandlerResult::failure(ServiceErrc error) {
  return {std::nullopt, error};
}

Dispatcher::Dispatcher(std::size_t maximum_handlers)
    : maximum_handlers_(maximum_handlers) {}

bool Dispatcher::register_handler(frame::Identifier operation,
                                  Handler handler) {
  if (all_zero(operation) || !handler || entries_.size() >= maximum_handlers_) {
    return false;
  }
  const auto duplicate = std::any_of(
      entries_.begin(), entries_.end(), [&](const Entry& entry) {
        return entry.operation == operation;
      });
  if (duplicate) {
    return false;
  }
  entries_.push_back({operation, std::move(handler)});
  return true;
}

HandlerResult Dispatcher::dispatch(const frame::Frame& request,
                                   std::stop_token stop) const {
  if (stop.stop_requested()) {
    return HandlerResult::failure(ServiceErrc::shutting_down);
  }
  const auto entry = std::find_if(
      entries_.begin(), entries_.end(), [&](const Entry& candidate) {
        return candidate.operation == request.header.operation_id;
      });
  if (entry == entries_.end()) {
    return HandlerResult::failure(ServiceErrc::unknown_operation);
  }
  try {
    return entry->handler(request, stop);
  } catch (const std::exception&) {
    return HandlerResult::failure(ServiceErrc::handler_failed);
  } catch (...) {
    return HandlerResult::failure(ServiceErrc::handler_failed);
  }
}

std::size_t Dispatcher::size() const noexcept { return entries_.size(); }

Server::Server(Dispatcher dispatcher, version::Range supported,
               std::size_t maximum_payload)
    : dispatcher_(std::move(dispatcher)),
      supported_(supported),
      maximum_payload_(std::min(maximum_payload, frame::kMaximumPayload)) {}

ConnectResult Server::negotiate(version::Range peer) const noexcept {
  const auto result = version::negotiate(supported_, peer);
  if (!result) {
    return {std::nullopt, simple_error(ServiceErrc::no_common_version)};
  }
  return {result.selected, {}};
}

WireResult Server::dispatch(DispatchPasskey,
                            std::span<const frame::Byte> request,
                            std::uint64_t now_unix_nanos,
                            std::stop_token stop) const {
  if (stop.stop_requested()) {
    return {std::nullopt, simple_error(ServiceErrc::shutting_down)};
  }
  const auto decoded = frame::decode(request, supported_, maximum_payload_);
  if (!decoded) {
    return {std::nullopt,
            {ServiceErrc::malformed_frame, decoded.error}};
  }
  if (decoded.frame->header.message_type != frame::MessageType::request) {
    return {std::nullopt, simple_error(ServiceErrc::malformed_frame)};
  }
  if (decoded.frame->header.deadline_unix_nanos <= now_unix_nanos) {
    return {std::nullopt, simple_error(ServiceErrc::deadline_exceeded)};
  }

  auto handled = dispatcher_.dispatch(*decoded.frame, stop);
  if (!handled) {
    return {std::nullopt, simple_error(handled.error)};
  }
  if (handled.payload->size() > maximum_payload_) {
    return {std::nullopt, simple_error(ServiceErrc::handler_failed)};
  }

  frame::Frame response;
  response.header = decoded.frame->header;
  response.header.message_type = frame::MessageType::response;
  response.header.flags = 0;
  response.header.payload_length =
      static_cast<std::uint32_t>(handled.payload->size());
  response.payload = std::move(*handled.payload);
  const auto encoded = frame::encode(response, maximum_payload_);
  if (!encoded) {
    return {std::nullopt,
            {ServiceErrc::handler_failed, encoded.error}};
  }
  return {std::move(encoded.bytes), {}};
}

version::Range Server::supported_versions() const noexcept {
  return supported_;
}

std::size_t Server::maximum_payload() const noexcept {
  return maximum_payload_;
}

LoopbackClient::LoopbackClient(Endpoint& endpoint, version::Range supported)
    : endpoint_(endpoint), supported_(supported) {}

ConnectResult LoopbackClient::connect() {
  auto result = endpoint_.connect(supported_);
  selected_ = result.selected;
  return result;
}

bool LoopbackClient::connected() const noexcept { return selected_.has_value(); }

std::optional<version::Version> LoopbackClient::selected_version() const
    noexcept {
  return selected_;
}

CallResult LoopbackClient::call(frame::Frame request) {
  if (!selected_) {
    return {std::nullopt, simple_error(ServiceErrc::not_connected)};
  }
  request.header.protocol = *selected_;
  request.header.message_type = frame::MessageType::request;
  request.header.flags = 0;
  if (request.payload.size() > frame::kMaximumPayload) {
    return {std::nullopt, simple_error(ServiceErrc::malformed_frame)};
  }
  request.header.payload_length =
      static_cast<std::uint32_t>(request.payload.size());
  auto encoded = frame::encode(request);
  if (!encoded) {
    return {std::nullopt,
            {ServiceErrc::malformed_frame, encoded.error}};
  }
  auto wire_response = endpoint_.exchange(std::move(encoded.bytes.value()));
  if (!wire_response) {
    return {std::nullopt, wire_response.error};
  }
  const version::Range selected_range{*selected_, *selected_};
  auto response = frame::decode(*wire_response.bytes, selected_range);
  if (!response) {
    return {std::nullopt,
            {ServiceErrc::invalid_response, response.error}};
  }
  const auto& header = response.frame->header;
  if (header.message_type != frame::MessageType::response ||
      header.operation_id != request.header.operation_id ||
      header.session_id != request.header.session_id ||
      header.cluster_epoch != request.header.cluster_epoch ||
      header.write_epoch != request.header.write_epoch ||
      header.object_generation != request.header.object_generation) {
    return {std::nullopt, simple_error(ServiceErrc::invalid_response)};
  }
  return {std::move(response.frame), {}};
}

std::uint64_t system_now_unix_nanos() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto nanos =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
  return nanos <= 0 ? 1U : static_cast<std::uint64_t>(nanos);
}

}  // namespace harnessfs::rpc::service
