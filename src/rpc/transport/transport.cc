#include "harnessfs/rpc/transport/transport.hpp"

#include "bounded_budget.hpp"

#include <algorithm>
#include <deque>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace harnessfs::rpc::transport {
namespace {

namespace queues = harnessfs::daemon::queues;

bool all_zero(const frame::Identifier& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](frame::Byte byte) { return byte == 0; });
}

std::uint32_t read_u32(std::span<const frame::Byte> input,
                       std::size_t offset) noexcept {
  std::uint32_t value{};
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(input[offset++]) << shift;
  }
  return value;
}

struct WireMetadata {
  std::optional<frame::Header> header;
  TransportErrc error{TransportErrc::invalid_request};
};

WireMetadata inspect_wire(std::span<const frame::Byte> wire,
                          std::size_t maximum_payload,
                          bool request) noexcept {
  const std::size_t maximum_encoded =
      frame::kHeaderSize + maximum_payload + frame::kPayloadChecksumSize;
  if (wire.size() > maximum_encoded) {
    return {std::nullopt, request ? TransportErrc::request_too_large
                                 : TransportErrc::invalid_reply};
  }
  const auto decoded =
      frame::decode_header(wire, version::kSupported, maximum_payload);
  if (!decoded) {
    const auto error = decoded.error.code == frame::FrameErrc::payload_too_large
                           ? TransportErrc::request_too_large
                           : TransportErrc::invalid_request;
    return {std::nullopt, request ? error : TransportErrc::invalid_reply};
  }
  const std::size_t payload_size = decoded.header->payload_length;
  const std::size_t expected_size =
      frame::kHeaderSize + payload_size + frame::kPayloadChecksumSize;
  if (wire.size() != expected_size) {
    return {std::nullopt, request ? TransportErrc::invalid_request
                                 : TransportErrc::invalid_reply};
  }
  const auto payload = wire.subspan(frame::kHeaderSize, payload_size);
  if (read_u32(wire, frame::kHeaderSize + payload_size) !=
      frame::crc32c(payload)) {
    return {std::nullopt, request ? TransportErrc::invalid_request
                                 : TransportErrc::invalid_reply};
  }
  return {decoded.header, TransportErrc::none};
}

std::uint64_t saturating_add(std::uint64_t left,
                             std::uint64_t right) noexcept {
  if (right > std::numeric_limits<std::uint64_t>::max() - left) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return left + right;
}

}  // namespace

class PersistentTransport::Impl {
 public:
  Impl(Peer& peer, Config config)
      : peer_(peer),
        config_(config),
        control_(config.control),
        data_(config.data) {
    if (!config_.valid()) {
      throw std::invalid_argument("invalid persistent transport config");
    }
  }

  ~Impl() {
    if (connected_) {
      peer_.disconnect();
    }
    drain(control_, TransportErrc::cancelled);
    drain(data_, TransportErrc::cancelled);
  }

  SubmitResult submit(RequestView request, std::uint64_t now) {
    if (request.sink == nullptr || request.identity.sequence == 0 ||
        all_zero(request.identity.client) || request.deadline_unix_nanos == 0) {
      return {TransportErrc::invalid_request};
    }
    if (request.deadline_unix_nanos <= now) {
      return {TransportErrc::deadline_exceeded};
    }

    const auto metadata =
        inspect_wire(request.wire, config_.maximum_payload, true);
    if (!metadata.header) {
      return {metadata.error};
    }
    const auto& header = *metadata.header;
    if (header.message_type != frame::MessageType::request ||
        header.session_id != request.identity.client ||
        header.deadline_unix_nanos != request.deadline_unix_nanos) {
      return {TransportErrc::invalid_request};
    }
    if (contains(request.identity)) {
      return {TransportErrc::duplicate_request};
    }

    LaneState& lane = state(request.lane);
    if (lane.budget.check(request.wire.size()) != queues::ReserveErrc::none) {
      return {overload_error(request.lane)};
    }

    frame::Bytes owned;
    try {
      owned.assign(request.wire.begin(), request.wire.end());
    } catch (const std::bad_alloc&) {
      return {TransportErrc::unavailable};
    }

    Pending pending{request.identity,
                    request.lane,
                    std::move(owned),
                    header,
                    request.deadline_unix_nanos,
                    now,
                    request.sink,
                    0};
    lane.budget.reserve(pending.wire.size());
    try {
      lane.pending.push_back(std::move(pending));
    } catch (const std::bad_alloc&) {
      lane.budget.release(request.wire.size());
      return {TransportErrc::unavailable};
    }
    return {};
  }

  PumpResult pump(std::uint64_t now, std::size_t maximum_work) {
    PumpResult result;
    while (result.work < maximum_work) {
      if (expire_one(control_, now, result) ||
          expire_one(data_, now, result)) {
        continue;
      }

      const auto selected = choose_lane(now);
      if (!selected) {
        break;
      }
      if (!connected_) {
        ++result.work;
        connected_ = peer_.connect(now);
        if (!connected_) {
          break;
        }
        continue;
      }

      LaneState& lane = state(*selected);
      const auto iterator = std::find_if(
          lane.pending.begin(), lane.pending.end(),
          [now](const Pending& pending) { return pending.eligible_at <= now; });
      if (iterator == lane.pending.end() || lane.credits == 0) {
        break;
      }

      in_flight_.emplace(std::move(*iterator));
      lane.pending.erase(iterator);
      --lane.credits;
      note_scheduled(*selected);

      AttemptResult attempted = peer_.exchange(
          in_flight_->identity, in_flight_->lane, in_flight_->wire,
          in_flight_->deadline, now);
      ++result.work;
      const std::size_t returned =
          attempted.status == AttemptStatus::would_block
              ? std::max<std::size_t>(1, attempted.returned_credits)
              : attempted.returned_credits;
      grant_internal(lane, returned);

      Pending pending = std::move(*in_flight_);
      in_flight_.reset();
      handle_attempt(std::move(pending), std::move(attempted), now, result);
    }
    result.connected = connected_;
    return result;
  }

  bool cancel(RequestIdentity identity) noexcept {
    return cancel_from(control_, identity) || cancel_from(data_, identity);
  }

  void force_disconnect() noexcept {
    if (connected_) {
      peer_.disconnect();
      connected_ = false;
    }
  }

  std::size_t grant_credits(Lane lane, std::size_t credits) noexcept {
    return grant_internal(state(lane), credits);
  }

  bool connected() const noexcept { return connected_; }

  std::size_t queued_requests(Lane lane) const noexcept {
    const LaneState& selected = state(lane);
    return selected.pending.size() +
           (in_flight_ && in_flight_->lane == lane ? 1U : 0U);
  }

  std::size_t allocated_bytes(Lane lane) const noexcept {
    return state(lane).budget.bytes();
  }

  std::size_t available_credits(Lane lane) const noexcept {
    return state(lane).credits;
  }

 private:
  struct Pending {
    RequestIdentity identity;
    Lane lane;
    frame::Bytes wire;
    frame::Header header;
    std::uint64_t deadline;
    std::uint64_t eligible_at;
    CompletionSink* sink;
    std::uint32_t attempts;
  };

  struct LaneState {
    explicit LaneState(QueueConfig config)
        : budget({config.maximum_requests, config.maximum_bytes}),
          credits(config.initial_credits),
          maximum_credits(config.maximum_credits) {}

    queues::BoundedBudget budget;
    std::deque<Pending> pending;
    std::size_t credits;
    std::size_t maximum_credits;
  };

  static TransportErrc overload_error(Lane lane) noexcept {
    return lane == Lane::control ? TransportErrc::control_overloaded
                                 : TransportErrc::data_overloaded;
  }

  LaneState& state(Lane lane) noexcept {
    return lane == Lane::control ? control_ : data_;
  }

  const LaneState& state(Lane lane) const noexcept {
    return lane == Lane::control ? control_ : data_;
  }

  bool contains(RequestIdentity identity) const noexcept {
    const auto in = [identity](const LaneState& lane) {
      return std::any_of(lane.pending.begin(), lane.pending.end(),
                         [identity](const Pending& pending) {
                           return pending.identity == identity;
                         });
    };
    return in(control_) || in(data_) ||
           (in_flight_ && in_flight_->identity == identity);
  }

  static std::size_t grant_internal(LaneState& lane,
                                    std::size_t credits) noexcept {
    const std::size_t room = lane.maximum_credits - lane.credits;
    const std::size_t granted = std::min(room, credits);
    lane.credits += granted;
    return granted;
  }

  bool has_ready(const LaneState& lane, std::uint64_t now) const noexcept {
    return lane.credits != 0 &&
           std::any_of(lane.pending.begin(), lane.pending.end(),
                       [now](const Pending& pending) {
                         return pending.eligible_at <= now;
                       });
  }

  std::optional<Lane> choose_lane(std::uint64_t now) const noexcept {
    const bool control_ready = has_ready(control_, now);
    const bool data_ready = has_ready(data_, now);
    if (control_ready && data_ready) {
      return consecutive_control_ >= config_.maximum_control_burst
                 ? Lane::data
                 : Lane::control;
    }
    if (control_ready) {
      return Lane::control;
    }
    if (data_ready) {
      return Lane::data;
    }
    return std::nullopt;
  }

  void note_scheduled(Lane lane) noexcept {
    if (lane == Lane::data) {
      consecutive_control_ = 0;
    } else if (consecutive_control_ !=
               std::numeric_limits<std::uint32_t>::max()) {
      ++consecutive_control_;
    }
  }

  bool expire_one(LaneState& lane, std::uint64_t now,
                  PumpResult& result) noexcept {
    const auto iterator = std::find_if(
        lane.pending.begin(), lane.pending.end(),
        [now](const Pending& pending) { return pending.deadline <= now; });
    if (iterator == lane.pending.end()) {
      return false;
    }
    Pending pending = std::move(*iterator);
    lane.pending.erase(iterator);
    ++result.work;
    ++result.completions;
    finish(lane, std::move(pending), TransportErrc::deadline_exceeded, {});
    return true;
  }

  bool cancel_from(LaneState& lane, RequestIdentity identity) noexcept {
    const auto iterator = std::find_if(
        lane.pending.begin(), lane.pending.end(),
        [identity](const Pending& pending) {
          return pending.identity == identity;
        });
    if (iterator == lane.pending.end()) {
      return false;
    }
    Pending pending = std::move(*iterator);
    lane.pending.erase(iterator);
    finish(lane, std::move(pending), TransportErrc::cancelled, {});
    return true;
  }

  void finish(LaneState& lane, Pending pending, TransportErrc error,
              std::span<const frame::Byte> response) noexcept {
    lane.budget.release(pending.wire.size());
    Completion completion{pending.identity, error, response, pending.attempts};
    pending.sink->complete(completion);
  }

  void drain(LaneState& lane, TransportErrc error) noexcept {
    while (!lane.pending.empty()) {
      Pending pending = std::move(lane.pending.front());
      lane.pending.pop_front();
      finish(lane, std::move(pending), error, {});
    }
  }

  std::uint64_t backoff(std::uint32_t attempts) const noexcept {
    std::uint64_t value = config_.retry.initial_backoff_nanos;
    std::uint32_t shifts = attempts == 0 ? 0 : attempts - 1;
    shifts = std::min<std::uint32_t>(shifts, 63);
    while (shifts-- != 0 && value < config_.retry.maximum_backoff_nanos) {
      const std::uint64_t remaining =
          config_.retry.maximum_backoff_nanos - value;
      value += std::min(value, remaining);
    }
    return value;
  }

  bool requeue(Pending pending, std::uint64_t eligible_at,
               PumpResult& result) noexcept {
    LaneState& lane = state(pending.lane);
    pending.eligible_at = eligible_at;
    try {
      lane.pending.push_back(std::move(pending));
      return true;
    } catch (...) {
      ++result.completions;
      finish(lane, std::move(pending), TransportErrc::unavailable, {});
      return false;
    }
  }

  bool valid_reply(const Pending& pending, const Reply& reply) const noexcept {
    if (reply.identity != pending.identity) {
      return false;
    }
    const auto metadata =
        inspect_wire(reply.wire, config_.maximum_payload, false);
    if (!metadata.header) {
      return false;
    }
    const auto& response = *metadata.header;
    return response.message_type == frame::MessageType::response &&
           response.operation_id == pending.header.operation_id &&
           response.session_id == pending.header.session_id &&
           response.cluster_epoch == pending.header.cluster_epoch &&
           response.write_epoch == pending.header.write_epoch &&
           response.object_generation == pending.header.object_generation &&
           response.deadline_unix_nanos == pending.header.deadline_unix_nanos;
  }

  void handle_attempt(Pending pending, AttemptResult attempted,
                      std::uint64_t now, PumpResult& result) noexcept {
    LaneState& lane = state(pending.lane);
    if (attempted.status == AttemptStatus::would_block) {
      requeue(std::move(pending), now, result);
      return;
    }

    ++pending.attempts;
    ++result.attempts;
    if (attempted.status == AttemptStatus::reply) {
      ++result.completions;
      if (!attempted.reply || !valid_reply(pending, *attempted.reply)) {
        finish(lane, std::move(pending), TransportErrc::invalid_reply, {});
        return;
      }
      const auto response = std::span<const frame::Byte>(attempted.reply->wire);
      finish(lane, std::move(pending), TransportErrc::none, response);
      return;
    }
    if (attempted.status == AttemptStatus::overloaded) {
      ++result.completions;
      finish(lane, std::move(pending), TransportErrc::peer_overloaded, {});
      return;
    }
    if (attempted.status == AttemptStatus::fatal) {
      ++result.completions;
      finish(lane, std::move(pending), TransportErrc::invalid_reply, {});
      return;
    }

    if (attempted.status == AttemptStatus::unavailable ||
        attempted.status == AttemptStatus::connection_lost) {
      if (connected_) {
        peer_.disconnect();
        connected_ = false;
      }
    }
    if (pending.attempts >= config_.retry.maximum_attempts) {
      ++result.completions;
      finish(lane, std::move(pending), TransportErrc::retry_exhausted, {});
      return;
    }
    ++result.retries;
    const std::uint64_t eligible_at =
        saturating_add(now, backoff(pending.attempts));
    requeue(std::move(pending), eligible_at, result);
  }

  Peer& peer_;
  Config config_;
  LaneState control_;
  LaneState data_;
  std::optional<Pending> in_flight_;
  bool connected_{};
  std::uint32_t consecutive_control_{};
};

PersistentTransport::PersistentTransport(Peer& peer, Config config)
    : impl_(std::make_unique<Impl>(peer, config)) {}

PersistentTransport::~PersistentTransport() = default;

PersistentTransport::PersistentTransport(PersistentTransport&&) noexcept =
    default;

PersistentTransport& PersistentTransport::operator=(
    PersistentTransport&&) noexcept = default;

SubmitResult PersistentTransport::submit(RequestView request,
                                         std::uint64_t now_unix_nanos) {
  if (!impl_) {
    return {TransportErrc::unavailable};
  }
  return impl_->submit(request, now_unix_nanos);
}

PumpResult PersistentTransport::pump(std::uint64_t now_unix_nanos,
                                     std::size_t maximum_work) {
  if (!impl_) {
    return {};
  }
  return impl_->pump(now_unix_nanos, maximum_work);
}

bool PersistentTransport::cancel(RequestIdentity identity) noexcept {
  return impl_ && impl_->cancel(identity);
}

void PersistentTransport::force_disconnect() noexcept {
  if (impl_) {
    impl_->force_disconnect();
  }
}

std::size_t PersistentTransport::grant_credits(Lane lane,
                                                std::size_t credits) noexcept {
  return impl_ ? impl_->grant_credits(lane, credits) : 0;
}

bool PersistentTransport::connected() const noexcept {
  return impl_ && impl_->connected();
}

std::size_t PersistentTransport::queued_requests(Lane lane) const noexcept {
  return impl_ ? impl_->queued_requests(lane) : 0;
}

std::size_t PersistentTransport::allocated_bytes(Lane lane) const noexcept {
  return impl_ ? impl_->allocated_bytes(lane) : 0;
}

std::size_t PersistentTransport::available_credits(Lane lane) const noexcept {
  return impl_ ? impl_->available_credits(lane) : 0;
}

}  // namespace harnessfs::rpc::transport
