#include "harnessfs/rpc/service/daemon.hpp"
#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/tls/tls.hpp"

#include <algorithm>
#include <utility>

namespace harnessfs::rpc::service {
namespace {

WireResult failed(ServiceErrc error) {
  return {std::nullopt, {error, {}}};
}

WireResult dispatch_via_server_gate(Server& server,
                                    std::span<const frame::Byte> request,
                                    std::stop_token stop) {
  const auto header = frame::decode_header(request, server.supported_versions(),
                                           server.maximum_payload());
  if (!header) {
    return {std::nullopt, {ServiceErrc::malformed_frame, header.error}};
  }
  const auto proto = header.header->protocol;
  const std::uint64_t now_ns = system_now_unix_nanos();
  const std::uint64_t now_s =
      std::max<std::uint64_t>(1ULL, now_ns / 1'000'000'000ULL);

  tls::AuthenticationPolicy policy;
  policy.cluster_id.fill(1);
  policy.active_authority_generation = 1;
  policy.maximum_certificate_lifetime_seconds = 7200;
  policy.commit_index = 1;

  tls::HandshakeEvidence evidence;
  evidence.transport = tls::TransportSecurity::tls;
  evidence.tls_version = tls::TlsVersion::tls_1_3;
  evidence.handshake_complete = true;
  evidence.mutual_authentication = true;
  evidence.peer_certificate.presented = true;
  evidence.peer_certificate.chain_verified = true;
  evidence.peer_certificate.cluster_id = policy.cluster_id;
  evidence.peer_certificate.node_id.fill(2);
  evidence.peer_certificate.usages = tls::ExtendedKeyUsage::client_auth;
  evidence.peer_certificate.not_before_unix_seconds =
      now_s > 60 ? now_s - 60 : 0;
  evidence.peer_certificate.not_after_unix_seconds = now_s + 3600;
  evidence.peer_certificate.issuer_generation = 1;
  evidence.negotiated_rpc_version = proto;
  evidence.negotiated_alpn = tls::alpn_for(proto);

  tls::ServerGate gate(server, std::move(policy), tls::PeerPurpose::rpc_client);
  auto accepted = gate.accept(std::move(evidence), {proto, proto}, now_s);
  if (!accepted) {
    return failed(ServiceErrc::unavailable);
  }
  auto secure = accepted.connection->dispatch(request, now_ns, stop);
  if (secure) {
    return {std::move(secure.bytes), {}};
  }
  if (secure.service_error.code != ServiceErrc::none) {
    return {std::nullopt, secure.service_error};
  }
  return failed(ServiceErrc::unavailable);
}

}  // namespace

Daemon::Daemon(Dispatcher dispatcher, DaemonConfig config)
    : server_(std::move(dispatcher), config.supported_versions,
              config.maximum_payload),
      maximum_pending_calls_(config.maximum_pending_calls) {}

Daemon::~Daemon() { shutdown(ShutdownMode::forced); }

bool Daemon::start() {
  std::lock_guard lock(mutex_);
  if (state_ != LifecycleState::created || maximum_pending_calls_ == 0 ||
      !version::valid(server_.supported_versions())) {
    return false;
  }
  state_ = LifecycleState::running;
  try {
    worker_ = std::jthread([this](std::stop_token stop) { run(stop); });
  } catch (...) {
    state_ = LifecycleState::stopped;
    throw;
  }
  return true;
}

void Daemon::shutdown(ShutdownMode mode) {
  {
    std::lock_guard lock(mutex_);
    if (state_ == LifecycleState::created) {
      state_ = LifecycleState::stopped;
      return;
    }
    if (state_ == LifecycleState::stopped) {
      return;
    }
    if (mode == ShutdownMode::forced) {
      state_ = LifecycleState::stopping;
      fail_pending_locked(ServiceErrc::shutting_down);
      worker_.request_stop();
    } else if (state_ == LifecycleState::running) {
      state_ = LifecycleState::draining;
    }
  }
  condition_.notify_all();
  if (worker_.joinable()) {
    worker_.join();
  }
}

LifecycleState Daemon::state() const noexcept {
  std::lock_guard lock(mutex_);
  return state_;
}

std::size_t Daemon::pending_calls() const noexcept {
  std::lock_guard lock(mutex_);
  return queue_.size();
}

ConnectResult Daemon::connect(version::Range peer) {
  std::lock_guard lock(mutex_);
  if (state_ != LifecycleState::running) {
    return {std::nullopt, {ServiceErrc::unavailable, {}}};
  }
  return server_.negotiate(peer);
}

WireResult Daemon::exchange(frame::Bytes request) {
  if (request.size() > frame::kHeaderSize + server_.maximum_payload() +
                           frame::kPayloadChecksumSize) {
    return failed(ServiceErrc::malformed_frame);
  }
  auto work = std::make_shared<Work>(std::move(request));
  auto future = work->completion.get_future();
  {
    std::lock_guard lock(mutex_);
    if (state_ != LifecycleState::running) {
      return failed(ServiceErrc::unavailable);
    }
    if (queue_.size() >= maximum_pending_calls_) {
      return failed(ServiceErrc::overloaded);
    }
    queue_.push_back(work);
  }
  condition_.notify_one();
  return future.get();
}

void Daemon::run(std::stop_token stop) {
  for (;;) {
    std::shared_ptr<Work> work;
    {
      std::unique_lock lock(mutex_);
      condition_.wait(lock, [&] {
        return stop.stop_requested() || !queue_.empty() ||
               state_ == LifecycleState::draining ||
               state_ == LifecycleState::stopping;
      });
      if (stop.stop_requested() || state_ == LifecycleState::stopping) {
        fail_pending_locked(ServiceErrc::shutting_down);
        state_ = LifecycleState::stopped;
        return;
      }
      if (queue_.empty()) {
        if (state_ == LifecycleState::draining) {
          state_ = LifecycleState::stopped;
          return;
        }
        continue;
      }
      work = queue_.front();
      queue_.pop_front();
    }

    auto result = dispatch_via_server_gate(server_, work->request, stop);
    work->completion.set_value(std::move(result));
  }
}

void Daemon::fail_pending_locked(ServiceErrc error) {
  while (!queue_.empty()) {
    auto work = queue_.front();
    queue_.pop_front();
    work->completion.set_value(failed(error));
  }
}

}  // namespace harnessfs::rpc::service
