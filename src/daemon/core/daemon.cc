#include "harnessfs/rpc/service/daemon.hpp"

#include <utility>

namespace harnessfs::rpc::service {
namespace {

WireResult failed(ServiceErrc error) {
  return {std::nullopt, {error, {}}};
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

    auto result = server_.dispatch(work->request, system_now_unix_nanos(), stop);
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
