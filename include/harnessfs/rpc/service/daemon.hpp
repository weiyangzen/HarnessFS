#pragma once

#include "harnessfs/rpc/service/service.hpp"

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <future>
#include <memory>
#include <mutex>
#include <stop_token>
#include <thread>

namespace harnessfs::rpc::service {

enum class LifecycleState {
  created,
  running,
  draining,
  stopping,
  stopped,
};

enum class ShutdownMode {
  orderly,
  forced,
};

struct DaemonConfig {
  version::Range supported_versions{version::kSupported};
  std::size_t maximum_payload{frame::kMaximumPayload};
  std::size_t maximum_pending_calls{64};
};

class Daemon final : public Endpoint {
 public:
  explicit Daemon(Dispatcher dispatcher, DaemonConfig config = {});
  ~Daemon() override;

  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  [[nodiscard]] bool start();
  void shutdown(ShutdownMode mode = ShutdownMode::orderly);

  [[nodiscard]] LifecycleState state() const noexcept;
  [[nodiscard]] std::size_t pending_calls() const noexcept;

  [[nodiscard]] ConnectResult connect(version::Range peer) override;
  [[nodiscard]] WireResult exchange(frame::Bytes request) override;

 private:
  struct Work {
    explicit Work(frame::Bytes value) : request(std::move(value)) {}
    frame::Bytes request;
    std::promise<WireResult> completion;
  };

  void run(std::stop_token stop);
  void fail_pending_locked(ServiceErrc error);

  Server server_;
  std::size_t maximum_pending_calls_;
  mutable std::mutex mutex_;
  std::condition_variable condition_;
  std::deque<std::shared_ptr<Work>> queue_;
  LifecycleState state_{LifecycleState::created};
  std::jthread worker_;
};

}  // namespace harnessfs::rpc::service
