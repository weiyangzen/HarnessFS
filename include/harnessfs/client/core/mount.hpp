#pragma once

#include <memory>
#include <string_view>

#include <harnessfs/client/core/core.hpp>

namespace harnessfs::client::core {

enum class MountState {
  stopped,
  starting,
  running,
  exited,
  stopping,
};

class LowLevelSession {
 public:
  virtual ~LowLevelSession() = default;
  [[nodiscard]] virtual Error create(Dispatcher& dispatcher,
                                     std::string_view source) = 0;
  [[nodiscard]] virtual Error mount(std::string_view mountpoint) = 0;
  [[nodiscard]] virtual Error loop() = 0;
  virtual void request_exit() noexcept = 0;
  virtual void unmount() noexcept = 0;
  virtual void destroy() noexcept = 0;
};

// Creates a traditional /dev/fuse libfuse3 low-level session. libfuse is
// resolved at runtime so the correctness core still builds on hosts that only
// install the runtime ABI. Missing/incompatible libfuse is reported as ENOSYS.
[[nodiscard]] std::shared_ptr<LowLevelSession> make_libfuse_session();

class LowLevelMount final {
 public:
  explicit LowLevelMount(Dispatcher& dispatcher,
                         std::shared_ptr<LowLevelSession> session = {});
  ~LowLevelMount();
  LowLevelMount(const LowLevelMount&) = delete;
  LowLevelMount& operator=(const LowLevelMount&) = delete;

  [[nodiscard]] Error start(std::string_view mountpoint);
  [[nodiscard]] Error stop() noexcept;
  [[nodiscard]] MountState state() const noexcept;
  [[nodiscard]] Error last_error() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::core
