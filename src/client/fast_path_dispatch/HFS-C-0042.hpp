#pragma once

#include "../io_uring/io_uring.hpp"

#include <harnessfs/client/core/mount.hpp>

#include <memory>
#include <string_view>

namespace harnessfs::client::fast_path {

using Backend = io_uring::Selection::Backend;

struct DispatchPlan {
  io_uring::Capabilities capabilities{};
  io_uring::Selection selection{};
  bool requested{true};
};

[[nodiscard]] DispatchPlan make_dispatch_plan(
    const io_uring::Capabilities& capabilities, bool requested = true) noexcept;
[[nodiscard]] DispatchPlan probe_dispatch_plan(bool requested = true);

// This session deliberately has no request handlers.  It delegates every
// operation to the accepted low-level libfuse session, changing only the
// transport negotiation environment for a capability-qualified create().
// Consequently unsupported kernels and all optional-operation fallbacks use
// the byte-for-byte semantic implementation already covered by FUSE tests.
class Session final : public core::LowLevelSession {
 public:
  explicit Session(std::shared_ptr<core::LowLevelSession> semantic,
                   io_uring::Capabilities capabilities, bool requested = true);
  ~Session() override;

  [[nodiscard]] core::Error create(core::Dispatcher& dispatcher,
                                   std::string_view source) override;
  [[nodiscard]] core::Error mount(std::string_view mountpoint) override;
  [[nodiscard]] core::Error loop() override;
  void request_exit() noexcept override;
  void unmount() noexcept override;
  void destroy() noexcept override;

  [[nodiscard]] Backend backend() const noexcept;
  [[nodiscard]] io_uring::CapabilityFailure fallback_reason() const noexcept;
  [[nodiscard]] const DispatchPlan& plan() const noexcept;

 private:
  std::shared_ptr<core::LowLevelSession> semantic_;
  DispatchPlan plan_;
  bool created_{};
};

[[nodiscard]] std::shared_ptr<core::LowLevelSession> make_session(
    bool requested = true);
[[nodiscard]] std::shared_ptr<core::LowLevelSession> make_session(
    const io_uring::Capabilities& capabilities, bool requested = true);

}  // namespace harnessfs::client::fast_path
