#include "HFS-C-0042.hpp"

#include <cerrno>
#include <cstdlib>
#include <mutex>
#include <string>

namespace harnessfs::client::fast_path {
namespace {

std::mutex& environment_mutex() {
  static std::mutex mutex;
  return mutex;
}

class ScopedUringEnvironment final {
 public:
  explicit ScopedUringEnvironment(bool enable) : lock_(environment_mutex()) {
    const char* prior = std::getenv("FUSE_URING_ENABLE");
    if (prior != nullptr) {
      had_prior_ = true;
      prior_ = prior;
    }
    if (enable) {
      configured_ = ::setenv("FUSE_URING_ENABLE", "1", 1) == 0;
    } else if (!had_prior_) {
      // The traditional path is already configured when the variable is
      // absent, but the mutex still scopes this decision against another
      // session's capability negotiation.
      configured_ = true;
    } else {
      configured_ = ::unsetenv("FUSE_URING_ENABLE") == 0;
    }
  }

  ~ScopedUringEnvironment() {
    if (!configured_) return;
    if (had_prior_) {
      (void)::setenv("FUSE_URING_ENABLE", prior_.c_str(), 1);
    } else {
      (void)::unsetenv("FUSE_URING_ENABLE");
    }
  }

  [[nodiscard]] bool configured() const noexcept { return configured_; }

 private:
  std::unique_lock<std::mutex> lock_;
  std::string prior_;
  bool had_prior_{};
  bool configured_{};
};

}  // namespace

DispatchPlan make_dispatch_plan(const io_uring::Capabilities& capabilities,
                                bool requested) noexcept {
  return {capabilities, io_uring::select_backend(capabilities, requested), requested};
}

DispatchPlan probe_dispatch_plan(bool requested) {
  const auto capabilities = io_uring::probe_capabilities();
  return make_dispatch_plan(capabilities, requested);
}

Session::Session(std::shared_ptr<core::LowLevelSession> semantic,
                 io_uring::Capabilities capabilities, bool requested)
    : semantic_(std::move(semantic)), plan_(make_dispatch_plan(capabilities, requested)) {}

Session::~Session() {
  if (created_) destroy();
}

core::Error Session::create(core::Dispatcher& dispatcher, std::string_view source) {
  if (semantic_ == nullptr) return {ENODEV};
  if (created_) return {EBUSY};

  const auto create_traditional = [&]() -> core::Error {
    ScopedUringEnvironment disable(false);
    if (!disable.configured()) return {EIO};
    const auto error = semantic_->create(dispatcher, source);
    created_ = !error;
    return error;
  };

  const bool accelerated = plan_.selection.accelerated();
  if (!accelerated) return create_traditional();

  // libfuse 3.18.2 negotiates FUSE_OVER_IO_URING during INIT and continues to
  // use /dev/fuse for notifications and interrupts.  The environment is read
  // only by fuse_session_new, and is restored before another thread can enter
  // a different mount.
  core::Error error{};
  bool configured = false;
  {
    ScopedUringEnvironment enable(true);
    configured = enable.configured();
    if (configured) error = semantic_->create(dispatcher, source);
  }
  if (!configured) {
    plan_.selection = {Backend::dev_fuse,
                       io_uring::CapabilityFailure::io_uring_unavailable};
    return create_traditional();
  }
  if (!error) {
    created_ = true;
    return {};
  }

  // Capability checks are advisory because the running libfuse build may be
  // compiled without HAVE_URING or the kernel may reject the negotiated ring.
  // Tear down the failed attempt and retry the exact same semantic session on
  // the traditional transport before surfacing an error.
  semantic_->destroy();
  plan_.selection = {Backend::dev_fuse,
                     io_uring::CapabilityFailure::io_uring_unavailable};
  return create_traditional();
}

core::Error Session::mount(std::string_view mountpoint) {
  return semantic_ == nullptr ? core::Error{ENODEV} : semantic_->mount(mountpoint);
}

core::Error Session::loop() {
  return semantic_ == nullptr ? core::Error{ENODEV} : semantic_->loop();
}

void Session::request_exit() noexcept {
  if (semantic_ != nullptr) semantic_->request_exit();
}

void Session::unmount() noexcept {
  if (semantic_ != nullptr) semantic_->unmount();
}

void Session::destroy() noexcept {
  if (semantic_ != nullptr) semantic_->destroy();
  created_ = false;
}

Backend Session::backend() const noexcept { return plan_.selection.backend; }

io_uring::CapabilityFailure Session::fallback_reason() const noexcept {
  return plan_.selection.failure;
}

const DispatchPlan& Session::plan() const noexcept { return plan_; }

std::shared_ptr<core::LowLevelSession> make_session(bool requested) {
  return make_session(io_uring::probe_capabilities(), requested);
}

std::shared_ptr<core::LowLevelSession> make_session(
    const io_uring::Capabilities& capabilities, bool requested) {
  return std::make_shared<Session>(core::make_libfuse_session(), capabilities,
                                   requested);
}

}  // namespace harnessfs::client::fast_path
