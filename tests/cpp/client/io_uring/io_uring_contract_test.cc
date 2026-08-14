#include "../../../../src/client/fast_path_dispatch/HFS-C-0042.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>

namespace fast_path = harnessfs::client::fast_path;
namespace io_uring = harnessfs::client::io_uring;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

io_uring::Capabilities supported() {
  return {{6, 14, 0}, {3, 18, 2}, true, true, true};
}

class FakeSession final : public core::LowLevelSession {
 public:
  explicit FakeSession(bool fail_first = false) : fail_first_(fail_first) {}

  core::Error create(core::Dispatcher&, std::string_view) override {
    ++creates;
    const char* enabled = std::getenv("FUSE_URING_ENABLE");
    const bool uring_enabled =
        enabled != nullptr && std::string_view(enabled) == "1";
    saw_uring_environment |= uring_enabled;
    fallback_saw_uring_environment |= creates > 1 && uring_enabled;
    if (fail_first_ && creates == 1) return {EOPNOTSUPP};
    return {};
  }
  core::Error mount(std::string_view) override { return {}; }
  core::Error loop() override { return {}; }
  void request_exit() noexcept override {}
  void unmount() noexcept override {}
  void destroy() noexcept override { ++destroys; }

  int creates{};
  int destroys{};
  bool saw_uring_environment{};
  bool fallback_saw_uring_environment{};

 private:
  bool fail_first_{};
};

void capability_matrix() {
  expect(io_uring::parse_kernel_version("6.14.0-28-generic") ==
             io_uring::KernelVersion{6, 14, 0},
         "kernel release parser ignores distro suffix");
  expect(io_uring::parse_libfuse_version("3.18.2") ==
             io_uring::LibfuseVersion{3, 18, 2},
         "libfuse release parser handles the required patch version");
  expect(io_uring::select_backend(supported()).accelerated(),
         "all capability gates admit the accelerated backend");
  auto old_kernel = supported();
  old_kernel.kernel = {6, 8, 0};
  const auto old_selection = io_uring::select_backend(old_kernel);
  expect(!old_selection.accelerated() &&
             old_selection.failure == io_uring::CapabilityFailure::kernel_too_old,
         "Ubuntu 24.04 kernels retain the traditional /dev/fuse path");
  auto old_fuse = supported();
  old_fuse.libfuse = {3, 18, 1};
  expect(io_uring::select_backend(old_fuse).failure ==
             io_uring::CapabilityFailure::libfuse_too_old,
         "the vulnerable libfuse patch level is rejected");
  expect(io_uring::select_backend(supported(), false).failure ==
             io_uring::CapabilityFailure::disabled,
         "operators can disable the optional path without changing semantics");
}

void semantic_delegation_and_fallback() {
  auto model = std::make_shared<core::MemoryFileModel>();
  core::Dispatcher dispatcher(model);
  auto fake = std::make_shared<FakeSession>();
  fast_path::Session accelerated(fake, supported());
  auto error = accelerated.create(dispatcher, "harness");
  expect(!error && accelerated.backend() == fast_path::Backend::io_uring,
         "eligible session delegates create through io_uring negotiation");
  expect(fake->saw_uring_environment,
         "libfuse receives the explicit io_uring enable gate");
  accelerated.destroy();

  const char* prior_environment = std::getenv("FUSE_URING_ENABLE");
  const std::string prior_value = prior_environment == nullptr
                                      ? std::string{}
                                      : std::string(prior_environment);
  const bool had_environment = prior_environment != nullptr;
  (void)::setenv("FUSE_URING_ENABLE", "1", 1);
  auto disabled_fake = std::make_shared<FakeSession>();
  fast_path::Session disabled(disabled_fake, supported(), false);
  error = disabled.create(dispatcher, "harness");
  expect(!error && !disabled_fake->saw_uring_environment,
         "an explicit disable masks a stale io_uring environment");
  disabled.destroy();
  if (had_environment) {
    (void)::setenv("FUSE_URING_ENABLE", prior_value.c_str(), 1);
  } else {
    (void)::unsetenv("FUSE_URING_ENABLE");
  }

  auto fallback_fake = std::make_shared<FakeSession>(true);
  fast_path::Session fallback(fallback_fake, supported());
  error = fallback.create(dispatcher, "harness");
  expect(!error && fallback.backend() == fast_path::Backend::dev_fuse &&
             fallback_fake->creates == 2 && fallback_fake->destroys == 1,
         "failed negotiation retries the same semantic session on /dev/fuse");
  expect(!fallback_fake->fallback_saw_uring_environment,
         "traditional retry runs after the io_uring environment is restored");
}

}  // namespace

int main() {
  capability_matrix();
  semantic_delegation_and_fallback();
  if (failures != 0) return 1;
  std::cout << "client io_uring capability and fallback contract passed\n";
  return 0;
}
