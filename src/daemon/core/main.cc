#include "harnessfs/rpc/service/daemon.hpp"
#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>
#include <harnessfs/one_host/assembly.hpp>

#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <limits>
#include <fcntl.h>
#include <pthread.h>
#include <string_view>
#include <string>
#include <thread>
#include <utility>
#include <unistd.h>

namespace {

using harnessfs::rpc::frame::Byte;
using harnessfs::rpc::frame::Frame;
using harnessfs::rpc::frame::Identifier;
using harnessfs::rpc::service::Daemon;
using harnessfs::rpc::service::Dispatcher;
using harnessfs::rpc::service::HandlerResult;
using harnessfs::rpc::service::LoopbackClient;
using harnessfs::rpc::service::ShutdownMode;

constexpr Identifier kEchoOperation{
    'h', 'a', 'r', 'n', 'e', 's', 's', 'f', 's', '-', 'e', 'c', 'h', 'o', 1, 0};

Identifier filled(Byte value) {
  Identifier result{};
  result.fill(value);
  return result;
}

Dispatcher echo_dispatcher() {
  Dispatcher dispatcher;
  const bool registered = dispatcher.register_handler(
      kEchoOperation, [](const Frame& request, std::stop_token) {
        return HandlerResult::success(request.payload);
      });
  if (!registered) {
    std::terminate();
  }
  return dispatcher;
}

int self_test() {
  Daemon daemon(echo_dispatcher());
  if (!daemon.start()) {
    return 1;
  }
  LoopbackClient client(daemon);
  if (!client.connect()) {
    daemon.shutdown(ShutdownMode::forced);
    return 1;
  }
  Frame request;
  request.header.cluster_epoch = 1;
  request.header.operation_id = kEchoOperation;
  request.header.deadline_unix_nanos = std::numeric_limits<std::uint64_t>::max();
  request.header.session_id = filled(7);
  request.header.write_epoch = 1;
  request.header.object_generation = 1;
  request.payload = {'r', 'e', 'a', 'd', 'y'};
  const auto response = client.call(std::move(request));
  daemon.shutdown();
  return response && response.response->payload ==
                         harnessfs::rpc::frame::Bytes{'r', 'e', 'a', 'd', 'y'}
             ? 0
             : 1;
}

void usage() {
  std::cout << "usage: hfsd [--help] [--version] [--self-test]\n"
               "       hfsd --mount PATH --device DEVICE --cluster ID "
               "--ready-fd FD\n";
}

int mount_client(int argc, char** argv) {
  std::string mountpoint;
  std::string device;
  std::string cluster;
  int ready_fd = -1;
  for (int index = 1; index + 1 < argc; index += 2) {
    const std::string_view option(argv[index]);
    const std::string_view value(argv[index + 1]);
    if (option == "--mount") {
      mountpoint = value;
    } else if (option == "--device") {
      device = value;
    } else if (option == "--cluster") {
      cluster = value;
    } else if (option == "--ready-fd") {
      const auto parsed =
          std::from_chars(value.data(), value.data() + value.size(), ready_fd);
      if (parsed.ec != std::errc{} ||
          parsed.ptr != value.data() + value.size()) {
        ready_fd = -1;
      }
    } else {
      usage();
      return 2;
    }
  }
  if (argc != 9 || mountpoint.empty() || device.empty() || cluster.empty() ||
      ready_fd < 0) {
    usage();
    return 2;
  }

  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return 1;

  auto model = harnessfs::one_host::open_model(device, cluster);
  if (!model) {
    std::cerr << "hfsd: durable store reopen failed: "
              << harnessfs::one_host::to_string(model.error().code) << ": "
              << model.error().detail << '\n';
    close(ready_fd);
    return 1;
  }
  harnessfs::client::core::Dispatcher dispatcher(std::move(model.value()));
  harnessfs::client::core::LowLevelMount mount(dispatcher);
  const auto error = mount.start(mountpoint);
  if (error) {
    std::cerr << "hfsd: FUSE mount failed: errno=" << error.number << '\n';
    close(ready_fd);
    return 1;
  }
  // Once mounted, the serving process outlives its CLI/SSH caller. Keeping
  // the caller's output pipes open prevents command capture from observing
  // EOF even after hfs mount exits successfully. Preserve startup diagnostics
  // until this point, then detach only the standard streams, not ready_fd.
  const int detached = open("/dev/null", O_RDWR | O_CLOEXEC);
  if (detached < 0) {
    close(ready_fd);
    (void)mount.stop();
    return 1;
  }
  for (int stream = 0; stream < 3; ++stream) {
    if (dup2(detached, stream) < 0) {
      close(detached);
      close(ready_fd);
      (void)mount.stop();
      return 1;
    }
  }
  close(detached);
  const char ready = 'R';
  if (write(ready_fd, &ready, 1) != 1) {
    close(ready_fd);
    (void)mount.stop();
    return 1;
  }
  close(ready_fd);

  bool signaled = false;
  while (mount.state() == harnessfs::client::core::MountState::running) {
    timespec timeout{0, 50'000'000};
    const int received = sigtimedwait(&signals, nullptr, &timeout);
    if (received == SIGINT || received == SIGTERM) {
      signaled = true;
      break;
    }
    if (received < 0 && errno != EAGAIN && errno != EINTR) break;
  }
  const auto stopped = mount.stop();
  return stopped && !signaled ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1 && std::string_view(argv[1]) == "--mount") {
    return mount_client(argc, argv);
  }
  if (argc > 2) {
    usage();
    return 2;
  }
  if (argc == 2) {
    const std::string_view argument(argv[1]);
    if (argument == "--help") {
      usage();
      return 0;
    }
    if (argument == "--version") {
      std::cout << "hfsd 0.1 rpc 1.1\n";
      return 0;
    }
    if (argument == "--self-test") {
      return self_test();
    }
    usage();
    return 2;
  }

  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
    std::cerr << "hfsd: unable to install signal mask\n";
    return 1;
  }

  Daemon daemon(echo_dispatcher());
  if (!daemon.start()) {
    std::cerr << "hfsd: startup failed\n";
    return 1;
  }
  std::cout << "hfsd ready\n" << std::flush;

  int signal = 0;
  if (sigwait(&signals, &signal) != 0) {
    daemon.shutdown(ShutdownMode::forced);
    return 1;
  }
  daemon.shutdown(signal == SIGTERM ? ShutdownMode::orderly
                                    : ShutdownMode::forced);
  return 0;
}
