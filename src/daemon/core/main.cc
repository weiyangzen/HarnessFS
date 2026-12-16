#include "server_assembly.hpp"
#include "src/daemon/mount_assembly/mount_assembly.hpp"
#include "src/daemon/w6/w6_daemon_runtime.hpp"

#include "harnessfs/rpc/service/daemon.hpp"
#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>
#include <harnessfs/one_host/assembly.hpp>

#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <pthread.h>
#include <string>
#include <string_view>
#include <unistd.h>

namespace {

using harnessfs::daemon::core::ServerAssembly;
using harnessfs::daemon::core::ServerConfig;
using harnessfs::rpc::frame::Frame;
using harnessfs::rpc::frame::Identifier;
using harnessfs::rpc::service::Daemon;
using harnessfs::rpc::service::Dispatcher;
using harnessfs::rpc::service::HandlerResult;
using harnessfs::rpc::service::ShutdownMode;

constexpr Identifier kStatusOp{
    'h', 'f', 's', '-', 's', 't', 'a', 't', 'u', 's', 0, 0, 0, 0, 0, 1};

Dispatcher status_dispatcher() {
  Dispatcher dispatcher;
  const bool registered = dispatcher.register_handler(
      kStatusOp, [](const Frame&, std::stop_token) {
        const std::string ready = "hfsd ready";
        return HandlerResult::success(
            harnessfs::rpc::frame::Bytes(ready.begin(), ready.end()));
      });
  if (!registered) {
    std::terminate();
  }
  return dispatcher;
}

void usage(std::ostream& os = std::cout) {
  os << "usage: hfsd [--help] [--version] [--self-test] [--w6-self-test]\n"
        "       hfsd --server [--state-dir DIR] [--disk PATH] [--cluster ID]\n"
        "            [--node-id ID] [--listen HOST:PORT]\n"
        "            [--bootstrap-listen HOST:PORT] [--metrics-listen HOST:PORT]\n"
        "            [--memory-limit-bytes N] [--reactor-cores N]\n"
        "            [--git-gateway] [--git-gateway-listen HOST:PORT]\n"
        "            [--git-gateway-tls] [--git-gateway-repo PATH]\n"
        "       hfsd --mount PATH --device DEVICE --cluster ID --ready-fd FD\n"
        "            [--state-dir DIR] [--allow-other]\n"
        "            [--allowed-uid-range MIN-MAX] [--root-squash]\n";
}

bool parse_u64(std::string_view sv, std::uint64_t& out) noexcept {
  if (sv.empty() || sv.front() == '-') {
    return false;
  }
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
  return ec == std::errc{} && ptr == sv.data() + sv.size();
}

bool parse_uid_range_bounds(std::string_view sv, std::uint32_t& lo_out,
                            std::uint32_t& hi_out) noexcept {
  const auto dash = sv.find('-');
  if (dash == std::string_view::npos || dash == 0 || dash + 1 >= sv.size()) {
    return false;
  }
  std::uint64_t lo = 0;
  std::uint64_t hi = 0;
  if (!parse_u64(sv.substr(0, dash), lo) ||
      !parse_u64(sv.substr(dash + 1), hi) || lo > hi || hi > 0xFFFFFFFFULL) {
    return false;
  }
  lo_out = static_cast<std::uint32_t>(lo);
  hi_out = static_cast<std::uint32_t>(hi);
  return true;
}

int run_server(int argc, char** argv) {
  harnessfs::daemon::mount_assembly::FullServerConfig full_cfg;
  ServerConfig& cfg = full_cfg.base;
  if (const char* env_state = std::getenv("HFS_STATE_DIRECTORY");
      env_state != nullptr && *env_state != '\0') {
    cfg.state_dir = env_state;
  }
  if (const char* env_boot = std::getenv("HFS_BOOTSTRAP_LISTEN");
      env_boot != nullptr && *env_boot != '\0') {
    cfg.bootstrap_listen_address = env_boot;
  }
  if (const char* env_met = std::getenv("HFS_METRICS_LISTEN");
      env_met != nullptr && *env_met != '\0') {
    full_cfg.metrics_listen_address = env_met;
  }
  cfg.memory_limit_bytes =
      harnessfs::daemon::core::default_memory_limit_bytes();
  cfg.reactor_cores = 1;
  cfg.start_bootstrap_endpoint = true;
  harnessfs::daemon::w6::W6DaemonConfig w6_cfg{};
  w6_cfg.enable_git_gateway = false;
  w6_cfg.git_gateway_tls13 = false;

  for (int i = 2; i < argc; ++i) {
    const std::string_view opt(argv[i]);
    if (opt == "--git-gateway") {
      cfg.git_gateway = true;
      w6_cfg.enable_git_gateway = true;
      continue;
    }
    if (opt == "--git-gateway-tls") {
      w6_cfg.git_gateway_tls13 = true;
      continue;
    }
    auto next_val = [&](std::string_view name, std::string_view& val) -> bool {
      if (i + 1 >= argc) {
        std::cerr << "hfsd: missing value for " << name << '\n';
        return false;
      }
      val = argv[++i];
      return true;
    };
    std::string_view val;
    if (opt == "--state-dir") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.state_dir = val;
    } else if (opt == "--disk") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.disk_path = std::string(val);
    } else if (opt == "--cluster") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.cluster_id = std::string(val);
    } else if (opt == "--node-id") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.node_id = std::string(val);
    } else if (opt == "--listen") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.listen_address = std::string(val);
    } else if (opt == "--bootstrap-listen") {
      if (!next_val(opt, val) || val.empty()) return 2;
      cfg.bootstrap_listen_address = std::string(val);
    } else if (opt == "--metrics-listen") {
      if (!next_val(opt, val) || val.empty()) return 2;
      full_cfg.metrics_listen_address = std::string(val);
    } else if (opt == "--memory-limit-bytes") {
      std::uint64_t parsed = 0;
      if (!next_val(opt, val) || !parse_u64(val, parsed) || parsed == 0) {
        std::cerr << "hfsd: invalid --memory-limit-bytes (must be > 0)\n";
        return 2;
      }
      cfg.memory_limit_bytes = static_cast<std::size_t>(parsed);
    } else if (opt == "--reactor-cores") {
      std::uint64_t parsed = 0;
      if (!next_val(opt, val) || !parse_u64(val, parsed) || parsed == 0 ||
          parsed > 1024) {
        std::cerr << "hfsd: invalid --reactor-cores (must be >= 1)\n";
        return 2;
      }
      cfg.reactor_cores = static_cast<std::uint32_t>(parsed);
    } else if (opt == "--git-gateway-listen") {
      if (!next_val(opt, val) ||
          !harnessfs::daemon::w6::parse_host_port(
              val, w6_cfg.git_gateway_bind, w6_cfg.git_gateway_port)) {
        std::cerr << "hfsd: invalid --git-gateway-listen (expected HOST:PORT)\n";
        return 2;
      }
    } else if (opt == "--git-gateway-repo") {
      if (!next_val(opt, val) || val.empty() || val.front() != '/') {
        std::cerr << "hfsd: invalid --git-gateway-repo (expected leading '/')\n";
        return 2;
      }
      w6_cfg.git_gateway_repo_path = std::string(val);
    } else {
      std::cerr << "hfsd: unknown --server option: " << opt << '\n';
      usage(std::cerr);
      return 2;
    }
  }

  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
    std::cerr << "hfsd: unable to install signal mask\n";
    return 1;
  }

  if (w6_cfg.enable_git_gateway) {
    w6_cfg.state_dir = cfg.state_dir.empty() ? std::filesystem::path("/var/lib/harnessfs")
                                             : cfg.state_dir;
    if (!cfg.cluster_id.empty()) w6_cfg.cluster_id = cfg.cluster_id;
    if (!cfg.node_id.empty()) w6_cfg.node_id = cfg.node_id;
    w6_cfg.initial_committed_feature_mask = harnessfs::format::w6::kFullV22Mask;
  }

  auto [assembly, err] =
      harnessfs::daemon::mount_assembly::FullServerAssembly::create(
          std::move(full_cfg));
  if (!assembly) {
    std::cerr << "hfsd: server initialization failed: " << err << '\n';
    return 1;
  }
  if (!assembly->start(err)) {
    std::cerr << "hfsd: server start failed: " << err << '\n';
    return 1;
  }

  std::unique_ptr<harnessfs::daemon::w6::W6DaemonRuntime> w6_runtime;
  if (w6_cfg.enable_git_gateway) {
    auto w6_res = harnessfs::daemon::w6::W6DaemonRuntime::create(std::move(w6_cfg));
    if (!w6_res) {
      std::cerr << "hfsd: Wave-6 runtime init failed: "
                << w6_res.error().message << '\n';
      assembly->stop();
      return 1;
    }
    w6_runtime = std::move(w6_res.value());
    std::string gw_err;
    if (!w6_runtime->start_git_gateway(gw_err)) {
      std::cerr << "hfsd: --git-gateway start failed: " << gw_err << '\n';
      assembly->stop();
      return 1;
    }
  }

  int sig = 0;
  if (sigwait(&signals, &sig) != 0) {
    if (w6_runtime) w6_runtime->stop_git_gateway();
    assembly->stop();
    return 1;
  }
  if (w6_runtime) w6_runtime->stop_git_gateway();
  assembly->stop();
  return 0;
}

int mount_client(int argc, char** argv) {
  harnessfs::daemon::mount_assembly::MountAssemblyConfig mcfg;
  if (const char* env_state = std::getenv("HFS_STATE_DIRECTORY");
      env_state != nullptr && *env_state != '\0') {
    mcfg.state_dir = env_state;
  }
  int ready_fd = -1;
  for (int index = 1; index < argc;) {
    const std::string_view option(argv[index]);
    if (option == "--allow-other") {
      mcfg.allow_other = true;
      ++index;
      continue;
    }
    if (option == "--root-squash") {
      mcfg.root_squash.enabled = true;
      ++index;
      continue;
    }
    if (index + 1 >= argc) {
      usage(std::cerr);
      return 2;
    }
    const std::string_view value(argv[index + 1]);
    index += 2;
    if (option == "--mount") {
      mcfg.mountpoint = value;
    } else if (option == "--device") {
      mcfg.device_path = value;
    } else if (option == "--cluster") {
      mcfg.cluster_id = value;
    } else if (option == "--state-dir") {
      if (value.empty()) return 2;
      mcfg.state_dir = value;
    } else if (option == "--ready-fd") {
      const auto parsed =
          std::from_chars(value.data(), value.data() + value.size(), ready_fd);
      if (parsed.ec != std::errc{} ||
          parsed.ptr != value.data() + value.size()) {
        ready_fd = -1;
      }
    } else if (option == "--allowed-uid-range") {
      if (!parse_uid_range_bounds(value, mcfg.allowed_uid_min,
                                  mcfg.allowed_uid_max)) {
        std::cerr << "hfsd: invalid --allowed-uid-range '" << value
                  << "' (expected MIN-MAX)\n";
        return 2;
      }
      mcfg.has_allowed_uid_range = true;
    } else {
      usage(std::cerr);
      return 2;
    }
  }
  if (mcfg.mountpoint.empty() || mcfg.device_path.empty() ||
      mcfg.cluster_id.empty() || ready_fd < 0) {
    usage(std::cerr);
    return 2;
  }
  if (ready_fd <= 2) {
    const int dup_fd = ::fcntl(ready_fd, F_DUPFD_CLOEXEC, 3);
    if (dup_fd < 0) {
      std::cerr << "hfsd: invalid --ready-fd\n";
      return 2;
    }
    ready_fd = dup_fd;
  }
  std::signal(SIGPIPE, SIG_IGN);

  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return 1;

  auto [mnt, merr] =
      harnessfs::daemon::mount_assembly::MountAssembly::create(std::move(mcfg));
  if (!mnt) {
    std::cerr << "hfsd: mount assembly initialization failed: " << merr << '\n';
    close(ready_fd);
    return 1;
  }
  const auto error = mnt->start_fuse_mount();
  if (error) {
    std::cerr << "hfsd: FUSE mount failed: errno=" << error.number << '\n';
    close(ready_fd);
    return 1;
  }
  const int detached = open("/dev/null", O_RDWR | O_CLOEXEC);
  if (detached < 0) {
    close(ready_fd);
    (void)mnt->stop_fuse_mount();
    return 1;
  }
  for (int stream = 0; stream < 3; ++stream) {
    if (dup2(detached, stream) < 0) {
      close(detached);
      close(ready_fd);
      (void)mnt->stop_fuse_mount();
      return 1;
    }
  }
  close(detached);
  const char ready = 'R';
  if (write(ready_fd, &ready, 1) != 1) {
    close(ready_fd);
    (void)mnt->stop_fuse_mount();
    return 1;
  }
  close(ready_fd);

  bool signaled = false;
  std::atomic_bool running{true};
  while (mnt->mount_state() == harnessfs::client::core::MountState::running) {
    const int received =
        harnessfs::daemon::core::wait_for_mount_signal(signals, running);
    if (received == SIGINT || received == SIGTERM) {
      signaled = true;
      break;
    }
  }
  const auto stopped = mnt->stop_fuse_mount();
  return stopped && !signaled ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc > 1) {
    const std::string_view arg1(argv[1]);
    if (arg1 == "--server") {
      return run_server(argc, argv);
    }
    if (arg1 == "--mount") {
      return mount_client(argc, argv);
    }
    if (argc == 2) {
      if (arg1 == "--help") {
        usage(std::cout);
        return 0;
      }
      if (arg1 == "--version") {
        std::cout << "hfsd 2.0.0 rpc 1.1\n";
        return 0;
      }
      if (arg1 == "--self-test") {
        const int rc = harnessfs::daemon::core::run_self_test(std::cout, std::cerr);
        if (rc != 0) return rc;
        const int mrc = harnessfs::daemon::mount_assembly::run_full_self_test(std::cout, std::cerr);
        if (mrc != 0) return mrc;
        return harnessfs::daemon::w6::W6DaemonRuntime::run_w6_self_test(std::cout, std::cerr);
      }
      if (arg1 == "--w6-self-test") {
        return harnessfs::daemon::w6::W6DaemonRuntime::run_w6_self_test(std::cout, std::cerr);
      }
    }
    usage(std::cerr);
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

  Daemon daemon(status_dispatcher());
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
