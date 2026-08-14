#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <pthread.h>
#include <signal.h>
#include <thread>

namespace harnessfs::community::bootstrap {
namespace {

class EndpointDaemon final {
 public:
  EndpointDaemon() {
    const char* listen = std::getenv("HFS_BOOTSTRAP_LISTEN");
    if (listen == nullptr || *listen == '\0') return;
    const char* configured = std::getenv("HFS_STATE_DIRECTORY");
    const std::filesystem::path state =
        configured == nullptr ? std::filesystem::path("/var/lib/harnessfs")
                              : std::filesystem::path(configured);

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return;
    thread_ = std::thread([this, address = std::string(listen), state] {
      serve_endpoint(address, state, stop_);
    });
  }

  ~EndpointDaemon() {
    stop_.store(true);
    if (thread_.joinable()) thread_.join();
  }

 private:
  std::atomic_bool stop_{false};
  std::thread thread_;
};

const EndpointDaemon endpoint_daemon;

}  // namespace
}  // namespace harnessfs::community::bootstrap
