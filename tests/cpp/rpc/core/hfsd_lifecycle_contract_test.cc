#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace {

bool wait_for_ready(int descriptor) {
  pollfd ready{descriptor, POLLIN, 0};
  const int poll_result = poll(&ready, 1, 2000);
  if (poll_result <= 0 || (ready.revents & POLLIN) == 0) {
    return false;
  }
  char bytes[128]{};
  const auto count = read(descriptor, bytes, sizeof(bytes));
  return count > 0 &&
         std::string_view(bytes, static_cast<std::size_t>(count)).find(
             "hfsd ready\n") != std::string_view::npos;
}

bool wait_for_clean_exit(pid_t child) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(2);
  int status = 0;
  while (std::chrono::steady_clock::now() < deadline) {
    const pid_t result = waitpid(child, &status, WNOHANG);
    if (result == child) {
      return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    if (result < 0 && errno != EINTR) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

bool run_lifecycle(const char* executable, int shutdown_signal) {
  int output[2]{};
  if (pipe(output) != 0) {
    std::cerr << "pipe failed: " << std::strerror(errno) << '\n';
    return false;
  }
  const pid_t child = fork();
  if (child < 0) {
    close(output[0]);
    close(output[1]);
    return false;
  }
  if (child == 0) {
    close(output[0]);
    if (dup2(output[1], STDOUT_FILENO) < 0) {
      _exit(126);
    }
    close(output[1]);
    execl(executable, executable, static_cast<char*>(nullptr));
    _exit(127);
  }

  close(output[1]);
  const bool ready = wait_for_ready(output[0]);
  close(output[0]);
  if (!ready || kill(child, shutdown_signal) != 0) {
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    return false;
  }
  if (!wait_for_clean_exit(child)) {
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    return false;
  }
  return true;
}

}  // namespace

int main() {
  const char* executable = std::getenv("HFS_HFSD");
  if (executable == nullptr || *executable == '\0') {
    std::cerr << "HFS_HFSD is not set\n";
    return 1;
  }
  if (!run_lifecycle(executable, SIGTERM)) {
    std::cerr << "orderly hfsd lifecycle failed\n";
    return 1;
  }
  if (!run_lifecycle(executable, SIGINT)) {
    std::cerr << "forced hfsd lifecycle failed\n";
    return 1;
  }
  std::cout << "hfsd process lifecycle checks passed\n";
  return 0;
}
