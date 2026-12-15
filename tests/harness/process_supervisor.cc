#include "tests/harness/process_supervisor.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <set>
#include <signal.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace harnessfs::harness {

bool validate_topology(const ClusterTopologyConfig& config, std::string* error_out) {
  const std::size_t min_nodes = config.allow_degraded ? 1 : 3;
  if (config.nodes.size() < min_nodes) {
    if (error_out) *error_out = "cluster topology requires at least " + std::to_string(min_nodes) + " nodes";
    return false;
  }
  std::set<std::uint32_t> ids;
  std::set<std::uint16_t> ports;
  std::set<std::string> dirs;
  for (const auto& node : config.nodes) {
    if (node.node_id == 0 || !ids.insert(node.node_id).second) {
      if (error_out) *error_out = "node_id must be non-zero and unique";
      return false;
    }
    if (node.binary_path.empty()) {
      if (error_out) *error_out = "binary_path must not be empty";
      return false;
    }
    if (node.port == 0 || !ports.insert(node.port).second) {
      if (error_out) *error_out = "ports must be non-zero and disjoint";
      return false;
    }
    if (node.work_dir.empty() || !dirs.insert(node.work_dir).second) {
      if (error_out) *error_out = "work_dir must be non-empty and disjoint";
      return false;
    }
  }
  return true;
}

ClusterSupervisor::~ClusterSupervisor() { stop_all(); }

void ClusterSupervisor::record_wait_status(NodeStatus& st, int raw_status) noexcept {
  st.running = false;
  if (WIFEXITED(raw_status)) {
    st.signaled = false;
    st.exit_code = WEXITSTATUS(raw_status);
    st.term_signal = 0;
  } else if (WIFSIGNALED(raw_status)) {
    st.signaled = true;
    st.exit_code = -1;
    st.term_signal = WTERMSIG(raw_status);
  }
}

bool ClusterSupervisor::start_cluster(const ClusterTopologyConfig& config, std::string* error_out) {
  if (!validate_topology(config, error_out)) return false;
  for (const auto& node : config.nodes) {
    if (!start_node(node, error_out)) { stop_all(); return false; }
  }
  return true;
}

bool ClusterSupervisor::start_node(const ClusterNodeConfig& node, std::string* error_out) {
  if (node.node_id == 0 || node.binary_path.empty()) {
    if (error_out) *error_out = "invalid node config";
    return false;
  }
  poll_children();
  if (auto it = nodes_.find(node.node_id); it != nodes_.end() && it->second.running) {
    if (error_out) *error_out = "node already running: " + std::to_string(node.node_id);
    return false;
  }

  std::vector<std::string> argv_storage;
  argv_storage.reserve(node.args.size() + 1);
  argv_storage.push_back(node.binary_path);
  for (const auto& arg : node.args) argv_storage.push_back(arg);
  std::vector<char*> argv;
  argv.reserve(argv_storage.size() + 1);
  for (auto& s : argv_storage) argv.push_back(s.data());
  argv.push_back(nullptr);

  int exec_pipe[2]{-1, -1};
  if (::pipe(exec_pipe) != 0) {
    if (error_out) *error_out = std::string("pipe: ") + std::strerror(errno);
    return false;
  }
  (void)::fcntl(exec_pipe[0], F_SETFD, FD_CLOEXEC);
  (void)::fcntl(exec_pipe[1], F_SETFD, FD_CLOEXEC);

  const pid_t pid = ::fork();
  if (pid < 0) {
    const int saved = errno;
    ::close(exec_pipe[0]); ::close(exec_pipe[1]);
    if (error_out) *error_out = std::string("fork: ") + std::strerror(saved);
    return false;
  }
  if (pid == 0) {
    ::close(exec_pipe[0]);
    if (!node.work_dir.empty() && ::chdir(node.work_dir.c_str()) != 0) {
      const int err = errno;
      (void)::write(exec_pipe[1], &err, sizeof(err));
      ::_exit(126);
    }
    ::execvp(argv[0], argv.data());
    const int err = errno;
    (void)::write(exec_pipe[1], &err, sizeof(err));
    ::_exit(127);
  }

  ::close(exec_pipe[1]);
  int child_errno = 0;
  ssize_t n = 0;
  do { n = ::read(exec_pipe[0], &child_errno, sizeof(child_errno)); } while (n < 0 && errno == EINTR);
  ::close(exec_pipe[0]);

  if (n == static_cast<ssize_t>(sizeof(child_errno))) {
    int raw = 0;
    while (::waitpid(pid, &raw, 0) < 0 && errno == EINTR) {}
    if (error_out) *error_out = "execvp failed for " + node.binary_path + ": " + std::strerror(child_errno);
    return false;
  }
  nodes_[node.node_id] = NodeStatus{node.node_id, pid, true, false, -1, 0};
  return true;
}

bool ClusterSupervisor::send_signal(std::uint32_t node_id, int sig, std::string* error_out) {
  poll_children();
  auto it = nodes_.find(node_id);
  if (it == nodes_.end() || it->second.pid <= 0 || !it->second.running) {
    if (error_out) *error_out = "node is not running: " + std::to_string(node_id);
    return false;
  }
  if (::kill(it->second.pid, sig) != 0) {
    if (error_out) *error_out = std::string("kill: ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool ClusterSupervisor::sigkill_node(std::uint32_t node_id, std::string* error_out) { return send_signal(node_id, SIGKILL, error_out); }
bool ClusterSupervisor::sigterm_node(std::uint32_t node_id, std::string* error_out) { return send_signal(node_id, SIGTERM, error_out); }

bool ClusterSupervisor::wait_exit(std::uint32_t node_id, int timeout_ms, std::string* error_out) {
  auto it = nodes_.find(node_id);
  if (it == nodes_.end() || it->second.pid <= 0) {
    if (error_out) *error_out = "unknown node: " + std::to_string(node_id);
    return false;
  }
  if (!it->second.running) return true;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms < 0 ? 0 : timeout_ms);
  for (;;) {
    int raw = 0;
    const pid_t rc = ::waitpid(it->second.pid, &raw, WNOHANG);
    if (rc == it->second.pid) { record_wait_status(it->second, raw); return true; }
    if (rc < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) { it->second.running = false; return true; }
      if (error_out) *error_out = std::string("waitpid: ") + std::strerror(errno);
      return false;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      if (error_out) *error_out = "wait_exit timed out";
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
}

void ClusterSupervisor::poll_children() noexcept {
  for (auto& [id, st] : nodes_) {
    (void)id;
    if (!st.running || st.pid <= 0) continue;
    int raw = 0;
    const pid_t rc = ::waitpid(st.pid, &raw, WNOHANG);
    if (rc == st.pid) record_wait_status(st, raw);
    else if (rc < 0 && errno == ECHILD) st.running = false;
  }
}

void ClusterSupervisor::stop_all() noexcept {
  for (auto& [id, st] : nodes_) {
    (void)id;
    if (st.running && st.pid > 0) {
      (void)::kill(st.pid, SIGKILL);
      int raw = 0;
      pid_t rc = 0;
      do { rc = ::waitpid(st.pid, &raw, 0); } while (rc < 0 && errno == EINTR);
      if (rc == st.pid) record_wait_status(st, raw);
      else st.running = false;
    }
  }
}

std::size_t ClusterSupervisor::live_pid_count() noexcept {
  poll_children();
  std::size_t n = 0;
  for (const auto& [id, st] : nodes_) { (void)id; if (st.running && st.pid > 0) ++n; }
  return n;
}

std::optional<NodeStatus> ClusterSupervisor::status(std::uint32_t node_id) noexcept {
  poll_children();
  auto it = nodes_.find(node_id);
  if (it == nodes_.end()) return std::nullopt;
  return it->second;
}

}  // namespace harnessfs::harness
