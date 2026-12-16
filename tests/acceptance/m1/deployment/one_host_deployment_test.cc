#include <harnessfs/control/control.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <dirent.h>
#ifdef __linux__
#include <linux/falloc.h>
#endif
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

int run(const std::vector<std::string>& arguments) {
  const pid_t child = ::fork();
  if (child < 0) return 255;
  if (child == 0) {
    std::vector<char*> values;
    values.reserve(arguments.size() + 1);
    for (const auto& argument : arguments) {
      values.push_back(const_cast<char*>(argument.c_str()));
    }
    values.push_back(nullptr);
    ::execvp(values.front(), values.data());
    ::_exit(127);
  }
  int status{};
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

// Exercise the same pipe lifetime as SSH and subprocess capture: after the
// CLI exits, its long-lived mount daemon must not keep either output open.
int run_captured_mount(const std::string& cli, const std::string& mountpoint) {
  int capture[2];
  if (::pipe2(capture, O_CLOEXEC) != 0) return 255;
  const pid_t child = ::fork();
  if (child == 0) {
    ::close(capture[0]);
    (void)::dup2(capture[1], STDOUT_FILENO);
    (void)::dup2(capture[1], STDERR_FILENO);
    ::close(capture[1]);
    ::execl(cli.c_str(), cli.c_str(), "mount", mountpoint.c_str(),
            static_cast<char*>(nullptr));
    ::_exit(127);
  }
  ::close(capture[1]);
  if (child < 0) { ::close(capture[0]); return 255; }
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(25);
  bool eof = false;
  while (std::chrono::steady_clock::now() < deadline) {
    pollfd fd{capture[0], POLLIN | POLLHUP, 0};
    if (::poll(&fd, 1, 100) <= 0) continue;
    char bytes[1024];
    const auto count = ::read(capture[0], bytes, sizeof(bytes));
    if (count == 0) { eof = true; break; }
    if (count < 0 && errno != EINTR) break;
  }
  ::close(capture[0]);
  if (!eof) (void)::kill(child, SIGKILL);
  int status{};
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  check(eof, "mount command output reaches EOF while mount daemon is alive");
  return eof && WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

bool mounted_at(std::string_view mountpoint) {
  std::ifstream input("/proc/self/mountinfo");
  std::string line;
  while (std::getline(input, line)) {
    if (line.find(" - fuse.harnessfs ") != std::string::npos &&
        line.find(std::string(" ") + std::string(mountpoint) + " ") !=
            std::string::npos) {
      return true;
    }
  }
  return false;
}

std::vector<std::string> command_line(pid_t pid) {
  std::ifstream input("/proc/" + std::to_string(pid) + "/cmdline",
                      std::ios::binary);
  std::string bytes((std::istreambuf_iterator<char>(input)),
                    std::istreambuf_iterator<char>());
  std::vector<std::string> result;
  std::size_t begin = 0;
  while (begin < bytes.size()) {
    const auto end = bytes.find('\0', begin);
    result.push_back(bytes.substr(begin, end - begin));
    if (end == std::string::npos) break;
    begin = end + 1;
  }
  return result;
}

pid_t mount_process(std::string_view executable, std::string_view mountpoint) {
  for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
    const auto name = entry.path().filename().string();
    if (name.empty() || !std::all_of(name.begin(), name.end(), ::isdigit)) {
      continue;
    }
    const pid_t pid = static_cast<pid_t>(std::stol(name));
    const auto arguments = command_line(pid);
    if (!arguments.empty() && arguments.front() == executable &&
        std::find(arguments.begin(), arguments.end(), "--mount") !=
            arguments.end() &&
        std::find(arguments.begin(), arguments.end(), mountpoint) !=
            arguments.end()) {
      return pid;
    }
  }
  return -1;
}

bool write_all(int fd, std::string_view value) {
  std::size_t done = 0;
  while (done != value.size()) {
    const auto count = ::write(fd, value.data() + done, value.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    done += static_cast<std::size_t>(count);
  }
  return true;
}

std::string read_at(const std::filesystem::path& path, std::uint64_t offset,
                    std::size_t size) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  std::string result(size, '\0');
  const auto count = ::pread(fd, result.data(), size, static_cast<off_t>(offset));
  ::close(fd);
  if (count < 0) return {};
  result.resize(static_cast<std::size_t>(count));
  return result;
}

bool wait_process_gone(std::string_view executable, std::string_view mountpoint) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline) {
    if (mount_process(executable, mountpoint) < 0) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return false;
}

}  // namespace

int main() {
  const char* cli_env = std::getenv("HFS_CLI");
  const char* daemon_env = std::getenv("HFS_HFSD");
  check(cli_env != nullptr && daemon_env != nullptr,
        "test receives built hfs and hfsd paths");
  if (cli_env == nullptr || daemon_env == nullptr) return 1;
  const char* blk_env = std::getenv("HFS_BLOCK_DEVICE");
  struct stat blk_st{};
  const bool has_real_blk =
      blk_env != nullptr && *blk_env != '\0' &&
      ::stat(blk_env, &blk_st) == 0 && S_ISBLK(blk_st.st_mode);
  if (::access("/dev/fuse", R_OK | W_OK) != 0 || !has_real_blk) {
    std::cerr << "UNQUALIFIED_ENV: one_host_deployment requires Linux /dev/fuse and real block device HFS_BLOCK_DEVICE\n";
    return 77;
  }
  const std::string cli(cli_env);
  const std::string daemon(daemon_env);

  std::array<char, 64> pattern{};
  std::snprintf(pattern.data(), pattern.size(), "/tmp/hfs-deployment-%ld-XXXXXX",
                static_cast<long>(::getpid()));
  char* made = ::mkdtemp(pattern.data());
  check(made != nullptr, "clean deployment root creates");
  if (made == nullptr) return 1;
  const std::filesystem::path root(made);
  const std::filesystem::path device(blk_env);
  const auto state = root / "state";
  const auto mountpoint = root / "mount";
  std::filesystem::create_directory(mountpoint);
  ::setenv("HFS_STATE_DIRECTORY", state.c_str(), 1);
  ::setenv("HFS_HFSD", daemon.c_str(), 1);

  auto control = harnessfs::control::make_local_control_plane(state);
  auto plan = control->plan_initialize(
      {"deployment", "one-host", device.string(), false});
  check(static_cast<bool>(plan), "initialization plan binds the sparse device");
  if (plan) {
    auto applied = control->apply(plan.value());
    check(applied && applied.value().changed,
          "only reopened durable state advances initialization");
  }
  auto status = control->status();
  check(status && status.value().phase == harnessfs::control::ClusterPhase::serving,
        "durable namespace is SERVING before mount");

  check(run_captured_mount(cli, mountpoint.string()) == 0,
        "hfs mount starts the client process");
  check(mounted_at(mountpoint.string()),
        "mount table reports fuse.harnessfs, not a host directory");
  const auto original = mountpoint / "original";
  int fd = ::open(original.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0640);
  check(fd >= 0, "nonempty create crosses real FUSE");
  check(fd >= 0 && write_all(fd, "durable-prefix"), "write crosses real FUSE");
  check(fd >= 0 && ::pwrite(fd, "tail", 4, 1024U * 1024U) == 4,
        "sparse write crosses real FUSE");
  check(fd >= 0 && ::fsync(fd) == 0, "fsync commits the sparse generation");
  if (fd >= 0) ::close(fd);
  const auto renamed = mountpoint / "renamed";
  check(::rename(original.c_str(), renamed.c_str()) == 0,
        "rename crosses real FUSE");
  const auto victim = mountpoint / "victim";
  fd = ::open(victim.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
  check(fd >= 0 && write_all(fd, "remove-me"), "unlink probe creates data");
  if (fd >= 0) ::close(fd);
  check(::unlink(victim.c_str()) == 0 && ::access(victim.c_str(), F_OK) != 0,
        "unlink crosses real FUSE");

  const auto directory = mountpoint / "directory";
  check(::mkdir(directory.c_str(), 0750) == 0, "mkdir crosses real FUSE");
  const auto nested = directory / "nested";
  fd = ::open(nested.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  check(fd >= 0 && write_all(fd, "mapped-data"), "nested create and write succeed");
  const auto hard = directory / "hard";
  const auto symbolic = directory / "symbolic";
  check(::link(nested.c_str(), hard.c_str()) == 0, "hard link preserves inode");
  check(::symlink("nested", symbolic.c_str()) == 0, "symbolic link creates");
  std::array<char, 16> link_target{};
  check(::readlink(symbolic.c_str(), link_target.data(), link_target.size()) == 6 &&
            std::string_view(link_target.data(), 6) == "nested",
        "readlink returns the durable target");
  check(fd >= 0 && ::fsetxattr(fd, "user.harnessfs", "value", 5, 0) == 0,
        "user xattr set succeeds");
  std::array<char, 16> xattr{};
  check(fd >= 0 && ::fgetxattr(fd, "user.harnessfs", xattr.data(), xattr.size()) == 5,
        "user xattr get succeeds");
  struct flock byte_lock{};
  byte_lock.l_type = F_WRLCK; byte_lock.l_whence = SEEK_SET;
  byte_lock.l_start = 1; byte_lock.l_len = 2;
  check(fd >= 0 && ::fcntl(fd, F_SETLK, &byte_lock) == 0,
        "byte-range advisory lock succeeds");
  byte_lock.l_type = F_UNLCK;
  check(fd >= 0 && ::fcntl(fd, F_SETLK, &byte_lock) == 0,
        "byte-range advisory unlock succeeds");
  check(fd >= 0 && ::fallocate(fd, 0, 8192, 4096) == 0 &&
            ::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                        4096, 4096) == 0,
        "allocation and hole punching cross real FUSE");
  void* mapping = fd < 0 ? MAP_FAILED :
      ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  check(mapping != MAP_FAILED, "shared mmap is admitted");
  if (mapping != MAP_FAILED) {
    static_cast<char*>(mapping)[0] = 'M';
    check(::msync(mapping, 4096, MS_SYNC) == 0, "mapped write synchronizes");
    (void)::munmap(mapping, 4096);
  }
  if (fd >= 0) ::close(fd);
  DIR* stream = ::opendir(directory.c_str());
  bool saw_nested = false, saw_hard = false, saw_symbolic = false;
  if (stream != nullptr) while (auto* entry = ::readdir(stream)) {
    saw_nested |= std::string_view(entry->d_name) == "nested";
    saw_hard |= std::string_view(entry->d_name) == "hard";
    saw_symbolic |= std::string_view(entry->d_name) == "symbolic";
  }
  check(stream != nullptr && saw_nested && saw_hard && saw_symbolic,
        "readdir returns every durable entry");
  if (stream != nullptr) ::closedir(stream);
  struct statvfs capacity{};
  check(::statvfs(mountpoint.c_str(), &capacity) == 0 && capacity.f_blocks != 0,
        "statfs returns physical admission headroom");

  check(run({cli, "unmount"}) == 0, "clean unmount succeeds");
  check(wait_process_gone(daemon, mountpoint.string()) &&
            !mounted_at(mountpoint.string()),
        "clean unmount leaves no process or mount");
  check(run({cli, "mount", mountpoint.string()}) == 0,
        "clean restart remounts the same namespace");
  check(read_at(renamed, 0, 14) == "durable-prefix" &&
            read_at(renamed, 512U * 1024U, 16) == std::string(16, '\0') &&
            read_at(renamed, 1024U * 1024U, 4) == "tail",
        "clean restart preserves prefix, sparse hole, and tail");
  check(::truncate(renamed.c_str(), 5) == 0 &&
            read_at(renamed, 0, 8) == "durab",
        "truncate commits through setattr");

  const auto forced = mountpoint / "forced";
  fd = ::open(forced.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  check(fd >= 0 && write_all(fd, "forced-commit") && ::fsync(fd) == 0,
        "forced-restart probe is committed before kill");
  if (fd >= 0) ::close(fd);
  const pid_t daemon_pid = mount_process(daemon, mountpoint.string());
  check(daemon_pid > 0 && ::kill(daemon_pid, SIGKILL) == 0,
        "mount client is forcibly terminated");
  check(wait_process_gone(daemon, mountpoint.string()),
        "forced client process is reaped");
  check(run({"fusermount3", "-u", mountpoint.string()}) == 0,
        "disconnected forced-restart mount detaches");
  check(run({cli, "mount", mountpoint.string()}) == 0,
        "forced restart reopens the durable store");
  check(read_at(forced, 0, 32) == "forced-commit",
        "forced restart preserves fsynced data");
  check(run({cli, "unmount"}) == 0, "final clean unmount succeeds");
  check(wait_process_gone(daemon, mountpoint.string()) &&
            !mounted_at(mountpoint.string()),
        "final cleanup has zero leaked processes and mounts");

  const auto absent = root / "device.absent";
  std::filesystem::rename(device, absent);
  check(run({cli, "status"}) != 0 &&
            run({cli, "mount", mountpoint.string()}) != 0,
        "missing backing state fails closed without serving");
  std::filesystem::rename(absent, device);
  device_fd = ::open(device.c_str(), O_RDWR | O_CLOEXEC);
  const char damaged = 'X';
  if (device_fd >= 0) {
    (void)::pwrite(device_fd, &damaged, 1, 1024ULL * 1024ULL);
    (void)::pwrite(device_fd, &damaged, 1, 129ULL * 1024ULL * 1024ULL);
    (void)::fdatasync(device_fd);
    ::close(device_fd);
  }
  check(run({cli, "status"}) != 0 &&
            run({cli, "mount", mountpoint.string()}) != 0,
        "corrupt backing state fails closed without serving");
  check(!mounted_at(mountpoint.string()) &&
            mount_process(daemon, mountpoint.string()) < 0,
        "failure probes leak neither mount nor process");

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  return failures == 0 ? 0 : 1;
}
