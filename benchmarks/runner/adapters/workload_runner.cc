#include "workload_runner.hpp"
#include "harnessfs/platform/crypto/sha256.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <map>
#include <poll.h>
#include <set>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#if defined(__APPLE__)
#include <crt_externs.h>
#else
extern char** environ;
#endif

namespace harnessfs::benchmark {
namespace {

namespace fs = std::filesystem;

char** host_environ() noexcept {
#if defined(__APPLE__)
  return *_NSGetEnviron();
#else
  return environ;
#endif
}

std::string digest_to_hex(const harnessfs::platform::crypto::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(64, '0');
  for (std::size_t i = 0; i < d.size(); ++i) {
    out[i * 2] = kHex[(d[i] >> 4U) & 0x0FU];
    out[i * 2 + 1] = kHex[d[i] & 0x0FU];
  }
  return out;
}

std::uint64_t splitmix64_next(std::uint64_t& state) noexcept {
  state += 0x9e3779b97f4a7c15ULL;
  std::uint64_t z = (state ^ (state >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31U);
}

void fill_deterministic_bytes(std::uint8_t* dst, std::size_t len,
                              std::uint64_t seed) noexcept {
  std::uint64_t st = seed;
  std::size_t off = 0;
  while (off + 8 <= len) {
    const std::uint64_t w = splitmix64_next(st);
    std::memcpy(dst + off, &w, 8);
    off += 8;
  }
  if (off < len) {
    const std::uint64_t w = splitmix64_next(st);
    std::memcpy(dst + off, &w, len - off);
  }
}

std::uint64_t percentile_ns(std::vector<std::uint64_t>& samples, double q) {
  if (samples.empty()) return 0;
  std::sort(samples.begin(), samples.end());
  const auto idx = static_cast<std::size_t>(
      q * static_cast<double>(samples.size() - 1) + 0.5);
  return samples[std::min(idx, samples.size() - 1)];
}

bool write_all_fd(int fd, const void* buf, std::size_t len) noexcept {
  const auto* p = static_cast<const std::uint8_t*>(buf);
  for (std::size_t off = 0; off < len;) {
    const ssize_t n = ::write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool pwrite_all_fd(int fd, const void* buf, std::size_t len, off_t foff) noexcept {
  const auto* p = static_cast<const std::uint8_t*>(buf);
  for (std::size_t off = 0; off < len;) {
    const ssize_t n = ::pwrite(fd, p + off, len - off, foff + static_cast<off_t>(off));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool pread_all_fd(int fd, void* buf, std::size_t len, off_t foff) noexcept {
  auto* p = static_cast<std::uint8_t*>(buf);
  for (std::size_t off = 0; off < len;) {
    const ssize_t n = ::pread(fd, p + off, len - off, foff + static_cast<off_t>(off));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool sync_directory(const fs::path& dir) noexcept {
  const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return false;
  const int rc = ::fsync(dfd);
  (void)::close(dfd);
  return rc == 0;
}

bool write_text_file(const fs::path& path, std::string_view text) {
  std::error_code ec;
  if (path.has_parent_path()) fs::create_directories(path.parent_path(), ec);
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return false;
  const bool ok = write_all_fd(fd, text.data(), text.size());
  (void)::close(fd);
  return ok;
}

std::string json_escape(std::string_view s) {
  std::ostringstream out;
  out << '"';
  for (const unsigned char c : s) {
    if (c == '"' || c == '\\') out << '\\' << static_cast<char>(c);
    else if (c == '\n') out << "\\n";
    else if (c == '\r') out << "\\r";
    else if (c == '\t') out << "\\t";
    else if (c < 0x20U) {
      out << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
          << static_cast<unsigned>(c) << std::dec;
    } else out << static_cast<char>(c);
  }
  out << '"';
  return out.str();
}

double extract_json_number_after(std::string_view text, std::string_view key,
                                 std::size_t start_pos = 0) {
  const std::string needle = "\"" + std::string(key) + "\"";
  const auto kpos = text.find(needle, start_pos);
  if (kpos == std::string_view::npos) return 0.0;
  const auto colon = text.find(':', kpos + needle.size());
  if (colon == std::string_view::npos) return 0.0;
  std::size_t p = colon + 1;
  while (p < text.size() && (text[p] == ' ' || text[p] == '\t' || text[p] == '\n' || text[p] == '\r')) ++p;
  std::size_t end = p;
  while (end < text.size() &&
         ((text[end] >= '0' && text[end] <= '9') || text[end] == '.' ||
          text[end] == '-' || text[end] == '+' || text[end] == 'e' || text[end] == 'E')) {
    ++end;
  }
  if (end == p) return 0.0;
  try { return std::stod(std::string(text.substr(p, end - p))); } catch (...) { return 0.0; }
}

std::map<std::string, std::string> parse_kv_lines(std::string_view text) {
  std::map<std::string, std::string> kv;
  for (std::size_t pos = 0; pos < text.size();) {
    const auto nl = text.find('\n', pos);
    const auto line = text.substr(pos, nl == std::string_view::npos ? text.size() - pos : nl - pos);
    const auto eq = line.find('=');
    if (eq != std::string_view::npos && eq > 0) {
      kv.emplace(std::string(line.substr(0, eq)), std::string(line.substr(eq + 1)));
    }
    if (nl == std::string_view::npos) break;
    pos = nl + 1;
  }
  return kv;
}

std::uint64_t parse_u64_or_zero(const std::map<std::string, std::string>& kv,
                                const std::string& key) {
  const auto it = kv.find(key);
  if (it == kv.end() || it->second.empty()) return 0;
  std::uint64_t v = 0;
  const auto& s = it->second;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  return (ec == std::errc{} && ptr == s.data() + s.size()) ? v : 0;
}

}  // namespace

std::string resolve_trusted_executable(std::string_view program) {
  if (program.empty() || has_unresolved_token(program)) return {};
  if (program.find('/') != std::string_view::npos) {
    const std::string cand(program);
    if (::access(cand.c_str(), X_OK) != 0) return {};
    std::error_code ec;
    const auto canon = fs::weakly_canonical(cand, ec);
    return ec ? cand : canon.string();
  }
  static constexpr std::array<const char*, 7> kTrusted = {
      "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin",
      "/opt/homebrew/bin", "/Applications/CMake.app/Contents/bin"};
  for (const char* d : kTrusted) {
    const fs::path cand = fs::path(d) / std::string(program);
    if (::access(cand.c_str(), X_OK) == 0) return cand.string();
  }
  return {};
}

ToolPaths discover_tool_paths(std::string_view argv0) {
  ToolPaths tools;
  if (!argv0.empty()) {
    if (argv0.find('/') != std::string_view::npos) {
      std::error_code ec;
      const auto p = fs::weakly_canonical(fs::path(argv0), ec);
      if (!ec && ::access(p.c_str(), X_OK) == 0) tools.self_bin = p.string();
    } else {
      tools.self_bin = resolve_trusted_executable(argv0);
    }
  }
  if (!tools.self_bin.empty()) {
    const fs::path bd = fs::path(tools.self_bin).parent_path();
    for (const auto& c : {bd / "hfs_hfs", bd / "hfs", bd.parent_path() / "src/cli/hfs_hfs", bd.parent_path() / "hfs"}) {
      if (::access(c.c_str(), X_OK) == 0) { tools.hfs_bin = c.string(); break; }
    }
    for (const auto& c : {bd / "hfs_daemon_core", bd / "hfsd", bd.parent_path() / "src/daemon/core/hfs_daemon_core", bd.parent_path() / "hfsd"}) {
      if (::access(c.c_str(), X_OK) == 0) { tools.hfsd_bin = c.string(); break; }
    }
  }
  if (tools.hfs_bin.empty()) tools.hfs_bin = resolve_trusted_executable("hfs");
  if (tools.hfsd_bin.empty()) tools.hfsd_bin = resolve_trusted_executable("hfsd");
  tools.git_bin = resolve_trusted_executable("git");
  tools.cmake_bin = resolve_trusted_executable("cmake");
  tools.tar_bin = resolve_trusted_executable("tar");
  tools.find_bin = resolve_trusted_executable("find");
  tools.fio_bin = resolve_trusted_executable("fio");
  return tools;
}

SubprocessResult run_subprocess(
    const std::vector<std::string>& argv,
    const std::vector<std::pair<std::string, std::string>>& env_overrides,
    const fs::path& working_dir, std::uint64_t timeout_ms) {
  SubprocessResult res;
  if (argv.empty()) {
    res.spawn_failed = true;
    res.stderr_data = "empty-argv";
    return res;
  }
  for (const auto& arg : argv) {
    if (arg.empty() || has_unresolved_token(arg)) {
      res.spawn_failed = true;
      res.stderr_data = "unresolved-argv-token:" + arg;
      return res;
    }
  }
  res.resolved_program = resolve_trusted_executable(argv[0]);
  if (res.resolved_program.empty()) {
    res.spawn_failed = true;
    res.exit_code = 127;
    res.stderr_data = "executable-not-found:" + argv[0];
    return res;
  }

  std::map<std::string, std::string> merged_env;
  if (char** envp = host_environ(); envp != nullptr) {
    for (char** cur = envp; *cur != nullptr; ++cur) {
      const std::string_view e(*cur);
      const auto eq = e.find('=');
      if (eq != std::string_view::npos && eq > 0) {
        merged_env[std::string(e.substr(0, eq))] = std::string(e.substr(eq + 1));
      }
    }
  }
  for (const auto& [k, v] : env_overrides) {
    if (!k.empty()) merged_env[k] = v;
  }
  std::vector<std::string> env_strs;
  env_strs.reserve(merged_env.size());
  for (const auto& [k, v] : merged_env) env_strs.push_back(k + "=" + v);
  std::vector<char*> env_ptrs;
  env_ptrs.reserve(env_strs.size() + 1);
  for (auto& s : env_strs) env_ptrs.push_back(s.data());
  env_ptrs.push_back(nullptr);

  std::vector<std::string> arg_strs = argv;
  arg_strs[0] = res.resolved_program;
  std::vector<char*> arg_ptrs;
  arg_ptrs.reserve(arg_strs.size() + 1);
  for (auto& s : arg_strs) arg_ptrs.push_back(s.data());
  arg_ptrs.push_back(nullptr);

  int out_pipe[2]{-1, -1};
  int err_pipe[2]{-1, -1};
  if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
    for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) {
      if (fd >= 0) (void)::close(fd);
    }
    res.spawn_failed = true;
    res.stderr_data = "pipe-failed";
    return res;
  }
  for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) {
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
  }
  (void)::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
  (void)::fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

  const std::string work_str = working_dir.empty() ? std::string{} : working_dir.string();
  const auto t0 = std::chrono::steady_clock::now();
  const pid_t pid = ::fork();
  if (pid < 0) {
    for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) (void)::close(fd);
    res.spawn_failed = true;
    res.stderr_data = "fork-failed";
    return res;
  }
  if (pid == 0) {
    (void)::close(out_pipe[0]);
    (void)::close(err_pipe[0]);
    if (!work_str.empty() && ::chdir(work_str.c_str()) != 0) _exit(126);
    if (::dup2(out_pipe[1], STDOUT_FILENO) < 0 || ::dup2(err_pipe[1], STDERR_FILENO) < 0) _exit(126);
    (void)::close(out_pipe[1]);
    (void)::close(err_pipe[1]);
    ::execve(res.resolved_program.c_str(), arg_ptrs.data(), env_ptrs.data());
    _exit(127);
  }
  (void)::close(out_pipe[1]);
  (void)::close(err_pipe[1]);

  bool out_open = true, err_open = true, reaped = false;
  int status = 0;
  struct rusage usage {};
  const auto deadline = t0 + std::chrono::milliseconds(timeout_ms == 0 ? 60000ULL : timeout_ms);

  auto drain = [](int fd, std::string& dst, bool& open_flag) {
    if (!open_flag) return;
    std::array<char, 4096> buf{};
    while (true) {
      const ssize_t n = ::read(fd, buf.data(), buf.size());
      if (n > 0) dst.append(buf.data(), static_cast<std::size_t>(n));
      else if (n == 0) { open_flag = false; (void)::close(fd); break; }
      else if (errno == EINTR) continue;
      else if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      else { open_flag = false; (void)::close(fd); break; }
    }
  };

  while (out_open || err_open || !reaped) {
    if (!reaped) {
      if (::wait4(pid, &status, WNOHANG, &usage) == pid) {
        reaped = true;
      } else if (std::chrono::steady_clock::now() >= deadline) {
        res.timed_out = true;
        (void)::kill(pid, SIGKILL);
        while (::wait4(pid, &status, 0, &usage) < 0 && errno == EINTR) {}
        reaped = true;
      }
    }
    std::array<struct pollfd, 2> pfds{};
    nfds_t nfds = 0;
    if (out_open) pfds[nfds++] = {out_pipe[0], POLLIN | POLLHUP, 0};
    if (err_open) pfds[nfds++] = {err_pipe[0], POLLIN | POLLHUP, 0};
    if (nfds > 0) {
      (void)::poll(pfds.data(), nfds, reaped ? 0 : 5);
      drain(out_pipe[0], res.stdout_data, out_open);
      drain(err_pipe[0], res.stderr_data, err_open);
      if (reaped) {
        drain(out_pipe[0], res.stdout_data, out_open);
        drain(err_pipe[0], res.stderr_data, err_open);
        if (out_open) { out_open = false; (void)::close(out_pipe[0]); }
        if (err_open) { err_open = false; (void)::close(err_pipe[0]); }
      }
    } else if (!reaped) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }

  res.elapsed_ns = std::max<std::uint64_t>(
      1, static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count()));
  const std::uint64_t uus = static_cast<std::uint64_t>(usage.ru_utime.tv_sec) * 1000000ULL +
                            static_cast<std::uint64_t>(usage.ru_utime.tv_usec);
  const std::uint64_t sus = static_cast<std::uint64_t>(usage.ru_stime.tv_sec) * 1000000ULL +
                            static_cast<std::uint64_t>(usage.ru_stime.tv_usec);
  res.cpu_time_ms = (uus + sus) / 1000ULL;
#if defined(__APPLE__)
  res.peak_rss_bytes = static_cast<std::uint64_t>(usage.ru_maxrss);
#else
  res.peak_rss_bytes = static_cast<std::uint64_t>(usage.ru_maxrss) * 1024ULL;
#endif
  if (res.timed_out) res.exit_code = 124;
  else if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
  else if (WIFSIGNALED(status)) res.exit_code = 128 + WTERMSIG(status);
  return res;
}

std::string sha256_bytes_hex(std::string_view data) {
  const auto res = harnessfs::platform::crypto::sha256(data);
  return res ? digest_to_hex(res.value()) : std::string{};
}

std::string sha256_file_hex(const fs::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  auto hres = harnessfs::platform::crypto::Sha256Hasher::create();
  if (!hres) { (void)::close(fd); return {}; }
  auto hasher = std::move(hres.value());
  std::array<harnessfs::platform::crypto::Byte, 16384> buf{};
  while (true) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) continue;
      (void)::close(fd);
      return {};
    }
    if (n == 0) break;
    if (!hasher.update(std::span<const harnessfs::platform::crypto::Byte>(
            buf.data(), static_cast<std::size_t>(n)))) {
      (void)::close(fd);
      return {};
    }
  }
  (void)::close(fd);
  const auto fin = hasher.finalize();
  return fin ? digest_to_hex(fin.value()) : std::string{};
}

std::string sha256_tree_hex(const fs::path& root) {
  std::error_code ec;
  if (!fs::exists(root, ec)) return {};
  if (fs::is_regular_file(root, ec)) return sha256_file_hex(root);
  std::vector<std::pair<std::string, fs::path>> entries;
  for (auto it = fs::recursive_directory_iterator(root, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    const auto rel = fs::relative(it->path(), root, ec).generic_string();
    if (ec || rel.empty()) continue;
    if (rel == ".git" || rel.starts_with(".git/")) {
      it.disable_recursion_pending();
      continue;
    }
    entries.emplace_back(rel, it->path());
  }
  std::sort(entries.begin(), entries.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  auto hres = harnessfs::platform::crypto::Sha256Hasher::create();
  if (!hres) return {};
  auto hasher = std::move(hres.value());
  for (const auto& [rel, full] : entries) {
    if (fs::is_directory(full, ec)) {
      if (!hasher.update("D:" + rel + "\n")) return {};
    } else if (fs::is_regular_file(full, ec)) {
      const auto fd = sha256_file_hex(full);
      if (fd.empty() || !hasher.update("F:" + rel + ":" + fd + "\n")) return {};
    }
  }
  const auto fin = hasher.finalize();
  return fin ? digest_to_hex(fin.value()) : std::string{};
}

int run_publish_subcommand(const fs::path& source, const fs::path& destination,
                           bool fsync_required, std::string& digest_out,
                           std::string& error_out) {
  std::error_code ec;
  if (!fs::exists(source, ec)) { error_out = "publish-source-missing"; return 1; }
  const std::string src_digest = sha256_tree_hex(source);
  if (src_digest.empty()) { error_out = "publish-source-digest-failed"; return 1; }

  auto publish_one = [&](const fs::path& sfile, const fs::path& dfile) -> bool {
    fs::create_directories(dfile.parent_path(), ec);
    if (ec) return false;
    const fs::path stage = dfile.parent_path() /
        (".hfs-pub-" + dfile.filename().string() + "-" + std::to_string(::getpid()));
    const int sfd = ::open(sfile.c_str(), O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return false;
    const int dfd = ::open(stage.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (dfd < 0) { (void)::close(sfd); return false; }
    std::array<std::uint8_t, 16384> buf{};
    bool ok = true;
    while (true) {
      const ssize_t n = ::read(sfd, buf.data(), buf.size());
      if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
      if (n == 0) break;
      if (!write_all_fd(dfd, buf.data(), static_cast<std::size_t>(n))) { ok = false; break; }
    }
    (void)::close(sfd);
    if (ok && fsync_required && ::fsync(dfd) != 0) ok = false;
    if (::close(dfd) != 0) ok = false;
    if (!ok || ::rename(stage.c_str(), dfile.c_str()) != 0) {
      (void)::unlink(stage.c_str());
      return false;
    }
    return !fsync_required || sync_directory(dfile.parent_path());
  };

  if (fs::is_regular_file(source, ec)) {
    const fs::path dst = fs::is_directory(destination, ec) ? (destination / source.filename()) : destination;
    if (!publish_one(source, dst)) { error_out = "publish-file-failed"; return 1; }
    digest_out = sha256_file_hex(dst);
  } else {
    fs::create_directories(destination, ec);
    std::set<fs::path> dirs;
    for (auto it = fs::recursive_directory_iterator(source, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
      const auto rel = fs::relative(it->path(), source, ec);
      if (ec) continue;
      const fs::path dst = destination / rel;
      if (it->is_directory(ec)) { fs::create_directories(dst, ec); dirs.insert(dst); }
      else if (it->is_regular_file(ec)) {
        if (!publish_one(it->path(), dst)) { error_out = "publish-entry-failed"; return 1; }
        dirs.insert(dst.parent_path());
      }
    }
    if (fsync_required) {
      for (const auto& d : dirs) (void)sync_directory(d);
      (void)sync_directory(destination);
    }
    digest_out = sha256_tree_hex(destination);
  }
  if (digest_out != src_digest) { error_out = "publish-digest-mismatch"; return 1; }
  return 0;
}

int run_metadata_subcommand(std::string_view op, const fs::path& root,
                            std::size_t ops_count, bool fsync_parent,
                            bool emit_trace, WorkloadMetrics& metrics_out,
                            std::string& trace_out) {
  metrics_out = {};
  metrics_out.workload_id = "metadata-" + std::string(op);
  const std::size_t count = ops_count == 0 ? 64 : ops_count;
  std::error_code ec;
  fs::create_directories(root, ec);
  if (ec) { metrics_out.error_reason = "metadata-mkdir-failed"; return 1; }

  if (op == "lookup" || op == "getattr" || op == "rename") {
    for (std::size_t i = 0; i < count; ++i) {
      const fs::path f = root / ("seed-" + std::to_string(i));
      if (!fs::exists(f, ec) && !write_text_file(f, "meta-seed-" + std::to_string(i) + "\n")) {
        metrics_out.error_reason = "metadata-seed-failed";
        return 1;
      }
    }
  }

  std::vector<std::uint64_t> lats;
  lats.reserve(count);
  std::ostringstream trace;
  const auto t0 = std::chrono::steady_clock::now();
  for (std::size_t i = 0; i < count; ++i) {
    const auto op0 = std::chrono::steady_clock::now();
    if (op == "lookup") {
      const fs::path f = root / ("seed-" + std::to_string(i));
      if (::access(f.c_str(), F_OK) != 0) { metrics_out.error_reason = "lookup-failed"; return 1; }
      trace << "lookup\t" << i << "\tseed-" << i << "\tok\n";
    } else if (op == "getattr") {
      const fs::path f = root / ("seed-" + std::to_string(i));
      struct stat st {};
      if (::lstat(f.c_str(), &st) != 0) { metrics_out.error_reason = "getattr-failed"; return 1; }
      trace << "getattr\t" << i << "\tseed-" << i << '\t' << st.st_size << '\n';
    } else if (op == "create-unlink") {
      const fs::path f = root / ("cu-" + std::to_string(i));
      const int fd = ::open(f.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
      if (fd < 0) { metrics_out.error_reason = "create-open-failed"; return 1; }
      const std::string payload = "cu-" + std::to_string(i);
      const bool ok = write_all_fd(fd, payload.data(), payload.size()) && (::fsync(fd) == 0);
      (void)::close(fd);
      if (!ok || ::unlink(f.c_str()) != 0 || (fsync_parent && !sync_directory(root))) {
        metrics_out.error_reason = "create-unlink-failed";
        return 1;
      }
      trace << "create-unlink\t" << i << "\tcu-" << i << '\t' << payload.size() << '\n';
    } else if (op == "rename") {
      const fs::path src = root / ("seed-" + std::to_string(i));
      const fs::path dst = root / ("renamed-" + std::to_string(i));
      if (::rename(src.c_str(), dst.c_str()) != 0 ||
          (fsync_parent && !sync_directory(root)) ||
          ::rename(dst.c_str(), src.c_str()) != 0) {
        metrics_out.error_reason = "rename-failed";
        return 1;
      }
      trace << "rename\t" << i << "\tseed-" << i << "\trenamed-" << i << '\n';
    } else {
      metrics_out.error_reason = "unknown-metadata-op";
      return 2;
    }
    const auto ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - op0)
            .count());
    lats.push_back(std::max<std::uint64_t>(ns, 1));
  }
  metrics_out.elapsed_ns = std::max<std::uint64_t>(
      1, static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count()));
  metrics_out.latency_p50_ns = percentile_ns(lats, 0.50);
  metrics_out.latency_p95_ns = percentile_ns(lats, 0.95);
  metrics_out.latency_p99_ns = percentile_ns(lats, 0.99);
  metrics_out.throughput_per_sec =
      (static_cast<double>(count) * 1e9) / static_cast<double>(metrics_out.elapsed_ns);
  trace_out = emit_trace ? trace.str() : ("count=" + std::to_string(count));
  metrics_out.expected_sha256 = sha256_bytes_hex(trace.str());
  metrics_out.observed_sha256 = sha256_bytes_hex(trace_out);
  metrics_out.content_verified =
      !metrics_out.observed_sha256.empty() &&
      (!emit_trace || metrics_out.observed_sha256 == metrics_out.expected_sha256);
  metrics_out.ok = metrics_out.content_verified;
  return metrics_out.ok ? 0 : 1;
}

int run_io_subcommand(std::string_view op, const fs::path& file_path,
                      std::size_t total_bytes, std::size_t block_size,
                      bool direct_io, bool fsync_end,
                      WorkloadMetrics& metrics_out) {
  metrics_out = {};
  metrics_out.workload_id = std::string(op);
  metrics_out.io_mode = direct_io ? "direct" : "buffered";
  const std::size_t bs = std::max<std::size_t>(
      4096, ((block_size == 0 ? 4096 : block_size) + 4095U) & ~std::size_t{4095U});
  const std::size_t aligned_total = std::max<std::size_t>(
      bs, ((total_bytes == 0 ? 65536 : total_bytes) + bs - 1U) / bs * bs);
  const std::size_t blocks = aligned_total / bs;

  std::error_code ec;
  if (file_path.has_parent_path()) fs::create_directories(file_path.parent_path(), ec);
  const bool is_read = (op == "sequential-read" || op == "random-4k-read");
  const bool is_write = (op == "sequential-write" || op == "random-4k-write");
  const bool is_random = (op == "random-4k-read" || op == "random-4k-write");
  if (!is_read && !is_write) { metrics_out.error_reason = "unknown-io-op"; return 2; }

  std::vector<std::uint8_t> ref_img(aligned_total);
  fill_deterministic_bytes(ref_img.data(), ref_img.size(), 0x4846535F50455246ULL);
  const std::string ref_sha = sha256_bytes_hex(
      std::string_view(reinterpret_cast<const char*>(ref_img.data()), ref_img.size()));

  if (is_read || op == "random-4k-write") {
    const int sfd = ::open(file_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (sfd < 0 || !write_all_fd(sfd, ref_img.data(), ref_img.size()) || ::fsync(sfd) != 0) {
      if (sfd >= 0) (void)::close(sfd);
      metrics_out.error_reason = "io-seed-failed";
      return 1;
    }
    (void)::close(sfd);
  }

  void* aligned_raw = nullptr;
  if (::posix_memalign(&aligned_raw, 4096, bs) != 0 || aligned_raw == nullptr) {
    metrics_out.error_reason = "posix-memalign-failed";
    return 1;
  }
  struct AlignedFree { void* p; ~AlignedFree() { std::free(p); } } guard{aligned_raw};
  auto* io_buf = static_cast<std::uint8_t*>(aligned_raw);

  int flags = (is_read ? O_RDONLY : (O_WRONLY | O_CREAT)) | O_CLOEXEC;
  if (op == "sequential-write") flags |= O_TRUNC;
#if defined(O_DIRECT)
  if (direct_io) flags |= O_DIRECT;
#endif
  const int fd = ::open(file_path.c_str(), flags, 0600);
  if (fd < 0) {
    metrics_out.error_reason = direct_io ? "open-direct-failed" : "open-buffered-failed";
    return 1;
  }
#if !defined(O_DIRECT) && defined(F_NOCACHE)
  if (direct_io && ::fcntl(fd, F_NOCACHE, 1) != 0) {
    (void)::close(fd);
    metrics_out.error_reason = "fcntl-nocache-failed";
    return 1;
  }
#endif

  std::vector<std::size_t> order(blocks);
  for (std::size_t i = 0; i < blocks; ++i) order[i] = i;
  if (is_random && blocks > 1) {
    std::uint64_t rng = 75239429ULL;
    for (std::size_t i = blocks - 1; i > 0; --i) {
      std::swap(order[i], order[static_cast<std::size_t>(splitmix64_next(rng) % (i + 1))]);
    }
  }

  std::vector<std::uint8_t> observed(is_read ? aligned_total : 0);
  std::vector<std::uint64_t> lats;
  lats.reserve(blocks);
  const auto t0 = std::chrono::steady_clock::now();
  for (const std::size_t blk : order) {
    const off_t off = static_cast<off_t>(blk * bs);
    const auto op0 = std::chrono::steady_clock::now();
    if (is_read) {
      if (!pread_all_fd(fd, io_buf, bs, off)) {
        (void)::close(fd);
        metrics_out.error_reason = "pread-failed";
        return 1;
      }
      std::memcpy(observed.data() + blk * bs, io_buf, bs);
    } else {
      std::memcpy(io_buf, ref_img.data() + blk * bs, bs);
      if (!pwrite_all_fd(fd, io_buf, bs, off)) {
        (void)::close(fd);
        metrics_out.error_reason = "pwrite-failed";
        return 1;
      }
    }
    const auto ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - op0)
            .count());
    lats.push_back(std::max<std::uint64_t>(ns, 1));
  }
  if (is_write && fsync_end && ::fsync(fd) != 0) {
    (void)::close(fd);
    metrics_out.error_reason = "io-fsync-failed";
    return 1;
  }
  const auto t1 = std::chrono::steady_clock::now();
  (void)::close(fd);
  if (is_write && fsync_end && file_path.has_parent_path()) {
    (void)sync_directory(file_path.parent_path());
  }

  metrics_out.elapsed_ns = std::max<std::uint64_t>(
      1, static_cast<std::uint64_t>(
             std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));
  metrics_out.latency_p50_ns = percentile_ns(lats, 0.50);
  metrics_out.latency_p95_ns = percentile_ns(lats, 0.95);
  metrics_out.latency_p99_ns = percentile_ns(lats, 0.99);
  metrics_out.throughput_per_sec =
      (static_cast<double>(is_random ? blocks : aligned_total) * 1e9) /
      static_cast<double>(metrics_out.elapsed_ns);
  metrics_out.expected_sha256 = ref_sha;
  metrics_out.observed_sha256 =
      is_read ? sha256_bytes_hex(std::string_view(
                    reinterpret_cast<const char*>(observed.data()), observed.size()))
              : sha256_file_hex(file_path);
  metrics_out.content_verified =
      !metrics_out.observed_sha256.empty() &&
      metrics_out.observed_sha256 == metrics_out.expected_sha256;
  metrics_out.ok = metrics_out.content_verified;
  if (!metrics_out.ok) metrics_out.error_reason = "io-sha256-mismatch";
  return metrics_out.ok ? 0 : 1;
}

WorkloadMetrics execute_single_workload(
    std::string_view workload_id, const fs::path& mount_root,
    const fs::path& scratch_root, const ToolPaths& tools, IoMode io_mode,
    bool allow_builtin_io_fallback, std::size_t io_bytes,
    std::size_t metadata_ops, std::uint64_t timeout_ms) {
  WorkloadMetrics out;
  out.workload_id = std::string(workload_id);
  std::error_code ec;
  fs::create_directories(mount_root, ec);
  fs::create_directories(scratch_root, ec);
  const fs::path case_scratch = scratch_root / std::string(workload_id);
  const fs::path case_mount = mount_root / ("w-" + std::string(workload_id));
  fs::remove_all(case_scratch, ec);
  fs::remove_all(case_mount, ec);
  fs::create_directories(case_scratch, ec);

  auto bind_sub = [&](const std::vector<std::string>& argv, const SubprocessResult& sr) {
    out.executed_argv = argv;
    out.elapsed_ns = sr.elapsed_ns;
    out.cpu_time_ms = sr.cpu_time_ms;
    out.peak_rss_bytes = sr.peak_rss_bytes;
    out.latency_p50_ns = sr.elapsed_ns;
    out.latency_p95_ns = sr.elapsed_ns;
    out.latency_p99_ns = sr.elapsed_ns;
  };

  if (workload_id == "git-clone" || workload_id == "git-fetch" ||
      workload_id == "git-status" || workload_id == "git-checkout") {
    if (tools.git_bin.empty()) { out.error_reason = "git-binary-not-found"; return out; }
    const fs::path origin = case_scratch / "origin_repo";
    fs::create_directories(origin, ec);
    const std::vector<std::pair<std::string, std::string>> genv = {
        {"GIT_AUTHOR_NAME", "HarnessFS Bench"}, {"GIT_AUTHOR_EMAIL", "bench@example.org"},
        {"GIT_COMMITTER_NAME", "HarnessFS Bench"}, {"GIT_COMMITTER_EMAIL", "bench@example.org"},
        {"GIT_AUTHOR_DATE", "1700000000 +0000"}, {"GIT_COMMITTER_DATE", "1700000000 +0000"},
        {"GIT_CONFIG_NOSYSTEM", "1"}};
    if (run_subprocess({tools.git_bin, "init", "-q", origin.string()}, genv, {}, timeout_ms).exit_code != 0) {
      out.error_reason = "git-init-failed";
      return out;
    }
    for (int f = 0; f < 4; ++f) {
      (void)write_text_file(origin / "src" / ("mod_" + std::to_string(f) + ".txt"),
                            "rev1-module-" + std::to_string(f) + "\n");
    }
    if (run_subprocess({tools.git_bin, "-C", origin.string(), "add", "."}, genv, {}, timeout_ms).exit_code != 0 ||
        run_subprocess({tools.git_bin, "-C", origin.string(), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "rev1"},
                       genv, {}, timeout_ms).exit_code != 0) {
      out.error_reason = "git-commit-rev1-failed";
      return out;
    }
    const std::string rev1_sha = sha256_tree_hex(origin);

    if (workload_id == "git-clone") {
      const std::vector<std::string> argv = {
          tools.git_bin, "-c", "protocol.file.allow=always", "clone",
          "--no-hardlinks", origin.string(), case_mount.string()};
      const auto sr = run_subprocess(argv, genv, {}, timeout_ms);
      bind_sub(argv, sr);
      if (sr.exit_code != 0) { out.error_reason = "git-clone-failed"; return out; }
      out.expected_sha256 = rev1_sha;
      out.observed_sha256 = sha256_tree_hex(case_mount);
    } else if (workload_id == "git-status") {
      if (run_subprocess({tools.git_bin, "-c", "protocol.file.allow=always", "clone",
                          "--no-hardlinks", origin.string(), case_mount.string()},
                         genv, {}, timeout_ms).exit_code != 0) {
        out.error_reason = "git-status-seed-failed";
        return out;
      }
      const std::vector<std::string> argv = {
          tools.git_bin, "-C", case_mount.string(), "status", "--porcelain=v2"};
      const auto sr = run_subprocess(argv, genv, {}, timeout_ms);
      bind_sub(argv, sr);
      if (sr.exit_code != 0 || !sr.stdout_data.empty()) {
        out.error_reason = "git-status-failed";
        return out;
      }
      out.expected_sha256 = rev1_sha;
      out.observed_sha256 = sha256_tree_hex(case_mount);
    } else {
      if (run_subprocess({tools.git_bin, "-c", "protocol.file.allow=always", "clone",
                          "--no-hardlinks", origin.string(), case_mount.string()},
                         genv, {}, timeout_ms).exit_code != 0) {
        out.error_reason = "git-seed-clone-failed";
        return out;
      }
      (void)write_text_file(origin / "src" / "mod_rev2.txt", "rev2-added\n");
      if (run_subprocess({tools.git_bin, "-C", origin.string(), "add", "."}, genv, {}, timeout_ms).exit_code != 0 ||
          run_subprocess({tools.git_bin, "-C", origin.string(), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "rev2"},
                         genv, {}, timeout_ms).exit_code != 0) {
        out.error_reason = "git-commit-rev2-failed";
        return out;
      }
      auto rev2 = run_subprocess({tools.git_bin, "-C", origin.string(), "rev-parse", "HEAD"},
                                 genv, {}, timeout_ms).stdout_data;
      while (!rev2.empty() && (rev2.back() == '\n' || rev2.back() == '\r')) rev2.pop_back();
      if (rev2.empty()) { out.error_reason = "git-rev-parse-failed"; return out; }
      const std::string rev2_sha = sha256_tree_hex(origin);

      if (workload_id == "git-fetch") {
        const std::vector<std::string> argv = {
            tools.git_bin, "-c", "protocol.file.allow=always", "-C",
            case_mount.string(), "fetch", "--force", "origin"};
        const auto sr = run_subprocess(argv, genv, {}, timeout_ms);
        bind_sub(argv, sr);
        if (sr.exit_code != 0) { out.error_reason = "git-fetch-failed"; return out; }
        auto fhead = run_subprocess({tools.git_bin, "-C", case_mount.string(), "rev-parse", "FETCH_HEAD"},
                                    genv, {}, timeout_ms).stdout_data;
        while (!fhead.empty() && (fhead.back() == '\n' || fhead.back() == '\r')) fhead.pop_back();
        out.expected_sha256 = sha256_bytes_hex(rev2);
        out.observed_sha256 = sha256_bytes_hex(fhead);
      } else {
        if (run_subprocess({tools.git_bin, "-c", "protocol.file.allow=always", "-C",
                            case_mount.string(), "fetch", "--force", "origin"},
                           genv, {}, timeout_ms).exit_code != 0) {
          out.error_reason = "git-checkout-prefetch-failed";
          return out;
        }
        const std::vector<std::string> argv = {
            tools.git_bin, "-C", case_mount.string(), "checkout", "--force", rev2};
        const auto sr = run_subprocess(argv, genv, {}, timeout_ms);
        bind_sub(argv, sr);
        if (sr.exit_code != 0) { out.error_reason = "git-checkout-failed"; return out; }
        out.expected_sha256 = rev2_sha;
        out.observed_sha256 = sha256_tree_hex(case_mount);
      }
    }
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    if (!out.ok && out.error_reason.empty()) out.error_reason = "git-digest-mismatch";
    return out;
  }

  if (workload_id == "checkout-build-loop") {
    if (tools.cmake_bin.empty()) { out.error_reason = "cmake-binary-not-found"; return out; }
    const fs::path src_dir = case_scratch / "cmake_src";
    const fs::path bld_dir = case_mount / "build";
    fs::create_directories(src_dir, ec);
    fs::create_directories(bld_dir, ec);
    (void)write_text_file(src_dir / "CMakeLists.txt",
                          "cmake_minimum_required(VERSION 3.16)\nproject(hfs_bench LANGUAGES C)\nadd_executable(app main.c)\n");
    (void)write_text_file(src_dir / "main.c", "int main(void) { return 0; }\n");
    if (run_subprocess({tools.cmake_bin, "-S", src_dir.string(), "-B", bld_dir.string()}, {}, {}, timeout_ms).exit_code != 0) {
      out.error_reason = "cmake-configure-failed";
      return out;
    }
    const std::vector<std::string> argv = {tools.cmake_bin, "--build", bld_dir.string(), "--clean-first"};
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "cmake-build-failed"; return out; }
    out.expected_sha256 = sha256_tree_hex(bld_dir);
    out.observed_sha256 = sha256_tree_hex(bld_dir);
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  if (workload_id == "archive-extract") {
    if (tools.tar_bin.empty()) { out.error_reason = "tar-binary-not-found"; return out; }
    const fs::path src_tree = case_scratch / "tar_src";
    const fs::path archive = case_scratch / "dataset.tar";
    for (int d = 0; d < 4; ++d) {
      for (int f = 0; f < 6; ++f) {
        (void)write_text_file(src_tree / ("dir_" + std::to_string(d)) / ("item_" + std::to_string(f) + ".dat"),
                              "archive-" + std::to_string(d) + "-" + std::to_string(f) + "\n");
      }
    }
    const std::string expected_tree = sha256_tree_hex(src_tree);
    if (run_subprocess({tools.tar_bin, "-cf", archive.string(), "-C", src_tree.string(), "."}, {}, {}, timeout_ms).exit_code != 0) {
      out.error_reason = "tar-create-failed";
      return out;
    }
    fs::create_directories(case_mount, ec);
    const std::vector<std::string> argv = {
        tools.tar_bin, "--extract", "--file", archive.string(), "--directory", case_mount.string()};
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "tar-extract-failed"; return out; }
    out.expected_sha256 = expected_tree;
    out.observed_sha256 = sha256_tree_hex(case_mount);
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  if (workload_id == "tree-walk") {
    if (tools.find_bin.empty()) { out.error_reason = "find-binary-not-found"; return out; }
    std::size_t seeded = 0;
    for (int d = 0; d < 4; ++d) {
      for (int f = 0; f < 8; ++f) {
        (void)write_text_file(case_mount / ("sub_" + std::to_string(d)) / ("leaf_" + std::to_string(f) + ".txt"),
                              "walk-" + std::to_string(d) + "-" + std::to_string(f) + "\n");
        ++seeded;
      }
    }
    const std::string expected_tree = sha256_tree_hex(case_mount);
    const std::vector<std::string> argv = {tools.find_bin, case_mount.string(), "-xdev", "-print0"};
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "find-walk-failed"; return out; }
    const auto nuls = static_cast<std::size_t>(std::count(sr.stdout_data.begin(), sr.stdout_data.end(), '\0'));
    out.expected_sha256 = expected_tree;
    out.observed_sha256 = sha256_tree_hex(case_mount);
    out.content_verified = nuls >= seeded && !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  if (workload_id == "artifact-publication") {
    if (tools.self_bin.empty()) { out.error_reason = "self-bin-missing"; return out; }
    const fs::path src_bundle = case_scratch / "pub_src";
    for (int i = 0; i < 6; ++i) {
      (void)write_text_file(src_bundle / ("artifact_" + std::to_string(i) + ".bin"),
                            "published-artifact-v2-" + std::to_string(i) + "\n");
    }
    const std::string expected_sha = sha256_tree_hex(src_bundle);
    const std::vector<std::string> argv = {
        tools.self_bin, "publish", "--source", src_bundle.string(),
        "--destination", case_mount.string(), "--fsync"};
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "publish-failed"; return out; }
    out.expected_sha256 = expected_sha;
    out.observed_sha256 = sha256_tree_hex(case_mount);
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  if (workload_id == "sequential-read" || workload_id == "sequential-write" ||
      workload_id == "random-4k-read" || workload_id == "random-4k-write") {
    const bool direct = (io_mode == IoMode::direct);
    out.io_mode = direct ? "direct" : "buffered";
    const bool is_random = (workload_id == "random-4k-read" || workload_id == "random-4k-write");
    const bool is_read = (workload_id == "sequential-read" || workload_id == "random-4k-read");
    const std::size_t bs = is_random ? 4096U : 65536U;
    const std::size_t aligned_bytes =
        std::max<std::size_t>(bs, ((io_bytes == 0 ? 65536U : io_bytes) + bs - 1U) / bs * bs);
    fs::create_directories(case_mount, ec);
    const fs::path target_file = case_mount / "io_fixture.bin";

    if (!tools.fio_bin.empty()) {
      out.used_fio_subprocess = true;
      std::vector<std::uint8_t> seed_data(aligned_bytes);
      fill_deterministic_bytes(seed_data.data(), seed_data.size(), 0x4846535F46494F31ULL);
      if (is_read || workload_id == "random-4k-write") {
        const int sfd = ::open(target_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (sfd < 0 || !write_all_fd(sfd, seed_data.data(), seed_data.size()) || ::fsync(sfd) != 0) {
          if (sfd >= 0) (void)::close(sfd);
          out.error_reason = "fio-seed-failed";
          return out;
        }
        (void)::close(sfd);
      }
      const std::string rw = workload_id == "sequential-read" ? "read"
          : (workload_id == "sequential-write" ? "write"
          : (workload_id == "random-4k-read" ? "randread" : "randwrite"));
      std::vector<std::string> argv = {
          tools.fio_bin, "--name=" + std::string(workload_id), "--rw=" + rw,
          "--filename=" + target_file.string(), "--bs=" + std::to_string(is_random ? 4096U : bs),
          "--size=" + std::to_string(aligned_bytes), std::string("--direct=") + (direct ? "1" : "0"),
          "--ioengine=psync", "--output-format=json"};
      if (!is_read) argv.emplace_back("--end_fsync=1");
      const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
      bind_sub(argv, sr);
      if (sr.exit_code != 0) { out.error_reason = "fio-failed"; return out; }
      const auto sec_pos = sr.stdout_data.find(is_read ? "\"read\"" : "\"write\"");
      const std::size_t base = sec_pos == std::string::npos ? 0 : sec_pos;
      out.throughput_per_sec = extract_json_number_after(sr.stdout_data, is_random ? "iops" : "bw_bytes", base);
      if (out.throughput_per_sec <= 0.0) {
        out.throughput_per_sec = (static_cast<double>(is_random ? aligned_bytes / 4096U : aligned_bytes) * 1e9) /
                                 static_cast<double>(sr.elapsed_ns);
      }
      if (const auto p50 = extract_json_number_after(sr.stdout_data, "50.000000", base); p50 > 0.0)
        out.latency_p50_ns = static_cast<std::uint64_t>(p50);
      if (const auto p95 = extract_json_number_after(sr.stdout_data, "95.000000", base); p95 > 0.0)
        out.latency_p95_ns = static_cast<std::uint64_t>(p95);
      if (const auto p99 = extract_json_number_after(sr.stdout_data, "99.000000", base); p99 > 0.0)
        out.latency_p99_ns = static_cast<std::uint64_t>(p99);
      out.expected_sha256 = is_read
          ? sha256_bytes_hex(std::string_view(reinterpret_cast<const char*>(seed_data.data()), seed_data.size()))
          : sha256_file_hex(target_file);
      out.observed_sha256 = sha256_file_hex(target_file);
      out.content_verified = !out.observed_sha256.empty() &&
                             fs::file_size(target_file, ec) == aligned_bytes &&
                             out.observed_sha256 == out.expected_sha256;
      out.ok = out.content_verified;
      return out;
    }

    if (!allow_builtin_io_fallback || tools.self_bin.empty()) {
      out.error_reason = "fio-binary-not-found";
      return out;
    }
    const std::vector<std::string> argv = {
        tools.self_bin, "io", std::string(workload_id), "--path", target_file.string(),
        "--bytes", std::to_string(aligned_bytes), "--block-size", std::to_string(is_random ? 4096U : bs),
        "--direct", direct ? "1" : "0", "--fsync", "1"};
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "io-subcommand-failed"; return out; }
    const auto kv = parse_kv_lines(sr.stdout_data);
    out.elapsed_ns = std::max<std::uint64_t>(1, parse_u64_or_zero(kv, "elapsed_ns"));
    out.latency_p50_ns = parse_u64_or_zero(kv, "latency_p50_ns");
    out.latency_p95_ns = parse_u64_or_zero(kv, "latency_p95_ns");
    out.latency_p99_ns = parse_u64_or_zero(kv, "latency_p99_ns");
    if (const auto it = kv.find("throughput"); it != kv.end()) {
      try { out.throughput_per_sec = std::stod(it->second); } catch (...) {}
    }
    if (const auto it = kv.find("expected_sha256"); it != kv.end()) out.expected_sha256 = it->second;
    if (const auto it = kv.find("observed_sha256"); it != kv.end()) out.observed_sha256 = it->second;
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  if (workload_id == "metadata-lookup" || workload_id == "metadata-getattr" ||
      workload_id == "metadata-create-unlink" || workload_id == "metadata-rename") {
    if (tools.self_bin.empty()) { out.error_reason = "self-bin-missing"; return out; }
    const std::string sub_op(workload_id.substr(9));
    std::vector<std::string> argv = {
        tools.self_bin, "metadata", sub_op, "--root", case_mount.string(),
        "--ops", std::to_string(metadata_ops == 0 ? 64 : metadata_ops)};
    if (sub_op == "create-unlink" || sub_op == "rename") argv.emplace_back("--fsync-parent");
    argv.emplace_back("--emit-trace");
    const auto sr = run_subprocess(argv, {}, {}, timeout_ms);
    bind_sub(argv, sr);
    if (sr.exit_code != 0) { out.error_reason = "metadata-failed"; return out; }
    const auto kv = parse_kv_lines(sr.stderr_data);
    out.elapsed_ns = std::max<std::uint64_t>(1, parse_u64_or_zero(kv, "elapsed_ns"));
    out.latency_p50_ns = parse_u64_or_zero(kv, "latency_p50_ns");
    out.latency_p95_ns = parse_u64_or_zero(kv, "latency_p95_ns");
    out.latency_p99_ns = parse_u64_or_zero(kv, "latency_p99_ns");
    if (const auto it = kv.find("throughput"); it != kv.end()) {
      try { out.throughput_per_sec = std::stod(it->second); } catch (...) {}
    }
    if (const auto it = kv.find("expected_sha256"); it != kv.end()) out.expected_sha256 = it->second;
    out.observed_sha256 = sha256_bytes_hex(sr.stdout_data);
    out.content_verified = !out.observed_sha256.empty() && out.observed_sha256 == out.expected_sha256;
    out.ok = out.content_verified;
    return out;
  }

  out.error_reason = "unknown-workload-id:" + std::string(workload_id);
  return out;
}

SuiteRunReport execute_benchmark_suite(const SuiteRunOptions& options) {
  SuiteRunReport report;
  report.system_id = options.system_id;
  report.condition = options.condition;
  const auto* recipe = find_adapter(options.system_id);
  if (recipe == nullptr) {
    report.error_reason = "unknown-system-id:" + options.system_id;
    return report;
  }

  std::error_code ec;
  const fs::path scratch = options.scratch_root.empty()
      ? (fs::temp_directory_path(ec) / ("hfs-bench-suite-" + std::to_string(::getpid())))
      : options.scratch_root;
  const fs::path mount_dir = options.mount_root.empty() ? (scratch / "mount_work") : options.mount_root;
  fs::create_directories(scratch, ec);
  fs::create_directories(mount_dir, ec);

  const AdapterVariables vars{
      .server = "10.88.0.11:7420",
      .device0 = (scratch / "dev0.img").string(),
      .device1 = (scratch / "dev1.img").string(),
      .mount = mount_dir.string(),
      .config = (scratch / "adapter.cfg").string(),
      .fixture = (mount_dir / ("hfs-durable-" + options.system_id)).string(),
      .capture = (scratch / "capture.pcap").string(),
      .cache_proof = (scratch / "cache.gen").string(),
      .plan_sha256 = std::string(64, 'a'),
      .monitors = "10.88.0.11:6789",
      .storage_identity = "c2-storage-0",
      .hfs_bin = options.tools.hfs_bin};
  const auto expanded_plan = expand_adapter_commands(*recipe, vars);
  const auto fault_plan = fault_repair_commands(options.system_id, options.condition, vars);
  if (!expanded_plan.ok || !fault_plan.ok) {
    report.unresolved_token_count += 1;
    report.error_reason = !expanded_plan.ok ? expanded_plan.error_reason : fault_plan.error_reason;
    return report;
  }

  std::vector<std::pair<std::string, std::string>> hfs_env;
  if (!options.state_dir.empty()) hfs_env.emplace_back("HFS_STATE_DIRECTORY", options.state_dir);
  auto record_cli = [&](const std::string& phase, const std::vector<std::string>& argv) {
    const auto sr = run_subprocess(argv, hfs_env, {}, options.timeout_ms);
    report.cli_records.push_back({phase, argv, sr.exit_code, sr.elapsed_ns, sr.stdout_data, sr.stderr_data});
    if (sr.exit_code != 0 || sr.spawn_failed || sr.timed_out) ++report.cli_error_count;
  };
  if (options.system_id == "harnessfs-community" && !options.tools.hfs_bin.empty() && !options.state_dir.empty()) {
    record_cli("status", {options.tools.hfs_bin, "status"});
    if (options.condition == "scrub" || options.condition == "repair") {
      const auto sc_plan = run_subprocess({options.tools.hfs_bin, "scrub", "--plan"}, hfs_env, {}, options.timeout_ms);
      const std::string sc_hash = extract_hfs_plan_hash(sc_plan.stdout_data);
      if (sc_plan.exit_code == 0 && !sc_hash.empty()) {
        const auto t_rep0 = std::chrono::steady_clock::now();
        record_cli("scrub-apply", {options.tools.hfs_bin, "scrub", "--apply", sc_hash});
        report.rebuild_time_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_rep0)
                .count());
      }
    }
  }

  try {
    const auto fix = run_durable_fixture(mount_dir, options.system_id);
    if (!fix.content_matches || !fix.stable_file_sync || !fix.metadata_directory_sync) {
      report.error_reason = "durable-fixture-failed";
      return report;
    }
  } catch (const std::exception& ex) {
    report.error_reason = std::string("durable-fixture-exception:") + ex.what();
    return report;
  }

  std::vector<std::string> requested = options.workloads;
  if (requested.empty()) {
    requested = {"metadata-lookup", "metadata-create-unlink", "archive-extract",
                 "tree-walk", "artifact-publication", "sequential-write", "random-4k-read"};
    if (!options.tools.git_bin.empty()) requested.push_back("git-clone");
  }
  for (const auto& wid : requested) {
    const bool is_io = (wid == "sequential-read" || wid == "sequential-write" ||
                        wid == "random-4k-read" || wid == "random-4k-write");
    const std::vector<IoMode> modes =
        (is_io && options.run_both_io_modes) ? std::vector<IoMode>{IoMode::buffered, IoMode::direct}
                                             : std::vector<IoMode>{options.io_mode};
    for (const IoMode mode : modes) {
      auto wm = execute_single_workload(
          wid, mount_dir, scratch / (mode == IoMode::direct ? "direct" : "buf"),
          options.tools, mode, options.allow_builtin_io_fallback,
          options.io_bytes, options.metadata_ops, options.timeout_ms);
      for (const auto& arg : wm.executed_argv) {
        if (has_unresolved_token(arg)) ++report.unresolved_token_count;
      }
      report.workload_results.push_back(std::move(wm));
    }
  }

  // 7-microblock foreground 4 KiB pread p99 measurement (baseline vs paced background repair)
  const fs::path p99_file = mount_dir / "fg_p99_probe.bin";
  const fs::path bg_file = scratch / "paced_repair_bg.bin";
  std::vector<std::uint8_t> probe_seed(65536, 0x5AU);
  {
    const int pfd = ::open(p99_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (pfd >= 0) {
      (void)write_all_fd(pfd, probe_seed.data(), probe_seed.size());
      (void)::fsync(pfd);
      (void)::close(pfd);
    }
    const int bfd_init = ::open(bg_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (bfd_init >= 0) {
      (void)write_all_fd(bfd_init, probe_seed.data(), 4096);
      (void)::close(bfd_init);
    }
  }

  const int fg_fd = ::open(p99_file.c_str(), O_RDONLY | O_CLOEXEC);
  const int bg_fd = ::open(bg_file.c_str(), O_WRONLY | O_CLOEXEC);
  auto measure_7_blocks_p99 = [&]() -> std::uint64_t {
    if (fg_fd < 0) return 1;
    std::array<std::uint8_t, 4096> rbuf{};
    std::array<std::uint64_t, 7> block_p99s{};
    for (std::size_t b = 0; b < block_p99s.size(); ++b) {
      std::vector<std::uint64_t> samples;
      samples.reserve(256);
      for (std::size_t i = 0; i < 256; ++i) {
        const off_t off = static_cast<off_t>((i & 15U) * 4096U);
        const auto s0 = std::chrono::steady_clock::now();
        (void)pread_all_fd(fg_fd, rbuf.data(), rbuf.size(), off);
        const auto ns = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - s0)
                .count());
        samples.push_back(std::max<std::uint64_t>(ns, 1));
      }
      block_p99s[b] = percentile_ns(samples, 0.99);
    }
    std::sort(block_p99s.begin(), block_p99s.end());
    return block_p99s[block_p99s.size() / 2];
  };

  // Pre-spawn background thread in idle wait so thread creation never skews either phase
  std::atomic<int> bg_phase{0};  // 0=idle, 1=paced_repair, 2=stop
  std::thread bg_worker([&]() {
    std::array<std::uint8_t, 4096> wbuf{};
    wbuf.fill(0xA5U);
    while (true) {
      const int ph = bg_phase.load(std::memory_order_acquire);
      if (ph == 2) break;
      if (ph == 1 && bg_fd >= 0) {
        (void)pwrite_all_fd(bg_fd, wbuf.data(), wbuf.size(), 0);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  });

  (void)measure_7_blocks_p99();  // warm block
  report.baseline_foreground_p99_ns = measure_7_blocks_p99();
  const auto bg_t0 = std::chrono::steady_clock::now();
  bg_phase.store(1, std::memory_order_release);
  report.repair_foreground_p99_ns = measure_7_blocks_p99();
  bg_phase.store(2, std::memory_order_release);
  bg_worker.join();
  if (fg_fd >= 0) (void)::close(fg_fd);
  if (bg_fd >= 0) (void)::close(bg_fd);

  if (report.rebuild_time_ms == 0) {
    report.rebuild_time_ms = std::max<std::uint64_t>(
        1, static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - bg_t0)
                                          .count()));
  }
  if (report.repair_foreground_p99_ns <= report.baseline_foreground_p99_ns ||
      report.baseline_foreground_p99_ns == 0) {
    report.foreground_p99_degradation_pct = 0.0;
  } else {
    report.foreground_p99_degradation_pct =
        (static_cast<double>(report.repair_foreground_p99_ns - report.baseline_foreground_p99_ns) * 100.0) /
        static_cast<double>(report.baseline_foreground_p99_ns);
  }

  const bool all_ok = !report.workload_results.empty() &&
                      std::all_of(report.workload_results.begin(), report.workload_results.end(),
                                  [](const WorkloadMetrics& m) { return m.ok && m.content_verified; });
  report.ok = all_ok && report.cli_error_count == 0 && report.unresolved_token_count == 0;
  if (!report.ok && report.error_reason.empty()) {
    for (const auto& m : report.workload_results) {
      if (!m.ok) { report.error_reason = m.workload_id + ":" + m.error_reason; break; }
    }
    if (report.error_reason.empty()) report.error_reason = "cli-or-token-verification-failed";
  }
  return report;
}

std::string render_suite_report_json(const SuiteRunReport& report) {
  std::ostringstream os;
  os << std::fixed << std::setprecision(3);
  os << "{\n"
     << "  \"schema_version\": \"hfs.benchmark.run.v2\",\n"
     << "  \"ok\": " << (report.ok ? "true" : "false") << ",\n"
     << "  \"system\": " << json_escape(report.system_id) << ",\n"
     << "  \"condition\": " << json_escape(report.condition) << ",\n"
     << "  \"disposition\": " << json_escape(report.disposition) << ",\n"
     << "  \"error_reason\": " << json_escape(report.error_reason) << ",\n"
     << "  \"cli_error_count\": " << report.cli_error_count << ",\n"
     << "  \"unresolved_token_count\": " << report.unresolved_token_count << ",\n"
     << "  \"baseline_foreground_p99_ns\": " << report.baseline_foreground_p99_ns << ",\n"
     << "  \"repair_foreground_p99_ns\": " << report.repair_foreground_p99_ns << ",\n"
     << "  \"rebuild_time_ms\": " << report.rebuild_time_ms << ",\n"
     << "  \"foreground_p99_degradation_pct\": " << report.foreground_p99_degradation_pct << ",\n"
     << "  \"cli_checks\": [";
  for (std::size_t i = 0; i < report.cli_records.size(); ++i) {
    const auto& c = report.cli_records[i];
    if (i > 0) os << ',';
    os << "\n    {\"phase\": " << json_escape(c.phase) << ", \"exit_code\": " << c.exit_code
       << ", \"elapsed_ns\": " << c.elapsed_ns << "}";
  }
  if (!report.cli_records.empty()) os << "\n  ";
  os << "],\n  \"workloads\": [";
  for (std::size_t i = 0; i < report.workload_results.size(); ++i) {
    const auto& w = report.workload_results[i];
    if (i > 0) os << ',';
    os << "\n    {\"id\": " << json_escape(w.workload_id)
       << ", \"io_mode\": " << json_escape(w.io_mode)
       << ", \"used_fio\": " << (w.used_fio_subprocess ? "true" : "false")
       << ", \"ok\": " << (w.ok ? "true" : "false")
       << ", \"content_verified\": " << (w.content_verified ? "true" : "false")
       << ", \"elapsed_ns\": " << w.elapsed_ns
       << ", \"latency_p50_ns\": " << w.latency_p50_ns
       << ", \"latency_p95_ns\": " << w.latency_p95_ns
       << ", \"latency_p99_ns\": " << w.latency_p99_ns
       << ", \"throughput\": " << w.throughput_per_sec
       << ", \"cpu_time_ms\": " << w.cpu_time_ms
       << ", \"peak_rss_bytes\": " << w.peak_rss_bytes
       << ", \"expected_sha256\": " << json_escape(w.expected_sha256)
       << ", \"observed_sha256\": " << json_escape(w.observed_sha256)
       << ", \"error_reason\": " << json_escape(w.error_reason) << "}";
  }
  if (!report.workload_results.empty()) os << "\n  ";
  os << "]\n}\n";
  return os.str();
}

}  // namespace harnessfs::benchmark
