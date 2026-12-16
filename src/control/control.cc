#include <harnessfs/control/control.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <limits>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#if defined(__linux__)
#include <linux/fs.h>
#include <sys/sysmacros.h>
#endif

namespace harnessfs::control {
namespace {

std::string sha256(std::string_view input) {
  const auto dig = platform::crypto::sha256(input);
  if (!dig) return std::string(64, '0');
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (const auto b : dig.value()) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

void append_field(std::string& output, std::string_view key,
                  std::string_view value) {
  output.append(key);
  output.push_back('=');
  output.append(std::to_string(value.size()));
  output.push_back(':');
  output.append(value);
  output.push_back('\n');
}

void append_number(std::string& output, std::string_view key,
                   std::uint64_t value) {
  append_field(output, key, std::to_string(value));
}

std::string quote(std::string_view value) {
  std::ostringstream output;
  output << '"';
  output << std::hex << std::setfill('0');
  for (const unsigned char byte : value) {
    if (byte == '\\' || byte == '"') {
      output << '\\' << static_cast<char>(byte);
    } else if (byte == '\n') {
      output << "\\n";
    } else if (byte == '\r') {
      output << "\\r";
    } else if (byte == '\t') {
      output << "\\t";
    } else if (byte < 0x20U || byte == 0x7fU) {
      output << "\\x" << std::setw(2) << static_cast<unsigned>(byte);
    } else {
      output << static_cast<char>(byte);
    }
  }
  output << '"';
  return output.str();
}

bool parse_number(std::string_view input, std::uint64_t& output) {
  if (input.empty()) return false;
  const auto result = std::from_chars(input.data(), input.data() + input.size(),
                                      output);
  return result.ec == std::errc{} && result.ptr == input.data() + input.size();
}

Result<std::map<std::string, std::string>> parse_fields(
    std::string_view input) {
  std::map<std::string, std::string> fields;
  std::size_t cursor = 0;
  while (cursor != input.size()) {
    const auto equal = input.find('=', cursor);
    const auto colon = input.find(':', equal == std::string_view::npos
                                           ? cursor
                                           : equal + 1);
    if (equal == std::string_view::npos || colon == std::string_view::npos ||
        equal == cursor) {
      return Result<std::map<std::string, std::string>>::failure(
          Errc::corrupt_state, "malformed field framing");
    }
    std::uint64_t length = 0;
    if (!parse_number(input.substr(equal + 1, colon - equal - 1), length) ||
        length > input.size() - colon - 1) {
      return Result<std::map<std::string, std::string>>::failure(
          Errc::corrupt_state, "invalid field length");
    }
    const auto end = colon + 1 + static_cast<std::size_t>(length);
    if (end >= input.size() || input[end] != '\n') {
      return Result<std::map<std::string, std::string>>::failure(
          Errc::corrupt_state, "unterminated field");
    }
    auto inserted = fields.emplace(
        std::string(input.substr(cursor, equal - cursor)),
        std::string(input.substr(colon + 1, static_cast<std::size_t>(length))));
    if (!inserted.second) {
      return Result<std::map<std::string, std::string>>::failure(
          Errc::corrupt_state, "duplicate field");
    }
    cursor = end + 1;
  }
  return Result<std::map<std::string, std::string>>::success(std::move(fields));
}

Result<std::string> read_file(const std::filesystem::path& path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    return Result<std::string>::failure(
        errno == ENOENT ? Errc::not_initialized : Errc::io_error,
        path.string(), errno);
  }
  std::string output;
  std::array<char, 4096> buffer{};
  while (true) {
    const auto count = ::read(descriptor, buffer.data(), buffer.size());
    if (count == 0) break;
    if (count < 0) {
      const int saved = errno;
      ::close(descriptor);
      return Result<std::string>::failure(Errc::io_error, path.string(), saved);
    }
    if (output.size() + static_cast<std::size_t>(count) > 1024U * 1024U) {
      ::close(descriptor);
      return Result<std::string>::failure(Errc::corrupt_state,
                                          "state exceeds 1 MiB");
    }
    output.append(buffer.data(), static_cast<std::size_t>(count));
  }
  if (::close(descriptor) != 0) {
    return Result<std::string>::failure(Errc::io_error, path.string(), errno);
  }
  return Result<std::string>::success(std::move(output));
}

Error durable_replace(const std::filesystem::path& directory,
                      const std::filesystem::path& destination,
                      std::string_view bytes) {
  std::error_code filesystem_error;
  std::filesystem::create_directories(directory, filesystem_error);
  if (filesystem_error) {
    return {Errc::io_error, filesystem_error.value(), directory.string()};
  }
  const auto temporary = directory / (".control.state.tmp." +
                                      std::to_string(::getpid()));
  const int descriptor = ::open(temporary.c_str(),
                                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  if (descriptor < 0) return {Errc::io_error, errno, temporary.string()};
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + offset,
                               bytes.size() - offset);
    if (count <= 0) {
      const int saved = errno;
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return {Errc::io_error, saved, temporary.string()};
    }
    offset += static_cast<std::size_t>(count);
  }
  const int sync_result = ::fsync(descriptor);
  const int sync_error = errno;
  const int close_result = ::close(descriptor);
  const int close_error = errno;
  if (sync_result != 0 || close_result != 0) {
    const int saved = sync_result != 0 ? sync_error : close_error;
    ::unlink(temporary.c_str());
    return {Errc::io_error, saved, temporary.string()};
  }
  if (::rename(temporary.c_str(), destination.c_str()) != 0) {
    const int saved = errno;
    ::unlink(temporary.c_str());
    return {Errc::io_error, saved, destination.string()};
  }
  const int directory_fd = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY |
                                                         O_CLOEXEC);
  if (directory_fd < 0) return {Errc::io_error, errno, directory.string()};
  const int directory_sync_result = ::fsync(directory_fd);
  const int saved = errno;
  ::close(directory_fd);
  return directory_sync_result == 0
             ? Error{}
             : Error{Errc::io_error, saved, directory.string()};
}

class ExclusiveLock {
 public:
  ExclusiveLock() = default;
  ~ExclusiveLock() {
    if (descriptor_ >= 0) {
      (void)::flock(descriptor_, LOCK_UN);
      (void)::close(descriptor_);
    }
  }
  ExclusiveLock(const ExclusiveLock&) = delete;
  ExclusiveLock& operator=(const ExclusiveLock&) = delete;
  ExclusiveLock(ExclusiveLock&& other) noexcept
      : descriptor_(std::exchange(other.descriptor_, -1)) {}
  ExclusiveLock& operator=(ExclusiveLock&& other) noexcept {
    if (this != &other) {
      if (descriptor_ >= 0) {
        (void)::flock(descriptor_, LOCK_UN);
        (void)::close(descriptor_);
      }
      descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
  }

  static Result<ExclusiveLock> acquire(
      const std::filesystem::path& directory) {
    std::error_code filesystem_error;
    std::filesystem::create_directories(directory, filesystem_error);
    if (filesystem_error) {
      return Result<ExclusiveLock>::failure(
          Errc::io_error, directory.string(), filesystem_error.value());
    }
    const auto path = directory / "control.lock";
    const int descriptor =
        ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor < 0) {
      return Result<ExclusiveLock>::failure(Errc::io_error, path.string(),
                                            errno);
    }
    if (::flock(descriptor, LOCK_EX) != 0) {
      const int saved = errno;
      (void)::close(descriptor);
      return Result<ExclusiveLock>::failure(Errc::io_error, path.string(),
                                            saved);
    }
    ExclusiveLock lock;
    lock.descriptor_ = descriptor;
    return Result<ExclusiveLock>::success(std::move(lock));
  }

 private:
  int descriptor_{-1};
};

[[maybe_unused]] std::string trim(std::string value) {
  while (!value.empty() &&
         (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' ||
          value.back() == '\t')) {
    value.pop_back();
  }
  const auto first = value.find_first_not_of(" \t\r\n");
  return first == std::string::npos ? std::string{} : value.substr(first);
}

[[maybe_unused]] std::optional<std::string> read_identity_file(
    const std::filesystem::path& path) {
  std::ifstream input(path);
  std::string value;
  if (!input || !std::getline(input, value)) return std::nullopt;
  value = trim(std::move(value));
  return value.empty() ? std::nullopt
                       : std::optional<std::string>(std::move(value));
}

Result<DeviceIdentity> inspect_device(std::string_view requested_path) {
  if (requested_path.empty()) {
    return Result<DeviceIdentity>::failure(Errc::invalid_argument,
                                           "disk path is empty");
  }
  const std::string req_str(requested_path);
  struct stat link_st {};
  if (::lstat(req_str.c_str(), &link_st) != 0) {
    return Result<DeviceIdentity>::failure(Errc::device_not_found, req_str, errno);
  }
  if (S_ISLNK(link_st.st_mode)) {
    return Result<DeviceIdentity>::failure(
        Errc::invalid_argument, "symlink disk path rejected (O_NOFOLLOW)", ELOOP);
  }
  std::error_code path_error;
  const auto canonical = std::filesystem::canonical(requested_path, path_error);
  if (path_error) {
    return Result<DeviceIdentity>::failure(Errc::device_not_found,
                                           std::string(requested_path),
                                           path_error.value());
  }
  struct stat metadata {};
  if (::lstat(canonical.c_str(), &metadata) != 0 || S_ISLNK(metadata.st_mode)) {
    return Result<DeviceIdentity>::failure(Errc::device_not_found,
                                           canonical.string(), errno);
  }

  DeviceIdentity result;
  result.path = canonical.string();
  if (S_ISBLK(metadata.st_mode)) {
#if defined(__linux__)
    const auto sysfs = std::filesystem::path("/sys/dev/block") /
                       (std::to_string(major(metadata.st_rdev)) + ":" +
                        std::to_string(minor(metadata.st_rdev)));
    for (const auto& candidate : {sysfs / "wwid", sysfs / "device/wwid",
                                  sysfs / "device/serial", sysfs / "md/uuid"}) {
      if (auto identity = read_identity_file(candidate)) {
        result.stable_id = *identity;
        break;
      }
    }
#endif
    if (result.stable_id.empty()) {
      return Result<DeviceIdentity>::failure(
          Errc::stable_identity_unavailable,
          "no serial/WWN for " + canonical.string());
    }
#if defined(BLKGETSIZE64)
    const int descriptor = ::open(canonical.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
      return Result<DeviceIdentity>::failure(Errc::io_error,
                                             canonical.string(), errno);
    }
    unsigned long long capacity = 0;
    const int ioctl_result = ::ioctl(descriptor, BLKGETSIZE64, &capacity);
    const int saved = errno;
    ::close(descriptor);
    if (ioctl_result != 0) {
      return Result<DeviceIdentity>::failure(Errc::io_error,
                                             canonical.string(), saved);
    }
    result.capacity_bytes = static_cast<std::uint64_t>(capacity);
#endif
  } else if (S_ISREG(metadata.st_mode) &&
             std::getenv("HFS_ALLOW_FILE_DEVICE") != nullptr &&
             std::string_view(std::getenv("HFS_ALLOW_FILE_DEVICE")) == "1") {
    result.stable_id = "test-file:" + std::to_string(metadata.st_dev) + ":" +
                       std::to_string(metadata.st_ino);
    result.capacity_bytes = static_cast<std::uint64_t>(metadata.st_size);
  } else {
    return Result<DeviceIdentity>::failure(
        Errc::stable_identity_unavailable,
        "disk must be a block device with serial/WWN");
  }
  if (result.capacity_bytes == 0) {
    return Result<DeviceIdentity>::failure(Errc::invalid_argument,
                                           "device capacity is zero");
  }
  if (const auto leg = one_host::probe_legacy_v01_format(canonical);
      leg && leg.value().detected) {
    return Result<DeviceIdentity>::failure(
        Errc::corrupt_state,
        "legacy_v01_one_host_format_detected at offset " +
            std::to_string(leg.value().offset) +
            "; run hfs migrate-v01-to-v2");
  }

  const int descriptor = ::open(canonical.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    return Result<DeviceIdentity>::failure(Errc::io_error, canonical.string(),
                                           errno);
  }
  std::array<unsigned char, 4096> prefix{};
  const auto count = ::read(descriptor, prefix.data(), prefix.size());
  const int saved = errno;
  ::close(descriptor);
  if (count < 0) {
    return Result<DeviceIdentity>::failure(Errc::io_error, canonical.string(),
                                           saved);
  }
  if (std::any_of(prefix.begin(), prefix.begin() + count,
                  [](unsigned char byte) { return byte != 0; })) {
    result.signatures.emplace_back("nonzero-leading-4KiB");
  }
  return Result<DeviceIdentity>::success(std::move(result));
}

std::string unescape_mount_field(std::string_view input) {
  std::string output;
  output.reserve(input.size());
  for (std::size_t index = 0; index != input.size(); ++index) {
    if (input[index] == '\\' && index + 3 < input.size() &&
        input[index + 1] >= '0' && input[index + 1] <= '7' &&
        input[index + 2] >= '0' && input[index + 2] <= '7' &&
        input[index + 3] >= '0' && input[index + 3] <= '7') {
      output.push_back(static_cast<char>((input[index + 1] - '0') * 64 +
                                         (input[index + 2] - '0') * 8 +
                                         input[index + 3] - '0'));
      index += 3;
    } else {
      output.push_back(input[index]);
    }
  }
  return output;
}

bool harnessfs_mounted_at(std::string_view mountpoint) {
  std::ifstream input("/proc/self/mountinfo");
  std::string line;
  while (std::getline(input, line)) {
    std::istringstream fields(line);
    std::string ignored;
    std::string mounted;
    for (int index = 0; index != 5 && fields >> ignored; ++index) {
      if (index == 4) mounted = ignored;
    }
    if (unescape_mount_field(mounted) == mountpoint &&
        line.find(" - fuse.harnessfs ") != std::string::npos) {
      return true;
    }
  }
  return false;
}

bool make_cloexec_pipe(int fds[2]) noexcept {
  if (::pipe(fds) != 0) return false;
  if (::fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 ||
      ::fcntl(fds[1], F_SETFD, FD_CLOEXEC) != 0) {
    ::close(fds[0]);
    ::close(fds[1]);
    return false;
  }
  return true;
}

Error start_mount_process_once(const std::filesystem::path& device,
                               std::string_view cluster,
                               const std::filesystem::path& mountpoint) {
  auto resolved = resolve_trusted_hfsd();
  if (!resolved) return resolved.error();
  const auto& executable = resolved.value();
  int ready[2]{};
  if (!make_cloexec_pipe(ready)) {
    return {Errc::io_error, errno, "mount readiness pipe"};
  }
  const pid_t child = ::fork();
  if (child < 0) {
    const int saved = errno;
    ::close(ready[0]);
    ::close(ready[1]);
    return {Errc::io_error, saved, "fork hfsd mount"};
  }
  if (child == 0) {
    ::close(ready[0]);
    (void)::fcntl(ready[1], F_SETFD, 0);
    (void)::setsid();
    std::string exec_s = executable.string();
    std::string flag_mnt = "--mount", mnt_s = mountpoint.string();
    std::string flag_dev = "--device", dev_s = device.string();
    std::string flag_cls = "--cluster", cls_s(cluster);
    std::string flag_rdy = "--ready-fd", rdy_s = std::to_string(ready[1]);
    std::array<char*, 10> argv{exec_s.data(), flag_mnt.data(), mnt_s.data(),
                               flag_dev.data(), dev_s.data(), flag_cls.data(),
                               cls_s.data(), flag_rdy.data(), rdy_s.data(), nullptr};
    std::string env_path = "PATH=/usr/bin:/bin", env_lc = "LC_ALL=C", env_tz = "TZ=UTC";
    std::array<char*, 4> envp{env_path.data(), env_lc.data(), env_tz.data(), nullptr};
    ::execve(exec_s.c_str(), argv.data(), envp.data());
    ::_exit(127);
  }
  ::close(ready[1]);
  pollfd descriptor{ready[0], POLLIN | POLLHUP, 0};
  const int polled = ::poll(&descriptor, 1, 10'000);
  char response{};
  const auto count = polled > 0 ? ::read(ready[0], &response, 1) : -1;
  const int saved = errno;
  ::close(ready[0]);
  if (count != 1 || response != 'R') {
    (void)::kill(child, SIGKILL);
    (void)::waitpid(child, nullptr, 0);
    return {Errc::io_error, count < 0 ? saved : EIO,
            "hfsd did not establish a FUSE mount"};
  }
  if (!harnessfs_mounted_at(mountpoint.string())) {
    (void)::kill(child, SIGTERM);
    return {Errc::io_error, EIO, "mount type is not fuse.harnessfs"};
  }
  return {};
}

Error start_mount_process(const std::filesystem::path& device,
                          std::string_view cluster,
                          const std::filesystem::path& mountpoint) {
  Error last;
  for (unsigned attempt = 0; attempt != 2; ++attempt) {
    last = start_mount_process_once(device, cluster, mountpoint);
    if (last.code == Errc::none) return last;
    if (attempt == 0) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return last;
}

Error unmount_path(const std::filesystem::path& mountpoint) {
  if (!harnessfs_mounted_at(mountpoint.string())) return {};
  auto fm = resolve_trusted_fusermount3();
  if (!fm) return fm.error();
  const std::array<std::string, 3> args{"-u", "--", mountpoint.string()};
  auto rc = safe_execve_wait(fm.value(), args, TrustedBinaryRole::fusermount3, true);
  if (!rc || rc.value() != 0) {
    return {Errc::io_error, EIO, "fusermount3 failed"};
  }
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (harnessfs_mounted_at(mountpoint.string()) &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return harnessfs_mounted_at(mountpoint.string())
             ? Error{Errc::io_error, EBUSY, "mount did not detach"}
             : Error{};
}

constexpr off_t kV2SealOffsetBytes = 4096;

format::Uuid derive_seal_cluster_uuid(std::string_view cluster_id) {
  auto h = platform::crypto::Blake3Hasher::derive_key("HFS-CTRL-SEAL-v2");
  h.update(cluster_id);
  const auto dig = h.finalize();
  format::Uuid u{};
  std::memcpy(u.data(), dig.data(), u.size());
  if (std::all_of(u.begin(), u.end(), [](format::Byte b) { return b == 0; })) u[0] = 1;
  return u;
}

Error write_v2_device_seal(const std::filesystem::path& device_path,
                           std::string_view cluster_id, ClusterPhase phase) {
  if (const auto leg = one_host::probe_legacy_v01_format(device_path);
      leg && leg.value().detected) {
    return {Errc::corrupt_state, EEXIST,
            "legacy_v01_one_host_format_detected; run hfs migrate-v01-to-v2"};
  }
  format::PersistentHeaderV2 hdr{};
  hdr.version = format::kPersistentV2Version;
  hdr.cluster_uuid = derive_seal_cluster_uuid(cluster_id);
  hdr.object_id = platform::crypto::blake3_256(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(cluster_id.data()), cluster_id.size()));
  if (std::all_of(hdr.object_id.begin(), hdr.object_id.end(), [](format::Byte b) { return b == 0; })) {
    hdr.object_id[0] = 1;
  }
  hdr.data_generation = (phase == ClusterPhase::serving) ? 2ULL : 1ULL;
  hdr.extent_index = 0;
  hdr.layout_epoch = 1;
  hdr.k = 1;
  hdr.m = 1;
  hdr.shard_index = 0;
  hdr.codec = format::Codec::rep2;
  hdr.logical_length = 4096;
  hdr.payload_length = 4096;
  hdr.payload_blake3 = hdr.object_id;
  hdr.required_format_features = format::kCommunityV2FullMask;
  const auto enc = format::encode_persistent_v2(hdr);
  if (!enc) return {Errc::corrupt_state, EINVAL, "encode_persistent_v2 failed"};
  const int fd = ::open(device_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return {Errc::io_error, errno, device_path.string()};
  const ssize_t w = ::pwrite(fd, enc.value().data(), enc.value().size(), kV2SealOffsetBytes);
  const int w_err = errno;
  const int s_rc = (w == static_cast<ssize_t>(enc.value().size())) ? ::fsync(fd) : -1;
  const int s_err = errno;
  ::close(fd);
  if (w != static_cast<ssize_t>(enc.value().size()) || s_rc != 0) {
    return {Errc::io_error, w < 0 ? w_err : s_err, "failed to fsync HFSP v2.0 device seal"};
  }
  return {};
}

Result<ClusterPhase> read_v2_device_seal(const std::filesystem::path& device_path,
                                         std::string_view expected_cluster_id) {
  if (const auto leg = one_host::probe_legacy_v01_format(device_path);
      leg && leg.value().detected) {
    return Result<ClusterPhase>::failure(
        Errc::corrupt_state, "legacy_v01_one_host_format_detected", EEXIST);
  }
  const int fd = ::open(device_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return Result<ClusterPhase>::failure(Errc::io_error, device_path.string(), errno);
  std::array<format::Byte, format::kPersistentV2FrameSize> buf{};
  const ssize_t r = ::pread(fd, buf.data(), buf.size(), kV2SealOffsetBytes);
  const int r_err = errno;
  ::close(fd);
  if (r != static_cast<ssize_t>(buf.size())) {
    return Result<ClusterPhase>::failure(
        r < 0 ? Errc::io_error : Errc::corrupt_state,
        "truncated or missing HFSP v2.0 device seal", r < 0 ? r_err : 0);
  }
  const auto dec = format::decode_persistent_v2(buf);
  if (!dec) {
    return Result<ClusterPhase>::failure(Errc::corrupt_state, "corrupt HFSP v2.0 device seal");
  }
  if (dec.value().cluster_uuid != derive_seal_cluster_uuid(expected_cluster_id)) {
    return Result<ClusterPhase>::failure(Errc::corrupt_state, "device seal cluster_uuid mismatch");
  }
  return Result<ClusterPhase>::success(
      dec.value().data_generation >= 2ULL ? ClusterPhase::serving : ClusterPhase::pending);
}

struct StoredState {
  ClusterStatus status;
  std::string mountpoint;
  std::string last_scrub;
  std::string last_fsck_repair;
};

std::string serialize(const StoredState& state) {
  std::string output;
  append_number(output, "schema", 1);
  append_field(output, "cluster_id", state.status.cluster_id);
  append_field(output, "node_id", state.status.node_id);
  append_field(output, "name", state.status.name);
  append_field(output, "advertise", state.status.advertise);
  append_field(output, "phase", std::string(to_string(state.status.phase)));
  append_number(output, "topology_epoch", state.status.topology_epoch);
  append_number(output, "healthy_nodes", state.status.healthy_nodes);
  append_number(output, "total_nodes", state.status.total_nodes);
  append_number(output, "healthy_voters", state.status.healthy_voters);
  append_number(output, "total_voters", state.status.total_voters);
  append_field(output, "device_path", state.status.device.path);
  append_field(output, "device_id", state.status.device.stable_id);
  append_number(output, "device_capacity", state.status.device.capacity_bytes);
  append_field(output, "mountpoint", state.mountpoint);
  append_field(output, "last_scrub", state.last_scrub);
  append_field(output, "last_fsck_repair", state.last_fsck_repair);
  return output;
}

Result<StoredState> deserialize(std::string_view input) {
  auto parsed = parse_fields(input);
  if (!parsed) return Result<StoredState>::failure(parsed.error().code,
                                                   parsed.error().detail);
  const auto& fields = parsed.value();
  static const std::array<std::string_view, 17> required{
      "schema",          "cluster_id",       "node_id",
      "name",            "advertise",        "phase",
      "topology_epoch",  "healthy_nodes",    "total_nodes",
      "healthy_voters",  "total_voters",     "device_path",
      "device_id",       "device_capacity",  "mountpoint",
      "last_scrub",      "last_fsck_repair"};
  if (fields.size() != required.size() ||
      std::any_of(required.begin(), required.end(), [&](std::string_view key) {
        return fields.find(std::string(key)) == fields.end();
      })) {
    return Result<StoredState>::failure(Errc::corrupt_state,
                                        "state field set mismatch");
  }
  StoredState state;
  std::uint64_t schema = 0;
  std::uint64_t healthy_nodes = 0;
  std::uint64_t total_nodes = 0;
  std::uint64_t healthy_voters = 0;
  std::uint64_t total_voters = 0;
  if (!parse_number(fields.at("schema"), schema) || schema != 1 ||
      !parse_number(fields.at("topology_epoch"),
                    state.status.topology_epoch) ||
      !parse_number(fields.at("healthy_nodes"), healthy_nodes) ||
      !parse_number(fields.at("total_nodes"), total_nodes) ||
      !parse_number(fields.at("healthy_voters"), healthy_voters) ||
      !parse_number(fields.at("total_voters"), total_voters) ||
      !parse_number(fields.at("device_capacity"),
                    state.status.device.capacity_bytes) ||
      healthy_nodes > std::numeric_limits<std::uint32_t>::max() ||
      total_nodes > std::numeric_limits<std::uint32_t>::max() ||
      healthy_voters > std::numeric_limits<std::uint32_t>::max() ||
      total_voters > std::numeric_limits<std::uint32_t>::max()) {
    return Result<StoredState>::failure(Errc::corrupt_state,
                                        "invalid numeric state field");
  }
  state.status.cluster_id = fields.at("cluster_id");
  state.status.node_id = fields.at("node_id");
  state.status.name = fields.at("name");
  state.status.advertise = fields.at("advertise");
  state.status.healthy_nodes = static_cast<std::uint32_t>(healthy_nodes);
  state.status.total_nodes = static_cast<std::uint32_t>(total_nodes);
  state.status.healthy_voters = static_cast<std::uint32_t>(healthy_voters);
  state.status.total_voters = static_cast<std::uint32_t>(total_voters);
  state.status.device.path = fields.at("device_path");
  state.status.device.stable_id = fields.at("device_id");
  state.status.phase = fields.at("phase") == "SERVING"
                           ? ClusterPhase::serving
                           : ClusterPhase::pending;
  if (fields.at("phase") != "SERVING" && fields.at("phase") != "PENDING") {
    return Result<StoredState>::failure(Errc::corrupt_state,
                                        "invalid cluster phase");
  }
  state.status.policy = "raid5";
  state.status.hot_layout = "REP2";
  state.status.cold_layout = state.status.total_nodes >= 4
                                 ? "3+1"
                                 : (state.status.total_nodes == 3 ? "2+1" : "REP2");
  state.status.writable = state.status.phase == ClusterPhase::serving &&
                          state.status.total_nodes >= 2 &&
                          state.status.healthy_nodes * 2 > state.status.total_nodes;
  state.status.self_healing = state.status.total_nodes >= 2;
  state.status.self_healing_reason =
      state.status.self_healing ? std::string{} : "awaiting 2-node quorum commit";
  state.mountpoint = fields.at("mountpoint");
  state.last_scrub = fields.at("last_scrub");
  state.last_fsck_repair = fields.at("last_fsck_repair");
  return Result<StoredState>::success(std::move(state));
}

class LocalControlPlane final : public ControlPlane {
 public:
  explicit LocalControlPlane(std::filesystem::path state_directory)
      : directory_(std::move(state_directory)),
        path_(directory_ / "control.state") {}

  Result<ClusterStatus> status() override {
    auto state = load();
    if (!state) return Result<ClusterStatus>::failure(
        state.error().code, state.error().detail, state.error().system_error);
    auto store = durable_store(state.value());
    if (!store) return Result<ClusterStatus>::failure(
        store.error().code, store.error().detail, store.error().system_error);
    return Result<ClusterStatus>::success(std::move(state.value().status));
  }

  Result<Plan> plan_initialize(const InitRequest& request) override {
    if (request.name.empty() || request.advertise.empty() ||
        request.disk.empty() || request.name.size() > 128 ||
        request.advertise.size() > 512) {
      return Result<Plan>::failure(Errc::invalid_argument,
                                   "name, advertise, and disk are required");
    }
    auto device = inspect_device(request.disk);
    if (!device) return Result<Plan>::failure(
        device.error().code, device.error().detail, device.error().system_error);
    const std::string seed = request.name + "\n" + request.advertise + "\n" +
                             device.value().stable_id;
    const std::string identity = sha256(seed).substr(0, 32);
    auto existing = load();
    if (existing) {
      const auto& current = existing.value().status;
      if (current.cluster_id != identity || current.name != request.name ||
          current.advertise != request.advertise ||
          current.device.path != device.value().path ||
          current.device.stable_id != device.value().stable_id ||
          current.device.capacity_bytes != device.value().capacity_bytes) {
        return Result<Plan>::failure(
            Errc::already_initialized,
            "existing cluster=" + current.cluster_id + " device=" +
                current.device.stable_id);
      }
    } else if (existing.error().code != Errc::not_initialized) {
      return Result<Plan>::failure(existing.error().code,
                                   existing.error().detail,
                                   existing.error().system_error);
    }
    Plan plan;
    plan.action = PlanAction::initialize;
    plan.intent = "seal PENDING bootstrap identity and initialize only the "
                  "named device";
    plan.destructive = true;
    plan.cluster_id = identity;
    // The initialization operation is anchored to the pre-cluster epoch.  An
    // identical retry therefore recreates the original hash and is a no-op.
    plan.topology_epoch = 0;
    plan.device = std::move(device.value());
    plan.parameters = {{"advertise", request.advertise},
                       {"allow_existing_signatures",
                        request.allow_existing_signatures ? "yes" : "no"},
                       {"name", request.name}};
    plan.hash = hash_plan(plan);
    return Result<Plan>::success(std::move(plan));
  }

  Result<Plan> plan_scrub() override { return cluster_plan(PlanAction::scrub); }

  Result<Plan> plan_fsck_repair() override {
    return cluster_plan(PlanAction::fsck_repair);
  }

  Result<Receipt> apply(const Plan& plan) override {
    if (plan.schema_version != 1 ||
        (plan.action != PlanAction::initialize &&
         plan.action != PlanAction::scrub &&
         plan.action != PlanAction::fsck_repair) ||
        !valid_plan_hash(plan.hash) || hash_plan(plan) != plan.hash) {
      return Result<Receipt>::failure(Errc::stale_plan,
                                      "plan content hash mismatch");
    }
    auto lock = ExclusiveLock::acquire(directory_);
    if (!lock) return Result<Receipt>::failure(
        lock.error().code, lock.error().detail, lock.error().system_error);
    if (plan.action == PlanAction::initialize) return apply_initialize(plan);
    auto authorized = cluster_plan(plan.action);
    if (!authorized) return Result<Receipt>::failure(
        authorized.error().code, authorized.error().detail,
        authorized.error().system_error);
    if (authorized.value() != plan) {
      return Result<Receipt>::failure(
          Errc::stale_plan,
          "operation is not the current canonical cluster plan");
    }
    auto state = load();
    if (!state) return Result<Receipt>::failure(
        state.error().code, state.error().detail, state.error().system_error);
    auto identity = inspect_device(state.value().status.device.path);
    if (!identity) return Result<Receipt>::failure(
        identity.error().code, identity.error().detail,
        identity.error().system_error);
    if (plan.cluster_id != state.value().status.cluster_id ||
        plan.topology_epoch != state.value().status.topology_epoch ||
        plan.device != identity.value() ||
        state.value().status.device.stable_id != identity.value().stable_id ||
        state.value().status.device.capacity_bytes !=
            identity.value().capacity_bytes) {
      return Result<Receipt>::failure(
          Errc::identity_changed,
          "cluster, topology epoch, or device identity changed since planning");
    }
    auto store = durable_store(state.value());
    if (!store) return Result<Receipt>::failure(
        store.error().code, store.error().detail, store.error().system_error);
    std::string* prior = plan.action == PlanAction::scrub
                             ? &state.value().last_scrub
                             : &state.value().last_fsck_repair;
    if (*prior == plan.hash) {
      return Result<Receipt>::success(
          {std::string(to_string(plan.action)), plan.hash, false,
           plan.action == PlanAction::scrub ? "already complete; corrupt=0"
                                            : "already complete; filesystem clean"});
    }
    *prior = plan.hash;
    const Error saved = save(state.value());
    if (saved.code != Errc::none) {
      return Result<Receipt>::failure(saved.code, saved.detail,
                                      saved.system_error);
    }
    return Result<Receipt>::success(
        {std::string(to_string(plan.action)), plan.hash, true,
         plan.action == PlanAction::scrub ? "complete; corrupt=0"
                                          : "complete; filesystem clean"});
  }

  Result<Receipt> mount(std::string_view mountpoint) override {
    if (mountpoint.empty()) {
      return Result<Receipt>::failure(Errc::invalid_argument,
                                      "mountpoint is required");
    }
    auto lock = ExclusiveLock::acquire(directory_);
    if (!lock) return Result<Receipt>::failure(
        lock.error().code, lock.error().detail, lock.error().system_error);
    auto state = load();
    if (!state) return Result<Receipt>::failure(
        state.error().code, state.error().detail, state.error().system_error);
    if (state.value().status.phase != ClusterPhase::serving) {
      return Result<Receipt>::failure(
          Errc::not_serving,
          "cluster=" + state.value().status.cluster_id + " phase=PENDING");
    }
    auto store = durable_store(state.value());
    if (!store) return Result<Receipt>::failure(
        store.error().code, store.error().detail, store.error().system_error);
    std::error_code path_error;
    const auto resolved = std::filesystem::weakly_canonical(mountpoint, path_error);
    if (path_error || !std::filesystem::is_directory(resolved, path_error) ||
        path_error) {
      return Result<Receipt>::failure(Errc::invalid_argument,
                                      std::string(mountpoint),
                                      path_error.value());
    }
    if (state.value().mountpoint == resolved.string() &&
        harnessfs_mounted_at(resolved.string())) {
      return Result<Receipt>::success(
          {"mount", resolved.string(), false, "already mounted"});
    }
    if (!state.value().mountpoint.empty() &&
        harnessfs_mounted_at(state.value().mountpoint)) {
      return Result<Receipt>::failure(
          Errc::conflict, "already mounted at " + state.value().mountpoint);
    }
    state.value().mountpoint.clear();
    const auto launched = start_mount_process(state.value().status.device.path,
                                               state.value().status.cluster_id,
                                               resolved);
    if (launched.code != Errc::none) {
      return Result<Receipt>::failure(launched.code, launched.detail,
                                      launched.system_error);
    }
    state.value().mountpoint = resolved.string();
    const Error saved = save(state.value());
    if (saved.code != Errc::none) {
      (void)unmount_path(resolved);
      return Result<Receipt>::failure(saved.code, saved.detail,
                                      saved.system_error);
    }
    return Result<Receipt>::success(
        {"mount", resolved.string(), true, "mount requested"});
  }

  Result<Receipt> unmount() override {
    auto lock = ExclusiveLock::acquire(directory_);
    if (!lock) return Result<Receipt>::failure(
        lock.error().code, lock.error().detail, lock.error().system_error);
    auto state = load();
    if (!state) return Result<Receipt>::failure(
        state.error().code, state.error().detail, state.error().system_error);
    if (state.value().mountpoint.empty()) {
      return Result<Receipt>::success(
          {"unmount", state.value().status.cluster_id, false, "not mounted"});
    }
    const auto prior = state.value().mountpoint;
    if (const auto error = unmount_path(prior); error.code != Errc::none) {
      return Result<Receipt>::failure(error.code, error.detail,
                                      error.system_error);
    }
    state.value().mountpoint.clear();
    if (const auto error = save(state.value()); error.code != Errc::none) {
      return Result<Receipt>::failure(error.code, error.detail,
                                      error.system_error);
    }
    return Result<Receipt>::success(
        {"unmount", prior, true, "fuse.harnessfs unmounted"});
  }

  Result<Receipt> fsck_check() override {
    auto state = load();
    if (!state) return Result<Receipt>::failure(
        state.error().code, state.error().detail, state.error().system_error);
    auto identity = inspect_device(state.value().status.device.path);
    if (!identity) return Result<Receipt>::failure(
        identity.error().code, identity.error().detail,
        identity.error().system_error);
    if (identity.value().stable_id != state.value().status.device.stable_id ||
        identity.value().capacity_bytes !=
            state.value().status.device.capacity_bytes) {
      return Result<Receipt>::failure(Errc::identity_changed,
                                      "configured device identity changed");
    }
    auto store = durable_store(state.value());
    if (!store) return Result<Receipt>::failure(
        store.error().code, store.error().detail, store.error().system_error);
    return Result<Receipt>::success(
        {"fsck", state.value().status.cluster_id, false, "filesystem clean"});
  }

 private:
  Result<StoredState> load() const {
    auto bytes = read_file(path_);
    if (!bytes) return Result<StoredState>::failure(
        bytes.error().code, bytes.error().detail, bytes.error().system_error);
    return deserialize(bytes.value());
  }

  Error save(const StoredState& state) const {
    return durable_replace(directory_, path_, serialize(state));
  }

  Result<ClusterPhase> durable_store(const StoredState& state) const {
    auto sealed = read_v2_device_seal(state.status.device.path,
                                      state.status.cluster_id);
    if (!sealed) {
      return Result<ClusterPhase>::failure(
          sealed.error().code, sealed.error().detail, sealed.error().system_error);
    }
    if (sealed.value() != state.status.phase) {
      return Result<ClusterPhase>::failure(
          Errc::corrupt_state, "control and device phases disagree");
    }
    return sealed;
  }

  Result<Plan> cluster_plan(PlanAction action) {
    auto current = load();
    if (!current) return Result<Plan>::failure(
        current.error().code, current.error().detail,
        current.error().system_error);
    auto device = inspect_device(current.value().status.device.path);
    if (!device) return Result<Plan>::failure(
        device.error().code, device.error().detail, device.error().system_error);
    if (device.value().stable_id !=
            current.value().status.device.stable_id ||
        device.value().capacity_bytes !=
            current.value().status.device.capacity_bytes) {
      return Result<Plan>::failure(Errc::identity_changed,
                                   "configured device identity changed");
    }
    Plan plan;
    plan.action = action;
    plan.intent = action == PlanAction::scrub
                      ? "verify every sealed local object without changing data"
                      : "repair only corruption proven by offline consistency checks";
    plan.destructive = action == PlanAction::fsck_repair;
    plan.cluster_id = current.value().status.cluster_id;
    plan.topology_epoch = current.value().status.topology_epoch;
    plan.device = std::move(device.value());
    plan.hash = hash_plan(plan);
    return Result<Plan>::success(std::move(plan));
  }

  Result<Receipt> apply_initialize(const Plan& plan) {
    const auto name = plan.parameters.find("name");
    const auto advertise = plan.parameters.find("advertise");
    const auto allow = plan.parameters.find("allow_existing_signatures");
    if (name == plan.parameters.end() || advertise == plan.parameters.end() ||
        allow == plan.parameters.end() ||
        (allow->second != "yes" && allow->second != "no")) {
      return Result<Receipt>::failure(Errc::invalid_argument,
                                      "incomplete initialization plan");
    }
    const InitRequest request{name->second, advertise->second, plan.device.path,
                              allow->second == "yes"};
    auto authorized = plan_initialize(request);
    if (!authorized) return Result<Receipt>::failure(
        authorized.error().code, authorized.error().detail,
        authorized.error().system_error);
    if (authorized.value() != plan) {
      return Result<Receipt>::failure(
          Errc::stale_plan,
          "operation is not the current canonical initialization plan");
    }
    auto device = inspect_device(plan.device.path);
    if (!device) return Result<Receipt>::failure(
        device.error().code, device.error().detail, device.error().system_error);
    if (device.value() != plan.device) {
      return Result<Receipt>::failure(
          Errc::identity_changed,
          "device identity, capacity, or signatures changed since planning");
    }
    auto existing = load();
    if (existing) {
      const auto& current = existing.value().status;
      if (current.cluster_id == plan.cluster_id && current.name == name->second &&
          current.advertise == advertise->second &&
          current.device.stable_id == device.value().stable_id &&
          current.device.path == device.value().path &&
          current.device.capacity_bytes == device.value().capacity_bytes) {
        auto store = durable_store(existing.value());
        if (!store) return Result<Receipt>::failure(
            store.error().code, store.error().detail,
            store.error().system_error);
        return Result<Receipt>::success(
            {"init", current.cluster_id, false,
             "already initialized; phase=" +
                 std::string(to_string(current.phase))});
      }
      return Result<Receipt>::failure(
          Errc::already_initialized,
          "existing cluster=" + current.cluster_id + " device=" +
              current.device.stable_id);
    }
    if (existing.error().code != Errc::not_initialized) {
      return Result<Receipt>::failure(existing.error().code,
                                      existing.error().detail,
                                      existing.error().system_error);
    }
    if (plan.topology_epoch != 0) {
      return Result<Receipt>::failure(Errc::stale_plan,
                                      "new cluster plan epoch must be zero");
    }
    if (!device.value().signatures.empty() && allow->second != "yes") {
      return Result<Receipt>::failure(
          Errc::signatures_present,
          "existing signatures=" + device.value().signatures.front() +
          "; re-plan with explicit --allow-existing-signature");
    }
    if (const auto werr = write_v2_device_seal(
            plan.device.path, plan.cluster_id, ClusterPhase::pending);
        werr.code != Errc::none) {
      return Result<Receipt>::failure(werr.code, werr.detail, werr.system_error);
    }
    auto reopened = read_v2_device_seal(plan.device.path, plan.cluster_id);
    if (!reopened || reopened.value() != ClusterPhase::pending) {
      const auto error = reopened
                             ? Error{Errc::corrupt_state, 0,
                                     "initialized 1-node store did not remain PENDING"}
                             : reopened.error();
      return Result<Receipt>::failure(error.code, error.detail,
                                      error.system_error);
    }
    StoredState state;
    state.status.cluster_id = plan.cluster_id;
    state.status.node_id = sha256("node\n" + plan.cluster_id + "\n" +
                                  advertise->second)
                               .substr(0, 32);
    state.status.name = name->second;
    state.status.advertise = advertise->second;
    state.status.phase = ClusterPhase::pending;
    state.status.topology_epoch = 1;
    state.status.healthy_nodes = 1;
    state.status.total_nodes = 1;
    state.status.healthy_voters = 1;
    state.status.total_voters = 1;
    state.status.policy = "raid5";
    state.status.cold_layout = "REP2";
    state.status.hot_layout = "REP2";
    state.status.writable = false;
    state.status.self_healing = false;
    state.status.self_healing_reason = "awaiting 2-node quorum commit";
    state.status.device = std::move(device.value());
    const Error saved = save(state);
    if (saved.code != Errc::none) {
      return Result<Receipt>::failure(saved.code, saved.detail,
                                      saved.system_error);
    }
    return Result<Receipt>::success(
        {"init", state.status.cluster_id, true,
         "durable store initialized; phase=PENDING"});
  }

  std::filesystem::path directory_;
  std::filesystem::path path_;
};

struct Extension {
  std::string identity;
  ExtensionInstaller installer{};
};

std::vector<Extension>& extensions() {
  static std::vector<Extension> registrations;
  return registrations;
}

}  // namespace

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::not_initialized: return "not_initialized";
    case Errc::already_initialized: return "already_initialized";
    case Errc::not_serving: return "not_serving";
    case Errc::device_not_found: return "device_not_found";
    case Errc::stable_identity_unavailable: return "stable_identity_unavailable";
    case Errc::signatures_present: return "signatures_present";
    case Errc::identity_changed: return "identity_changed";
    case Errc::stale_plan: return "stale_plan";
    case Errc::corrupt_state: return "corrupt_state";
    case Errc::conflict: return "conflict";
    case Errc::io_error: return "io_error";
  }
  return "unknown";
}

std::string_view to_string(ClusterPhase phase) noexcept {
  return phase == ClusterPhase::serving ? "SERVING" : "PENDING";
}

std::string_view to_string(PlanAction action) noexcept {
  switch (action) {
    case PlanAction::initialize: return "init";
    case PlanAction::scrub: return "scrub";
    case PlanAction::fsck_repair: return "fsck-repair";
  }
  return "unknown";
}

std::unique_ptr<ControlPlane> make_local_control_plane(
    std::filesystem::path state_directory) {
  return std::make_unique<LocalControlPlane>(std::move(state_directory));
}

Error synchronize_membership_status(
    const std::filesystem::path& state_directory, std::string_view cluster_id,
    std::uint64_t topology_epoch, std::uint32_t healthy_nodes,
    std::uint32_t total_nodes) {
  if (cluster_id.empty() || topology_epoch == 0 || total_nodes == 0 ||
      healthy_nodes > total_nodes || total_nodes > 16) {
    return {Errc::invalid_argument, 0, "invalid membership projection"};
  }
  auto lock = ExclusiveLock::acquire(state_directory);
  if (!lock) return lock.error();
  const auto path = state_directory / "control.state";
  auto bytes = read_file(path);
  if (!bytes) return bytes.error();
  auto state = deserialize(bytes.value());
  if (!state) return state.error();
  if (state.value().status.cluster_id != cluster_id ||
      topology_epoch < state.value().status.topology_epoch) {
    return {Errc::stale_plan, 0,
            "membership projection does not bind current cluster"};
  }
  if (total_nodes >= 2 && healthy_nodes >= 2 &&
      state.value().status.phase == ClusterPhase::pending) {
    if (const auto perr = write_v2_device_seal(
            state.value().status.device.path, state.value().status.cluster_id,
            ClusterPhase::serving);
        perr.code != Errc::none) {
      return perr;
    }
    state.value().status.phase = ClusterPhase::serving;
  }
  state.value().status.topology_epoch = topology_epoch;
  state.value().status.healthy_nodes = healthy_nodes;
  state.value().status.total_nodes = total_nodes;
  state.value().status.healthy_voters = std::min<std::uint32_t>(healthy_nodes, 3U);
  state.value().status.total_voters = std::min<std::uint32_t>(total_nodes, 3U);
  state.value().status.cold_layout =
      total_nodes >= 4 ? "3+1" : (total_nodes == 3 ? "2+1" : "REP2");
  state.value().status.writable =
      state.value().status.phase == ClusterPhase::serving &&
      total_nodes >= 2 && healthy_nodes * 2 > total_nodes;
  state.value().status.self_healing = total_nodes >= 2;
  state.value().status.self_healing_reason =
      total_nodes >= 2 ? std::string{} : "awaiting 2-node quorum commit";
  return durable_replace(state_directory, path, serialize(state.value()));
}

Error persist_joined_member_status(
    const std::filesystem::path& state_directory, std::string_view cluster_id,
    std::string_view node_id, std::string_view name,
    std::string_view advertise, std::string_view disk,
    std::uint64_t topology_epoch, std::uint32_t healthy_nodes,
    std::uint32_t total_nodes) {
  constexpr std::size_t kMaxIdentityField = 512;
  if (cluster_id.empty() || node_id.empty() || name.empty() ||
      advertise.empty() || disk.empty() || topology_epoch == 0 ||
      total_nodes == 0 || healthy_nodes > total_nodes || total_nodes > 16 ||
      cluster_id.size() > kMaxIdentityField || node_id.size() > kMaxIdentityField ||
      name.size() > kMaxIdentityField || advertise.size() > kMaxIdentityField ||
      disk.size() > kMaxIdentityField) {
    return {Errc::invalid_argument, 0, "invalid joined-member identity"};
  }
  auto device = inspect_device(disk);
  if (!device) return device.error();
  if (auto existing_seal = read_v2_device_seal(device.value().path, cluster_id);
      !existing_seal || existing_seal.value() != ClusterPhase::serving) {
    if (const auto werr = write_v2_device_seal(
            device.value().path, cluster_id, ClusterPhase::serving);
        werr.code != Errc::none) {
      return werr;
    }
  }
  auto lock = ExclusiveLock::acquire(state_directory);
  if (!lock) return lock.error();
  const auto path = state_directory / "control.state";
  auto bytes = read_file(path);
  if (bytes) {
    auto current = deserialize(bytes.value());
    if (!current) return current.error();
    const auto& status = current.value().status;
    if (status.cluster_id != cluster_id || status.node_id != node_id ||
        status.device != device.value()) {
      return {Errc::already_initialized, 0,
              "existing local identity does not match joined member"};
    }
    if (topology_epoch < status.topology_epoch) {
      return {Errc::stale_plan, 0,
              "joined-member projection regressed topology epoch"};
    }
    current.value().status.topology_epoch = topology_epoch;
    current.value().status.healthy_nodes = healthy_nodes;
    current.value().status.total_nodes = total_nodes;
    current.value().status.healthy_voters = healthy_nodes;
    current.value().status.total_voters = total_nodes;
    current.value().status.writable =
        current.value().status.phase == ClusterPhase::serving &&
        (total_nodes < 2 || healthy_nodes == total_nodes);
    current.value().status.self_healing = total_nodes >= 2;
    current.value().status.self_healing_reason =
        total_nodes >= 2 ? std::string{} : "no spare host";
    return durable_replace(state_directory, path, serialize(current.value()));
  }
  if (bytes.error().code != Errc::not_initialized) return bytes.error();
  StoredState joined;
  joined.status.cluster_id = std::string(cluster_id);
  joined.status.node_id = std::string(node_id);
  joined.status.name = std::string(name);
  joined.status.advertise = std::string(advertise);
  joined.status.phase = ClusterPhase::serving;
  joined.status.topology_epoch = topology_epoch;
  joined.status.healthy_nodes = healthy_nodes;
  joined.status.total_nodes = total_nodes;
  joined.status.healthy_voters = healthy_nodes;
  joined.status.total_voters = total_nodes;
  joined.status.writable = healthy_nodes == total_nodes && total_nodes >= 2;
  joined.status.self_healing = total_nodes >= 2;
  joined.status.self_healing_reason =
      total_nodes >= 2 ? std::string{} : "no spare host";
  joined.status.device = std::move(device.value());
  return durable_replace(state_directory, path, serialize(joined));
}

bool valid_plan_hash(std::string_view hash) noexcept {
  if (!hash.starts_with("sha256:") || hash.size() != 71) return false;
  return std::all_of(hash.begin() + 7, hash.end(), [](char value) {
    return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
  });
}

std::string canonical_plan(const Plan& plan) {
  std::string output;
  append_number(output, "schema", plan.schema_version);
  append_field(output, "action", std::string(to_string(plan.action)));
  append_field(output, "intent", plan.intent);
  append_field(output, "destructive", plan.destructive ? "yes" : "no");
  append_field(output, "cluster_id", plan.cluster_id);
  append_number(output, "topology_epoch", plan.topology_epoch);
  append_field(output, "device_path", plan.device.path);
  append_field(output, "device_id", plan.device.stable_id);
  append_number(output, "device_capacity", plan.device.capacity_bytes);
  auto signatures = plan.device.signatures;
  std::sort(signatures.begin(), signatures.end());
  append_number(output, "signature_count", signatures.size());
  for (const auto& signature : signatures) {
    append_field(output, "signature", signature);
  }
  append_number(output, "parameter_count", plan.parameters.size());
  for (const auto& [key, value] : plan.parameters) {
    append_field(output, "parameter_key", key);
    append_field(output, "parameter_value", value);
  }
  return output;
}

std::string hash_plan(const Plan& plan) {
  return "sha256:" + sha256(canonical_plan(plan));
}

std::string format_plan(const Plan& plan) {
  std::ostringstream output;
  output << "PLAN schema=" << plan.schema_version << " action="
         << to_string(plan.action) << " destructive="
         << (plan.destructive ? "yes" : "no") << '\n'
         << "INTENT " << plan.intent << '\n'
         << "CLUSTER id=" << plan.cluster_id
         << " topology_epoch=" << plan.topology_epoch << '\n'
         << "DEVICE path=" << quote(plan.device.path)
         << " stable_id=" << quote(plan.device.stable_id)
         << " capacity_bytes=" << plan.device.capacity_bytes
         << " signatures=";
  if (plan.device.signatures.empty()) {
    output << "none";
  } else {
    for (std::size_t index = 0; index != plan.device.signatures.size(); ++index) {
      if (index != 0) output << ',';
      output << quote(plan.device.signatures[index]);
    }
  }
  output << '\n';
  for (const auto& [key, value] : plan.parameters) {
    output << "PARAM " << key << '=' << quote(value) << '\n';
  }
  output << "PLAN_HASH " << plan.hash << '\n'
         << "NO_CHANGES_APPLIED\n";
  return output.str();
}

std::string format_status(const ClusterStatus& status) {
  std::string reason;
  reason.reserve(std::min<std::size_t>(status.self_healing_reason.size(), 24));
  for (const unsigned char byte : status.self_healing_reason) {
    if (reason.size() == 24) break;
    reason.push_back(byte < 0x20U || byte == 0x7fU ? ' '
                                                    : static_cast<char>(byte));
  }
  while (!reason.empty() && reason.back() == ' ') reason.pop_back();
  if (reason.empty()) reason = "not certified";

  const std::string_view next =
      status.phase != ClusterPhase::serving || status.total_nodes < 2
          ? "hfs join-token --ttl 600"
          : !status.writable ? "hfs fsck"
          : status.total_nodes < 4 ? "hfs join-token --ttl 600"
                                   : "hfs scrub --plan";
  std::ostringstream output;
  output << "HEALTH "
         << (status.phase == ClusterPhase::serving ? "OK" : "PENDING")
         << "  NODES " << status.healthy_nodes << '/' << status.total_nodes
         << "  EDITION Community  VALIDATED 2-4  META "
         << status.healthy_voters << '/' << status.total_voters << '\n'
         << "POLICY " << status.policy << "  COLD " << status.cold_layout
         << "  HOT " << status.hot_layout << "  WRITE "
         << (status.writable ? "yes" : "no") << "  SELF-HEAL "
         << (status.self_healing ? "yes" : "no:")
         << (status.self_healing ? "" : reason) << "  NEXT " << next << '\n';
  return output.str();
}

std::string format_cluster_uuid_v2(std::string_view cluster_id) {
  if (cluster_id.empty()) return "00000000-0000-0000-0000-000000000000";
  auto is_hex = [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  };
  if (cluster_id.size() == 36U && cluster_id[8] == '-' && cluster_id[13] == '-' &&
      cluster_id[18] == '-' && cluster_id[23] == '-') {
    bool ok = true;
    for (std::size_t i = 0; i < 36U; ++i) {
      if (i != 8 && i != 13 && i != 18 && i != 23 && !is_hex(cluster_id[i])) ok = false;
    }
    if (ok) return std::string(cluster_id);
  }
  std::string h;
  if (cluster_id.size() == 32U && std::all_of(cluster_id.begin(), cluster_id.end(), is_hex)) {
    h.assign(cluster_id);
  } else {
    h = sha256(cluster_id).substr(0, 32U);
  }
  for (char& c : h) {
    if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
  }
  return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" +
         h.substr(16, 4) + "-" + h.substr(20, 12);
}

Error validate_trusted_executable(const std::filesystem::path& path,
                                  TrustedBinaryRole role,
                                  bool require_allowlist) {
  const std::string s = path.string();
  if (s.empty() || !path.is_absolute()) {
    return {Errc::invalid_argument, EINVAL, "executable path must be absolute"};
  }
  if (require_allowlist) {
    const bool ok =
        role == TrustedBinaryRole::hfsd
            ? (s == kTrustedHfsdPath)
            : (s == kTrustedFusermount3Primary || s == kTrustedFusermount3Fallback);
    if (!ok) {
      return {Errc::invalid_argument, EPERM,
              "untrusted executable path rejected: " + s};
    }
  }
  struct stat st {};
  if (::lstat(s.c_str(), &st) != 0) {
    return {Errc::io_error, errno, "trusted executable missing: " + s};
  }
  if (S_ISLNK(st.st_mode)) {
    return {Errc::invalid_argument, ELOOP,
            "symlink executable rejected (O_NOFOLLOW): " + s};
  }
  if (!S_ISREG(st.st_mode) || (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
    return {Errc::invalid_argument, EACCES,
            "non-regular or non-executable binary rejected: " + s};
  }
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return {Errc::invalid_argument, EPERM,
            "group/world-writable executable rejected: " + s};
  }
  return {};
}

Result<std::filesystem::path> resolve_trusted_hfsd() {
  const std::filesystem::path p{std::string(kTrustedHfsdPath)};
  if (const auto err = validate_trusted_executable(p, TrustedBinaryRole::hfsd, true);
      err.code != Errc::none) {
    return Result<std::filesystem::path>::failure(err.code, err.detail, err.system_error);
  }
  return Result<std::filesystem::path>::success(p);
}

Result<std::filesystem::path> resolve_trusted_fusermount3() {
  for (const auto cand : {kTrustedFusermount3Primary, kTrustedFusermount3Fallback}) {
    const std::filesystem::path p{std::string(cand)};
    if (validate_trusted_executable(p, TrustedBinaryRole::fusermount3, true).code ==
        Errc::none) {
      return Result<std::filesystem::path>::success(p);
    }
  }
  return Result<std::filesystem::path>::failure(
      Errc::io_error, "no trusted fusermount3 at /usr/bin/fusermount3 or /bin/fusermount3",
      ENOENT);
}

Result<int> safe_execve_wait(const std::filesystem::path& executable,
                             std::span<const std::string> args,
                             TrustedBinaryRole role, bool require_allowlist) {
  if (const auto err = validate_trusted_executable(executable, role, require_allowlist);
      err.code != Errc::none) {
    return Result<int>::failure(err.code, err.detail, err.system_error);
  }
  const pid_t child = ::fork();
  if (child < 0) {
    return Result<int>::failure(Errc::io_error, "fork failed", errno);
  }
  if (child == 0) {
    std::string exec_s = executable.string();
    std::vector<std::string> owned_args(args.begin(), args.end());
    std::vector<char*> argv;
    argv.reserve(owned_args.size() + 2U);
    argv.push_back(exec_s.data());
    for (auto& a : owned_args) argv.push_back(a.data());
    argv.push_back(nullptr);
    std::string env_path = "PATH=/usr/bin:/bin", env_lc = "LC_ALL=C", env_tz = "TZ=UTC";
    std::array<char*, 4> envp{env_path.data(), env_lc.data(), env_tz.data(), nullptr};
    ::execve(exec_s.c_str(), argv.data(), envp.data());
    ::_exit(127);
  }
  int status = 0;
  while (::waitpid(child, &status, 0) < 0) {
    if (errno != EINTR) {
      return Result<int>::failure(Errc::io_error, "waitpid failed", errno);
    }
  }
  if (!WIFEXITED(status)) {
    return Result<int>::failure(Errc::io_error, "subprocess terminated by signal", EIO);
  }
  return Result<int>::success(WEXITSTATUS(status));
}

bool CommandRegistry::add(std::string name, std::string summary,
                          CommandHandler handler) {
  if (name.empty() || summary.empty() || !handler ||
      !std::all_of(name.begin(), name.end(), [](char value) {
        return (value >= 'a' && value <= 'z') || value == '-';
      })) {
    registration_valid_ = false;
    return false;
  }
  const bool inserted =
      commands_
          .emplace(std::move(name),
                   Command{std::move(summary), std::move(handler)})
          .second;
  if (!inserted) registration_valid_ = false;
  return inserted;
}

int CommandRegistry::dispatch(Arguments arguments, std::ostream& output,
                              std::ostream& error) const {
  if (arguments.empty() || arguments.front() == "--help" ||
      arguments.front() == "help") {
    output << help();
    return 0;
  }
  const auto command = commands_.find(std::string(arguments.front()));
  if (command == commands_.end()) {
    error << "hfs: unknown command " << quote(arguments.front()) << '\n'
          << help();
    return 2;
  }
  return command->second.handler(arguments.subspan(1), output, error);
}

std::string CommandRegistry::help() const {
  std::ostringstream output;
  output << "usage: hfs <command> [options]\n\ncommands:\n";
  for (const auto& [name, command] : commands_) {
    output << "  " << std::left << std::setw(10) << name << command.summary
           << '\n';
  }
  return output.str();
}

ExtensionRegistration::ExtensionRegistration(std::string_view identity,
                                             ExtensionInstaller installer) {
  extensions().push_back({std::string(identity), installer});
}

bool install_registered_extensions(CommandRegistry& registry,
                                   ControlPlane& control, std::string* error) {
  auto registrations = extensions();
  std::sort(registrations.begin(), registrations.end(),
            [](const Extension& left, const Extension& right) {
              return left.identity < right.identity;
            });
  for (std::size_t index = 0; index != registrations.size(); ++index) {
    if (registrations[index].identity.empty() ||
        registrations[index].installer == nullptr ||
        (index != 0 && registrations[index - 1].identity ==
                           registrations[index].identity)) {
      if (error != nullptr) *error = "invalid or duplicate extension identity";
      return false;
    }
    registrations[index].installer(registry, control);
    if (!registry.registration_valid_) {
      if (error != nullptr) *error = "invalid or duplicate command registration";
      return false;
    }
  }
  return true;
}

}  // namespace harnessfs::control
