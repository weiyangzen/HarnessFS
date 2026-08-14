#include <harnessfs/one_host/assembly.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <sys/xattr.h>

#if defined(__linux__)
#include <linux/fs.h>
#endif

namespace harnessfs::one_host {
namespace {

using client::core::Bytes;
using client::core::FileModel;
using client::core::Inode;
using client::core::ModelCreate;
using client::core::ModelOpen;
using client::core::ModelRead;
using client::core::ModelWrite;

constexpr std::uint64_t kHeaderBytes = 4096;
constexpr std::uint64_t kFirstSlot = 1024ULL * 1024ULL;
constexpr std::uint64_t kSlotSpan = 128ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kSecondSlot = kFirstSlot + kSlotSpan;
constexpr std::uint64_t kMinimumCapacity = kSecondSlot + kSlotSpan;
constexpr std::uint64_t kMaximumPayload = kSlotSpan - kHeaderBytes;
constexpr std::uint32_t kFormatVersion = 1;
constexpr std::array<std::uint8_t, 16> kHeaderMagic{
    'H', 'F', 'S', '1', 'H', 'O', 'S', 'T',
    'S', 'N', 'A', 'P', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8> kPayloadMagic{
    'H', 'F', 'S', 'N', 'S', '0', '0', '2'};

struct Extent { std::uint64_t begin{}, end{}; };

struct File {
  Inode inode;
  std::uint64_t parent{1};
  std::string name;
  Bytes data;
  std::vector<Extent> extents;
  std::map<std::string, Bytes> xattrs;
  std::vector<std::pair<std::uint64_t, std::string>> aliases;
};

struct State {
  std::string cluster_id;
  Phase phase{Phase::pending};
  std::uint64_t sequence{1};
  std::uint64_t next_inode{2};
  std::map<std::uint64_t, File> files;
};

struct Loaded {
  State state;
  unsigned slot{};
};

std::uint64_t checksum(std::span<const std::uint8_t> bytes) noexcept {
  std::uint64_t value = 1469598103934665603ULL;
  for (const auto byte : bytes) {
    value ^= byte;
    value *= 1099511628211ULL;
  }
  return value;
}

void put_u32(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
  for (unsigned index = 0; index != 4; ++index) {
    bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8U)));
  }
}

void put_u64(std::vector<std::uint8_t>& bytes, std::uint64_t value) {
  for (unsigned index = 0; index != 8; ++index) {
    bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8U)));
  }
}

void set_u32(std::span<std::uint8_t> bytes, std::size_t offset,
             std::uint32_t value) {
  for (unsigned index = 0; index != 4; ++index) {
    bytes[offset + index] =
        static_cast<std::uint8_t>(value >> (index * 8U));
  }
}

void set_u64(std::span<std::uint8_t> bytes, std::size_t offset,
             std::uint64_t value) {
  for (unsigned index = 0; index != 8; ++index) {
    bytes[offset + index] =
        static_cast<std::uint8_t>(value >> (index * 8U));
  }
}

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

  bool u32(std::uint32_t& value) {
    if (remaining() < 4) return false;
    value = 0;
    for (unsigned index = 0; index != 4; ++index) {
      value |= static_cast<std::uint32_t>(bytes_[position_++]) << (index * 8U);
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    if (remaining() < 8) return false;
    value = 0;
    for (unsigned index = 0; index != 8; ++index) {
      value |= static_cast<std::uint64_t>(bytes_[position_++]) << (index * 8U);
    }
    return true;
  }
  bool i64(std::int64_t& value) {
    std::uint64_t bits{}; if (!u64(bits)) return false;
    std::memcpy(&value, &bits, sizeof(value)); return true;
  }
  bool string(std::string& value, std::size_t maximum) {
    std::uint32_t size{};
    if (!u32(size) || size > maximum || size > remaining()) return false;
    value.assign(reinterpret_cast<const char*>(bytes_.data() + position_), size);
    position_ += size;
    return true;
  }
  bool data(Bytes& value, std::uint64_t size) {
    if (size > remaining()) return false;
    const auto* first = reinterpret_cast<const std::byte*>(bytes_.data() + position_);
    value.assign(first, first + static_cast<std::size_t>(size));
    position_ += static_cast<std::size_t>(size);
    return true;
  }
  bool magic(std::span<const std::uint8_t> expected) {
    if (expected.size() > remaining() ||
        !std::equal(expected.begin(), expected.end(), bytes_.begin() +
                                                       static_cast<std::ptrdiff_t>(position_))) {
      return false;
    }
    position_ += expected.size();
    return true;
  }
  [[nodiscard]] std::size_t remaining() const { return bytes_.size() - position_; }

 private:
  std::span<const std::uint8_t> bytes_;
  std::size_t position_{};
};

std::vector<std::uint8_t> encode(const State& state) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(64);
  bytes.insert(bytes.end(), kPayloadMagic.begin(), kPayloadMagic.end());
  put_u64(bytes, state.next_inode);
  put_u64(bytes, state.files.size());
  for (const auto& [number, file] : state.files) {
    put_u64(bytes, number);
    put_u64(bytes, file.inode.generation);
    put_u64(bytes, file.inode.data_generation);
    put_u64(bytes, file.inode.size);
    put_u32(bytes, file.inode.mode);
    put_u32(bytes, file.inode.uid);
    put_u32(bytes, file.inode.gid);
    put_u32(bytes, file.inode.links);
    put_u64(bytes, file.inode.device);
    put_u64(bytes, static_cast<std::uint64_t>(file.inode.atime_ns));
    put_u64(bytes, static_cast<std::uint64_t>(file.inode.mtime_ns));
    put_u64(bytes, static_cast<std::uint64_t>(file.inode.ctime_ns));
    put_u64(bytes, file.parent);
    put_u32(bytes, static_cast<std::uint32_t>(file.name.size()));
    bytes.insert(bytes.end(), file.name.begin(), file.name.end());
    put_u64(bytes, file.data.size());
    if (!file.data.empty()) {
      const auto* first =
          reinterpret_cast<const std::uint8_t*>(file.data.data());
      bytes.insert(bytes.end(), first, first + file.data.size());
    }
    put_u64(bytes, file.extents.size());
    for (const auto& extent : file.extents) {
      put_u64(bytes, extent.begin); put_u64(bytes, extent.end);
    }
    put_u64(bytes, file.xattrs.size());
    for (const auto& [name, value] : file.xattrs) {
      put_u32(bytes, static_cast<std::uint32_t>(name.size()));
      bytes.insert(bytes.end(), name.begin(), name.end());
      put_u64(bytes, value.size());
      const auto* first = reinterpret_cast<const std::uint8_t*>(value.data());
      bytes.insert(bytes.end(), first, first + value.size());
    }
    put_u64(bytes, file.aliases.size());
    for (const auto& [parent, name] : file.aliases) {
      put_u64(bytes, parent); put_u32(bytes, static_cast<std::uint32_t>(name.size()));
      bytes.insert(bytes.end(), name.begin(), name.end());
    }
  }
  return bytes;
}

Result<State> decode(std::span<const std::uint8_t> bytes,
                     std::string cluster_id, Phase phase,
                     std::uint64_t sequence) {
  Reader input(bytes);
  State state;
  state.cluster_id = std::move(cluster_id);
  state.phase = phase;
  state.sequence = sequence;
  std::uint64_t count{};
  if (!input.magic(kPayloadMagic) || !input.u64(state.next_inode) ||
      !input.u64(count) || state.next_inode < 2 || count > 1'000'000) {
    return Result<State>::failure(Errc::corrupt, "invalid namespace header");
  }
  for (std::uint64_t index = 0; index != count; ++index) {
    File file;
    std::uint64_t number{};
    std::uint64_t data_size{};
    if (!input.u64(number) || !input.u64(file.inode.generation) ||
        !input.u64(file.inode.data_generation) || !input.u64(file.inode.size) ||
        !input.u32(file.inode.mode) ||
        !input.u32(file.inode.uid) || !input.u32(file.inode.gid) ||
        !input.u32(file.inode.links) || !input.u64(file.inode.device) ||
        !input.i64(file.inode.atime_ns) || !input.i64(file.inode.mtime_ns) ||
        !input.i64(file.inode.ctime_ns) ||
        !input.u64(file.parent) || !input.string(file.name, 255) || !input.u64(data_size) ||
        data_size > kMaximumPayload || !input.data(file.data, data_size) ||
        number < 2 || number >= state.next_inode || file.name.empty() ||
        file.name.find('/') != std::string::npos ||
        file.inode.generation == 0 || file.inode.data_generation == 0 ||
        (file.inode.links == 0 && file.parent != 0) ||
        (!S_ISREG(file.inode.mode) && !S_ISDIR(file.inode.mode) &&
         !S_ISLNK(file.inode.mode))) {
      return Result<State>::failure(Errc::corrupt, "invalid namespace entry");
    }
    std::uint64_t extent_count{}, xattr_count{};
    if (!input.u64(extent_count) || extent_count > 1'000'000) {
      return Result<State>::failure(Errc::corrupt, "invalid extent inventory");
    }
    for (std::uint64_t extent = 0; extent != extent_count; ++extent) {
      Extent value;
      if (!input.u64(value.begin) || !input.u64(value.end) ||
          value.begin >= value.end || value.end > file.data.size())
        return Result<State>::failure(Errc::corrupt, "invalid extent");
      file.extents.push_back(value);
    }
    if (!input.u64(xattr_count) || xattr_count > 1024)
      return Result<State>::failure(Errc::corrupt, "invalid xattr inventory");
    for (std::uint64_t attribute = 0; attribute != xattr_count; ++attribute) {
      std::string name; Bytes value; std::uint64_t value_size{};
      if (!input.string(name, 255) || !input.u64(value_size) || value_size > 65536 ||
          !input.data(value, value_size) || !file.xattrs.emplace(name, std::move(value)).second)
        return Result<State>::failure(Errc::corrupt, "invalid xattr");
    }
    std::uint64_t alias_count{};
    if (!input.u64(alias_count) || alias_count > 1'000'000)
      return Result<State>::failure(Errc::corrupt, "invalid link inventory");
    for (std::uint64_t alias = 0; alias != alias_count; ++alias) {
      std::uint64_t parent{}; std::string name;
      if (!input.u64(parent) || !input.string(name, 255))
        return Result<State>::failure(Errc::corrupt, "invalid hard link");
      file.aliases.emplace_back(parent, std::move(name));
    }
    if (file.inode.links != (file.parent == 0 ? 0 : file.aliases.size() + 1))
      return Result<State>::failure(Errc::corrupt, "link count mismatch");
    file.inode.number = number;
    if (S_ISLNK(file.inode.mode) && file.inode.size != file.data.size())
      return Result<State>::failure(Errc::corrupt, "symlink size mismatch");
    if (!state.files.emplace(number, std::move(file)).second) {
      return Result<State>::failure(Errc::corrupt, "duplicate inode");
    }
  }
  if (input.remaining() != 0) {
    return Result<State>::failure(Errc::corrupt, "trailing namespace bytes");
  }
  std::set<std::pair<std::uint64_t, std::string>> dentries;
  for (const auto& [number, file] : state.files) {
    (void)number;
    if (file.parent != 0 && !dentries.emplace(file.parent, file.name).second)
      return Result<State>::failure(Errc::corrupt, "duplicate dentry");
    for (const auto& alias : file.aliases)
      if (!dentries.insert(alias).second)
        return Result<State>::failure(Errc::corrupt, "duplicate hard link");
  }
  for (auto it = state.files.begin(); it != state.files.end(); ) {
    if (it->second.parent == 0) it = state.files.erase(it); else ++it;
  }
  return Result<State>::success(std::move(state));
}

Error read_exact(int fd, std::span<std::uint8_t> bytes, std::uint64_t offset) {
  std::size_t done = 0;
  while (done != bytes.size()) {
    const auto count = ::pread(fd, bytes.data() + done, bytes.size() - done,
                               static_cast<off_t>(offset + done));
    if (count == 0) return {Errc::io_error, EIO, "short device read"};
    if (count < 0) {
      if (errno == EINTR) continue;
      return {Errc::io_error, errno, "device read"};
    }
    done += static_cast<std::size_t>(count);
  }
  return {};
}

Error write_exact(int fd, std::span<const std::uint8_t> bytes,
                  std::uint64_t offset) {
  std::size_t done = 0;
  while (done != bytes.size()) {
    const auto count = ::pwrite(fd, bytes.data() + done, bytes.size() - done,
                                static_cast<off_t>(offset + done));
    if (count < 0) {
      if (errno == EINTR) continue;
      return {Errc::io_error, errno, "device write"};
    }
    if (count == 0) return {Errc::io_error, EIO, "short device write"};
    done += static_cast<std::size_t>(count);
  }
  return {};
}

std::uint32_t get_u32(std::span<const std::uint8_t> bytes,
                      std::size_t offset) {
  std::uint32_t value{};
  for (unsigned index = 0; index != 4; ++index) {
    value |= static_cast<std::uint32_t>(bytes[offset + index]) << (index * 8U);
  }
  return value;
}

std::uint64_t get_u64(std::span<const std::uint8_t> bytes,
                      std::size_t offset) {
  std::uint64_t value{};
  for (unsigned index = 0; index != 8; ++index) {
    value |= static_cast<std::uint64_t>(bytes[offset + index]) << (index * 8U);
  }
  return value;
}

Result<std::optional<State>> read_slot(int fd, std::uint64_t offset) {
  std::vector<std::uint8_t> header(kHeaderBytes);
  if (const auto error = read_exact(fd, header, offset); error) {
    return Result<std::optional<State>>::failure(error.code, error.detail,
                                                  error.system_error);
  }
  if (std::all_of(header.begin(), header.end(),
                  [](std::uint8_t byte) { return byte == 0; })) {
    return Result<std::optional<State>>::success(std::nullopt);
  }
  if (!std::equal(kHeaderMagic.begin(), kHeaderMagic.end(), header.begin()) ||
      get_u32(header, 16) != kFormatVersion) {
    return Result<std::optional<State>>::failure(Errc::corrupt,
                                                  "invalid snapshot magic");
  }
  const auto recorded_header_hash = get_u64(header, 56);
  set_u64(header, 56, 0);
  if (recorded_header_hash != checksum(header)) {
    return Result<std::optional<State>>::failure(Errc::corrupt,
                                                  "snapshot header checksum");
  }
  const auto phase_value = get_u32(header, 20);
  const auto sequence = get_u64(header, 24);
  const auto payload_size = get_u64(header, 32);
  const auto payload_hash = get_u64(header, 40);
  const auto cluster_size = get_u32(header, 48);
  if ((phase_value != static_cast<std::uint32_t>(Phase::pending) &&
       phase_value != static_cast<std::uint32_t>(Phase::serving)) ||
      sequence == 0 || payload_size > kMaximumPayload || cluster_size == 0 ||
      cluster_size > 128) {
    return Result<std::optional<State>>::failure(Errc::corrupt,
                                                  "invalid snapshot fields");
  }
  const std::string cluster(reinterpret_cast<const char*>(header.data() + 64),
                            cluster_size);
  if (cluster.find('\0') != std::string::npos) {
    return Result<std::optional<State>>::failure(Errc::corrupt,
                                                  "invalid cluster identity");
  }
  std::vector<std::uint8_t> payload(static_cast<std::size_t>(payload_size));
  if (const auto error = read_exact(fd, payload, offset + kHeaderBytes); error) {
    return Result<std::optional<State>>::failure(error.code, error.detail,
                                                  error.system_error);
  }
  if (checksum(payload) != payload_hash) {
    return Result<std::optional<State>>::failure(Errc::corrupt,
                                                  "snapshot payload checksum");
  }
  auto parsed = decode(payload, cluster, static_cast<Phase>(phase_value), sequence);
  if (!parsed) {
    return Result<std::optional<State>>::failure(parsed.error().code,
                                                  parsed.error().detail,
                                                  parsed.error().system_error);
  }
  return Result<std::optional<State>>::success(std::move(parsed.value()));
}

Result<Loaded> load(int fd) {
  auto first = read_slot(fd, kFirstSlot);
  if (!first) return Result<Loaded>::failure(first.error().code,
                                             first.error().detail,
                                             first.error().system_error);
  auto second = read_slot(fd, kSecondSlot);
  if (!second) return Result<Loaded>::failure(second.error().code,
                                              second.error().detail,
                                              second.error().system_error);
  if (!first.value() && !second.value()) {
    return Result<Loaded>::failure(Errc::not_found, "no HarnessFS store");
  }
  if (first.value() && second.value() &&
      first.value()->sequence == second.value()->sequence) {
    return Result<Loaded>::failure(Errc::corrupt, "duplicate snapshot sequence");
  }
  const bool use_second = second.value() &&
                          (!first.value() || second.value()->sequence >
                                                 first.value()->sequence);
  return Result<Loaded>::success(
      {use_second ? std::move(*second.value()) : std::move(*first.value()),
       use_second ? 1U : 0U});
}

Error sync_device(int fd) {
  struct stat metadata{};
  const char* allow_file = std::getenv("HFS_ALLOW_FILE_DEVICE");
  if (allow_file != nullptr && std::string_view(allow_file) == "1" &&
      ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode)) {
    return {};
  }
  if (::fdatasync(fd) != 0) return {Errc::io_error, errno, "device fdatasync"};
  return {};
}

bool regular_file_fixture(int fd) {
  struct stat metadata{};
  const char* allow_file = std::getenv("HFS_ALLOW_FILE_DEVICE");
  return allow_file != nullptr && std::string_view(allow_file) == "1" &&
         ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode);
}

bool deferred_file_fixture(int fd) {
  const char* defer = std::getenv("HFS_DEFER_FILE_DURABILITY");
  return defer != nullptr && std::string_view(defer) == "1" &&
         regular_file_fixture(fd);
}

Error write_snapshot(int fd, const State& state, unsigned slot) {
  auto payload = encode(state);
  if (payload.size() > kMaximumPayload) {
    return {Errc::resource_limit, EFBIG, "namespace exceeds snapshot slot"};
  }
  const auto offset = slot == 0 ? kFirstSlot : kSecondSlot;
  std::vector<std::uint8_t> header(kHeaderBytes);
  if (auto error = write_exact(fd, header, offset); error) return error;
  if (auto error = sync_device(fd); error) return error;
  // The inactive slot is already an older complete snapshot.  Compare fixed
  // chunks and write only bytes that changed; the cleared header keeps the
  // slot unselectable until every changed chunk and the final header are
  // durable.  This bounds fsync-heavy fsx traffic by the mutation size rather
  // than repeatedly rewriting an otherwise identical multi-megabyte image.
  constexpr std::size_t chunk_size = 64U * 1024U;
  std::vector<std::uint8_t> prior(chunk_size);
  for (std::size_t position = 0; position < payload.size(); position += chunk_size) {
    const auto count = std::min(chunk_size, payload.size() - position);
    std::span<std::uint8_t> old(prior.data(), count);
    if (auto error = read_exact(fd, old, offset + kHeaderBytes + position); error)
      return error;
    const std::span<const std::uint8_t> next(payload.data() + position, count);
    if (!std::equal(next.begin(), next.end(), old.begin()))
      if (auto error = write_exact(fd, next, offset + kHeaderBytes + position); error)
        return error;
  }
  if (auto error = sync_device(fd); error) return error;
  std::copy(kHeaderMagic.begin(), kHeaderMagic.end(), header.begin());
  set_u32(header, 16, kFormatVersion);
  set_u32(header, 20, static_cast<std::uint32_t>(state.phase));
  set_u64(header, 24, state.sequence);
  set_u64(header, 32, payload.size());
  set_u64(header, 40, checksum(payload));
  set_u32(header, 48, static_cast<std::uint32_t>(state.cluster_id.size()));
  std::copy(state.cluster_id.begin(), state.cluster_id.end(), header.begin() + 64);
  set_u64(header, 56, checksum(header));
  if (auto error = write_exact(fd, header, offset); error) return error;
  return sync_device(fd);
}

struct OpenDevice {
  int fd{-1};
  std::uint64_t capacity{};
  OpenDevice() = default;
  ~OpenDevice() {
    if (fd >= 0) {
      (void)::flock(fd, LOCK_UN);
      (void)::close(fd);
    }
  }
  OpenDevice(OpenDevice&& other) noexcept
      : fd(std::exchange(other.fd, -1)), capacity(other.capacity) {}
  OpenDevice& operator=(OpenDevice&& other) noexcept {
    if (this != &other) {
      if (fd >= 0) {
        (void)::flock(fd, LOCK_UN);
        (void)::close(fd);
      }
      fd = std::exchange(other.fd, -1);
      capacity = other.capacity;
    }
    return *this;
  }
  OpenDevice(const OpenDevice&) = delete;
  OpenDevice& operator=(const OpenDevice&) = delete;
};

Result<OpenDevice> open_device(const std::filesystem::path& path, int lock) {
  if (path.empty()) {
    return Result<OpenDevice>::failure(Errc::invalid_argument, "empty device");
  }
  const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return Result<OpenDevice>::failure(errno == ENOENT ? Errc::not_found
                                                       : Errc::io_error,
                                        path.string(), errno);
  }
  struct stat metadata {};
  if (::fstat(fd, &metadata) != 0 ||
      (!S_ISREG(metadata.st_mode) && !S_ISBLK(metadata.st_mode))) {
    const int saved = errno == 0 ? ENOTBLK : errno;
    ::close(fd);
    return Result<OpenDevice>::failure(Errc::invalid_argument, path.string(),
                                        saved);
  }
  std::uint64_t capacity = S_ISREG(metadata.st_mode)
                               ? static_cast<std::uint64_t>(metadata.st_size)
                               : 0;
#if defined(BLKGETSIZE64)
  if (S_ISBLK(metadata.st_mode)) {
    unsigned long long value{};
    if (::ioctl(fd, BLKGETSIZE64, &value) != 0) {
      const int saved = errno;
      ::close(fd);
      return Result<OpenDevice>::failure(Errc::io_error, path.string(), saved);
    }
    capacity = value;
  }
#endif
  if (capacity < kMinimumCapacity) {
    ::close(fd);
    return Result<OpenDevice>::failure(Errc::resource_limit,
                                        "device is smaller than 256 MiB");
  }
  if (lock != 0 && ::flock(fd, lock) != 0) {
    const int saved = errno;
    ::close(fd);
    return Result<OpenDevice>::failure(
        saved == EWOULDBLOCK ? Errc::busy : Errc::io_error, path.string(), saved);
  }
  OpenDevice result;
  result.fd = fd;
  result.capacity = capacity;
  return Result<OpenDevice>::success(std::move(result));
}

int model_error(const Error& error) {
  if (error.system_error != 0) return error.system_error;
  switch (error.code) {
    case Errc::invalid_argument: return EINVAL;
    case Errc::not_found: return ENOENT;
    case Errc::already_initialized: return EEXIST;
    case Errc::not_serving: return EROFS;
    case Errc::busy: return EBUSY;
    case Errc::corrupt: return EIO;
    case Errc::resource_limit: return EFBIG;
    case Errc::io_error: return EIO;
    case Errc::none: return 0;
  }
  return EIO;
}

bool wants_write(int flags) {
  return (flags & O_ACCMODE) == O_WRONLY || (flags & O_ACCMODE) == O_RDWR;
}

bool wants_read(int flags) {
  return (flags & O_ACCMODE) == O_RDONLY || (flags & O_ACCMODE) == O_RDWR;
}

std::int64_t now_ns() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

void add_extent(std::vector<Extent>& values, std::uint64_t begin,
                std::uint64_t end) {
  if (begin >= end) return;
  values.push_back({begin, end});
  std::sort(values.begin(), values.end(), [](auto a, auto b) { return a.begin < b.begin; });
  std::vector<Extent> merged;
  for (const auto value : values) {
    if (merged.empty() || value.begin > merged.back().end) merged.push_back(value);
    else merged.back().end = std::max(merged.back().end, value.end);
  }
  values = std::move(merged);
}

void remove_extent(std::vector<Extent>& values, std::uint64_t begin,
                   std::uint64_t end) {
  std::vector<Extent> remaining;
  for (const auto value : values) {
    if (value.end <= begin || value.begin >= end) remaining.push_back(value);
    else {
      if (value.begin < begin) remaining.push_back({value.begin, begin});
      if (value.end > end) remaining.push_back({end, value.end});
    }
  }
  values = std::move(remaining);
}

std::uint64_t allocated_blocks(const std::vector<Extent>& values) {
  std::uint64_t bytes{}; for (const auto value : values) bytes += value.end - value.begin;
  return (bytes + 511U) / 512U;
}

class DurableModel final : public FileModel {
 public:
  DurableModel(int fd, State state, unsigned slot)
      : fd_(fd), state_(std::move(state)), slot_(slot),
        defer_snapshots_(deferred_file_fixture(fd)) {}
  ~DurableModel() override {
    if (fd_ >= 0) {
      if (state_dirty_) (void)checkpoint();
      (void)::flock(fd_, LOCK_UN);
      (void)::close(fd_);
    }
  }

  client::core::Result<Inode> lookup(std::uint64_t parent,
                                     std::string_view name) override {
    std::lock_guard lock(mutex_);
    if (!valid_name(name)) return failure<Inode>(EINVAL);
    if (parent != 1) {
      auto directory = state_.files.find(parent);
      if (directory == state_.files.end()) return failure<Inode>(ENOENT);
      if (!S_ISDIR(directory->second.inode.mode)) return failure<Inode>(ENOTDIR);
    }
    auto found = by_name(parent, name);
    return found == state_.files.end()
               ? failure<Inode>(ENOENT)
               : client::core::Result<Inode>::success(found->second.inode);
  }

  client::core::Result<Inode> getattr(std::uint64_t inode) override {
    std::lock_guard lock(mutex_);
    if (inode == 1) return client::core::Result<Inode>::success(root());
    const auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Inode>(ENOENT);
    auto result = attributes(found->second);
    for (const auto& [token, opened] : handles_) {
      (void)token;
      if (opened.inode == inode && opened.dirty) {
        result.size = opened.attributes.size;
        result.blocks = allocated_blocks(opened.extents);
        break;
      }
    }
    return client::core::Result<Inode>::success(result);
  }

  client::core::Result<ModelOpen> open(std::uint64_t inode,
                                       std::uint64_t generation,
                                       int flags) override {
    std::lock_guard lock(mutex_);
    auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<ModelOpen>(ENOENT);
    if (found->second.inode.generation != generation) {
      return failure<ModelOpen>(ESTALE);
    }
    if (!S_ISREG(found->second.inode.mode)) return failure<ModelOpen>(EISDIR);
    if (next_token_ == 0) return failure<ModelOpen>(EOVERFLOW);
    const auto token = next_token_++;
    Opened opened{inode, flags, found->second.inode, {},
                  found->second.extents, false, false};
    bool shared = false;
    for (const auto& [other_token, other] : handles_) {
      (void)other_token;
      if (other.inode == inode) {
        shared = true;
        opened.attributes = other.attributes;
        opened.view = other.view;
        opened.extents = other.extents;
        opened.dirty = wants_write(flags) && other.dirty;
        break;
      }
    }
    if (!shared) {
      if (defer_snapshots_ && wants_write(flags) && (flags & O_APPEND) == 0) {
        opened.view = std::move(found->second.data);
        opened.borrowed = true;
      } else {
        opened.view = found->second.data;
      }
    }
    if ((flags & O_TRUNC) != 0) {
      opened.view.clear();
      opened.extents.clear(); opened.attributes.size = 0;
      opened.dirty = true;
      auto published = publish(opened);
      if (!published) return failure<ModelOpen>(published.error().number);
    }
    handles_.emplace(token, std::move(opened));
    return client::core::Result<ModelOpen>::success(
        {token, handles_.at(token).attributes});
  }

  client::core::Result<ModelRead> read(std::uint64_t token,
                                       std::uint64_t offset,
                                       std::size_t size) override {
    std::lock_guard lock(mutex_);
    auto found = handles_.find(token);
    if (found == handles_.end()) return failure<ModelRead>(EBADF);
    if (!wants_read(found->second.flags)) return failure<ModelRead>(EBADF);
    if (offset >= found->second.attributes.size) {
      return client::core::Result<ModelRead>::success(
          {{}, found->second.attributes});
    }
    const auto begin = static_cast<std::size_t>(offset);
    const auto count = std::min<std::size_t>(size,
        static_cast<std::size_t>(found->second.attributes.size - offset));
    return client::core::Result<ModelRead>::success(
        {Bytes(found->second.view.begin() + static_cast<std::ptrdiff_t>(begin),
               found->second.view.begin() +
                   static_cast<std::ptrdiff_t>(begin + count)),
         found->second.attributes});
  }

  client::core::Result<ModelWrite> write(
      std::uint64_t token, std::uint64_t offset, std::span<const std::byte> data,
      bool append, bool synchronous) override {
    std::lock_guard lock(mutex_);
    auto found = handles_.find(token);
    if (found == handles_.end() || !wants_write(found->second.flags)) {
      return failure<ModelWrite>(EBADF);
    }
    auto& opened = found->second;
    if (append && !opened.dirty) {
      auto current = state_.files.find(opened.inode);
      if (current == state_.files.end()) return failure<ModelWrite>(ESTALE);
      if (defer_snapshots_) {
        opened.view = std::move(current->second.data);
        opened.borrowed = true;
      } else {
        opened.view = current->second.data;
      }
      opened.extents = current->second.extents;
      opened.attributes = attributes(current->second);
    }
    const auto position = append ? opened.attributes.size : offset;
    if (position > kMaximumPayload || data.size() > kMaximumPayload - position) {
      return failure<ModelWrite>(EFBIG);
    }
    const auto begin = static_cast<std::size_t>(position);
    if (opened.view.size() < begin) opened.view.resize(begin);
    if (opened.view.size() < begin + data.size()) {
      opened.view.resize(begin + data.size());
    }
    std::copy(data.begin(), data.end(), opened.view.begin() +
                                           static_cast<std::ptrdiff_t>(begin));
    add_extent(opened.extents, position, position + data.size());
    opened.dirty = opened.dirty || !data.empty();
    opened.attributes.size = std::max<std::uint64_t>(opened.attributes.size,
                                                     position + data.size());
    for (auto& [other_token, other] : handles_) {
      if (other_token == token || other.inode != opened.inode) continue;
      other.view = opened.view;
      other.extents = opened.extents;
      other.attributes = opened.attributes;
      if (wants_write(other.flags)) other.dirty = other.dirty || opened.dirty;
    }
    bool published = false;
    if ((synchronous || append) && opened.dirty) {
      auto result = publish(opened, synchronous, append && defer_snapshots_);
      if (!result) return failure<ModelWrite>(result.error().number);
      published = true;
    }
    return client::core::Result<ModelWrite>::success(
        {data.size(), opened.attributes, published});
  }

  client::core::Result<Inode> flush(std::uint64_t token, bool) override {
    std::lock_guard lock(mutex_);
    auto found = handles_.find(token);
    if (found == handles_.end()) return failure<Inode>(EBADF);
    return publish(found->second, !defer_snapshots_);
  }

  client::core::Result<Inode> close(std::uint64_t token) override {
    std::lock_guard lock(mutex_);
    auto found = handles_.find(token);
    if (found == handles_.end()) return failure<Inode>(EBADF);
    auto result = publish(found->second, false, true);
    if (!result) return result;
    const auto inode = found->second.inode;
    handles_.erase(found);
    std::erase_if(locks_, [&](const HeldLock& held) { return held.token == token; });
    auto file = state_.files.find(inode);
    if (file != state_.files.end() && file->second.inode.links == 0) {
      auto before = rollback(); state_.files.erase(file);
      if (const auto error = persist(); error) { restore(before); return failure<Inode>(model_error(error)); }
    }
    return result;
  }

  client::core::Result<ModelCreate> create(
      std::uint64_t parent, std::string_view name, std::uint32_t mode,
      int flags, std::uint32_t uid, std::uint32_t gid) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(parent)) return failure<ModelCreate>(ENOTDIR);
    if (!valid_name(name)) return failure<ModelCreate>(EINVAL);
    if (by_name(parent, name) != state_.files.end()) return failure<ModelCreate>(EEXIST);
    if (state_.next_inode == 0 || next_token_ == 0) {
      return failure<ModelCreate>(EOVERFLOW);
    }
    auto before = rollback();
    const auto number = state_.next_inode++;
    File file;
    file.inode = {number, 1, 1, 0,
                  static_cast<std::uint32_t>(S_IFREG | (mode & 07777U)),
                  uid, gid};
    file.parent = parent;
    file.name = std::string(name);
    file.inode.atime_ns = file.inode.mtime_ns = file.inode.ctime_ns = now_ns();
    const auto inserted = state_.files.emplace(number, std::move(file));
    bump_directory(parent);
    if (const auto error = persist(); error) {
      restore(before);
      return failure<ModelCreate>(model_error(error));
    }
    const auto token = next_token_++;
    auto& created = inserted.first->second;
    handles_.emplace(token,
                     Opened{number, flags, created.inode, created.data,
                            created.extents, false});
    return client::core::Result<ModelCreate>::success(
        {token, attributes(created)});
  }

  client::core::Result<Inode> truncate(std::uint64_t inode,
                                       std::uint64_t size,
                                       std::uint64_t token) override {
    std::lock_guard lock(mutex_);
    if (size > kMaximumPayload) return failure<Inode>(EFBIG);
    if (token != 0) {
      auto opened = handles_.find(token);
      if (opened == handles_.end() || opened->second.inode != inode ||
          !wants_write(opened->second.flags)) {
        return failure<Inode>(EBADF);
      }
      opened->second.view.resize(static_cast<std::size_t>(size));
      remove_extent(opened->second.extents, size,
                    std::numeric_limits<std::uint64_t>::max());
      opened->second.attributes.size = size;
      opened->second.dirty = true;
      return publish(opened->second);
    }
    auto file = state_.files.find(inode);
    if (file == state_.files.end()) return failure<Inode>(ENOENT);
    auto before = rollback();
    file->second.data.resize(static_cast<std::size_t>(size));
    remove_extent(file->second.extents, size,
                  std::numeric_limits<std::uint64_t>::max());
    if (file->second.inode.data_generation ==
        std::numeric_limits<std::uint64_t>::max()) {
      restore(before);
      return failure<Inode>(EOVERFLOW);
    }
    ++file->second.inode.data_generation;
    file->second.inode.size = size;
    file->second.inode.mtime_ns = file->second.inode.ctime_ns = now_ns();
    if (const auto error = persist(); error) {
      restore(before);
      return failure<Inode>(model_error(error));
    }
    for (auto& [other_token, opened] : handles_) {
      (void)other_token;
      if (opened.inode != inode) continue;
      opened.view = file->second.data;
      opened.extents = file->second.extents;
      opened.attributes = attributes(file->second);
      opened.dirty = false;
    }
    return client::core::Result<Inode>::success(attributes(file->second));
  }

  client::core::Result<Inode> rename(
      std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
      std::string_view new_name, unsigned flags) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(parent) || !is_directory(new_parent)) return failure<Inode>(ENOTDIR);
    if (!valid_name(name) || !valid_name(new_name)) return failure<Inode>(EINVAL);
    if ((flags & ~3U) != 0 || flags == 3U) return failure<Inode>(EOPNOTSUPP);
    auto source = by_name(parent, name);
    if (source == state_.files.end()) return failure<Inode>(ENOENT);
    auto target = by_name(new_parent, new_name);
    if ((flags & 1U) != 0 && target != state_.files.end()) {
      return failure<Inode>(EEXIST);
    }
    if ((flags & 2U) != 0 && target == state_.files.end()) return failure<Inode>(ENOENT);
    if ((flags & 2U) == 0 && target != state_.files.end() && target != source &&
        S_ISDIR(target->second.inode.mode) && !directory_empty(target->first))
      return failure<Inode>(ENOTEMPTY);
    auto before = rollback();
    const auto source_number = source->first;
    if ((flags & 2U) != 0 && target != source) {
      const auto target_number = target->first;
      erase_dentry(state_.files.at(source_number), parent, name);
      erase_dentry(state_.files.at(target_number), new_parent, new_name);
      add_dentry(state_.files.at(source_number), new_parent, new_name);
      add_dentry(state_.files.at(target_number), parent, name);
    } else if (target != source) {
      if (target != state_.files.end()) {
        const auto target_number = target->first;
        erase_dentry(state_.files.at(target_number), new_parent, new_name);
        // An overwritten inode can still be referenced by an open file or
        // directory descriptor.  Keep its link-zero record until close (or
        // restart recovery) so fstat remains valid after rename.
      }
      erase_dentry(state_.files.at(source_number), parent, name);
      add_dentry(state_.files.at(source_number), new_parent, new_name);
    }
    bump_directory(parent); if (new_parent != parent) bump_directory(new_parent);
    if (const auto error = persist(); error) {
      restore(before);
      return failure<Inode>(model_error(error));
    }
    return client::core::Result<Inode>::success(root());
  }

  client::core::Result<Inode> unlink(std::uint64_t parent,
                                     std::string_view name) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(parent)) return failure<Inode>(ENOTDIR);
    auto found = by_name(parent, name);
    if (found == state_.files.end()) return failure<Inode>(ENOENT);
    if (S_ISDIR(found->second.inode.mode)) return failure<Inode>(EISDIR);
    auto before = rollback();
    const auto number = found->first;
    erase_dentry(state_.files.at(number), parent, name);
    if (state_.files.at(number).inode.links == 0 && !has_open(number))
      state_.files.erase(number);
    bump_directory(parent);
    if (const auto error = persist(); error) {
      restore(before);
      return failure<Inode>(model_error(error));
    }
    return client::core::Result<Inode>::success(root());
  }

  client::core::Result<Inode> make_node(std::uint64_t parent,
      std::string_view name, std::uint32_t mode, std::uint64_t device,
      std::span<const std::byte> target, std::uint32_t uid,
      std::uint32_t gid) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(parent)) return failure<Inode>(ENOTDIR);
    if (!valid_name(name)) return failure<Inode>(EINVAL);
    if (by_name(parent, name) != state_.files.end()) return failure<Inode>(EEXIST);
    if (!S_ISREG(mode) && !S_ISDIR(mode) && !S_ISLNK(mode)) return failure<Inode>(EPERM);
    if (target.size() > 4096 || state_.next_inode == 0) return failure<Inode>(EOVERFLOW);
    auto before = rollback(); const auto number = state_.next_inode++;
    File file; file.parent = parent; file.name = std::string(name);
    file.inode = {number, 1, 1, target.size(), mode, uid, gid};
    file.inode.device = device; file.data.assign(target.begin(), target.end());
    if (!target.empty()) file.extents.push_back({0, target.size()});
    file.inode.atime_ns = file.inode.mtime_ns = file.inode.ctime_ns = now_ns();
    state_.files.emplace(number, std::move(file)); bump_directory(parent);
    if (const auto error = persist(); error) { restore(before); return failure<Inode>(model_error(error)); }
    return client::core::Result<Inode>::success(attributes(state_.files.at(number)));
  }

  client::core::Result<Inode> link(std::uint64_t inode, std::uint64_t parent,
                                   std::string_view name) override {
    std::lock_guard lock(mutex_);
    auto file = state_.files.find(inode);
    if (file == state_.files.end()) return failure<Inode>(ENOENT);
    if (S_ISDIR(file->second.inode.mode)) return failure<Inode>(EPERM);
    if (!is_directory(parent)) return failure<Inode>(ENOTDIR);
    if (!valid_name(name) || by_name(parent, name) != state_.files.end())
      return failure<Inode>(EEXIST);
    if (file->second.inode.links == std::numeric_limits<std::uint32_t>::max())
      return failure<Inode>(EMLINK);
    auto before = rollback(); add_dentry(file->second, parent, name); bump_directory(parent);
    if (const auto error = persist(); error) { restore(before); return failure<Inode>(model_error(error)); }
    return client::core::Result<Inode>::success(attributes(state_.files.at(inode)));
  }

  client::core::Result<Inode> rmdir(std::uint64_t parent,
                                    std::string_view name) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(parent)) return failure<Inode>(ENOTDIR);
    auto found = by_name(parent, name);
    if (found == state_.files.end()) return failure<Inode>(ENOENT);
    if (!S_ISDIR(found->second.inode.mode)) return failure<Inode>(ENOTDIR);
    if (!directory_empty(found->first)) return failure<Inode>(ENOTEMPTY);
    auto before = rollback(); state_.files.erase(found); bump_directory(parent);
    if (const auto error = persist(); error) { restore(before); return failure<Inode>(model_error(error)); }
    return client::core::Result<Inode>::success(root());
  }

  client::core::Result<client::core::ModelDirectory> directory(
      std::uint64_t inode) override {
    std::lock_guard lock(mutex_);
    if (!is_directory(inode)) return failure<client::core::ModelDirectory>(ENOTDIR);
    const auto parent = inode == 1 ? 1 : state_.files.at(inode).parent;
    client::core::ModelDirectory result{parent,
        inode == 1 ? state_.sequence : state_.files.at(inode).inode.data_generation, {}};
    result.entries.push_back({".", inode == 1 ? root() : attributes(state_.files.at(inode))});
    result.entries.push_back({"..", parent == 1 ? root() : attributes(state_.files.at(parent))});
    for (const auto& [number, file] : state_.files) {
      if (file.parent == inode) result.entries.push_back({file.name, attributes(file)});
      for (const auto& alias : file.aliases)
        if (alias.first == inode) result.entries.push_back({alias.second, attributes(file)});
      (void)number;
    }
    std::sort(result.entries.begin() + 2, result.entries.end(),
              [](const auto& left, const auto& right) { return left.name < right.name; });
    return client::core::Result<client::core::ModelDirectory>::success(std::move(result));
  }

  client::core::Result<Bytes> readlink(std::uint64_t inode) override {
    std::lock_guard lock(mutex_); auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Bytes>(ENOENT);
    if (!S_ISLNK(found->second.inode.mode)) return failure<Bytes>(EINVAL);
    return client::core::Result<Bytes>::success(found->second.data);
  }

  client::core::Result<Inode> setattr(std::uint64_t inode,
      const client::core::ModelSetattr& changes, std::uint64_t token) override {
    std::lock_guard lock(mutex_);
    File* file = inode == 1 ? nullptr : &state_.files[inode];
    if (inode != 1 && file->inode.number == 0) { state_.files.erase(inode); return failure<Inode>(ENOENT); }
    if (inode == 1 && (changes.fields & client::core::ModelSetattr::size)) return failure<Inode>(EISDIR);
    auto before = rollback();
    if (file) {
      if (changes.fields & client::core::ModelSetattr::mode)
        file->inode.mode = (file->inode.mode & S_IFMT) | (changes.values.mode & 07777U);
      if (changes.fields & client::core::ModelSetattr::uid) file->inode.uid = changes.values.uid;
      if (changes.fields & client::core::ModelSetattr::gid) file->inode.gid = changes.values.gid;
      if (changes.fields & client::core::ModelSetattr::atime) file->inode.atime_ns = changes.values.atime_ns;
      if (changes.fields & client::core::ModelSetattr::mtime) file->inode.mtime_ns = changes.values.mtime_ns;
      if (changes.fields & client::core::ModelSetattr::size) {
        if (!S_ISREG(file->inode.mode) || changes.values.size > kMaximumPayload)
          return failure<Inode>(S_ISREG(file->inode.mode) ? EFBIG : EINVAL);
        if (token != 0) {
          auto opened = handles_.find(token);
          if (opened == handles_.end() || opened->second.inode != inode || !wants_write(opened->second.flags))
            return failure<Inode>(EBADF);
          opened->second.view.resize(changes.values.size);
          remove_extent(opened->second.extents, changes.values.size,
                        std::numeric_limits<std::uint64_t>::max());
          opened->second.attributes.size = changes.values.size; opened->second.dirty = true;
          return publish(opened->second);
        }
        file->data.resize(changes.values.size);
        remove_extent(file->extents, changes.values.size,
                      std::numeric_limits<std::uint64_t>::max());
        file->inode.size = changes.values.size; ++file->inode.data_generation;
      }
      file->inode.ctime_ns = now_ns();
    }
    if (const auto error = persist(); error) { restore(before); return failure<Inode>(model_error(error)); }
    return client::core::Result<Inode>::success(file ? attributes(*file) : root());
  }

  client::core::Result<Inode> setxattr(std::uint64_t inode, std::string_view name,
      std::span<const std::byte> value, int flags) override {
    std::lock_guard lock(mutex_); auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Inode>(ENOENT);
    if ((!name.starts_with("user.") && !name.starts_with("system.posix_acl_")) ||
        name.size() > 255) return failure<Inode>(EOPNOTSUPP);
    if (value.size() > 65536) return failure<Inode>(E2BIG);
    const bool exists = found->second.xattrs.contains(std::string(name));
    if ((flags & XATTR_CREATE) && exists) return failure<Inode>(EEXIST);
    if ((flags & XATTR_REPLACE) && !exists) return failure<Inode>(ENODATA);
    const auto prior_ctime = found->second.inode.ctime_ns;
    Bytes prior;
    if (exists) prior = found->second.xattrs.at(std::string(name));
    found->second.xattrs[std::string(name)] = Bytes(value.begin(), value.end());
    found->second.inode.ctime_ns = now_ns();
    if (const auto error = persist(); error) {
      if (exists) found->second.xattrs[std::string(name)] = std::move(prior);
      else found->second.xattrs.erase(std::string(name));
      found->second.inode.ctime_ns = prior_ctime;
      return failure<Inode>(model_error(error));
    }
    return client::core::Result<Inode>::success(attributes(state_.files.at(inode)));
  }
  client::core::Result<Bytes> getxattr(std::uint64_t inode, std::string_view name) override {
    std::lock_guard lock(mutex_); auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Bytes>(ENOENT);
    auto value = found->second.xattrs.find(std::string(name));
    return value == found->second.xattrs.end() ? failure<Bytes>(ENODATA)
        : client::core::Result<Bytes>::success(value->second);
  }
  client::core::Result<Bytes> listxattr(std::uint64_t inode) override {
    std::lock_guard lock(mutex_); auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Bytes>(ENOENT);
    Bytes value; for (const auto& [name, data] : found->second.xattrs) {
      (void)data; const auto* first = reinterpret_cast<const std::byte*>(name.data());
      value.insert(value.end(), first, first + name.size()); value.push_back(std::byte{});
    }
    return client::core::Result<Bytes>::success(std::move(value));
  }
  client::core::Result<Inode> removexattr(std::uint64_t inode,
                                          std::string_view name) override {
    std::lock_guard lock(mutex_); auto found = state_.files.find(inode);
    if (found == state_.files.end()) return failure<Inode>(ENOENT);
    auto attribute = found->second.xattrs.find(std::string(name));
    if (attribute == found->second.xattrs.end()) return failure<Inode>(ENODATA);
    const auto prior_ctime = found->second.inode.ctime_ns;
    Bytes prior = std::move(attribute->second);
    found->second.xattrs.erase(attribute);
    found->second.inode.ctime_ns = now_ns();
    if (const auto error = persist(); error) {
      found->second.xattrs.emplace(std::string(name), std::move(prior));
      found->second.inode.ctime_ns = prior_ctime;
      return failure<Inode>(model_error(error));
    }
    return client::core::Result<Inode>::success(attributes(state_.files.at(inode)));
  }

  client::core::Result<client::core::ModelStatfs> statfs() override {
    std::lock_guard lock(mutex_);
    struct stat metadata{}; if (::fstat(fd_, &metadata) != 0)
      return failure<client::core::ModelStatfs>(errno);
    const auto blocks = static_cast<std::uint64_t>(metadata.st_size) / 4096;
    std::uint64_t used{}; for (const auto& [number, file] : state_.files) {
      (void)number; used += (file.data.size() + 4095U) / 4096U;
    }
    return client::core::Result<client::core::ModelStatfs>::success(
        {blocks, blocks > used ? blocks - used : 0, blocks > used ? blocks - used : 0,
         1'000'000, 1'000'000 - state_.files.size(), 4096, 255});
  }

  client::core::Result<Inode> fallocate(std::uint64_t token, int mode,
      std::uint64_t offset, std::uint64_t length) override {
    std::lock_guard lock(mutex_); auto opened = handles_.find(token);
    if (opened == handles_.end() || !wants_write(opened->second.flags)) return failure<Inode>(EBADF);
    if (offset > kMaximumPayload || length > kMaximumPayload - offset) return failure<Inode>(EFBIG);
    constexpr int keep = 1, punch = 2, zero = 16;
    if (mode != 0 && mode != keep && mode != (keep | punch) && mode != zero && mode != (zero | keep))
      return failure<Inode>(EOPNOTSUPP);
    auto& value = opened->second; const auto end = offset + length;
    if (value.view.size() < end) value.view.resize(end);
    if (mode & (punch | zero)) {
      std::fill(value.view.begin() + static_cast<std::ptrdiff_t>(offset),
                value.view.begin() + static_cast<std::ptrdiff_t>(end), std::byte{});
    }
    if (mode & punch) remove_extent(value.extents, offset, end);
    else add_extent(value.extents, offset, end);
    if (!(mode & keep) && value.attributes.size < end) value.attributes.size = end;
    value.dirty = true; return publish(value);
  }

  client::core::Result<std::uint64_t> seek(std::uint64_t token,
      std::uint64_t offset, int whence) override {
    std::lock_guard lock(mutex_); auto opened = handles_.find(token);
    if (opened == handles_.end()) return failure<std::uint64_t>(EBADF);
    const auto size = opened->second.attributes.size;
    if (offset >= size) return failure<std::uint64_t>(ENXIO);
    if (whence == SEEK_DATA) {
      for (const auto extent : opened->second.extents) {
        if (offset < extent.end) return client::core::Result<std::uint64_t>::success(std::max(offset, extent.begin));
      }
      return failure<std::uint64_t>(ENXIO);
    }
    if (whence == SEEK_HOLE) {
      for (const auto extent : opened->second.extents) {
        if (offset < extent.begin) return client::core::Result<std::uint64_t>::success(offset);
        if (offset < extent.end) return client::core::Result<std::uint64_t>::success(std::min(size, extent.end));
      }
      return client::core::Result<std::uint64_t>::success(offset);
    }
    return failure<std::uint64_t>(EINVAL);
  }

  client::core::Result<client::core::ModelLock> get_lock(
      std::uint64_t token, const client::core::ModelLock& requested) override {
    std::lock_guard lock(mutex_); auto opened = handles_.find(token);
    if (opened == handles_.end()) return failure<client::core::ModelLock>(EBADF);
    for (const auto& held : locks_) {
      if (held.inode == opened->second.inode && held.value.owner != requested.owner &&
          ranges_overlap(held.value, requested) &&
          (held.value.type == F_WRLCK || requested.type == F_WRLCK))
        return client::core::Result<client::core::ModelLock>::success(held.value);
    }
    auto unlocked = requested; unlocked.type = F_UNLCK;
    return client::core::Result<client::core::ModelLock>::success(unlocked);
  }
  client::core::Error set_lock(std::uint64_t token,
      const client::core::ModelLock& requested, bool) override {
    std::lock_guard lock(mutex_); auto opened = handles_.find(token);
    if (opened == handles_.end()) return {EBADF};
    if (requested.type == F_UNLCK) {
      std::erase_if(locks_, [&](const HeldLock& held) {
        return held.inode == opened->second.inode && held.value.owner == requested.owner &&
               ranges_overlap(held.value, requested);
      });
      return {};
    }
    for (const auto& held : locks_)
      if (held.inode == opened->second.inode && held.value.owner != requested.owner &&
          ranges_overlap(held.value, requested) &&
          (held.value.type == F_WRLCK || requested.type == F_WRLCK)) return {EAGAIN};
    locks_.push_back({opened->second.inode, requested, token}); return {};
  }

 private:
  struct Opened {
    std::uint64_t inode{};
    int flags{};
    Inode attributes{};
    Bytes view;
    std::vector<Extent> extents;
    bool dirty{};
    bool borrowed{};
  };
  struct HeldLock {
    std::uint64_t inode{};
    client::core::ModelLock value;
    std::uint64_t token{};
  };
  static bool ranges_overlap(const client::core::ModelLock& left,
                             const client::core::ModelLock& right) {
    const auto left_end = left.length == 0 ? std::numeric_limits<std::uint64_t>::max()
                                           : left.start + left.length;
    const auto right_end = right.length == 0 ? std::numeric_limits<std::uint64_t>::max()
                                              : right.start + right.length;
    return left.start < right_end && right.start < left_end;
  }

  template <class T>
  static client::core::Result<T> failure(int error) {
    return client::core::Result<T>::failure(error);
  }

  std::optional<State> rollback() const {
    if (defer_snapshots_) return std::nullopt;
    return state_;
  }

  void restore(std::optional<State>& before) {
    if (before) state_ = std::move(*before);
  }

  static bool valid_name(std::string_view name) {
    return !name.empty() && name.size() <= 255 &&
           name.find('/') == std::string_view::npos &&
           name.find('\0') == std::string_view::npos && name != "." &&
           name != "..";
  }

  Inode root() const {
    Inode value{1, 1, state_.sequence, 0,
            static_cast<std::uint32_t>(S_IFDIR | 0755),
            static_cast<std::uint32_t>(::geteuid()),
            static_cast<std::uint32_t>(::getegid())};
    value.links = 2;
    for (const auto& [number, file] : state_.files)
      if (file.parent == 1 && S_ISDIR(file.inode.mode)) ++value.links;
    return value;
  }

  std::map<std::uint64_t, File>::iterator by_name(std::uint64_t parent,
                                                  std::string_view name) {
    return std::find_if(state_.files.begin(), state_.files.end(),
                        [&](const auto& entry) {
                          if (entry.second.parent == parent && entry.second.name == name) return true;
                          return std::find(entry.second.aliases.begin(), entry.second.aliases.end(),
                              std::pair{parent, std::string(name)}) != entry.second.aliases.end();
                        });
  }

  bool is_directory(std::uint64_t number) const {
    if (number == 1) return true;
    const auto found = state_.files.find(number);
    return found != state_.files.end() && S_ISDIR(found->second.inode.mode);
  }
  bool directory_empty(std::uint64_t number) const {
    for (const auto& [ino, file] : state_.files) {
      (void)ino;
      if (file.parent == number) return false;
      for (const auto& alias : file.aliases) if (alias.first == number) return false;
    }
    return true;
  }
  bool has_open(std::uint64_t number) const {
    for (const auto& [token, opened] : handles_) {
      (void)token; if (opened.inode == number) return true;
    }
    return false;
  }
  static void erase_dentry(File& file, std::uint64_t parent, std::string_view name) {
    if (file.parent == parent && file.name == name) {
      if (file.aliases.empty()) file.parent = 0;
      else {
        file.parent = file.aliases.back().first;
        file.name = std::move(file.aliases.back().second); file.aliases.pop_back();
      }
    } else {
      const auto found = std::find(file.aliases.begin(), file.aliases.end(),
                                   std::pair{parent, std::string(name)});
      if (found != file.aliases.end()) file.aliases.erase(found);
    }
    if (file.inode.links != 0) --file.inode.links;
    file.inode.ctime_ns = now_ns();
  }
  static void add_dentry(File& file, std::uint64_t parent, std::string_view name) {
    if (file.parent == 0) { file.parent = parent; file.name = std::string(name); }
    else file.aliases.emplace_back(parent, std::string(name));
    ++file.inode.links; file.inode.ctime_ns = now_ns();
  }
  void bump_directory(std::uint64_t number) {
    if (number == 1) return;
    auto found = state_.files.find(number);
    if (found != state_.files.end()) {
      ++found->second.inode.data_generation;
      found->second.inode.mtime_ns = found->second.inode.ctime_ns = now_ns();
    }
  }
  Inode attributes(const File& file) const {
    Inode value = file.inode; value.blocks = allocated_blocks(file.extents);
    if (S_ISDIR(value.mode) && file.parent != 0) {
      value.links = 2;
      for (const auto& [number, child] : state_.files) {
        (void)number;
        if (child.parent == value.number && S_ISDIR(child.inode.mode)) ++value.links;
      }
    }
    return value;
  }

  Error persist() {
    state_dirty_ = true;
    if (defer_snapshots_) return {};
    return checkpoint();
  }

  Error checkpoint() {
    if (!state_dirty_) return {};
    for (const auto& [token, opened] : handles_) {
      (void)token;
      if (!opened.borrowed) continue;
      auto file = state_.files.find(opened.inode);
      if (file != state_.files.end()) file->second.data = opened.view;
    }
    if (state_.sequence == std::numeric_limits<std::uint64_t>::max()) {
      return {Errc::resource_limit, EOVERFLOW, "sequence exhausted"};
    }
    ++state_.sequence;
    const auto next_slot = 1U - slot_;
    if (const auto error = write_snapshot(fd_, state_, next_slot); error) {
      --state_.sequence;
      return error;
    }
    slot_ = next_slot;
    state_dirty_ = false;
    return {};
  }

  client::core::Result<Inode> publish(Opened& opened, bool durable = false,
                                      bool closing = false) {
    auto found = state_.files.find(opened.inode);
    if (found == state_.files.end()) return failure<Inode>(ESTALE);
    if (!opened.dirty) {
      if (opened.borrowed) {
        if (closing) found->second.data = std::move(opened.view);
        else found->second.data = opened.view;
        opened.borrowed = false;
      }
      opened.attributes = attributes(found->second);
      if (durable && state_dirty_) {
        if (const auto error = checkpoint(); error)
          return failure<Inode>(model_error(error));
      }
      return client::core::Result<Inode>::success(opened.attributes);
    }
    if (found->second.inode.data_generation ==
        std::numeric_limits<std::uint64_t>::max()) {
      return failure<Inode>(EOVERFLOW);
    }
    auto before = rollback();
    if (closing) found->second.data = std::move(opened.view);
    else found->second.data = opened.view;
    opened.borrowed = false;
    found->second.extents = opened.extents;
    ++found->second.inode.data_generation;
    found->second.inode.size = opened.attributes.size;
    found->second.inode.mtime_ns = found->second.inode.ctime_ns = now_ns();
    state_dirty_ = true;
    const auto error = durable ? checkpoint() : persist();
    if (error) {
      restore(before);
      return failure<Inode>(model_error(error));
    }
    opened.attributes = attributes(state_.files.at(opened.inode));
    opened.dirty = false;
    for (auto& [token, other] : handles_) {
      (void)token;
      if (other.inode != opened.inode) continue;
      if (&other == &opened) {
        other.attributes = opened.attributes;
        other.dirty = false;
        continue;
      }
      other.view = state_.files.at(opened.inode).data;
      other.extents = state_.files.at(opened.inode).extents;
      other.attributes = opened.attributes;
      other.dirty = false;
    }
    return client::core::Result<Inode>::success(opened.attributes);
  }

  int fd_;
  State state_;
  unsigned slot_{};
  std::mutex mutex_;
  std::map<std::uint64_t, Opened> handles_;
  std::vector<HeldLock> locks_;
  std::uint64_t next_token_{1};
  bool defer_snapshots_{};
  bool state_dirty_{};
};

Result<Loaded> load_expected(int fd, std::string_view cluster_id) {
  auto loaded = load(fd);
  if (!loaded) return loaded;
  if (loaded.value().state.cluster_id != cluster_id) {
    return Result<Loaded>::failure(Errc::already_initialized,
                                   "cluster identity mismatch");
  }
  return loaded;
}

}  // namespace

Result<bool> initialize(const std::filesystem::path& device,
                        std::string_view cluster_id) {
  if (cluster_id.empty() || cluster_id.size() > 128 ||
      cluster_id.find('\0') != std::string_view::npos) {
    return Result<bool>::failure(Errc::invalid_argument,
                                 "invalid cluster identity");
  }
  auto opened = open_device(device, LOCK_EX);
  if (!opened) return Result<bool>::failure(opened.error().code,
                                            opened.error().detail,
                                            opened.error().system_error);
  auto existing = load(opened.value().fd);
  if (existing) {
    if (existing.value().state.cluster_id != cluster_id) {
      return Result<bool>::failure(Errc::already_initialized,
                                   "device belongs to another cluster");
    }
    return Result<bool>::success(false);
  }
  if (existing.error().code != Errc::not_found) {
    return Result<bool>::failure(existing.error().code, existing.error().detail,
                                 existing.error().system_error);
  }
  State state;
  state.cluster_id = std::string(cluster_id);
  if (const auto error = write_snapshot(opened.value().fd, state, 0); error) {
    return Result<bool>::failure(error.code, error.detail, error.system_error);
  }
  auto reopened = load_expected(opened.value().fd, cluster_id);
  if (!reopened || reopened.value().state.phase != Phase::pending ||
      reopened.value().state.sequence != 1) {
    return Result<bool>::failure(Errc::corrupt,
                                 "formatted namespace did not reopen");
  }
  return Result<bool>::success(true);
}

Result<bool> promote_serving(const std::filesystem::path& device,
                             std::string_view cluster_id) {
  auto opened = open_device(device, LOCK_EX);
  if (!opened) return Result<bool>::failure(opened.error().code,
                                            opened.error().detail,
                                            opened.error().system_error);
  auto loaded = load_expected(opened.value().fd, cluster_id);
  if (!loaded) return Result<bool>::failure(loaded.error().code,
                                            loaded.error().detail,
                                            loaded.error().system_error);
  if (loaded.value().state.phase == Phase::serving) {
    return Result<bool>::success(false);
  }
  loaded.value().state.phase = Phase::serving;
  ++loaded.value().state.sequence;
  const auto next = 1U - loaded.value().slot;
  if (const auto error = write_snapshot(opened.value().fd,
                                        loaded.value().state, next);
      error) {
    return Result<bool>::failure(error.code, error.detail, error.system_error);
  }
  auto reopened = load_expected(opened.value().fd, cluster_id);
  if (!reopened || reopened.value().state.phase != Phase::serving) {
    return Result<bool>::failure(Errc::corrupt,
                                 "serving namespace did not reopen");
  }
  return Result<bool>::success(true);
}

Result<StoreInfo> inspect(const std::filesystem::path& device,
                          std::string_view cluster_id) {
  auto opened = open_device(device, 0);
  if (!opened) return Result<StoreInfo>::failure(opened.error().code,
                                                 opened.error().detail,
                                                 opened.error().system_error);
  auto loaded = load_expected(opened.value().fd, cluster_id);
  if (!loaded) return Result<StoreInfo>::failure(loaded.error().code,
                                                 loaded.error().detail,
                                                 loaded.error().system_error);
  const auto& state = loaded.value().state;
  return Result<StoreInfo>::success(
      {state.cluster_id, state.phase, state.sequence, state.sequence,
       state.sequence, state.sequence, state.files.size()});
}

Result<std::shared_ptr<FileModel>> open_model(
    const std::filesystem::path& device, std::string_view cluster_id) {
  auto opened = open_device(device, LOCK_EX | LOCK_NB);
  if (!opened) return Result<std::shared_ptr<FileModel>>::failure(
      opened.error().code, opened.error().detail, opened.error().system_error);
  auto loaded = load_expected(opened.value().fd, cluster_id);
  if (!loaded) return Result<std::shared_ptr<FileModel>>::failure(
      loaded.error().code, loaded.error().detail, loaded.error().system_error);
  if (loaded.value().state.phase != Phase::serving) {
    return Result<std::shared_ptr<FileModel>>::failure(
        Errc::not_serving, "device phase is PENDING");
  }
  const int fd = std::exchange(opened.value().fd, -1);
  std::shared_ptr<FileModel> model = std::make_shared<DurableModel>(
      fd, std::move(loaded.value().state), loaded.value().slot);
  return Result<std::shared_ptr<FileModel>>::success(std::move(model));
}

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::not_found: return "not_found";
    case Errc::already_initialized: return "already_initialized";
    case Errc::not_serving: return "not_serving";
    case Errc::busy: return "busy";
    case Errc::corrupt: return "corrupt";
    case Errc::resource_limit: return "resource_limit";
    case Errc::io_error: return "io_error";
  }
  return "unknown";
}

}  // namespace harnessfs::one_host
