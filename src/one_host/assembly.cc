#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/one_host/importer.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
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

#if defined(__linux__)
#include <linux/fs.h>
#endif

namespace harnessfs::one_host {
namespace {

using Bytes = format::Bytes;

struct V01Inode {
  std::uint64_t number{};
  std::uint64_t generation{};
  std::uint64_t data_generation{};
  std::uint64_t size{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint32_t links{};
  std::uint64_t device{};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};
};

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
  V01Inode inode;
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
  bool used_fallback{false};
};

std::uint64_t blake3_u64(std::span<const std::uint8_t> bytes) noexcept {
  const auto digest = platform::crypto::blake3_256(bytes);
  std::uint64_t value = 0;
  for (unsigned i = 0; i != 8; ++i) {
    value |= static_cast<std::uint64_t>(digest[i]) << (i * 8U);
  }
  return value;
}

bool valid_name(std::string_view name) noexcept {
  return !name.empty() && name.size() <= 255 &&
         name.find('/') == std::string_view::npos &&
         name.find('\0') == std::string_view::npos && name != "." &&
         name != "..";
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
    const auto* first = bytes_.data() + position_;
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

Result<State> decode(std::span<const std::uint8_t> bytes,
                     std::string cluster_id, Phase phase,
                     std::uint64_t sequence) {
  Reader input(bytes);
  State state;
  state.cluster_id = std::move(cluster_id);
  state.phase = phase;
  state.sequence = sequence;
  std::uint64_t count{};
  constexpr std::size_t kMinEntryBytes = 125;
  if (!input.magic(kPayloadMagic) || !input.u64(state.next_inode) ||
      !input.u64(count) || state.next_inode < 2 || count > 1'000'000 ||
      count > input.remaining() / kMinEntryBytes) {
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
        data_size > kMaximumPayload || file.inode.size > kMaximumPayload ||
        !input.data(file.data, data_size) ||
        number < 2 || number >= state.next_inode || !valid_name(file.name) ||
        file.inode.generation == 0 || file.inode.data_generation == 0 ||
        (file.inode.links == 0 && file.parent != 0) ||
        (!S_ISREG(file.inode.mode) && !S_ISDIR(file.inode.mode) &&
         !S_ISLNK(file.inode.mode))) {
      return Result<State>::failure(Errc::corrupt, "invalid namespace entry");
    }
    if ((S_ISREG(file.inode.mode) || S_ISLNK(file.inode.mode)) &&
        file.inode.size != file.data.size()) {
      return Result<State>::failure(Errc::corrupt, "file size mismatch");
    }
    std::uint64_t extent_count{}, xattr_count{};
    if (!input.u64(extent_count) || extent_count > 1'000'000 ||
        extent_count > input.remaining() / 16) {
      return Result<State>::failure(Errc::corrupt, "invalid extent inventory");
    }
    std::uint64_t prev_extent_end = 0;
    for (std::uint64_t extent = 0; extent != extent_count; ++extent) {
      Extent value;
      if (!input.u64(value.begin) || !input.u64(value.end) ||
          value.begin >= value.end || value.begin < prev_extent_end ||
          value.end > file.data.size())
        return Result<State>::failure(Errc::corrupt, "invalid extent");
      prev_extent_end = value.end;
      file.extents.push_back(value);
    }
    if (S_ISDIR(file.inode.mode) &&
        (file.inode.size != 0 || !file.data.empty() || !file.extents.empty())) {
      return Result<State>::failure(Errc::corrupt, "invalid directory payload");
    }
    if (!input.u64(xattr_count) || xattr_count > 1024 ||
        xattr_count > input.remaining() / 12)
      return Result<State>::failure(Errc::corrupt, "invalid xattr inventory");
    for (std::uint64_t attribute = 0; attribute != xattr_count; ++attribute) {
      std::string name; Bytes value; std::uint64_t value_size{};
      if (!input.string(name, 255) || name.empty() ||
          name.find('\0') != std::string::npos || !input.u64(value_size) ||
          value_size > 65536 || !input.data(value, value_size) ||
          !file.xattrs.emplace(name, std::move(value)).second)
        return Result<State>::failure(Errc::corrupt, "invalid xattr");
    }
    std::uint64_t alias_count{};
    if (!input.u64(alias_count) || alias_count > 1'000'000 ||
        alias_count > input.remaining() / 12)
      return Result<State>::failure(Errc::corrupt, "invalid link inventory");
    for (std::uint64_t alias = 0; alias != alias_count; ++alias) {
      std::uint64_t parent{}; std::string name;
      if (!input.u64(parent) || parent == 0 || !input.string(name, 255) ||
          !valid_name(name))
        return Result<State>::failure(Errc::corrupt, "invalid hard link");
      file.aliases.emplace_back(parent, std::move(name));
    }
    if (file.inode.links != (file.parent == 0 ? 0 : file.aliases.size() + 1))
      return Result<State>::failure(Errc::corrupt, "link count mismatch");
    file.inode.number = number;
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
  for (const auto& [number, file] : state.files) {
    auto check_parent = [&](std::uint64_t p) -> bool {
      if (p == 1) return true;
      auto pit = state.files.find(p);
      return pit != state.files.end() && S_ISDIR(pit->second.inode.mode);
    };
    if (!check_parent(file.parent)) {
      return Result<State>::failure(Errc::corrupt, "missing parent directory");
    }
    for (const auto& alias : file.aliases) {
      if (!check_parent(alias.first)) {
        return Result<State>::failure(Errc::corrupt, "missing alias directory");
      }
    }
    std::set<std::uint64_t> seen{number};
    std::uint64_t cur = file.parent;
    while (cur != 1) {
      if (!seen.insert(cur).second) {
        return Result<State>::failure(Errc::corrupt, "directory cycle");
      }
      auto pit = state.files.find(cur);
      if (pit == state.files.end()) {
        return Result<State>::failure(Errc::corrupt, "dangling parent");
      }
      cur = pit->second.parent;
    }
  }
  return Result<State>::success(std::move(state));
}

Error read_exact(int fd, std::span<std::uint8_t> bytes, std::uint64_t offset) {
  std::span<std::byte> dst(reinterpret_cast<std::byte*>(bytes.data()),
                           bytes.size());
  const auto st = platform::wal::pread_all(fd, dst, offset);
  if (!st.ok()) {
    return {Errc::io_error, st.error().sys_errno == 0 ? EIO : st.error().sys_errno,
            st.error().message};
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
  if (recorded_header_hash != blake3_u64(header)) {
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
  if (blake3_u64(payload) != payload_hash) {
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
  if (!first && first.error().code != Errc::corrupt) {
    return Result<Loaded>::failure(first.error().code, first.error().detail,
                                   first.error().system_error);
  }
  auto second = read_slot(fd, kSecondSlot);
  if (!second && second.error().code != Errc::corrupt) {
    return Result<Loaded>::failure(second.error().code, second.error().detail,
                                   second.error().system_error);
  }
  const bool first_ok = first && first.value().has_value();
  const bool second_ok = second && second.value().has_value();
  if (!first_ok && !second_ok) {
    if (!first) {
      return Result<Loaded>::failure(first.error().code, first.error().detail,
                                     first.error().system_error);
    }
    if (!second) {
      return Result<Loaded>::failure(second.error().code, second.error().detail,
                                     second.error().system_error);
    }
    return Result<Loaded>::failure(Errc::not_found, "no HarnessFS store");
  }
  if (first_ok && second_ok &&
      first.value()->sequence == second.value()->sequence) {
    return Result<Loaded>::failure(Errc::corrupt, "duplicate snapshot sequence");
  }
  const bool used_fallback = (first_ok && !second) || (second_ok && !first);
  const bool use_second = second_ok &&
                          (!first_ok || second.value()->sequence >
                                            first.value()->sequence);
  return Result<Loaded>::success(
      {use_second ? std::move(*second.value()) : std::move(*first.value()),
       use_second ? 1U : 0U, used_fallback});
}

struct OpenDevice {
  platform::wal::UniqueFd fd;
  std::uint64_t capacity{};
  OpenDevice() = default;
  ~OpenDevice() {
    if (fd.valid()) {
      (void)::flock(fd.get(), LOCK_UN);
    }
  }
  OpenDevice(OpenDevice&&) noexcept = default;
  OpenDevice& operator=(OpenDevice&& other) noexcept {
    if (this != &other) {
      if (fd.valid()) {
        (void)::flock(fd.get(), LOCK_UN);
      }
      fd = std::move(other.fd);
      capacity = other.capacity;
    }
    return *this;
  }
  OpenDevice(const OpenDevice&) = delete;
  OpenDevice& operator=(const OpenDevice&) = delete;
};

Result<OpenDevice> open_device(const std::filesystem::path& path, int lock,
                               bool allow_small_for_probe = false) {
  if (path.empty()) {
    return Result<OpenDevice>::failure(Errc::invalid_argument, "empty device");
  }
  struct stat lst {};
  if (::lstat(path.c_str(), &lst) != 0) {
    return Result<OpenDevice>::failure(errno == ENOENT ? Errc::not_found : Errc::io_error,
                                       path.string(), errno);
  }
  if (S_ISLNK(lst.st_mode)) {
    return Result<OpenDevice>::failure(Errc::io_error, path.string(), ELOOP);
  }
  if (!S_ISREG(lst.st_mode) && !S_ISBLK(lst.st_mode)) {
    return Result<OpenDevice>::failure(Errc::invalid_argument, path.string(), ENOTBLK);
  }
  platform::wal::UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
  if (!fd.valid()) {
    return Result<OpenDevice>::failure(errno == ENOENT ? Errc::not_found
                                                       : Errc::io_error,
                                        path.string(), errno);
  }
  struct stat metadata {};
  if (::fstat(fd.get(), &metadata) != 0 ||
      (!S_ISREG(metadata.st_mode) && !S_ISBLK(metadata.st_mode))) {
    const int saved = errno == 0 ? ENOTBLK : errno;
    return Result<OpenDevice>::failure(Errc::invalid_argument, path.string(),
                                        saved);
  }
  std::uint64_t capacity = 0;
  if (S_ISREG(metadata.st_mode)) {
    auto sz = platform::wal::regular_file_size(fd.get());
    if (!sz) {
      return Result<OpenDevice>::failure(Errc::io_error, path.string(),
                                          sz.error().sys_errno);
    }
    capacity = sz.value();
  }
#if defined(__linux__) && defined(BLKGETSIZE64)
  if (S_ISBLK(metadata.st_mode)) {
    unsigned long long value{};
    if (::ioctl(fd.get(), BLKGETSIZE64, &value) != 0) {
      return Result<OpenDevice>::failure(Errc::io_error, path.string(), errno);
    }
    capacity = value;
  }
#endif
  if (!allow_small_for_probe && capacity < kMinimumCapacity) {
    return Result<OpenDevice>::failure(Errc::resource_limit,
                                        "device is smaller than 256 MiB");
  }
  if (lock != 0 && ::flock(fd.get(), lock) != 0) {
    const int saved = errno;
    return Result<OpenDevice>::failure(
        saved == EWOULDBLOCK ? Errc::busy : Errc::io_error, path.string(), saved);
  }
  OpenDevice result;
  result.fd = std::move(fd);
  result.capacity = capacity;
  return Result<OpenDevice>::success(std::move(result));
}

Result<Loaded> load_expected(int fd, std::string_view cluster_id) {
  auto loaded = load(fd);
  if (!loaded) return loaded;
  if (!cluster_id.empty() && loaded.value().state.cluster_id != cluster_id) {
    return Result<Loaded>::failure(Errc::already_initialized,
                                   "cluster identity mismatch");
  }
  return loaded;
}

}  // namespace

Result<LegacyProbeResult> probe_legacy_v01_format(const std::filesystem::path& device) {
  auto opened = open_device(device, 0, true);
  if (!opened) return Result<LegacyProbeResult>::failure(opened.error().code, opened.error().detail, opened.error().system_error);
  const int fd = opened.value().fd.get();
  for (const std::uint64_t off : {0ULL, kFirstSlot, kSecondSlot}) {
    std::array<std::byte, kHeaderMagic.size()> buf{};
    auto res = platform::wal::pread_up_to(fd, buf, off);
    if (!res) return Result<LegacyProbeResult>::failure(Errc::io_error, res.error().message, res.error().sys_errno);
    if (res.value() == kHeaderMagic.size() &&
        std::equal(kHeaderMagic.begin(), kHeaderMagic.end(), buf.begin(),
                   [](std::uint8_t a, std::byte b) { return a == std::to_integer<std::uint8_t>(b); })) {
      return Result<LegacyProbeResult>::success({true, off});
    }
  }
  return Result<LegacyProbeResult>::success({false, 0});
}

bool v01_lock_ranges_overlap(std::uint64_t left_start, std::uint64_t left_length,
                             std::uint64_t right_start, std::uint64_t right_length) noexcept {
  const auto last_of = [](std::uint64_t start, std::uint64_t len) noexcept {
    return (len == 0 || len - 1 > std::numeric_limits<std::uint64_t>::max() - start)
               ? std::numeric_limits<std::uint64_t>::max() : start + (len - 1);
  };
  return left_start <= last_of(right_start, right_length) && right_start <= last_of(left_start, left_length);
}

std::uint64_t v01_statfs_free_inodes(std::size_t file_count, std::uint64_t max_files) noexcept {
  const auto used = static_cast<std::uint64_t>(file_count);
  return used < max_files ? max_files - used : 0ULL;
}

std::size_t v01_bounded_read_length(std::uint64_t file_size, std::size_t actual_data_size,
                                    std::uint64_t offset, std::size_t requested) noexcept {
  const std::uint64_t safe_size = std::min<std::uint64_t>(file_size, actual_data_size);
  return offset >= safe_size ? 0 : static_cast<std::size_t>(std::min<std::uint64_t>(requested, safe_size - offset));
}

Result<V01InodeAttrs> v01_validate_and_apply_setattr(V01InodeAttrs& target, const V01SetattrDelta& delta,
                                                     std::uint64_t max_size, bool persist_succeeds) noexcept {
  V01InodeAttrs c = target;
  if ((delta.fields & V01SetattrDelta::kMode) != 0) c.mode = (c.mode & S_IFMT) | (delta.values.mode & 07777U);
  if ((delta.fields & V01SetattrDelta::kUid) != 0) c.uid = delta.values.uid;
  if ((delta.fields & V01SetattrDelta::kGid) != 0) c.gid = delta.values.gid;
  if ((delta.fields & V01SetattrDelta::kAtime) != 0) c.atime_ns = delta.values.atime_ns;
  if ((delta.fields & V01SetattrDelta::kMtime) != 0) c.mtime_ns = delta.values.mtime_ns;
  if ((delta.fields & V01SetattrDelta::kSize) != 0) {
    if (!S_ISREG(c.mode)) return Result<V01InodeAttrs>::failure(Errc::invalid_argument, "size change on non-regular inode", EINVAL);
    if (delta.values.size > max_size) return Result<V01InodeAttrs>::failure(Errc::resource_limit, "size exceeds limit", EFBIG);
    if (c.data_generation == std::numeric_limits<std::uint64_t>::max())
      return Result<V01InodeAttrs>::failure(Errc::resource_limit, "data_generation overflow", EOVERFLOW);
    c.size = delta.values.size;
    ++c.data_generation;
  }
  if (!persist_succeeds) return Result<V01InodeAttrs>::failure(Errc::io_error, "persist failed; rolled back", EIO);
  target = c;
  return Result<V01InodeAttrs>::success(c);
}

Result<bool> initialize(const std::filesystem::path& device,
                        std::string_view cluster_id) {
  if (cluster_id.empty() || cluster_id.size() > 128 ||
      cluster_id.find('\0') != std::string_view::npos) {
    return Result<bool>::failure(Errc::invalid_argument,
                                 "invalid cluster identity");
  }
  auto probe = probe_legacy_v01_format(device);
  if (!probe) {
    return Result<bool>::failure(probe.error().code, probe.error().detail,
                                 probe.error().system_error);
  }
  if (probe.value().detected) {
    return Result<bool>::failure(Errc::already_initialized,
        "legacy_v01_one_host_format_detected at offset " + std::to_string(probe.value().offset), EEXIST);
  }
  return Result<bool>::failure(Errc::not_serving,
      "one_host v0.1 write path retired; migrate via migrate-v01-to-v2", EROFS);
}

Result<bool> promote_serving(const std::filesystem::path& device, std::string_view cluster_id) {
  if (cluster_id.empty() || cluster_id.size() > 128 || cluster_id.find('\0') != std::string_view::npos) {
    return Result<bool>::failure(Errc::invalid_argument, "invalid cluster identity");
  }
  return initialize(device, cluster_id);
}

Result<StoreInfo> inspect(const std::filesystem::path& device, std::string_view cluster_id) {
  auto opened = open_device(device, LOCK_SH);
  if (!opened) return Result<StoreInfo>::failure(opened.error().code, opened.error().detail, opened.error().system_error);
  auto loaded = load_expected(opened.value().fd.get(), cluster_id);
  if (!loaded) return Result<StoreInfo>::failure(loaded.error().code, loaded.error().detail, loaded.error().system_error);
  const auto& s = loaded.value().state;
  return Result<StoreInfo>::success({s.cluster_id, s.phase, s.sequence, s.sequence, s.sequence, s.sequence, s.files.size()});
}

Result<std::shared_ptr<client::core::FileModel>> open_model(const std::filesystem::path& device, std::string_view cluster_id) {
  static_cast<void>(cluster_id);
  auto probe = probe_legacy_v01_format(device);
  if (!probe) return Result<std::shared_ptr<client::core::FileModel>>::failure(probe.error().code, probe.error().detail, probe.error().system_error);
  if (probe.value().detected) {
    return Result<std::shared_ptr<client::core::FileModel>>::failure(Errc::already_initialized,
        "legacy_v01_one_host_format_detected at offset " + std::to_string(probe.value().offset), EEXIST);
  }
  return Result<std::shared_ptr<client::core::FileModel>>::failure(Errc::not_serving,
      "one_host v0.1 write path retired; migrate via migrate-v01-to-v2", EROFS);
}

MigrateResult<V01Snapshot> read_v01_snapshot(const std::filesystem::path& device, std::string_view expected_cluster_id) {
  auto opened = open_device(device, LOCK_SH);
  if (!opened) {
    MigrateErrc code = MigrateErrc::io_error;
    if (opened.error().code == Errc::not_found) code = MigrateErrc::not_found;
    else if (opened.error().code == Errc::invalid_argument) code = MigrateErrc::invalid_argument;
    else if (opened.error().code == Errc::resource_limit) code = MigrateErrc::resource_limit;
    return MigrateResult<V01Snapshot>::failure(code, opened.error().detail, 0, opened.error().system_error);
  }
  auto loaded = load_expected(opened.value().fd.get(), expected_cluster_id);
  if (!loaded) {
    MigrateErrc code = MigrateErrc::corrupt;
    if (loaded.error().code == Errc::not_found) code = MigrateErrc::not_found;
    else if (loaded.error().code == Errc::io_error) code = MigrateErrc::io_error;
    else if (loaded.error().code == Errc::already_initialized) code = MigrateErrc::invalid_argument;
    return MigrateResult<V01Snapshot>::failure(code, loaded.error().detail, 0, loaded.error().system_error);
  }
  auto& st = loaded.value().state;
  V01Snapshot snap{std::move(st.cluster_id), st.phase, st.sequence, st.next_inode,
                   loaded.value().slot, loaded.value().used_fallback, {}};
  snap.entries.reserve(st.files.size());
  for (auto& [num, f] : st.files) {
    V01FileEntry e{num, f.parent, std::move(f.name), f.inode.generation, f.inode.data_generation, f.inode.size,
                   f.inode.mode, f.inode.uid, f.inode.gid, f.inode.links, f.inode.atime_ns, f.inode.mtime_ns,
                   f.inode.ctime_ns, std::move(f.data), {}, std::move(f.aliases)};
    for (auto& [xn, xv] : f.xattrs) e.xattrs.emplace_back(xn, std::move(xv));
    snap.entries.push_back(std::move(e));
  }
  return MigrateResult<V01Snapshot>::success(std::move(snap));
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
