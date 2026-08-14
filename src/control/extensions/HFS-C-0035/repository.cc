#include <harnessfs/backup/export/export.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace harnessfs::backup::exporter {
namespace {

constexpr std::uint64_t kMaximumRepositoryObject = 1024ULL * 1024ULL * 1024ULL;
constexpr std::array<std::uint8_t, 4> kProgressMagic{'H', 'F', 'B', 'P'};
std::atomic<std::uint64_t> temporary_counter{};

bool zero(const Digest256& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

std::string system_detail(std::string_view operation, int error = errno) {
  return std::string(operation) + ": " + std::strerror(error);
}

Result<std::optional<Bytes>> read_file(const std::filesystem::path& path,
                                       std::uint64_t maximum) {
  std::error_code error;
  const auto size = std::filesystem::file_size(path, error);
  if (error) {
    if (error == std::errc::no_such_file_or_directory) {
      return Result<std::optional<Bytes>>::success(std::nullopt);
    }
    return Result<std::optional<Bytes>>::failure(Errc::sink_io, 0,
                                                 error.message());
  }
  if (size > maximum || size > std::numeric_limits<std::size_t>::max()) {
    return Result<std::optional<Bytes>>::failure(Errc::resource_limit);
  }
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    return Result<std::optional<Bytes>>::failure(
        Errc::sink_io, 0, system_detail("open"));
  }
  Bytes bytes(static_cast<std::size_t>(size));
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const ssize_t count = ::read(descriptor, bytes.data() + offset,
                                 bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      const int saved = count < 0 ? errno : EIO;
      ::close(descriptor);
      return Result<std::optional<Bytes>>::failure(
          Errc::sink_io, 0, system_detail("read", saved));
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::close(descriptor) != 0) {
    return Result<std::optional<Bytes>>::failure(
        Errc::sink_io, 0, system_detail("close"));
  }
  return Result<std::optional<Bytes>>::success(std::move(bytes));
}

Result<bool> fsync_directory(const std::filesystem::path& directory) {
  const int descriptor =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (descriptor < 0) {
    return Result<bool>::failure(Errc::sink_io, 0,
                                 system_detail("open directory"));
  }
  const int status = ::fsync(descriptor);
  const int saved = errno;
  ::close(descriptor);
  return status == 0
             ? Result<bool>::success(true)
             : Result<bool>::failure(Errc::sink_io, 0,
                                     system_detail("fsync directory", saved));
}

std::filesystem::path temporary_for(const std::filesystem::path& target) {
  return target.string() + ".tmp-" + std::to_string(::getpid()) + "-" +
         std::to_string(temporary_counter.fetch_add(1));
}

class RepositoryLock {
 public:
  explicit RepositoryLock(const std::filesystem::path& path) {
    descriptor_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (descriptor_ >= 0 && ::flock(descriptor_, LOCK_EX) != 0) {
      error_ = errno;
      ::close(descriptor_);
      descriptor_ = -1;
    } else if (descriptor_ < 0) {
      error_ = errno;
    }
  }
  ~RepositoryLock() {
    if (descriptor_ >= 0) {
      (void)::flock(descriptor_, LOCK_UN);
      (void)::close(descriptor_);
    }
  }
  RepositoryLock(const RepositoryLock&) = delete;
  RepositoryLock& operator=(const RepositoryLock&) = delete;
  [[nodiscard]] bool locked() const noexcept { return descriptor_ >= 0; }
  [[nodiscard]] int error() const noexcept { return error_; }

 private:
  int descriptor_{-1};
  int error_{};
};

Result<std::filesystem::path> write_temporary(
    const std::filesystem::path& target, std::span<const std::uint8_t> bytes) {
  const auto temporary = temporary_for(target);
  const int descriptor = ::open(temporary.c_str(),
                                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) {
    return Result<std::filesystem::path>::failure(
        Errc::sink_io, 0, system_detail("create temporary"));
  }
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const ssize_t count = ::write(descriptor, bytes.data() + offset,
                                  bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      const int saved = count < 0 ? errno : EIO;
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return Result<std::filesystem::path>::failure(
          Errc::sink_io, 0, system_detail("write", saved));
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::fsync(descriptor) != 0) {
    const int saved = errno;
    ::close(descriptor);
    ::unlink(temporary.c_str());
    return Result<std::filesystem::path>::failure(
        Errc::sink_io, 0, system_detail("fsync", saved));
  }
  if (::close(descriptor) != 0) {
    const int saved = errno;
    ::unlink(temporary.c_str());
    return Result<std::filesystem::path>::failure(
        Errc::sink_io, 0, system_detail("close", saved));
  }
  return Result<std::filesystem::path>::success(temporary);
}

Result<bool> atomic_replace(const std::filesystem::path& target,
                            std::span<const std::uint8_t> bytes) {
  auto temporary = write_temporary(target, bytes);
  if (!temporary) return Result<bool>::failure(
      temporary.error().code, 0, temporary.error().detail);
  if (::rename(temporary.value().c_str(), target.c_str()) != 0) {
    const int saved = errno;
    ::unlink(temporary.value().c_str());
    return Result<bool>::failure(Errc::sink_io, 0,
                                 system_detail("rename", saved));
  }
  return fsync_directory(target.parent_path());
}

void append_u64(Bytes& bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}
void append_u32(Bytes& bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}
std::uint64_t read_u64(std::span<const std::uint8_t> bytes,
                       std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(bytes[offset++]) << shift;
  }
  return value;
}
std::uint32_t read_u32(std::span<const std::uint8_t> bytes,
                       std::size_t offset) noexcept {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(bytes[offset++]) << shift;
  }
  return value;
}

bool valid_progress(const ProgressState& state) noexcept {
  if (zero(state.session) ||
      state.completed.size() > inventory::kMaximumInventoryEntries ||
      !std::is_sorted(state.completed.begin(), state.completed.end()) ||
      std::adjacent_find(state.completed.begin(), state.completed.end()) !=
          state.completed.end()) {
    return false;
  }
  for (const auto& object : state.completed) {
    if (object.kind < inventory::ObjectKind::metadata_checkpoint ||
        object.kind > inventory::ObjectKind::content ||
        zero(object.object_id) || object.generation == 0) {
      return false;
    }
  }
  return true;
}

Bytes encode_progress(const ProgressState& state) {
  constexpr std::size_t fixed_bytes = 4 + 2 + 32 + 4 + 32;
  constexpr std::size_t entry_bytes = 1 + 32 + 8 + 8;
  Bytes bytes;
  bytes.reserve(fixed_bytes + state.completed.size() * entry_bytes);
  bytes.insert(bytes.end(), kProgressMagic.begin(), kProgressMagic.end());
  bytes.push_back(1);
  bytes.push_back(0);
  bytes.insert(bytes.end(), state.session.begin(), state.session.end());
  append_u32(bytes, static_cast<std::uint32_t>(state.completed.size()));
  for (const auto& object : state.completed) {
    bytes.push_back(static_cast<std::uint8_t>(object.kind));
    bytes.insert(bytes.end(), object.object_id.begin(), object.object_id.end());
    append_u64(bytes, object.generation);
    append_u64(bytes, object.extent_index);
  }
  const auto checksum = inventory::digest(bytes);
  bytes.insert(bytes.end(), checksum.begin(), checksum.end());
  return bytes;
}

Result<ProgressState> decode_progress(std::span<const std::uint8_t> bytes) {
  constexpr std::size_t header = 4 + 2 + 32 + 4;
  constexpr std::size_t entry_size = 1 + 32 + 8 + 8;
  if (bytes.size() < header + 32 ||
      !std::equal(kProgressMagic.begin(), kProgressMagic.end(), bytes.begin()) ||
      bytes[4] != 1 || bytes[5] != 0) {
    return Result<ProgressState>::failure(Errc::progress_conflict);
  }
  const std::uint32_t count = read_u32(bytes, 38);
  if (count > inventory::kMaximumInventoryEntries ||
      bytes.size() != header + static_cast<std::size_t>(count) * entry_size +
                          32) {
    return Result<ProgressState>::failure(Errc::progress_conflict);
  }
  const auto payload = bytes.first(bytes.size() - 32);
  Digest256 supplied{};
  std::copy_n(bytes.end() - 32, 32, supplied.begin());
  if (inventory::digest(payload) != supplied) {
    return Result<ProgressState>::failure(Errc::progress_conflict);
  }
  ProgressState state;
  std::copy_n(bytes.begin() + 6, 32, state.session.begin());
  std::size_t offset = header;
  state.completed.reserve(count);
  for (std::uint32_t index = 0; index != count; ++index) {
    LogicalObjectId object;
    object.kind = static_cast<inventory::ObjectKind>(bytes[offset++]);
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), 32,
                object.object_id.begin());
    offset += 32;
    object.generation = read_u64(bytes, offset);
    offset += 8;
    object.extent_index = read_u64(bytes, offset);
    offset += 8;
    state.completed.push_back(object);
  }
  if (!valid_progress(state)) {
    return Result<ProgressState>::failure(Errc::progress_conflict);
  }
  return Result<ProgressState>::success(std::move(state));
}

}  // namespace

struct DirectoryObjectSink::Impl {
  std::filesystem::path repository;
  std::filesystem::path objects;
  std::filesystem::path root;
  mutable std::mutex mutex;
};

DirectoryObjectSink::DirectoryObjectSink(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
DirectoryObjectSink::~DirectoryObjectSink() = default;

Result<std::unique_ptr<DirectoryObjectSink>> DirectoryObjectSink::open(
    std::filesystem::path repository, bool create) {
  if (repository.empty()) {
    return Result<std::unique_ptr<DirectoryObjectSink>>::failure(
        Errc::invalid_argument);
  }
  auto impl = std::make_unique<Impl>();
  impl->repository = std::move(repository);
  impl->objects = impl->repository / "objects";
  impl->root = impl->repository / "published-root";
  std::error_code error;
  if (create) {
    std::filesystem::create_directories(impl->objects, error);
  }
  if (error || !std::filesystem::is_directory(impl->objects, error)) {
    return Result<std::unique_ptr<DirectoryObjectSink>>::failure(
        Errc::sink_io, 0, error ? error.message() : "objects is not a directory");
  }
  return Result<std::unique_ptr<DirectoryObjectSink>>::success(
      std::unique_ptr<DirectoryObjectSink>(
          new DirectoryObjectSink(std::move(impl))));
}

Result<std::optional<Bytes>> DirectoryObjectSink::get(
    const Digest256& address) const {
  if (zero(address)) {
    return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  }
  return read_file(impl_->objects / inventory::digest_hex(address),
                   kMaximumRepositoryObject);
}

Result<bool> DirectoryObjectSink::put(
    const Digest256& address, std::span<const std::uint8_t> bytes) {
  if (zero(address) || inventory::digest(bytes) != address) {
    return Result<bool>::failure(Errc::content_mismatch);
  }
  std::lock_guard lock(impl_->mutex);
  const auto target = impl_->objects / inventory::digest_hex(address);
  auto present = read_file(target, kMaximumRepositoryObject);
  if (!present) return Result<bool>::failure(
      present.error().code, 0, present.error().detail);
  if (present.value()) {
    return *present.value() == Bytes(bytes.begin(), bytes.end())
               ? Result<bool>::success(false)
               : Result<bool>::failure(Errc::immutable_conflict);
  }
  auto temporary = write_temporary(target, bytes);
  if (!temporary) return Result<bool>::failure(
      temporary.error().code, 0, temporary.error().detail);
  if (::link(temporary.value().c_str(), target.c_str()) != 0) {
    const int saved = errno;
    ::unlink(temporary.value().c_str());
    if (saved == EEXIST) {
      auto raced = read_file(target, kMaximumRepositoryObject);
      return raced && raced.value() &&
                     *raced.value() == Bytes(bytes.begin(), bytes.end())
                 ? Result<bool>::success(false)
                 : Result<bool>::failure(Errc::immutable_conflict);
    }
    return Result<bool>::failure(Errc::sink_io, 0,
                                 system_detail("link", saved));
  }
  ::unlink(temporary.value().c_str());
  auto synced = fsync_directory(impl_->objects);
  return synced ? Result<bool>::success(true)
                : Result<bool>::failure(synced.error().code, 0,
                                        synced.error().detail);
}

Result<std::vector<Digest256>> DirectoryObjectSink::list() const {
  std::vector<Digest256> result;
  std::error_code error;
  for (std::filesystem::directory_iterator iterator(impl_->objects, error), end;
       !error && iterator != end; iterator.increment(error)) {
    if (!iterator->is_regular_file(error)) {
      return Result<std::vector<Digest256>>::failure(Errc::extra_object);
    }
    auto parsed = inventory::parse_digest(iterator->path().filename().string());
    if (!parsed) {
      return Result<std::vector<Digest256>>::failure(
          Errc::extra_object, 0, iterator->path().filename().string());
    }
    result.push_back(parsed.value());
  }
  if (error) {
    return Result<std::vector<Digest256>>::failure(Errc::sink_io, 0,
                                                   error.message());
  }
  std::sort(result.begin(), result.end());
  if (std::adjacent_find(result.begin(), result.end()) != result.end()) {
    return Result<std::vector<Digest256>>::failure(Errc::extra_object);
  }
  return Result<std::vector<Digest256>>::success(std::move(result));
}

Result<std::optional<Digest256>> DirectoryObjectSink::published_root() const {
  auto bytes = read_file(impl_->root, 65);
  if (!bytes) return Result<std::optional<Digest256>>::failure(
      bytes.error().code, 0, bytes.error().detail);
  if (!bytes.value()) {
    return Result<std::optional<Digest256>>::success(std::nullopt);
  }
  if (bytes.value()->size() != 65 || bytes.value()->back() != '\n') {
    return Result<std::optional<Digest256>>::failure(Errc::corrupt_object);
  }
  const std::string text(bytes.value()->begin(), bytes.value()->end() - 1);
  auto parsed = inventory::parse_digest(text);
  if (!parsed) {
    return Result<std::optional<Digest256>>::failure(Errc::corrupt_object);
  }
  return Result<std::optional<Digest256>>::success(parsed.value());
}

Result<bool> DirectoryObjectSink::publish_root(
    const Digest256& address, const std::optional<Digest256>& parent) {
  std::lock_guard lock(impl_->mutex);
  RepositoryLock repository_lock(impl_->repository / ".publish-lock");
  if (!repository_lock.locked()) {
    return Result<bool>::failure(
        Errc::sink_io, 0,
        system_detail("lock repository", repository_lock.error()));
  }
  auto object = get(address);
  if (!object) {
    return Result<bool>::failure(object.error().code, 0,
                                 object.error().detail);
  }
  if (!object.value()) {
    return Result<bool>::failure(Errc::missing_object);
  }
  if (inventory::digest(*object.value()) != address) {
    return Result<bool>::failure(Errc::corrupt_object);
  }
  auto current = published_root();
  if (!current) return Result<bool>::failure(
      current.error().code, 0, current.error().detail);
  if (current.value() == address) return Result<bool>::success(false);
  if (current.value() != parent) {
    return Result<bool>::failure(Errc::parent_mismatch);
  }
  const std::string text = inventory::digest_hex(address) + "\n";
  return atomic_replace(
      impl_->root,
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

struct FileProgressStore::Impl {
  std::filesystem::path path;
  mutable std::mutex mutex;
};

FileProgressStore::FileProgressStore(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
FileProgressStore::~FileProgressStore() = default;

Result<std::unique_ptr<FileProgressStore>> FileProgressStore::open(
    std::filesystem::path path) {
  if (path.empty() || path.parent_path().empty()) {
    return Result<std::unique_ptr<FileProgressStore>>::failure(
        Errc::invalid_argument);
  }
  std::error_code error;
  std::filesystem::create_directories(path.parent_path(), error);
  if (error) {
    return Result<std::unique_ptr<FileProgressStore>>::failure(
        Errc::progress_io, 0, error.message());
  }
  auto impl = std::make_unique<Impl>();
  impl->path = std::move(path);
  return Result<std::unique_ptr<FileProgressStore>>::success(
      std::unique_ptr<FileProgressStore>(new FileProgressStore(std::move(impl))));
}

Result<std::optional<ProgressState>> FileProgressStore::load() const {
  std::lock_guard lock(impl_->mutex);
  constexpr std::uint64_t maximum =
      4 + 2 + 32 + 4 + inventory::kMaximumInventoryEntries * 49ULL + 32;
  auto bytes = read_file(impl_->path, maximum);
  if (!bytes) return Result<std::optional<ProgressState>>::failure(
      Errc::progress_io, 0, bytes.error().detail);
  if (!bytes.value()) {
    return Result<std::optional<ProgressState>>::success(std::nullopt);
  }
  auto decoded = decode_progress(*bytes.value());
  if (!decoded) {
    return Result<std::optional<ProgressState>>::failure(decoded.error().code);
  }
  return Result<std::optional<ProgressState>>::success(
      std::move(decoded).value());
}

Result<bool> FileProgressStore::store(const ProgressState& state) {
  if (!valid_progress(state)) {
    return Result<bool>::failure(Errc::progress_conflict);
  }
  std::lock_guard lock(impl_->mutex);
  const auto bytes = encode_progress(state);
  auto stored = atomic_replace(impl_->path, bytes);
  return stored ? Result<bool>::success(true)
                : Result<bool>::failure(Errc::progress_io, 0,
                                        stored.error().detail);
}

Result<bool> FileProgressStore::clear() {
  std::lock_guard lock(impl_->mutex);
  if (::unlink(impl_->path.c_str()) != 0) {
    if (errno == ENOENT) return Result<bool>::success(false);
    return Result<bool>::failure(Errc::progress_io, 0,
                                 system_detail("unlink progress"));
  }
  auto synced = fsync_directory(impl_->path.parent_path());
  return synced ? Result<bool>::success(true)
                : Result<bool>::failure(Errc::progress_io, 0,
                                        synced.error().detail);
}

}  // namespace harnessfs::backup::exporter
