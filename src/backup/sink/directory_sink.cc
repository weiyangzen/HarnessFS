#include <harnessfs/backup/sink/sink.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <string>
#include <sys/file.h>
#include <unistd.h>

namespace harnessfs::backup {
namespace {

constexpr std::uint64_t kMaxRepoObj = 1024ULL * 1024ULL * 1024ULL;
constexpr std::array<std::uint8_t, 4> kProgressMagic{'H', 'F', 'B', 'P'};

bool zero_digest(const inventory::Digest256& v) noexcept {
  return std::all_of(v.begin(), v.end(), [](std::uint8_t b) { return b == 0; });
}

std::string sys_msg(std::string_view op, int err = errno) {
  return std::string(op) + ": " + std::strerror(err);
}

class RepositoryLock final {
 public:
  explicit RepositoryLock(const std::filesystem::path& p) {
    fd_ = ::open(p.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd_ < 0) { err_ = errno; return; }
    while (::flock(fd_, LOCK_EX) != 0) {
      if (errno == EINTR) continue;
      err_ = errno; ::close(fd_); fd_ = -1; break;
    }
  }
  ~RepositoryLock() {
    if (fd_ >= 0) { (void)::flock(fd_, LOCK_UN); (void)::close(fd_); }
  }
  RepositoryLock(const RepositoryLock&) = delete;
  RepositoryLock& operator=(const RepositoryLock&) = delete;
  [[nodiscard]] bool locked() const noexcept { return fd_ >= 0; }
  [[nodiscard]] int error() const noexcept { return err_; }

 private:
  int fd_{-1};
  int err_{0};
};

exporter::Result<bool> sync_dir_path(const std::filesystem::path& dir) {
  auto dfd = platform::wal::open_directory_nofollow(dir, false);
  if (!dfd) return exporter::Result<bool>::failure(exporter::Errc::sink_io, 0, dfd.error().message);
  const auto st = platform::wal::sync_dir(dfd.value().get());
  if (!st.ok()) return exporter::Result<bool>::failure(exporter::Errc::sink_io, 0, st.error().message);
  return exporter::Result<bool>::success(true);
}

exporter::Result<std::size_t> sweep_staging(const std::filesystem::path& dir) {
  std::error_code ec;
  if (!std::filesystem::exists(dir, ec)) return exporter::Result<std::size_t>::success(0);
  std::size_t n = 0;
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    if (it->path().filename().string().starts_with(".tmp-")) {
      if (::unlink(it->path().c_str()) == 0 || errno == ENOENT) ++n;
      else return exporter::Result<std::size_t>::failure(exporter::Errc::sink_io, 0, sys_msg("unlink"));
    }
  }
  if (ec) return exporter::Result<std::size_t>::failure(exporter::Errc::sink_io, 0, ec.message());
  if (n > 0) {
    auto s = sync_dir_path(dir);
    if (!s) return exporter::Result<std::size_t>::failure(s.error().code, 0, s.error().detail);
  }
  return exporter::Result<std::size_t>::success(n);
}

exporter::Result<std::optional<inventory::Bytes>> read_reg_file(
    const std::filesystem::path& path, std::uint64_t max_bytes) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    if (errno == ENOENT) return exporter::Result<std::optional<inventory::Bytes>>::success(std::nullopt);
    return exporter::Result<std::optional<inventory::Bytes>>::failure(exporter::Errc::sink_io, 0, sys_msg("open"));
  }
  platform::wal::UniqueFd guard(fd);
  auto sz = platform::wal::regular_file_size(guard.get());
  if (!sz) return exporter::Result<std::optional<inventory::Bytes>>::failure(exporter::Errc::sink_io, 0, sz.error().message);
  if (sz.value() > max_bytes || sz.value() > std::numeric_limits<std::size_t>::max()) {
    return exporter::Result<std::optional<inventory::Bytes>>::failure(exporter::Errc::resource_limit);
  }
  inventory::Bytes out(static_cast<std::size_t>(sz.value()));
  if (!out.empty()) {
    const auto rd = platform::wal::pread_all(
        guard.get(), std::span<std::byte>(reinterpret_cast<std::byte*>(out.data()), out.size()), 0);
    if (!rd.ok()) return exporter::Result<std::optional<inventory::Bytes>>::failure(exporter::Errc::sink_io, 0, rd.error().message);
  }
  const auto cl = guard.close_checked();
  if (!cl.ok()) return exporter::Result<std::optional<inventory::Bytes>>::failure(exporter::Errc::sink_io, 0, cl.error().message);
  return exporter::Result<std::optional<inventory::Bytes>>::success(std::move(out));
}

exporter::Result<std::filesystem::path> stage_temp(
    const std::filesystem::path& staging, std::string_view tag, std::span<const std::uint8_t> bytes) {
  auto nm = platform::wal::csprng_temp_name(tag);
  if (!nm) return exporter::Result<std::filesystem::path>::failure(exporter::Errc::sink_io, 0, nm.error().message);
  const auto p = staging / nm.value();
  const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return exporter::Result<std::filesystem::path>::failure(exporter::Errc::sink_io, 0, sys_msg("open temp"));
  platform::wal::UniqueFd guard(fd);
  if (!bytes.empty()) {
    const auto wr = platform::wal::write_all(
        guard.get(), std::span<const std::byte>(reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()));
    if (!wr.ok()) { guard.reset(); (void)::unlink(p.c_str()); return exporter::Result<std::filesystem::path>::failure(exporter::Errc::sink_io, 0, wr.error().message); }
  }
  const auto sy = platform::wal::sync_file(guard.get());
  if (!sy.ok()) { guard.reset(); (void)::unlink(p.c_str()); return exporter::Result<std::filesystem::path>::failure(exporter::Errc::sink_io, 0, sy.error().message); }
  const auto cl = guard.close_checked();
  if (!cl.ok()) { (void)::unlink(p.c_str()); return exporter::Result<std::filesystem::path>::failure(exporter::Errc::sink_io, 0, cl.error().message); }
  return exporter::Result<std::filesystem::path>::success(p);
}

exporter::Result<bool> link_staged(
    const std::filesystem::path& staging, const std::filesystem::path& target_dir,
    const std::filesystem::path& target, std::span<const std::uint8_t> bytes,
    const exporter::DirectoryObjectSink::PutFaultHook& hook = {}) {
  auto st = stage_temp(staging, "obj", bytes);
  if (!st) return exporter::Result<bool>::failure(st.error().code, 0, st.error().detail);
  if (hook) hook(st.value());
  if (::link(st.value().c_str(), target.c_str()) != 0) {
    const int saved = errno;
    (void)::unlink(st.value().c_str());
    (void)sync_dir_path(staging);
    if (saved == EEXIST) {
      auto r = read_reg_file(target, kMaxRepoObj);
      return r && r.value() && r.value()->size() == bytes.size() &&
                     std::equal(r.value()->begin(), r.value()->end(), bytes.begin())
                 ? exporter::Result<bool>::success(false)
                 : exporter::Result<bool>::failure(exporter::Errc::immutable_conflict);
    }
    return exporter::Result<bool>::failure(exporter::Errc::sink_io, 0, sys_msg("link", saved));
  }
  (void)::unlink(st.value().c_str());
  auto s1 = sync_dir_path(target_dir);
  if (!s1) return s1;
  return sync_dir_path(staging);
}

exporter::Result<bool> replace_staged(
    const std::filesystem::path& staging, const std::filesystem::path& target,
    std::span<const std::uint8_t> bytes) {
  auto st = stage_temp(staging, "ref", bytes);
  if (!st) return exporter::Result<bool>::failure(st.error().code, 0, st.error().detail);
  if (::rename(st.value().c_str(), target.c_str()) != 0) {
    const int saved = errno;
    (void)::unlink(st.value().c_str());
    return exporter::Result<bool>::failure(exporter::Errc::sink_io, 0, sys_msg("rename", saved));
  }
  auto s1 = sync_dir_path(target.parent_path());
  if (!s1) return s1;
  return staging != target.parent_path() ? sync_dir_path(staging) : exporter::Result<bool>::success(true);
}

exporter::Result<std::optional<inventory::Digest256>> read_digest_ref(const std::filesystem::path& p) {
  auto b = read_reg_file(p, 65);
  if (!b) return exporter::Result<std::optional<inventory::Digest256>>::failure(b.error().code, 0, b.error().detail);
  if (!b.value()) return exporter::Result<std::optional<inventory::Digest256>>::success(std::nullopt);
  if (b.value()->size() != 65 || b.value()->back() != '\n') {
    return exporter::Result<std::optional<inventory::Digest256>>::failure(exporter::Errc::corrupt_object);
  }
  auto d = inventory::parse_digest(std::string(b.value()->begin(), b.value()->end() - 1));
  if (!d) return exporter::Result<std::optional<inventory::Digest256>>::failure(exporter::Errc::corrupt_object);
  return exporter::Result<std::optional<inventory::Digest256>>::success(d.value());
}

exporter::Result<std::vector<inventory::Digest256>> list_digests(const std::filesystem::path& dir) {
  std::vector<inventory::Digest256> out;
  std::error_code ec;
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    if (!it->is_regular_file(ec)) return exporter::Result<std::vector<inventory::Digest256>>::failure(exporter::Errc::extra_object);
    auto d = inventory::parse_digest(it->path().filename().string());
    if (!d) return exporter::Result<std::vector<inventory::Digest256>>::failure(exporter::Errc::extra_object, 0, it->path().filename().string());
    out.push_back(d.value());
  }
  if (ec) return exporter::Result<std::vector<inventory::Digest256>>::failure(exporter::Errc::sink_io, 0, ec.message());
  std::sort(out.begin(), out.end());
  if (std::adjacent_find(out.begin(), out.end()) != out.end()) {
    return exporter::Result<std::vector<inventory::Digest256>>::failure(exporter::Errc::extra_object);
  }
  return exporter::Result<std::vector<inventory::Digest256>>::success(std::move(out));
}

void put_u64(inventory::Bytes& b, std::uint64_t v) {
  for (unsigned s = 0; s != 64; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}
void put_u32(inventory::Bytes& b, std::uint32_t v) {
  for (unsigned s = 0; s != 32; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}
std::uint64_t get_u64(std::span<const std::uint8_t> b, std::size_t o) noexcept {
  std::uint64_t v = 0;
  for (unsigned s = 0; s != 64; s += 8) v |= static_cast<std::uint64_t>(b[o++]) << s;
  return v;
}
std::uint32_t get_u32(std::span<const std::uint8_t> b, std::size_t o) noexcept {
  std::uint32_t v = 0;
  for (unsigned s = 0; s != 32; s += 8) v |= static_cast<std::uint32_t>(b[o++]) << s;
  return v;
}

bool valid_progress(const exporter::ProgressState& st) noexcept {
  if (zero_digest(st.session) || st.completed.size() > inventory::kMaximumInventoryEntries ||
      !std::is_sorted(st.completed.begin(), st.completed.end()) ||
      std::adjacent_find(st.completed.begin(), st.completed.end()) != st.completed.end()) return false;
  for (const auto& o : st.completed) {
    if (!inventory::is_known_object_kind(o.kind) || zero_digest(o.object_id) || o.generation == 0) return false;
  }
  return true;
}

}  // namespace

namespace exporter {

struct DirectoryObjectSink::Impl {
  std::filesystem::path repository, objects, staging, lock_path, root;
  std::size_t swept_on_open{0};
  PutFaultHook put_fault_hook{};
  mutable std::mutex mutex;
};

DirectoryObjectSink::DirectoryObjectSink(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DirectoryObjectSink::~DirectoryObjectSink() = default;

Result<std::unique_ptr<DirectoryObjectSink>> DirectoryObjectSink::open(std::filesystem::path repository, bool create) {
  if (repository.empty()) return Result<std::unique_ptr<DirectoryObjectSink>>::failure(Errc::invalid_argument);
  auto impl = std::make_unique<Impl>();
  impl->repository = std::move(repository);
  impl->objects = impl->repository / "objects";
  impl->staging = impl->repository / ".staging";
  impl->lock_path = impl->repository / ".repository.lock";
  impl->root = impl->repository / "published-root";
  std::error_code ec;
  if (create) std::filesystem::create_directories(impl->objects, ec);
  if (ec || !std::filesystem::is_directory(impl->objects, ec)) {
    return Result<std::unique_ptr<DirectoryObjectSink>>::failure(Errc::sink_io, 0, ec ? ec.message() : "missing objects/");
  }
  std::filesystem::create_directories(impl->staging, ec);
  if (ec || !std::filesystem::is_directory(impl->staging, ec)) {
    return Result<std::unique_ptr<DirectoryObjectSink>>::failure(Errc::sink_io, 0, ec ? ec.message() : "missing .staging/");
  }
  RepositoryLock lk(impl->lock_path);
  if (!lk.locked()) return Result<std::unique_ptr<DirectoryObjectSink>>::failure(Errc::sink_io, 0, sys_msg("lock", lk.error()));
  auto swept = sweep_staging(impl->staging);
  if (!swept) return Result<std::unique_ptr<DirectoryObjectSink>>::failure(swept.error().code, 0, swept.error().detail);
  impl->swept_on_open = swept.value();
  auto sr = sync_dir_path(impl->repository);
  if (!sr) return Result<std::unique_ptr<DirectoryObjectSink>>::failure(sr.error().code, 0, sr.error().detail);
  return Result<std::unique_ptr<DirectoryObjectSink>>::success(std::unique_ptr<DirectoryObjectSink>(new DirectoryObjectSink(std::move(impl))));
}

std::filesystem::path DirectoryObjectSink::staging_directory() const { return impl_->staging; }
std::filesystem::path DirectoryObjectSink::objects_directory() const { return impl_->objects; }
std::size_t DirectoryObjectSink::swept_orphans_on_open() const noexcept { return impl_->swept_on_open; }
void DirectoryObjectSink::set_put_fault_hook_for_test(PutFaultHook hook) { std::lock_guard lk(impl_->mutex); impl_->put_fault_hook = std::move(hook); }

Result<std::optional<Bytes>> DirectoryObjectSink::get(const Digest256& a) const {
  if (zero_digest(a)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  return read_reg_file(impl_->objects / inventory::digest_hex(a), kMaxRepoObj);
}

Result<bool> DirectoryObjectSink::put(const Digest256& a, std::span<const std::uint8_t> b) {
  if (zero_digest(a) || inventory::digest(b) != a) return Result<bool>::failure(Errc::content_mismatch);
  std::lock_guard lock(impl_->mutex);
  RepositoryLock lk(impl_->lock_path);
  if (!lk.locked()) return Result<bool>::failure(Errc::sink_io, 0, sys_msg("lock", lk.error()));
  const auto target = impl_->objects / inventory::digest_hex(a);
  auto cur = read_reg_file(target, kMaxRepoObj);
  if (!cur) return Result<bool>::failure(cur.error().code, 0, cur.error().detail);
  if (cur.value()) {
    return cur.value()->size() == b.size() && std::equal(cur.value()->begin(), cur.value()->end(), b.begin())
               ? Result<bool>::success(false)
               : Result<bool>::failure(Errc::immutable_conflict);
  }
  return link_staged(impl_->staging, impl_->objects, target, b, impl_->put_fault_hook);
}

Result<std::vector<Digest256>> DirectoryObjectSink::list() const { return list_digests(impl_->objects); }
Result<std::optional<Digest256>> DirectoryObjectSink::published_root() const { return read_digest_ref(impl_->root); }

Result<bool> DirectoryObjectSink::publish_root(const Digest256& a, const std::optional<Digest256>& parent) {
  std::lock_guard lock(impl_->mutex);
  RepositoryLock lk(impl_->lock_path);
  if (!lk.locked()) return Result<bool>::failure(Errc::sink_io, 0, sys_msg("lock", lk.error()));
  auto obj = get(a);
  if (!obj) return Result<bool>::failure(obj.error().code, 0, obj.error().detail);
  if (!obj.value()) return Result<bool>::failure(Errc::missing_object);
  if (inventory::digest(*obj.value()) != a) return Result<bool>::failure(Errc::corrupt_object);
  auto cur = published_root();
  if (!cur) return Result<bool>::failure(cur.error().code, 0, cur.error().detail);
  if (cur.value() == a) return Result<bool>::success(false);
  if (cur.value() != parent) return Result<bool>::failure(Errc::parent_mismatch);
  const std::string txt = inventory::digest_hex(a) + "\n";
  return replace_staged(impl_->staging, impl_->root, {reinterpret_cast<const std::uint8_t*>(txt.data()), txt.size()});
}

struct FileProgressStore::Impl {
  std::filesystem::path path, staging;
  mutable std::mutex mutex;
};

FileProgressStore::FileProgressStore(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
FileProgressStore::~FileProgressStore() = default;

Result<std::unique_ptr<FileProgressStore>> FileProgressStore::open(std::filesystem::path path) {
  if (path.empty() || path.parent_path().empty()) return Result<std::unique_ptr<FileProgressStore>>::failure(Errc::invalid_argument);
  std::error_code ec;
  const auto st = path.parent_path() / ".staging";
  std::filesystem::create_directories(st, ec);
  if (ec) return Result<std::unique_ptr<FileProgressStore>>::failure(Errc::progress_io, 0, ec.message());
  auto sw = sweep_staging(st);
  if (!sw) return Result<std::unique_ptr<FileProgressStore>>::failure(Errc::progress_io, 0, sw.error().detail);
  auto impl = std::make_unique<Impl>();
  impl->path = std::move(path);
  impl->staging = st;
  return Result<std::unique_ptr<FileProgressStore>>::success(std::unique_ptr<FileProgressStore>(new FileProgressStore(std::move(impl))));
}

Result<std::optional<ProgressState>> FileProgressStore::load() const {
  std::lock_guard lock(impl_->mutex);
  auto b = read_reg_file(impl_->path, 42 + inventory::kMaximumInventoryEntries * 49ULL + 32);
  if (!b) return Result<std::optional<ProgressState>>::failure(Errc::progress_io, 0, b.error().detail);
  if (!b.value()) return Result<std::optional<ProgressState>>::success(std::nullopt);
  const auto& raw = *b.value();
  if (raw.size() < 74 || !std::equal(kProgressMagic.begin(), kProgressMagic.end(), raw.begin()) || raw[4] != 1 || raw[5] != 0) {
    return Result<std::optional<ProgressState>>::failure(Errc::progress_conflict);
  }
  const std::uint32_t cnt = get_u32(raw, 38);
  if (cnt > inventory::kMaximumInventoryEntries || raw.size() != 42 + static_cast<std::size_t>(cnt) * 49 + 32) {
    return Result<std::optional<ProgressState>>::failure(Errc::progress_conflict);
  }
  Digest256 sup{};
  std::copy_n(raw.end() - 32, 32, sup.begin());
  if (inventory::digest(std::span<const std::uint8_t>(raw).first(raw.size() - 32)) != sup) {
    return Result<std::optional<ProgressState>>::failure(Errc::progress_conflict);
  }
  ProgressState st;
  std::copy_n(raw.begin() + 6, 32, st.session.begin());
  st.completed.reserve(cnt);
  std::size_t off = 42;
  for (std::uint32_t i = 0; i != cnt; ++i) {
    LogicalObjectId o;
    o.kind = static_cast<inventory::ObjectKind>(raw[off++]);
    std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(off), 32, o.object_id.begin());
    off += 32; o.generation = get_u64(raw, off); off += 8; o.extent_index = get_u64(raw, off); off += 8;
    st.completed.push_back(o);
  }
  if (!valid_progress(st)) return Result<std::optional<ProgressState>>::failure(Errc::progress_conflict);
  return Result<std::optional<ProgressState>>::success(std::move(st));
}

Result<bool> FileProgressStore::store(const ProgressState& st) {
  if (!valid_progress(st)) return Result<bool>::failure(Errc::progress_conflict);
  std::lock_guard lock(impl_->mutex);
  Bytes b;
  b.reserve(74 + st.completed.size() * 49);
  b.insert(b.end(), kProgressMagic.begin(), kProgressMagic.end());
  b.push_back(1); b.push_back(0);
  b.insert(b.end(), st.session.begin(), st.session.end());
  put_u32(b, static_cast<std::uint32_t>(st.completed.size()));
  for (const auto& o : st.completed) {
    b.push_back(static_cast<std::uint8_t>(o.kind));
    b.insert(b.end(), o.object_id.begin(), o.object_id.end());
    put_u64(b, o.generation); put_u64(b, o.extent_index);
  }
  const auto csum = inventory::digest(b);
  b.insert(b.end(), csum.begin(), csum.end());
  auto r = replace_staged(impl_->staging, impl_->path, b);
  return r ? Result<bool>::success(true) : Result<bool>::failure(Errc::progress_io, 0, r.error().detail);
}

Result<bool> FileProgressStore::clear() {
  std::lock_guard lock(impl_->mutex);
  if (::unlink(impl_->path.c_str()) != 0) {
    if (errno == ENOENT) return Result<bool>::success(false);
    return Result<bool>::failure(Errc::progress_io, 0, sys_msg("unlink"));
  }
  auto s = sync_dir_path(impl_->path.parent_path());
  return s ? Result<bool>::success(true) : Result<bool>::failure(Errc::progress_io, 0, s.error().detail);
}

}  // namespace exporter

namespace sink {
namespace {
Errc map_exp(exporter::Errc c) noexcept {
  switch (c) {
    case exporter::Errc::none: return Errc::none;
    case exporter::Errc::invalid_argument: return Errc::invalid_argument;
    case exporter::Errc::content_mismatch: return Errc::object_digest;
    case exporter::Errc::immutable_conflict: return Errc::immutable_conflict;
    case exporter::Errc::missing_object: return Errc::missing_object;
    case exporter::Errc::corrupt_object: return Errc::corrupt_object;
    case exporter::Errc::extra_object: return Errc::extra_object;
    case exporter::Errc::resource_limit: return Errc::resource_limit;
    default: return Errc::unavailable;
  }
}
Errc map_chn(chain::Errc c) noexcept {
  switch (c) {
    case chain::Errc::invalid_signature: return Errc::invalid_signature;
    case chain::Errc::object_digest: return Errc::object_digest;
    case chain::Errc::missing_object: return Errc::missing_object;
    case chain::Errc::resource_limit: return Errc::resource_limit;
    case chain::Errc::ordering:
    case chain::Errc::empty_incremental:
    case chain::Errc::noncanonical: return Errc::ordering;
    case chain::Errc::parent_mismatch: return Errc::parent_mismatch;
    case chain::Errc::gap: return Errc::gap;
    case chain::Errc::fork: return Errc::fork;
    case chain::Errc::rollback: return Errc::rollback;
    default: return Errc::substitution;
  }
}
}  // namespace

struct DirectorySink::Impl {
  explicit Impl(const exporter::RootVerifier& v) : trust(v) {}
  const exporter::RootVerifier& trust;
  std::filesystem::path repository, objects, manifests, staging, lock_path, head_path;
  std::size_t swept_on_open{0};
  mutable std::recursive_mutex mutex;
};

DirectorySink::DirectorySink(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DirectorySink::~DirectorySink() = default;

Result<std::unique_ptr<DirectorySink>> DirectorySink::open(
    std::filesystem::path repository, const exporter::RootVerifier& trust, bool create) {
  if (repository.empty()) return Result<std::unique_ptr<DirectorySink>>::failure(Errc::invalid_argument);
  auto impl = std::make_unique<Impl>(trust);
  impl->repository = std::move(repository);
  impl->objects = impl->repository / "objects";
  impl->manifests = impl->repository / "manifests";
  impl->staging = impl->repository / ".staging";
  impl->lock_path = impl->repository / ".repository.lock";
  impl->head_path = impl->repository / "head-manifest";
  std::error_code ec;
  if (create) {
    std::filesystem::create_directories(impl->objects, ec);
    if (!ec) std::filesystem::create_directories(impl->manifests, ec);
  }
  if (ec || !std::filesystem::is_directory(impl->objects, ec) || !std::filesystem::is_directory(impl->manifests, ec)) {
    return Result<std::unique_ptr<DirectorySink>>::failure(Errc::unavailable);
  }
  std::filesystem::create_directories(impl->staging, ec);
  if (ec || !std::filesystem::is_directory(impl->staging, ec)) return Result<std::unique_ptr<DirectorySink>>::failure(Errc::unavailable);
  RepositoryLock lk(impl->lock_path);
  if (!lk.locked()) return Result<std::unique_ptr<DirectorySink>>::failure(Errc::unavailable);
  auto sw = sweep_staging(impl->staging);
  if (!sw) return Result<std::unique_ptr<DirectorySink>>::failure(map_exp(sw.error().code));
  impl->swept_on_open = sw.value();
  auto sr = sync_dir_path(impl->repository);
  if (!sr) return Result<std::unique_ptr<DirectorySink>>::failure(map_exp(sr.error().code));
  return Result<std::unique_ptr<DirectorySink>>::success(std::unique_ptr<DirectorySink>(new DirectorySink(std::move(impl))));
}

std::filesystem::path DirectorySink::staging_directory() const { return impl_->staging; }
std::size_t DirectorySink::swept_orphans_on_open() const noexcept { return impl_->swept_on_open; }

Result<RepositoryStatus> DirectorySink::status() const {
  std::lock_guard lk(impl_->mutex);
  auto hd = read_digest_ref(impl_->head_path);
  if (!hd) return Result<RepositoryStatus>::failure(map_exp(hd.error().code));
  auto ob = list_digests(impl_->objects);
  if (!ob) return Result<RepositoryStatus>::failure(map_exp(ob.error().code));
  auto mn = list_digests(impl_->manifests);
  if (!mn) return Result<RepositoryStatus>::failure(map_exp(mn.error().code));
  return Result<RepositoryStatus>::success({hd.value(), ob.value().size(), mn.value().size()});
}

Result<std::optional<Bytes>> DirectorySink::get_object(const Digest256& a) const {
  if (zero_digest(a)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  auto r = read_reg_file(impl_->objects / inventory::digest_hex(a), kMaxRepoObj);
  return r ? Result<std::optional<Bytes>>::success(std::move(r).value()) : Result<std::optional<Bytes>>::failure(map_exp(r.error().code));
}

Result<std::optional<Bytes>> DirectorySink::get_manifest(const Digest256& a) const {
  if (zero_digest(a)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  auto r = read_reg_file(impl_->manifests / inventory::digest_hex(a), kMaxRepoObj);
  return r ? Result<std::optional<Bytes>>::success(std::move(r).value()) : Result<std::optional<Bytes>>::failure(map_exp(r.error().code));
}

Result<std::vector<Digest256>> DirectorySink::list_objects() const {
  std::lock_guard lk(impl_->mutex);
  auto r = list_digests(impl_->objects);
  return r ? Result<std::vector<Digest256>>::success(std::move(r).value()) : Result<std::vector<Digest256>>::failure(map_exp(r.error().code));
}

Result<std::vector<Digest256>> DirectorySink::list_manifests() const {
  std::lock_guard lk(impl_->mutex);
  auto r = list_digests(impl_->manifests);
  return r ? Result<std::vector<Digest256>>::success(std::move(r).value()) : Result<std::vector<Digest256>>::failure(map_exp(r.error().code));
}

Result<PutReceipt> DirectorySink::put_object(const Digest256& a, std::span<const std::uint8_t> b) {
  if (zero_digest(a) || inventory::digest(b) != a) return Result<PutReceipt>::failure(Errc::object_digest);
  std::lock_guard lk(impl_->mutex);
  RepositoryLock rlk(impl_->lock_path);
  if (!rlk.locked()) return Result<PutReceipt>::failure(Errc::unavailable);
  const auto target = impl_->objects / inventory::digest_hex(a);
  auto cur = read_reg_file(target, kMaxRepoObj);
  if (!cur) return Result<PutReceipt>::failure(map_exp(cur.error().code));
  if (cur.value()) {
    return cur.value()->size() == b.size() && std::equal(cur.value()->begin(), cur.value()->end(), b.begin())
               ? Result<PutReceipt>::success({a, false})
               : Result<PutReceipt>::failure(Errc::immutable_conflict);
  }
  auto w = link_staged(impl_->staging, impl_->objects, target, b);
  return w ? Result<PutReceipt>::success({a, w.value()}) : Result<PutReceipt>::failure(map_exp(w.error().code));
}

Result<CommitReceipt> DirectorySink::commit(const Digest256& a, std::span<const std::uint8_t> b) {
  if (zero_digest(a) || chain::digest(b) != a) return Result<CommitReceipt>::failure(Errc::object_digest);
  auto dec = chain::decode(b);
  if (!dec) return Result<CommitReceipt>::failure(map_chn(dec.error().code));
  std::lock_guard lk(impl_->mutex);
  RepositoryLock rlk(impl_->lock_path);
  if (!rlk.locked()) return Result<CommitReceipt>::failure(Errc::unavailable);
  auto hd = read_digest_ref(impl_->head_path);
  if (!hd) return Result<CommitReceipt>::failure(map_exp(hd.error().code));
  const auto target = impl_->manifests / inventory::digest_hex(a);
  if (hd.value() == a) {
    auto ex = read_reg_file(target, kMaxRepoObj);
    if (!ex || !ex.value() || ex.value()->size() != b.size() || !std::equal(ex.value()->begin(), ex.value()->end(), b.begin())) {
      return Result<CommitReceipt>::failure(Errc::immutable_conflict);
    }
    auto v = verify_repository(*this, impl_->trust, false);
    if (!v) return Result<CommitReceipt>::failure(v.error().code, v.error().index, v.error().detail);
    return Result<CommitReceipt>::success({a, dec.value().ordinal, false});
  }
  if (dec.value().parent_manifest != hd.value()) {
    if (!hd.value() && dec.value().parent_manifest) return Result<CommitReceipt>::failure(Errc::gap);
    if (hd.value() && !dec.value().parent_manifest) return Result<CommitReceipt>::failure(Errc::rollback);
    return Result<CommitReceipt>::failure(Errc::fork);
  }
  if ((!hd.value() && dec.value().ordinal != 0) || (hd.value() && dec.value().ordinal == 0)) {
    return Result<CommitReceipt>::failure(Errc::gap);
  }
  auto cur = read_reg_file(target, kMaxRepoObj);
  if (!cur) return Result<CommitReceipt>::failure(map_exp(cur.error().code));
  if (cur.value()) return Result<CommitReceipt>::failure(Errc::immutable_conflict);
  auto w = link_staged(impl_->staging, impl_->manifests, target, b);
  if (!w) return Result<CommitReceipt>::failure(map_exp(w.error().code));
  const std::string htxt = inventory::digest_hex(a) + "\n";
  auto hs = replace_staged(impl_->staging, impl_->head_path, {reinterpret_cast<const std::uint8_t*>(htxt.data()), htxt.size()});
  if (!hs) { (void)::unlink(target.c_str()); (void)sync_dir_path(impl_->manifests); return Result<CommitReceipt>::failure(map_exp(hs.error().code)); }
  auto v = verify_repository(*this, impl_->trust, false);
  if (!v) {
    if (hd.value()) {
      const std::string ptxt = inventory::digest_hex(*hd.value()) + "\n";
      (void)replace_staged(impl_->staging, impl_->head_path, {reinterpret_cast<const std::uint8_t*>(ptxt.data()), ptxt.size()});
    } else { (void)::unlink(impl_->head_path.c_str()); (void)sync_dir_path(impl_->repository); }
    (void)::unlink(target.c_str()); (void)sync_dir_path(impl_->manifests);
    return Result<CommitReceipt>::failure(v.error().code, v.error().index, v.error().detail);
  }
  const std::string rtxt = inventory::digest_hex(dec.value().selected_root) + "\n";
  (void)replace_staged(impl_->staging, impl_->repository / "published-root", {reinterpret_cast<const std::uint8_t*>(rtxt.data()), rtxt.size()});
  return Result<CommitReceipt>::success({a, dec.value().ordinal, true});
}

}  // namespace sink
}  // namespace harnessfs::backup
