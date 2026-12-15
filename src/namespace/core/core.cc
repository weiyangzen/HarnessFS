#include <harnessfs/namespace/core/core.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <utility>

namespace harnessfs::namespace_core {
namespace {

std::atomic<Crc32cProviderFn> g_crc32c_provider{nullptr};

constexpr InodeHandle kRoot{1, 1};
constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumCollectionEntries = 1U << 20;
constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'N', 'M'};
constexpr std::uint32_t kFormatVersion = 2;

struct InodeVersion {
  RaftSequence sequence{};
  Inode inode{};
};

struct DentryKey {
  std::uint64_t parent{};
  std::string name;
  friend auto operator<=>(const DentryKey&, const DentryKey&) = default;
};

struct DentryVersion {
  RaftSequence sequence{};
  std::optional<InodeHandle> child;
};

enum class StoredKind : std::uint8_t {
  create,
  update,
};

struct StoredResult {
  StoredKind kind{StoredKind::create};
  Bytes fingerprint;
  int error{};
  RaftSequence sequence{};
  Inode inode{};
};

struct State {
  RaftTerm term{1};
  RaftSequence latest_sequence{};
  std::uint64_t next_inode{2};
  std::uint64_t next_generation{2};
  std::map<std::uint64_t, std::vector<InodeVersion>> inodes;
  std::map<DentryKey, std::vector<DentryVersion>> dentries;
  std::map<RequestId, StoredResult> results;
  std::map<ClientId, std::uint64_t> client_highest;
};

int validate_name(std::string_view name) {
  if (name.size() > kMaximumNameBytes) return ENAMETOOLONG;
  if (name.empty() || name == "." || name == ".." ||
      name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

std::uint64_t checksum(std::span<const std::byte> bytes) {
  if (const auto provider = g_crc32c_provider.load(std::memory_order_acquire);
      provider != nullptr) {
    const std::uint32_t crc = provider(bytes);
    return (static_cast<std::uint64_t>(crc) << 32U) |
           static_cast<std::uint64_t>(bytes.size() & 0xffffffffULL);
  }
  std::uint64_t acc = static_cast<std::uint64_t>(bytes.size()) << 32U;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    acc ^= (static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes[i]))
            << ((i & 7U) * 8U));
  }
  return acc;
}

class Writer {
 public:
  void u8(std::uint8_t value) {
    bytes_.push_back(static_cast<std::byte>(value));
  }

  void u32(std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }

  void u64(std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }

  void raw(std::span<const std::uint8_t> bytes) {
    for (const std::uint8_t byte : bytes) u8(byte);
  }

  void bytes(std::span<const std::byte> bytes) {
    u64(bytes.size());
    bytes_.insert(bytes_.end(), bytes.begin(), bytes.end());
  }

  void string(std::string_view value) {
    u64(value.size());
    for (const unsigned char byte : value) u8(byte);
  }

  void client(ClientId value) { raw(value.bytes); }

  void request(RequestId value) {
    client(value.client);
    u64(value.sequence);
  }

  void handle(InodeHandle value) {
    u64(value.inode);
    u64(value.generation);
  }

  void inode(const Inode& value) {
    handle(value.handle);
    u8(static_cast<std::uint8_t>(value.kind));
    u32(value.mode);
    u32(value.uid);
    u32(value.gid);
    u64(value.nlink);
    u64(value.size);
    u64(value.data_generation);
    u64(value.attribute_generation);
    u64(value.directory_generation);
    u64(value.changed_sequence);
    raw(value.manifest_root);
    raw(value.head_version_id);
    raw(value.history_chain_root);
    u64(value.retention_policy_id);
    u64(value.retained_version_count);
    u64(static_cast<std::uint64_t>(value.atime_ns));
    u64(static_cast<std::uint64_t>(value.mtime_ns));
    u64(static_cast<std::uint64_t>(value.ctime_ns));
    u64(static_cast<std::uint64_t>(value.crtime_ns));
    u64(value.xattrs.size());
    for (const auto& [xk, xv] : value.xattrs) {
      string(xk);
      bytes(xv);
    }
    bytes(value.access_acl);
    bytes(value.default_acl);
  }

  [[nodiscard]] const Bytes& view() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  Reader(std::span<const std::byte> bytes, std::size_t limit)
      : bytes_(bytes), limit_(limit) {}

  bool u8(std::uint8_t& value) {
    if (position_ >= limit_) return false;
    value = std::to_integer<std::uint8_t>(bytes_[position_++]);
    return true;
  }

  bool u32(std::uint32_t& value) {
    value = 0;
    for (int index = 0; index < 4; ++index) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value = (value << 8U) | byte;
    }
    return true;
  }

  bool u64(std::uint64_t& value) {
    value = 0;
    for (int index = 0; index < 8; ++index) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value = (value << 8U) | byte;
    }
    return true;
  }

  bool client(ClientId& value) {
    for (std::uint8_t& byte : value.bytes) {
      if (!u8(byte)) return false;
    }
    return true;
  }

  bool request(RequestId& value) {
    return client(value.client) && u64(value.sequence);
  }

  bool handle(InodeHandle& value) {
    return u64(value.inode) && u64(value.generation);
  }

  bool string(std::string& value, std::size_t maximum) {
    std::uint64_t length{};
    if (!u64(length) || length > maximum || length > limit_ - position_) {
      return false;
    }
    value.clear();
    value.reserve(static_cast<std::size_t>(length));
    for (std::uint64_t index = 0; index < length; ++index) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value.push_back(static_cast<char>(byte));
    }
    return true;
  }

  bool bytes(Bytes& value, std::size_t maximum) {
    std::uint64_t length{};
    if (!u64(length) || length > maximum || length > limit_ - position_) {
      return false;
    }
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                 bytes_.begin() +
                     static_cast<std::ptrdiff_t>(position_ + length));
    position_ += static_cast<std::size_t>(length);
    return true;
  }

  bool inode(Inode& value, std::uint32_t format_version = kFormatVersion) {
    std::uint8_t kind{};
    if (!handle(value.handle) || !u8(kind) ||
        kind > static_cast<std::uint8_t>(InodeKind::directory) ||
        !u32(value.mode) || !u32(value.uid) || !u32(value.gid) ||
        !u64(value.nlink) || !u64(value.size) ||
        !u64(value.data_generation) || !u64(value.attribute_generation) ||
        !u64(value.directory_generation) ||
        !u64(value.changed_sequence)) {
      return false;
    }
    value.kind = static_cast<InodeKind>(kind);
    if (format_version >= 2) {
      for (auto& b : value.manifest_root) {
        if (!u8(b)) return false;
      }
      for (auto& b : value.head_version_id) {
        if (!u8(b)) return false;
      }
      for (auto& b : value.history_chain_root) {
        if (!u8(b)) return false;
      }
      std::uint64_t ts_tmp{};
      if (!u64(value.retention_policy_id) ||
          !u64(value.retained_version_count)) {
        return false;
      }
      if (!u64(ts_tmp)) return false;
      value.atime_ns = static_cast<std::int64_t>(ts_tmp);
      if (!u64(ts_tmp)) return false;
      value.mtime_ns = static_cast<std::int64_t>(ts_tmp);
      if (!u64(ts_tmp)) return false;
      value.ctime_ns = static_cast<std::int64_t>(ts_tmp);
      if (!u64(ts_tmp)) return false;
      value.crtime_ns = static_cast<std::int64_t>(ts_tmp);
      std::uint64_t xcount{};
      if (!u64(xcount) || xcount > 4096) return false;
      value.xattrs.clear();
      value.xattrs.reserve(static_cast<std::size_t>(xcount));
      for (std::uint64_t i = 0; i < xcount; ++i) {
        std::string xk;
        Bytes xv;
        if (!string(xk, 256) || !bytes(xv, 65536)) return false;
        value.xattrs.emplace_back(std::move(xk), std::move(xv));
      }
      if (!bytes(value.access_acl, 65536) || !bytes(value.default_acl, 65536)) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] bool finished() const noexcept { return position_ == limit_; }

 private:
  std::span<const std::byte> bytes_;
  std::size_t limit_{};
  std::size_t position_{};
};

const InodeVersion* inode_at(const State& state, std::uint64_t inode,
                             RaftSequence sequence) {
  const auto found = state.inodes.find(inode);
  if (found == state.inodes.end()) return nullptr;
  const auto& versions = found->second;
  const auto version = std::upper_bound(
      versions.begin(), versions.end(), sequence,
      [](RaftSequence target, const InodeVersion& candidate) {
        return target < candidate.sequence;
      });
  return version == versions.begin() ? nullptr : &*std::prev(version);
}

const DentryVersion* dentry_at(const State& state, const DentryKey& key,
                               RaftSequence sequence) {
  const auto found = state.dentries.find(key);
  if (found == state.dentries.end()) return nullptr;
  const auto& versions = found->second;
  const auto version = std::upper_bound(
      versions.begin(), versions.end(), sequence,
      [](RaftSequence target, const DentryVersion& candidate) {
        return target < candidate.sequence;
      });
  return version == versions.begin() ? nullptr : &*std::prev(version);
}

Result<VersionedInode> getattr_at(const State& state, InodeHandle handle,
                                  RaftSequence sequence) {
  const InodeVersion* version = inode_at(state, handle.inode, sequence);
  if (version == nullptr || version->inode.handle != handle) {
    return Result<VersionedInode>::failure(ESTALE);
  }
  return Result<VersionedInode>::success(
      {version->inode, version->sequence, sequence});
}

Bytes create_fingerprint(const CreateCommand& command) {
  Writer writer;
  writer.request(command.request);
  writer.handle(command.parent);
  writer.string(command.name);
  writer.u8(static_cast<std::uint8_t>(command.inode.kind));
  writer.u32(command.inode.mode);
  writer.u32(command.inode.uid);
  writer.u32(command.inode.gid);
  writer.u64(command.inode.size);
  writer.u64(command.inode.data_generation);
  writer.u8(command.expected_parent_version.has_value() ? 1 : 0);
  if (command.expected_parent_version) {
    writer.u64(*command.expected_parent_version);
  }
  return std::move(writer).take();
}

Bytes update_fingerprint(const UpdateCommand& command) {
  Writer writer;
  writer.request(command.request);
  writer.handle(command.inode);
  writer.u64(command.expected_version);
  const auto optional_u32 = [&writer](const std::optional<std::uint32_t>& value) {
    writer.u8(value.has_value() ? 1 : 0);
    if (value) writer.u32(*value);
  };
  const auto optional_u64 = [&writer](const std::optional<std::uint64_t>& value) {
    writer.u8(value.has_value() ? 1 : 0);
    if (value) writer.u64(*value);
  };
  optional_u32(command.mode);
  optional_u32(command.uid);
  optional_u32(command.gid);
  optional_u64(command.size);
  optional_u64(command.data_generation);
  return std::move(writer).take();
}

Bytes encode_state(const State& state) {
  Writer writer;
  writer.raw(kMagic);
  writer.u32(kFormatVersion);
  writer.u64(state.term);
  writer.u64(state.latest_sequence);
  writer.u64(state.next_inode);
  writer.u64(state.next_generation);

  writer.u64(state.inodes.size());
  for (const auto& [number, versions] : state.inodes) {
    writer.u64(number);
    writer.u64(versions.size());
    for (const InodeVersion& version : versions) {
      writer.u64(version.sequence);
      writer.inode(version.inode);
    }
  }

  writer.u64(state.dentries.size());
  for (const auto& [key, versions] : state.dentries) {
    writer.u64(key.parent);
    writer.string(key.name);
    writer.u64(versions.size());
    for (const DentryVersion& version : versions) {
      writer.u64(version.sequence);
      writer.u8(version.child.has_value() ? 1 : 0);
      if (version.child) writer.handle(*version.child);
    }
  }

  writer.u64(state.results.size());
  for (const auto& [request, result] : state.results) {
    writer.request(request);
    writer.u8(static_cast<std::uint8_t>(result.kind));
    writer.bytes(result.fingerprint);
    writer.u32(static_cast<std::uint32_t>(result.error));
    writer.u64(result.sequence);
    writer.inode(result.inode);
  }

  writer.u64(state.client_highest.size());
  for (const auto& [client, highest] : state.client_highest) {
    writer.client(client);
    writer.u64(highest);
  }

  const std::uint64_t digest = checksum(writer.view());
  writer.u64(digest);
  return std::move(writer).take();
}

bool valid_version_order(const std::vector<InodeVersion>& versions,
                         RaftSequence latest) {
  RaftSequence previous{};
  bool first = true;
  for (const InodeVersion& version : versions) {
    if ((!first && version.sequence <= previous) ||
        version.sequence > latest ||
        version.inode.changed_sequence != version.sequence ||
        version.inode.handle.inode == 0 ||
        version.inode.handle.generation == 0 ||
        version.inode.data_generation == 0 ||
        version.inode.attribute_generation == 0) {
      return false;
    }
    previous = version.sequence;
    first = false;
  }
  return !first;
}

Result<State> decode_state(std::span<const std::byte> bytes) {
  if (bytes.size() < kMagic.size() + sizeof(std::uint32_t) +
                         sizeof(std::uint64_t)) {
    return Result<State>::failure(EIO);
  }
  const std::size_t payload_size = bytes.size() - sizeof(std::uint64_t);
  std::uint64_t stored_checksum{};
  for (std::size_t index = payload_size; index < bytes.size(); ++index) {
    stored_checksum =
        (stored_checksum << 8U) | std::to_integer<std::uint8_t>(bytes[index]);
  }
  if (checksum(bytes.first(payload_size)) != stored_checksum) {
    return Result<State>::failure(EIO);
  }

  Reader reader(bytes, payload_size);
  for (const std::uint8_t expected : kMagic) {
    std::uint8_t actual{};
    if (!reader.u8(actual) || actual != expected) {
      return Result<State>::failure(EIO);
    }
  }
  std::uint32_t version{};
  State state;
  if (!reader.u32(version) || (version != 1 && version != kFormatVersion) ||
      !reader.u64(state.term) || !reader.u64(state.latest_sequence) ||
      !reader.u64(state.next_inode) ||
      !reader.u64(state.next_generation) || state.term == 0 ||
      state.next_inode < 2 || state.next_generation < 2) {
    return Result<State>::failure(EIO);
  }

  std::uint64_t count{};
  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t number{};
    std::uint64_t version_count{};
    if (!reader.u64(number) || !reader.u64(version_count) ||
        version_count == 0 || version_count > kMaximumCollectionEntries) {
      return Result<State>::failure(EIO);
    }
    std::vector<InodeVersion> versions;
    versions.reserve(static_cast<std::size_t>(version_count));
    for (std::uint64_t item = 0; item < version_count; ++item) {
      InodeVersion inode_version;
      if (!reader.u64(inode_version.sequence) ||
          !reader.inode(inode_version.inode, version) ||
          inode_version.inode.handle.inode != number) {
        return Result<State>::failure(EIO);
      }
      versions.push_back(inode_version);
    }
    if (!valid_version_order(versions, state.latest_sequence) ||
        !state.inodes.emplace(number, std::move(versions)).second) {
      return Result<State>::failure(EIO);
    }
  }

  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    DentryKey key;
    std::uint64_t version_count{};
    if (!reader.u64(key.parent) ||
        !reader.string(key.name, kMaximumNameBytes) ||
        validate_name(key.name) != 0 || !reader.u64(version_count) ||
        version_count == 0 || version_count > kMaximumCollectionEntries) {
      return Result<State>::failure(EIO);
    }
    std::vector<DentryVersion> versions;
    versions.reserve(static_cast<std::size_t>(version_count));
    RaftSequence previous{};
    for (std::uint64_t item = 0; item < version_count; ++item) {
      DentryVersion dentry_version;
      std::uint8_t present{};
      if (!reader.u64(dentry_version.sequence) ||
          dentry_version.sequence > state.latest_sequence ||
          (item != 0 && dentry_version.sequence <= previous) ||
          !reader.u8(present) || present > 1) {
        return Result<State>::failure(EIO);
      }
      if (present != 0) {
        InodeHandle child;
        if (!reader.handle(child) || child.inode == 0 ||
            child.generation == 0) {
          return Result<State>::failure(EIO);
        }
        dentry_version.child = child;
      }
      previous = dentry_version.sequence;
      versions.push_back(dentry_version);
    }
    if (!state.dentries.emplace(std::move(key), std::move(versions)).second) {
      return Result<State>::failure(EIO);
    }
  }

  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    RequestId request;
    StoredResult result;
    std::uint8_t kind{};
    std::uint32_t error{};
    if (!reader.request(request) || request.sequence == 0 ||
        !reader.u8(kind) || kind > static_cast<std::uint8_t>(StoredKind::update) ||
        !reader.bytes(result.fingerprint, 2048) ||
        !reader.u32(error) || !reader.u64(result.sequence) ||
        result.sequence == 0 || result.sequence > state.latest_sequence ||
        !reader.inode(result.inode, version)) {
      return Result<State>::failure(EIO);
    }
    result.kind = static_cast<StoredKind>(kind);
    result.error = static_cast<int>(error);
    if (!state.results.emplace(request, std::move(result)).second) {
      return Result<State>::failure(EIO);
    }
  }

  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    ClientId client;
    std::uint64_t highest{};
    if (!reader.client(client) || !reader.u64(highest) || highest == 0 ||
        !state.client_highest.emplace(client, highest).second) {
      return Result<State>::failure(EIO);
    }
  }
  if (!reader.finished()) return Result<State>::failure(EIO);

  const auto root = state.inodes.find(kRoot.inode);
  if (root == state.inodes.end() || root->second.front().sequence != 0 ||
      root->second.front().inode.handle != kRoot ||
      root->second.front().inode.kind != InodeKind::directory) {
    return Result<State>::failure(EIO);
  }
  for (const auto& [request, result] : state.results) {
    const auto highest = state.client_highest.find(request.client);
    if (highest == state.client_highest.end() ||
        highest->second < request.sequence || result.fingerprint.empty()) {
      return Result<State>::failure(EIO);
    }
  }
  return Result<State>::success(std::move(state));
}

State initial_state(RaftTerm term) {
  State state;
  state.term = term;
  Inode root;
  root.handle = kRoot;
  root.kind = InodeKind::directory;
  root.mode = 0755;
  root.nlink = 2;
  root.directory_generation = 1;
  state.inodes.emplace(kRoot.inode,
                       std::vector<InodeVersion>{{0, root}});
  return state;
}

template <class T>
MutationResult<T> transient_failure(int error) {
  MutationResult<T> result;
  result.error = error;
  return result;
}

MutationResult<VersionedInode> replayed_result(const StoredResult& stored) {
  return {{stored.inode, stored.sequence, stored.sequence}, stored.error,
          stored.sequence, true};
}

int validate_request_sequence(const State& state, RequestId request) {
  if (request.sequence == 0) return EINVAL;
  const auto found = state.client_highest.find(request.client);
  const std::uint64_t highest =
      found == state.client_highest.end() ? 0 : found->second;
  if (highest == std::numeric_limits<std::uint64_t>::max() ||
      request.sequence != highest + 1) {
    return EPROTO;
  }
  return 0;
}

}  // namespace

void register_crc32c_provider(Crc32cProviderFn fn) noexcept {
  g_crc32c_provider.store(fn, std::memory_order_release);
}

struct MemoryStorage::Impl {
  mutable std::mutex mutex;
  Bytes bytes;
  int next_error{};
};

MemoryStorage::MemoryStorage() : impl_(std::make_shared<Impl>()) {}

MemoryStorage::MemoryStorage(Bytes bytes) : MemoryStorage() {
  impl_->bytes = std::move(bytes);
}

MemoryStorage::~MemoryStorage() = default;

Result<Bytes> MemoryStorage::load() const {
  std::lock_guard lock(impl_->mutex);
  return Result<Bytes>::success(impl_->bytes);
}

int MemoryStorage::replace(std::span<const std::byte> bytes) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->next_error != 0) {
    const int error = impl_->next_error;
    impl_->next_error = 0;
    return error;
  }
  impl_->bytes.assign(bytes.begin(), bytes.end());
  return 0;
}

Bytes MemoryStorage::bytes() const {
  std::lock_guard lock(impl_->mutex);
  return impl_->bytes;
}

void MemoryStorage::fail_next_replace(int error) {
  std::lock_guard lock(impl_->mutex);
  impl_->next_error = error > 0 ? error : EIO;
}

struct MvccNamespace::Impl {
  std::shared_ptr<Storage> storage;
  mutable std::mutex mutex;
  State state;
};

MvccNamespace::MvccNamespace(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

MvccNamespace::~MvccNamespace() = default;

Result<std::shared_ptr<MvccNamespace>> MvccNamespace::open(
    std::shared_ptr<Storage> storage, RaftTerm initial_term) {
  if (!storage || initial_term == 0) {
    return Result<std::shared_ptr<MvccNamespace>>::failure(EINVAL);
  }
  auto loaded = storage->load();
  if (!loaded) {
    return Result<std::shared_ptr<MvccNamespace>>::failure(loaded.error());
  }

  State state;
  if (loaded.value().empty()) {
    state = initial_state(initial_term);
    const Bytes encoded = encode_state(state);
    const int error = storage->replace(encoded);
    if (error != 0) {
      return Result<std::shared_ptr<MvccNamespace>>::failure(error);
    }
  } else {
    auto decoded = decode_state(loaded.value());
    if (!decoded) {
      return Result<std::shared_ptr<MvccNamespace>>::failure(decoded.error());
    }
    state = std::move(decoded).value();
  }

  auto impl = std::make_unique<Impl>();
  impl->storage = std::move(storage);
  impl->state = std::move(state);
  return Result<std::shared_ptr<MvccNamespace>>::success(
      std::shared_ptr<MvccNamespace>(new MvccNamespace(std::move(impl))));
}

InodeHandle MvccNamespace::root() const noexcept { return kRoot; }

RaftTerm MvccNamespace::leader_term() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.term;
}

RaftSequence MvccNamespace::latest_sequence() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.latest_sequence;
}

Snapshot MvccNamespace::snapshot() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return {impl_->state.latest_sequence};
}

int MvccNamespace::elect(RaftTerm term) {
  std::lock_guard lock(impl_->mutex);
  if (term == 0 || term < impl_->state.term) return EINVAL;
  if (term == impl_->state.term) return 0;
  State staged = impl_->state;
  staged.term = term;
  const Bytes encoded = encode_state(staged);
  const int error = impl_->storage->replace(encoded);
  if (error != 0) return error;
  impl_->state = std::move(staged);
  return 0;
}

MutationResult<VersionedInode> MvccNamespace::create(
    RaftTerm term, const CreateCommand& command) {
  return create_at(term, std::nullopt, command);
}

MutationResult<VersionedInode> MvccNamespace::apply_create(
    RaftTerm term, RaftSequence committed_sequence,
    const CreateCommand& command) {
  return create_at(term, committed_sequence, command);
}

MutationResult<VersionedInode> MvccNamespace::create_at(
    RaftTerm term, std::optional<RaftSequence> committed_sequence,
    const CreateCommand& command) {
  const Bytes fingerprint = create_fingerprint(command);
  std::lock_guard lock(impl_->mutex);

  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != StoredKind::create ||
        prior->second.fingerprint != fingerprint) {
      return transient_failure<VersionedInode>(EPROTO);
    }
    return replayed_result(prior->second);
  }
  if (term != impl_->state.term) {
    return transient_failure<VersionedInode>(EAGAIN);
  }
  const int request_error =
      validate_request_sequence(impl_->state, command.request);
  if (request_error != 0) {
    return transient_failure<VersionedInode>(request_error);
  }
  if (impl_->state.latest_sequence ==
      std::numeric_limits<RaftSequence>::max()) {
    return transient_failure<VersionedInode>(EOVERFLOW);
  }
  if (committed_sequence &&
      *committed_sequence <= impl_->state.latest_sequence) {
    return transient_failure<VersionedInode>(ERANGE);
  }

  State staged = impl_->state;
  const RaftSequence sequence =
      committed_sequence.value_or(staged.latest_sequence + 1);
  staged.latest_sequence = sequence;
  int error = validate_name(command.name);
  Inode created;
  if (error == 0 && command.inode.data_generation == 0) error = EINVAL;
  if (error == 0 && command.inode.kind != InodeKind::regular &&
      command.inode.kind != InodeKind::directory) {
    error = EINVAL;
  }
  if (error == 0 && command.inode.kind == InodeKind::directory &&
      command.inode.size != 0) {
    error = EINVAL;
  }

  const InodeVersion* parent_version = nullptr;
  if (error == 0) {
    parent_version = inode_at(staged, command.parent.inode,
                              impl_->state.latest_sequence);
    if (parent_version == nullptr ||
        parent_version->inode.handle != command.parent) {
      error = ESTALE;
    } else if (parent_version->inode.kind != InodeKind::directory) {
      error = ENOTDIR;
    } else if (command.expected_parent_version &&
               *command.expected_parent_version != parent_version->sequence) {
      error = EAGAIN;
    }
  }

  const DentryKey key{command.parent.inode, command.name};
  if (error == 0) {
    const DentryVersion* current =
        dentry_at(staged, key, impl_->state.latest_sequence);
    if (current != nullptr && current->child) error = EEXIST;
  }

  constexpr std::uint64_t maximum =
      std::numeric_limits<std::uint64_t>::max();
  if (error == 0 &&
      (staged.next_inode > kCanonicalInodeMax ||
       staged.next_generation == maximum ||
       parent_version->inode.attribute_generation == maximum ||
       parent_version->inode.directory_generation == maximum ||
       (command.inode.kind == InodeKind::directory &&
        parent_version->inode.nlink == maximum))) {
    error = EOVERFLOW;
  }

  if (error == 0) {
    created.handle = {staged.next_inode++, staged.next_generation++};
    created.kind = command.inode.kind;
    created.mode = command.inode.mode;
    created.uid = command.inode.uid;
    created.gid = command.inode.gid;
    created.nlink = command.inode.kind == InodeKind::directory ? 2 : 1;
    created.size = command.inode.size;
    created.data_generation = command.inode.data_generation;
    created.directory_generation =
        command.inode.kind == InodeKind::directory ? 1 : 0;
    created.changed_sequence = sequence;

    Inode parent = parent_version->inode;
    ++parent.attribute_generation;
    ++parent.directory_generation;
    if (created.kind == InodeKind::directory) ++parent.nlink;
    parent.changed_sequence = sequence;
    staged.inodes.at(parent.handle.inode).push_back({sequence, parent});
    staged.inodes.emplace(created.handle.inode,
                          std::vector<InodeVersion>{{sequence, created}});
    staged.dentries[key].push_back(
        {sequence, std::optional<InodeHandle>{created.handle}});
  }

  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{StoredKind::create, fingerprint, error, sequence, created});
  const Bytes encoded = encode_state(staged);
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) {
    return transient_failure<VersionedInode>(storage_error);
  }
  impl_->state = std::move(staged);
  return {{created, sequence, sequence}, error, sequence, false};
}

MutationResult<VersionedInode> MvccNamespace::update(
    RaftTerm term, const UpdateCommand& command) {
  return update_at(term, std::nullopt, command);
}

MutationResult<VersionedInode> MvccNamespace::apply_update(
    RaftTerm term, RaftSequence committed_sequence,
    const UpdateCommand& command) {
  return update_at(term, committed_sequence, command);
}

MutationResult<VersionedInode> MvccNamespace::update_at(
    RaftTerm term, std::optional<RaftSequence> committed_sequence,
    const UpdateCommand& command) {
  const Bytes fingerprint = update_fingerprint(command);
  std::lock_guard lock(impl_->mutex);

  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != StoredKind::update ||
        prior->second.fingerprint != fingerprint) {
      return transient_failure<VersionedInode>(EPROTO);
    }
    return replayed_result(prior->second);
  }
  if (term != impl_->state.term) {
    return transient_failure<VersionedInode>(EAGAIN);
  }
  const int request_error =
      validate_request_sequence(impl_->state, command.request);
  if (request_error != 0) {
    return transient_failure<VersionedInode>(request_error);
  }
  if (impl_->state.latest_sequence ==
      std::numeric_limits<RaftSequence>::max()) {
    return transient_failure<VersionedInode>(EOVERFLOW);
  }
  if (committed_sequence &&
      *committed_sequence <= impl_->state.latest_sequence) {
    return transient_failure<VersionedInode>(ERANGE);
  }

  State staged = impl_->state;
  const RaftSequence sequence =
      committed_sequence.value_or(staged.latest_sequence + 1);
  staged.latest_sequence = sequence;
  int error = 0;
  Inode updated;
  const bool empty = !command.mode && !command.uid && !command.gid &&
                     !command.size && !command.data_generation;
  if (empty) error = EINVAL;
  const InodeVersion* current = nullptr;
  if (error == 0) {
    current = inode_at(staged, command.inode.inode,
                       impl_->state.latest_sequence);
    if (current == nullptr || current->inode.handle != command.inode) {
      error = ESTALE;
    } else if (current->sequence != command.expected_version) {
      error = EAGAIN;
    } else if (command.data_generation &&
               (*command.data_generation == 0 ||
                *command.data_generation < current->inode.data_generation)) {
      error = EINVAL;
    } else if (current->inode.attribute_generation ==
               std::numeric_limits<std::uint64_t>::max()) {
      error = EOVERFLOW;
    }
  }

  if (error == 0) {
    updated = current->inode;
    if (command.mode) updated.mode = *command.mode;
    if (command.uid) updated.uid = *command.uid;
    if (command.gid) updated.gid = *command.gid;
    if (command.size) updated.size = *command.size;
    if (command.data_generation) {
      updated.data_generation = *command.data_generation;
    }
    ++updated.attribute_generation;
    updated.changed_sequence = sequence;
    staged.inodes.at(updated.handle.inode).push_back({sequence, updated});
  }

  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{StoredKind::update, fingerprint, error, sequence, updated});
  const Bytes encoded = encode_state(staged);
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) {
    return transient_failure<VersionedInode>(storage_error);
  }
  impl_->state = std::move(staged);
  return {{updated, sequence, sequence}, error, sequence, false};
}

Result<VersionedInode> MvccNamespace::lookup(InodeHandle parent,
                                             std::string_view name) const {
  std::lock_guard lock(impl_->mutex);
  const RaftSequence sequence = impl_->state.latest_sequence;
  const int name_error = validate_name(name);
  if (name_error != 0) return Result<VersionedInode>::failure(name_error);
  auto parent_result = getattr_at(impl_->state, parent, sequence);
  if (!parent_result) return parent_result;
  if (parent_result.value().inode.kind != InodeKind::directory) {
    return Result<VersionedInode>::failure(ENOTDIR);
  }
  const DentryVersion* dentry =
      dentry_at(impl_->state, {parent.inode, std::string(name)}, sequence);
  if (dentry == nullptr || !dentry->child) {
    return Result<VersionedInode>::failure(ENOENT);
  }
  return getattr_at(impl_->state, *dentry->child, sequence);
}

Result<VersionedInode> MvccNamespace::lookup(InodeHandle parent,
                                             std::string_view name,
                                             Snapshot snapshot_value) const {
  std::lock_guard lock(impl_->mutex);
  if (snapshot_value.sequence > impl_->state.latest_sequence) {
    return Result<VersionedInode>::failure(EINVAL);
  }
  const int name_error = validate_name(name);
  if (name_error != 0) return Result<VersionedInode>::failure(name_error);
  auto parent_result =
      getattr_at(impl_->state, parent, snapshot_value.sequence);
  if (!parent_result) return parent_result;
  if (parent_result.value().inode.kind != InodeKind::directory) {
    return Result<VersionedInode>::failure(ENOTDIR);
  }
  const DentryVersion* dentry = dentry_at(
      impl_->state, {parent.inode, std::string(name)}, snapshot_value.sequence);
  if (dentry == nullptr || !dentry->child) {
    return Result<VersionedInode>::failure(ENOENT);
  }
  return getattr_at(impl_->state, *dentry->child, snapshot_value.sequence);
}

Result<VersionedInode> MvccNamespace::getattr(InodeHandle inode) const {
  std::lock_guard lock(impl_->mutex);
  return getattr_at(impl_->state, inode, impl_->state.latest_sequence);
}

Result<VersionedInode> MvccNamespace::getattr(
    InodeHandle inode, Snapshot snapshot_value) const {
  std::lock_guard lock(impl_->mutex);
  if (snapshot_value.sequence > impl_->state.latest_sequence) {
    return Result<VersionedInode>::failure(EINVAL);
  }
  return getattr_at(impl_->state, inode, snapshot_value.sequence);
}

Result<VersionedInode> MvccNamespace::getattr(std::uint64_t inode) const {
  std::lock_guard lock(impl_->mutex);
  const InodeVersion* version =
      inode_at(impl_->state, inode, impl_->state.latest_sequence);
  if (version == nullptr) return Result<VersionedInode>::failure(ENOENT);
  return Result<VersionedInode>::success(
      {version->inode, version->sequence, impl_->state.latest_sequence});
}

}  // namespace harnessfs::namespace_core
