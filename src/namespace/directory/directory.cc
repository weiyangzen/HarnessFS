#include <harnessfs/namespace/directory/directory.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <span>
#include <utility>

namespace harnessfs::namespace_directory {
namespace {

constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'D', 'I'};
constexpr std::uint32_t kFormatVersion = 1;
constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumPageEntries = 4096;
constexpr std::size_t kMaximumCollectionEntries = 1U << 20;
constexpr std::size_t kMaximumFingerprintBytes = 1024;

template <class T>
namespace_core::Result<T> failure(int error) {
  return namespace_core::Result<T>::failure(error);
}

struct ByteLess {
  bool operator()(const std::string& left, const std::string& right) const {
    return std::lexicographical_compare(
        left.begin(), left.end(), right.begin(), right.end(),
        [](char a, char b) {
          return static_cast<unsigned char>(a) <
                 static_cast<unsigned char>(b);
        });
  }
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
  std::uint64_t value = 1469598103934665603ULL;
  for (const std::byte byte : bytes) {
    value ^= std::to_integer<std::uint8_t>(byte);
    value *= 1099511628211ULL;
  }
  return value;
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(static_cast<std::byte>(value)); }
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
  void cluster(namespace_handles::ClusterId value) { raw(value.bytes); }
  void handle(FileHandle value) {
    cluster(value.cluster);
    u64(value.inode);
    u64(value.generation);
  }
  void client(namespace_core::ClientId value) { raw(value.bytes); }
  void request(RequestId value) {
    client(value.client);
    u64(value.sequence);
  }
  void string(std::string_view value) {
    u64(value.size());
    for (const unsigned char byte : value) u8(byte);
  }
  void bytes(std::span<const std::byte> value) {
    u64(value.size());
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void entry(const DirectoryEntry& value) {
    string(value.name);
    handle(value.handle);
    u8(static_cast<std::uint8_t>(value.kind));
  }
  [[nodiscard]] const namespace_core::Bytes& view() const noexcept {
    return bytes_;
  }
  [[nodiscard]] namespace_core::Bytes take() && { return std::move(bytes_); }

 private:
  namespace_core::Bytes bytes_;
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
  bool cluster(namespace_handles::ClusterId& value) {
    for (std::uint8_t& byte : value.bytes) {
      if (!u8(byte)) return false;
    }
    return true;
  }
  bool handle(FileHandle& value) {
    return cluster(value.cluster) && u64(value.inode) && u64(value.generation);
  }
  bool client(namespace_core::ClientId& value) {
    for (std::uint8_t& byte : value.bytes) {
      if (!u8(byte)) return false;
    }
    return true;
  }
  bool request(RequestId& value) {
    return client(value.client) && u64(value.sequence);
  }
  bool string(std::string& value, std::size_t maximum) {
    std::uint64_t size{};
    if (!u64(size) || size > maximum || size > limit_ - position_) return false;
    value.clear();
    value.reserve(static_cast<std::size_t>(size));
    for (std::uint64_t index = 0; index < size; ++index) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value.push_back(static_cast<char>(byte));
    }
    return true;
  }
  bool bytes(namespace_core::Bytes& value, std::size_t maximum) {
    std::uint64_t size{};
    if (!u64(size) || size > maximum || size > limit_ - position_) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                 bytes_.begin() +
                     static_cast<std::ptrdiff_t>(position_ + size));
    position_ += static_cast<std::size_t>(size);
    return true;
  }
  bool entry(DirectoryEntry& value) {
    std::uint8_t kind{};
    if (!string(value.name, kMaximumNameBytes) || !handle(value.handle) ||
        !u8(kind) || kind > static_cast<std::uint8_t>(EntryKind::symlink)) {
      return false;
    }
    value.kind = static_cast<EntryKind>(kind);
    return true;
  }
  [[nodiscard]] bool finished() const noexcept { return position_ == limit_; }

 private:
  std::span<const std::byte> bytes_;
  std::size_t limit_{};
  std::size_t position_{};
};

enum class StoredKind : std::uint8_t {
  install,
  retire,
  put,
  erase,
  fsync,
};

using EntryMap = std::map<std::string, DirectoryEntry, ByteLess>;

struct DirectoryVersion {
  NamespaceSequence sequence{};
  FileHandle handle{};
  std::uint64_t directory_generation{};
  bool live{};
  EntryMap entries;
};

struct StoredResult {
  StoredKind kind{StoredKind::install};
  namespace_core::Bytes fingerprint;
  int error{};
  NamespaceSequence sequence{};
};

struct ClientDirectoryKey {
  namespace_core::ClientId client{};
  FileHandle directory{};
  friend bool operator==(const ClientDirectoryKey&,
                         const ClientDirectoryKey&) = default;
  friend auto operator<=>(const ClientDirectoryKey&,
                          const ClientDirectoryKey&) = default;
};

struct State {
  FileHandle root{};
  NamespaceSequence latest_sequence{};
  NamespaceSequence cookie_floor{};
  std::uint64_t authenticator_key{};
  std::map<std::uint64_t, std::vector<DirectoryVersion>> directories;
  std::map<RequestId, StoredResult> results;
  std::map<namespace_core::ClientId, std::uint64_t> client_highest;
  std::map<ClientDirectoryKey, NamespaceSequence> local_mutations;
  std::map<FileHandle, NamespaceSequence> durable;
};

const DirectoryVersion* version_at(const State& state, std::uint64_t inode,
                                   NamespaceSequence sequence) {
  const auto found = state.directories.find(inode);
  if (found == state.directories.end()) return nullptr;
  const auto version = std::upper_bound(
      found->second.begin(), found->second.end(), sequence,
      [](NamespaceSequence target, const DirectoryVersion& candidate) {
        return target < candidate.sequence;
      });
  return version == found->second.begin() ? nullptr : &*std::prev(version);
}

const DirectoryVersion* current_version(const State& state,
                                        FileHandle directory) {
  const DirectoryVersion* version =
      version_at(state, directory.inode, state.latest_sequence);
  return version != nullptr && version->live && version->handle == directory
             ? version
             : nullptr;
}

namespace_core::Bytes encode_state(const State& state) {
  Writer writer;
  writer.raw(kMagic);
  writer.u32(kFormatVersion);
  writer.handle(state.root);
  writer.u64(state.latest_sequence);
  writer.u64(state.cookie_floor);
  writer.u64(state.authenticator_key);
  writer.u64(state.directories.size());
  for (const auto& [inode, versions] : state.directories) {
    writer.u64(inode);
    writer.u64(versions.size());
    for (const DirectoryVersion& version : versions) {
      writer.u64(version.sequence);
      writer.handle(version.handle);
      writer.u64(version.directory_generation);
      writer.u8(version.live ? 1 : 0);
      writer.u64(version.entries.size());
      for (const auto& [name, entry] : version.entries) {
        (void)name;
        writer.entry(entry);
      }
    }
  }
  writer.u64(state.results.size());
  for (const auto& [request, result] : state.results) {
    writer.request(request);
    writer.u8(static_cast<std::uint8_t>(result.kind));
    writer.bytes(result.fingerprint);
    writer.u32(static_cast<std::uint32_t>(result.error));
    writer.u64(result.sequence);
  }
  writer.u64(state.client_highest.size());
  for (const auto& [client, highest] : state.client_highest) {
    writer.client(client);
    writer.u64(highest);
  }
  writer.u64(state.local_mutations.size());
  for (const auto& [key, sequence] : state.local_mutations) {
    writer.client(key.client);
    writer.handle(key.directory);
    writer.u64(sequence);
  }
  writer.u64(state.durable.size());
  for (const auto& [directory, sequence] : state.durable) {
    writer.handle(directory);
    writer.u64(sequence);
  }
  writer.u64(checksum(writer.view()));
  return std::move(writer).take();
}

namespace_core::Result<State> decode_state(std::span<const std::byte> bytes) {
  if (bytes.size() < kMagic.size() + sizeof(std::uint32_t) +
                         sizeof(std::uint64_t)) {
    return failure<State>(EIO);
  }
  const std::size_t payload_size = bytes.size() - sizeof(std::uint64_t);
  std::uint64_t stored_checksum{};
  for (std::size_t index = payload_size; index < bytes.size(); ++index) {
    stored_checksum =
        (stored_checksum << 8U) | std::to_integer<std::uint8_t>(bytes[index]);
  }
  if (checksum(bytes.first(payload_size)) != stored_checksum) {
    return failure<State>(EIO);
  }
  Reader reader(bytes, payload_size);
  for (const std::uint8_t expected : kMagic) {
    std::uint8_t actual{};
    if (!reader.u8(actual) || actual != expected) return failure<State>(EIO);
  }
  std::uint32_t format{};
  State state;
  if (!reader.u32(format) || format != kFormatVersion ||
      !reader.handle(state.root) ||
      !namespace_handles::structurally_valid(state.root) ||
      !reader.u64(state.latest_sequence) || !reader.u64(state.cookie_floor) ||
      state.cookie_floor > state.latest_sequence +
                               (state.latest_sequence !=
                                std::numeric_limits<NamespaceSequence>::max()) ||
      !reader.u64(state.authenticator_key) || state.authenticator_key == 0) {
    return failure<State>(EIO);
  }
  std::uint64_t count{};
  if (!reader.u64(count) || count == 0 ||
      count > kMaximumCollectionEntries) {
    return failure<State>(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t inode{};
    std::uint64_t version_count{};
    if (!reader.u64(inode) || inode == 0 || !reader.u64(version_count) ||
        version_count == 0 || version_count > kMaximumCollectionEntries) {
      return failure<State>(EIO);
    }
    std::vector<DirectoryVersion> versions;
    versions.reserve(static_cast<std::size_t>(version_count));
    NamespaceSequence previous{};
    bool first = true;
    for (std::uint64_t version_index = 0; version_index < version_count;
         ++version_index) {
      DirectoryVersion version;
      std::uint8_t live{};
      std::uint64_t entry_count{};
      if (!reader.u64(version.sequence) ||
          (!first && version.sequence <= previous) ||
          version.sequence > state.latest_sequence ||
          !reader.handle(version.handle) || version.handle.inode != inode ||
          version.handle.cluster != state.root.cluster ||
          !namespace_handles::structurally_valid(version.handle) ||
          !reader.u64(version.directory_generation) ||
          version.directory_generation == 0 || !reader.u8(live) || live > 1 ||
          !reader.u64(entry_count) ||
          entry_count > kMaximumCollectionEntries) {
        return failure<State>(EIO);
      }
      version.live = live != 0;
      for (std::uint64_t entry_index = 0; entry_index < entry_count;
           ++entry_index) {
        DirectoryEntry entry;
        if (!reader.entry(entry) || validate_name(entry.name) != 0 ||
            !namespace_handles::structurally_valid(entry.handle) ||
            entry.handle.cluster != state.root.cluster ||
            !version.entries.emplace(entry.name, std::move(entry)).second) {
          return failure<State>(EIO);
        }
      }
      if (!version.live && !version.entries.empty()) return failure<State>(EIO);
      previous = version.sequence;
      first = false;
      versions.push_back(std::move(version));
    }
    if (!state.directories.emplace(inode, std::move(versions)).second) {
      return failure<State>(EIO);
    }
  }
  const DirectoryVersion* root = version_at(state, state.root.inode, 0);
  if (root == nullptr || !root->live || root->handle != state.root) {
    return failure<State>(EIO);
  }

  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return failure<State>(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    RequestId request;
    StoredResult result;
    std::uint8_t kind{};
    std::uint32_t error{};
    if (!reader.request(request) || request.sequence == 0 || !reader.u8(kind) ||
        kind > static_cast<std::uint8_t>(StoredKind::fsync) ||
        !reader.bytes(result.fingerprint, kMaximumFingerprintBytes) ||
        !reader.u32(error) || !reader.u64(result.sequence)) {
      return failure<State>(EIO);
    }
    result.kind = static_cast<StoredKind>(kind);
    result.error = static_cast<int>(error);
    if (!state.results.emplace(request, std::move(result)).second) {
      return failure<State>(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return failure<State>(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    namespace_core::ClientId client;
    std::uint64_t highest{};
    if (!reader.client(client) || !reader.u64(highest) || highest == 0 ||
        !state.client_highest.emplace(client, highest).second) {
      return failure<State>(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return failure<State>(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    ClientDirectoryKey key;
    NamespaceSequence sequence{};
    if (!reader.client(key.client) || !reader.handle(key.directory) ||
        !namespace_handles::structurally_valid(key.directory) ||
        key.directory.cluster != state.root.cluster || !reader.u64(sequence) ||
        sequence == 0 || sequence > state.latest_sequence ||
        !state.local_mutations.emplace(key, sequence).second) {
      return failure<State>(EIO);
    }
    const DirectoryVersion* version =
        version_at(state, key.directory.inode, sequence);
    if (version == nullptr || !version->live ||
        version->handle != key.directory) {
      return failure<State>(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumCollectionEntries) {
    return failure<State>(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    FileHandle directory;
    NamespaceSequence sequence{};
    if (!reader.handle(directory) ||
        !namespace_handles::structurally_valid(directory) ||
        directory.cluster != state.root.cluster || !reader.u64(sequence) ||
        sequence > state.latest_sequence ||
        !state.durable.emplace(directory, sequence).second) {
      return failure<State>(EIO);
    }
    const DirectoryVersion* version =
        version_at(state, directory.inode, sequence);
    if (version == nullptr || !version->live || version->handle != directory) {
      return failure<State>(EIO);
    }
  }
  if (!reader.finished()) return failure<State>(EIO);
  for (const auto& [request, result] : state.results) {
    const auto highest = state.client_highest.find(request.client);
    if (highest == state.client_highest.end() ||
        highest->second < request.sequence ||
        result.sequence > state.latest_sequence) {
      return failure<State>(EIO);
    }
  }
  return namespace_core::Result<State>::success(std::move(state));
}

namespace_core::Bytes install_fingerprint(const InstallCommand& command) {
  Writer writer;
  writer.handle(command.directory);
  return std::move(writer).take();
}

namespace_core::Bytes retire_fingerprint(const RetireCommand& command) {
  Writer writer;
  writer.handle(command.directory);
  return std::move(writer).take();
}

namespace_core::Bytes put_fingerprint(const PutCommand& command) {
  Writer writer;
  writer.handle(command.directory);
  writer.entry(command.entry);
  writer.u8(command.replace ? 1 : 0);
  return std::move(writer).take();
}

namespace_core::Bytes erase_fingerprint(const EraseCommand& command) {
  Writer writer;
  writer.handle(command.directory);
  writer.string(command.name);
  writer.u8(command.expected.has_value() ? 1 : 0);
  if (command.expected) writer.handle(*command.expected);
  return std::move(writer).take();
}

namespace_core::Bytes fsync_fingerprint(const FsyncCommand& command) {
  Writer writer;
  writer.handle(command.directory);
  writer.u64(command.through_sequence);
  return std::move(writer).take();
}

std::uint64_t authentication(std::uint64_t key, std::uint8_t domain,
                             FileHandle directory, NamespaceSequence sequence,
                             std::uint64_t generation, std::uint64_t position) {
  Writer writer;
  writer.u64(key);
  writer.u8(domain);
  writer.handle(directory);
  writer.u64(sequence);
  writer.u64(generation);
  writer.u64(position);
  return checksum(writer.view());
}

DirectoryReceipt receipt_for(const State& state, FileHandle directory,
                             NamespaceSequence sequence,
                             std::uint64_t generation) {
  return {directory, sequence, generation,
          authentication(state.authenticator_key, 'R', directory, sequence,
                         generation, 0)};
}

std::vector<DirectoryEntry> entries_of(const DirectoryVersion& version) {
  std::vector<DirectoryEntry> entries;
  entries.reserve(version.entries.size());
  for (const auto& [name, entry] : version.entries) {
    (void)name;
    entries.push_back(entry);
  }
  return entries;
}

}  // namespace

struct DirectoryIndex::Impl {
  Impl(std::shared_ptr<namespace_core::Storage> value, State initial)
      : storage(std::move(value)), state(std::move(initial)) {}

  MutationResult apply(
      NamespaceSequence committed_sequence, RequestId request,
      StoredKind kind, namespace_core::Bytes fingerprint,
      const std::function<int(State&, NamespaceSequence)>& mutation) {
    std::lock_guard lock(mutex);
    const auto replay = state.results.find(request);
    if (replay != state.results.end()) {
      if (replay->second.kind != kind ||
          replay->second.fingerprint != fingerprint) {
        return {EPROTO, 0, false};
      }
      return {replay->second.error, replay->second.sequence, true};
    }
    if (request.sequence == 0) return {EINVAL, 0, false};
    const auto highest = state.client_highest.find(request.client);
    if (highest != state.client_highest.end() &&
        request.sequence <= highest->second) {
      return {EPROTO, 0, false};
    }
    if (committed_sequence == 0 || committed_sequence <= state.latest_sequence) {
      return {ERANGE, 0, false};
    }

    State candidate = state;
    const int error = mutation(candidate, committed_sequence);
    candidate.latest_sequence = committed_sequence;
    candidate.results.emplace(
        request, StoredResult{kind, std::move(fingerprint), error,
                              committed_sequence});
    candidate.client_highest.insert_or_assign(request.client, request.sequence);
    const namespace_core::Bytes encoded = encode_state(candidate);
    const int storage_error = storage->replace(encoded);
    if (storage_error != 0) return {storage_error, 0, false};
    state = std::move(candidate);
    return {error, committed_sequence, false};
  }

  std::shared_ptr<namespace_core::Storage> storage;
  mutable std::mutex mutex;
  State state;
};

namespace_core::Result<std::shared_ptr<DirectoryIndex>> DirectoryIndex::open(
    FileHandle root, std::shared_ptr<namespace_core::Storage> storage) {
  if (!namespace_handles::structurally_valid(root)) {
    return failure<std::shared_ptr<DirectoryIndex>>(EINVAL);
  }
  if (!storage) return failure<std::shared_ptr<DirectoryIndex>>(ENODEV);
  auto loaded = storage->load();
  if (!loaded) return failure<std::shared_ptr<DirectoryIndex>>(loaded.error());
  State state;
  if (loaded.value().empty()) {
    state.root = root;
    state.authenticator_key = checksum(namespace_handles::encode(root));
    if (state.authenticator_key == 0) state.authenticator_key = 1;
    state.directories[root.inode].push_back({0, root, 1, true, {}});
    const namespace_core::Bytes encoded = encode_state(state);
    const int error = storage->replace(encoded);
    if (error != 0) return failure<std::shared_ptr<DirectoryIndex>>(error);
  } else {
    auto decoded = decode_state(loaded.value());
    if (!decoded) {
      return failure<std::shared_ptr<DirectoryIndex>>(decoded.error());
    }
    state = std::move(decoded).value();
    if (state.root != root) {
      return failure<std::shared_ptr<DirectoryIndex>>(ESTALE);
    }
  }
  return namespace_core::Result<std::shared_ptr<DirectoryIndex>>::success(
      std::shared_ptr<DirectoryIndex>(new DirectoryIndex(std::make_unique<Impl>(
          std::move(storage), std::move(state)))));
}

DirectoryIndex::DirectoryIndex(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
DirectoryIndex::~DirectoryIndex() = default;

FileHandle DirectoryIndex::root() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.root;
}

NamespaceSequence DirectoryIndex::latest_sequence() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.latest_sequence;
}

MutationResult DirectoryIndex::apply_install(
    NamespaceSequence committed_sequence, const InstallCommand& command) {
  return impl_->apply(
      committed_sequence, command.request, StoredKind::install,
      install_fingerprint(command),
      [directory = command.directory](State& state, NamespaceSequence sequence) {
        if (!namespace_handles::structurally_valid(directory)) return EINVAL;
        if (directory.cluster != state.root.cluster) return ESTALE;
        const auto found = state.directories.find(directory.inode);
        if (found != state.directories.end()) {
          const DirectoryVersion& current = found->second.back();
          if (directory.generation < current.handle.generation) return ESTALE;
          if (directory.generation == current.handle.generation) {
            return current.live && current.handle == directory ? EEXIST : ESTALE;
          }
        }
        state.directories[directory.inode].push_back(
            {sequence, directory, 1, true, {}});
        return 0;
      });
}

MutationResult DirectoryIndex::apply_retire(
    NamespaceSequence committed_sequence, const RetireCommand& command) {
  return impl_->apply(
      committed_sequence, command.request, StoredKind::retire,
      retire_fingerprint(command),
      [directory = command.directory](State& state, NamespaceSequence sequence) {
        const DirectoryVersion* current = current_version(state, directory);
        if (current == nullptr) return ESTALE;
        state.directories[directory.inode].push_back(
            {sequence, directory, current->directory_generation + 1, false, {}});
        return 0;
      });
}

MutationResult DirectoryIndex::apply_put(
    NamespaceSequence committed_sequence, const PutCommand& command) {
  return impl_->apply(
      committed_sequence, command.request, StoredKind::put,
      put_fingerprint(command),
      [command](State& state, NamespaceSequence sequence) {
        const DirectoryVersion* current =
            current_version(state, command.directory);
        if (current == nullptr) return ESTALE;
        const int name_error = validate_name(command.entry.name);
        if (name_error != 0) return name_error;
        if (!namespace_handles::structurally_valid(command.entry.handle)) {
          return EINVAL;
        }
        if (static_cast<std::uint8_t>(command.entry.kind) >
            static_cast<std::uint8_t>(EntryKind::symlink)) {
          return EINVAL;
        }
        if (command.entry.handle.cluster != state.root.cluster) return ESTALE;
        const auto existing = current->entries.find(command.entry.name);
        if (existing != current->entries.end() && !command.replace) return EEXIST;
        DirectoryVersion next = *current;
        next.sequence = sequence;
        ++next.directory_generation;
        next.entries.insert_or_assign(command.entry.name, command.entry);
        state.directories[command.directory.inode].push_back(std::move(next));
        state.local_mutations.insert_or_assign(
            ClientDirectoryKey{command.request.client, command.directory},
            sequence);
        return 0;
      });
}

MutationResult DirectoryIndex::apply_erase(
    NamespaceSequence committed_sequence, const EraseCommand& command) {
  return impl_->apply(
      committed_sequence, command.request, StoredKind::erase,
      erase_fingerprint(command),
      [command](State& state, NamespaceSequence sequence) {
        const DirectoryVersion* current =
            current_version(state, command.directory);
        if (current == nullptr) return ESTALE;
        const int name_error = validate_name(command.name);
        if (name_error != 0) return name_error;
        const auto existing = current->entries.find(command.name);
        if (existing == current->entries.end()) return ENOENT;
        if (command.expected && existing->second.handle != *command.expected) {
          return ESTALE;
        }
        DirectoryVersion next = *current;
        next.sequence = sequence;
        ++next.directory_generation;
        next.entries.erase(command.name);
        state.directories[command.directory.inode].push_back(std::move(next));
        state.local_mutations.insert_or_assign(
            ClientDirectoryKey{command.request.client, command.directory},
            sequence);
        return 0;
      });
}

namespace_core::Result<DirectoryPage> DirectoryIndex::readdir(
    FileHandle directory, std::optional<DirectoryCookie> cookie,
    std::size_t limit) const {
  if (limit == 0 || limit > kMaximumPageEntries) {
    return failure<DirectoryPage>(EINVAL);
  }
  std::lock_guard lock(impl_->mutex);
  const State& state = impl_->state;
  if (!namespace_handles::structurally_valid(directory)) {
    return failure<DirectoryPage>(EINVAL);
  }
  if (current_version(state, directory) == nullptr) {
    return failure<DirectoryPage>(ESTALE);
  }

  NamespaceSequence snapshot_sequence = state.latest_sequence;
  std::uint64_t generation{};
  std::uint64_t position{};
  if (cookie) {
    const std::uint64_t expected = authentication(
        state.authenticator_key, 'C', cookie->directory,
        cookie->snapshot_sequence, cookie->directory_generation,
        cookie->position);
    if (cookie->directory != directory || cookie->authenticator != expected ||
        cookie->snapshot_sequence < state.cookie_floor ||
        cookie->snapshot_sequence > state.latest_sequence ||
        cookie->position == 0) {
      return failure<DirectoryPage>(ESTALE);
    }
    snapshot_sequence = cookie->snapshot_sequence;
    generation = cookie->directory_generation;
    position = cookie->position;
  }
  const DirectoryVersion* version =
      version_at(state, directory.inode, snapshot_sequence);
  if (version == nullptr || !version->live || version->handle != directory ||
      (cookie && version->directory_generation != generation) ||
      position > version->entries.size()) {
    return failure<DirectoryPage>(ESTALE);
  }
  generation = version->directory_generation;
  DirectoryPage page{directory, snapshot_sequence, generation, {}, std::nullopt};
  page.entries.reserve(
      std::min(limit, version->entries.size() - static_cast<std::size_t>(position)));
  auto entry = version->entries.begin();
  std::advance(entry, static_cast<std::ptrdiff_t>(position));
  while (entry != version->entries.end() && page.entries.size() < limit) {
    page.entries.push_back(entry->second);
    ++entry;
    ++position;
  }
  if (entry != version->entries.end()) {
    page.next_cookie = DirectoryCookie{
        directory,
        snapshot_sequence,
        generation,
        position,
        authentication(state.authenticator_key, 'C', directory,
                       snapshot_sequence, generation, position)};
  }
  return namespace_core::Result<DirectoryPage>::success(std::move(page));
}

FsyncResult DirectoryIndex::fsync(const FsyncCommand& command) {
  const namespace_core::Bytes fingerprint = fsync_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  const auto replay = impl_->state.results.find(command.request);
  if (replay != impl_->state.results.end()) {
    if (replay->second.kind != StoredKind::fsync ||
        replay->second.fingerprint != fingerprint) {
      return {{}, EPROTO, false};
    }
    if (replay->second.error != 0) {
      return {{}, replay->second.error, true};
    }
    const DirectoryVersion* version = version_at(
        impl_->state, command.directory.inode, replay->second.sequence);
    if (version == nullptr || !version->live ||
        version->handle != command.directory) {
      return {{}, EIO, true};
    }
    return {receipt_for(impl_->state, command.directory,
                        replay->second.sequence,
                        version->directory_generation),
            0, true};
  }
  if (command.request.sequence == 0) return {{}, EINVAL, false};
  const auto highest = impl_->state.client_highest.find(command.request.client);
  if (highest != impl_->state.client_highest.end() &&
      command.request.sequence <= highest->second) {
    return {{}, EPROTO, false};
  }

  State candidate = impl_->state;
  int error{};
  const DirectoryVersion* current =
      current_version(candidate, command.directory);
  const DirectoryVersion* requested = version_at(
      candidate, command.directory.inode, command.through_sequence);
  if (current == nullptr) {
    error = ESTALE;
  } else if (command.through_sequence > candidate.latest_sequence) {
    error = EAGAIN;
  } else if (requested == nullptr || !requested->live ||
             requested->handle != command.directory) {
    error = ESTALE;
  } else {
    const auto local = candidate.local_mutations.find(
        ClientDirectoryKey{command.request.client, command.directory});
    const auto durable = candidate.durable.find(command.directory);
    if (local != candidate.local_mutations.end() &&
        command.through_sequence < local->second) {
      error = EINVAL;
    } else if (durable != candidate.durable.end() &&
        command.through_sequence < durable->second) {
      error = EINVAL;
    } else {
      candidate.durable.insert_or_assign(command.directory,
                                         command.through_sequence);
    }
  }
  candidate.results.emplace(
      command.request,
      StoredResult{StoredKind::fsync, fingerprint, error,
                   error == 0 ? command.through_sequence : 0});
  candidate.client_highest.insert_or_assign(command.request.client,
                                            command.request.sequence);
  const namespace_core::Bytes encoded = encode_state(candidate);
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) return {{}, storage_error, false};
  impl_->state = std::move(candidate);
  if (error != 0) return {{}, error, false};
  const DirectoryVersion* durable_version = version_at(
      impl_->state, command.directory.inode, command.through_sequence);
  return {receipt_for(impl_->state, command.directory,
                      command.through_sequence,
                      durable_version->directory_generation),
          0, false};
}

namespace_core::Result<DirectorySnapshot> DirectoryIndex::recover(
    const DirectoryReceipt& receipt) const {
  std::lock_guard lock(impl_->mutex);
  const State& state = impl_->state;
  const std::uint64_t expected = authentication(
      state.authenticator_key, 'R', receipt.directory,
      receipt.namespace_sequence, receipt.directory_generation, 0);
  const auto durable = state.durable.find(receipt.directory);
  if (receipt.authenticator != expected || durable == state.durable.end() ||
      durable->second < receipt.namespace_sequence) {
    return failure<DirectorySnapshot>(ESTALE);
  }
  const DirectoryVersion* version = version_at(
      state, receipt.directory.inode, receipt.namespace_sequence);
  if (version == nullptr || !version->live ||
      version->handle != receipt.directory ||
      version->directory_generation != receipt.directory_generation) {
    return failure<DirectorySnapshot>(ESTALE);
  }
  return namespace_core::Result<DirectorySnapshot>::success(
      {receipt.directory, receipt.namespace_sequence,
       receipt.directory_generation, entries_of(*version)});
}

namespace_core::Result<NamespaceSequence> DirectoryIndex::durable_sequence(
    FileHandle directory) const {
  std::lock_guard lock(impl_->mutex);
  if (current_version(impl_->state, directory) == nullptr) {
    return failure<NamespaceSequence>(ESTALE);
  }
  const auto found = impl_->state.durable.find(directory);
  return namespace_core::Result<NamespaceSequence>::success(
      found == impl_->state.durable.end() ? 0 : found->second);
}

int DirectoryIndex::expire_cookies_before(NamespaceSequence sequence) {
  std::lock_guard lock(impl_->mutex);
  if (sequence < impl_->state.cookie_floor ||
      sequence > impl_->state.latest_sequence +
                     (impl_->state.latest_sequence !=
                      std::numeric_limits<NamespaceSequence>::max())) {
    return EINVAL;
  }
  State candidate = impl_->state;
  candidate.cookie_floor = sequence;
  const namespace_core::Bytes encoded = encode_state(candidate);
  const int error = impl_->storage->replace(encoded);
  if (error != 0) return error;
  impl_->state = std::move(candidate);
  return 0;
}

}  // namespace harnessfs::namespace_directory
