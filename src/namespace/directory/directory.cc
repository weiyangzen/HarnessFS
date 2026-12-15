#include <harnessfs/namespace/directory/directory.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/random.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <span>
#include <utility>

namespace harnessfs::namespace_directory {
namespace {

constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'D', 'I'};
constexpr std::uint32_t kFormatVersion = 2;
constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumPageEntries = 4096;
constexpr std::size_t kMaximumCollectionEntries = 1U << 20;
constexpr std::size_t kMaximumFingerprintBytes = 1024;
constexpr std::size_t kMasterKeyBytes = 32;
constexpr std::size_t kTrailerDigestBytes = 32;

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
  bool raw_exact(std::span<std::uint8_t> out) {
    for (std::uint8_t& byte : out) {
      if (!u8(byte)) return false;
    }
    return true;
  }
  bool cluster(namespace_handles::ClusterId& value) {
    return raw_exact(value.bytes);
  }
  bool handle(FileHandle& value) {
    return cluster(value.cluster) && u64(value.inode) && u64(value.generation);
  }
  bool client(namespace_core::ClientId& value) {
    return raw_exact(value.bytes);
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
  friend auto operator<=>(const ClientDirectoryKey&,
                          const ClientDirectoryKey&) = default;
};

struct State {
  FileHandle root{};
  NamespaceSequence latest_sequence{};
  NamespaceSequence cookie_floor{};
  bool has_internal_keyring{false};
  std::uint64_t current_key_epoch{0};
  std::array<std::uint8_t, kMasterKeyBytes> current_master_key{};
  bool has_previous_key{false};
  std::uint64_t previous_key_epoch{0};
  std::array<std::uint8_t, kMasterKeyBytes> previous_master_key{};
  std::map<std::uint64_t, std::vector<DirectoryVersion>> directories;
  std::map<RequestId, StoredResult> results;
  std::map<namespace_core::ClientId, std::uint64_t> client_highest;
  std::map<ClientDirectoryKey, NamespaceSequence> local_mutations;
  std::map<FileHandle, NamespaceSequence> durable;

  State() = default;
  State(const State&) = default;
  State& operator=(const State&) = default;
  State(State&& other) noexcept
      : root(other.root),
        latest_sequence(other.latest_sequence),
        cookie_floor(other.cookie_floor),
        has_internal_keyring(other.has_internal_keyring),
        current_key_epoch(other.current_key_epoch),
        current_master_key(other.current_master_key),
        has_previous_key(other.has_previous_key),
        previous_key_epoch(other.previous_key_epoch),
        previous_master_key(other.previous_master_key),
        directories(std::move(other.directories)),
        results(std::move(other.results)),
        client_highest(std::move(other.client_highest)),
        local_mutations(std::move(other.local_mutations)),
        durable(std::move(other.durable)) {
    other.cleanse_keys();
  }
  State& operator=(State&& other) noexcept {
    if (this != &other) {
      cleanse_keys();
      root = other.root;
      latest_sequence = other.latest_sequence;
      cookie_floor = other.cookie_floor;
      has_internal_keyring = other.has_internal_keyring;
      current_key_epoch = other.current_key_epoch;
      current_master_key = other.current_master_key;
      has_previous_key = other.has_previous_key;
      previous_key_epoch = other.previous_key_epoch;
      previous_master_key = other.previous_master_key;
      directories = std::move(other.directories);
      results = std::move(other.results);
      client_highest = std::move(other.client_highest);
      local_mutations = std::move(other.local_mutations);
      durable = std::move(other.durable);
      other.cleanse_keys();
    }
    return *this;
  }
  ~State() { cleanse_keys(); }

  void cleanse_keys() noexcept {
    platform::crypto::cleanse_memory(current_master_key.data(),
                                     current_master_key.size());
    platform::crypto::cleanse_memory(previous_master_key.data(),
                                     previous_master_key.size());
  }
};

struct ScopedBytesCleanse {
  namespace_core::Bytes& bytes;
  ~ScopedBytesCleanse() noexcept {
    if (!bytes.empty()) {
      platform::crypto::cleanse_memory(bytes.data(), bytes.size());
    }
  }
};

struct ScopedKeyArrayCleanse {
  std::array<std::uint8_t, kMasterKeyBytes>& bytes;
  ~ScopedKeyArrayCleanse() noexcept {
    platform::crypto::cleanse_memory(bytes.data(), bytes.size());
  }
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
  writer.u8(state.has_internal_keyring ? 1U : 0U);
  if (state.has_internal_keyring) {
    writer.u64(state.current_key_epoch);
    writer.raw(state.current_master_key);
    writer.u8(state.has_previous_key ? 1U : 0U);
    if (state.has_previous_key) {
      writer.u64(state.previous_key_epoch);
      writer.raw(state.previous_master_key);
    }
  }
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
  const auto digest = platform::crypto::blake3_256(writer.view());
  writer.raw(digest);
  return std::move(writer).take();
}

namespace_core::Result<State> decode_state(std::span<const std::byte> bytes) {
  if (bytes.size() <
      kMagic.size() + sizeof(std::uint32_t) + kTrailerDigestBytes) {
    return failure<State>(EIO);
  }
  const std::size_t payload_size = bytes.size() - kTrailerDigestBytes;
  const auto computed =
      platform::crypto::blake3_256(bytes.first(payload_size));
  std::array<std::uint8_t, kTrailerDigestBytes> stored{};
  for (std::size_t index = 0; index < kTrailerDigestBytes; ++index) {
    stored[index] = std::to_integer<std::uint8_t>(bytes[payload_size + index]);
  }
  if (!platform::crypto::constant_time_equal(computed, stored)) {
    return failure<State>(EIO);
  }
  Reader reader(bytes, payload_size);
  for (const std::uint8_t expected : kMagic) {
    std::uint8_t actual{};
    if (!reader.u8(actual) || actual != expected) return failure<State>(EIO);
  }
  std::uint32_t format{};
  State state;
  std::uint8_t has_internal{};
  if (!reader.u32(format) || format != kFormatVersion ||
      !reader.handle(state.root) ||
      !namespace_handles::structurally_valid(state.root) ||
      !reader.u64(state.latest_sequence) || !reader.u64(state.cookie_floor) ||
      state.cookie_floor > state.latest_sequence +
                               (state.latest_sequence !=
                                std::numeric_limits<NamespaceSequence>::max()) ||
      !reader.u8(has_internal) || has_internal > 1U) {
    return failure<State>(EIO);
  }
  state.has_internal_keyring = (has_internal == 1U);
  if (state.has_internal_keyring) {
    std::uint8_t has_prev{};
    if (!reader.u64(state.current_key_epoch) ||
        state.current_key_epoch == 0 ||
        !reader.raw_exact(state.current_master_key) ||
        platform::cluster::is_all_zero(state.current_master_key) ||
        !reader.u8(has_prev) || has_prev > 1U) {
      return failure<State>(EIO);
    }
    state.has_previous_key = (has_prev == 1U);
    if (state.has_previous_key) {
      if (!reader.u64(state.previous_key_epoch) ||
          state.previous_key_epoch == 0 ||
          state.previous_key_epoch >= state.current_key_epoch ||
          !reader.raw_exact(state.previous_master_key) ||
          platform::cluster::is_all_zero(state.previous_master_key)) {
        return failure<State>(EIO);
      }
    }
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

platform::cluster::DirectoryAuthInput cookie_auth_input(
    FileHandle directory, std::uint64_t key_epoch, NamespaceSequence sequence,
    std::uint64_t generation, std::uint64_t position) noexcept {
  return platform::cluster::DirectoryAuthInput{
      .cluster_id = directory.cluster.bytes,
      .key_epoch = key_epoch,
      .dir_ino = directory.inode,
      .sequence = sequence,
      .generation = generation,
      .position = position,
  };
}

namespace_core::Result<DirectoryCookie> make_cookie(
    const platform::cluster::HandleKeyRing& keyring, FileHandle directory,
    NamespaceSequence sequence, std::uint64_t generation,
    std::uint64_t position) {
  const auto epoch = keyring.current_epoch();
  if (!epoch.has_value()) {
    return failure<DirectoryCookie>(EAGAIN);
  }
  const auto input =
      cookie_auth_input(directory, *epoch, sequence, generation, position);
  const auto tag = keyring.sign_directory_cookie(input);
  if (!tag) {
    return failure<DirectoryCookie>(
        tag.error().sys_errno != 0 ? tag.error().sys_errno : EIO);
  }
  return namespace_core::Result<DirectoryCookie>::success(DirectoryCookie{
      directory, sequence, generation, position, *epoch, tag.value()});
}

int verify_cookie(const platform::cluster::HandleKeyRing& keyring,
                  const DirectoryCookie& cookie) {
  const auto input = cookie_auth_input(
      cookie.directory, cookie.key_epoch, cookie.snapshot_sequence,
      cookie.directory_generation, cookie.position);
  const auto st = keyring.verify_directory_cookie(input, cookie.authenticator);
  if (!st) {
    return ESTALE;
  }
  return 0;
}

namespace_core::Result<DirectoryReceipt> make_receipt(
    const platform::cluster::HandleKeyRing& keyring, FileHandle directory,
    NamespaceSequence sequence, std::uint64_t generation) {
  const auto epoch = keyring.current_epoch();
  if (!epoch.has_value()) {
    return failure<DirectoryReceipt>(EAGAIN);
  }
  const auto input =
      cookie_auth_input(directory, *epoch, sequence, generation, 0);
  const auto tag = keyring.sign_directory_receipt(input);
  if (!tag) {
    return failure<DirectoryReceipt>(
        tag.error().sys_errno != 0 ? tag.error().sys_errno : EIO);
  }
  return namespace_core::Result<DirectoryReceipt>::success(
      DirectoryReceipt{directory, sequence, generation, *epoch, tag.value()});
}

int verify_receipt(const platform::cluster::HandleKeyRing& keyring,
                   const DirectoryReceipt& receipt) {
  const auto input =
      cookie_auth_input(receipt.directory, receipt.key_epoch,
                        receipt.namespace_sequence,
                        receipt.directory_generation, 0);
  const auto st =
      keyring.verify_directory_receipt(input, receipt.authenticator);
  if (!st) {
    return ESTALE;
  }
  return 0;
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

EntryKind to_entry_kind(namespace_core::InodeKindV2 kind) noexcept {
  switch (kind) {
    case namespace_core::InodeKindV2::regular:
      return EntryKind::regular;
    case namespace_core::InodeKindV2::directory:
      return EntryKind::directory;
    case namespace_core::InodeKindV2::symlink:
      return EntryKind::symlink;
  }
  return EntryKind::regular;
}

}  // namespace

struct DirectoryIndex::Impl {
  Impl(std::shared_ptr<namespace_core::Storage> value, State initial,
       std::shared_ptr<platform::cluster::HandleKeyRing> ring,
       bool external_ring)
      : storage(std::move(value)),
        state(std::move(initial)),
        keyring(std::move(ring)),
        uses_external_keyring(external_ring) {}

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
    namespace_core::Bytes encoded = encode_state(candidate);
    ScopedBytesCleanse cleanse_enc{encoded};
    const int storage_error = storage->replace(encoded);
    if (storage_error != 0) return {storage_error, 0, false};
    state = std::move(candidate);
    return {error, committed_sequence, false};
  }

  std::shared_ptr<namespace_core::Storage> storage;
  mutable std::mutex mutex;
  State state;
  std::shared_ptr<platform::cluster::HandleKeyRing> keyring;
  bool uses_external_keyring{false};
};

namespace_core::Result<std::shared_ptr<DirectoryIndex>> DirectoryIndex::open(
    FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
    std::shared_ptr<platform::cluster::HandleKeyRing> external_keyring) {
  if (!namespace_handles::structurally_valid(root)) {
    return failure<std::shared_ptr<DirectoryIndex>>(EINVAL);
  }
  if (!storage) return failure<std::shared_ptr<DirectoryIndex>>(ENODEV);
  if (external_keyring != nullptr) {
    if (!external_keyring->has_active_epoch()) {
      return failure<std::shared_ptr<DirectoryIndex>>(EINVAL);
    }
    if (external_keyring->cluster_id() != root.cluster.bytes) {
      return failure<std::shared_ptr<DirectoryIndex>>(ESTALE);
    }
  }

  auto loaded = storage->load();
  if (!loaded) return failure<std::shared_ptr<DirectoryIndex>>(loaded.error());
  ScopedBytesCleanse cleanse_loaded{loaded.value()};
  State state;
  std::shared_ptr<platform::cluster::HandleKeyRing> active_keyring =
      external_keyring;
  const bool uses_external = (external_keyring != nullptr);

  if (loaded.value().empty()) {
    state.root = root;
    state.directories[root.inode].push_back({0, root, 1, true, {}});
    if (!uses_external) {
      auto rnd = platform::crypto::random_array<kMasterKeyBytes>();
      if (!rnd) {
        return failure<std::shared_ptr<DirectoryIndex>>(EIO);
      }
      ScopedKeyArrayCleanse cleanse_rnd{rnd.value()};
      state.has_internal_keyring = true;
      state.current_key_epoch = 1ULL;
      state.current_master_key = rnd.value();
      active_keyring = std::make_shared<platform::cluster::HandleKeyRing>();
      const auto init_st = active_keyring->set_initial_key(
          root.cluster.bytes, state.current_key_epoch,
          state.current_master_key);
      if (!init_st) {
        return failure<std::shared_ptr<DirectoryIndex>>(
            init_st.error().sys_errno != 0 ? init_st.error().sys_errno : EIO);
      }
    } else {
      state.has_internal_keyring = false;
    }
    namespace_core::Bytes encoded = encode_state(state);
    ScopedBytesCleanse cleanse_enc{encoded};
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
    if (!uses_external) {
      if (!state.has_internal_keyring) {
        return failure<std::shared_ptr<DirectoryIndex>>(EINVAL);
      }
      active_keyring = std::make_shared<platform::cluster::HandleKeyRing>();
      if (state.has_previous_key) {
        const auto init_prev = active_keyring->set_initial_key(
            root.cluster.bytes, state.previous_key_epoch,
            state.previous_master_key);
        if (!init_prev) {
          return failure<std::shared_ptr<DirectoryIndex>>(EIO);
        }
        const auto rot_curr = active_keyring->rotate_key(
            state.current_key_epoch, state.current_master_key);
        if (!rot_curr) {
          return failure<std::shared_ptr<DirectoryIndex>>(EIO);
        }
      } else {
        const auto init_curr = active_keyring->set_initial_key(
            root.cluster.bytes, state.current_key_epoch,
            state.current_master_key);
        if (!init_curr) {
          return failure<std::shared_ptr<DirectoryIndex>>(EIO);
        }
      }
    }
  }
  return namespace_core::Result<std::shared_ptr<DirectoryIndex>>::success(
      std::shared_ptr<DirectoryIndex>(new DirectoryIndex(std::make_unique<Impl>(
          std::move(storage), std::move(state), std::move(active_keyring),
          uses_external))));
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

std::optional<std::uint64_t> DirectoryIndex::current_key_epoch()
    const noexcept {
  return impl_->keyring->current_epoch();
}

std::optional<std::uint64_t> DirectoryIndex::previous_key_epoch()
    const noexcept {
  return impl_->keyring->previous_epoch();
}

int DirectoryIndex::rotate_handle_key(
    std::uint64_t new_key_epoch,
    std::optional<std::span<const std::byte>> new_master_key) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->uses_external_keyring) {
    if (!new_master_key.has_value()) {
      auto rnd = platform::crypto::random_array<kMasterKeyBytes>();
      if (!rnd) return EIO;
      ScopedKeyArrayCleanse cleanse_rnd{rnd.value()};
      const auto st = impl_->keyring->rotate_key(new_key_epoch, rnd.value());
      return st ? 0 : (st.error().sys_errno != 0 ? st.error().sys_errno : EINVAL);
    }
    const auto st = impl_->keyring->rotate_key(
        new_key_epoch, platform::crypto::as_bytes(*new_master_key));
    return st ? 0 : (st.error().sys_errno != 0 ? st.error().sys_errno : EINVAL);
  }

  if (new_key_epoch == 0 || new_key_epoch <= impl_->state.current_key_epoch) {
    return EINVAL;
  }
  std::array<std::uint8_t, kMasterKeyBytes> next_key{};
  ScopedKeyArrayCleanse cleanse_next{next_key};
  if (new_master_key.has_value()) {
    if (new_master_key->size() < kMasterKeyBytes) return EINVAL;
    const auto key_bytes = platform::crypto::as_bytes(*new_master_key);
    if (platform::cluster::is_all_zero(key_bytes.first(kMasterKeyBytes))) {
      return EINVAL;
    }
    std::copy_n(key_bytes.begin(), kMasterKeyBytes, next_key.begin());
  } else {
    auto rnd = platform::crypto::random_array<kMasterKeyBytes>();
    if (!rnd) return EIO;
    next_key = rnd.value();
    platform::crypto::cleanse_memory(rnd.value().data(), rnd.value().size());
  }

  {
    platform::cluster::HandleKeyRing probe;
    if (!probe.set_initial_key(impl_->state.root.cluster.bytes, new_key_epoch,
                               next_key)) {
      return EIO;
    }
  }

  State candidate = impl_->state;
  candidate.has_previous_key = true;
  candidate.previous_key_epoch = candidate.current_key_epoch;
  candidate.previous_master_key = candidate.current_master_key;
  candidate.current_key_epoch = new_key_epoch;
  candidate.current_master_key = next_key;

  namespace_core::Bytes encoded = encode_state(candidate);
  ScopedBytesCleanse cleanse_enc{encoded};
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) return storage_error;

  const auto st = impl_->keyring->rotate_key(new_key_epoch, next_key);
  if (!st) {
    return st.error().sys_errno != 0 ? st.error().sys_errno : EIO;
  }
  impl_->state = std::move(candidate);
  return 0;
}

int DirectoryIndex::retire_previous_handle_key() {
  std::lock_guard lock(impl_->mutex);
  if (impl_->uses_external_keyring) {
    const auto st = impl_->keyring->retire_previous_key();
    return st ? 0 : (st.error().sys_errno != 0 ? st.error().sys_errno : EIO);
  }
  State candidate = impl_->state;
  candidate.has_previous_key = false;
  candidate.previous_key_epoch = 0;
  platform::crypto::cleanse_memory(candidate.previous_master_key.data(),
                                   candidate.previous_master_key.size());
  namespace_core::Bytes encoded = encode_state(candidate);
  ScopedBytesCleanse cleanse_enc{encoded};
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) return storage_error;
  const auto st = impl_->keyring->retire_previous_key();
  if (!st) return st.error().sys_errno != 0 ? st.error().sys_errno : EIO;
  impl_->state = std::move(candidate);
  return 0;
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
    if (cookie->directory != directory ||
        verify_cookie(*impl_->keyring, *cookie) != 0 ||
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
    auto next = make_cookie(*impl_->keyring, directory, snapshot_sequence,
                            generation, position);
    if (!next) {
      return failure<DirectoryPage>(next.error());
    }
    page.next_cookie = next.value();
  }
  return namespace_core::Result<DirectoryPage>::success(std::move(page));
}

namespace_core::Result<DirectoryPage>
DirectoryIndex::readdir_overlay_or_canonical(
    const namespace_core::UnifiedMetadataStateMachine& sm, FileHandle directory,
    const platform::cluster::HandleKeyRing& keyring,
    std::optional<DirectoryCookie> cookie, std::size_t limit) {
  if (limit == 0 || limit > kMaximumPageEntries) {
    return failure<DirectoryPage>(EINVAL);
  }
  if (!namespace_handles::structurally_valid(directory)) {
    return failure<DirectoryPage>(EINVAL);
  }
  if (keyring.cluster_id() != directory.cluster.bytes) {
    return failure<DirectoryPage>(ESTALE);
  }

  if (namespace_core::is_overlay_exposed_inode(directory.inode)) {
    const auto ov_st =
        sm.verify_overlay_handle(directory.inode, directory.generation);
    if (!ov_st) {
      return failure<DirectoryPage>(
          ov_st.error().sys_errno != 0 ? ov_st.error().sys_errno : ESTALE);
    }
  }

  auto inode_res = sm.read_inode(directory.inode);
  if (!inode_res) {
    return failure<DirectoryPage>(inode_res.error().sys_errno != 0
                                      ? inode_res.error().sys_errno
                                      : ESTALE);
  }
  const auto& inode = inode_res.value();
  if (inode.kind != namespace_core::InodeKindV2::directory) {
    return failure<DirectoryPage>(ENOTDIR);
  }
  if (inode.inode_gen != directory.generation) {
    return failure<DirectoryPage>(ESTALE);
  }

  const NamespaceSequence snapshot_sequence = inode.changed_seq;
  const std::uint64_t generation = inode.directory_generation;
  std::uint64_t position = 0;

  if (cookie) {
    if (cookie->directory != directory ||
        verify_cookie(keyring, *cookie) != 0 ||
        cookie->snapshot_sequence != snapshot_sequence ||
        cookie->directory_generation != generation ||
        cookie->position == 0) {
      return failure<DirectoryPage>(ESTALE);
    }
    position = cookie->position;
  }

  auto raw_entries = sm.readdir(directory.inode);
  if (!raw_entries) {
    return failure<DirectoryPage>(raw_entries.error().sys_errno != 0
                                      ? raw_entries.error().sys_errno
                                      : EIO);
  }

  std::sort(raw_entries.value().begin(), raw_entries.value().end(),
            [](const namespace_core::OverlayDirEntry& a,
               const namespace_core::OverlayDirEntry& b) {
              return ByteLess{}(a.name, b.name);
            });

  if (position > raw_entries.value().size()) {
    return failure<DirectoryPage>(ESTALE);
  }

  DirectoryPage page{directory, snapshot_sequence, generation, {}, std::nullopt};
  const std::size_t start = static_cast<std::size_t>(position);
  const std::size_t end =
      std::min(raw_entries.value().size(), start + limit);
  page.entries.reserve(end - start);

  for (std::size_t i = start; i < end; ++i) {
    const auto& src = raw_entries.value()[i];
    std::uint64_t child_gen = 1;
    if (auto child_attr = sm.read_inode(src.exposed_ino); child_attr) {
      child_gen = child_attr.value().inode_gen;
    }
    page.entries.push_back(DirectoryEntry{
        src.name,
        FileHandle{directory.cluster, src.exposed_ino, child_gen},
        to_entry_kind(src.kind),
    });
  }
  position = static_cast<std::uint64_t>(end);
  if (end < raw_entries.value().size()) {
    auto next =
        make_cookie(keyring, directory, snapshot_sequence, generation, position);
    if (!next) {
      return failure<DirectoryPage>(next.error());
    }
    page.next_cookie = next.value();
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
    auto receipt = make_receipt(*impl_->keyring, command.directory,
                                replay->second.sequence,
                                version->directory_generation);
    if (!receipt) return {{}, receipt.error(), true};
    return {receipt.value(), 0, true};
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
  namespace_core::Bytes encoded = encode_state(candidate);
  ScopedBytesCleanse cleanse_enc{encoded};
  const int storage_error = impl_->storage->replace(encoded);
  if (storage_error != 0) return {{}, storage_error, false};
  impl_->state = std::move(candidate);
  if (error != 0) return {{}, error, false};
  const DirectoryVersion* durable_version = version_at(
      impl_->state, command.directory.inode, command.through_sequence);
  auto receipt = make_receipt(*impl_->keyring, command.directory,
                              command.through_sequence,
                              durable_version->directory_generation);
  if (!receipt) return {{}, receipt.error(), false};
  return {receipt.value(), 0, false};
}

namespace_core::Result<DirectorySnapshot> DirectoryIndex::recover(
    const DirectoryReceipt& receipt) const {
  std::lock_guard lock(impl_->mutex);
  const State& state = impl_->state;
  const auto durable = state.durable.find(receipt.directory);
  if (verify_receipt(*impl_->keyring, receipt) != 0 ||
      durable == state.durable.end() ||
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
  namespace_core::Bytes encoded = encode_state(candidate);
  ScopedBytesCleanse cleanse_enc{encoded};
  const int error = impl_->storage->replace(encoded);
  if (error != 0) return error;
  impl_->state = std::move(candidate);
  return 0;
}

}  // namespace harnessfs::namespace_directory
