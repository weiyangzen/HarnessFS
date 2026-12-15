#include <harnessfs/namespace/topology/topology.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <utility>
#include <vector>

namespace harnessfs::namespace_topology {
namespace {

using namespace_core::Bytes;
using namespace_core::ClientId;
using namespace_core::Inode;
using namespace_core::InodeKind;

constexpr InodeHandle kRoot{1, 1};
constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumEntries = 1U << 20;
constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'T', 'P'};
constexpr std::uint32_t kFormatVersion = 1;

struct DentryKey {
  std::uint64_t parent{};
  std::string name;
  friend bool operator==(const DentryKey&, const DentryKey&) = default;
  friend auto operator<=>(const DentryKey&, const DentryKey&) = default;
};

struct InodeVersion {
  RaftSequence sequence{};
  std::optional<Inode> inode;
};

struct DentryVersion {
  RaftSequence sequence{};
  std::optional<InodeHandle> child;
};

enum class OperationKind : std::uint8_t {
  create,
  link,
  unlink,
  rename,
  open,
  close,
};

struct StoredResult {
  OperationKind kind{OperationKind::create};
  Bytes fingerprint;
  int error{};
  RaftSequence sequence{};
  Inode inode{};
  InodeHandle primary{};
  std::optional<InodeHandle> secondary;
  std::uint64_t pin_id{};
  bool flag{};
};

struct State {
  RaftTerm term{1};
  RaftSequence latest_sequence{};
  std::uint64_t next_inode{2};
  std::uint64_t next_generation{2};
  std::uint64_t next_pin{1};
  std::map<std::uint64_t, std::vector<InodeVersion>> inodes;
  std::map<DentryKey, std::vector<DentryVersion>> dentries;
  std::map<std::uint64_t, InodeHandle> pins;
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
  const std::uint32_t crc = platform::crypto::crc32c(bytes);
  return (static_cast<std::uint64_t>(crc) << 32U) |
         static_cast<std::uint64_t>(bytes.size() & 0xffffffffULL);
}

class Writer {
 public:
  void u8(std::uint8_t value) {
    bytes_.push_back(static_cast<std::byte>(value));
  }
  void u32(std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) u8(value >> shift);
  }
  void u64(std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) u8(value >> shift);
  }
  void raw(std::span<const std::uint8_t> value) {
    for (const std::uint8_t byte : value) u8(byte);
  }
  void bytes(std::span<const std::byte> value) {
    u64(value.size());
    bytes_.insert(bytes_.end(), value.begin(), value.end());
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
  void optional_handle(std::optional<InodeHandle> value) {
    u8(value.has_value() ? 1 : 0);
    if (value) handle(*value);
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
  bool optional_handle(std::optional<InodeHandle>& value) {
    std::uint8_t present{};
    InodeHandle handle_value;
    if (!u8(present) || present > 1) return false;
    if (present == 0) {
      value.reset();
      return true;
    }
    if (!handle(handle_value)) return false;
    value = handle_value;
    return true;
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
  bool bytes(Bytes& value, std::size_t maximum) {
    std::uint64_t size{};
    if (!u64(size) || size > maximum || size > limit_ - position_) return false;
    const auto begin = bytes_.begin() + static_cast<std::ptrdiff_t>(position_);
    value.assign(begin, begin + static_cast<std::ptrdiff_t>(size));
    position_ += static_cast<std::size_t>(size);
    return true;
  }
  bool inode(Inode& value) {
    std::uint8_t kind{};
    if (!handle(value.handle) || !u8(kind) ||
        kind > static_cast<std::uint8_t>(InodeKind::directory) ||
        !u32(value.mode) || !u32(value.uid) || !u32(value.gid) ||
        !u64(value.nlink) || !u64(value.size) ||
        !u64(value.data_generation) || !u64(value.attribute_generation) ||
        !u64(value.directory_generation) || !u64(value.changed_sequence)) {
      return false;
    }
    value.kind = static_cast<InodeKind>(kind);
    return true;
  }
  [[nodiscard]] bool finished() const noexcept { return position_ == limit_; }

 private:
  std::span<const std::byte> bytes_;
  std::size_t limit_{};
  std::size_t position_{};
};

const InodeVersion* inode_version_at(const State& state, std::uint64_t inode,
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

const Inode* inode_at(const State& state, InodeHandle handle,
                      RaftSequence sequence) {
  const InodeVersion* version = inode_version_at(state, handle.inode, sequence);
  if (version == nullptr || !version->inode ||
      version->inode->handle != handle) {
    return nullptr;
  }
  return &*version->inode;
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

std::optional<InodeHandle> child_at(const State& state, const DentryKey& key,
                                    RaftSequence sequence) {
  const DentryVersion* version = dentry_at(state, key, sequence);
  return version == nullptr ? std::nullopt : version->child;
}

Result<VersionedInode> getattr_at(const State& state, InodeHandle handle,
                                  RaftSequence sequence) {
  const InodeVersion* version = inode_version_at(state, handle.inode, sequence);
  if (version == nullptr || !version->inode ||
      version->inode->handle != handle) {
    return Result<VersionedInode>::failure(ESTALE);
  }
  return Result<VersionedInode>::success(
      {*version->inode, version->sequence, sequence});
}

std::optional<std::uint64_t> directory_parent(const State& state,
                                              InodeHandle directory,
                                              RaftSequence sequence) {
  for (const auto& [key, versions] : state.dentries) {
    const DentryVersion* version = dentry_at(state, key, sequence);
    if (version != nullptr && version->child == directory) return key.parent;
  }
  return std::nullopt;
}

bool has_children(const State& state, InodeHandle directory,
                  RaftSequence sequence) {
  for (const auto& [key, versions] : state.dentries) {
    if (key.parent == directory.inode) {
      const DentryVersion* version = dentry_at(state, key, sequence);
      if (version != nullptr && version->child) return true;
    }
  }
  return false;
}

bool is_descendant_or_self(const State& state, std::uint64_t candidate,
                           std::uint64_t ancestor, RaftSequence sequence) {
  for (std::size_t step = 0; step <= state.inodes.size(); ++step) {
    if (candidate == ancestor) return true;
    const InodeVersion* version = inode_version_at(state, candidate, sequence);
    if (version == nullptr || !version->inode ||
        version->inode->kind != InodeKind::directory) {
      return false;
    }
    const auto parent = directory_parent(state, version->inode->handle, sequence);
    if (!parent) return false;
    candidate = *parent;
  }
  return true;
}

std::uint64_t pin_count(const State& state, InodeHandle inode) {
  return static_cast<std::uint64_t>(std::count_if(
      state.pins.begin(), state.pins.end(),
      [inode](const auto& entry) { return entry.second == inode; }));
}

void append_inode(State& state, RaftSequence sequence, Inode inode) {
  state.inodes[inode.handle.inode].push_back({sequence, std::move(inode)});
}

void reclaim(State& state, RaftSequence sequence, InodeHandle inode) {
  state.inodes.at(inode.inode).push_back({sequence, std::nullopt});
}

int touch_directory(State& state, InodeHandle handle, int link_delta,
                    RaftSequence before, RaftSequence sequence) {
  const Inode* current = inode_at(state, handle, before);
  if (current == nullptr) return ESTALE;
  if (current->kind != InodeKind::directory) return ENOTDIR;
  Inode updated = *current;
  if (updated.attribute_generation == std::numeric_limits<std::uint64_t>::max() ||
      updated.directory_generation == std::numeric_limits<std::uint64_t>::max()) {
    return EOVERFLOW;
  }
  if ((link_delta < 0 && updated.nlink < static_cast<std::uint64_t>(-link_delta)) ||
      (link_delta > 0 &&
       updated.nlink > std::numeric_limits<std::uint64_t>::max() -
                           static_cast<std::uint64_t>(link_delta))) {
    return EOVERFLOW;
  }
  if (link_delta < 0) {
    updated.nlink -= static_cast<std::uint64_t>(-link_delta);
  } else {
    updated.nlink += static_cast<std::uint64_t>(link_delta);
  }
  ++updated.attribute_generation;
  ++updated.directory_generation;
  updated.changed_sequence = sequence;
  append_inode(state, sequence, updated);
  return 0;
}

int touch_inode(State& state, InodeHandle handle, RaftSequence before,
                RaftSequence sequence, int link_delta) {
  const Inode* current = inode_at(state, handle, before);
  if (current == nullptr) return ESTALE;
  Inode updated = *current;
  if (updated.attribute_generation == std::numeric_limits<std::uint64_t>::max() ||
      (link_delta < 0 && updated.nlink < static_cast<std::uint64_t>(-link_delta)) ||
      (link_delta > 0 &&
       updated.nlink > std::numeric_limits<std::uint64_t>::max() -
                           static_cast<std::uint64_t>(link_delta))) {
    return EOVERFLOW;
  }
  if (link_delta < 0) {
    updated.nlink -= static_cast<std::uint64_t>(-link_delta);
  } else {
    updated.nlink += static_cast<std::uint64_t>(link_delta);
  }
  ++updated.attribute_generation;
  updated.changed_sequence = sequence;
  append_inode(state, sequence, updated);
  return 0;
}

Bytes encode_state(const State& state) {
  Writer writer;
  writer.raw(kMagic);
  writer.u32(kFormatVersion);
  writer.u64(state.term);
  writer.u64(state.latest_sequence);
  writer.u64(state.next_inode);
  writer.u64(state.next_generation);
  writer.u64(state.next_pin);
  writer.u64(state.inodes.size());
  for (const auto& [number, versions] : state.inodes) {
    writer.u64(number);
    writer.u64(versions.size());
    for (const InodeVersion& version : versions) {
      writer.u64(version.sequence);
      writer.u8(version.inode.has_value() ? 1 : 0);
      if (version.inode) writer.inode(*version.inode);
    }
  }
  writer.u64(state.dentries.size());
  for (const auto& [key, versions] : state.dentries) {
    writer.u64(key.parent);
    writer.string(key.name);
    writer.u64(versions.size());
    for (const DentryVersion& version : versions) {
      writer.u64(version.sequence);
      writer.optional_handle(version.child);
    }
  }
  writer.u64(state.pins.size());
  for (const auto& [id, inode] : state.pins) {
    writer.u64(id);
    writer.handle(inode);
  }
  writer.u64(state.results.size());
  for (const auto& [request, result] : state.results) {
    writer.request(request);
    writer.u8(static_cast<std::uint8_t>(result.kind));
    writer.bytes(result.fingerprint);
    writer.u32(static_cast<std::uint32_t>(result.error));
    writer.u64(result.sequence);
    writer.inode(result.inode);
    writer.handle(result.primary);
    writer.optional_handle(result.secondary);
    writer.u64(result.pin_id);
    writer.u8(result.flag ? 1 : 0);
  }
  writer.u64(state.client_highest.size());
  for (const auto& [client, highest] : state.client_highest) {
    writer.client(client);
    writer.u64(highest);
  }
  writer.u64(checksum(writer.view()));
  return std::move(writer).take();
}

int validate_state(const State& state);

Result<State> decode_state(std::span<const std::byte> bytes) {
  if (bytes.size() < kMagic.size() + sizeof(std::uint32_t) +
                         sizeof(std::uint64_t)) {
    return Result<State>::failure(EIO);
  }
  const std::size_t payload = bytes.size() - sizeof(std::uint64_t);
  std::uint64_t expected{};
  for (std::size_t index = payload; index < bytes.size(); ++index) {
    expected = (expected << 8U) | std::to_integer<std::uint8_t>(bytes[index]);
  }
  if (checksum(bytes.first(payload)) != expected) {
    return Result<State>::failure(EIO);
  }
  Reader reader(bytes, payload);
  for (const std::uint8_t byte : kMagic) {
    std::uint8_t actual{};
    if (!reader.u8(actual) || actual != byte) return Result<State>::failure(EIO);
  }
  State state;
  std::uint32_t format{};
  if (!reader.u32(format) || format != kFormatVersion ||
      !reader.u64(state.term) || !reader.u64(state.latest_sequence) ||
      !reader.u64(state.next_inode) || !reader.u64(state.next_generation) ||
      !reader.u64(state.next_pin) || state.term == 0 || state.next_inode < 2 ||
      state.next_generation < 2 || state.next_pin == 0) {
    return Result<State>::failure(EIO);
  }
  std::uint64_t count{};
  if (!reader.u64(count) || count > kMaximumEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t number{};
    std::uint64_t version_count{};
    if (!reader.u64(number) || number == 0 || !reader.u64(version_count) ||
        version_count == 0 || version_count > kMaximumEntries) {
      return Result<State>::failure(EIO);
    }
    std::vector<InodeVersion> versions;
    for (std::uint64_t version_index = 0; version_index < version_count;
         ++version_index) {
      InodeVersion version;
      std::uint8_t present{};
      if (!reader.u64(version.sequence) || !reader.u8(present) || present > 1) {
        return Result<State>::failure(EIO);
      }
      if (present != 0) {
        Inode inode;
        if (!reader.inode(inode)) return Result<State>::failure(EIO);
        version.inode = inode;
      }
      versions.push_back(std::move(version));
    }
    if (!state.inodes.emplace(number, std::move(versions)).second) {
      return Result<State>::failure(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    DentryKey key;
    std::uint64_t version_count{};
    if (!reader.u64(key.parent) || key.parent == 0 ||
        !reader.string(key.name, kMaximumNameBytes) ||
        validate_name(key.name) != 0 || !reader.u64(version_count) ||
        version_count == 0 || version_count > kMaximumEntries) {
      return Result<State>::failure(EIO);
    }
    std::vector<DentryVersion> versions;
    for (std::uint64_t version_index = 0; version_index < version_count;
         ++version_index) {
      DentryVersion version;
      if (!reader.u64(version.sequence) ||
          !reader.optional_handle(version.child)) {
        return Result<State>::failure(EIO);
      }
      versions.push_back(version);
    }
    if (!state.dentries.emplace(std::move(key), std::move(versions)).second) {
      return Result<State>::failure(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t id{};
    InodeHandle inode;
    if (!reader.u64(id) || id == 0 || !reader.handle(inode) ||
        !state.pins.emplace(id, inode).second) {
      return Result<State>::failure(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumEntries) {
    return Result<State>::failure(EIO);
  }
  for (std::uint64_t index = 0; index < count; ++index) {
    RequestId request;
    StoredResult result;
    std::uint8_t kind{};
    std::uint8_t flag{};
    std::uint32_t error{};
    if (!reader.request(request) || request.sequence == 0 || !reader.u8(kind) ||
        kind > static_cast<std::uint8_t>(OperationKind::close) ||
        !reader.bytes(result.fingerprint, 4096) || result.fingerprint.empty() ||
        !reader.u32(error) || !reader.u64(result.sequence) ||
        result.sequence == 0 || result.sequence > state.latest_sequence ||
        !reader.inode(result.inode) || !reader.handle(result.primary) ||
        !reader.optional_handle(result.secondary) || !reader.u64(result.pin_id) ||
        !reader.u8(flag) || flag > 1) {
      return Result<State>::failure(EIO);
    }
    result.kind = static_cast<OperationKind>(kind);
    result.error = static_cast<int>(error);
    result.flag = flag != 0;
    if (!state.results.emplace(request, std::move(result)).second) {
      return Result<State>::failure(EIO);
    }
  }
  if (!reader.u64(count) || count > kMaximumEntries) {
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
  if (!reader.finished() || validate_state(state) != 0) {
    return Result<State>::failure(EIO);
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
  state.inodes.emplace(1, std::vector<InodeVersion>{{0, root}});
  return state;
}

int validate_request(const State& state, RequestId request) {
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

template <class T>
MutationResult<T> transient(int error) {
  MutationResult<T> result;
  result.error = error;
  return result;
}

Writer fingerprint_writer(OperationKind kind, RequestId request) {
  Writer writer;
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.request(request);
  return writer;
}

Bytes create_fingerprint(const CreateCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::create, command.request);
  writer.handle(command.parent);
  writer.string(command.name);
  writer.u8(static_cast<std::uint8_t>(command.inode.kind));
  writer.u32(command.inode.mode);
  writer.u32(command.inode.uid);
  writer.u32(command.inode.gid);
  writer.u64(command.inode.size);
  writer.u64(command.inode.data_generation);
  writer.u8(command.expected_parent_version.has_value() ? 1 : 0);
  if (command.expected_parent_version) writer.u64(*command.expected_parent_version);
  return std::move(writer).take();
}

Bytes link_fingerprint(const LinkCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::link, command.request);
  writer.handle(command.inode);
  writer.handle(command.parent);
  writer.string(command.name);
  return std::move(writer).take();
}

Bytes unlink_fingerprint(const UnlinkCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::unlink, command.request);
  writer.handle(command.parent);
  writer.string(command.name);
  writer.optional_handle(command.expected);
  return std::move(writer).take();
}

Bytes rename_fingerprint(const RenameCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::rename, command.request);
  writer.handle(command.old_parent);
  writer.string(command.old_name);
  writer.handle(command.new_parent);
  writer.string(command.new_name);
  writer.u32(command.flags);
  writer.optional_handle(command.expected_source);
  return std::move(writer).take();
}

Bytes open_fingerprint(const OpenCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::open, command.request);
  writer.handle(command.inode);
  return std::move(writer).take();
}

Bytes close_fingerprint(const CloseCommand& command) {
  Writer writer = fingerprint_writer(OperationKind::close, command.request);
  writer.u64(command.pin.id);
  writer.handle(command.pin.inode);
  return std::move(writer).take();
}

int validate_state(const State& state) {
  if (state.term == 0 || state.next_inode < 2 || state.next_generation < 2 ||
      state.next_pin == 0) {
    return EIO;
  }
  std::uint64_t maximum_inode{};
  std::uint64_t maximum_generation{};
  std::set<RaftSequence> result_sequences;
  for (const auto& [request, result] : state.results) {
    if (!result_sequences.insert(result.sequence).second) return EIO;
  }
  for (const auto& [number, versions] : state.inodes) {
    RaftSequence previous{};
    bool first = true;
    std::optional<std::uint64_t> generation;
    for (const InodeVersion& version : versions) {
      if ((!first && version.sequence <= previous) ||
          version.sequence > state.latest_sequence ||
          (!version.inode && version.sequence == 0) ||
          (version.sequence != 0 &&
           !result_sequences.contains(version.sequence))) {
        return EIO;
      }
      if (version.inode &&
          (version.inode->handle.inode != number ||
           version.inode->handle.generation == 0 ||
           version.inode->changed_sequence != version.sequence ||
           version.inode->data_generation == 0 ||
           version.inode->attribute_generation == 0 ||
           (version.inode->kind == InodeKind::directory) !=
               (version.inode->directory_generation != 0))) {
        return EIO;
      }
      if (version.inode) {
        if (generation && *generation != version.inode->handle.generation) {
          return EIO;
        }
        generation = version.inode->handle.generation;
        maximum_generation =
            std::max(maximum_generation, version.inode->handle.generation);
      } else if (!generation || &version != &versions.back()) {
        // Inode identities are never reused, so no version may follow a
        // reclamation tombstone.
        return EIO;
      }
      previous = version.sequence;
      first = false;
    }
    if (first) return EIO;
    maximum_inode = std::max(maximum_inode, number);
  }
  if (state.next_inode <= maximum_inode ||
      state.next_generation <= maximum_generation) {
    return EIO;
  }
  for (const auto& [key, versions] : state.dentries) {
    RaftSequence previous{};
    bool first = true;
    if (validate_name(key.name) != 0) return EIO;
    for (const DentryVersion& version : versions) {
      if ((!first && version.sequence <= previous) || version.sequence == 0 ||
          version.sequence > state.latest_sequence ||
          !result_sequences.contains(version.sequence)) {
        return EIO;
      }
      if (version.child) {
        const Inode* child = inode_at(state, *version.child, version.sequence);
        const InodeVersion* parent =
            inode_version_at(state, key.parent, version.sequence);
        if (child == nullptr || parent == nullptr || !parent->inode ||
            parent->inode->kind != InodeKind::directory) {
          return EIO;
        }
      }
      previous = version.sequence;
      first = false;
    }
    if (first) return EIO;
  }
  const Inode* root = inode_at(state, kRoot, state.latest_sequence);
  if (root == nullptr || root->kind != InodeKind::directory) return EIO;

  std::map<std::uint64_t, std::uint64_t> references;
  std::map<std::uint64_t, std::uint64_t> child_directories;
  std::map<std::uint64_t, std::uint64_t> directory_parents;
  for (const auto& [key, versions] : state.dentries) {
    const DentryVersion* version = dentry_at(state, key, state.latest_sequence);
    if (version == nullptr || !version->child) continue;
    const InodeVersion* child_version =
        inode_version_at(state, version->child->inode, state.latest_sequence);
    const InodeVersion* parent_version =
        inode_version_at(state, key.parent, state.latest_sequence);
    if (child_version == nullptr || !child_version->inode ||
        child_version->inode->handle != *version->child ||
        parent_version == nullptr || !parent_version->inode ||
        parent_version->inode->kind != InodeKind::directory) {
      return EIO;
    }
    ++references[version->child->inode];
    if (child_version->inode->kind == InodeKind::directory) {
      if (version->child->inode == kRoot.inode ||
          !directory_parents.emplace(version->child->inode, key.parent).second) {
        return EIO;
      }
      ++child_directories[key.parent];
    }
  }
  for (const auto& [number, versions] : state.inodes) {
    const InodeVersion* version =
        inode_version_at(state, number, state.latest_sequence);
    if (version == nullptr || !version->inode) continue;
    const Inode& inode = *version->inode;
    const std::uint64_t refs = references[number];
    const std::uint64_t pins = pin_count(state, inode.handle);
    if (inode.kind == InodeKind::regular) {
      if (inode.nlink != refs || (refs == 0 && pins == 0)) return EIO;
    } else if (number == kRoot.inode) {
      if (refs != 0 || inode.nlink != 2 + child_directories[number]) return EIO;
    } else if (refs == 1) {
      if (inode.nlink != 2 + child_directories[number]) return EIO;
    } else if (refs != 0 || inode.nlink != 0 || pins == 0 ||
               child_directories[number] != 0) {
      return EIO;
    }
  }
  for (const auto& [id, inode] : state.pins) {
    if (id == 0 || id >= state.next_pin ||
        inode_at(state, inode, state.latest_sequence) == nullptr) {
      return EIO;
    }
  }
  for (const auto& [directory, parent] : directory_parents) {
    std::set<std::uint64_t> visited;
    std::uint64_t cursor = directory;
    while (cursor != kRoot.inode) {
      if (!visited.insert(cursor).second) return EIO;
      const auto found = directory_parents.find(cursor);
      if (found == directory_parents.end()) return EIO;
      cursor = found->second;
    }
  }
  for (const auto& [request, result] : state.results) {
    const auto highest = state.client_highest.find(request.client);
    if (request.sequence == 0 || result.sequence == 0 ||
        result.sequence > state.latest_sequence || result.fingerprint.empty() ||
        highest == state.client_highest.end() ||
        highest->second < request.sequence) {
      return EIO;
    }
  }
  if ((state.latest_sequence == 0) != state.results.empty() ||
      (state.latest_sequence != 0 &&
       !result_sequences.contains(state.latest_sequence))) {
    return EIO;
  }
  for (const auto& [client, highest] : state.client_highest) {
    std::uint64_t observed{};
    for (const auto& [request, result] : state.results) {
      if (request.client == client) {
        if (request.sequence != observed + 1) return EIO;
        observed = request.sequence;
      }
    }
    if (observed != highest) return EIO;
  }
  return 0;
}

}  // namespace

struct Topology::Impl {
  std::shared_ptr<Storage> storage;
  std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> unified;
  mutable std::mutex mutex;
  State state;
};

namespace {

Inode to_v1_inode(const namespace_core::InodeRecordV2& r) {
  Inode out;
  out.handle = {r.ino, r.inode_gen};
  out.kind = r.kind == namespace_core::InodeKindV2::directory
                 ? InodeKind::directory
                 : InodeKind::regular;
  out.mode = r.mode;
  out.uid = r.uid;
  out.gid = r.gid;
  out.nlink = r.nlink;
  out.size = r.size_bytes;
  out.data_generation = r.data_generation;
  out.attribute_generation = r.attribute_generation;
  out.directory_generation = r.directory_generation;
  out.changed_sequence = r.changed_seq;
  out.manifest_root = r.manifest_root;
  out.head_version_id = r.head_version_id;
  out.history_chain_root = r.history_chain_root;
  for (int i = 0; i < 8; ++i) {
    out.retention_policy_id |=
        static_cast<std::uint64_t>(r.retention_policy_id[i]) << (i * 8);
  }
  out.retained_version_count = r.retained_version_count;
  out.atime_ns = r.atime_ns;
  out.mtime_ns = r.mtime_ns;
  out.ctime_ns = r.ctime_ns;
  out.crtime_ns = r.crtime_ns;
  return out;
}

int port_err_to_errno(const platform::ports::PortError& err,
                      int fallback = EIO) {
  return err.sys_errno != 0 ? err.sys_errno : fallback;
}

namespace_core::KvBytes topo_idem_key(RequestId req) {
  namespace_core::KvBytes k;
  namespace_core::kv_codec::append_u8(k, 0x08);
  namespace_core::kv_codec::append_raw(k, req.client.bytes);
  namespace_core::kv_codec::append_be64(k, req.sequence);
  return k;
}
std::optional<StoredResult> load_unified_result(const State& st, const namespace_core::UnifiedMetadataStateMachine& sm, RequestId req) {
  if (auto it = st.results.find(req); it != st.results.end()) return it->second;
  auto raw = sm.kv_engine()->get(namespace_core::CfId::cf_inodes, topo_idem_key(req));
  if (!raw || !raw.value().has_value()) return std::nullopt;
  Reader rd(*raw.value(), raw.value()->size());
  StoredResult r; std::uint8_t kd = 0, fl = 0; std::uint32_t err = 0;
  if (!rd.u8(kd) || kd > static_cast<std::uint8_t>(OperationKind::close) || !rd.bytes(r.fingerprint, 4096) ||
      !rd.u32(err) || !rd.u64(r.sequence) || !rd.inode(r.inode) || !rd.handle(r.primary) ||
      !rd.optional_handle(r.secondary) || !rd.u64(r.pin_id) || !rd.u8(fl) || fl > 1 || !rd.finished()) return std::nullopt;
  r.kind = static_cast<OperationKind>(kd); r.error = static_cast<int>(err); r.flag = (fl != 0);
  return r;
}
void save_unified_result(State& st, namespace_core::UnifiedMetadataStateMachine& sm, RequestId req, StoredResult res) {
  Writer w;
  w.u8(static_cast<std::uint8_t>(res.kind)); w.bytes(res.fingerprint); w.u32(static_cast<std::uint32_t>(res.error));
  w.u64(res.sequence); w.inode(res.inode); w.handle(res.primary); w.optional_handle(res.secondary);
  w.u64(res.pin_id); w.u8(res.flag ? 1 : 0);
  namespace_core::KvWriteBatch b;
  b.put(namespace_core::CfId::cf_inodes, topo_idem_key(req), std::move(w).take());
  (void)sm.kv_engine()->write_batch(b, false);
  st.results.emplace(req, std::move(res));
}
int unified_precheck(const State& st, const namespace_core::UnifiedMetadataStateMachine& sm,
                     RaftTerm term, std::optional<RaftSequence> committed, RequestId req,
                     OperationKind kind, const Bytes& fp, std::optional<StoredResult>& replay_out) {
  if (req.sequence == 0) return EINVAL;
  if (auto prior = load_unified_result(st, sm, req)) {
    if (prior->kind != kind || prior->fingerprint != fp) return EPROTO;
    replay_out = std::move(*prior);
    return 0;
  }
  if (term != st.term) return EAGAIN;
  if (st.latest_sequence == std::numeric_limits<RaftSequence>::max()) return EOVERFLOW;
  if (committed && *committed <= st.latest_sequence) return ERANGE;
  return 0;
}
bool check_handle_gen(const namespace_core::UnifiedMetadataStateMachine& sm, InodeHandle h) {
  auto r = sm.read_inode(h.inode); return r && r.value().inode_gen == h.generation;
}

}  // namespace

Topology::Topology(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Topology::~Topology() = default;

std::shared_ptr<namespace_core::UnifiedMetadataStateMachine>
Topology::state_machine() const noexcept {
  return impl_->unified;
}

Result<std::shared_ptr<Topology>> Topology::open_state_machine(
    std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
    RaftTerm initial_term) {
  if (!sm || initial_term == 0) {
    return Result<std::shared_ptr<Topology>>::failure(EINVAL);
  }
  auto impl = std::make_unique<Impl>();
  impl->unified = std::move(sm);
  impl->state = initial_state(initial_term);
  const auto ss = impl->unified->super_state();
  impl->state.term = std::max<RaftTerm>(initial_term, ss.last_applied_term);
  impl->state.latest_sequence = ss.last_applied_index;
  return Result<std::shared_ptr<Topology>>::success(
      std::shared_ptr<Topology>(new Topology(std::move(impl))));
}

Result<std::shared_ptr<Topology>> Topology::open(
    std::shared_ptr<namespace_core::KvEngine9Cf> kv, RaftTerm initial_term) {
  if (!kv || initial_term == 0) {
    return Result<std::shared_ptr<Topology>>::failure(EINVAL);
  }
  platform::ports::AuthorityScope scope;
  scope.cluster_uuid[0] = 1;
  auto sm = namespace_core::UnifiedMetadataStateMachine::open(std::move(kv),
                                                              scope);
  if (!sm) {
    return Result<std::shared_ptr<Topology>>::failure(
        port_err_to_errno(sm.error()));
  }
  return open_state_machine(std::move(sm).value(), initial_term);
}

Result<std::shared_ptr<Topology>> Topology::open(
    std::shared_ptr<Storage> storage, RaftTerm initial_term) {
  if (!storage || initial_term == 0) {
    return Result<std::shared_ptr<Topology>>::failure(EINVAL);
  }
  auto loaded = storage->load();
  if (!loaded) return Result<std::shared_ptr<Topology>>::failure(loaded.error());
  State state;
  if (loaded.value().empty()) {
    state = initial_state(initial_term);
    const Bytes encoded = encode_state(state);
    const int error = storage->replace(encoded);
    if (error != 0) return Result<std::shared_ptr<Topology>>::failure(error);
  } else {
    auto decoded = decode_state(loaded.value());
    if (!decoded) return Result<std::shared_ptr<Topology>>::failure(decoded.error());
    state = std::move(decoded).value();
  }
  auto impl = std::make_unique<Impl>();
  impl->storage = std::move(storage);
  impl->state = std::move(state);
  return Result<std::shared_ptr<Topology>>::success(
      std::shared_ptr<Topology>(new Topology(std::move(impl))));
}

InodeHandle Topology::root() const noexcept { return kRoot; }

RaftTerm Topology::leader_term() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.term;
}

RaftSequence Topology::latest_sequence() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.latest_sequence;
}

Snapshot Topology::snapshot() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return {impl_->state.latest_sequence};
}

int Topology::elect(RaftTerm term) {
  std::lock_guard lock(impl_->mutex);
  if (term == 0 || term < impl_->state.term) return EINVAL;
  if (term == impl_->state.term) return 0;
  if (impl_->unified) {
    auto st = impl_->unified->set_term(term);
    if (!st) return port_err_to_errno(st.error(), EIO);
    impl_->state.term = term;
    return 0;
  }
  State staged = impl_->state;
  staged.term = term;
  const int error = impl_->storage->replace(encode_state(staged));
  if (error != 0) return error;
  impl_->state = std::move(staged);
  return 0;
}

MutationResult<VersionedInode> Topology::create(
    RaftTerm term, const CreateCommand& command) {
  return create_at(term, std::nullopt, command);
}

MutationResult<VersionedInode> Topology::apply_create(
    RaftTerm term, RaftSequence sequence, const CreateCommand& command) {
  return create_at(term, sequence, command);
}

MutationResult<VersionedInode> Topology::create_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const CreateCommand& command) {
  const Bytes fingerprint = create_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::create, fingerprint, replay);
        pe != 0) return transient<VersionedInode>(pe);
    if (replay) return {{replay->inode, replay->sequence, replay->sequence}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    if (validate_name(command.name) != 0 || command.inode.data_generation == 0 ||
        (command.inode.kind != InodeKind::regular && command.inode.kind != InodeKind::directory) ||
        (command.inode.kind == InodeKind::directory && command.inode.size != 0)) {
      return {{}, EINVAL, seq, false};
    }
    auto p_res = impl_->unified->read_inode(command.parent.inode);
    if (!p_res || p_res.value().inode_gen != command.parent.generation) return {{}, ESTALE, seq, false};
    if (p_res.value().kind != namespace_core::InodeKindV2::directory) return {{}, ENOTDIR, seq, false};
    if (command.expected_parent_version && *command.expected_parent_version != p_res.value().changed_seq) {
      return {{}, EAGAIN, seq, false};
    }
    const auto kind = command.inode.kind == InodeKind::directory
                          ? namespace_core::InodeKindV2::directory
                          : namespace_core::InodeKindV2::regular;
    auto res = impl_->unified->create_node(
        command.parent.inode, command.name, kind, command.inode.mode,
        command.inode.uid, command.inode.gid, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), EINVAL), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    Inode created = to_v1_inode(res.value());
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::create, fingerprint, 0, seq, created, created.handle, std::nullopt, 0, false});
    return {{created, seq, seq}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::create ||
        prior->second.fingerprint != fingerprint) {
      return transient<VersionedInode>(EPROTO);
    }
    return {{prior->second.inode, prior->second.sequence, prior->second.sequence},
            prior->second.error, prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<VersionedInode>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<VersionedInode>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<VersionedInode>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<VersionedInode>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  Inode created;
  if (error == 0) error = validate_name(command.name);
  if (error == 0 &&
      (command.inode.data_generation == 0 ||
       (command.inode.kind != InodeKind::regular &&
        command.inode.kind != InodeKind::directory) ||
       (command.inode.kind == InodeKind::directory && command.inode.size != 0))) {
    error = EINVAL;
  }
  const Inode* parent = nullptr;
  if (error == 0) {
    parent = inode_at(staged, command.parent, before);
    if (parent == nullptr) error = ESTALE;
    else if (parent->kind != InodeKind::directory) error = ENOTDIR;
  }
  const InodeVersion* parent_version =
      error == 0 ? inode_version_at(staged, command.parent.inode, before) : nullptr;
  if (error == 0 && command.expected_parent_version &&
      *command.expected_parent_version != parent_version->sequence) {
    error = EAGAIN;
  }
  const DentryKey key{command.parent.inode, command.name};
  if (error == 0 && child_at(staged, key, before)) error = EEXIST;
  if (error == 0 &&
      (staged.next_inode > namespace_core::kCanonicalInodeMax ||
       staged.next_generation == std::numeric_limits<std::uint64_t>::max())) {
    error = EOVERFLOW;
  }
  if (error == 0) {
    created.handle = {staged.next_inode++, staged.next_generation++};
    created.kind = command.inode.kind;
    created.mode = command.inode.mode;
    created.uid = command.inode.uid;
    created.gid = command.inode.gid;
    created.nlink = created.kind == InodeKind::directory ? 2 : 1;
    created.size = command.inode.size;
    created.data_generation = command.inode.data_generation;
    created.directory_generation = created.kind == InodeKind::directory ? 1 : 0;
    created.changed_sequence = sequence;
    const int touch_error = touch_directory(
        staged, command.parent, created.kind == InodeKind::directory ? 1 : 0,
        before, sequence);
    if (touch_error != 0) {
      error = touch_error;
      staged = impl_->state;
      staged.latest_sequence = sequence;
      created = {};
    } else {
      append_inode(staged, sequence, created);
      staged.dentries[key].push_back({sequence, created.handle});
    }
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::create, fingerprint, error, sequence, created,
                   created.handle, std::nullopt, 0, false});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<VersionedInode>(storage_error);
  impl_->state = std::move(staged);
  return {{created, sequence, sequence}, error, sequence, false};
}

MutationResult<VersionedInode> Topology::link(
    RaftTerm term, const LinkCommand& command) {
  return link_at(term, std::nullopt, command);
}

MutationResult<VersionedInode> Topology::apply_link(
    RaftTerm term, RaftSequence sequence, const LinkCommand& command) {
  return link_at(term, sequence, command);
}

MutationResult<VersionedInode> Topology::link_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const LinkCommand& command) {
  const Bytes fingerprint = link_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::link, fingerprint, replay);
        pe != 0) return transient<VersionedInode>(pe);
    if (replay) return {{replay->inode, replay->sequence, replay->sequence}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    if (!check_handle_gen(*impl_->unified, command.inode) ||
        !check_handle_gen(*impl_->unified, command.parent)) {
      return {{}, ESTALE, seq, false};
    }
    auto res = impl_->unified->link_node(
        command.inode.inode, command.parent.inode, command.name, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), EINVAL), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    Inode updated = to_v1_inode(res.value());
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::link, fingerprint, 0, seq, updated, command.inode, std::nullopt, 0, false});
    return {{updated, seq, seq}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::link ||
        prior->second.fingerprint != fingerprint) {
      return transient<VersionedInode>(EPROTO);
    }
    return {{prior->second.inode, prior->second.sequence, prior->second.sequence},
            prior->second.error, prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<VersionedInode>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<VersionedInode>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<VersionedInode>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<VersionedInode>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  Inode updated;
  if (error == 0) error = validate_name(command.name);
  const Inode* child = error == 0 ? inode_at(staged, command.inode, before) : nullptr;
  const Inode* parent = error == 0 ? inode_at(staged, command.parent, before) : nullptr;
  if (error == 0 && child == nullptr) error = ESTALE;
  if (error == 0 && child->kind == InodeKind::directory) error = EPERM;
  if (error == 0 && parent == nullptr) error = ESTALE;
  if (error == 0 && parent->kind != InodeKind::directory) error = ENOTDIR;
  const DentryKey key{command.parent.inode, command.name};
  if (error == 0 && child_at(staged, key, before)) error = EEXIST;
  if (error == 0) {
    if (child->nlink == std::numeric_limits<std::uint64_t>::max()) {
      error = EMLINK;
    } else {
      error = touch_inode(staged, command.inode, before, sequence, 1);
    }
  }
  if (error == 0) {
    error = touch_directory(staged, command.parent, 0, before, sequence);
  }
  if (error == 0) {
    staged.dentries[key].push_back({sequence, command.inode});
    updated = *inode_at(staged, command.inode, sequence);
  } else {
    staged = impl_->state;
    staged.latest_sequence = sequence;
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::link, fingerprint, error, sequence, updated,
                   command.inode, std::nullopt, 0, false});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<VersionedInode>(storage_error);
  impl_->state = std::move(staged);
  return {{updated, sequence, sequence}, error, sequence, false};
}

MutationResult<Removal> Topology::unlink(
    RaftTerm term, const UnlinkCommand& command) {
  return unlink_at(term, std::nullopt, command);
}

MutationResult<Removal> Topology::apply_unlink(
    RaftTerm term, RaftSequence sequence, const UnlinkCommand& command) {
  return unlink_at(term, sequence, command);
}

MutationResult<Removal> Topology::unlink_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const UnlinkCommand& command) {
  const Bytes fingerprint = unlink_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::unlink, fingerprint, replay);
        pe != 0) return transient<Removal>(pe);
    if (replay) return {{replay->primary, replay->flag}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    if (!check_handle_gen(*impl_->unified, command.parent)) return {{}, ESTALE, seq, false};
    auto res = impl_->unified->unlink_node(
        command.parent.inode, command.name, command.expected, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), EINVAL), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::unlink, fingerprint, 0, seq, {}, res.value().inode, std::nullopt, 0, res.value().reclaimed});
    return {{res.value().inode, res.value().reclaimed}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::unlink ||
        prior->second.fingerprint != fingerprint) {
      return transient<Removal>(EPROTO);
    }
    return {{prior->second.primary, prior->second.flag}, prior->second.error,
            prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<Removal>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<Removal>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<Removal>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<Removal>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  Removal result;
  if (error == 0) error = validate_name(command.name);
  const Inode* parent = error == 0 ? inode_at(staged, command.parent, before) : nullptr;
  if (error == 0 && parent == nullptr) error = ESTALE;
  if (error == 0 && parent->kind != InodeKind::directory) error = ENOTDIR;
  const DentryKey key{command.parent.inode, command.name};
  const auto child_handle = error == 0 ? child_at(staged, key, before) : std::nullopt;
  if (error == 0 && !child_handle) error = ENOENT;
  if (error == 0 && command.expected && *command.expected != *child_handle) {
    error = EAGAIN;
  }
  const Inode* found_child =
      error == 0 ? inode_at(staged, *child_handle, before) : nullptr;
  const std::optional<Inode> child_value =
      found_child == nullptr ? std::nullopt
                             : std::optional<Inode>{*found_child};
  const Inode* child = child_value ? &*child_value : nullptr;
  if (error == 0 && child == nullptr) error = ESTALE;
  if (error == 0 && child->kind == InodeKind::directory &&
      has_children(staged, child->handle, before)) {
    error = ENOTEMPTY;
  }
  if (error == 0) {
    result.inode = child->handle;
    const int child_delta = child->kind == InodeKind::directory
                                ? -static_cast<int>(child->nlink)
                                : -1;
    error = touch_inode(staged, child->handle, before, sequence, child_delta);
    if (error == 0) {
      error = touch_directory(staged, command.parent,
                              child->kind == InodeKind::directory ? -1 : 0,
                              before, sequence);
    }
    if (error == 0) {
      staged.dentries[key].push_back({sequence, std::nullopt});
      const Inode* unlinked = inode_at(staged, result.inode, sequence);
      if (unlinked->nlink == 0 && pin_count(staged, result.inode) == 0) {
        staged.inodes.at(result.inode.inode).back().inode.reset();
        result.reclaimed = true;
      }
    }
  }
  if (error != 0) {
    staged = impl_->state;
    staged.latest_sequence = sequence;
    result = {};
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::unlink, fingerprint, error, sequence, {},
                   result.inode, std::nullopt, 0, result.reclaimed});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<Removal>(storage_error);
  impl_->state = std::move(staged);
  return {result, error, sequence, false};
}

MutationResult<RenameResult> Topology::renameat2(
    RaftTerm term, const RenameCommand& command) {
  return rename_at(term, std::nullopt, command);
}

MutationResult<RenameResult> Topology::apply_renameat2(
    RaftTerm term, RaftSequence sequence, const RenameCommand& command) {
  return rename_at(term, sequence, command);
}

MutationResult<RenameResult> Topology::rename(
    RaftTerm term, const RenameCommand& command) {
  if (command.flags != 0) return transient<RenameResult>(EINVAL);
  return rename_at(term, std::nullopt, command);
}

MutationResult<RenameResult> Topology::apply_rename(
    RaftTerm term, RaftSequence sequence, const RenameCommand& command) {
  if (command.flags != 0) return transient<RenameResult>(EINVAL);
  return rename_at(term, sequence, command);
}

MutationResult<RenameResult> Topology::rename_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const RenameCommand& command) {
  const Bytes fingerprint = rename_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::rename, fingerprint, replay);
        pe != 0) return transient<RenameResult>(pe);
    if (replay) return {{replay->primary, replay->secondary, replay->flag}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    if (!check_handle_gen(*impl_->unified, command.old_parent) ||
        !check_handle_gen(*impl_->unified, command.new_parent)) {
      return {{}, ESTALE, seq, false};
    }
    auto res = impl_->unified->renameat2_nodes(
        command.old_parent.inode, command.old_name, command.new_parent.inode,
        command.new_name, command.flags, command.expected_source, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), EINVAL), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::rename, fingerprint, 0, seq, {}, res.value().inode, res.value().replaced, 0, res.value().replaced_reclaimed});
    return {{res.value().inode, res.value().replaced, res.value().replaced_reclaimed}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::rename ||
        prior->second.fingerprint != fingerprint) {
      return transient<RenameResult>(EPROTO);
    }
    return {{prior->second.primary, prior->second.secondary, prior->second.flag},
            prior->second.error, prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<RenameResult>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<RenameResult>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<RenameResult>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<RenameResult>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  RenameResult result;
  if ((command.flags & ~(kRenameNoReplace | kRenameExchange)) != 0) {
    error = EOPNOTSUPP;
  } else if (command.flags == (kRenameNoReplace | kRenameExchange)) {
    error = EINVAL;
  }
  if (error == 0) error = validate_name(command.old_name);
  if (error == 0) error = validate_name(command.new_name);
  const Inode* old_parent =
      error == 0 ? inode_at(staged, command.old_parent, before) : nullptr;
  const Inode* new_parent =
      error == 0 ? inode_at(staged, command.new_parent, before) : nullptr;
  if (error == 0 && (old_parent == nullptr || new_parent == nullptr)) error = ESTALE;
  if (error == 0 && (old_parent->kind != InodeKind::directory ||
                     new_parent->kind != InodeKind::directory)) {
    error = ENOTDIR;
  }
  const DentryKey old_key{command.old_parent.inode, command.old_name};
  const DentryKey new_key{command.new_parent.inode, command.new_name};
  const auto source_handle = error == 0 ? child_at(staged, old_key, before)
                                        : std::nullopt;
  if (error == 0 && !source_handle) error = ENOENT;
  if (error == 0 && command.expected_source &&
      *command.expected_source != *source_handle) {
    error = EAGAIN;
  }
  const auto target_handle = error == 0 ? child_at(staged, new_key, before)
                                        : std::nullopt;
  if (error == 0 && command.flags == kRenameNoReplace && target_handle) {
    error = EEXIST;
  }
  if (error == 0 && command.flags == kRenameExchange && !target_handle) {
    error = ENOENT;
  }
  const Inode* found_source =
      error == 0 ? inode_at(staged, *source_handle, before) : nullptr;
  const Inode* found_target = error == 0 && target_handle
                                  ? inode_at(staged, *target_handle, before)
                                  : nullptr;
  const std::optional<Inode> source_value =
      found_source == nullptr ? std::nullopt
                              : std::optional<Inode>{*found_source};
  const std::optional<Inode> target_value =
      found_target == nullptr ? std::nullopt
                              : std::optional<Inode>{*found_target};
  const Inode* source = source_value ? &*source_value : nullptr;
  const Inode* target = target_value ? &*target_value : nullptr;
  if (error == 0 && (source == nullptr || (target_handle && target == nullptr))) {
    error = ESTALE;
  }
  const bool no_op = error == 0 &&
                     (old_key == new_key || target_handle == source_handle);
  if (error == 0 && !no_op && source->kind == InodeKind::directory &&
      is_descendant_or_self(staged, command.new_parent.inode,
                            source->handle.inode, before)) {
    error = EINVAL;
  }
  if (error == 0 && !no_op && target && command.flags == 0) {
    if (source->kind == InodeKind::directory &&
        target->kind != InodeKind::directory) {
      error = ENOTDIR;
    } else if (source->kind != InodeKind::directory &&
               target->kind == InodeKind::directory) {
      error = EISDIR;
    } else if (target->kind == InodeKind::directory &&
               has_children(staged, target->handle, before)) {
      error = ENOTEMPTY;
    }
  }
  if (error == 0 && !no_op && target && command.flags == kRenameExchange &&
      target->kind == InodeKind::directory &&
      is_descendant_or_self(staged, command.old_parent.inode,
                            target->handle.inode, before)) {
    error = EINVAL;
  }
  if (error == 0) {
    result.inode = source->handle;
    result.replaced = no_op ? std::nullopt : target_handle;
    if (!no_op) {
      std::map<std::uint64_t, int> parent_deltas;
      parent_deltas[command.old_parent.inode] = 0;
      parent_deltas[command.new_parent.inode] = 0;
      if (source->kind == InodeKind::directory &&
          command.old_parent != command.new_parent) {
        --parent_deltas[command.old_parent.inode];
        ++parent_deltas[command.new_parent.inode];
      }
      if (target && target->kind == InodeKind::directory) {
        if (command.flags == kRenameExchange &&
            command.old_parent != command.new_parent) {
          --parent_deltas[command.new_parent.inode];
          ++parent_deltas[command.old_parent.inode];
        } else if (command.flags == 0) {
          --parent_deltas[command.new_parent.inode];
        }
      }
      error = touch_inode(staged, source->handle, before, sequence, 0);
      if (error == 0 && target) {
        const int target_delta = command.flags == kRenameExchange
                                     ? 0
                                     : (target->kind == InodeKind::directory
                                            ? -static_cast<int>(target->nlink)
                                            : -1);
        error = touch_inode(staged, target->handle, before, sequence,
                            target_delta);
      }
      if (error == 0) {
        for (const auto& [parent_number, delta] : parent_deltas) {
          const InodeVersion* version =
              inode_version_at(staged, parent_number, before);
          if (version == nullptr || !version->inode) {
            error = ESTALE;
            break;
          }
          error = touch_directory(staged, version->inode->handle, delta,
                                  before, sequence);
          if (error != 0) break;
        }
      }
      if (error == 0) {
        staged.dentries[old_key].push_back({sequence, std::nullopt});
        staged.dentries[new_key].push_back({sequence, source->handle});
        if (command.flags == kRenameExchange) {
          staged.dentries[old_key].back().child = target->handle;
        } else if (target) {
          const Inode* replaced = inode_at(staged, target->handle, sequence);
          if (replaced->nlink == 0 && pin_count(staged, target->handle) == 0) {
            staged.inodes.at(target->handle.inode).back().inode.reset();
            result.replaced_reclaimed = true;
          }
        }
      }
    }
  }
  if (error != 0) {
    staged = impl_->state;
    staged.latest_sequence = sequence;
    result = {};
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::rename, fingerprint, error, sequence, {},
                   result.inode, result.replaced, 0, result.replaced_reclaimed});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<RenameResult>(storage_error);
  impl_->state = std::move(staged);
  return {result, error, sequence, false};
}

MutationResult<OpenPin> Topology::open_inode(
    RaftTerm term, const OpenCommand& command) {
  return open_at(term, std::nullopt, command);
}

MutationResult<OpenPin> Topology::apply_open_inode(
    RaftTerm term, RaftSequence sequence, const OpenCommand& command) {
  return open_at(term, sequence, command);
}

MutationResult<OpenPin> Topology::open_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const OpenCommand& command) {
  const Bytes fingerprint = open_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::open, fingerprint, replay);
        pe != 0) return transient<OpenPin>(pe);
    if (replay) return {{replay->pin_id, replay->primary}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    if (!check_handle_gen(*impl_->unified, command.inode)) return {{}, ESTALE, seq, false};
    auto res = impl_->unified->open_pin(command.request.client.bytes, command.inode.inode, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), ESTALE), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::open, fingerprint, 0, seq, {}, res.value().inode, std::nullopt, res.value().pin_id, false});
    return {{res.value().pin_id, res.value().inode}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::open ||
        prior->second.fingerprint != fingerprint) {
      return transient<OpenPin>(EPROTO);
    }
    return {{prior->second.pin_id, prior->second.primary}, prior->second.error,
            prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<OpenPin>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<OpenPin>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<OpenPin>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<OpenPin>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  OpenPin pin;
  if (inode_at(staged, command.inode, before) == nullptr) error = ESTALE;
  if (error == 0 && staged.next_pin == std::numeric_limits<std::uint64_t>::max()) {
    error = EOVERFLOW;
  }
  if (error == 0) {
    pin = {staged.next_pin++, command.inode};
    staged.pins.emplace(pin.id, pin.inode);
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::open, fingerprint, error, sequence, {},
                   pin.inode, std::nullopt, pin.id, false});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<OpenPin>(storage_error);
  impl_->state = std::move(staged);
  return {pin, error, sequence, false};
}

MutationResult<Removal> Topology::close_inode(
    RaftTerm term, const CloseCommand& command) {
  return close_at(term, std::nullopt, command);
}

MutationResult<Removal> Topology::apply_close_inode(
    RaftTerm term, RaftSequence sequence, const CloseCommand& command) {
  return close_at(term, sequence, command);
}

MutationResult<Removal> Topology::close_at(
    RaftTerm term, std::optional<RaftSequence> committed,
    const CloseCommand& command) {
  const Bytes fingerprint = close_fingerprint(command);
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    std::optional<StoredResult> replay;
    if (int pe = unified_precheck(impl_->state, *impl_->unified, term, committed,
                                  command.request, OperationKind::close, fingerprint, replay);
        pe != 0) return transient<Removal>(pe);
    if (replay) return {{replay->primary, replay->flag}, replay->error, replay->sequence, true};
    const RaftSequence seq = committed.value_or(impl_->state.latest_sequence + 1);
    auto res = impl_->unified->close_pin(command.pin.id, command.pin.inode, seq, false);
    if (!res) return {{}, port_err_to_errno(res.error(), EBADF), seq, false};
    impl_->state.latest_sequence = std::max(impl_->state.latest_sequence, seq);
    save_unified_result(impl_->state, *impl_->unified, command.request,
                        {OperationKind::close, fingerprint, 0, seq, {}, res.value().inode, std::nullopt, command.pin.id, res.value().reclaimed});
    return {{res.value().inode, res.value().reclaimed}, 0, seq, false};
  }
  const auto prior = impl_->state.results.find(command.request);
  if (prior != impl_->state.results.end()) {
    if (prior->second.kind != OperationKind::close ||
        prior->second.fingerprint != fingerprint) {
      return transient<Removal>(EPROTO);
    }
    return {{prior->second.primary, prior->second.flag}, prior->second.error,
            prior->second.sequence, true};
  }
  if (term != impl_->state.term) return transient<Removal>(EAGAIN);
  int error = validate_request(impl_->state, command.request);
  if (error != 0) return transient<Removal>(error);
  if (impl_->state.latest_sequence == std::numeric_limits<RaftSequence>::max()) {
    return transient<Removal>(EOVERFLOW);
  }
  if (committed && *committed <= impl_->state.latest_sequence) {
    return transient<Removal>(ERANGE);
  }
  State staged = impl_->state;
  const RaftSequence before = staged.latest_sequence;
  const RaftSequence sequence = committed.value_or(before + 1);
  staged.latest_sequence = sequence;
  Removal result;
  const auto pin = staged.pins.find(command.pin.id);
  if (pin == staged.pins.end()) error = EBADF;
  if (error == 0 && pin->second != command.pin.inode) error = EAGAIN;
  if (error == 0) {
    result.inode = pin->second;
    staged.pins.erase(pin);
    const Inode* inode = inode_at(staged, result.inode, before);
    if (inode == nullptr) {
      error = EIO;
    } else if (inode->nlink == 0 && pin_count(staged, result.inode) == 0) {
      reclaim(staged, sequence, result.inode);
      result.reclaimed = true;
    }
  }
  if (error != 0) {
    staged = impl_->state;
    staged.latest_sequence = sequence;
    result = {};
  }
  staged.client_highest[command.request.client] = command.request.sequence;
  staged.results.emplace(
      command.request,
      StoredResult{OperationKind::close, fingerprint, error, sequence, {},
                   result.inode, std::nullopt, command.pin.id,
                   result.reclaimed});
  const int storage_error = impl_->storage->replace(encode_state(staged));
  if (storage_error != 0) return transient<Removal>(storage_error);
  impl_->state = std::move(staged);
  return {result, error, sequence, false};
}

Result<VersionedInode> Topology::lookup(InodeHandle parent,
                                        std::string_view name) const {
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    const int err = validate_name(name);
    if (err != 0) return Result<VersionedInode>::failure(err);
    auto p_res = impl_->unified->read_inode(parent.inode);
    if (!p_res || p_res.value().inode_gen != parent.generation) {
      return Result<VersionedInode>::failure(ESTALE);
    }
    if (p_res.value().kind != namespace_core::InodeKindV2::directory) {
      return Result<VersionedInode>::failure(ENOTDIR);
    }
    auto id_res = impl_->unified->lookup(parent.inode, name);
    if (!id_res) {
      return Result<VersionedInode>::failure(
          port_err_to_errno(id_res.error(), ENOENT));
    }
    auto r_res = impl_->unified->read_inode(id_res.value());
    if (!r_res) {
      return Result<VersionedInode>::failure(
          port_err_to_errno(r_res.error(), ESTALE));
    }
    const auto seq = impl_->state.latest_sequence;
    return Result<VersionedInode>::success(
        {to_v1_inode(r_res.value()), r_res.value().changed_seq, seq});
  }
  const RaftSequence sequence = impl_->state.latest_sequence;
  const int error = validate_name(name);
  if (error != 0) return Result<VersionedInode>::failure(error);
  const Inode* parent_inode = inode_at(impl_->state, parent, sequence);
  if (parent_inode == nullptr) return Result<VersionedInode>::failure(ESTALE);
  if (parent_inode->kind != InodeKind::directory) {
    return Result<VersionedInode>::failure(ENOTDIR);
  }
  const auto child = child_at(impl_->state, {parent.inode, std::string(name)},
                              sequence);
  if (!child) return Result<VersionedInode>::failure(ENOENT);
  return getattr_at(impl_->state, *child, sequence);
}

Result<VersionedInode> Topology::lookup(InodeHandle parent,
                                        std::string_view name,
                                        Snapshot snapshot_value) const {
  std::lock_guard lock(impl_->mutex);
  if (snapshot_value.sequence > impl_->state.latest_sequence) {
    return Result<VersionedInode>::failure(EINVAL);
  }
  const int error = validate_name(name);
  if (error != 0) return Result<VersionedInode>::failure(error);
  if (impl_->unified) {
    auto p_res = impl_->unified->getattr_at_sequence(parent.inode, snapshot_value.sequence);
    if (!p_res || p_res.value().inode_gen != parent.generation) return Result<VersionedInode>::failure(ESTALE);
    if (p_res.value().kind != namespace_core::InodeKindV2::directory) return Result<VersionedInode>::failure(ENOTDIR);
    auto id_res = impl_->unified->lookup_at_sequence(parent.inode, name, snapshot_value.sequence);
    if (!id_res) return Result<VersionedInode>::failure(port_err_to_errno(id_res.error(), ENOENT));
    auto r_res = impl_->unified->getattr_at_sequence(id_res.value(), snapshot_value.sequence);
    if (!r_res) return Result<VersionedInode>::failure(port_err_to_errno(r_res.error(), ESTALE));
    return Result<VersionedInode>::success({to_v1_inode(r_res.value()), r_res.value().changed_seq, snapshot_value.sequence});
  }
  const Inode* parent_inode =
      inode_at(impl_->state, parent, snapshot_value.sequence);
  if (parent_inode == nullptr) return Result<VersionedInode>::failure(ESTALE);
  if (parent_inode->kind != InodeKind::directory) {
    return Result<VersionedInode>::failure(ENOTDIR);
  }
  const auto child = child_at(impl_->state,
                              {parent.inode, std::string(name)},
                              snapshot_value.sequence);
  if (!child) return Result<VersionedInode>::failure(ENOENT);
  return getattr_at(impl_->state, *child, snapshot_value.sequence);
}

Result<VersionedInode> Topology::getattr(InodeHandle inode) const {
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    auto r_res = impl_->unified->read_inode(inode.inode);
    if (!r_res || r_res.value().inode_gen != inode.generation) {
      return Result<VersionedInode>::failure(ESTALE);
    }
    return Result<VersionedInode>::success(
        {to_v1_inode(r_res.value()), r_res.value().changed_seq,
         impl_->state.latest_sequence});
  }
  return getattr_at(impl_->state, inode, impl_->state.latest_sequence);
}

Result<VersionedInode> Topology::getattr(
    InodeHandle inode, Snapshot snapshot_value) const {
  std::lock_guard lock(impl_->mutex);
  if (snapshot_value.sequence > impl_->state.latest_sequence) {
    return Result<VersionedInode>::failure(EINVAL);
  }
  if (impl_->unified) {
    auto r_res = impl_->unified->getattr_at_sequence(inode.inode, snapshot_value.sequence);
    if (!r_res || r_res.value().inode_gen != inode.generation) return Result<VersionedInode>::failure(ESTALE);
    return Result<VersionedInode>::success({to_v1_inode(r_res.value()), r_res.value().changed_seq, snapshot_value.sequence});
  }
  return getattr_at(impl_->state, inode, snapshot_value.sequence);
}

Result<std::uint64_t> Topology::open_pin_count(InodeHandle inode) const {
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    auto r_res = impl_->unified->read_inode(inode.inode);
    if (!r_res || r_res.value().inode_gen != inode.generation) {
      return Result<std::uint64_t>::failure(ESTALE);
    }
    auto cnt = impl_->unified->open_pin_count(inode.inode);
    if (!cnt) return Result<std::uint64_t>::failure(EIO);
    return Result<std::uint64_t>::success(cnt.value());
  }
  if (inode_at(impl_->state, inode, impl_->state.latest_sequence) == nullptr) {
    return Result<std::uint64_t>::failure(ESTALE);
  }
  return Result<std::uint64_t>::success(pin_count(impl_->state, inode));
}

int Topology::validate() const {
  std::lock_guard lock(impl_->mutex);
  if (impl_->unified) {
    auto st = impl_->unified->validate_topology();
    return st ? 0 : port_err_to_errno(st.error(), EIO);
  }
  return validate_state(impl_->state);
}

}  // namespace harnessfs::namespace_topology
