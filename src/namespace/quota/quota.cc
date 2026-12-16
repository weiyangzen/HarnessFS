#include <harnessfs/namespace/quota/quota.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <utility>

namespace harnessfs::namespace_quota {
namespace {

using Bytes = namespace_core::Bytes;
using namespace_attributes::AccessControlList;
using namespace_attributes::AclAction;
using namespace_attributes::AclChange;
using namespace_attributes::AclEntry;
using namespace_attributes::AclTag;
using InodeKind = namespace_attributes::InodeKind;
using namespace_attributes::validate_acl;
using namespace_attributes::validate_xattr_name;

constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'Q', 'A'};
constexpr std::uint32_t kFormatVersionV1 = 1;
constexpr std::uint32_t kFormatVersionV2 = 2;
constexpr std::size_t kMaximumEntries = 1U << 20;
constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumFingerprintBytes = 1U << 20;

struct DentryKey {
  std::uint64_t parent{};
  std::string name;
  friend bool operator==(const DentryKey&, const DentryKey&) = default;
  friend auto operator<=>(const DentryKey&, const DentryKey&) = default;
};

struct QuotaRecord {
  QuotaLimits limits;
  QuotaUsage usage;
  QuotaUsageBreakdown breakdown;
};

struct StoredResult {
  Bytes fingerprint;
  MutationResult reply;
};

struct State {
  bool inode_version_aware{false};
  FileHandle root{};
  RaftTerm term{1};
  NamespaceSequence latest_sequence{};
  std::uint64_t next_pin{1};
  std::map<std::uint64_t, AttributeRecord> inodes;
  std::map<DentryKey, FileHandle> dentries;
  std::map<std::uint64_t, QuotaRecord> quotas;
  std::map<std::uint64_t, OpenPin> pins;
  std::map<RequestId, StoredResult> results;
  // Unique-inode -> {quota_dir_ino -> direct_link_count} (maintained without
  // iterating dentries during quota computation).
  std::map<std::uint64_t, std::map<std::uint64_t, std::uint64_t>> inode_domains;
  std::map<std::uint64_t, std::uint64_t> inode_last_domain;
  std::map<std::uint64_t, std::map<std::uint64_t, std::uint64_t>>
      version_retained_by_dir_inode;
};

int validate_name(std::string_view name) {
  if (name.empty() || name.size() > kMaximumNameBytes || name == "." ||
      name == ".." || name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

std::uint64_t checksum(std::span<const std::byte> bytes) {
  std::uint64_t acc = static_cast<std::uint64_t>(bytes.size()) << 32U;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    const std::uint64_t lane =
        static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes[i]));
    acc ^= (lane << ((i & 7U) * 8U));
    acc = (acc << 7U) | (acc >> 57U);
  }
  return acc;
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(static_cast<std::byte>(value)); }
  void u32(std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) u8(value >> shift);
  }
  void u64(std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) u8(value >> shift);
  }
  void raw(std::span<const std::uint8_t> value) {
    for (const auto byte : value) u8(byte);
  }
  void bytes(std::span<const std::byte> value) {
    u64(value.size());
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void string(std::string_view value) {
    u64(value.size());
    for (const unsigned char byte : value) u8(byte);
  }
  void handle(FileHandle value) {
    raw(value.cluster.bytes);
    u64(value.inode);
    u64(value.generation);
  }
  void request(RequestId value) {
    raw(value.client.bytes);
    u64(value.sequence);
  }
  void optional_u64(std::optional<std::uint64_t> value) {
    u8(value.has_value());
    if (value) u64(*value);
  }
  void acl(const AccessControlList& value) {
    u64(value.entries.size());
    for (const auto& entry : value.entries) {
      u8(static_cast<std::uint8_t>(entry.tag));
      u8(entry.qualifier.has_value());
      if (entry.qualifier) u32(*entry.qualifier);
      u8(entry.permissions);
    }
  }
  void optional_acl(const std::optional<AccessControlList>& value) {
    u8(value.has_value());
    if (value) acl(*value);
  }
  void attributes(const AttributeRecord& value) {
    handle(value.handle);
    u8(static_cast<std::uint8_t>(value.kind));
    u32(value.mode);
    u32(value.uid);
    u32(value.gid);
    u64(value.nlink);
    u64(value.logical_bytes);
    u64(value.raw_bytes);
    u64(value.attribute_generation);
    u64(value.directory_generation);
    u64(value.changed_sequence);
    u64(value.open_pins);
    u64(value.xattrs.size());
    for (const auto& [name, data] : value.xattrs) {
      string(name);
      bytes(data);
    }
    optional_acl(value.access_acl);
    optional_acl(value.default_acl);
  }
  void limits(const QuotaLimits& value) {
    optional_u64(value.logical_bytes);
    optional_u64(value.raw_bytes);
  }
  void usage(const QuotaUsage& value) {
    u64(value.logical_bytes);
    u64(value.raw_bytes);
  }
  void quota(const QuotaStatus& value) {
    handle(value.directory);
    limits(value.limits);
    usage(value.usage);
  }
  void pin(const OpenPin& value) {
    u64(value.id);
    handle(value.inode);
  }
  void reply(const MutationResult& value) {
    u32(static_cast<std::uint32_t>(value.error));
    u64(value.committed_sequence);
    u8(value.attributes.has_value());
    if (value.attributes) attributes(*value.attributes);
    u8(value.pin.has_value());
    if (value.pin) pin(*value.pin);
    u8(value.quota.has_value());
    if (value.quota) quota(*value.quota);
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
  bool raw(std::span<std::uint8_t> value) {
    for (auto& byte : value) {
      if (!u8(byte)) return false;
    }
    return true;
  }
  bool bytes(Bytes& value, std::size_t maximum) {
    std::uint64_t size{};
    if (!u64(size) || size > maximum || size > limit_ - position_) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(position_),
                 bytes_.begin() + static_cast<std::ptrdiff_t>(position_ + size));
    position_ += static_cast<std::size_t>(size);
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
  bool handle(FileHandle& value) {
    return raw(value.cluster.bytes) && u64(value.inode) && u64(value.generation);
  }
  bool request(RequestId& value) {
    return raw(value.client.bytes) && u64(value.sequence);
  }
  bool optional_u64(std::optional<std::uint64_t>& value) {
    std::uint8_t present{};
    std::uint64_t number{};
    if (!u8(present) || present > 1 || (present && !u64(number))) return false;
    value = present ? std::optional{number} : std::nullopt;
    return true;
  }
  bool acl(AccessControlList& value) {
    std::uint64_t count{};
    if (!u64(count) || count > kMaximumEntries) return false;
    value.entries.clear();
    value.entries.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t index = 0; index < count; ++index) {
      AclEntry entry;
      std::uint8_t tag{};
      std::uint8_t qualified{};
      std::uint32_t qualifier{};
      if (!u8(tag) || tag > static_cast<std::uint8_t>(AclTag::other) ||
          !u8(qualified) || qualified > 1 ||
          (qualified && !u32(qualifier)) || !u8(entry.permissions)) {
        return false;
      }
      entry.tag = static_cast<AclTag>(tag);
      if (qualified) entry.qualifier = qualifier;
      value.entries.push_back(entry);
    }
    return validate_acl(value) == 0;
  }
  bool optional_acl(std::optional<AccessControlList>& value) {
    std::uint8_t present{};
    AccessControlList acl_value;
    if (!u8(present) || present > 1 || (present && !acl(acl_value))) return false;
    value = present ? std::optional{std::move(acl_value)} : std::nullopt;
    return true;
  }
  bool attributes(AttributeRecord& value) {
    std::uint8_t kind{};
    std::uint64_t count{};
    if (!handle(value.handle) || !u8(kind) ||
        kind > static_cast<std::uint8_t>(InodeKind::symlink) ||
        !u32(value.mode) || !u32(value.uid) || !u32(value.gid) ||
        !u64(value.nlink) || !u64(value.logical_bytes) ||
        !u64(value.raw_bytes) || !u64(value.attribute_generation) ||
        value.attribute_generation == 0 || !u64(value.directory_generation) ||
        !u64(value.changed_sequence) || !u64(value.open_pins) ||
        !u64(count) || count > kMaximumEntries) {
      return false;
    }
    value.kind = static_cast<InodeKind>(kind);
    for (std::uint64_t index = 0; index < count; ++index) {
      std::string name;
      Bytes data;
      if (!string(name, namespace_attributes::kMaximumXattrNameBytes) ||
          validate_xattr_name(name) != 0 ||
          !bytes(data, namespace_attributes::kMaximumXattrValueBytes) ||
          !value.xattrs.emplace(std::move(name), std::move(data)).second) {
        return false;
      }
    }
    return optional_acl(value.access_acl) && optional_acl(value.default_acl) &&
           (value.kind == InodeKind::directory || !value.default_acl) &&
           ((value.kind == InodeKind::directory) ==
            (value.directory_generation != 0));
  }
  bool limits(QuotaLimits& value) {
    return optional_u64(value.logical_bytes) && optional_u64(value.raw_bytes);
  }
  bool usage(QuotaUsage& value) {
    return u64(value.logical_bytes) && u64(value.raw_bytes);
  }
  bool quota(QuotaStatus& value) {
    return handle(value.directory) && limits(value.limits) && usage(value.usage);
  }
  bool pin(OpenPin& value) { return u64(value.id) && handle(value.inode); }
  bool reply(MutationResult& value) {
    std::uint32_t error{};
    std::uint8_t present{};
    if (!u32(error) || !u64(value.committed_sequence) || !u8(present) ||
        present > 1) return false;
    value.error = static_cast<int>(error);
    if (present) {
      AttributeRecord attributes_value;
      if (!attributes(attributes_value)) return false;
      value.attributes = std::move(attributes_value);
    }
    if (!u8(present) || present > 1) return false;
    if (present) {
      OpenPin pin_value;
      if (!pin(pin_value)) return false;
      value.pin = pin_value;
    }
    if (!u8(present) || present > 1) return false;
    if (present) {
      QuotaStatus quota_value;
      if (!quota(quota_value)) return false;
      value.quota = quota_value;
    }
    return true;
  }
  [[nodiscard]] bool finished() const noexcept { return position_ == limit_; }

 private:
  std::span<const std::byte> bytes_;
  std::size_t limit_{};
  std::size_t position_{};
};

const AttributeRecord* find_inode(const State& state, FileHandle handle) {
  const auto found = state.inodes.find(handle.inode);
  return found != state.inodes.end() && found->second.handle == handle
             ? &found->second
             : nullptr;
}

int require_directory(const State& state, FileHandle handle) {
  const auto* inode = find_inode(state, handle);
  if (inode == nullptr) return ESTALE;
  return inode->kind == InodeKind::directory ? 0 : ENOTDIR;
}

int add(std::uint64_t& target, std::uint64_t value) {
  if (value > std::numeric_limits<std::uint64_t>::max() - target) {
    return EOVERFLOW;
  }
  target += value;
  return 0;
}

void add_inode_domain_link(State& state, std::uint64_t child_ino,
                           std::uint64_t parent_dir_ino) {
  ++state.inode_domains[child_ino][parent_dir_ino];
  state.inode_last_domain[child_ino] = parent_dir_ino;
}

void remove_inode_domain_link(State& state, std::uint64_t child_ino,
                              std::uint64_t parent_dir_ino) {
  state.inode_last_domain[child_ino] = parent_dir_ino;
  const auto dit = state.inode_domains.find(child_ino);
  if (dit == state.inode_domains.end()) return;
  const auto pit = dit->second.find(parent_dir_ino);
  if (pit == dit->second.end()) return;
  if (pit->second <= 1U) {
    dit->second.erase(pit);
    if (dit->second.empty()) state.inode_domains.erase(dit);
  } else {
    --pit->second;
  }
}

bool inode_has_retained_version_bytes(const State& state,
                                      std::uint64_t ino) noexcept {
  for (const auto& [_, by_ino] : state.version_retained_by_dir_inode) {
    const auto it = by_ino.find(ino);
    if (it != by_ino.end() && it->second > 0) return true;
  }
  return false;
}

int recompute_usage(State& state, bool enforce_limits,
                    const InodeRetentionQueryFn& retention_query = {}) {
  for (auto& [_, quota] : state.quotas) {
    quota.usage = {};
    quota.breakdown = {};
  }
  if (!state.inode_version_aware) {
    for (const auto& [key, child] : state.dentries) {
      const auto quota = state.quotas.find(key.parent);
      const auto* attributes = find_inode(state, child);
      if (quota == state.quotas.end() || attributes == nullptr) return EIO;
      if (add(quota->second.usage.logical_bytes, attributes->logical_bytes) != 0 ||
          add(quota->second.usage.raw_bytes, attributes->raw_bytes) != 0) {
        return EOVERFLOW;
      }
      quota->second.breakdown.live_logical_bytes =
          quota->second.usage.logical_bytes;
      quota->second.breakdown.live_raw_bytes = quota->second.usage.raw_bytes;
    }
  } else {
    // V2 unique-inode + retained-version-delta accounting: NEVER iterates
    // dentries. Charges each unique inode at most once per owning quota
    // directory, and keeps open-unlinked or retention-held inodes charged!
    for (const auto& [ino, attr] : state.inodes) {
      if (attr.kind == InodeKind::directory) continue;
      const auto dom_it = state.inode_domains.find(ino);
      if (dom_it != state.inode_domains.end() && !dom_it->second.empty()) {
        for (const auto& [dir_ino, link_cnt] : dom_it->second) {
          (void)link_cnt;
          const auto qit = state.quotas.find(dir_ino);
          if (qit == state.quotas.end()) return EIO;
          if (add(qit->second.breakdown.live_logical_bytes,
                  attr.logical_bytes) != 0 ||
              add(qit->second.breakdown.live_raw_bytes, attr.raw_bytes) != 0) {
            return EOVERFLOW;
          }
        }
      } else {
        const auto last_it = state.inode_last_domain.find(ino);
        const std::uint64_t owner_dir =
            last_it != state.inode_last_domain.end() ? last_it->second
                                                     : state.root.inode;
        const auto qit = state.quotas.find(owner_dir);
        if (qit == state.quotas.end()) return EIO;
        if (attr.open_pins > 0) {
          if (add(qit->second.breakdown.live_logical_bytes,
                  attr.logical_bytes) != 0 ||
              add(qit->second.breakdown.live_raw_bytes, attr.raw_bytes) != 0) {
            return EOVERFLOW;
          }
        } else if (retention_query && retention_query(ino).any() &&
                   !inode_has_retained_version_bytes(state, ino)) {
          if (add(qit->second.breakdown.version_retained_raw_bytes,
                  attr.raw_bytes) != 0) {
            return EOVERFLOW;
          }
        }
      }
    }
    for (const auto& [dir_ino, by_ino] : state.version_retained_by_dir_inode) {
      const auto qit = state.quotas.find(dir_ino);
      if (qit == state.quotas.end()) return EIO;
      for (const auto& [_, ret_bytes] : by_ino) {
        if (add(qit->second.breakdown.version_retained_raw_bytes, ret_bytes) !=
            0) {
          return EOVERFLOW;
        }
      }
    }
    for (auto& [_, quota] : state.quotas) {
      quota.usage.logical_bytes = quota.breakdown.live_logical_bytes;
      quota.usage.raw_bytes = quota.breakdown.live_raw_bytes;
      if (add(quota.usage.raw_bytes,
              quota.breakdown.version_retained_raw_bytes) != 0) {
        return EOVERFLOW;
      }
    }
  }
  if (enforce_limits) {
    for (const auto& [_, quota] : state.quotas) {
      if ((quota.limits.logical_bytes &&
           quota.usage.logical_bytes > *quota.limits.logical_bytes) ||
          (quota.limits.raw_bytes &&
           quota.usage.raw_bytes > *quota.limits.raw_bytes)) {
        return EDQUOT;
      }
    }
  }
  return 0;
}

void recompute_nlinks(State& state) {
  std::map<std::uint64_t, std::uint64_t> direct_links;
  std::map<std::uint64_t, std::uint64_t> child_directories;
  for (const auto& [key, child] : state.dentries) {
    ++direct_links[child.inode];
    const auto* attributes = find_inode(state, child);
    if (attributes != nullptr && attributes->kind == InodeKind::directory) {
      ++child_directories[key.parent];
    }
  }
  for (auto& [number, attributes] : state.inodes) {
    if (attributes.kind == InodeKind::directory) {
      const bool linked = attributes.handle == state.root || direct_links[number] != 0;
      attributes.nlink = linked ? 2 + child_directories[number] : 0;
    } else {
      attributes.nlink = direct_links[number];
    }
  }
}

int touch(AttributeRecord& attributes, NamespaceSequence sequence) {
  if (attributes.attribute_generation ==
      std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
  ++attributes.attribute_generation;
  attributes.changed_sequence = sequence;
  if (attributes.kind == InodeKind::directory) {
    if (attributes.directory_generation ==
        std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
    ++attributes.directory_generation;
  }
  return 0;
}

bool reclaim_unlinked(State& state, std::uint64_t inode,
                      const InodeRetentionQueryFn& retention_query = {}) {
  const auto found = state.inodes.find(inode);
  if (found != state.inodes.end() && found->second.nlink == 0 &&
      found->second.open_pins == 0 && found->second.handle != state.root) {
    if (state.inode_version_aware) {
      if ((retention_query && retention_query(inode).any()) ||
          inode_has_retained_version_bytes(state, inode)) {
        return false;
      }
    }
    state.quotas.erase(inode);
    state.inode_domains.erase(inode);
    state.inode_last_domain.erase(inode);
    state.inodes.erase(found);
    return true;
  }
  return false;
}

std::optional<std::uint64_t> directory_parent(const State& state,
                                               std::uint64_t inode) {
  for (const auto& [key, child] : state.dentries) {
    if (child.inode == inode) return key.parent;
  }
  return std::nullopt;
}

bool is_descendant_or_self(const State& state, std::uint64_t candidate,
                           std::uint64_t ancestor) {
  for (std::size_t depth = 0; depth <= state.inodes.size(); ++depth) {
    if (candidate == ancestor) return true;
    const auto parent = directory_parent(state, candidate);
    if (!parent) return false;
    candidate = *parent;
  }
  return true;
}

Bytes encode_state(const State& state) {
  Writer writer;
  writer.raw(kMagic);
  writer.u32(state.inode_version_aware ? kFormatVersionV2 : kFormatVersionV1);
  writer.handle(state.root);
  writer.u64(state.term);
  writer.u64(state.latest_sequence);
  writer.u64(state.next_pin);
  writer.u64(state.inodes.size());
  for (const auto& [number, attributes] : state.inodes) {
    writer.u64(number);
    writer.attributes(attributes);
  }
  writer.u64(state.dentries.size());
  for (const auto& [key, child] : state.dentries) {
    writer.u64(key.parent);
    writer.string(key.name);
    writer.handle(child);
  }
  writer.u64(state.quotas.size());
  for (const auto& [inode, quota] : state.quotas) {
    writer.u64(inode);
    writer.limits(quota.limits);
    writer.usage(quota.usage);
    if (state.inode_version_aware) {
      writer.u64(quota.breakdown.live_logical_bytes);
      writer.u64(quota.breakdown.live_raw_bytes);
      writer.u64(quota.breakdown.version_retained_raw_bytes);
    }
  }
  writer.u64(state.pins.size());
  for (const auto& [id, pin] : state.pins) {
    writer.u64(id);
    writer.pin(pin);
  }
  writer.u64(state.results.size());
  for (const auto& [request, result] : state.results) {
    writer.request(request);
    writer.bytes(result.fingerprint);
    writer.reply(result.reply);
  }
  if (state.inode_version_aware) {
    writer.u64(state.inode_domains.size());
    for (const auto& [ino, doms] : state.inode_domains) {
      writer.u64(ino);
      writer.u64(doms.size());
      for (const auto& [dir_ino, cnt] : doms) {
        writer.u64(dir_ino);
        writer.u64(cnt);
      }
    }
    writer.u64(state.inode_last_domain.size());
    for (const auto& [ino, last_dir] : state.inode_last_domain) {
      writer.u64(ino);
      writer.u64(last_dir);
    }
    writer.u64(state.version_retained_by_dir_inode.size());
    for (const auto& [dir_ino, by_ino] : state.version_retained_by_dir_inode) {
      writer.u64(dir_ino);
      writer.u64(by_ino.size());
      for (const auto& [ino, bytes] : by_ino) {
        writer.u64(ino);
        writer.u64(bytes);
      }
    }
  }
  writer.u64(checksum(writer.view()));
  return std::move(writer).take();
}

int validate_state(const State& state,
                   const InodeRetentionQueryFn& retention_query = {}) {
  const auto* root = find_inode(state, state.root);
  if (root == nullptr || root->kind != InodeKind::directory || state.term == 0 ||
      state.next_pin == 0 || !namespace_handles::structurally_valid(state.root)) {
    return EIO;
  }
  for (const auto& [number, attributes] : state.inodes) {
    if (number != attributes.handle.inode ||
        attributes.handle.cluster != state.root.cluster ||
        !namespace_handles::structurally_valid(attributes.handle) ||
        attributes.attribute_generation == 0 ||
        ((attributes.kind == InodeKind::directory) !=
         (attributes.directory_generation != 0)) ||
        (attributes.kind == InodeKind::directory &&
         (attributes.logical_bytes != 0 || attributes.raw_bytes != 0))) {
      return EIO;
    }
    if ((attributes.kind == InodeKind::directory) !=
        state.quotas.contains(number)) return EIO;
  }
  for (const auto& [key, child] : state.dentries) {
    const auto parent = state.inodes.find(key.parent);
    if (validate_name(key.name) != 0 || parent == state.inodes.end() ||
        parent->second.kind != InodeKind::directory ||
        find_inode(state, child) == nullptr) return EIO;
  }
  for (const auto& [number, _] : state.quotas) {
    const auto inode = state.inodes.find(number);
    if (inode == state.inodes.end() || inode->second.kind != InodeKind::directory)
      return EIO;
  }
  std::map<std::uint64_t, std::uint64_t> pin_counts;
  for (const auto& [id, pin] : state.pins) {
    if (id == 0 || id != pin.id || find_inode(state, pin.inode) == nullptr)
      return EIO;
    ++pin_counts[pin.inode.inode];
  }
  for (const auto& [number, attributes] : state.inodes) {
    if (attributes.open_pins != pin_counts[number]) return EIO;
  }
  State expected = state;
  recompute_nlinks(expected);
  if (recompute_usage(expected, true, retention_query) != 0) return EIO;
  for (const auto& [number, attributes] : state.inodes) {
    if (attributes.nlink != expected.inodes[number].nlink) return EIO;
  }
  for (const auto& [number, quota] : state.quotas) {
    if (!(quota.usage == expected.quotas[number].usage)) return EIO;
  }
  return 0;
}

namespace_core::Result<State> decode_state(
    std::span<const std::byte> bytes,
    const InodeRetentionQueryFn& retention_query = {}) {
  if (bytes.size() < 16) return namespace_core::Result<State>::failure(EIO);
  const std::size_t payload_size = bytes.size() - sizeof(std::uint64_t);
  std::uint64_t stored_checksum{};
  for (std::size_t index = payload_size; index < bytes.size(); ++index) {
    stored_checksum = (stored_checksum << 8U) |
                      std::to_integer<std::uint8_t>(bytes[index]);
  }
  if (stored_checksum != checksum(bytes.first(payload_size))) {
    return namespace_core::Result<State>::failure(EIO);
  }
  Reader reader(bytes, payload_size);
  for (const auto expected : kMagic) {
    std::uint8_t actual{};
    if (!reader.u8(actual) || actual != expected)
      return namespace_core::Result<State>::failure(EIO);
  }
  std::uint32_t format{};
  State state;
  if (!reader.u32(format) ||
      (format != kFormatVersionV1 && format != kFormatVersionV2) ||
      !reader.handle(state.root) || !reader.u64(state.term) ||
      !reader.u64(state.latest_sequence) || !reader.u64(state.next_pin)) {
    return namespace_core::Result<State>::failure(EIO);
  }
  state.inode_version_aware = (format == kFormatVersionV2);
  std::uint64_t count{};
  if (!reader.u64(count) || count == 0 || count > kMaximumEntries)
    return namespace_core::Result<State>::failure(EIO);
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t number{};
    AttributeRecord attributes;
    if (!reader.u64(number) || !reader.attributes(attributes) ||
        !state.inodes.emplace(number, std::move(attributes)).second)
      return namespace_core::Result<State>::failure(EIO);
  }
  if (!reader.u64(count) || count > kMaximumEntries)
    return namespace_core::Result<State>::failure(EIO);
  for (std::uint64_t index = 0; index < count; ++index) {
    DentryKey key;
    FileHandle child;
    if (!reader.u64(key.parent) || !reader.string(key.name, kMaximumNameBytes) ||
        !reader.handle(child) ||
        !state.dentries.emplace(std::move(key), child).second)
      return namespace_core::Result<State>::failure(EIO);
  }
  if (!reader.u64(count) || count == 0 || count > kMaximumEntries)
    return namespace_core::Result<State>::failure(EIO);
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t number{};
    QuotaRecord quota;
    if (!reader.u64(number) || !reader.limits(quota.limits) ||
        !reader.usage(quota.usage)) {
      return namespace_core::Result<State>::failure(EIO);
    }
    if (state.inode_version_aware) {
      if (!reader.u64(quota.breakdown.live_logical_bytes) ||
          !reader.u64(quota.breakdown.live_raw_bytes) ||
          !reader.u64(quota.breakdown.version_retained_raw_bytes)) {
        return namespace_core::Result<State>::failure(EIO);
      }
    } else {
      quota.breakdown.live_logical_bytes = quota.usage.logical_bytes;
      quota.breakdown.live_raw_bytes = quota.usage.raw_bytes;
    }
    if (!state.quotas.emplace(number, quota).second)
      return namespace_core::Result<State>::failure(EIO);
  }
  if (!reader.u64(count) || count > kMaximumEntries)
    return namespace_core::Result<State>::failure(EIO);
  for (std::uint64_t index = 0; index < count; ++index) {
    std::uint64_t id{};
    OpenPin pin;
    if (!reader.u64(id) || !reader.pin(pin) ||
        !state.pins.emplace(id, pin).second)
      return namespace_core::Result<State>::failure(EIO);
  }
  if (!reader.u64(count) || count > kMaximumEntries)
    return namespace_core::Result<State>::failure(EIO);
  for (std::uint64_t index = 0; index < count; ++index) {
    RequestId request;
    StoredResult result;
    if (!reader.request(request) || request.sequence == 0 ||
        !reader.bytes(result.fingerprint, kMaximumFingerprintBytes) ||
        !reader.reply(result.reply) || result.reply.committed_sequence == 0 ||
        result.reply.committed_sequence > state.latest_sequence ||
        !state.results.emplace(request, std::move(result)).second)
      return namespace_core::Result<State>::failure(EIO);
  }
  if (state.inode_version_aware) {
    if (!reader.u64(count) || count > kMaximumEntries) return namespace_core::Result<State>::failure(EIO);
    for (std::uint64_t i = 0; i < count; ++i) {
      std::uint64_t ino{}, dcnt{};
      if (!reader.u64(ino) || !reader.u64(dcnt) || dcnt > kMaximumEntries) return namespace_core::Result<State>::failure(EIO);
      auto& dom = state.inode_domains[ino];
      for (std::uint64_t j = 0; j < dcnt; ++j) {
        std::uint64_t dir_ino{}, lcnt{};
        if (!reader.u64(dir_ino) || !reader.u64(lcnt) || lcnt == 0 || !dom.emplace(dir_ino, lcnt).second)
          return namespace_core::Result<State>::failure(EIO);
      }
    }
    if (!reader.u64(count) || count > kMaximumEntries) return namespace_core::Result<State>::failure(EIO);
    for (std::uint64_t i = 0; i < count; ++i) {
      std::uint64_t ino{}, last_dir{};
      if (!reader.u64(ino) || !reader.u64(last_dir) || !state.inode_last_domain.emplace(ino, last_dir).second)
        return namespace_core::Result<State>::failure(EIO);
    }
    if (!reader.u64(count) || count > kMaximumEntries) return namespace_core::Result<State>::failure(EIO);
    for (std::uint64_t i = 0; i < count; ++i) {
      std::uint64_t dir_ino{}, icnt{};
      if (!reader.u64(dir_ino) || !reader.u64(icnt) || icnt > kMaximumEntries) return namespace_core::Result<State>::failure(EIO);
      auto& by_ino = state.version_retained_by_dir_inode[dir_ino];
      for (std::uint64_t j = 0; j < icnt; ++j) {
        std::uint64_t ino{}, rbytes{};
        if (!reader.u64(ino) || !reader.u64(rbytes) || !by_ino.emplace(ino, rbytes).second)
          return namespace_core::Result<State>::failure(EIO);
      }
    }
  }
  if (!reader.finished() || validate_state(state, retention_query) != 0)
    return namespace_core::Result<State>::failure(EIO);
  return namespace_core::Result<State>::success(std::move(state));
}

void write_acl_change(Writer& writer, const AclChange& change) {
  writer.u8(static_cast<std::uint8_t>(change.action));
  if (change.action == AclAction::replace) writer.acl(change.value);
}

void write_attribute_change(Writer& writer, const AttributeChange& change) {
  const auto u32 = [&writer](std::optional<std::uint32_t> value) {
    writer.u8(value.has_value());
    if (value) writer.u32(*value);
  };
  u32(change.mode);
  u32(change.uid);
  u32(change.gid);
  writer.optional_u64(change.logical_bytes);
  writer.optional_u64(change.raw_bytes);
  writer.u64(change.xattrs.size());
  for (const auto& xattr : change.xattrs) {
    writer.string(xattr.name);
    writer.u8(xattr.value.has_value());
    if (xattr.value) writer.bytes(*xattr.value);
  }
  write_acl_change(writer, change.access_acl);
  write_acl_change(writer, change.default_acl);
}

template <class Command>
Writer fingerprint_prefix(OperationKind kind, const Command& command) {
  Writer writer;
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.request(command.request);
  return writer;
}

Bytes fingerprint(const CreateCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::create, command);
  writer.handle(command.parent);
  writer.string(command.name);
  writer.handle(command.child);
  writer.u8(static_cast<std::uint8_t>(command.kind));
  writer.u32(command.mode);
  writer.u32(command.uid);
  writer.u32(command.gid);
  writer.u64(command.logical_bytes);
  writer.u64(command.raw_bytes);
  return std::move(writer).take();
}

Bytes fingerprint(const SetAttributesCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::setattr, command);
  writer.handle(command.inode);
  writer.u64(command.expected_attribute_generation);
  write_attribute_change(writer, command.change);
  return std::move(writer).take();
}

Bytes fingerprint(const LinkCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::link, command);
  writer.handle(command.inode);
  writer.handle(command.parent);
  writer.string(command.name);
  return std::move(writer).take();
}

Bytes fingerprint(const UnlinkCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::unlink, command);
  writer.handle(command.parent);
  writer.string(command.name);
  writer.u8(command.expected.has_value());
  if (command.expected) writer.handle(*command.expected);
  return std::move(writer).take();
}

Bytes fingerprint(const RenameCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::rename, command);
  writer.handle(command.old_parent);
  writer.string(command.old_name);
  writer.handle(command.new_parent);
  writer.string(command.new_name);
  writer.u8(static_cast<std::uint8_t>(command.mode));
  writer.u8(command.expected_source.has_value());
  if (command.expected_source) writer.handle(*command.expected_source);
  return std::move(writer).take();
}

Bytes fingerprint(const OpenCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::open, command);
  writer.handle(command.inode);
  return std::move(writer).take();
}

Bytes fingerprint(const CloseCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::close, command);
  writer.pin(command.pin);
  return std::move(writer).take();
}

Bytes fingerprint(const SetQuotaCommand& command) {
  auto writer = fingerprint_prefix(OperationKind::set_quota, command);
  writer.handle(command.directory);
  writer.limits(command.limits);
  return std::move(writer).take();
}

MutationResult failure(int error) {
  MutationResult result;
  result.error = error;
  return result;
}

}  // namespace

struct NamespaceLedger::Impl {
  State state;
  std::shared_ptr<namespace_core::Storage> storage;
  InodeRetentionQueryFn retention_query;
  mutable std::mutex mutex;

  template <class Apply>
  MutationResult apply(RaftTerm term, NamespaceSequence sequence,
                       RequestId request, Bytes command_fingerprint,
                       Apply&& operation) {
    std::lock_guard lock(mutex);
    if (term == 0 || term != state.term || request.sequence == 0)
      return failure(ESTALE);
    if (const auto found = state.results.find(request);
        found != state.results.end()) {
      if (found->second.fingerprint != command_fingerprint)
        return failure(EPROTO);
      MutationResult replay = found->second.reply;
      replay.replayed = true;
      return replay;
    }
    if (sequence == 0 || sequence <= state.latest_sequence)
      return failure(EINVAL);

    State staged = state;
    MutationResult reply = operation(staged);
    State committed = reply ? std::move(staged) : state;
    committed.latest_sequence = sequence;
    reply.committed_sequence = sequence;
    reply.replayed = false;
    committed.results.emplace(
        request, StoredResult{std::move(command_fingerprint), reply});
    const Bytes encoded = encode_state(committed);
    if (const int error = storage->replace(encoded); error != 0)
      return failure(error);
    state = std::move(committed);
    return reply;
  }
};

NamespaceLedger::NamespaceLedger(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

NamespaceLedger::~NamespaceLedger() = default;

namespace {

namespace_core::Result<std::shared_ptr<NamespaceLedger>> open_with_mode(
    FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
    RaftTerm initial_term, bool inode_version_aware,
    InodeRetentionQueryFn retention_query,
    const std::function<std::shared_ptr<NamespaceLedger>(State,
                                                         std::shared_ptr<namespace_core::Storage>,
                                                         InodeRetentionQueryFn)>& make_ledger) {
  if (!storage || initial_term == 0 ||
      !namespace_handles::structurally_valid(root))
    return namespace_core::Result<std::shared_ptr<NamespaceLedger>>::failure(
        EINVAL);
  auto loaded = storage->load();
  if (!loaded)
    return namespace_core::Result<std::shared_ptr<NamespaceLedger>>::failure(
        loaded.error());
  State state;
  if (loaded.value().empty()) {
    state.inode_version_aware = inode_version_aware;
    state.root = root;
    state.term = initial_term;
    state.inodes.emplace(
        root.inode,
        AttributeRecord{root, InodeKind::directory, 0755, 0, 0, 2, 0, 0, 1,
                        1, 0, 0, {}, std::nullopt, std::nullopt});
    state.quotas.emplace(root.inode, QuotaRecord{});
    const Bytes encoded = encode_state(state);
    if (const int error = storage->replace(encoded); error != 0)
      return namespace_core::Result<std::shared_ptr<NamespaceLedger>>::failure(
          error);
  } else {
    auto decoded = decode_state(loaded.value(), retention_query);
    if (!decoded || decoded.value().root != root)
      return namespace_core::Result<std::shared_ptr<NamespaceLedger>>::failure(
          decoded ? ESTALE : decoded.error());
    state = std::move(decoded).value();
  }
  return namespace_core::Result<std::shared_ptr<NamespaceLedger>>::success(
      make_ledger(std::move(state), std::move(storage),
                  std::move(retention_query)));
}

}  // namespace

namespace_core::Result<std::shared_ptr<NamespaceLedger>> NamespaceLedger::open(
    FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
    RaftTerm initial_term) {
  return open_with_mode(
      root, std::move(storage), initial_term, false, {},
      [](State s, std::shared_ptr<namespace_core::Storage> st,
         InodeRetentionQueryFn rq) {
        auto impl = std::make_unique<Impl>();
        impl->state = std::move(s);
        impl->storage = std::move(st);
        impl->retention_query = std::move(rq);
        return std::shared_ptr<NamespaceLedger>(
            new NamespaceLedger(std::move(impl)));
      });
}

namespace_core::Result<std::shared_ptr<NamespaceLedger>>
NamespaceLedger::open_inode_version_aware(
    FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
    RaftTerm initial_term, InodeRetentionQueryFn retention_query) {
  return open_with_mode(
      root, std::move(storage), initial_term, true, std::move(retention_query),
      [](State s, std::shared_ptr<namespace_core::Storage> st,
         InodeRetentionQueryFn rq) {
        auto impl = std::make_unique<Impl>();
        impl->state = std::move(s);
        impl->storage = std::move(st);
        impl->retention_query = std::move(rq);
        return std::shared_ptr<NamespaceLedger>(
            new NamespaceLedger(std::move(impl)));
      });
}

void NamespaceLedger::set_retention_query(
    InodeRetentionQueryFn retention_query) {
  std::lock_guard lock(impl_->mutex);
  impl_->retention_query = std::move(retention_query);
}

bool NamespaceLedger::is_inode_version_aware() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.inode_version_aware;
}

FileHandle NamespaceLedger::root() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.root;
}

RaftTerm NamespaceLedger::leader_term() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.term;
}

NamespaceSequence NamespaceLedger::latest_sequence() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state.latest_sequence;
}

int NamespaceLedger::elect(RaftTerm term) {
  std::lock_guard lock(impl_->mutex);
  if (term == 0 || term < impl_->state.term) return EINVAL;
  if (term == impl_->state.term) return 0;
  State staged = impl_->state;
  staged.term = term;
  const Bytes encoded = encode_state(staged);
  if (const int error = impl_->storage->replace(encoded); error != 0)
    return error;
  impl_->state = std::move(staged);
  return 0;
}

MutationResult NamespaceLedger::apply_create(RaftTerm term,
                                              NamespaceSequence sequence,
                                              const CreateCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    if (const int error = require_directory(state, command.parent); error != 0)
      return failure(error);
    if (const int error = validate_name(command.name); error != 0)
      return failure(error);
    if (!namespace_handles::structurally_valid(command.child) ||
        command.child.cluster != state.root.cluster)
      return failure(ESTALE);
    const DentryKey key{command.parent.inode, command.name};
    if (state.dentries.contains(key) ||
        state.inodes.contains(command.child.inode)) return failure(EEXIST);
    if (command.kind == InodeKind::directory &&
        (command.logical_bytes != 0 || command.raw_bytes != 0))
      return failure(EISDIR);
    AttributeRecord attributes{
        command.child, command.kind, command.mode, command.uid, command.gid,
        command.kind == InodeKind::directory ? 2U : 1U,
        command.logical_bytes, command.raw_bytes, 1,
        command.kind == InodeKind::directory ? 1U : 0U, sequence, 0,
        {}, std::nullopt, std::nullopt};
    const auto& parent_attributes = state.inodes.at(command.parent.inode);
    if (parent_attributes.default_acl) {
      attributes.access_acl = parent_attributes.default_acl;
      if (command.kind == InodeKind::directory)
        attributes.default_acl = parent_attributes.default_acl;
    }
    state.inodes.emplace(command.child.inode, attributes);
    state.dentries.emplace(key, command.child);
    if (command.kind == InodeKind::directory) {
      state.quotas.emplace(command.child.inode, QuotaRecord{});
    } else if (state.inode_version_aware) {
      add_inode_domain_link(state, command.child.inode, command.parent.inode);
    }
    recompute_nlinks(state);
    if (const int error = recompute_usage(state, true, impl_->retention_query);
        error != 0)
      return failure(error);
    if (const int error = touch(state.inodes[command.parent.inode], sequence);
        error != 0) return failure(error);
    MutationResult result;
    result.attributes = state.inodes[command.child.inode];
    return result;
  });
}

MutationResult NamespaceLedger::apply_set_attributes(
    RaftTerm term, NamespaceSequence sequence,
    const SetAttributesCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    const auto found = state.inodes.find(command.inode.inode);
    if (found == state.inodes.end() || found->second.handle != command.inode)
      return failure(ESTALE);
    if (found->second.attribute_generation !=
        command.expected_attribute_generation) return failure(EAGAIN);
    auto changed = namespace_attributes::apply_change(
        found->second, command.change, sequence);
    if (!changed) return failure(changed.error());
    found->second = std::move(changed).value();
    if (const int error = recompute_usage(state, true, impl_->retention_query);
        error != 0)
      return failure(error);
    MutationResult result;
    result.attributes = found->second;
    return result;
  });
}

MutationResult NamespaceLedger::apply_link(RaftTerm term,
                                            NamespaceSequence sequence,
                                            const LinkCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    auto source = state.inodes.find(command.inode.inode);
    if (source == state.inodes.end() || source->second.handle != command.inode)
      return failure(ESTALE);
    if (source->second.kind == InodeKind::directory) return failure(EPERM);
    if (const int error = require_directory(state, command.parent); error != 0)
      return failure(error);
    if (const int error = validate_name(command.name); error != 0)
      return failure(error);
    const DentryKey key{command.parent.inode, command.name};
    if (state.dentries.contains(key)) return failure(EEXIST);
    state.dentries.emplace(key, command.inode);
    if (state.inode_version_aware) {
      add_inode_domain_link(state, command.inode.inode, command.parent.inode);
    }
    recompute_nlinks(state);
    if (const int error = recompute_usage(state, true, impl_->retention_query);
        error != 0)
      return failure(error);
    if (const int error = touch(source->second, sequence); error != 0)
      return failure(error);
    if (const int error = touch(state.inodes[command.parent.inode], sequence);
        error != 0) return failure(error);
    MutationResult result;
    result.attributes = source->second;
    return result;
  });
}

MutationResult NamespaceLedger::apply_unlink(RaftTerm term,
                                              NamespaceSequence sequence,
                                              const UnlinkCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    if (const int error = require_directory(state, command.parent); error != 0)
      return failure(error);
    if (const int error = validate_name(command.name); error != 0)
      return failure(error);
    const DentryKey key{command.parent.inode, command.name};
    const auto entry = state.dentries.find(key);
    if (entry == state.dentries.end()) return failure(ENOENT);
    if (command.expected && *command.expected != entry->second)
      return failure(ESTALE);
    const FileHandle child = entry->second;
    const auto& attributes = state.inodes[child.inode];
    if (attributes.kind == InodeKind::directory &&
        std::any_of(state.dentries.begin(), state.dentries.end(),
                    [&](const auto& item) {
                      return item.first.parent == child.inode;
                    })) return failure(ENOTEMPTY);
    state.dentries.erase(entry);
    if (state.inode_version_aware && attributes.kind != InodeKind::directory) {
      remove_inode_domain_link(state, child.inode, command.parent.inode);
    }
    recompute_nlinks(state);
    if (const int error = recompute_usage(state, true, impl_->retention_query);
        error != 0)
      return failure(error);
    if (const int error = touch(state.inodes[child.inode], sequence); error != 0)
      return failure(error);
    if (const int error = touch(state.inodes[command.parent.inode], sequence);
        error != 0) return failure(error);
    MutationResult result;
    if (state.inodes[child.inode].nlink != 0 ||
        state.inodes[child.inode].open_pins != 0 ||
        (state.inode_version_aware && impl_->retention_query &&
         impl_->retention_query(child.inode).any()))
      result.attributes = state.inodes[child.inode];
    (void)reclaim_unlinked(state, child.inode, impl_->retention_query);
    return result;
  });
}

MutationResult NamespaceLedger::apply_rename(RaftTerm term,
                                              NamespaceSequence sequence,
                                              const RenameCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    if (const int error = require_directory(state, command.old_parent);
        error != 0) return failure(error);
    if (const int error = require_directory(state, command.new_parent);
        error != 0) return failure(error);
    if (validate_name(command.old_name) != 0 ||
        validate_name(command.new_name) != 0) return failure(EINVAL);
    const DentryKey old_key{command.old_parent.inode, command.old_name};
    const DentryKey new_key{command.new_parent.inode, command.new_name};
    const auto old_entry = state.dentries.find(old_key);
    if (old_entry == state.dentries.end()) return failure(ENOENT);
    const FileHandle source = old_entry->second;
    if (command.expected_source && *command.expected_source != source)
      return failure(ESTALE);
    const auto new_entry = state.dentries.find(new_key);
    const std::optional<FileHandle> target =
        new_entry == state.dentries.end() ? std::nullopt
                                         : std::optional{new_entry->second};
    if (command.mode == RenameMode::no_replace && target) return failure(EEXIST);
    if (command.mode == RenameMode::exchange && !target) return failure(ENOENT);
    if (old_key == new_key || target == source) return MutationResult{};
    const InodeKind source_kind = state.inodes[source.inode].kind;
    if (source_kind == InodeKind::directory &&
        is_descendant_or_self(state, command.new_parent.inode, source.inode))
      return failure(EINVAL);
    if (target) {
      const InodeKind target_kind = state.inodes[target->inode].kind;
      if (command.mode == RenameMode::exchange &&
          target_kind == InodeKind::directory &&
          is_descendant_or_self(state, command.old_parent.inode,
                                target->inode))
        return failure(EINVAL);
      if ((source_kind == InodeKind::directory) !=
          (target_kind == InodeKind::directory))
        return failure(source_kind == InodeKind::directory ? ENOTDIR : EISDIR);
      if (command.mode != RenameMode::exchange &&
          target_kind == InodeKind::directory &&
          std::any_of(state.dentries.begin(), state.dentries.end(),
                      [&](const auto& item) {
                        return item.first.parent == target->inode;
                      })) return failure(ENOTEMPTY);
    }
    state.dentries.erase(old_key);
    if (state.inode_version_aware && source_kind != InodeKind::directory) {
      remove_inode_domain_link(state, source.inode, command.old_parent.inode);
    }
    if (command.mode == RenameMode::exchange) {
      state.dentries.erase(new_key);
      state.dentries.emplace(old_key, *target);
      if (state.inode_version_aware &&
          state.inodes[target->inode].kind != InodeKind::directory) {
        remove_inode_domain_link(state, target->inode,
                                 command.new_parent.inode);
        add_inode_domain_link(state, target->inode, command.old_parent.inode);
      }
    } else if (target) {
      state.dentries.erase(new_key);
      if (state.inode_version_aware &&
          state.inodes[target->inode].kind != InodeKind::directory) {
        remove_inode_domain_link(state, target->inode,
                                 command.new_parent.inode);
      }
    }
    state.dentries.emplace(new_key, source);
    if (state.inode_version_aware && source_kind != InodeKind::directory) {
      add_inode_domain_link(state, source.inode, command.new_parent.inode);
    }
    recompute_nlinks(state);
    if (const int error = recompute_usage(state, true, impl_->retention_query);
        error != 0)
      return failure(error);
    if (const int error = touch(state.inodes[source.inode], sequence); error != 0)
      return failure(error);
    if (target) {
      if (const int error = touch(state.inodes[target->inode], sequence);
          error != 0) return failure(error);
    }
    if (const int error = touch(state.inodes[command.old_parent.inode], sequence);
        error != 0) return failure(error);
    if (command.old_parent != command.new_parent) {
      if (const int error = touch(state.inodes[command.new_parent.inode], sequence);
          error != 0) return failure(error);
    }
    if (target && command.mode != RenameMode::exchange)
      (void)reclaim_unlinked(state, target->inode, impl_->retention_query);
    return MutationResult{};
  });
}

MutationResult NamespaceLedger::apply_open(RaftTerm term,
                                            NamespaceSequence sequence,
                                            const OpenCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    auto inode = state.inodes.find(command.inode.inode);
    if (inode == state.inodes.end() || inode->second.handle != command.inode)
      return failure(ESTALE);
    if (state.next_pin == std::numeric_limits<std::uint64_t>::max() ||
        inode->second.open_pins == std::numeric_limits<std::uint64_t>::max())
      return failure(EOVERFLOW);
    const OpenPin pin{state.next_pin++, command.inode};
    state.pins.emplace(pin.id, pin);
    ++inode->second.open_pins;
    if (const int error = touch(inode->second, sequence); error != 0)
      return failure(error);
    MutationResult result;
    result.pin = pin;
    result.attributes = inode->second;
    return result;
  });
}

MutationResult NamespaceLedger::apply_close(RaftTerm term,
                                             NamespaceSequence sequence,
                                             const CloseCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    const auto pin = state.pins.find(command.pin.id);
    if (pin == state.pins.end() || pin->second != command.pin)
      return failure(ESTALE);
    const FileHandle inode_handle = pin->second.inode;
    auto inode = state.inodes.find(inode_handle.inode);
    if (inode == state.inodes.end() || inode->second.handle != inode_handle ||
        inode->second.open_pins == 0) return failure(EIO);
    state.pins.erase(pin);
    --inode->second.open_pins;
    if (const int error = touch(inode->second, sequence); error != 0)
      return failure(error);
    MutationResult result;
    if (inode->second.nlink != 0) result.attributes = inode->second;
    (void)reclaim_unlinked(state, inode_handle.inode, impl_->retention_query);
    if (state.inode_version_aware) {
      if (const int error =
              recompute_usage(state, false, impl_->retention_query);
          error != 0) {
        return failure(error);
      }
    }
    return result;
  });
}

MutationResult NamespaceLedger::apply_set_quota(
    RaftTerm term, NamespaceSequence sequence,
    const SetQuotaCommand& command) {
  return impl_->apply(term, sequence, command.request, fingerprint(command),
                      [&](State& state) {
    if (const int error = require_directory(state, command.directory); error != 0)
      return failure(error);
    auto& quota = state.quotas[command.directory.inode];
    if ((command.limits.logical_bytes &&
         quota.usage.logical_bytes > *command.limits.logical_bytes) ||
        (command.limits.raw_bytes &&
         quota.usage.raw_bytes > *command.limits.raw_bytes))
      return failure(EDQUOT);
    quota.limits = command.limits;
    MutationResult result;
    result.quota = QuotaStatus{command.directory, quota.limits, quota.usage};
    return result;
  });
}

MutationResult NamespaceLedger::apply_version_retained_delta(
    RaftTerm term, NamespaceSequence sequence, RequestId request,
    FileHandle directory, FileHandle inode, std::int64_t retained_raw_delta_bytes) {
  Writer fp;
  fp.u8(0xf1U); fp.request(request); fp.handle(directory); fp.handle(inode);
  fp.u64(static_cast<std::uint64_t>(retained_raw_delta_bytes));
  return impl_->apply(term, sequence, request, std::move(fp).take(), [&](State& state) {
    if (!state.inode_version_aware) return failure(ENOTSUP);
    if (const int error = require_directory(state, directory); error != 0) return failure(error);
    auto& slot = state.version_retained_by_dir_inode[directory.inode][inode.inode];
    if (retained_raw_delta_bytes >= 0) {
      if (add(slot, static_cast<std::uint64_t>(retained_raw_delta_bytes)) != 0) return failure(EOVERFLOW);
    } else {
      const auto sub = static_cast<std::uint64_t>(-(retained_raw_delta_bytes + 1)) + 1ULL;
      if (sub > slot) return failure(EINVAL);
      slot -= sub;
      if (slot == 0) {
        auto& by_ino = state.version_retained_by_dir_inode[directory.inode];
        by_ino.erase(inode.inode);
        if (by_ino.empty()) state.version_retained_by_dir_inode.erase(directory.inode);
      }
    }
    if (const int error = recompute_usage(state, true, impl_->retention_query); error != 0) return failure(error);
    (void)reclaim_unlinked(state, inode.inode, impl_->retention_query);
    MutationResult result;
    const auto& q = state.quotas.at(directory.inode);
    result.quota = QuotaStatus{directory, q.limits, q.usage};
    return result;
  });
}

int NamespaceLedger::try_reclaim_unlinked(std::uint64_t inode) {
  std::lock_guard lock(impl_->mutex);
  const auto it = impl_->state.inodes.find(inode);
  if (it == impl_->state.inodes.end()) return ENOENT;
  if (it->second.nlink != 0 || it->second.open_pins != 0 ||
      (impl_->state.inode_version_aware &&
       ((impl_->retention_query && impl_->retention_query(inode).any()) ||
        inode_has_retained_version_bytes(impl_->state, inode)))) return EBUSY;
  State staged = impl_->state;
  if (!reclaim_unlinked(staged, inode, impl_->retention_query)) return EBUSY;
  if (staged.inode_version_aware)
    if (const int err = recompute_usage(staged, false, impl_->retention_query); err != 0) return err;
  if (const int err = impl_->storage->replace(encode_state(staged)); err != 0) return err;
  impl_->state = std::move(staged);
  return 0;
}

namespace_core::Result<FileHandle> NamespaceLedger::lookup(
    FileHandle parent, std::string_view name) const {
  std::lock_guard lock(impl_->mutex);
  if (const int error = require_directory(impl_->state, parent); error != 0)
    return namespace_core::Result<FileHandle>::failure(error);
  if (validate_name(name) != 0)
    return namespace_core::Result<FileHandle>::failure(EINVAL);
  const auto found = impl_->state.dentries.find({parent.inode, std::string(name)});
  return found == impl_->state.dentries.end()
             ? namespace_core::Result<FileHandle>::failure(ENOENT)
             : namespace_core::Result<FileHandle>::success(found->second);
}

namespace_core::Result<AttributeRecord> NamespaceLedger::getattr(
    FileHandle inode) const {
  std::lock_guard lock(impl_->mutex);
  const auto* found = find_inode(impl_->state, inode);
  return found == nullptr
             ? namespace_core::Result<AttributeRecord>::failure(ESTALE)
             : namespace_core::Result<AttributeRecord>::success(*found);
}

namespace_core::Result<namespace_attributes::Bytes> NamespaceLedger::getxattr(
    FileHandle inode, std::string_view name) const {
  std::lock_guard lock(impl_->mutex);
  const auto* found = find_inode(impl_->state, inode);
  if (found == nullptr)
    return namespace_core::Result<namespace_attributes::Bytes>::failure(ESTALE);
  if (const int error = validate_xattr_name(name); error != 0)
    return namespace_core::Result<namespace_attributes::Bytes>::failure(error);
  const auto value = found->xattrs.find(std::string(name));
  return value == found->xattrs.end()
             ? namespace_core::Result<namespace_attributes::Bytes>::failure(
                   ENODATA)
             : namespace_core::Result<namespace_attributes::Bytes>::success(
                   value->second);
}

namespace_core::Result<std::vector<DirectoryEntry>> NamespaceLedger::readdir(
    FileHandle directory) const {
  std::lock_guard lock(impl_->mutex);
  if (const int error = require_directory(impl_->state, directory); error != 0)
    return namespace_core::Result<std::vector<DirectoryEntry>>::failure(error);
  std::vector<DirectoryEntry> entries;
  for (const auto& [key, child] : impl_->state.dentries) {
    if (key.parent == directory.inode) {
      entries.push_back({key.name, child, impl_->state.inodes.at(child.inode).kind});
    }
  }
  return namespace_core::Result<std::vector<DirectoryEntry>>::success(
      std::move(entries));
}

namespace_core::Result<QuotaStatus> NamespaceLedger::get_quota(
    FileHandle directory) const {
  std::lock_guard lock(impl_->mutex);
  if (const int error = require_directory(impl_->state, directory); error != 0)
    return namespace_core::Result<QuotaStatus>::failure(error);
  const auto& quota = impl_->state.quotas.at(directory.inode);
  return namespace_core::Result<QuotaStatus>::success(
      {directory, quota.limits, quota.usage});
}

namespace_core::Result<QuotaUsageBreakdown>
NamespaceLedger::get_quota_breakdown(FileHandle directory) const {
  std::lock_guard lock(impl_->mutex);
  if (const int error = require_directory(impl_->state, directory); error != 0)
    return namespace_core::Result<QuotaUsageBreakdown>::failure(error);
  const auto& quota = impl_->state.quotas.at(directory.inode);
  return namespace_core::Result<QuotaUsageBreakdown>::success(quota.breakdown);
}

}  // namespace harnessfs::namespace_quota
