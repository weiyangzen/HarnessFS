#include <harnessfs/client/security/security.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>

namespace harnessfs::client::security {
namespace {

constexpr std::size_t kMaximumCredentialBytes = 255;
constexpr std::size_t kMaximumSupplementaryGroups = 64;
constexpr std::size_t kMaximumXattrNameBytes = 255;
constexpr std::size_t kMaximumXattrValueBytes = 64 * 1024;
constexpr std::size_t kMaximumXattrBytesPerInode = 256 * 1024;
constexpr std::size_t kMaximumAclEntries = 64;
constexpr std::uint32_t kModeMask = 07777;

template <class T>
core::Result<T> failure(int error) {
  return core::Result<T>::failure(error);
}

int validate_credential(std::string_view credential) {
  if (credential.size() > kMaximumCredentialBytes) return ERANGE;
  if (credential.empty() ||
      credential.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

int validate_xattr_name(std::string_view name) {
  if (name.size() > kMaximumXattrNameBytes) return ERANGE;
  if (name.empty() || name.find('\0') != std::string_view::npos) return EINVAL;
  constexpr std::string_view prefix = "user.";
  if (!name.starts_with(prefix)) {
    return name.find('.') == std::string_view::npos ? EINVAL : EOPNOTSUPP;
  }
  return name.size() == prefix.size() ? EINVAL : 0;
}

bool is_member(const NumericIdentity& identity, std::uint32_t gid) {
  return identity.gid == gid ||
         std::binary_search(identity.supplementary_groups.begin(),
                            identity.supplementary_groups.end(), gid);
}

const AclEntry* find_acl_entry(const PosixAcl& acl, AclEntryTag tag,
                               std::optional<std::uint32_t> qualifier =
                                   std::nullopt) {
  const auto found = std::find_if(
      acl.entries.begin(), acl.entries.end(), [&](const AclEntry& entry) {
        return entry.tag == tag && entry.qualifier == qualifier;
      });
  return found == acl.entries.end() ? nullptr : &*found;
}

AclEntry* find_acl_entry(PosixAcl& acl, AclEntryTag tag) {
  const auto found = std::find_if(acl.entries.begin(), acl.entries.end(),
                                  [tag](const AclEntry& entry) {
                                    return entry.tag == tag;
                                  });
  return found == acl.entries.end() ? nullptr : &*found;
}

PosixAcl minimal_acl(std::uint32_t mode) {
  return {{{AclEntryTag::user_obj, std::nullopt,
            static_cast<std::uint8_t>((mode >> 6U) & 7U)},
           {AclEntryTag::group_obj, std::nullopt,
            static_cast<std::uint8_t>((mode >> 3U) & 7U)},
           {AclEntryTag::other, std::nullopt,
            static_cast<std::uint8_t>(mode & 7U)}}};
}

std::uint32_t mode_permissions(const PosixAcl& acl) {
  const AclEntry* owner = find_acl_entry(acl, AclEntryTag::user_obj);
  const AclEntry* group = find_acl_entry(acl, AclEntryTag::group_obj);
  const AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  const AclEntry* other = find_acl_entry(acl, AclEntryTag::other);
  return (static_cast<std::uint32_t>(owner->permissions) << 6U) |
         (static_cast<std::uint32_t>(mask == nullptr ? group->permissions
                                                     : mask->permissions)
          << 3U) |
         static_cast<std::uint32_t>(other->permissions);
}

void apply_mode_to_acl(PosixAcl& acl, std::uint32_t mode) {
  find_acl_entry(acl, AclEntryTag::user_obj)->permissions =
      static_cast<std::uint8_t>((mode >> 6U) & 7U);
  AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  (mask == nullptr ? find_acl_entry(acl, AclEntryTag::group_obj) : mask)
      ->permissions = static_cast<std::uint8_t>((mode >> 3U) & 7U);
  find_acl_entry(acl, AclEntryTag::other)->permissions =
      static_cast<std::uint8_t>(mode & 7U);
}

void restrict_inherited_acl(PosixAcl& acl, std::uint32_t requested_mode) {
  find_acl_entry(acl, AclEntryTag::user_obj)->permissions &=
      static_cast<std::uint8_t>((requested_mode >> 6U) & 7U);
  AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  (mask == nullptr ? find_acl_entry(acl, AclEntryTag::group_obj) : mask)
      ->permissions &= static_cast<std::uint8_t>((requested_mode >> 3U) & 7U);
  find_acl_entry(acl, AclEntryTag::other)->permissions &=
      static_cast<std::uint8_t>(requested_mode & 7U);
}

int acl_tag_rank(AclEntryTag tag) {
  switch (tag) {
    case AclEntryTag::user_obj:
      return 0;
    case AclEntryTag::user:
      return 1;
    case AclEntryTag::group_obj:
      return 2;
    case AclEntryTag::group:
      return 3;
    case AclEntryTag::mask:
      return 4;
    case AclEntryTag::other:
      return 5;
  }
  return 6;
}

core::Result<PosixAcl> normalize_acl(const PosixAcl& input,
                                     const MemoryIdentityMap& identities) {
  if (input.entries.size() > kMaximumAclEntries) {
    return failure<PosixAcl>(E2BIG);
  }
  if (input.entries.empty()) return failure<PosixAcl>(EINVAL);

  std::array<unsigned int, 6> counts{};
  bool has_named = false;
  PosixAcl normalized = input;
  for (const AclEntry& entry : normalized.entries) {
    const int rank = acl_tag_rank(entry.tag);
    if (rank < 0 || rank >= static_cast<int>(counts.size()) ||
        entry.permissions > 7) {
      return failure<PosixAcl>(EINVAL);
    }
    ++counts[static_cast<std::size_t>(rank)];
    const bool named = entry.tag == AclEntryTag::user ||
                       entry.tag == AclEntryTag::group;
    if (named != entry.qualifier.has_value()) {
      return failure<PosixAcl>(EINVAL);
    }
    if (entry.tag == AclEntryTag::user &&
        !identities.knows_uid(*entry.qualifier)) {
      return failure<PosixAcl>(EINVAL);
    }
    if (entry.tag == AclEntryTag::group &&
        !identities.knows_gid(*entry.qualifier)) {
      return failure<PosixAcl>(EINVAL);
    }
    has_named = has_named || named;
  }
  if (counts[0] != 1 || counts[2] != 1 || counts[5] != 1 || counts[4] > 1 ||
      (has_named && counts[4] != 1)) {
    return failure<PosixAcl>(EINVAL);
  }

  std::sort(normalized.entries.begin(), normalized.entries.end(),
            [](const AclEntry& left, const AclEntry& right) {
              return std::tuple{acl_tag_rank(left.tag), left.qualifier} <
                     std::tuple{acl_tag_rank(right.tag), right.qualifier};
            });
  if (std::adjacent_find(
          normalized.entries.begin(), normalized.entries.end(),
          [](const AclEntry& left, const AclEntry& right) {
            return left.tag == right.tag && left.qualifier == right.qualifier;
          }) != normalized.entries.end()) {
    return failure<PosixAcl>(EINVAL);
  }
  return core::Result<PosixAcl>::success(std::move(normalized));
}

}  // namespace

AuthenticatedIdentity::AuthenticatedIdentity(
    std::string credential, NumericIdentity numeric, std::uint64_t revision,
    std::shared_ptr<const void> authority)
    : credential_(std::move(credential)),
      numeric_(std::move(numeric)),
      revision_(revision),
      authority_(std::move(authority)) {}

const NumericIdentity& AuthenticatedIdentity::numeric() const noexcept {
  return numeric_;
}

std::string_view AuthenticatedIdentity::credential() const noexcept {
  return credential_;
}

bool AuthenticatedIdentity::authenticated() const noexcept {
  return revision_ != 0 && authority_ != nullptr;
}

struct MemoryIdentityMap::Impl {
  struct Entry {
    NumericIdentity identity;
    std::uint64_t revision{};
  };

  mutable std::mutex mutex;
  std::map<std::string, Entry, std::less<>> entries;
  std::uint64_t next_revision{1};
  std::shared_ptr<const void> authority = std::make_shared<const int>(0);
};

MemoryIdentityMap::MemoryIdentityMap() : impl_(std::make_unique<Impl>()) {}
MemoryIdentityMap::~MemoryIdentityMap() = default;
MemoryIdentityMap::MemoryIdentityMap(MemoryIdentityMap&&) noexcept = default;
MemoryIdentityMap& MemoryIdentityMap::operator=(MemoryIdentityMap&&) noexcept =
    default;

core::Error MemoryIdentityMap::install(std::string_view credential,
                                       NumericIdentity identity) {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) return {credential_error};
  if (identity.supplementary_groups.size() >
      kMaximumSupplementaryGroups) {
    return {E2BIG};
  }
  std::sort(identity.supplementary_groups.begin(),
            identity.supplementary_groups.end());
  identity.supplementary_groups.erase(
      std::unique(identity.supplementary_groups.begin(),
                  identity.supplementary_groups.end()),
      identity.supplementary_groups.end());

  std::lock_guard lock(impl_->mutex);
  if (impl_->next_revision == std::numeric_limits<std::uint64_t>::max()) {
    return {EOVERFLOW};
  }
  impl_->entries.insert_or_assign(
      std::string(credential),
      Impl::Entry{std::move(identity), impl_->next_revision++});
  return {};
}

core::Error MemoryIdentityMap::remove(std::string_view credential) {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) return {credential_error};
  std::lock_guard lock(impl_->mutex);
  if (impl_->entries.erase(std::string(credential)) == 0) return {ENOENT};
  return {};
}

core::Result<AuthenticatedIdentity> MemoryIdentityMap::authenticate(
    std::string_view credential) const {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) {
    return failure<AuthenticatedIdentity>(credential_error);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(credential);
  if (found == impl_->entries.end()) {
    return failure<AuthenticatedIdentity>(EACCES);
  }
  return core::Result<AuthenticatedIdentity>::success(AuthenticatedIdentity(
      std::string(credential), found->second.identity, found->second.revision,
      impl_->authority));
}

core::Result<NumericIdentity> MemoryIdentityMap::verify(
    const AuthenticatedIdentity& identity) const {
  std::lock_guard lock(impl_->mutex);
  if (!identity.authenticated() ||
      identity.authority_.get() != impl_->authority.get()) {
    return failure<NumericIdentity>(EACCES);
  }
  const auto found = impl_->entries.find(identity.credential_);
  if (found == impl_->entries.end() ||
      found->second.revision != identity.revision_ ||
      found->second.identity != identity.numeric_) {
    return failure<NumericIdentity>(ESTALE);
  }
  return core::Result<NumericIdentity>::success(found->second.identity);
}

bool MemoryIdentityMap::knows_uid(std::uint32_t uid) const {
  std::lock_guard lock(impl_->mutex);
  return std::any_of(impl_->entries.begin(), impl_->entries.end(),
                     [uid](const auto& item) {
                       return item.second.identity.uid == uid;
                     });
}

bool MemoryIdentityMap::knows_gid(std::uint32_t gid) const {
  std::lock_guard lock(impl_->mutex);
  return std::any_of(impl_->entries.begin(), impl_->entries.end(),
                     [gid](const auto& item) {
                       return is_member(item.second.identity, gid);
                     });
}

struct MemorySecurity::Impl {
  struct Record {
    SecurityAttributes attributes;
    PosixAcl access_acl;
    std::optional<PosixAcl> default_acl;
    std::map<std::string, core::Bytes, std::less<>> xattrs;
    std::size_t xattr_bytes{};
  };

  Impl(std::shared_ptr<MemoryIdentityMap> identity_map, InodeHandle root,
       std::uint32_t root_mode, std::uint32_t root_uid,
       std::uint32_t root_gid)
      : identities(std::move(identity_map)) {
    if (identities == nullptr) {
      identities = std::make_shared<MemoryIdentityMap>();
    }
    root_mode &= kModeMask;
    SecurityAttributes attributes{root, NodeKind::directory, root_mode,
                                  root_uid, root_gid, 1};
    records.emplace(root.inode,
                    Record{attributes, minimal_acl(root_mode), std::nullopt,
                           {}, 0});
  }

  Record* find(InodeHandle handle) {
    const auto found = records.find(handle.inode);
    if (found == records.end() || found->second.attributes.handle != handle) {
      return nullptr;
    }
    return &found->second;
  }

  const Record* find(InodeHandle handle) const {
    const auto found = records.find(handle.inode);
    if (found == records.end() || found->second.attributes.handle != handle) {
      return nullptr;
    }
    return &found->second;
  }

  static std::uint8_t effective_permissions(const NumericIdentity& identity,
                                            const Record& record) {
    if (identity.uid == record.attributes.uid) {
      return find_acl_entry(record.access_acl, AclEntryTag::user_obj)
          ->permissions;
    }
    const AclEntry* named_user = find_acl_entry(
        record.access_acl, AclEntryTag::user, identity.uid);
    const AclEntry* mask = find_acl_entry(record.access_acl, AclEntryTag::mask);
    if (named_user != nullptr) {
      return static_cast<std::uint8_t>(
          named_user->permissions &
          (mask == nullptr ? 7U : mask->permissions));
    }

    bool matched_group = false;
    std::uint8_t permissions = 0;
    if (is_member(identity, record.attributes.gid)) {
      matched_group = true;
      permissions |= find_acl_entry(record.access_acl,
                                    AclEntryTag::group_obj)
                         ->permissions;
    }
    for (const AclEntry& entry : record.access_acl.entries) {
      if (entry.tag == AclEntryTag::group &&
          is_member(identity, *entry.qualifier)) {
        matched_group = true;
        permissions |= entry.permissions;
      }
    }
    if (matched_group) {
      return static_cast<std::uint8_t>(
          permissions & (mask == nullptr ? 7U : mask->permissions));
    }
    return find_acl_entry(record.access_acl, AclEntryTag::other)->permissions;
  }

  static bool permitted(const NumericIdentity& identity, const Record& record,
                        std::uint8_t requested) {
    if (identity.uid == 0) {
      if ((requested & static_cast<std::uint8_t>(Access::execute)) == 0) {
        return true;
      }
      if (record.attributes.kind == NodeKind::directory) return true;
      const std::uint32_t execute_bits = record.attributes.mode & 0111;
      return execute_bits != 0;
    }
    return (effective_permissions(identity, record) & requested) == requested;
  }

  static bool can_administer(const NumericIdentity& identity,
                             const Record& record) {
    return identity.uid == 0 || identity.uid == record.attributes.uid;
  }

  static bool can_touch(Record& record) {
    return record.attributes.attribute_generation !=
           std::numeric_limits<std::uint64_t>::max();
  }

  std::shared_ptr<MemoryIdentityMap> identities;
  mutable std::mutex mutex;
  std::map<std::uint64_t, Record> records;
};

MemorySecurity::MemorySecurity(std::shared_ptr<MemoryIdentityMap> identities,
                               InodeHandle root, std::uint32_t root_mode,
                               std::uint32_t root_uid,
                               std::uint32_t root_gid)
    : impl_(std::make_unique<Impl>(std::move(identities), root, root_mode,
                                   root_uid, root_gid)) {}
MemorySecurity::~MemorySecurity() = default;
MemorySecurity::MemorySecurity(MemorySecurity&&) noexcept = default;
MemorySecurity& MemorySecurity::operator=(MemorySecurity&&) noexcept = default;

core::Result<SecurityAttributes> MemorySecurity::getattr(
    const AuthenticatedIdentity& identity, InodeHandle inode) const {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<SecurityAttributes>(verified.error().number);
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
  return core::Result<SecurityAttributes>::success(record->attributes);
}

core::Error MemorySecurity::check_access(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    Access requested) const {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return verified.error();
  const auto requested_bits = static_cast<std::uint8_t>(requested);
  if ((requested_bits & ~7U) != 0) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return {ESTALE};
  return Impl::permitted(verified.value(), *record, requested_bits)
             ? core::Error{}
             : core::Error{EACCES};
}

core::Result<SecurityAttributes> MemorySecurity::create(
    const AuthenticatedIdentity& identity, InodeHandle parent,
    InodeHandle inode, NodeKind kind, std::uint32_t requested_mode) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<SecurityAttributes>(verified.error().number);
  if ((requested_mode & ~kModeMask) != 0 || inode.inode == 0 ||
      inode.generation == 0) {
    return failure<SecurityAttributes>(EINVAL);
  }
  if (kind != NodeKind::regular && kind != NodeKind::directory &&
      kind != NodeKind::symlink) {
    return failure<SecurityAttributes>(EINVAL);
  }

  std::lock_guard lock(impl_->mutex);
  const Impl::Record* parent_record = impl_->find(parent);
  if (parent_record == nullptr) return failure<SecurityAttributes>(ESTALE);
  if (parent_record->attributes.kind != NodeKind::directory) {
    return failure<SecurityAttributes>(ENOTDIR);
  }
  constexpr std::uint8_t create_access =
      static_cast<std::uint8_t>(Access::write) |
      static_cast<std::uint8_t>(Access::execute);
  if (!Impl::permitted(verified.value(), *parent_record, create_access)) {
    return failure<SecurityAttributes>(EACCES);
  }
  if (impl_->records.contains(inode.inode)) {
    return failure<SecurityAttributes>(EEXIST);
  }

  std::uint32_t mode = requested_mode;
  PosixAcl access_acl;
  std::optional<PosixAcl> default_acl;
  if (parent_record->default_acl) {
    access_acl = *parent_record->default_acl;
    restrict_inherited_acl(access_acl, requested_mode);
    mode = (requested_mode & 07000U) | mode_permissions(access_acl);
    if (kind == NodeKind::directory) default_acl = parent_record->default_acl;
  } else {
    access_acl = minimal_acl(mode);
  }

  const bool inherit_gid = (parent_record->attributes.mode & 02000U) != 0;
  const std::uint32_t gid =
      inherit_gid ? parent_record->attributes.gid : verified.value().gid;
  if (inherit_gid && kind == NodeKind::directory) mode |= 02000U;
  SecurityAttributes attributes{inode, kind, mode, verified.value().uid, gid,
                                1};
  impl_->records.emplace(
      inode.inode,
      Impl::Record{attributes, std::move(access_acl), std::move(default_acl),
                   {}, 0});
  return core::Result<SecurityAttributes>::success(std::move(attributes));
}

core::Result<SecurityAttributes> MemorySecurity::chmod(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    std::uint32_t mode) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<SecurityAttributes>(verified.error().number);
  if ((mode & ~kModeMask) != 0) return failure<SecurityAttributes>(EINVAL);
  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
  if (!Impl::can_administer(verified.value(), *record)) {
    return failure<SecurityAttributes>(EPERM);
  }
  if (record->attributes.kind == NodeKind::symlink) {
    return failure<SecurityAttributes>(EOPNOTSUPP);
  }
  if (verified.value().uid != 0 && (mode & 02000U) != 0 &&
      !is_member(verified.value(), record->attributes.gid)) {
    mode &= ~02000U;
  }
  if (!Impl::can_touch(*record)) {
    return failure<SecurityAttributes>(EOVERFLOW);
  }
  record->attributes.mode = mode;
  apply_mode_to_acl(record->access_acl, mode);
  ++record->attributes.attribute_generation;
  return core::Result<SecurityAttributes>::success(record->attributes);
}

core::Result<SecurityAttributes> MemorySecurity::chown(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    std::optional<std::uint32_t> uid, std::optional<std::uint32_t> gid) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<SecurityAttributes>(verified.error().number);
  if (!uid && !gid) return failure<SecurityAttributes>(EINVAL);
  if ((uid && !impl_->identities->knows_uid(*uid)) ||
      (gid && !impl_->identities->knows_gid(*gid))) {
    return failure<SecurityAttributes>(EINVAL);
  }

  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
  if (!Impl::can_administer(verified.value(), *record)) {
    return failure<SecurityAttributes>(EPERM);
  }
  const std::uint32_t new_uid = uid.value_or(record->attributes.uid);
  const std::uint32_t new_gid = gid.value_or(record->attributes.gid);
  if (verified.value().uid != 0 &&
      (new_uid != record->attributes.uid ||
       !is_member(verified.value(), new_gid))) {
    return failure<SecurityAttributes>(EPERM);
  }
  if (!Impl::can_touch(*record)) {
    return failure<SecurityAttributes>(EOVERFLOW);
  }
  const bool changed = new_uid != record->attributes.uid ||
                       new_gid != record->attributes.gid;
  record->attributes.uid = new_uid;
  record->attributes.gid = new_gid;
  if (changed) record->attributes.mode &= ~06000U;
  ++record->attributes.attribute_generation;
  return core::Result<SecurityAttributes>::success(record->attributes);
}

core::Error MemorySecurity::set_xattr(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    std::string_view name, std::span<const std::byte> value,
    XattrSetMode mode) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return verified.error();
  const int name_error = validate_xattr_name(name);
  if (name_error != 0) return {name_error};
  if (value.size() > kMaximumXattrValueBytes) return {E2BIG};
  if (mode != XattrSetMode::upsert && mode != XattrSetMode::create_only &&
      mode != XattrSetMode::replace_only) {
    return {EINVAL};
  }

  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return {ESTALE};
  if (record->attributes.kind == NodeKind::symlink) return {EPERM};
  if (!Impl::permitted(verified.value(), *record,
                       static_cast<std::uint8_t>(Access::write))) {
    return {EACCES};
  }
  const auto found = record->xattrs.find(name);
  if (mode == XattrSetMode::create_only && found != record->xattrs.end()) {
    return {EEXIST};
  }
  if (mode == XattrSetMode::replace_only && found == record->xattrs.end()) {
    return {ENODATA};
  }
  const std::size_t old_size =
      found == record->xattrs.end() ? 0 : found->second.size();
  if (value.size() > kMaximumXattrBytesPerInode -
                         (record->xattr_bytes - old_size)) {
    return {ENOSPC};
  }
  if (!Impl::can_touch(*record)) return {EOVERFLOW};
  record->xattrs.insert_or_assign(
      std::string(name), core::Bytes(value.begin(), value.end()));
  record->xattr_bytes = record->xattr_bytes - old_size + value.size();
  ++record->attributes.attribute_generation;
  return {};
}

core::Result<core::Bytes> MemorySecurity::get_xattr(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    std::string_view name) const {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<core::Bytes>(verified.error().number);
  const int name_error = validate_xattr_name(name);
  if (name_error != 0) return failure<core::Bytes>(name_error);
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<core::Bytes>(ESTALE);
  if (record->attributes.kind == NodeKind::symlink) {
    return failure<core::Bytes>(EPERM);
  }
  if (!Impl::permitted(verified.value(), *record,
                       static_cast<std::uint8_t>(Access::read))) {
    return failure<core::Bytes>(EACCES);
  }
  const auto found = record->xattrs.find(name);
  if (found == record->xattrs.end()) return failure<core::Bytes>(ENODATA);
  return core::Result<core::Bytes>::success(found->second);
}

core::Result<std::vector<std::string>> MemorySecurity::list_xattrs(
    const AuthenticatedIdentity& identity, InodeHandle inode) const {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) {
    return failure<std::vector<std::string>>(verified.error().number);
  }
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<std::vector<std::string>>(ESTALE);
  if (record->attributes.kind == NodeKind::symlink) {
    return failure<std::vector<std::string>>(EPERM);
  }
  if (!Impl::permitted(verified.value(), *record,
                       static_cast<std::uint8_t>(Access::read))) {
    return failure<std::vector<std::string>>(EACCES);
  }
  std::vector<std::string> names;
  names.reserve(record->xattrs.size());
  for (const auto& item : record->xattrs) names.push_back(item.first);
  return core::Result<std::vector<std::string>>::success(std::move(names));
}

core::Error MemorySecurity::remove_xattr(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    std::string_view name) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return verified.error();
  const int name_error = validate_xattr_name(name);
  if (name_error != 0) return {name_error};
  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return {ESTALE};
  if (record->attributes.kind == NodeKind::symlink) return {EPERM};
  if (!Impl::permitted(verified.value(), *record,
                       static_cast<std::uint8_t>(Access::write))) {
    return {EACCES};
  }
  const auto found = record->xattrs.find(name);
  if (found == record->xattrs.end()) return {ENODATA};
  if (!Impl::can_touch(*record)) return {EOVERFLOW};
  record->xattr_bytes -= found->second.size();
  record->xattrs.erase(found);
  ++record->attributes.attribute_generation;
  return {};
}

core::Error MemorySecurity::set_acl(
    const AuthenticatedIdentity& identity, InodeHandle inode, AclType type,
    const PosixAcl& acl) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return verified.error();
  if (type != AclType::access && type != AclType::default_acl) return {EINVAL};
  auto normalized = normalize_acl(acl, *impl_->identities);
  if (!normalized) return normalized.error();

  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return {ESTALE};
  if (!Impl::can_administer(verified.value(), *record)) return {EPERM};
  if (type == AclType::default_acl &&
      record->attributes.kind != NodeKind::directory) {
    return {ENOTDIR};
  }
  if (!Impl::can_touch(*record)) return {EOVERFLOW};
  if (type == AclType::access) {
    record->access_acl = std::move(normalized).value();
    record->attributes.mode =
        (record->attributes.mode & 07000U) |
        mode_permissions(record->access_acl);
  } else {
    record->default_acl = std::move(normalized).value();
  }
  ++record->attributes.attribute_generation;
  return {};
}

core::Result<PosixAcl> MemorySecurity::get_acl(
    const AuthenticatedIdentity& identity, InodeHandle inode,
    AclType type) const {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return failure<PosixAcl>(verified.error().number);
  if (type != AclType::access && type != AclType::default_acl) {
    return failure<PosixAcl>(EINVAL);
  }
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return failure<PosixAcl>(ESTALE);
  if (type == AclType::default_acl) {
    if (record->attributes.kind != NodeKind::directory) {
      return failure<PosixAcl>(ENOTDIR);
    }
    if (!record->default_acl) return failure<PosixAcl>(ENODATA);
    return core::Result<PosixAcl>::success(*record->default_acl);
  }
  return core::Result<PosixAcl>::success(record->access_acl);
}

core::Error MemorySecurity::remove_acl(
    const AuthenticatedIdentity& identity, InodeHandle inode, AclType type) {
  const auto verified = impl_->identities->verify(identity);
  if (!verified) return verified.error();
  if (type != AclType::access && type != AclType::default_acl) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  Impl::Record* record = impl_->find(inode);
  if (record == nullptr) return {ESTALE};
  if (!Impl::can_administer(verified.value(), *record)) return {EPERM};
  if (type == AclType::default_acl &&
      record->attributes.kind != NodeKind::directory) {
    return {ENOTDIR};
  }
  if (type == AclType::default_acl && !record->default_acl) return {ENODATA};
  if (!Impl::can_touch(*record)) return {EOVERFLOW};
  if (type == AclType::access) {
    record->access_acl = minimal_acl(record->attributes.mode);
  } else {
    record->default_acl.reset();
  }
  ++record->attributes.attribute_generation;
  return {};
}

std::size_t MemorySecurity::inode_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->records.size();
}

}  // namespace harnessfs::client::security
