#include <harnessfs/client/namespace_ops/namespace_ops.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <unordered_map>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>

namespace harnessfs::client::namespace_ops {
namespace {

constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumSymlinkBytes = 4096;
constexpr std::size_t kMaximumFileBytes = 128U * 1024U * 1024U;
constexpr InodeHandle kRoot{1, 1};

int validate_name(std::string_view name) noexcept {
  if (name.size() > kMaximumNameBytes) return ENAMETOOLONG;
  if (name.empty() || name == "." || name == ".." ||
      name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

int validate_symlink_target(std::string_view target) noexcept {
  if (target.size() > kMaximumSymlinkBytes) return ENAMETOOLONG;
  if (target.empty() || target.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

int cluster_err_to_errno(const platform::cluster::ClusterError& err) noexcept {
  if (err.sys_errno > 0) return err.sys_errno;
  using E = platform::cluster::ClusterErrc;
  switch (err.code) {
    case E::none: return 0;
    case E::invalid_argument: return EINVAL;
    case E::permission_denied: return EPERM;
    case E::access_denied:
    case E::unauthenticated: return EACCES;
    case E::stale_handle:
    case E::stale_epoch: return ESTALE;
    case E::not_found: return ENOENT;
    case E::already_exists:
    case E::conflict: return EEXIST;
    case E::not_a_directory: return ENOTDIR;
    case E::is_a_directory: return EISDIR;
    case E::read_only_fs: return EROFS;
    case E::overflow: return EOVERFLOW;
    case E::no_space: return ENOSPC;
    case E::name_too_long: return ENAMETOOLONG;
    case E::too_big: return E2BIG;
    case E::no_data: return ENODATA;
    case E::not_supported: return EOPNOTSUPP;
    case E::busy: return EBUSY;
    case E::unavailable: return EAGAIN;
    case E::io_error:
    case E::crypto_error: return EIO;
  }
  return EIO;
}

constexpr std::uint64_t encode_offset(std::uint64_t generation,
                                      std::size_t next_index) noexcept {
  return core::encode_page_offset(generation, next_index);
}

platform::cluster::InodeKind to_cluster_kind(NodeKind kind) noexcept {
  switch (kind) {
    case NodeKind::regular: return platform::cluster::InodeKind::regular;
    case NodeKind::directory: return platform::cluster::InodeKind::directory;
    case NodeKind::symlink: return platform::cluster::InodeKind::symlink;
  }
  return platform::cluster::InodeKind::regular;
}

platform::cluster::InodeAuthMetadata to_auth_meta(
    const NodeAttributes& attrs) noexcept {
  return {attrs.handle.inode,
          to_cluster_kind(attrs.kind),
          attrs.mode & platform::cluster::kModePermMask,
          attrs.uid,
          attrs.gid,
          {}};
}

std::uint32_t full_posix_mode(NodeKind kind, std::uint32_t perm_mode) noexcept {
  const std::uint32_t masked = perm_mode & 07777U;
  switch (kind) {
    case NodeKind::directory: return static_cast<std::uint32_t>(S_IFDIR) | masked;
    case NodeKind::symlink: return static_cast<std::uint32_t>(S_IFLNK) | masked;
    case NodeKind::regular: return static_cast<std::uint32_t>(S_IFREG) | masked;
  }
  return static_cast<std::uint32_t>(S_IFREG) | masked;
}

struct ByteLess {
  bool operator()(std::string_view left, std::string_view right) const noexcept {
    return std::lexicographical_compare(
        left.begin(), left.end(), right.begin(), right.end(),
        [](char a, char b) {
          return static_cast<unsigned char>(a) <
                 static_cast<unsigned char>(b);
        });
  }
};

struct LinkKey {
  std::uint64_t parent{};
  std::string name;
};

struct LinkLess {
  bool operator()(const LinkKey& left, const LinkKey& right) const noexcept {
    if (left.parent != right.parent) return left.parent < right.parent;
    return ByteLess{}(left.name, right.name);
  }
};

template <class T>
core::Result<T> failure(int error) noexcept {
  return core::Result<T>::failure(error);
}

}  // namespace

CreateSpec CreateSpec::regular(std::uint32_t mode, std::uint32_t uid,
                               std::uint32_t gid) {
  return {NodeKind::regular, mode, uid, gid, {}};
}

CreateSpec CreateSpec::directory(std::uint32_t mode, std::uint32_t uid,
                                 std::uint32_t gid) {
  return {NodeKind::directory, mode, uid, gid, {}};
}

CreateSpec CreateSpec::symlink(std::string target, std::uint32_t uid,
                               std::uint32_t gid) {
  return {NodeKind::symlink, 0777, uid, gid, std::move(target)};
}

struct MemoryNamespace::Impl {
  struct CachedEntry {
    std::string name;
    InodeHandle handle{};
    NodeKind kind{NodeKind::regular};
    NodeAttributes attributes{};
  };

  struct DirPageIndex {
    std::uint64_t generation{};
    std::vector<CachedEntry> ordered;
    std::unordered_map<std::string_view, std::size_t> by_name;
  };

  struct DirPageCache {
    std::mutex mutex;
    std::shared_ptr<const DirPageIndex> index;
  };

  struct Record {
    NodeAttributes attributes;
    std::optional<std::uint64_t> directory_parent;
    std::set<LinkKey, LinkLess> links;
    std::map<std::string, InodeHandle, ByteLess> entries;
    std::string symlink_target;
    std::shared_ptr<DirPageCache> page_cache{std::make_shared<DirPageCache>()};
  };

  explicit Impl(NamespaceOptions opts) : options(std::move(opts)) {
    NodeAttributes attributes{
        kRoot, NodeKind::directory, 0755, 0, 0, 2, 0, 1, 1, 0};
    inodes.emplace(kRoot.inode,
                   Record{attributes, std::nullopt, {}, {}, {}});
  }

  const Record* inode(InodeHandle handle) const {
    const auto found = inodes.find(handle.inode);
    if (found == inodes.end() || found->second.attributes.handle != handle) {
      return nullptr;
    }
    return &found->second;
  }

  Record* inode(InodeHandle handle) {
    const auto found = inodes.find(handle.inode);
    if (found == inodes.end() || found->second.attributes.handle != handle) {
      return nullptr;
    }
    return &found->second;
  }

  const Record* directory(InodeHandle handle, int& error) const {
    const Record* record = inode(handle);
    if (record == nullptr) {
      error = ESTALE;
    } else if (record->attributes.kind != NodeKind::directory) {
      error = ENOTDIR;
      record = nullptr;
    }
    return record;
  }

  Record* directory(InodeHandle handle, int& error) {
    Record* record = inode(handle);
    if (record == nullptr) {
      error = ESTALE;
    } else if (record->attributes.kind != NodeKind::directory) {
      error = ENOTDIR;
      record = nullptr;
    }
    return record;
  }

  bool is_descendant_or_self(std::uint64_t candidate,
                             std::uint64_t ancestor) const {
    for (std::size_t depth = 0; depth <= inodes.size(); ++depth) {
      if (candidate == ancestor) return true;
      const auto found = inodes.find(candidate);
      if (found == inodes.end() || !found->second.directory_parent) {
        return false;
      }
      candidate = *found->second.directory_parent;
    }
    return true;
  }

  void invalidate_page_cache(Record& record) {
    if (record.page_cache) {
      std::lock_guard lock(record.page_cache->mutex);
      record.page_cache->index.reset();
    }
  }

  void touch_inode(std::uint64_t inode_number, std::uint64_t sequence) {
    Record& record = inodes.at(inode_number);
    ++record.attributes.attribute_generation;
    record.attributes.changed_at_sequence = sequence;
  }

  void touch_directory(std::uint64_t inode_number, int nlink_delta,
                       std::uint64_t sequence) {
    Record& record = inodes.at(inode_number);
    ++*record.attributes.directory_generation;
    ++record.attributes.attribute_generation;
    if (nlink_delta < 0) {
      record.attributes.nlink -= static_cast<std::uint64_t>(-nlink_delta);
    } else {
      record.attributes.nlink += static_cast<std::uint64_t>(nlink_delta);
    }
    record.attributes.changed_at_sequence = sequence;
    invalidate_page_cache(record);
  }

  bool counter_room(const Record& record) const {
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    return record.attributes.attribute_generation != maximum &&
           (!record.attributes.directory_generation ||
            *record.attributes.directory_generation != maximum);
  }

  DentryView dentry(std::string name, InodeHandle child,
                    std::uint64_t directory_generation) const {
    return {std::move(name), child, inodes.at(child.inode).attributes.kind,
            directory_generation};
  }

  std::shared_ptr<const DirPageIndex> ensure_page_index(
      const Record& record) const {
    const std::uint64_t gen = *record.attributes.directory_generation;
    std::lock_guard lock(record.page_cache->mutex);
    if (record.page_cache->index && record.page_cache->index->generation == gen) {
      return record.page_cache->index;
    }
    auto idx = std::make_shared<DirPageIndex>();
    idx->generation = gen;
    idx->ordered.reserve(record.entries.size());
    for (const auto& [name, child_handle] : record.entries) {
      const auto child_it = inodes.find(child_handle.inode);
      if (child_it == inodes.end() ||
          child_it->second.attributes.handle != child_handle) {
        return nullptr;
      }
      idx->ordered.push_back(CachedEntry{
          name, child_handle, child_it->second.attributes.kind,
          child_it->second.attributes});
    }
    idx->by_name.reserve(idx->ordered.size());
    for (std::size_t i = 0; i < idx->ordered.size(); ++i) {
      idx->by_name.emplace(std::string_view(idx->ordered[i].name), i);
    }
    record.page_cache->index = idx;
    return idx;
  }

  core::Result<DirectoryPlusPage> read_page_impl(
      InodeHandle directory_handle, std::optional<DirectoryCookie> cookie,
      std::optional<std::uint64_t> offset, std::size_t limit) const {
    if (limit == 0) return failure<DirectoryPlusPage>(EINVAL);
    std::shared_lock lock(mutex);
    int error = 0;
    const Record* record = directory(directory_handle, error);
    if (record == nullptr) return failure<DirectoryPlusPage>(error);
    const std::uint64_t generation = *record->attributes.directory_generation;

    if (cookie) {
      if (cookie->directory != directory_handle ||
          inode(cookie->directory) == nullptr ||
          cookie->generation != generation) {
        return failure<DirectoryPlusPage>(ESTALE);
      }
      const int cookie_error = validate_name(cookie->after);
      if (cookie_error != 0) return failure<DirectoryPlusPage>(cookie_error);
    }

    if (offset.has_value() && *offset != 0ULL) {
      if ((*offset >> 32U) != core::encode_page_gen_tag(generation)) {
        return failure<DirectoryPlusPage>(ESTALE);
      }
    }

    auto idx = ensure_page_index(*record);
    if (!idx) return failure<DirectoryPlusPage>(ESTALE);

    std::size_t start_index = 0;
    if (cookie) {
      const auto exact = idx->by_name.find(std::string_view(cookie->after));
      if (exact != idx->by_name.end()) {
        start_index = exact->second + 1U;
      } else {
        auto it = std::upper_bound(
            idx->ordered.begin(), idx->ordered.end(), cookie->after,
            [](std::string_view target, const CachedEntry& entry) {
              return ByteLess{}(target, entry.name);
            });
        start_index =
            static_cast<std::size_t>(std::distance(idx->ordered.begin(), it));
      }
    } else if (offset.has_value() && *offset != 0ULL) {
      start_index = static_cast<std::size_t>(*offset & 0xffffffffULL);
    }

    DirectoryPlusPage page{};
    page.directory = directory_handle;
    page.generation = generation;
    page.start_index = start_index;
    if (start_index < idx->ordered.size()) {
      const std::size_t count =
          std::min(limit, idx->ordered.size() - start_index);
      page.entries.reserve(count);
      for (std::size_t i = 0; i < count; ++i) {
        const auto& e = idx->ordered[start_index + i];
        page.entries.push_back(DentryPlusView{
            DentryView{e.name, e.handle, e.kind, generation}, e.attributes});
      }
      const std::size_t next_index = start_index + count;
      if (next_index < idx->ordered.size() && !page.entries.empty()) {
        page.has_more = true;
        page.next_cookie =
            DirectoryCookie{directory_handle, generation, page.entries.back().entry.name};
        page.next_offset = encode_offset(generation, next_index);
      }
    }
    return core::Result<DirectoryPlusPage>::success(std::move(page));
  }

  core::Result<UnlinkResult> remove(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected,
      std::optional<NodeKind> required_kind,
      const platform::cluster::CallerIdentity* caller) {
    const int name_error = validate_name(name);
    if (name_error != 0) return failure<UnlinkResult>(name_error);
    int error = 0;
    Record* directory_record = directory(parent, error);
    if (directory_record == nullptr) return failure<UnlinkResult>(error);
    const auto entry = directory_record->entries.find(std::string(name));
    if (entry == directory_record->entries.end()) {
      return failure<UnlinkResult>(ENOENT);
    }
    const InodeHandle child_handle = entry->second;
    if (expected && *expected != child_handle) {
      return failure<UnlinkResult>(ESTALE);
    }
    Record* child = inode(child_handle);
    if (child == nullptr) return failure<UnlinkResult>(ESTALE);
    if (caller != nullptr && options.auth_enforcer != nullptr) {
      const auto ast = options.auth_enforcer->check_access(
          *caller, to_auth_meta(directory_record->attributes),
          platform::cluster::AccessMask::write |
              platform::cluster::AccessMask::execute);
      if (!ast.ok()) return failure<UnlinkResult>(cluster_err_to_errno(ast.error()));
      const auto sst = options.auth_enforcer->check_sticky_remove(
          *caller, to_auth_meta(directory_record->attributes),
          to_auth_meta(child->attributes));
      if (!sst.ok()) return failure<UnlinkResult>(cluster_err_to_errno(sst.error()));
    }
    if (required_kind && child->attributes.kind != *required_kind) {
      return failure<UnlinkResult>(ENOTDIR);
    }
    if (child->attributes.kind == NodeKind::directory &&
        !child->entries.empty()) {
      return failure<UnlinkResult>(ENOTEMPTY);
    }
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    if (next_sequence == maximum || !counter_room(*directory_record) ||
        child->attributes.attribute_generation == maximum) {
      return failure<UnlinkResult>(EOVERFLOW);
    }

    const std::uint64_t sequence = next_sequence++;
    const NodeKind kind = child->attributes.kind;
    directory_record->entries.erase(entry);
    child->links.erase(LinkKey{parent.inode, std::string(name)});
    child->attributes.nlink =
        kind == NodeKind::directory ? 0 : child->attributes.nlink - 1;
    ++child->attributes.attribute_generation;
    child->attributes.changed_at_sequence = sequence;
    touch_directory(parent.inode, kind == NodeKind::directory ? -1 : 0,
                    sequence);
    const bool reclaimed = child->attributes.nlink == 0;
    if (reclaimed) inodes.erase(child_handle.inode);
    return core::Result<UnlinkResult>::success({child_handle, reclaimed});
  }

  NamespaceOptions options;
  mutable std::shared_mutex mutex;
  std::map<std::uint64_t, Record> inodes;
  std::uint64_t next_inode{2};
  std::uint64_t next_generation{2};
  std::uint64_t next_sequence{1};
};

MemoryNamespace::MemoryNamespace(NamespaceOptions options)
    : impl_(std::make_unique<Impl>(std::move(options))) {}
MemoryNamespace::~MemoryNamespace() = default;
MemoryNamespace::MemoryNamespace(MemoryNamespace&&) noexcept = default;
MemoryNamespace& MemoryNamespace::operator=(MemoryNamespace&&) noexcept =
    default;

InodeHandle MemoryNamespace::root() const noexcept { return kRoot; }

core::Result<NodeAttributes> MemoryNamespace::getattr(InodeHandle inode) const {
  std::shared_lock lock(impl_->mutex);
  const Impl::Record* record = impl_->inode(inode);
  if (record == nullptr) return failure<NodeAttributes>(ESTALE);
  return core::Result<NodeAttributes>::success(record->attributes);
}

core::Result<NodeAttributes> MemoryNamespace::getattr_by_number(
    std::uint64_t inode) const {
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->inodes.find(inode);
  if (found == impl_->inodes.end()) return failure<NodeAttributes>(ENOENT);
  return core::Result<NodeAttributes>::success(found->second.attributes);
}

core::Result<DentryView> MemoryNamespace::lookup(InodeHandle parent,
                                                 std::string_view name) const {
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<DentryView>(name_error);
  std::shared_lock lock(impl_->mutex);
  int error = 0;
  const Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<DentryView>(error);
  const auto found = directory->entries.find(std::string(name));
  if (found == directory->entries.end()) return failure<DentryView>(ENOENT);
  if (impl_->inode(found->second) == nullptr) return failure<DentryView>(ESTALE);
  return core::Result<DentryView>::success(impl_->dentry(
      std::string(name), found->second,
      *directory->attributes.directory_generation));
}

core::Result<DentryView> MemoryNamespace::lookup_as(
    InodeHandle parent, std::string_view name,
    const platform::cluster::CallerIdentity& caller) const {
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<DentryView>(name_error);
  std::shared_lock lock(impl_->mutex);
  int error = 0;
  const Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<DentryView>(error);
  if (impl_->options.auth_enforcer != nullptr) {
    const auto st = impl_->options.auth_enforcer->check_access(
        caller, to_auth_meta(directory->attributes),
        platform::cluster::AccessMask::execute);
    if (!st.ok()) return failure<DentryView>(cluster_err_to_errno(st.error()));
  }
  const auto found = directory->entries.find(std::string(name));
  if (found == directory->entries.end()) return failure<DentryView>(ENOENT);
  if (impl_->inode(found->second) == nullptr) return failure<DentryView>(ESTALE);
  return core::Result<DentryView>::success(impl_->dentry(
      std::string(name), found->second,
      *directory->attributes.directory_generation));
}

core::Error MemoryNamespace::access(
    InodeHandle inode, const platform::cluster::CallerIdentity& caller,
    platform::cluster::AccessMask mask) const {
  if (impl_->options.auth_enforcer == nullptr) return {ENOSYS};
  std::shared_lock lock(impl_->mutex);
  const Impl::Record* record = impl_->inode(inode);
  if (record == nullptr) return {ESTALE};
  const auto st = impl_->options.auth_enforcer->check_access(
      caller, to_auth_meta(record->attributes), mask);
  return st.ok() ? core::Error{} : core::Error{cluster_err_to_errno(st.error())};
}

core::Result<NodeAttributes> MemoryNamespace::create(
    InodeHandle parent, std::string_view name, const CreateSpec& spec) {
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<NodeAttributes>(name_error);
  if (spec.kind != NodeKind::regular && spec.kind != NodeKind::directory &&
      spec.kind != NodeKind::symlink) {
    return failure<NodeAttributes>(EINVAL);
  }
  if (spec.kind == NodeKind::symlink) {
    const int target_error = validate_symlink_target(spec.symlink_target);
    if (target_error != 0) return failure<NodeAttributes>(target_error);
  } else if (!spec.symlink_target.empty()) {
    return failure<NodeAttributes>(EINVAL);
  }

  std::unique_lock lock(impl_->mutex);
  int error = 0;
  Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<NodeAttributes>(error);
  const std::string stable_name(name);
  if (directory->entries.contains(stable_name)) {
    return failure<NodeAttributes>(EEXIST);
  }
  constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
  if (impl_->next_inode == maximum || impl_->next_generation == maximum ||
      impl_->next_sequence == maximum || !impl_->counter_room(*directory) ||
      (spec.kind == NodeKind::directory &&
       directory->attributes.nlink == maximum)) {
    return failure<NodeAttributes>(EOVERFLOW);
  }

  const InodeHandle handle{impl_->next_inode++, impl_->next_generation++};
  const std::uint64_t sequence = impl_->next_sequence++;
  const std::uint64_t size =
      spec.kind == NodeKind::symlink ? spec.symlink_target.size() : 0;
  NodeAttributes attributes{
      handle,
      spec.kind,
      spec.mode & 07777U,
      spec.uid,
      spec.gid,
      spec.kind == NodeKind::directory ? 2U : 1U,
      size,
      1,
      spec.kind == NodeKind::directory ? std::optional<std::uint64_t>{1}
                                       : std::nullopt,
      sequence};
  const LinkKey link{parent.inode, stable_name};
  impl_->inodes.emplace(
      handle.inode,
      Impl::Record{attributes,
                   spec.kind == NodeKind::directory
                       ? std::optional<std::uint64_t>{parent.inode}
                       : std::nullopt,
                   {link},
                   {},
                   spec.symlink_target});
  directory = impl_->inode(parent);
  directory->entries.emplace(stable_name, handle);
  impl_->touch_directory(parent.inode,
                         spec.kind == NodeKind::directory ? 1 : 0, sequence);
  return core::Result<NodeAttributes>::success(std::move(attributes));
}

core::Result<NodeAttributes> MemoryNamespace::create_as(
    InodeHandle parent, std::string_view name, const CreateSpec& spec,
    const platform::cluster::CallerIdentity& caller) {
  if (impl_->options.auth_enforcer == nullptr) {
    return create(parent, name, spec);
  }
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<NodeAttributes>(name_error);
  if (spec.kind != NodeKind::regular && spec.kind != NodeKind::directory &&
      spec.kind != NodeKind::symlink) {
    return failure<NodeAttributes>(EINVAL);
  }
  if (spec.kind == NodeKind::symlink) {
    const int target_error = validate_symlink_target(spec.symlink_target);
    if (target_error != 0) return failure<NodeAttributes>(target_error);
  } else if (!spec.symlink_target.empty()) {
    return failure<NodeAttributes>(EINVAL);
  }

  std::unique_lock lock(impl_->mutex);
  int error = 0;
  Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<NodeAttributes>(error);
  const auto ast = impl_->options.auth_enforcer->check_access(
      caller, to_auth_meta(directory->attributes),
      platform::cluster::AccessMask::write |
          platform::cluster::AccessMask::execute);
  if (!ast.ok()) return failure<NodeAttributes>(cluster_err_to_errno(ast.error()));
  auto resolved = impl_->options.auth_enforcer->resolve_create_mode_and_gid(
      caller, to_auth_meta(directory->attributes), to_cluster_kind(spec.kind),
      spec.mode & platform::cluster::kModePermMask);
  if (!resolved) {
    return failure<NodeAttributes>(cluster_err_to_errno(resolved.error()));
  }
  const std::string stable_name(name);
  if (directory->entries.contains(stable_name)) {
    return failure<NodeAttributes>(EEXIST);
  }
  constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
  if (impl_->next_inode == maximum || impl_->next_generation == maximum ||
      impl_->next_sequence == maximum || !impl_->counter_room(*directory) ||
      (spec.kind == NodeKind::directory &&
       directory->attributes.nlink == maximum)) {
    return failure<NodeAttributes>(EOVERFLOW);
  }
  const InodeHandle handle{impl_->next_inode++, impl_->next_generation++};
  const std::uint64_t sequence = impl_->next_sequence++;
  const std::uint64_t size =
      spec.kind == NodeKind::symlink ? spec.symlink_target.size() : 0;
  NodeAttributes attributes{
      handle,
      spec.kind,
      resolved.value().first,
      caller.uid,
      resolved.value().second,
      spec.kind == NodeKind::directory ? 2U : 1U,
      size,
      1,
      spec.kind == NodeKind::directory ? std::optional<std::uint64_t>{1}
                                       : std::nullopt,
      sequence};
  impl_->inodes.emplace(
      handle.inode,
      Impl::Record{attributes,
                   spec.kind == NodeKind::directory
                       ? std::optional<std::uint64_t>{parent.inode}
                       : std::nullopt,
                   {LinkKey{parent.inode, stable_name}},
                   {},
                   spec.symlink_target});
  directory = impl_->inode(parent);
  directory->entries.emplace(stable_name, handle);
  impl_->touch_directory(parent.inode,
                         spec.kind == NodeKind::directory ? 1 : 0, sequence);
  return core::Result<NodeAttributes>::success(std::move(attributes));
}

core::Result<NodeAttributes> MemoryNamespace::create_regular(
    InodeHandle parent, std::string_view name, std::uint32_t mode,
    std::uint32_t uid, std::uint32_t gid) {
  return create(parent, name, CreateSpec::regular(mode, uid, gid));
}

core::Result<NodeAttributes> MemoryNamespace::mkdir(
    InodeHandle parent, std::string_view name, std::uint32_t mode,
    std::uint32_t uid, std::uint32_t gid) {
  return create(parent, name, CreateSpec::directory(mode, uid, gid));
}

core::Result<NodeAttributes> MemoryNamespace::symlink(
    InodeHandle parent, std::string_view name, std::string_view target,
    std::uint32_t uid, std::uint32_t gid) {
  return create(parent, name,
                CreateSpec::symlink(std::string(target), uid, gid));
}

core::Result<std::string> MemoryNamespace::readlink(InodeHandle inode) const {
  std::shared_lock lock(impl_->mutex);
  const Impl::Record* record = impl_->inode(inode);
  if (record == nullptr) return failure<std::string>(ESTALE);
  if (record->attributes.kind != NodeKind::symlink) {
    return failure<std::string>(EINVAL);
  }
  return core::Result<std::string>::success(record->symlink_target);
}

core::Result<NodeAttributes> MemoryNamespace::link(InodeHandle inode,
                                                   InodeHandle parent,
                                                   std::string_view name) {
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<NodeAttributes>(name_error);
  std::unique_lock lock(impl_->mutex);
  Impl::Record* child = impl_->inode(inode);
  if (child == nullptr) return failure<NodeAttributes>(ESTALE);
  if (child->attributes.kind == NodeKind::directory) {
    return failure<NodeAttributes>(EPERM);
  }
  int error = 0;
  Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<NodeAttributes>(error);
  const std::string stable_name(name);
  if (directory->entries.contains(stable_name)) {
    return failure<NodeAttributes>(EEXIST);
  }
  constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
  if (impl_->next_sequence == maximum ||
      child->attributes.nlink == maximum ||
      child->attributes.attribute_generation == maximum ||
      !impl_->counter_room(*directory)) {
    return failure<NodeAttributes>(EOVERFLOW);
  }

  const std::uint64_t sequence = impl_->next_sequence++;
  directory->entries.emplace(stable_name, inode);
  child->links.emplace(LinkKey{parent.inode, stable_name});
  ++child->attributes.nlink;
  ++child->attributes.attribute_generation;
  child->attributes.changed_at_sequence = sequence;
  const NodeAttributes attributes = child->attributes;
  impl_->touch_directory(parent.inode, 0, sequence);
  return core::Result<NodeAttributes>::success(attributes);
}

core::Result<NodeAttributes> MemoryNamespace::link_as(
    InodeHandle inode, InodeHandle parent, std::string_view name,
    const platform::cluster::CallerIdentity& caller) {
  if (impl_->options.auth_enforcer != nullptr) {
    const auto err = access(
        parent, caller,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (err) return failure<NodeAttributes>(err.number);
  }
  return link(inode, parent, name);
}

core::Result<NodeAttributes> MemoryNamespace::setattr(
    InodeHandle inode, const core::ModelSetattr& changes,
    const platform::cluster::CallerIdentity* caller) {
  std::unique_lock lock(impl_->mutex);
  Impl::Record* record = impl_->inode(inode);
  if (record == nullptr) return failure<NodeAttributes>(ESTALE);
  auto meta = to_auth_meta(record->attributes);
  std::uint32_t next_mode = record->attributes.mode;
  std::uint32_t next_uid = record->attributes.uid;
  std::uint32_t next_gid = record->attributes.gid;
  std::uint64_t next_size = record->attributes.size;
  if (caller != nullptr && impl_->options.auth_enforcer != nullptr) {
    if ((changes.fields & core::ModelSetattr::mode) != 0) {
      std::uint32_t out_mode =
          changes.values.mode & platform::cluster::kModePermMask;
      const auto st =
          impl_->options.auth_enforcer->check_chmod(*caller, meta, out_mode);
      if (!st.ok()) return failure<NodeAttributes>(cluster_err_to_errno(st.error()));
      next_mode = out_mode;
      meta.mode = out_mode;
    }
    if ((changes.fields &
         (core::ModelSetattr::uid | core::ModelSetattr::gid)) != 0) {
      std::optional<std::uint32_t> nuid;
      std::optional<std::uint32_t> ngid;
      if ((changes.fields & core::ModelSetattr::uid) != 0) nuid = changes.values.uid;
      if ((changes.fields & core::ModelSetattr::gid) != 0) ngid = changes.values.gid;
      std::uint32_t out_mode = meta.mode;
      const auto st = impl_->options.auth_enforcer->check_chown(
          *caller, meta, nuid, ngid, out_mode);
      if (!st.ok()) return failure<NodeAttributes>(cluster_err_to_errno(st.error()));
      if (nuid) next_uid = *nuid;
      if (ngid) next_gid = *ngid;
      next_mode = out_mode;
    }
  } else {
    if ((changes.fields & core::ModelSetattr::mode) != 0) {
      next_mode = changes.values.mode & 07777U;
    }
    if ((changes.fields & core::ModelSetattr::uid) != 0) {
      next_uid = changes.values.uid;
    }
    if ((changes.fields & core::ModelSetattr::gid) != 0) {
      next_gid = changes.values.gid;
    }
  }
  if ((changes.fields & core::ModelSetattr::size) != 0) {
    next_size = changes.values.size;
  }
  record->attributes.mode = next_mode;
  record->attributes.uid = next_uid;
  record->attributes.gid = next_gid;
  record->attributes.size = next_size;
  const std::uint64_t seq = impl_->next_sequence++;
  impl_->touch_inode(inode.inode, seq);
  for (const auto& lk : record->links) {
    if (auto p_it = impl_->inodes.find(lk.parent); p_it != impl_->inodes.end()) {
      impl_->invalidate_page_cache(p_it->second);
    }
  }
  return core::Result<NodeAttributes>::success(record->attributes);
}

core::Result<UnlinkResult> MemoryNamespace::unlink(
    InodeHandle parent, std::string_view name,
    std::optional<InodeHandle> expected) {
  std::unique_lock lock(impl_->mutex);
  return impl_->remove(parent, name, expected, std::nullopt, nullptr);
}

core::Result<UnlinkResult> MemoryNamespace::unlink_as(
    InodeHandle parent, std::string_view name,
    const platform::cluster::CallerIdentity& caller,
    std::optional<InodeHandle> expected) {
  std::unique_lock lock(impl_->mutex);
  return impl_->remove(parent, name, expected, std::nullopt, &caller);
}

core::Result<UnlinkResult> MemoryNamespace::rmdir(
    InodeHandle parent, std::string_view name,
    std::optional<InodeHandle> expected) {
  std::unique_lock lock(impl_->mutex);
  return impl_->remove(parent, name, expected, NodeKind::directory, nullptr);
}

core::Result<UnlinkResult> MemoryNamespace::rmdir_as(
    InodeHandle parent, std::string_view name,
    const platform::cluster::CallerIdentity& caller,
    std::optional<InodeHandle> expected) {
  std::unique_lock lock(impl_->mutex);
  return impl_->remove(parent, name, expected, NodeKind::directory, &caller);
}

core::Result<RenameResult> MemoryNamespace::rename(
    InodeHandle old_parent, std::string_view old_name, InodeHandle new_parent,
    std::string_view new_name, RenameMode mode,
    std::optional<InodeHandle> expected_source) {
  return rename_impl(old_parent, old_name, new_parent, new_name, mode,
                     expected_source, nullptr);
}

core::Result<RenameResult> MemoryNamespace::rename_as(
    InodeHandle old_parent, std::string_view old_name, InodeHandle new_parent,
    std::string_view new_name, const platform::cluster::CallerIdentity& caller,
    RenameMode mode, std::optional<InodeHandle> expected_source) {
  return rename_impl(old_parent, old_name, new_parent, new_name, mode,
                     expected_source, &caller);
}

core::Result<RenameResult> MemoryNamespace::rename_impl(
    InodeHandle old_parent, std::string_view old_name, InodeHandle new_parent,
    std::string_view new_name, RenameMode mode,
    std::optional<InodeHandle> expected_source,
    const platform::cluster::CallerIdentity* caller) {
  const int old_name_error = validate_name(old_name);
  if (old_name_error != 0) return failure<RenameResult>(old_name_error);
  const int new_name_error = validate_name(new_name);
  if (new_name_error != 0) return failure<RenameResult>(new_name_error);
  if (mode != RenameMode::replace && mode != RenameMode::no_replace &&
      mode != RenameMode::exchange) {
    return failure<RenameResult>(EOPNOTSUPP);
  }

  std::unique_lock lock(impl_->mutex);
  int error = 0;
  Impl::Record* old_directory = impl_->directory(old_parent, error);
  if (old_directory == nullptr) return failure<RenameResult>(error);
  Impl::Record* new_directory = impl_->directory(new_parent, error);
  if (new_directory == nullptr) return failure<RenameResult>(error);
  if (caller != nullptr && impl_->options.auth_enforcer != nullptr) {
    const auto ast1 = impl_->options.auth_enforcer->check_access(
        *caller, to_auth_meta(old_directory->attributes),
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!ast1.ok()) return failure<RenameResult>(cluster_err_to_errno(ast1.error()));
    const auto ast2 = impl_->options.auth_enforcer->check_access(
        *caller, to_auth_meta(new_directory->attributes),
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!ast2.ok()) return failure<RenameResult>(cluster_err_to_errno(ast2.error()));
  }
  const std::string stable_old_name(old_name);
  const std::string stable_new_name(new_name);
  const auto source_entry = old_directory->entries.find(stable_old_name);
  if (source_entry == old_directory->entries.end()) {
    return failure<RenameResult>(ENOENT);
  }
  const InodeHandle source_handle = source_entry->second;
  if (expected_source && *expected_source != source_handle) {
    return failure<RenameResult>(ESTALE);
  }
  Impl::Record* source = impl_->inode(source_handle);
  if (source == nullptr) return failure<RenameResult>(ESTALE);
  if (caller != nullptr && impl_->options.auth_enforcer != nullptr) {
    const auto sst1 = impl_->options.auth_enforcer->check_sticky_remove(
        *caller, to_auth_meta(old_directory->attributes),
        to_auth_meta(source->attributes));
    if (!sst1.ok()) return failure<RenameResult>(cluster_err_to_errno(sst1.error()));
  }

  const auto target_entry = new_directory->entries.find(stable_new_name);
  const std::optional<InodeHandle> target_handle =
      target_entry == new_directory->entries.end()
          ? std::nullopt
          : std::optional<InodeHandle>{target_entry->second};
  if (mode == RenameMode::no_replace && target_handle) {
    return failure<RenameResult>(EEXIST);
  }
  if (mode == RenameMode::exchange && !target_handle) {
    return failure<RenameResult>(ENOENT);
  }
  Impl::Record* target =
      target_handle ? impl_->inode(*target_handle) : nullptr;
  if (target_handle && target == nullptr) return failure<RenameResult>(ESTALE);
  if (target != nullptr && caller != nullptr &&
      impl_->options.auth_enforcer != nullptr) {
    const auto sst2 = impl_->options.auth_enforcer->check_sticky_remove(
        *caller, to_auth_meta(new_directory->attributes),
        to_auth_meta(target->attributes));
    if (!sst2.ok()) return failure<RenameResult>(cluster_err_to_errno(sst2.error()));
  }
  constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
  if ((old_parent == new_parent && stable_old_name == stable_new_name) ||
      target_handle == source_handle) {
    if (impl_->next_sequence == maximum) {
      return failure<RenameResult>(EOVERFLOW);
    }
    ++impl_->next_sequence;
    return core::Result<RenameResult>::success({source_handle, std::nullopt});
  }

  const NodeKind source_kind = source->attributes.kind;
  if (source_kind == NodeKind::directory &&
      impl_->is_descendant_or_self(new_parent.inode, source_handle.inode)) {
    return failure<RenameResult>(EINVAL);
  }
  if (target != nullptr && mode == RenameMode::replace) {
    if (source_kind == NodeKind::directory &&
        target->attributes.kind != NodeKind::directory) {
      return failure<RenameResult>(ENOTDIR);
    }
    if (source_kind != NodeKind::directory &&
        target->attributes.kind == NodeKind::directory) {
      return failure<RenameResult>(EISDIR);
    }
    if (target->attributes.kind == NodeKind::directory &&
        !target->entries.empty()) {
      return failure<RenameResult>(ENOTEMPTY);
    }
  }
  if (target != nullptr && mode == RenameMode::exchange &&
      target->attributes.kind == NodeKind::directory &&
      impl_->is_descendant_or_self(old_parent.inode,
                                  target->attributes.handle.inode)) {
    return failure<RenameResult>(EINVAL);
  }

  std::map<std::uint64_t, int> parent_deltas;
  parent_deltas[old_parent.inode] = 0;
  parent_deltas[new_parent.inode] = 0;
  if (source_kind == NodeKind::directory && old_parent != new_parent) {
    --parent_deltas[old_parent.inode];
    ++parent_deltas[new_parent.inode];
  }
  if (target != nullptr && mode == RenameMode::exchange &&
      target->attributes.kind == NodeKind::directory &&
      old_parent != new_parent) {
    --parent_deltas[new_parent.inode];
    ++parent_deltas[old_parent.inode];
  }
  if (target != nullptr && mode == RenameMode::replace &&
      target->attributes.kind == NodeKind::directory) {
    --parent_deltas[new_parent.inode];
  }
  if (impl_->next_sequence == maximum ||
      source->attributes.attribute_generation == maximum ||
      (target != nullptr &&
       target->attributes.attribute_generation == maximum)) {
    return failure<RenameResult>(EOVERFLOW);
  }
  for (const auto& [parent_inode, delta] : parent_deltas) {
    const Impl::Record& parent = impl_->inodes.at(parent_inode);
    if (!impl_->counter_room(parent) ||
        (delta < 0 && parent.attributes.nlink <
                          static_cast<std::uint64_t>(-delta)) ||
        (delta > 0 &&
         parent.attributes.nlink > maximum -
                                       static_cast<std::uint64_t>(delta))) {
      return failure<RenameResult>(EOVERFLOW);
    }
  }

  const std::uint64_t sequence = impl_->next_sequence++;
  old_directory->entries.erase(stable_old_name);
  new_directory->entries.erase(stable_new_name);
  source->links.erase(LinkKey{old_parent.inode, stable_old_name});
  source->links.emplace(LinkKey{new_parent.inode, stable_new_name});
  if (source_kind == NodeKind::directory) {
    source->directory_parent = new_parent.inode;
  }
  new_directory->entries.emplace(stable_new_name, source_handle);

  std::optional<InodeHandle> replaced;
  bool reclaim_target = false;
  if (target != nullptr) {
    target->links.erase(LinkKey{new_parent.inode, stable_new_name});
    if (mode == RenameMode::exchange) {
      target->links.emplace(LinkKey{old_parent.inode, stable_old_name});
      if (target->attributes.kind == NodeKind::directory) {
        target->directory_parent = old_parent.inode;
      }
      old_directory->entries.emplace(stable_old_name, *target_handle);
      impl_->touch_inode(target_handle->inode, sequence);
    } else {
      target->attributes.nlink =
          target->attributes.kind == NodeKind::directory
              ? 0
              : target->attributes.nlink - 1;
      ++target->attributes.attribute_generation;
      target->attributes.changed_at_sequence = sequence;
      reclaim_target = target->attributes.nlink == 0;
    }
    replaced = target_handle;
  }
  impl_->touch_inode(source_handle.inode, sequence);
  for (const auto& [parent_inode, delta] : parent_deltas) {
    impl_->touch_directory(parent_inode, delta, sequence);
  }
  if (reclaim_target) impl_->inodes.erase(target_handle->inode);
  return core::Result<RenameResult>::success({source_handle, replaced});
}

core::Result<DirectoryPage> MemoryNamespace::readdir(
    InodeHandle directory, std::optional<DirectoryCookie> cookie,
    std::size_t limit) const {
  auto plus = impl_->read_page_impl(directory, std::move(cookie), std::nullopt,
                                    limit);
  if (!plus) return failure<DirectoryPage>(plus.error().number);
  DirectoryPage page{plus.value().directory, plus.value().generation, {},
                     plus.value().next_cookie};
  page.entries.reserve(plus.value().entries.size());
  for (auto& item : plus.value().entries) {
    page.entries.push_back(std::move(item.entry));
  }
  return core::Result<DirectoryPage>::success(std::move(page));
}

core::Result<DirectoryPage> MemoryNamespace::readdir_at(
    InodeHandle directory, std::uint64_t offset, std::size_t limit) const {
  auto plus = impl_->read_page_impl(directory, std::nullopt, offset, limit);
  if (!plus) return failure<DirectoryPage>(plus.error().number);
  DirectoryPage page{plus.value().directory, plus.value().generation, {},
                     plus.value().next_cookie};
  page.entries.reserve(plus.value().entries.size());
  for (auto& item : plus.value().entries) {
    page.entries.push_back(std::move(item.entry));
  }
  return core::Result<DirectoryPage>::success(std::move(page));
}

core::Result<DirectoryPlusPage> MemoryNamespace::readdirplus(
    InodeHandle directory, std::optional<DirectoryCookie> cookie,
    std::size_t limit) const {
  return impl_->read_page_impl(directory, std::move(cookie), std::nullopt,
                               limit);
}

core::Result<DirectoryPlusPage> MemoryNamespace::readdirplus_at(
    InodeHandle directory, std::uint64_t offset, std::size_t limit) const {
  return impl_->read_page_impl(directory, std::nullopt, offset, limit);
}

std::size_t MemoryNamespace::inode_count() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->inodes.size();
}

struct NamespaceFileModel::Impl {
  struct FileData {
    core::Bytes bytes;
    std::uint64_t data_gen{1};
  };
  struct OpenHandle {
    std::uint64_t inode{};
    int flags{};
    core::Bytes staged;
    bool dirty{};
  };

  core::Inode to_core_inode(const NodeAttributes& a) const {
    std::uint64_t dg = 1ULL;
    std::uint64_t sz = a.size;
    if (a.kind == NodeKind::regular) {
      const auto it = files.find(a.handle.inode);
      if (it != files.end()) {
        dg = it->second.data_gen;
        sz = it->second.bytes.size();
      }
    }
    return core::Inode{a.handle.inode,
                       a.handle.generation,
                       dg,
                       sz,
                       full_posix_mode(a.kind, a.mode),
                       a.uid,
                       a.gid,
                       static_cast<std::uint32_t>(
                           std::min<std::uint64_t>(a.nlink, 0xffffffffU)),
                       0ULL,
                       (sz + 511ULL) / 512ULL,
                       0,
                       0,
                       0};
  }

  std::shared_ptr<MemoryNamespace> ns;
  mutable std::shared_mutex mutex;
  std::unordered_map<std::uint64_t, FileData> files;
  std::unordered_map<std::uint64_t, OpenHandle> handles;
  std::uint64_t next_token{1};
};

NamespaceFileModel::NamespaceFileModel(std::shared_ptr<MemoryNamespace> ns)
    : impl_(std::make_unique<Impl>()) {
  impl_->ns = ns ? std::move(ns) : std::make_shared<MemoryNamespace>();
}
NamespaceFileModel::~NamespaceFileModel() = default;

std::shared_ptr<MemoryNamespace> NamespaceFileModel::ns() const noexcept {
  return impl_->ns;
}

core::Result<core::Inode> NamespaceFileModel::lookup(std::uint64_t parent,
                                                     std::string_view name) {
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::Inode>::failure(pattr.error().number);
  auto dv = impl_->ns->lookup(pattr.value().handle, name);
  if (!dv) return core::Result<core::Inode>::failure(dv.error().number);
  auto attr = impl_->ns->getattr(dv.value().handle);
  if (!attr) return core::Result<core::Inode>::failure(attr.error().number);
  std::shared_lock lock(impl_->mutex);
  return core::Result<core::Inode>::success(impl_->to_core_inode(attr.value()));
}

core::Result<core::Inode> NamespaceFileModel::getattr(std::uint64_t inode) {
  auto attr = impl_->ns->getattr_by_number(inode);
  if (!attr) return core::Result<core::Inode>::failure(attr.error().number);
  std::shared_lock lock(impl_->mutex);
  return core::Result<core::Inode>::success(impl_->to_core_inode(attr.value()));
}

core::Result<core::ModelOpen> NamespaceFileModel::open(
    std::uint64_t inode, std::uint64_t generation, int flags) {
  std::unique_lock lock(impl_->mutex);
  auto attr = impl_->ns->getattr({inode, generation});
  if (!attr) return core::Result<core::ModelOpen>::failure(attr.error().number);
  if (attr.value().kind != NodeKind::regular) {
    return core::Result<core::ModelOpen>::failure(EISDIR);
  }
  auto& fdata = impl_->files[inode];
  if ((flags & O_TRUNC) != 0) {
    fdata.bytes.clear();
    ++fdata.data_gen;
  }
  const std::uint64_t tok = impl_->next_token++;
  impl_->handles.emplace(tok, Impl::OpenHandle{inode, flags, fdata.bytes, false});
  return core::Result<core::ModelOpen>::success(
      {tok, impl_->to_core_inode(attr.value())});
}

core::Result<core::ModelRead> NamespaceFileModel::read(std::uint64_t token,
                                                       std::uint64_t offset,
                                                       std::size_t size) {
  std::shared_lock lock(impl_->mutex);
  const auto it = impl_->handles.find(token);
  if (it == impl_->handles.end()) return core::Result<core::ModelRead>::failure(EBADF);
  const auto attr = impl_->ns->getattr_by_number(it->second.inode);
  if (!attr) return core::Result<core::ModelRead>::failure(ESTALE);
  const auto& src = it->second.staged;
  core::Bytes out;
  if (offset < src.size()) {
    const std::size_t begin = static_cast<std::size_t>(offset);
    const std::size_t count = std::min(size, src.size() - begin);
    out.assign(src.begin() + static_cast<std::ptrdiff_t>(begin),
               src.begin() + static_cast<std::ptrdiff_t>(begin + count));
  }
  return core::Result<core::ModelRead>::success(
      {std::move(out), impl_->to_core_inode(attr.value())});
}

core::Result<core::ModelWrite> NamespaceFileModel::write(
    std::uint64_t token, std::uint64_t offset, std::span<const std::byte> data,
    bool append, bool synchronous) {
  std::unique_lock lock(impl_->mutex);
  auto it = impl_->handles.find(token);
  if (it == impl_->handles.end()) return core::Result<core::ModelWrite>::failure(EBADF);
  const auto acc = it->second.flags & O_ACCMODE;
  if (acc != O_WRONLY && acc != O_RDWR) {
    return core::Result<core::ModelWrite>::failure(EBADF);
  }
  const std::uint64_t pos = append ? it->second.staged.size() : offset;
  if (pos > kMaximumFileBytes ||
      data.size() > kMaximumFileBytes - static_cast<std::size_t>(pos)) {
    return core::Result<core::ModelWrite>::failure(EFBIG);
  }
  auto attr = impl_->ns->getattr_by_number(it->second.inode);
  if (!attr) return core::Result<core::ModelWrite>::failure(ESTALE);
  const std::size_t begin = static_cast<std::size_t>(pos);
  if (it->second.staged.size() < begin + data.size()) {
    it->second.staged.resize(begin + data.size());
  }
  std::copy(data.begin(), data.end(),
            it->second.staged.begin() + static_cast<std::ptrdiff_t>(begin));
  it->second.dirty = it->second.dirty || !data.empty();
  bool published = false;
  if (synchronous && it->second.dirty) {
    auto& fdata = impl_->files[it->second.inode];
    fdata.bytes = it->second.staged;
    ++fdata.data_gen;
    it->second.dirty = false;
    published = true;
  }
  auto ci = impl_->to_core_inode(attr.value());
  if (!published) ci.size = it->second.staged.size();
  return core::Result<core::ModelWrite>::success(
      {data.size(), ci, published});
}

core::Result<core::Inode> NamespaceFileModel::flush(std::uint64_t token,
                                                    bool /*data_only*/) {
  std::unique_lock lock(impl_->mutex);
  auto it = impl_->handles.find(token);
  if (it == impl_->handles.end()) return core::Result<core::Inode>::failure(EBADF);
  auto attr = impl_->ns->getattr_by_number(it->second.inode);
  if (!attr) return core::Result<core::Inode>::failure(ESTALE);
  if (it->second.dirty) {
    auto& fdata = impl_->files[it->second.inode];
    fdata.bytes = it->second.staged;
    ++fdata.data_gen;
    it->second.dirty = false;
  }
  return core::Result<core::Inode>::success(impl_->to_core_inode(attr.value()));
}

core::Result<core::Inode> NamespaceFileModel::close(std::uint64_t token) {
  std::unique_lock lock(impl_->mutex);
  auto it = impl_->handles.find(token);
  if (it == impl_->handles.end()) return core::Result<core::Inode>::failure(EBADF);
  const std::uint64_t ino = it->second.inode;
  const bool dirty = it->second.dirty;
  core::Bytes staged = std::move(it->second.staged);
  impl_->handles.erase(it);
  auto attr = impl_->ns->getattr_by_number(ino);
  if (!attr) return core::Result<core::Inode>::failure(ESTALE);
  if (dirty) {
    auto& fdata = impl_->files[ino];
    fdata.bytes = std::move(staged);
    ++fdata.data_gen;
  }
  return core::Result<core::Inode>::success(impl_->to_core_inode(attr.value()));
}

core::Result<core::ModelCreate> NamespaceFileModel::create(
    std::uint64_t parent, std::string_view name, std::uint32_t mode,
    int flags, std::uint32_t uid, std::uint32_t gid) {
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::ModelCreate>::failure(pattr.error().number);
  auto created =
      impl_->ns->create_regular(pattr.value().handle, name, mode & 07777U, uid, gid);
  if (!created) return core::Result<core::ModelCreate>::failure(created.error().number);
  std::unique_lock lock(impl_->mutex);
  impl_->files.emplace(created.value().handle.inode, Impl::FileData{});
  const std::uint64_t tok = impl_->next_token++;
  impl_->handles.emplace(
      tok, Impl::OpenHandle{created.value().handle.inode, flags, {}, false});
  return core::Result<core::ModelCreate>::success(
      {tok, impl_->to_core_inode(created.value())});
}

core::Result<core::Inode> NamespaceFileModel::truncate(std::uint64_t inode,
                                                       std::uint64_t size,
                                                       std::uint64_t token) {
  std::unique_lock lock(impl_->mutex);
  auto attr = impl_->ns->getattr_by_number(inode);
  if (!attr) return core::Result<core::Inode>::failure(attr.error().number);
  if (attr.value().kind == NodeKind::directory) {
    return core::Result<core::Inode>::failure(EISDIR);
  }
  if (attr.value().kind != NodeKind::regular) {
    return core::Result<core::Inode>::failure(EINVAL);
  }
  if (size > kMaximumFileBytes) {
    return core::Result<core::Inode>::failure(EFBIG);
  }
  auto& fdata = impl_->files[inode];
  fdata.bytes.resize(static_cast<std::size_t>(size));
  ++fdata.data_gen;
  if (token != 0) {
    if (auto it = impl_->handles.find(token); it != impl_->handles.end()) {
      it->second.staged = fdata.bytes;
      it->second.dirty = false;
    }
  }
  return core::Result<core::Inode>::success(impl_->to_core_inode(attr.value()));
}

core::Result<core::Inode> NamespaceFileModel::rename(
    std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
    std::string_view new_name, unsigned flags) {
  auto tracked = rename_tracking(parent, name, new_parent, new_name, flags);
  if (!tracked) return core::Result<core::Inode>::failure(tracked.error().number);
  return core::Result<core::Inode>::success(std::move(tracked.value().inode));
}

core::Result<core::ModelRename> NamespaceFileModel::rename_tracking(
    std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
    std::string_view new_name, unsigned flags) {
  RenameMode mode = RenameMode::replace;
  if (flags == 0U) {
    mode = RenameMode::replace;
  } else if (flags == 1U) {
    mode = RenameMode::no_replace;
  } else if (flags == 2U) {
    mode = RenameMode::exchange;
  } else {
    return core::Result<core::ModelRename>::failure(EOPNOTSUPP);
  }
  auto p1 = impl_->ns->getattr_by_number(parent);
  if (!p1) return core::Result<core::ModelRename>::failure(p1.error().number);
  auto p2 = impl_->ns->getattr_by_number(new_parent);
  if (!p2) return core::Result<core::ModelRename>::failure(p2.error().number);
  auto res = impl_->ns->rename(p1.value().handle, name, p2.value().handle,
                               new_name, mode);
  if (!res) return core::Result<core::ModelRename>::failure(res.error().number);
  std::optional<std::uint64_t> replaced_ino;
  if (res.value().replaced.has_value()) {
    replaced_ino = res.value().replaced->inode;
    if (mode != RenameMode::exchange &&
        !impl_->ns->getattr(*res.value().replaced)) {
      std::unique_lock lock(impl_->mutex);
      impl_->files.erase(*replaced_ino);
    }
  }
  auto attr = impl_->ns->getattr(res.value().inode);
  if (!attr) return core::Result<core::ModelRename>::failure(attr.error().number);
  std::shared_lock lock(impl_->mutex);
  return core::Result<core::ModelRename>::success(
      {impl_->to_core_inode(attr.value()), replaced_ino});
}

core::Result<core::Inode> NamespaceFileModel::unlink(std::uint64_t parent,
                                                     std::string_view name) {
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::Inode>::failure(pattr.error().number);
  auto res = impl_->ns->unlink(pattr.value().handle, name);
  if (!res) return core::Result<core::Inode>::failure(res.error().number);
  if (res.value().reclaimed) {
    std::unique_lock lock(impl_->mutex);
    impl_->files.erase(res.value().inode.inode);
    return core::Result<core::Inode>::success(
        core::Inode{res.value().inode.inode, res.value().inode.generation, 1ULL,
                    0ULL, static_cast<std::uint32_t>(S_IFREG), 0, 0, 0});
  }
  auto attr = getattr(res.value().inode.inode);
  if (!attr &&
      (attr.error().number == ENOENT || attr.error().number == ESTALE)) {
    std::unique_lock lock(impl_->mutex);
    impl_->files.erase(res.value().inode.inode);
    return core::Result<core::Inode>::success(
        core::Inode{res.value().inode.inode, res.value().inode.generation, 1ULL,
                    0ULL, static_cast<std::uint32_t>(S_IFREG), 0, 0, 0});
  }
  return attr;
}

core::Result<core::Inode> NamespaceFileModel::setattr(
    std::uint64_t inode, const core::ModelSetattr& changes,
    std::uint64_t token) {
  auto attr = impl_->ns->getattr_by_number(inode);
  if (!attr) return core::Result<core::Inode>::failure(attr.error().number);
  if ((changes.fields & core::ModelSetattr::size) != 0) {
    auto tres = truncate(inode, changes.values.size, token);
    if (!tres) return tres;
  }
  auto updated = impl_->ns->setattr(attr.value().handle, changes);
  if (!updated) return core::Result<core::Inode>::failure(updated.error().number);
  std::shared_lock lock(impl_->mutex);
  return core::Result<core::Inode>::success(
      impl_->to_core_inode(updated.value()));
}

core::Result<core::Bytes> NamespaceFileModel::readlink(std::uint64_t inode) {
  auto attr = impl_->ns->getattr_by_number(inode);
  if (!attr) return core::Result<core::Bytes>::failure(attr.error().number);
  auto rl = impl_->ns->readlink(attr.value().handle);
  if (!rl) return core::Result<core::Bytes>::failure(rl.error().number);
  const auto* p = reinterpret_cast<const std::byte*>(rl.value().data());
  return core::Result<core::Bytes>::success(
      core::Bytes(p, p + rl.value().size()));
}

core::Result<core::Inode> NamespaceFileModel::make_node(
    std::uint64_t parent, std::string_view name, std::uint32_t mode,
    std::uint64_t /*device*/, std::span<const std::byte> target,
    std::uint32_t uid, std::uint32_t gid) {
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::Inode>::failure(pattr.error().number);
  core::Result<NodeAttributes> res = core::Result<NodeAttributes>::failure(EINVAL);
  if (S_ISDIR(mode)) {
    res = impl_->ns->mkdir(pattr.value().handle, name, mode & 07777U, uid, gid);
  } else if (S_ISLNK(mode)) {
    std::string tgt(reinterpret_cast<const char*>(target.data()), target.size());
    res = impl_->ns->symlink(pattr.value().handle, name, tgt, uid, gid);
  } else {
    res = impl_->ns->create_regular(pattr.value().handle, name, mode & 07777U,
                                    uid, gid);
  }
  if (!res) return core::Result<core::Inode>::failure(res.error().number);
  std::unique_lock lock(impl_->mutex);
  if (res.value().kind == NodeKind::regular) {
    impl_->files.emplace(res.value().handle.inode, Impl::FileData{});
  }
  return core::Result<core::Inode>::success(impl_->to_core_inode(res.value()));
}

core::Result<core::Inode> NamespaceFileModel::link(std::uint64_t inode,
                                                   std::uint64_t parent,
                                                   std::string_view name) {
  auto cattr = impl_->ns->getattr_by_number(inode);
  if (!cattr) return core::Result<core::Inode>::failure(cattr.error().number);
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::Inode>::failure(pattr.error().number);
  auto res = impl_->ns->link(cattr.value().handle, pattr.value().handle, name);
  if (!res) return core::Result<core::Inode>::failure(res.error().number);
  std::shared_lock lock(impl_->mutex);
  return core::Result<core::Inode>::success(impl_->to_core_inode(res.value()));
}

core::Result<core::Inode> NamespaceFileModel::rmdir(std::uint64_t parent,
                                                    std::string_view name) {
  auto pattr = impl_->ns->getattr_by_number(parent);
  if (!pattr) return core::Result<core::Inode>::failure(pattr.error().number);
  auto res = impl_->ns->rmdir(pattr.value().handle, name);
  if (!res) return core::Result<core::Inode>::failure(res.error().number);
  return core::Result<core::Inode>::success(
      core::Inode{res.value().inode.inode, res.value().inode.generation, 1ULL,
                  0ULL, static_cast<std::uint32_t>(S_IFDIR), 0, 0, 0});
}

core::Result<core::ModelDirectory> NamespaceFileModel::directory(
    std::uint64_t inode) {
  auto pattr = impl_->ns->getattr_by_number(inode);
  if (!pattr) return core::Result<core::ModelDirectory>::failure(pattr.error().number);
  if (pattr.value().kind != NodeKind::directory) {
    return core::Result<core::ModelDirectory>::failure(ENOTDIR);
  }
  const std::uint64_t gen = *pattr.value().directory_generation;
  auto plus = impl_->ns->readdirplus(pattr.value().handle, std::nullopt,
                                     std::numeric_limits<std::size_t>::max());
  if (!plus) return core::Result<core::ModelDirectory>::failure(plus.error().number);
  core::ModelDirectory dir{inode, gen, {}};
  dir.entries.reserve(plus.value().entries.size());
  std::shared_lock lock(impl_->mutex);
  for (const auto& item : plus.value().entries) {
    dir.entries.push_back(
        {item.entry.name, impl_->to_core_inode(item.attributes)});
  }
  return core::Result<core::ModelDirectory>::success(std::move(dir));
}

core::Result<core::ModelDirectoryPage> NamespaceFileModel::directory_page(
    std::uint64_t inode, std::uint64_t offset, std::size_t max_entries) {
  auto pattr = impl_->ns->getattr_by_number(inode);
  if (!pattr) return core::Result<core::ModelDirectoryPage>::failure(pattr.error().number);
  if (pattr.value().kind != NodeKind::directory) {
    return core::Result<core::ModelDirectoryPage>::failure(ENOTDIR);
  }
  if (max_entries == 0) {
    return core::Result<core::ModelDirectoryPage>::success(
        core::ModelDirectoryPage{inode, *pattr.value().directory_generation,
                                 {}, 0, 0, false});
  }
  auto plus = impl_->ns->readdirplus_at(pattr.value().handle, offset, max_entries);
  if (!plus) {
    return core::Result<core::ModelDirectoryPage>::failure(plus.error().number);
  }
  core::ModelDirectoryPage page{inode, plus.value().generation, {},
                                plus.value().start_index,
                                plus.value().next_offset,
                                plus.value().has_more};
  page.entries.reserve(plus.value().entries.size());
  std::shared_lock lock(impl_->mutex);
  for (std::size_t i = 0; i < plus.value().entries.size(); ++i) {
    const auto& item = plus.value().entries[i];
    page.entries.push_back(
        {item.entry.name, impl_->to_core_inode(item.attributes),
         core::encode_page_offset(plus.value().generation,
                                  plus.value().start_index + i + 1)});
  }
  return core::Result<core::ModelDirectoryPage>::success(std::move(page));
}

core::Result<core::ModelStatfs> NamespaceFileModel::statfs() {
  return core::Result<core::ModelStatfs>::success(core::ModelStatfs{
      1024ULL * 1024ULL, 512ULL * 1024ULL, 512ULL * 1024ULL,
      impl_->ns->inode_count(), 1000000ULL, 4096U, 255U});
}

}  // namespace harnessfs::client::namespace_ops
