#include <harnessfs/client/namespace_ops/namespace_ops.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <utility>

namespace harnessfs::client::namespace_ops {
namespace {

constexpr std::size_t kMaximumNameBytes = 255;
constexpr std::size_t kMaximumSymlinkBytes = 4096;
constexpr InodeHandle kRoot{1, 1};

int validate_name(std::string_view name) {
  if (name.size() > kMaximumNameBytes) return ENAMETOOLONG;
  if (name.empty() || name == "." || name == ".." ||
      name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

int validate_symlink_target(std::string_view target) {
  if (target.size() > kMaximumSymlinkBytes) return ENAMETOOLONG;
  if (target.empty() || target.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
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

struct LinkKey {
  std::uint64_t parent{};
  std::string name;
};

struct LinkLess {
  bool operator()(const LinkKey& left, const LinkKey& right) const {
    if (left.parent != right.parent) return left.parent < right.parent;
    return ByteLess{}(left.name, right.name);
  }
};

template <class T>
core::Result<T> failure(int error) {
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
  struct Record {
    NodeAttributes attributes;
    std::optional<std::uint64_t> directory_parent;
    std::set<LinkKey, LinkLess> links;
    std::map<std::string, InodeHandle, ByteLess> entries;
    std::string symlink_target;
  };

  Impl() {
    NodeAttributes attributes{kRoot,
                              NodeKind::directory,
                              0755,
                              0,
                              0,
                              2,
                              0,
                              1,
                              1,
                              0};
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

  core::Result<UnlinkResult> remove(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected,
      std::optional<NodeKind> required_kind) {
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

  mutable std::mutex mutex;
  std::map<std::uint64_t, Record> inodes;
  std::uint64_t next_inode{2};
  std::uint64_t next_generation{2};
  std::uint64_t next_sequence{1};
};

MemoryNamespace::MemoryNamespace() : impl_(std::make_unique<Impl>()) {}
MemoryNamespace::~MemoryNamespace() = default;
MemoryNamespace::MemoryNamespace(MemoryNamespace&&) noexcept = default;
MemoryNamespace& MemoryNamespace::operator=(MemoryNamespace&&) noexcept =
    default;

InodeHandle MemoryNamespace::root() const noexcept { return kRoot; }

core::Result<NodeAttributes> MemoryNamespace::getattr(InodeHandle inode) const {
  std::lock_guard lock(impl_->mutex);
  const Impl::Record* record = impl_->inode(inode);
  if (record == nullptr) return failure<NodeAttributes>(ESTALE);
  return core::Result<NodeAttributes>::success(record->attributes);
}

core::Result<DentryView> MemoryNamespace::lookup(InodeHandle parent,
                                                 std::string_view name) const {
  const int name_error = validate_name(name);
  if (name_error != 0) return failure<DentryView>(name_error);
  std::lock_guard lock(impl_->mutex);
  int error = 0;
  const Impl::Record* directory = impl_->directory(parent, error);
  if (directory == nullptr) return failure<DentryView>(error);
  const auto found = directory->entries.find(std::string(name));
  if (found == directory->entries.end()) return failure<DentryView>(ENOENT);
  if (impl_->inode(found->second) == nullptr) return failure<DentryView>(ESTALE);
  return core::Result<DentryView>::success(impl_->dentry(
      std::string(name), found->second, *directory->attributes.directory_generation));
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

  std::lock_guard lock(impl_->mutex);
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
      spec.mode,
      spec.uid,
      spec.gid,
      spec.kind == NodeKind::directory ? 2U : 1U,
      size,
      1,
      spec.kind == NodeKind::directory
          ? std::optional<std::uint64_t>{1}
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
  std::lock_guard lock(impl_->mutex);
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
  std::lock_guard lock(impl_->mutex);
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

core::Result<UnlinkResult> MemoryNamespace::unlink(
    InodeHandle parent, std::string_view name,
    std::optional<InodeHandle> expected) {
  std::lock_guard lock(impl_->mutex);
  return impl_->remove(parent, name, expected, std::nullopt);
}

core::Result<UnlinkResult> MemoryNamespace::rmdir(
    InodeHandle parent, std::string_view name,
    std::optional<InodeHandle> expected) {
  std::lock_guard lock(impl_->mutex);
  return impl_->remove(parent, name, expected, NodeKind::directory);
}

core::Result<RenameResult> MemoryNamespace::rename(
    InodeHandle old_parent, std::string_view old_name, InodeHandle new_parent,
    std::string_view new_name, RenameMode mode,
    std::optional<InodeHandle> expected_source) {
  const int old_name_error = validate_name(old_name);
  if (old_name_error != 0) return failure<RenameResult>(old_name_error);
  const int new_name_error = validate_name(new_name);
  if (new_name_error != 0) return failure<RenameResult>(new_name_error);
  if (mode != RenameMode::replace && mode != RenameMode::no_replace &&
      mode != RenameMode::exchange) {
    return failure<RenameResult>(EOPNOTSUPP);
  }

  std::lock_guard lock(impl_->mutex);
  int error = 0;
  Impl::Record* old_directory = impl_->directory(old_parent, error);
  if (old_directory == nullptr) return failure<RenameResult>(error);
  Impl::Record* new_directory = impl_->directory(new_parent, error);
  if (new_directory == nullptr) return failure<RenameResult>(error);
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
  Impl::Record* target =
      target_handle ? impl_->inode(*target_handle) : nullptr;
  if (target_handle && target == nullptr) return failure<RenameResult>(ESTALE);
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
  if (limit == 0) return failure<DirectoryPage>(EINVAL);
  std::lock_guard lock(impl_->mutex);
  int error = 0;
  const Impl::Record* record = impl_->directory(directory, error);
  if (record == nullptr) return failure<DirectoryPage>(error);
  const std::uint64_t generation = *record->attributes.directory_generation;
  if (cookie) {
    if (cookie->directory != directory ||
        impl_->inode(cookie->directory) == nullptr) {
      return failure<DirectoryPage>(ESTALE);
    }
    if (cookie->generation != generation) {
      return failure<DirectoryPage>(ESTALE);
    }
    const int cookie_error = validate_name(cookie->after);
    if (cookie_error != 0) return failure<DirectoryPage>(cookie_error);
  }

  auto entry = cookie ? record->entries.upper_bound(cookie->after)
                      : record->entries.begin();
  DirectoryPage page{directory, generation, {}, std::nullopt};
  page.entries.reserve(std::min(limit, record->entries.size()));
  for (; entry != record->entries.end() && page.entries.size() < limit;
       ++entry) {
    if (impl_->inode(entry->second) == nullptr) {
      return failure<DirectoryPage>(ESTALE);
    }
    page.entries.push_back(
        impl_->dentry(entry->first, entry->second, generation));
  }
  if (entry != record->entries.end() && !page.entries.empty()) {
    page.next_cookie =
        DirectoryCookie{directory, generation, page.entries.back().name};
  }
  return core::Result<DirectoryPage>::success(std::move(page));
}

std::size_t MemoryNamespace::inode_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->inodes.size();
}

}  // namespace harnessfs::client::namespace_ops
