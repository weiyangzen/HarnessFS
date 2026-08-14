#include <harnessfs/client/namespace_ops/namespace_ops.hpp>

#include <cerrno>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ns = harnessfs::client::namespace_ops;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <class T>
void expect_error(const harnessfs::client::core::Result<T>& result, int error,
                  std::string_view message) {
  expect(!result && result.error().number == error, message);
}

ns::NodeAttributes take(
    harnessfs::client::core::Result<ns::NodeAttributes> result,
    std::string_view message) {
  expect(static_cast<bool>(result), message);
  return result ? std::move(result).value() : ns::NodeAttributes{};
}

void positive_namespace_history_matches_the_reference_model() {
  ns::MemoryNamespace model;
  const ns::InodeHandle root = model.root();

  const ns::NodeAttributes left =
      take(model.mkdir(root, "left", 0755, 1000, 1000),
           "mkdir creates a directory");
  const ns::NodeAttributes right =
      take(model.mkdir(root, "right", 0750, 1000, 1000),
           "a second directory is independently created");
  const ns::NodeAttributes file =
      take(model.create_regular(left.handle, "file", 0640, 1000, 1000),
           "regular create returns a generation-bearing identity");
  expect(file.handle.inode != 0 && file.handle.generation != 0,
         "created identity has nonzero inode and generation");

  const auto lookup = model.lookup(left.handle, "file");
  expect(lookup && lookup.value().handle == file.handle &&
             lookup.value().kind == ns::NodeKind::regular,
         "lookup returns the complete stable identity");

  const auto linked = model.link(file.handle, right.handle, "hard");
  expect(linked && linked.value().handle == file.handle &&
             linked.value().nlink == 2,
         "hard link reuses the identity and increments nlink");
  const auto hard_lookup = model.lookup(right.handle, "hard");
  expect(hard_lookup && hard_lookup.value().handle == file.handle,
         "both hard-link names resolve to one stable handle");

  const auto occupied = model.create_regular(right.handle, "occupied", 0600,
                                              1000, 1000);
  expect(static_cast<bool>(occupied), "rename target is created");
  const ns::InodeHandle occupied_handle =
      occupied ? occupied.value().handle : ns::InodeHandle{};
  const auto no_replace =
      model.rename(left.handle, "file", right.handle, "occupied",
                   ns::RenameMode::no_replace, file.handle);
  expect_error(no_replace, EEXIST,
               "NOREPLACE rejects an occupied destination");
  const auto source_after_rejection = model.lookup(left.handle, "file");
  const auto target_after_rejection = model.lookup(right.handle, "occupied");
  expect(source_after_rejection && target_after_rejection &&
             source_after_rejection.value().handle == file.handle &&
             target_after_rejection.value().handle == occupied_handle,
         "failed rename exposes no partial state");

  const auto exchange =
      model.rename(left.handle, "file", right.handle, "occupied",
                   ns::RenameMode::exchange, file.handle);
  expect(exchange && exchange.value().inode == file.handle &&
             exchange.value().replaced == occupied_handle,
         "EXCHANGE reports both stable identities");
  const auto exchanged_left = model.lookup(left.handle, "file");
  const auto exchanged_right = model.lookup(right.handle, "occupied");
  expect(exchanged_left && exchanged_right &&
             exchanged_left.value().handle == occupied_handle &&
             exchanged_right.value().handle == file.handle,
         "EXCHANGE atomically swaps dentries");

  const auto replaced =
      model.rename(right.handle, "occupied", left.handle, "file",
                   ns::RenameMode::replace, file.handle);
  expect(replaced && replaced.value().inode == file.handle &&
             replaced.value().replaced == occupied_handle,
         "replacement reports the reclaimed target identity");
  const auto renamed_lookup = model.lookup(left.handle, "file");
  expect(renamed_lookup && renamed_lookup.value().handle == file.handle,
         "rename preserves the source handle");
  expect_error(model.getattr(occupied_handle), ESTALE,
               "replaced final link makes the old target stale");

  const auto symlink = model.symlink(right.handle, "latest", "../left/file",
                                     1000, 1000);
  expect(symlink && symlink.value().kind == ns::NodeKind::symlink &&
             symlink.value().size == 12,
         "symlink creates a typed inode with target length");
  const auto target =
      symlink ? model.readlink(symlink.value().handle)
              : harnessfs::client::core::Result<std::string>::failure(EIO);
  expect(target && target.value() == "../left/file",
         "readlink returns the exact opaque target");
  const auto symlink_hard =
      symlink ? model.link(symlink.value().handle, right.handle, "latest-2")
              : harnessfs::client::core::Result<ns::NodeAttributes>::failure(
                    EIO);
  expect(symlink_hard && symlink_hard.value().nlink == 2,
         "symlinks may have hard links like the namespace model");

  const auto root_attributes = model.getattr(root);
  expect(root_attributes && root_attributes.value().nlink == 4,
         "root directory link count includes its two child directories");
}

void readdir_is_byte_sorted_and_generation_bound() {
  ns::MemoryNamespace model;
  const ns::InodeHandle root = model.root();
  for (const std::string& name :
       std::vector<std::string>{"z", std::string(1, '\xff'), "a", "m"}) {
    const auto created = model.create_regular(root, name, 0644, 0, 0);
    expect(static_cast<bool>(created), "readdir fixture entry is created");
  }

  const auto first = model.readdir(root, std::nullopt, 2);
  expect(first && first.value().entries.size() == 2 &&
             first.value().entries[0].name == "a" &&
             first.value().entries[1].name == "m" &&
             first.value().next_cookie.has_value(),
         "first nonempty page uses unsigned byte ordering");
  if (!first || !first.value().next_cookie) return;
  const ns::DirectoryCookie cookie = *first.value().next_cookie;
  const auto second = model.readdir(root, cookie, 2);
  expect(second && second.value().entries.size() == 2 &&
             second.value().entries[0].name == "z" &&
             second.value().entries[1].name == std::string(1, '\xff') &&
             !second.value().next_cookie,
         "cookie continues after the last returned byte name");

  const auto mutation = model.create_regular(root, "b", 0644, 0, 0);
  expect(static_cast<bool>(mutation), "directory mutation succeeds");
  expect_error(model.readdir(root, cookie, 2), ESTALE,
               "cookie becomes stale after a directory mutation");
  ns::DirectoryCookie wrong_directory = cookie;
  wrong_directory.directory = mutation ? mutation.value().handle
                                        : ns::InodeHandle{99, 99};
  expect_error(model.readdir(root, wrong_directory, 2), ESTALE,
               "cookie is bound to its complete directory handle");
}

void stale_generation_is_rejected_by_every_namespace_operation() {
  ns::MemoryNamespace model;
  const ns::InodeHandle root = model.root();
  const ns::InodeHandle stale_root{root.inode, root.generation + 1};
  const ns::NodeAttributes file =
      take(model.create_regular(root, "file", 0600, 1, 1),
           "stale fixture file is created");
  const ns::InodeHandle stale_file{file.handle.inode,
                                   file.handle.generation + 1};

  expect_error(model.create_regular(stale_root, "new", 0600, 1, 1), ESTALE,
               "create rejects a stale parent generation");
  expect_error(model.lookup(stale_root, "file"), ESTALE,
               "lookup rejects a stale parent generation");
  expect_error(model.link(stale_file, root, "hard"), ESTALE,
               "link rejects a stale source generation");
  expect_error(model.unlink(stale_root, "file"), ESTALE,
               "unlink rejects a stale parent generation");
  expect_error(model.unlink(root, "file", stale_file), ESTALE,
               "unlink compare-and-swap rejects a stale generation");
  expect_error(model.rename(stale_root, "file", root, "renamed"), ESTALE,
               "rename rejects a stale old-parent generation");
  expect_error(model.rename(root, "file", root, "renamed",
                            ns::RenameMode::replace, stale_file),
               ESTALE,
               "rename compare-and-swap rejects a stale source generation");
  expect_error(model.symlink(stale_root, "link", "file", 1, 1), ESTALE,
               "symlink rejects a stale parent generation");
  const auto live_symlink = model.symlink(root, "link", "file", 1, 1);
  expect(static_cast<bool>(live_symlink), "stale readlink fixture is created");
  if (live_symlink) {
    const ns::InodeHandle stale_symlink{live_symlink.value().handle.inode,
                                        live_symlink.value().handle.generation +
                                            1};
    expect_error(model.readlink(stale_symlink), ESTALE,
                 "readlink rejects a stale symlink generation");
  }
  expect_error(model.readdir(stale_root, std::nullopt, 1), ESTALE,
               "readdir rejects a stale directory generation");

  const auto removed = model.unlink(root, "file", file.handle);
  expect(removed && removed.value().reclaimed,
         "last unlink reclaims an unpinned inode");
  expect_error(model.getattr(file.handle), ESTALE,
               "reclaimed full handle is stale");
  const ns::NodeAttributes replacement =
      take(model.create_regular(root, "replacement", 0600, 1, 1),
           "a later inode can be created");
  expect(replacement.handle.inode > file.handle.inode &&
             replacement.handle.generation > file.handle.generation,
         "inode numbers and generations are monotonic and never reused");
  expect_error(model.getattr(file.handle), ESTALE,
               "old handle cannot alias a later allocation");
}

void directory_rules_and_failed_mutations_are_atomic() {
  ns::MemoryNamespace model;
  const ns::InodeHandle root = model.root();
  const ns::NodeAttributes parent =
      take(model.mkdir(root, "parent", 0755, 0, 0),
           "parent directory is created");
  const ns::NodeAttributes child =
      take(model.mkdir(parent.handle, "child", 0755, 0, 0),
           "child directory is created");
  const auto leaf = model.create_regular(child.handle, "leaf", 0600, 0, 0);
  expect(static_cast<bool>(leaf), "child is made nonempty");

  expect_error(model.link(parent.handle, root, "illegal"), EPERM,
               "directory hard links are forbidden");
  expect_error(model.unlink(parent.handle, "child", child.handle), ENOTEMPTY,
               "nonempty directory removal is rejected");
  expect_error(model.rename(root, "parent", child.handle, "cycle",
                            ns::RenameMode::replace, parent.handle),
               EINVAL, "directory rename cycle is rejected");
  const auto still_parent = model.lookup(root, "parent");
  const auto still_child = model.lookup(parent.handle, "child");
  expect(still_parent && still_child &&
             still_parent.value().handle == parent.handle &&
             still_child.value().handle == child.handle,
         "rejected directory mutations preserve the complete namespace");

  expect_error(model.rmdir(child.handle, "leaf"), ENOTDIR,
               "rmdir rejects a regular file");
  const auto leaf_removed = model.unlink(child.handle, "leaf");
  expect(leaf_removed && leaf_removed.value().reclaimed,
         "unlink removes a regular file");
  const auto child_removed = model.rmdir(parent.handle, "child", child.handle);
  expect(child_removed && child_removed.value().reclaimed,
         "rmdir removes an empty directory");
  const auto parent_attributes = model.getattr(parent.handle);
  expect(parent_attributes && parent_attributes.value().nlink == 2,
         "parent link count drops after subdirectory removal");
}

void invalid_names_and_symlinks_fail_closed() {
  ns::MemoryNamespace model;
  const ns::InodeHandle root = model.root();
  expect_error(model.create_regular(root, "", 0600, 0, 0), EINVAL,
               "empty dentry name is rejected");
  expect_error(model.mkdir(root, ".", 0755, 0, 0), EINVAL,
               "dot dentry is reserved");
  expect_error(model.lookup(root, "a/b"), EINVAL,
               "slash in one dentry component is rejected");
  expect_error(model.symlink(root, "empty", "", 0, 0), EINVAL,
               "empty symlink target is rejected");
  expect_error(model.create_regular(root, std::string(256, 'x'), 0600, 0, 0),
               ENAMETOOLONG, "overlong dentry name is rejected");
  expect(model.inode_count() == 1,
         "invalid requests allocate no namespace identities");
}

}  // namespace

int main() {
  positive_namespace_history_matches_the_reference_model();
  readdir_is_byte_sorted_and_generation_bound();
  stale_generation_is_rejected_by_every_namespace_operation();
  directory_rules_and_failed_mutations_are_atomic();
  invalid_names_and_symlinks_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " namespace contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client namespace operation contract passed\n";
  return 0;
}
