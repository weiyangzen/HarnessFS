#include <harnessfs/namespace/attributes/attributes.hpp>

#include <cerrno>
#include <cstddef>
#include <iostream>

namespace attributes = harnessfs::namespace_attributes;
namespace handles = harnessfs::namespace_handles;

namespace {

int failures;

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

attributes::AccessControlList acl() {
  using Tag = attributes::AclTag;
  return {{{Tag::user_object, std::nullopt, 7},
           {Tag::named_user, 1001, 6},
           {Tag::group_object, std::nullopt, 5},
           {Tag::mask, std::nullopt, 6},
           {Tag::other, std::nullopt, 4}}};
}

attributes::AttributeRecord regular() {
  return {handles::FileHandle{handles::ClusterId::tagged(1), 7, 3},
          attributes::InodeKind::regular,
          0644,
          1000,
          1000,
          1,
          4,
          8,
          1,
          0,
          1,
          0,
          {},
          std::nullopt,
          std::nullopt};
}

void mode_identity_xattr_and_acl_share_one_generation() {
  auto before = regular();
  attributes::AttributeChange change;
  change.mode = 0600;
  change.uid = 2000;
  change.gid = 3000;
  change.xattrs.push_back(
      {"user.harness", attributes::Bytes{std::byte{0x41}, std::byte{0x42}}});
  change.access_acl = {attributes::AclAction::replace, acl()};
  auto changed = attributes::apply_change(before, change, 9);
  expect(changed && changed.value().mode == 0600 &&
             changed.value().uid == 2000 && changed.value().gid == 3000 &&
             changed.value().attribute_generation == 2 &&
             changed.value().changed_sequence == 9 &&
             changed.value().xattrs.at("user.harness").size() == 2 &&
             changed.value().access_acl == acl(),
         "all attribute fields publish at one namespace generation");
  expect(before.attribute_generation == 1 && before.xattrs.empty(),
         "the input record remains immutable");
}

void invalid_acl_and_xattrs_fail_closed() {
  auto before = regular();
  auto invalid = acl();
  invalid.entries.erase(invalid.entries.begin());
  expect(attributes::validate_acl(invalid) == EINVAL,
         "ACL without an owning-user entry is rejected");

  attributes::AttributeChange system_xattr;
  system_xattr.xattrs.push_back({"security.capability", attributes::Bytes{}});
  auto denied = attributes::apply_change(before, system_xattr, 2);
  expect(!denied && denied.error() == EOPNOTSUPP && before.xattrs.empty(),
         "non-user xattr is rejected without partial state");

  attributes::AttributeChange missing_remove;
  missing_remove.xattrs.push_back({"user.missing", std::nullopt});
  auto missing = attributes::apply_change(before, missing_remove, 2);
  expect(!missing && missing.error() == ENODATA,
         "removing an absent xattr reports ENODATA");

  attributes::AttributeChange default_acl;
  default_acl.default_acl = {attributes::AclAction::replace, acl()};
  auto not_directory = attributes::apply_change(before, default_acl, 2);
  expect(!not_directory && not_directory.error() == ENOTDIR,
         "default ACLs are directory-only");
}

void directory_default_acl_is_sequence_consistent() {
  auto directory = regular();
  directory.kind = attributes::InodeKind::directory;
  directory.logical_bytes = 0;
  directory.raw_bytes = 0;
  directory.nlink = 2;
  directory.directory_generation = 1;
  attributes::AttributeChange change;
  change.default_acl = {attributes::AclAction::replace, acl()};
  auto changed = attributes::apply_change(directory, change, 4);
  expect(changed && changed.value().default_acl == acl() &&
             changed.value().changed_sequence == 4,
         "directory default ACL publishes with the requested sequence");
  change.logical_bytes = 1;
  auto sized = attributes::apply_change(directory, change, 4);
  expect(!sized && sized.error() == EISDIR,
         "directories cannot acquire byte quota through setattr");
}

}  // namespace

int main() {
  mode_identity_xattr_and_acl_share_one_generation();
  invalid_acl_and_xattrs_fail_closed();
  directory_default_acl_is_sequence_consistent();
  if (failures != 0) {
    std::cerr << failures << " attribute contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace attribute contract passed\n";
  return 0;
}
