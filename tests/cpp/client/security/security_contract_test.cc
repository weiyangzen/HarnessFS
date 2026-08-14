#include <harnessfs/client/security/security.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace security = harnessfs::client::security;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expect_error(core::Error actual, int expected, std::string_view message) {
  expect(actual.number == expected, message);
}

template <class T>
void expect_error(const core::Result<T>& actual, int expected,
                  std::string_view message) {
  expect(!actual && actual.error().number == expected, message);
}

security::AuthenticatedIdentity authenticate(
    const std::shared_ptr<security::MemoryIdentityMap>& identities,
    std::string_view credential) {
  auto result = identities->authenticate(credential);
  expect(static_cast<bool>(result), "fixture credential authenticates");
  return result ? std::move(result).value()
                : security::AuthenticatedIdentity{};
}

core::Bytes bytes(std::string_view value) {
  core::Bytes result;
  result.reserve(value.size());
  for (const char byte : value) {
    result.push_back(static_cast<std::byte>(byte));
  }
  return result;
}

const security::AclEntry* acl_entry(
    const security::PosixAcl& acl, security::AclEntryTag tag,
    std::optional<std::uint32_t> qualifier = std::nullopt) {
  const auto found = std::find_if(
      acl.entries.begin(), acl.entries.end(), [&](const auto& entry) {
        return entry.tag == tag && entry.qualifier == qualifier;
      });
  return found == acl.entries.end() ? nullptr : &*found;
}

struct Harness {
  static constexpr security::InodeHandle root{1, 1};

  Harness() : identities(std::make_shared<security::MemoryIdentityMap>()) {
    expect_error(identities->install("root-cert", {0, 0, {200}}), 0,
                 "root mapping installs");
    expect_error(identities->install("alice-cert", {1000, 100, {200, 200}}),
                 0, "user mapping installs and duplicate groups normalize");
    expect_error(identities->install("bob-cert", {1001, 300, {}}), 0,
                 "second user mapping installs");
    root_identity = authenticate(identities, "root-cert");
    alice = authenticate(identities, "alice-cert");
    bob = authenticate(identities, "bob-cert");
    model = std::make_unique<security::MemorySecurity>(identities, root, 0755);
  }

  std::shared_ptr<security::MemoryIdentityMap> identities;
  security::AuthenticatedIdentity root_identity;
  security::AuthenticatedIdentity alice;
  security::AuthenticatedIdentity bob;
  std::unique_ptr<security::MemorySecurity> model;
};

void numeric_identity_mode_and_owner_round_trip() {
  Harness harness;
  const security::InodeHandle project{2, 2};
  auto directory = harness.model->create(
      harness.root_identity, Harness::root, project,
      security::NodeKind::directory, 0770);
  expect(static_cast<bool>(directory), "root creates project directory");
  auto group_owned = harness.model->chown(harness.root_identity, project,
                                          std::nullopt, 200);
  expect(group_owned && group_owned.value().gid == 200,
         "root changes a gid to a mapped numeric group");
  auto setgid = harness.model->chmod(harness.root_identity, project, 02770);
  expect(setgid && setgid.value().mode == 02770,
         "mode including setgid round-trips");

  const security::InodeHandle file{3, 3};
  auto created = harness.model->create(harness.alice, project, file,
                                       security::NodeKind::regular, 0660);
  expect(created && created.value().uid == 1000 &&
             created.value().gid == 200 && created.value().mode == 0660,
         "authenticated numeric owner and inherited setgid group round-trip");
  auto changed = harness.model->chmod(harness.alice, file, 0640);
  expect(changed && changed.value().mode == 0640,
         "owner can change ordinary permission bits");
  auto retained = harness.model->chown(harness.alice, file, 1000, 200);
  expect(retained && retained.value().uid == 1000 &&
             retained.value().gid == 200,
         "owner may retain uid and select a mapped supplementary group");

  const auto before_denial = harness.model->getattr(harness.alice, file);
  expect(static_cast<bool>(before_denial), "attributes are readable");
  expect_error(harness.model->chmod(harness.bob, file, 0777), EPERM,
               "non-owner chmod is denied");
  expect_error(harness.model->chown(harness.alice, file, 1001, std::nullopt),
               EPERM, "non-root cannot transfer ownership");
  expect_error(harness.model->chmod(harness.alice, file, 010000), EINVAL,
               "mode containing non-permission bits is malformed");
  expect_error(harness.model->check_access(harness.bob, file,
                                           security::Access::read),
               EACCES, "other user does not gain owner permissions");
  const auto after_denial = harness.model->getattr(harness.alice, file);
  expect(before_denial && after_denial &&
             before_denial.value() == after_denial.value(),
         "denied and malformed ownership operations do not mutate metadata");

  expect_error(harness.model->getattr(harness.alice, {file.inode, 99}), ESTALE,
               "stale inode generation is rejected");
  expect_error(harness.model->create(harness.alice, project, {0, 4},
                                     security::NodeKind::regular, 0600),
               EINVAL, "zero inode identity is malformed");

  const security::InodeHandle symlink{4, 4};
  auto link = harness.model->create(harness.alice, project, symlink,
                                    security::NodeKind::symlink, 0777);
  expect(static_cast<bool>(link), "symlink security metadata is created");
  expect_error(harness.model->chmod(harness.alice, symlink, 0600),
               EOPNOTSUPP, "direct symlink chmod is unsupported");
}

void identities_are_authenticated_bounded_and_revision_fenced() {
  Harness harness;
  const security::InodeHandle file{2, 2};
  auto created = harness.model->create(harness.root_identity, Harness::root,
                                       file, security::NodeKind::regular, 0644);
  expect(static_cast<bool>(created), "identity fencing fixture is created");

  expect_error(harness.identities->authenticate("unknown-cert"), EACCES,
               "unknown credential is not mapped");
  expect_error(harness.identities->authenticate(
                   std::string_view("bad\0cert", 8)),
               EINVAL,
               "embedded NUL credential is malformed");
  expect_error(harness.identities->install(
                   "too-many-groups", {9, 9, std::vector<std::uint32_t>(65)}),
               E2BIG, "supplementary group list is bounded");

  const auto old_alice = harness.alice;
  expect_error(harness.identities->install("alice-cert", {1000, 100, {200}}),
               0, "credential rotation replaces the mapping");
  expect_error(harness.model->getattr(old_alice, file), ESTALE,
               "identity issued before mapping rotation is stale");
  const auto fresh_alice = authenticate(harness.identities, "alice-cert");
  expect(static_cast<bool>(harness.model->getattr(fresh_alice, file)),
         "freshly authenticated identity is accepted");

  auto foreign_map = std::make_shared<security::MemoryIdentityMap>();
  expect_error(foreign_map->install("root-cert", {0, 0, {200}}), 0,
               "foreign mapping fixture installs");
  const auto foreign_root = authenticate(foreign_map, "root-cert");
  expect_error(harness.model->getattr(foreign_root, file), EACCES,
               "identity issued by another authority is denied");
  expect_error(harness.model->getattr(security::AuthenticatedIdentity{}, file),
               EACCES, "default-constructed identity is unauthenticated");

  expect_error(harness.identities->remove("bob-cert"), 0,
               "mapped credential can be revoked");
  expect_error(harness.model->getattr(harness.bob, file), ESTALE,
               "revoked identity is stale");
}

void user_xattrs_round_trip_and_fail_closed() {
  Harness harness;
  const security::InodeHandle directory{2, 2};
  const security::InodeHandle file{3, 3};
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, directory,
             security::NodeKind::directory, 0777)),
         "xattr parent is created");
  expect(static_cast<bool>(harness.model->create(
             harness.alice, directory, file, security::NodeKind::regular,
             0600)),
         "xattr file is created");

  const core::Bytes build = bytes("debug");
  const core::Bytes owner = bytes("alice");
  expect_error(harness.model->set_xattr(harness.alice, file, "user.build",
                                        build),
               0, "user xattr is created");
  expect_error(harness.model->set_xattr(
                   harness.alice, file, "user.owner", owner,
                   security::XattrSetMode::create_only),
               0, "create-only xattr succeeds when absent");
  const auto round_trip =
      harness.model->get_xattr(harness.alice, file, "user.build");
  expect(round_trip && round_trip.value() == build,
         "user xattr bytes round-trip exactly");
  const auto names = harness.model->list_xattrs(harness.alice, file);
  expect(names && names.value() ==
                      std::vector<std::string>{"user.build", "user.owner"},
         "xattr names are returned in deterministic byte order");

  const auto before_failures = harness.model->getattr(harness.alice, file);
  expect_error(harness.model->set_xattr(
                   harness.alice, file, "user.build", build,
                   security::XattrSetMode::create_only),
               EEXIST, "create-only xattr rejects an existing name");
  expect_error(harness.model->set_xattr(
                   harness.alice, file, "user.missing", build,
                   security::XattrSetMode::replace_only),
               ENODATA, "replace-only xattr rejects an absent name");
  expect_error(harness.model->set_xattr(harness.alice, file, "user.", build),
               EINVAL, "empty user namespace suffix is malformed");
  expect_error(
      harness.model->set_xattr(harness.alice, file, "security.label", build),
      EOPNOTSUPP, "unsupported xattr namespace is explicit");
  expect_error(harness.model->get_xattr(harness.alice, file,
                                        std::string(256, 'x')),
               ERANGE, "oversized xattr name is rejected");
  const core::Bytes oversized(64 * 1024 + 1, std::byte{1});
  expect_error(harness.model->set_xattr(harness.alice, file, "user.large",
                                        oversized),
               E2BIG, "oversized xattr value is rejected");
  expect_error(harness.model->set_xattr(harness.bob, file, "user.denied",
                                        build),
               EACCES, "write permission gates xattr mutation");
  const auto after_failures = harness.model->getattr(harness.alice, file);
  expect(before_failures && after_failures &&
             before_failures.value() == after_failures.value(),
         "failed xattr requests do not widen permissions or mutate metadata");

  expect_error(harness.model->remove_xattr(harness.alice, file, "user.build"),
               0, "xattr removal succeeds");
  expect_error(harness.model->get_xattr(harness.alice, file, "user.build"),
               ENODATA, "removed xattr is absent");
  expect_error(harness.model->remove_xattr(harness.alice, file, "user.build"),
               ENODATA, "removing an absent xattr is explicit");

  const security::InodeHandle symlink{4, 4};
  expect(static_cast<bool>(harness.model->create(
             harness.alice, directory, symlink, security::NodeKind::symlink,
             0777)),
         "xattr symlink fixture is created");
  expect_error(harness.model->set_xattr(harness.alice, symlink, "user.test",
                                        build),
               EPERM, "user xattrs on symlinks are rejected");
}

security::PosixAcl parent_access_acl() {
  return {{{security::AclEntryTag::other, std::nullopt, 0},
           {security::AclEntryTag::mask, std::nullopt, 7},
           {security::AclEntryTag::user, 1000, 7},
           {security::AclEntryTag::group_obj, std::nullopt, 0},
           {security::AclEntryTag::user_obj, std::nullopt, 7}}};
}

security::PosixAcl inherited_acl() {
  return {{{security::AclEntryTag::group_obj, std::nullopt, 4},
           {security::AclEntryTag::user, 1001, 6},
           {security::AclEntryTag::other, std::nullopt, 0},
           {security::AclEntryTag::user_obj, std::nullopt, 7},
           {security::AclEntryTag::mask, std::nullopt, 6}}};
}

void linux_acls_are_canonical_masked_and_inherited() {
  Harness harness;
  const security::InodeHandle shared{2, 2};
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, shared,
             security::NodeKind::directory, 0777)),
         "ACL parent directory is created");
  expect_error(harness.model->set_acl(harness.root_identity, shared,
                                      security::AclType::access,
                                      parent_access_acl()),
               0, "extended access ACL accepts a known named uid");
  expect_error(harness.model->set_acl(harness.root_identity, shared,
                                      security::AclType::default_acl,
                                      inherited_acl()),
               0, "directory default ACL is installed");
  expect(static_cast<bool>(harness.model->chown(
             harness.root_identity, shared, std::nullopt, 200)),
         "ACL directory group becomes mapped build group");
  expect(static_cast<bool>(
             harness.model->chmod(harness.root_identity, shared, 02770)),
         "setgid and ACL mask are synchronized through chmod");

  const security::InodeHandle child{3, 3};
  auto created = harness.model->create(harness.alice, shared, child,
                                       security::NodeKind::regular, 0660);
  expect(created && created.value().uid == 1000 &&
             created.value().gid == 200 && created.value().mode == 0660,
         "default ACL and setgid ownership are inherited");
  const auto child_acl = harness.model->get_acl(
      harness.alice, child, security::AclType::access);
  const security::AclEntry* named_bob =
      child_acl ? acl_entry(child_acl.value(), security::AclEntryTag::user,
                            1001)
                : nullptr;
  const security::AclEntry* initial_mask =
      child_acl ? acl_entry(child_acl.value(), security::AclEntryTag::mask)
                : nullptr;
  expect(named_bob != nullptr && named_bob->permissions == 6 &&
             initial_mask != nullptr && initial_mask->permissions == 6,
         "inherited ACL is canonical and preserves named permissions");
  expect_error(harness.model->check_access(
                   harness.bob, child,
                   security::Access::read | security::Access::write),
               0, "named user receives permissions through the ACL mask");
  expect_error(harness.model->set_xattr(harness.bob, child, "user.shared",
                                        bytes("yes")),
               0, "ACL write permission is enforced by xattr operations");

  auto narrowed = harness.model->chmod(harness.alice, child, 0640);
  expect(narrowed && narrowed.value().mode == 0640,
         "chmod narrows the extended ACL mask");
  expect_error(harness.model->check_access(harness.bob, child,
                                           security::Access::read),
               0, "named permission retained within narrowed mask");
  expect_error(harness.model->check_access(harness.bob, child,
                                           security::Access::write),
               EACCES, "ACL mask prevents privilege widening after chmod");
  const auto narrowed_acl = harness.model->get_acl(
      harness.alice, child, security::AclType::access);
  const security::AclEntry* narrowed_mask =
      narrowed_acl
          ? acl_entry(narrowed_acl.value(), security::AclEntryTag::mask)
          : nullptr;
  expect(narrowed_mask != nullptr && narrowed_mask->permissions == 4,
         "mode group bits and extended ACL mask round-trip together");

  const security::InodeHandle subdirectory{4, 4};
  expect(static_cast<bool>(harness.model->create(
             harness.alice, shared, subdirectory,
             security::NodeKind::directory, 0770)),
         "child directory is created under default ACL");
  const auto inherited_default = harness.model->get_acl(
      harness.alice, subdirectory, security::AclType::default_acl);
  expect(inherited_default &&
             acl_entry(inherited_default.value(), security::AclEntryTag::user,
                       1001) != nullptr,
         "default ACL propagates to child directories");
  const security::InodeHandle grandchild{5, 5};
  auto restricted = harness.model->create(
      harness.alice, subdirectory, grandchild, security::NodeKind::regular,
      0600);
  expect(restricted && restricted.value().mode == 0600,
         "requested create mode restricts inherited ACL permissions");
  expect_error(harness.model->check_access(harness.bob, grandchild,
                                           security::Access::read),
               EACCES, "inheritance never grants bits excluded at create");
}

void malformed_oversized_and_denied_acls_are_atomic() {
  Harness harness;
  const security::InodeHandle directory{2, 2};
  const security::InodeHandle file{3, 3};
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, directory,
             security::NodeKind::directory, 0777)),
         "ACL validation parent is created");
  expect(static_cast<bool>(harness.model->create(
             harness.alice, directory, file, security::NodeKind::regular,
             0640)),
         "ACL validation file is created");
  const auto original_attributes = harness.model->getattr(harness.alice, file);
  const auto original_acl = harness.model->get_acl(
      harness.alice, file, security::AclType::access);

  security::PosixAcl missing_mask = inherited_acl();
  missing_mask.entries.erase(
      std::remove_if(missing_mask.entries.begin(), missing_mask.entries.end(),
                     [](const auto& entry) {
                       return entry.tag == security::AclEntryTag::mask;
                     }),
      missing_mask.entries.end());
  expect_error(harness.model->set_acl(harness.alice, file,
                                      security::AclType::access, missing_mask),
               EINVAL, "named ACL without mask is malformed");

  security::PosixAcl duplicate = inherited_acl();
  duplicate.entries.push_back(
      {security::AclEntryTag::user, 1001, 7});
  expect_error(harness.model->set_acl(harness.alice, file,
                                      security::AclType::access, duplicate),
               EINVAL, "duplicate named ACL qualifier is malformed");
  security::PosixAcl unknown = inherited_acl();
  for (auto& entry : unknown.entries) {
    if (entry.tag == security::AclEntryTag::user) entry.qualifier = 999999;
  }
  expect_error(harness.model->set_acl(harness.alice, file,
                                      security::AclType::access, unknown),
               EINVAL, "unknown numeric ACL identity is rejected");

  security::PosixAcl oversized;
  oversized.entries.resize(65);
  expect_error(harness.model->set_acl(harness.alice, file,
                                      security::AclType::access, oversized),
               E2BIG, "oversized ACL is rejected before parsing");
  expect_error(harness.model->set_acl(harness.alice, file,
                                      security::AclType::default_acl,
                                      inherited_acl()),
               ENOTDIR, "default ACL on a non-directory is unsupported");
  expect_error(harness.model->set_acl(harness.bob, file,
                                      security::AclType::access,
                                      inherited_acl()),
               EPERM, "non-owner cannot replace an ACL");

  const auto after_attributes = harness.model->getattr(harness.alice, file);
  const auto after_acl = harness.model->get_acl(
      harness.alice, file, security::AclType::access);
  expect(original_attributes && after_attributes &&
             original_attributes.value() == after_attributes.value() &&
             original_acl && after_acl &&
             original_acl.value() == after_acl.value(),
         "malformed, oversized, and denied ACL operations are atomic");

  expect_error(harness.model->remove_acl(harness.alice, file,
                                         security::AclType::access),
               0, "removing access ACL retains a minimal mode ACL");
  const auto minimal = harness.model->get_acl(
      harness.alice, file, security::AclType::access);
  expect(minimal && minimal.value().entries.size() == 3,
         "minimal access ACL remains available after removal");
  expect_error(harness.model->get_acl(harness.root_identity, directory,
                                      security::AclType::default_acl),
               ENODATA, "absent default ACL is explicit");
}

}  // namespace

int main() {
  numeric_identity_mode_and_owner_round_trip();
  identities_are_authenticated_bounded_and_revision_fenced();
  user_xattrs_round_trip_and_fail_closed();
  linux_acls_are_canonical_masked_and_inherited();
  malformed_oversized_and_denied_acls_are_atomic();
  if (failures != 0) {
    std::cerr << failures << " client security contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client POSIX security, identity, xattr, and ACL contract passed\n";
  return 0;
}
