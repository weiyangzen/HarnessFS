#include <harnessfs/client/security/security.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace security = harnessfs::client::security;
namespace core = harnessfs::client::security;
namespace cluster = harnessfs::platform::cluster;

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

void sgid_escalation_and_suid_sgid_clearing() {
  Harness harness;
  const security::InodeHandle sgid_dir{2, 2};
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, sgid_dir,
             security::NodeKind::directory, 02777)),
         "root creates 02777 SGID directory");
  expect(static_cast<bool>(harness.model->chown(
             harness.root_identity, sgid_dir, std::nullopt, 200)),
         "SGID directory assigned gid 200");
  expect(static_cast<bool>(harness.model->chmod(
             harness.root_identity, sgid_dir, 02777)),
         "SGID restored by root");

  // Bob (uid 1001, gid 300, not in group 200) must NOT retain S_ISGID on file
  // or directory creation inside a 02777 SGID directory.
  const security::InodeHandle bob_file{3, 3};
  auto bf = harness.model->create(harness.bob, sgid_dir, bob_file,
                                  security::NodeKind::regular, 02755);
  expect(bf && bf.value().gid == 200 && (bf.value().mode & 02000U) == 0U &&
             bf.value().mode == 0755,
         "non-member regular create strips S_ISGID");

  const security::InodeHandle bob_dir{4, 4};
  auto bd = harness.model->create(harness.bob, sgid_dir, bob_dir,
                                  security::NodeKind::directory, 02755);
  expect(bd && bd.value().gid == 200 && (bd.value().mode & 02000U) == 0U &&
             bd.value().mode == 0755,
         "non-member directory create in 02777 dir strips S_ISGID");

  // Default ACL on SGID dir still strips S_ISGID for non-member.
  expect_error(harness.model->set_acl(harness.root_identity, sgid_dir,
                                      security::AclType::default_acl,
                                      inherited_acl()),
               0, "default ACL installed on SGID dir");
  const security::InodeHandle bob_acl_dir{5, 5};
  auto bad = harness.model->create(harness.bob, sgid_dir, bob_acl_dir,
                                   security::NodeKind::directory, 02775);
  expect(bad && bad.value().gid == 200 && (bad.value().mode & 02000U) == 0U,
         "non-member dir create with default ACL strips S_ISGID");

  // Alice IS a member of group 200 via supplementary_groups: retains S_ISGID.
  const security::InodeHandle alice_dir{6, 6};
  auto ad = harness.model->create(harness.alice, sgid_dir, alice_dir,
                                  security::NodeKind::directory, 0755);
  expect(ad && ad.value().gid == 200 && (ad.value().mode & 02000U) != 0U,
         "supplementary-group member retains inherited S_ISGID on directory");

  // Non-root chmod clears S_ISGID when caller is not in file's gid.
  auto chmod_cleared = harness.model->chmod(harness.bob, bob_file, 02755);
  expect(chmod_cleared && (chmod_cleared.value().mode & 02000U) == 0U,
         "non-member chmod strips S_ISGID");

  // Non-root chown and data write / truncate clear S_ISUID | S_ISGID (06000U).
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, {8, 8},
             security::NodeKind::directory, 0777)),
         "alice dir created");
  const security::InodeHandle alice_suid{9, 9};
  expect(static_cast<bool>(harness.model->create(
             harness.alice, {8, 8}, alice_suid, security::NodeKind::regular,
             04755)),
         "alice creates SUID regular file");
  expect(static_cast<bool>(harness.model->chmod(
             harness.root_identity, alice_suid, 06755)),
         "root sets SUID+SGID 06755");
  // Root write preserves 06755.
  auto root_write =
      harness.model->on_data_write(harness.root_identity, alice_suid);
  expect(root_write && root_write.value().mode == 06755,
         "root data write preserves SUID+SGID");
  // Non-root data write clears 06000.
  auto nonroot_write =
      harness.model->on_data_write(harness.alice, alice_suid);
  expect(nonroot_write && nonroot_write.value().mode == 0755,
         "non-root data write clears SUID+SGID");

  // Restore 06755 and verify non-root open(truncate) clears 06000.
  expect(static_cast<bool>(harness.model->chmod(
             harness.root_identity, alice_suid, 06755)),
         "root restores 06755");
  auto trunc_open = harness.model->open(
      harness.alice, alice_suid,
      security::OpenRequest{security::OpenMode::write_only, true, false});
  expect(trunc_open && trunc_open.value().mode == 0755,
         "non-root open(O_TRUNC) clears SUID+SGID");

  // Restore 06755 and verify non-root chown (even retaining uid/gid) clears 06000.
  expect(static_cast<bool>(harness.model->chmod(
             harness.root_identity, alice_suid, 06755)),
         "root restores 06755 for chown test");
  auto nonroot_chown =
      harness.model->chown(harness.alice, alice_suid, 1000, 200);
  expect(nonroot_chown && (nonroot_chown.value().mode & 06000U) == 0U,
         "non-root chown clears SUID+SGID");
}

void xattr_quota_bytes_and_count_and_symlink_acl_hardening() {
  Harness harness;
  const security::InodeHandle dir{2, 2};
  const security::InodeHandle file{3, 3};
  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, dir,
             security::NodeKind::directory, 0777)),
         "xattr flood dir created");
  expect(static_cast<bool>(harness.model->create(
             harness.alice, dir, file, security::NodeKind::regular, 0600)),
         "xattr flood file created");

  // 1) Zero-value xattr flood: 1,024 distinct keys succeed, 1,025th fails ENOSPC.
  for (std::size_t i = 0; i < security::kMaximumXattrCountPerInode; ++i) {
    const std::string key = "user.k" + std::to_string(i);
    expect_error(harness.model->set_xattr(harness.alice, file, key, {}), 0,
                 "zero-value xattr within 1024 cap succeeds");
  }
  const auto gen_at_1024 = harness.model->getattr(harness.alice, file);
  expect_error(
      harness.model->set_xattr(harness.alice, file, "user.k_overflow", {}),
      ENOSPC, "1025th distinct zero-value xattr fails ENOSPC");
  const auto gen_after_1025 = harness.model->getattr(harness.alice, file);
  expect(gen_at_1024 && gen_after_1025 &&
             gen_at_1024.value() == gen_after_1025.value(),
         "failed 1025th xattr does not mutate attribute_generation");

  // Replace-at-1024 succeeds.
  expect_error(harness.model->set_xattr(
                   harness.alice, file, "user.k0", bytes("ok"),
                   security::XattrSetMode::replace_only),
               0, "replacing an existing xattr at count 1024 succeeds");
  // Remove frees slot for new key.
  expect_error(harness.model->remove_xattr(harness.alice, file, "user.k0"), 0,
               "removing one xattr frees a slot");
  expect_error(
      harness.model->set_xattr(harness.alice, file, "user.k_overflow", {}), 0,
      "new xattr succeeds after freeing a slot");

  // 2) Byte quota strictly accounts name.size() + value.size() on set & remove.
  const security::InodeHandle quota_file{4, 4};
  expect(static_cast<bool>(harness.model->create(
             harness.alice, dir, quota_file, security::NodeKind::regular, 0600)),
         "byte quota file created");
  const core::Bytes chunk_64k(64 * 1024, std::byte{0x41});
  // Insert 4 keys with long names so name+value exceeds 256 KiB on the 4th!
  const std::string n1(100, 'a');
  const std::string k1 = "user." + n1;  // 105 bytes name
  const std::string k2 = "user." + std::string(100, 'b');
  const std::string k3 = "user." + std::string(100, 'c');
  const std::string k4 = "user." + std::string(100, 'd');
  // 3 * (105 + 65536) = 196923 bytes; remaining = 262144 - 196923 = 65221.
  expect_error(harness.model->set_xattr(harness.alice, quota_file, k1, chunk_64k),
               0, "quota chunk 1 succeeds");
  expect_error(harness.model->set_xattr(harness.alice, quota_file, k2, chunk_64k),
               0, "quota chunk 2 succeeds");
  expect_error(harness.model->set_xattr(harness.alice, quota_file, k3, chunk_64k),
               0, "quota chunk 3 succeeds");
  const core::Bytes fits_val_only(65200, std::byte{0x42});  // < 65221, but +105 = 65305 > 65221!
  expect_error(
      harness.model->set_xattr(harness.alice, quota_file, k4, fits_val_only),
      ENOSPC, "byte quota fails ENOSPC when name.size()+value.size() overflows");
  const core::Bytes exact_fit(65221 - k4.size(), std::byte{0x43});
  expect_error(
      harness.model->set_xattr(harness.alice, quota_file, k4, exact_fit), 0,
      "exact name+value quota fit succeeds");
  // Remove k1 and ensure full name+value bytes are reclaimed.
  expect_error(harness.model->remove_xattr(harness.alice, quota_file, k1), 0,
               "remove_xattr reclaims name+value bytes");
  expect_error(harness.model->set_xattr(harness.alice, quota_file, k1, chunk_64k),
               0, "re-inserting chunk 1 after removal succeeds");

  // 3) Symlink AclType::access rejected with EOPNOTSUPP everywhere.
  expect_error(harness.model->set_acl(harness.root_identity, dir,
                                      security::AclType::default_acl,
                                      inherited_acl()),
               0, "default ACL installed on dir before symlink create");
  const security::InodeHandle symlink{5, 5};
  expect(static_cast<bool>(harness.model->create(
             harness.alice, dir, symlink, security::NodeKind::symlink, 0777)),
         "symlink created under dir with default ACL");
  expect_error(harness.model->set_acl(harness.alice, symlink,
                                      security::AclType::access,
                                      inherited_acl()),
               EOPNOTSUPP, "set_acl(access) on symlink fails EOPNOTSUPP");
  expect_error(harness.model->get_acl(harness.alice, symlink,
                                      security::AclType::access),
               EOPNOTSUPP, "get_acl(access) on symlink fails EOPNOTSUPP");
  expect_error(harness.model->remove_acl(harness.alice, symlink,
                                         security::AclType::access),
               EOPNOTSUPP, "remove_acl(access) on symlink fails EOPNOTSUPP");
  expect_error(harness.model->get_xattr(harness.alice, symlink,
                                        security::kSystemPosixAclAccess),
               EOPNOTSUPP, "get_xattr(system.posix_acl_access) on symlink fails EOPNOTSUPP");
}

void live_fuse_multi_uid_supplementary_groups_and_ops() {
  const security::InodeHandle root{1, 1};
  security::MemorySecurity engine(root, 0755, 0, 0);

  const cluster::CallerIdentity root_caller{0, 0, {}};
  const cluster::CallerIdentity u1000{1000, 1000, {2000}};
  const cluster::CallerIdentity u1001_no_grp{1001, 1001, {}};
  const cluster::CallerIdentity u1001_with_grp{1001, 1001, {2000}};

  const security::InodeHandle sticky_dir{10, 1};
  const security::InodeHandle other_dir{11, 1};
  expect(static_cast<bool>(engine.create(root_caller, root, sticky_dir,
                                         security::NodeKind::directory, 01777)),
         "live sticky dir created");
  expect(static_cast<bool>(engine.create(root_caller, root, other_dir,
                                         security::NodeKind::directory, 0777)),
         "live non-sticky dir created");

  const security::InodeHandle f_private{12, 1};
  const security::InodeHandle f_group{13, 1};
  expect(static_cast<bool>(engine.create(u1000, sticky_dir, f_private,
                                         security::NodeKind::regular, 0600)),
         "u1000 creates 0600 file");
  expect(static_cast<bool>(engine.create(u1000, sticky_dir, f_group,
                                         security::NodeKind::regular, 0640)),
         "u1000 creates 0640 file");
  expect(static_cast<bool>(
             engine.chown(root_caller, f_group, std::nullopt, 2000)),
         "root sets group 2000 on 0640 file");

  // Multi-UID + supplementary-group checks.
  expect_error(engine.chmod(u1001_no_grp, f_private, 0644), EPERM,
               "UID 1001 denied chmod on UID 1000 0600 file");
  expect_error(engine.chown(u1001_no_grp, f_private, 1001, std::nullopt), EPERM,
               "UID 1001 denied chown on UID 1000 0600 file");
  expect_error(engine.unlink(u1001_no_grp, sticky_dir, f_private), EPERM,
               "UID 1001 denied unlink on UID 1000 file in sticky dir");
  expect_error(
      engine.open(u1001_no_grp, f_private,
                  {security::OpenMode::read_only, false, false}),
      EACCES, "UID 1001 denied open on UID 1000 0600 file");

  expect_error(engine.access(u1001_with_grp, f_group, security::Access::read),
               0, "UID 1001 in supplementary group 2000 passes read access");
  expect(static_cast<bool>(
             engine.open(u1001_with_grp, f_group,
                         {security::OpenMode::read_only, false, false})),
         "UID 1001 in supplementary group 2000 opens 0640 file for read");
  expect_error(
      engine.open(u1001_with_grp, f_group,
                  {security::OpenMode::write_only, false, false}),
      EACCES, "UID 1001 in supplementary group 2000 denied write on 0640");

  // Directory & exec open constraints.
  expect_error(engine.open(root_caller, f_private,
                           {security::OpenMode::exec_only, false, false}),
               EACCES, "root exec open denied on 0600 without execute bit");
  expect(static_cast<bool>(engine.open(
             root_caller, sticky_dir,
             {security::OpenMode::read_only, false, true})),
         "open O_DIRECTORY succeeds on directory");
  expect_error(engine.open(root_caller, f_private,
                           {security::OpenMode::read_only, false, true}),
               ENOTDIR, "open O_DIRECTORY fails ENOTDIR on regular file");
  expect_error(engine.open(root_caller, sticky_dir,
                           {security::OpenMode::write_only, false, false}),
               EISDIR, "open O_WRONLY on directory fails EISDIR");

  // setattr (mode, uid/gid, truncate, atime/mtime).
  security::SetattrRequest bad_setattr;
  bad_setattr.mode = 0644;
  bad_setattr.uid = 1001;
  const auto pre_setattr = engine.getattr(u1000, f_private);
  expect_error(engine.setattr(u1000, f_private, bad_setattr), EPERM,
               "atomic setattr rejects non-root uid change");
  const auto post_setattr = engine.getattr(u1000, f_private);
  expect(pre_setattr && post_setattr &&
             pre_setattr.value() == post_setattr.value(),
         "failed setattr leaves mode and generation untouched");

  security::SetattrRequest now_utime;
  now_utime.atime_now = true;
  now_utime.mtime_now = true;
  expect_error(engine.setattr(u1001_with_grp, f_group, now_utime), EACCES,
               "UTIME_NOW denied without write access");
  security::SetattrRequest explicit_utime;
  explicit_utime.set_mtime = true;
  expect_error(engine.setattr(u1001_with_grp, f_group, explicit_utime), EPERM,
               "explicit mtime denied to non-owner");
  expect(static_cast<bool>(engine.setattr(u1000, f_group, explicit_utime)),
         "owner explicit mtime succeeds");

  // Sticky rename/rmdir/link.
  const security::InodeHandle u1001_file{14, 1};
  expect(static_cast<bool>(engine.create(u1001_no_grp, sticky_dir, u1001_file,
                                         security::NodeKind::regular, 0644)),
         "u1001 creates file in sticky dir");
  expect_error(engine.rename(u1001_no_grp, sticky_dir, f_private, other_dir),
               EPERM, "sticky dir blocks rename of another user's file");
  expect_error(engine.rename(u1001_no_grp, sticky_dir, u1001_file, sticky_dir,
                             f_private),
               EPERM, "sticky dest dir blocks replacing another user's file");
  expect_error(engine.rename(u1000, sticky_dir, f_private, other_dir), 0,
               "owner can rename own file out of sticky dir");

  const security::InodeHandle ro_sub{15, 1};
  expect(static_cast<bool>(engine.create(u1000, sticky_dir, ro_sub,
                                         security::NodeKind::directory, 0555)),
         "0555 subdir created");
  expect_error(engine.rename(u1000, sticky_dir, ro_sub, other_dir), EACCES,
               "cross-dir directory rename requires write on moved directory");
  expect_error(engine.rmdir(u1001_no_grp, sticky_dir, ro_sub), EPERM,
               "sticky dir blocks rmdir of another user's subdir");
  expect_error(engine.rmdir(u1000, sticky_dir, ro_sub), 0,
               "owner can rmdir own subdir in sticky dir");

  expect_error(engine.link(u1000, sticky_dir, other_dir), EPERM,
               "hard link to directory fails EPERM");
  expect(static_cast<bool>(engine.link(u1000, f_private, other_dir)),
         "hard link to regular file succeeds");

  // Linux VFS binary v2 system.posix_acl_* codec & xattr route.
  const security::PosixAcl ext_acl = {{{security::AclEntryTag::user_obj, std::nullopt, 6},
                                       {security::AclEntryTag::user, 1001, 6},
                                       {security::AclEntryTag::group_obj, std::nullopt, 0},
                                       {security::AclEntryTag::mask, std::nullopt, 6},
                                       {security::AclEntryTag::other, std::nullopt, 0}}};
  const auto encoded_acl = security::encode_posix_acl_xattr(ext_acl);
  expect(static_cast<bool>(encoded_acl), "POSIX ACL binary v2 encodes");
  expect_error(engine.set_xattr(u1000, f_private,
                                security::kSystemPosixAclAccess,
                                encoded_acl.value()),
               0, "system.posix_acl_access installs via xattr");
  const auto fetched_acl = engine.get_xattr(u1000, f_private,
                                            security::kSystemPosixAclAccess);
  expect(fetched_acl && fetched_acl.value() == encoded_acl.value(),
         "system.posix_acl_access binary bytes round-trip");
  expect_error(engine.access(u1001_no_grp, f_private,
                             security::Access::read | security::Access::write),
               0, "xattr-installed ACL grants named UID 1001 read+write");
  const auto listed = engine.list_xattrs(u1000, f_private);
  expect(listed && std::find(listed.value().begin(), listed.value().end(),
                             std::string(security::kSystemPosixAclAccess)) !=
                       listed.value().end(),
         "list_xattrs exposes extended system.posix_acl_access");

  // Corrupted/bad-version ACL xattr blobs fail cleanly.
  core::Bytes bad_ver = encoded_acl.value();
  bad_ver[0] = std::byte{99};
  expect_error(security::decode_posix_acl_xattr(bad_ver), EOPNOTSUPP,
               "unsupported posix_acl_xattr version fails EOPNOTSUPP");
  expect_error(security::decode_posix_acl_xattr(
                   std::span<const std::byte>(encoded_acl.value()).first(6)),
               EINVAL, "truncated posix_acl_xattr fails EINVAL");
}

void client_posix_auth_enforcer_65536_groups_and_root_squash() {
  // 65,536 supplementary groups boundary + RootSquashPolicy.
  std::vector<std::uint32_t> max_groups(security::kMaximumCallerSupplementaryGroups);
  for (std::size_t i = 0; i < max_groups.size(); ++i) {
    max_groups[i] = static_cast<std::uint32_t>(10000U + i);
  }
  const auto max_caller = security::make_fuse_caller_identity(
      2000, 2000, max_groups, cluster::RootSquashPolicy{false, 65534, 65534});
  expect(static_cast<bool>(max_caller) &&
             max_caller.value().supplementary_groups.size() == 65536U,
         "make_fuse_caller_identity supports 65,536 supplementary groups");

  max_groups.push_back(99999U);
  expect_error(security::make_fuse_caller_identity(2000, 2000, max_groups),
               E2BIG, "65,537 supplementary groups rejected with E2BIG");

  const std::vector<std::uint32_t> bad_uid_groups{cluster::kInvalidUnixId};
  expect_error(security::make_fuse_caller_identity(2000, 2000, bad_uid_groups),
               EACCES, "kInvalidUnixId in supplementary groups rejected EACCES");

  // RootSquashPolicy via polymorphic cluster::PosixAuthEnforcer interface.
  const cluster::RootSquashPolicy squash{true, 65534U, 65534U};
  std::unique_ptr<cluster::PosixAuthEnforcer> enforcer =
      std::make_unique<security::ClientPosixAuthEnforcer>(squash);

  const cluster::CallerIdentity root_caller{0U, 0U, {0U, 777U}};
  const cluster::InodeAuthMetadata owner_file{
      100ULL, cluster::InodeKind::regular, 0600U, 1000U, 1000U, {}};
  expect(!enforcer->check_access(root_caller, owner_file,
                                 cluster::AccessMask::read)
              .ok(),
         "root_squash denies root uid=0 read on 0600 non-root file");

  const cluster::InodeAuthMetadata squash_file{
      101ULL, cluster::InodeKind::regular, 0640U, 65534U, 65534U, {}};
  expect(enforcer->check_access(root_caller, squash_file,
                                cluster::AccessMask::write)
             .ok(),
         "squashed root gains owner access on 65534 file");

  // MemorySecurity configured with RootSquashPolicy denies uid=0 root privileges.
  security::MemorySecurity squashed_sec({1, 1}, 0755, 1000, 1000, squash);
  expect(static_cast<bool>(squashed_sec.open(
             root_caller, {1, 1},
             {security::OpenMode::read_only, false, false})),
         "squashed root can read 0755 dir via other");
  expect_error(
      squashed_sec.create(root_caller, {1, 1}, {2, 1},
                          security::NodeKind::regular, 0644),
      EACCES, "squashed root cannot create inside 0755 non-squashed dir");
}

void concurrent_tsan_stress() {
  auto identities = std::make_shared<security::MemoryIdentityMap>();
  expect_error(identities->install("root", {0, 0, {}}), 0, "tsan root");
  expect_error(identities->install("worker", {1000, 1000, {2000}}), 0,
               "tsan worker");
  const auto root_id = authenticate(identities, "root");
  const auto worker_id = authenticate(identities, "worker");

  security::MemorySecurity engine(identities, {1, 1}, 02777, 0, 9999);
  const security::InodeHandle shared_file{2, 1};
  expect(static_cast<bool>(engine.create(worker_id, {1, 1}, shared_file,
                                         security::NodeKind::regular, 0664)),
         "tsan shared file created");

  std::atomic<bool> saw_unexpected_error{false};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 64; ++i) {
        const std::uint64_t ino =
            static_cast<std::uint64_t>(100 + t * 100 + i);
        const security::InodeHandle h{ino, 1};
        const cluster::CallerIdentity caller{
            1000U + static_cast<std::uint32_t>(t), 2000U, {2000U}};
        auto c = engine.create(caller, {1, 1}, h, security::NodeKind::regular,
                               02644U);
        if (!c || (c.value().mode & 02000U) != 0U) {
          saw_unexpected_error.store(true);
        }
        const std::string xname = "user.t" + std::to_string(i);
        if (engine.set_xattr(caller, h, xname, bytes("v"))) {
          saw_unexpected_error.store(true);
        }
        if (!engine.on_data_write(caller, h)) {
          saw_unexpected_error.store(true);
        }
        if (engine.unlink(caller, {1, 1}, h)) {
          saw_unexpected_error.store(true);
        }
        (void)engine.getattr(worker_id, shared_file);
        (void)engine.check_access(root_id, shared_file, security::Access::read);
      }
    });
  }
  for (auto& th : threads) th.join();
  expect(!saw_unexpected_error.load(),
         "concurrent create/xattr/write/unlink stress had zero unexpected errors");
}

void remediation_uaf_symlink_open_and_xattr_oracle_regressions() {
  Harness harness;
  const cluster::CallerIdentity alice_live{1000U, 100U, {200U}};
  const cluster::CallerIdentity bob_live{1001U, 300U, {}};
  const security::InodeHandle dir_a{20, 1};
  const security::InodeHandle dir_b{21, 1};
  const security::InodeHandle sub_dir{22, 1};
  const security::InodeHandle file{23, 1};
  const security::InodeHandle sym{24, 1};

  expect(static_cast<bool>(harness.model->create(
             harness.root_identity, Harness::root, dir_a,
             security::NodeKind::directory, 0777)),
         "auth regression dir_a created");
  expect(static_cast<bool>(harness.model->create(
             harness.alice, dir_a, sym, security::NodeKind::symlink, 0777)),
         "auth regression sym created");
  expect_error(harness.model->open(harness.alice, sym,
                                   {security::OpenMode::read_only, false, false}),
               ELOOP, "AuthenticatedIdentity open(symlink) fails ELOOP");

  security::MemorySecurity live(Harness::root, 0777, 0, 0);
  expect(static_cast<bool>(live.create(alice_live, Harness::root, dir_a,
                                       security::NodeKind::directory, 0777)),
         "live dir_a created");
  expect(static_cast<bool>(live.create(alice_live, Harness::root, dir_b,
                                       security::NodeKind::directory, 0777)),
         "live dir_b created");
  expect(static_cast<bool>(live.create(alice_live, dir_a, sub_dir,
                                       security::NodeKind::directory, 0777)),
         "live sub_dir created");
  expect(static_cast<bool>(live.create(alice_live, dir_a, file,
                                       security::NodeKind::regular, 0644)),
         "live regular file created");
  expect(static_cast<bool>(live.create(alice_live, dir_a, sym,
                                       security::NodeKind::symlink, 0777)),
         "live symlink created");

  // 1) Self-parent rmdir / unlink must return EINVAL without UAF.
  const std::size_t count_before_rmdir = live.inode_count();
  expect_error(live.rmdir(alice_live, dir_a, dir_a), EINVAL,
               "rmdir(caller, dir, dir) rejected with EINVAL");
  expect_error(live.unlink(alice_live, dir_a, dir_a), EINVAL,
               "unlink(caller, dir, dir) rejected with EINVAL");
  expect(static_cast<bool>(live.getattr(alice_live, dir_a)) &&
             live.inode_count() == count_before_rmdir,
         "dir_a remains intact after rejected self-parent rmdir");

  // 2) Rename where src or dst equals old_parent or new_parent returns EINVAL.
  expect_error(live.rename(alice_live, dir_a, sub_dir, dir_b, dir_a), EINVAL,
               "rename with dst == old_parent rejected with EINVAL");
  expect_error(live.rename(alice_live, dir_a, sub_dir, dir_b, dir_b), EINVAL,
               "rename with dst == new_parent rejected with EINVAL");
  expect_error(live.rename(alice_live, dir_a, dir_a, dir_b), EINVAL,
               "rename with src == old_parent rejected with EINVAL");
  expect_error(live.rename(alice_live, dir_a, dir_b, dir_b), EINVAL,
               "rename with src == new_parent rejected with EINVAL");
  expect(static_cast<bool>(live.getattr(alice_live, dir_a)) &&
             static_cast<bool>(live.getattr(alice_live, dir_b)) &&
             static_cast<bool>(live.getattr(alice_live, sub_dir)) &&
             live.inode_count() == count_before_rmdir,
         "all directories intact after rejected self-parent renames");

  // 3) Opening a symlink fails with ELOOP (or ENOTDIR for O_DIRECTORY).
  for (const auto mode :
       {security::OpenMode::read_only, security::OpenMode::write_only,
        security::OpenMode::read_write, security::OpenMode::exec_only}) {
    expect_error(live.open(alice_live, sym, {mode, false, false}), ELOOP,
                 "MemorySecurity::open rejects symlink with ELOOP");
  }
  expect_error(
      live.open(alice_live, sym, {security::OpenMode::read_only, true, false}),
      ELOOP, "MemorySecurity::open(truncate) rejects symlink with ELOOP");
  expect_error(
      live.open(alice_live, sym, {security::OpenMode::read_only, false, true}),
      ENOTDIR, "MemorySecurity::open(O_DIRECTORY) rejects symlink with ENOTDIR");

  security::ClientPosixAuthEnforcer direct_enforcer;
  const cluster::InodeAuthMetadata sym_meta{
      sym.inode, cluster::InodeKind::symlink, 0777U, 1000U, 100U, {}};
  for (const auto mode :
       {security::OpenMode::read_only, security::OpenMode::write_only,
        security::OpenMode::read_write, security::OpenMode::exec_only}) {
    const auto st =
        direct_enforcer.check_open(alice_live, sym_meta, {mode, false, false});
    expect(!st.ok() && st.error().sys_errno == ELOOP,
           "ClientPosixAuthEnforcer::check_open rejects symlink with ELOOP");
  }
  const auto sym_dir_st = direct_enforcer.check_open(
      alice_live, sym_meta, {security::OpenMode::read_only, false, true});
  expect(!sym_dir_st.ok() && sym_dir_st.error().sys_errno == ENOTDIR,
         "ClientPosixAuthEnforcer::check_open(O_DIRECTORY) rejects symlink with ENOTDIR");

  // 4) Non-owner xattr create_only/replace_only must fail EACCES (no oracle),
  //    and malformed system.posix_acl_access on symlink must return EOPNOTSUPP.
  expect_error(live.set_xattr(alice_live, file, "user.secret", bytes("v")), 0,
               "owner installs user.secret xattr");
  expect_error(live.set_xattr(bob_live, file, "user.secret", bytes("x"),
                              security::XattrSetMode::create_only),
               EACCES, "non-owner create_only on existing key returns EACCES");
  expect_error(live.set_xattr(bob_live, file, "user.absent", bytes("x"),
                              security::XattrSetMode::replace_only),
               EACCES, "non-owner replace_only on absent key returns EACCES");
  const auto intact = live.get_xattr(alice_live, file, "user.secret");
  expect(intact && intact.value() == bytes("v"),
         "rejected non-owner xattr calls leave value unchanged");

  const core::Bytes malformed_acl{std::byte{2}, std::byte{0}, std::byte{0},
                                  std::byte{0}};
  expect_error(live.set_xattr(alice_live, sym, security::kSystemPosixAclAccess,
                              malformed_acl),
               EOPNOTSUPP,
               "malformed system.posix_acl_access on symlink fails EOPNOTSUPP");
}

}  // namespace

int main() {
  numeric_identity_mode_and_owner_round_trip();
  identities_are_authenticated_bounded_and_revision_fenced();
  user_xattrs_round_trip_and_fail_closed();
  linux_acls_are_canonical_masked_and_inherited();
  malformed_oversized_and_denied_acls_are_atomic();
  sgid_escalation_and_suid_sgid_clearing();
  xattr_quota_bytes_and_count_and_symlink_acl_hardening();
  live_fuse_multi_uid_supplementary_groups_and_ops();
  client_posix_auth_enforcer_65536_groups_and_root_squash();
  concurrent_tsan_stress();
  remediation_uaf_symlink_open_and_xattr_oracle_regressions();
  if (failures != 0) {
    std::cerr << failures << " client security contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client POSIX security, identity, xattr, and ACL contract passed\n";
  return 0;
}
