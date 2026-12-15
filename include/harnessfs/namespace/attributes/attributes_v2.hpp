#pragma once

#include <harnessfs/namespace/attributes/attributes.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/ver003_hooks.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_attributes {

inline constexpr std::string_view kVersionXattrRoot = "user.hfs.version";
inline constexpr std::string_view kVersionXattrPrefix = "user.hfs.version.";
inline constexpr std::string_view kVersionHeadXattr = "user.hfs.version.head";
inline constexpr std::string_view kVersionParentXattr =
    "user.hfs.version.parent";
inline constexpr std::string_view kVersionOriginXattr =
    "user.hfs.version.origin";
inline constexpr std::string_view kVersionCountXattr = "user.hfs.version.count";
inline constexpr std::string_view kVersionPolicyXattr =
    "user.hfs.version.policy";
inline constexpr std::string_view kVersionTagsXattr = "user.hfs.version.tags";

inline constexpr std::string_view kPosixAclAccessXattr =
    "system.posix_acl_access";
inline constexpr std::string_view kPosixAclDefaultXattr =
    "system.posix_acl_default";
inline constexpr std::uint32_t kPosixAclXattrVersion = 2U;
inline constexpr std::uint32_t kPosixAclUndefinedId =
    platform::cluster::kInvalidUnixId;
inline constexpr std::size_t kMaxPosixAclEntries =
    platform::cluster::kMaxAclEntries;
inline constexpr std::size_t kMaxXattrCountPerInode =
    platform::cluster::kMaxXattrCountPerInode;
inline constexpr std::size_t kMaxXattrBytesPerInode =
    platform::cluster::kMaxXattrBytesPerInode;

inline constexpr std::uint8_t kVersionRefTagName = 0x01;

enum class XattrSetMode : std::uint8_t {
  create_or_replace = 0,
  create_only = 1,
  replace_only = 2,
};

struct VersionXattrMetadata {
  bool has_version_metadata{false};
  platform::ports::Digest256 head_version_id{};
  platform::ports::Digest256 parent_version_id{};
  platform::ports::Digest256 origin_version_id{};
  std::uint64_t retained_version_count{0};
  platform::ports::Digest256 retention_policy_id{};
  std::vector<std::string> tags{};

  friend bool operator==(const VersionXattrMetadata&,
                         const VersionXattrMetadata&) = default;
};

class VersionMetadataReader {
 public:
  virtual ~VersionMetadataReader() = default;

  [[nodiscard]] virtual platform::ports::Result<VersionXattrMetadata>
  read_version_metadata(const namespace_core::InodeRecordV2& inode,
                        const namespace_core::KvReader* reader) const = 0;
};

class DefaultVersionMetadataReader final : public VersionMetadataReader {
 public:
  [[nodiscard]] platform::ports::Result<VersionXattrMetadata>
  read_version_metadata(const namespace_core::InodeRecordV2& inode,
                        const namespace_core::KvReader* reader) const override;
};

[[nodiscard]] bool is_virtual_version_xattr(std::string_view name) noexcept;
[[nodiscard]] bool is_known_virtual_version_xattr(
    std::string_view name) noexcept;

[[nodiscard]] namespace_core::KvBytes make_version_ref_tag_key(
    platform::ports::InodeId ino, std::string_view tag_name);

// Linux VFS v2 little-endian binary codec for system.posix_acl_{access,default}.
[[nodiscard]] namespace_core::Result<Bytes> encode_posix_acl_xattr(
    const AccessControlList& acl);
[[nodiscard]] namespace_core::Result<AccessControlList> decode_posix_acl_xattr(
    std::span<const std::byte> encoded);

[[nodiscard]] std::vector<platform::cluster::PosixAclEntry>
to_platform_posix_acl(const AccessControlList& acl);
[[nodiscard]] AccessControlList from_platform_posix_acl(
    std::span<const platform::cluster::PosixAclEntry> entries);

// Unified xattr get/set/remove/list over InodeRecordV2 + virtual
// user.hfs.version.* + system.posix_acl_{access,default} + user.*.
[[nodiscard]] namespace_core::Result<Bytes> get_xattr(
    const namespace_core::InodeRecordV2& inode, std::string_view name,
    const namespace_core::KvReader* reader = nullptr,
    const VersionMetadataReader* version_reader = nullptr);

[[nodiscard]] namespace_core::Result<Bytes> get_xattr(
    const namespace_core::UnifiedMetadataStateMachine& sm,
    platform::ports::InodeId ino, std::string_view name,
    const VersionMetadataReader* version_reader = nullptr);

[[nodiscard]] int set_xattr(
    namespace_core::InodeRecordV2& inode, std::string_view name,
    std::span<const std::byte> value,
    XattrSetMode mode = XattrSetMode::create_or_replace,
    const platform::cluster::CallerIdentity* caller = nullptr);

[[nodiscard]] int remove_xattr(
    namespace_core::InodeRecordV2& inode, std::string_view name,
    const platform::cluster::CallerIdentity* caller = nullptr);

[[nodiscard]] namespace_core::Result<std::vector<std::string>> list_xattrs(
    const namespace_core::InodeRecordV2& inode,
    const namespace_core::KvReader* reader = nullptr,
    const VersionMetadataReader* version_reader = nullptr);

[[nodiscard]] namespace_core::Result<std::vector<std::string>> list_xattrs(
    const namespace_core::UnifiedMetadataStateMachine& sm,
    platform::ports::InodeId ino,
    const VersionMetadataReader* version_reader = nullptr);

}  // namespace harnessfs::namespace_attributes
