#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/namespace/attributes/attributes.hpp>

namespace harnessfs::namespace_quota {

using AttributeChange = namespace_attributes::AttributeChange;
using AttributeRecord = namespace_attributes::AttributeRecord;
using FileHandle = namespace_handles::FileHandle;
using NamespaceSequence = namespace_core::RaftSequence;
using RaftTerm = namespace_core::RaftTerm;
using RequestId = namespace_core::RequestId;

struct QuotaLimits {
  std::optional<std::uint64_t> logical_bytes;
  std::optional<std::uint64_t> raw_bytes;
  friend bool operator==(const QuotaLimits&, const QuotaLimits&) = default;
};

struct QuotaUsage {
  std::uint64_t logical_bytes{};
  std::uint64_t raw_bytes{};
  friend bool operator==(const QuotaUsage&, const QuotaUsage&) = default;
};

struct QuotaUsageBreakdown {
  std::uint64_t live_logical_bytes{};
  std::uint64_t live_raw_bytes{};
  std::uint64_t version_retained_raw_bytes{};

  [[nodiscard]] constexpr std::uint64_t total_raw_bytes() const noexcept {
    return live_raw_bytes + version_retained_raw_bytes;
  }
  friend constexpr bool operator==(const QuotaUsageBreakdown&,
                                   const QuotaUsageBreakdown&) = default;
};

struct InodeRetentionHoldFlags {
  bool held_by_snapshot{false};
  bool held_by_version{false};
  bool held_by_open_version_pin{false};
  bool held_by_overlay{false};
  bool held_by_unlink_archive{false};

  [[nodiscard]] constexpr bool any() const noexcept {
    return held_by_snapshot || held_by_version || held_by_open_version_pin ||
           held_by_overlay || held_by_unlink_archive;
  }
  friend constexpr bool operator==(const InodeRetentionHoldFlags&,
                                   const InodeRetentionHoldFlags&) = default;
};

using InodeRetentionQueryFn =
    std::function<InodeRetentionHoldFlags(std::uint64_t inode)>;

struct QuotaStatus {
  FileHandle directory{};
  QuotaLimits limits;
  QuotaUsage usage;
  friend bool operator==(const QuotaStatus&, const QuotaStatus&) = default;
};

enum class RenameMode : std::uint8_t {
  replace,
  no_replace,
  exchange,
};

enum class OperationKind : std::uint8_t {
  lookup,
  create,
  getattr,
  setattr,
  link,
  unlink,
  rename,
  open,
  close,
  readdir,
  get_quota,
  set_quota,
};

inline constexpr std::array<std::string_view, 12> kOperationInventory{
    "lookup", "create", "getattr", "setattr", "link", "unlink",
    "rename", "open", "close", "readdir", "get-quota", "set-quota"};

[[nodiscard]] constexpr std::string_view operation_name(
    OperationKind kind) noexcept {
  return kOperationInventory[static_cast<std::size_t>(kind)];
}

struct CreateCommand {
  RequestId request{};
  FileHandle parent{};
  std::string name;
  FileHandle child{};
  namespace_attributes::InodeKind kind{
      namespace_attributes::InodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t logical_bytes{};
  std::uint64_t raw_bytes{};
};

struct SetAttributesCommand {
  RequestId request{};
  FileHandle inode{};
  std::uint64_t expected_attribute_generation{};
  AttributeChange change;
};

struct LinkCommand {
  RequestId request{};
  FileHandle inode{};
  FileHandle parent{};
  std::string name;
};

struct UnlinkCommand {
  RequestId request{};
  FileHandle parent{};
  std::string name;
  std::optional<FileHandle> expected;
};

struct RenameCommand {
  RequestId request{};
  FileHandle old_parent{};
  std::string old_name;
  FileHandle new_parent{};
  std::string new_name;
  RenameMode mode{RenameMode::replace};
  std::optional<FileHandle> expected_source;
};

struct OpenCommand {
  RequestId request{};
  FileHandle inode{};
};

struct OpenPin {
  std::uint64_t id{};
  FileHandle inode{};
  friend bool operator==(const OpenPin&, const OpenPin&) = default;
};

struct CloseCommand {
  RequestId request{};
  OpenPin pin{};
};

struct SetQuotaCommand {
  RequestId request{};
  FileHandle directory{};
  QuotaLimits limits;
};

struct DirectoryEntry {
  std::string name;
  FileHandle inode{};
  namespace_attributes::InodeKind kind{
      namespace_attributes::InodeKind::regular};
  friend bool operator==(const DirectoryEntry&, const DirectoryEntry&) =
      default;
};

struct MutationResult {
  int error{};
  NamespaceSequence committed_sequence{};
  bool replayed{};
  std::optional<AttributeRecord> attributes;
  std::optional<OpenPin> pin;
  std::optional<QuotaStatus> quota;

  [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
  friend bool operator==(const MutationResult&, const MutationResult&) =
      default;
};

class NamespaceLedger final {
 public:
  [[nodiscard]] static namespace_core::Result<std::shared_ptr<NamespaceLedger>>
  open(FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
       RaftTerm initial_term = 1);

  // V2 unique-inode + retained-version-delta accounting mode (never iterates
  // dentries for quota calculation, charges hard-links once per quota domain,
  // retains charge on open-unlinked inodes, separates live vs version-retained
  // raw bytes, and blocks reclaim_unlinked while external holds remain).
  [[nodiscard]] static namespace_core::Result<std::shared_ptr<NamespaceLedger>>
  open_inode_version_aware(FileHandle root,
                           std::shared_ptr<namespace_core::Storage> storage,
                           RaftTerm initial_term = 1,
                           InodeRetentionQueryFn retention_query = {});
  ~NamespaceLedger();

  NamespaceLedger(const NamespaceLedger&) = delete;
  NamespaceLedger& operator=(const NamespaceLedger&) = delete;

  void set_retention_query(InodeRetentionQueryFn retention_query);
  [[nodiscard]] bool is_inode_version_aware() const noexcept;

  [[nodiscard]] FileHandle root() const noexcept;
  [[nodiscard]] RaftTerm leader_term() const noexcept;
  [[nodiscard]] NamespaceSequence latest_sequence() const noexcept;
  [[nodiscard]] int elect(RaftTerm term);

  [[nodiscard]] MutationResult apply_create(RaftTerm term,
                                            NamespaceSequence sequence,
                                            const CreateCommand& command);
  [[nodiscard]] MutationResult apply_set_attributes(
      RaftTerm term, NamespaceSequence sequence,
      const SetAttributesCommand& command);
  [[nodiscard]] MutationResult apply_link(RaftTerm term,
                                          NamespaceSequence sequence,
                                          const LinkCommand& command);
  [[nodiscard]] MutationResult apply_unlink(RaftTerm term,
                                            NamespaceSequence sequence,
                                            const UnlinkCommand& command);
  [[nodiscard]] MutationResult apply_rename(RaftTerm term,
                                            NamespaceSequence sequence,
                                            const RenameCommand& command);
  [[nodiscard]] MutationResult apply_open(RaftTerm term,
                                          NamespaceSequence sequence,
                                          const OpenCommand& command);
  [[nodiscard]] MutationResult apply_close(RaftTerm term,
                                           NamespaceSequence sequence,
                                           const CloseCommand& command);
  [[nodiscard]] MutationResult apply_set_quota(
      RaftTerm term, NamespaceSequence sequence,
      const SetQuotaCommand& command);

  [[nodiscard]] MutationResult apply_version_retained_delta(
      RaftTerm term, NamespaceSequence sequence, RequestId request,
      FileHandle directory, FileHandle inode,
      std::int64_t retained_raw_delta_bytes);

  // Explicit unlinked-inode reclamation sweep honoring open pins and all 5
  // versioning/snapshot/overlay/unlink-archive retention holds.
  [[nodiscard]] int try_reclaim_unlinked(std::uint64_t inode);

  [[nodiscard]] namespace_core::Result<FileHandle> lookup(
      FileHandle parent, std::string_view name) const;
  [[nodiscard]] namespace_core::Result<AttributeRecord> getattr(
      FileHandle inode) const;
  [[nodiscard]] namespace_core::Result<namespace_attributes::Bytes> getxattr(
      FileHandle inode, std::string_view name) const;
  [[nodiscard]] namespace_core::Result<std::vector<DirectoryEntry>> readdir(
      FileHandle directory) const;
  [[nodiscard]] namespace_core::Result<QuotaStatus> get_quota(
      FileHandle directory) const;
  [[nodiscard]] namespace_core::Result<QuotaUsageBreakdown>
  get_quota_breakdown(FileHandle directory) const;

 private:
  struct Impl;
  explicit NamespaceLedger(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_quota
