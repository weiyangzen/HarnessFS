#pragma once

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::client::namespace_ops {

// Namespace identities are never inferred from an inode number alone.  The
// generation travels with every operation so a cached identity cannot name a
// later incarnation after recovery or client-side handle reuse.
struct InodeHandle {
  std::uint64_t inode{};
  std::uint64_t generation{};
  friend constexpr bool operator==(const InodeHandle&, const InodeHandle&) =
      default;
};

enum class NodeKind {
  regular,
  directory,
  symlink,
};

struct NodeAttributes {
  InodeHandle handle{};
  NodeKind kind{NodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t nlink{};
  std::uint64_t size{};
  std::uint64_t attribute_generation{};
  std::optional<std::uint64_t> directory_generation;
  std::uint64_t changed_at_sequence{};
  friend bool operator==(const NodeAttributes&, const NodeAttributes&) = default;
};

struct CreateSpec {
  NodeKind kind{NodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::string symlink_target;

  [[nodiscard]] static CreateSpec regular(std::uint32_t mode,
                                          std::uint32_t uid,
                                          std::uint32_t gid);
  [[nodiscard]] static CreateSpec directory(std::uint32_t mode,
                                            std::uint32_t uid,
                                            std::uint32_t gid);
  [[nodiscard]] static CreateSpec symlink(std::string target,
                                          std::uint32_t uid,
                                          std::uint32_t gid);
};

struct DentryView {
  std::string name;
  InodeHandle handle{};
  NodeKind kind{NodeKind::regular};
  std::uint64_t observed_directory_generation{};
  friend bool operator==(const DentryView&, const DentryView&) = default;
};

struct DirectoryCookie {
  InodeHandle directory{};
  std::uint64_t generation{};
  std::string after;
  friend bool operator==(const DirectoryCookie&, const DirectoryCookie&) =
      default;
};

struct DirectoryPage {
  InodeHandle directory{};
  std::uint64_t generation{};
  std::vector<DentryView> entries;
  std::optional<DirectoryCookie> next_cookie;
  friend bool operator==(const DirectoryPage&, const DirectoryPage&) = default;
};

struct DentryPlusView {
  DentryView entry;
  NodeAttributes attributes;
  friend bool operator==(const DentryPlusView&,
                         const DentryPlusView&) = default;
};

struct DirectoryPlusPage {
  InodeHandle directory{};
  std::uint64_t generation{};
  std::size_t start_index{};
  std::vector<DentryPlusView> entries;
  std::optional<DirectoryCookie> next_cookie;
  std::uint64_t next_offset{};
  bool has_more{false};
  friend bool operator==(const DirectoryPlusPage&,
                         const DirectoryPlusPage&) = default;
};

struct UnlinkResult {
  InodeHandle inode{};
  bool reclaimed{};
  friend constexpr bool operator==(const UnlinkResult&, const UnlinkResult&) =
      default;
};

enum class RenameMode {
  replace,
  no_replace,
  exchange,
};

struct RenameResult {
  InodeHandle inode{};
  std::optional<InodeHandle> replaced;
  friend constexpr bool operator==(const RenameResult&, const RenameResult&) =
      default;
};

struct NamespaceOptions {
  platform::cluster::PosixAuthEnforcer* auth_enforcer{nullptr};
  platform::ports::MetadataStateMachinePort* metadata_port{nullptr};
  platform::ports::CapabilityAuthPort* capability_port{nullptr};
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  platform::ports::AuthorityScope authority_scope{};
};

// Deterministic C++20 namespace state used by the FUSE client boundary.  It
// follows model/namespace: byte names, monotonic inode identities, atomic
// dentry mutations, directory-generation cookies, and POSIX link counts.
// All methods are safe to call concurrently.
class MemoryNamespace final {
 public:
  explicit MemoryNamespace(NamespaceOptions options = {});
  ~MemoryNamespace();
  MemoryNamespace(MemoryNamespace&&) noexcept;
  MemoryNamespace& operator=(MemoryNamespace&&) noexcept;
  MemoryNamespace(const MemoryNamespace&) = delete;
  MemoryNamespace& operator=(const MemoryNamespace&) = delete;

  [[nodiscard]] InodeHandle root() const noexcept;
  [[nodiscard]] core::Result<NodeAttributes> getattr(InodeHandle inode) const;
  [[nodiscard]] core::Result<NodeAttributes> getattr_by_number(
      std::uint64_t inode) const;
  [[nodiscard]] core::Result<DentryView> lookup(InodeHandle parent,
                                                std::string_view name) const;
  [[nodiscard]] core::Result<DentryView> lookup_as(
      InodeHandle parent, std::string_view name,
      const platform::cluster::CallerIdentity& caller) const;
  [[nodiscard]] core::Error access(
      InodeHandle inode, const platform::cluster::CallerIdentity& caller,
      platform::cluster::AccessMask mask) const;

  [[nodiscard]] core::Result<NodeAttributes> create(InodeHandle parent,
                                                    std::string_view name,
                                                    const CreateSpec& spec);
  [[nodiscard]] core::Result<NodeAttributes> create_as(
      InodeHandle parent, std::string_view name, const CreateSpec& spec,
      const platform::cluster::CallerIdentity& caller);
  [[nodiscard]] core::Result<NodeAttributes> create_regular(
      InodeHandle parent, std::string_view name, std::uint32_t mode,
      std::uint32_t uid, std::uint32_t gid);
  [[nodiscard]] core::Result<NodeAttributes> mkdir(
      InodeHandle parent, std::string_view name, std::uint32_t mode,
      std::uint32_t uid, std::uint32_t gid);
  [[nodiscard]] core::Result<NodeAttributes> symlink(
      InodeHandle parent, std::string_view name, std::string_view target,
      std::uint32_t uid, std::uint32_t gid);
  [[nodiscard]] core::Result<std::string> readlink(InodeHandle inode) const;

  [[nodiscard]] core::Result<NodeAttributes> link(InodeHandle inode,
                                                  InodeHandle parent,
                                                  std::string_view name);
  [[nodiscard]] core::Result<NodeAttributes> link_as(
      InodeHandle inode, InodeHandle parent, std::string_view name,
      const platform::cluster::CallerIdentity& caller);
  [[nodiscard]] core::Result<NodeAttributes> setattr(
      InodeHandle inode, const core::ModelSetattr& changes,
      const platform::cluster::CallerIdentity* caller = nullptr);

  // unlink mirrors the reference-model operation and can remove an empty
  // directory.  rmdir is the POSIX-typed convenience operation and rejects a
  // non-directory.  expected provides compare-and-swap protection for a
  // dentry observed by lookup.
  [[nodiscard]] core::Result<UnlinkResult> unlink(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected = std::nullopt);
  [[nodiscard]] core::Result<UnlinkResult> unlink_as(
      InodeHandle parent, std::string_view name,
      const platform::cluster::CallerIdentity& caller,
      std::optional<InodeHandle> expected = std::nullopt);
  [[nodiscard]] core::Result<UnlinkResult> rmdir(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected = std::nullopt);
  [[nodiscard]] core::Result<UnlinkResult> rmdir_as(
      InodeHandle parent, std::string_view name,
      const platform::cluster::CallerIdentity& caller,
      std::optional<InodeHandle> expected = std::nullopt);

  [[nodiscard]] core::Result<RenameResult> rename(
      InodeHandle old_parent, std::string_view old_name,
      InodeHandle new_parent, std::string_view new_name,
      RenameMode mode = RenameMode::replace,
      std::optional<InodeHandle> expected_source = std::nullopt);
  [[nodiscard]] core::Result<RenameResult> rename_as(
      InodeHandle old_parent, std::string_view old_name,
      InodeHandle new_parent, std::string_view new_name,
      const platform::cluster::CallerIdentity& caller,
      RenameMode mode = RenameMode::replace,
      std::optional<InodeHandle> expected_source = std::nullopt);

  [[nodiscard]] core::Result<DirectoryPage> readdir(
      InodeHandle directory, std::optional<DirectoryCookie> cookie,
      std::size_t limit) const;
  [[nodiscard]] core::Result<DirectoryPage> readdir_at(
      InodeHandle directory, std::uint64_t offset, std::size_t limit) const;
  [[nodiscard]] core::Result<DirectoryPlusPage> readdirplus(
      InodeHandle directory, std::optional<DirectoryCookie> cookie,
      std::size_t limit) const;
  [[nodiscard]] core::Result<DirectoryPlusPage> readdirplus_at(
      InodeHandle directory, std::uint64_t offset, std::size_t limit) const;

  [[nodiscard]] std::size_t inode_count() const noexcept;

 private:
  [[nodiscard]] core::Result<RenameResult> rename_impl(
      InodeHandle old_parent, std::string_view old_name,
      InodeHandle new_parent, std::string_view new_name, RenameMode mode,
      std::optional<InodeHandle> expected_source,
      const platform::cluster::CallerIdentity* caller);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Bridges MemoryNamespace + in-memory regular-file byte storage to
// core::FileModel with O(1) paginated directory_page().
class NamespaceFileModel final : public core::FileModel {
 public:
  explicit NamespaceFileModel(std::shared_ptr<MemoryNamespace> ns = {});
  ~NamespaceFileModel() override;

  [[nodiscard]] std::shared_ptr<MemoryNamespace> ns() const noexcept;
  [[nodiscard]] core::Result<core::Inode> lookup(
      std::uint64_t parent, std::string_view name) override;
  [[nodiscard]] core::Result<core::Inode> getattr(std::uint64_t inode) override;
  [[nodiscard]] core::Result<core::ModelOpen> open(
      std::uint64_t inode, std::uint64_t generation, int flags) override;
  [[nodiscard]] core::Result<core::ModelRead> read(
      std::uint64_t token, std::uint64_t offset, std::size_t size) override;
  [[nodiscard]] core::Result<core::ModelWrite> write(
      std::uint64_t token, std::uint64_t offset,
      std::span<const std::byte> data, bool append,
      bool synchronous) override;
  [[nodiscard]] core::Result<core::Inode> flush(std::uint64_t token,
                                                bool data_only) override;
  [[nodiscard]] core::Result<core::Inode> close(std::uint64_t token) override;
  [[nodiscard]] core::Result<core::ModelCreate> create(
      std::uint64_t parent, std::string_view name, std::uint32_t mode,
      int flags, std::uint32_t uid, std::uint32_t gid) override;
  [[nodiscard]] core::Result<core::Inode> truncate(
      std::uint64_t inode, std::uint64_t size, std::uint64_t token) override;
  [[nodiscard]] core::Result<core::Inode> rename(
      std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
      std::string_view new_name, unsigned flags) override;
  [[nodiscard]] core::Result<core::ModelRename> rename_tracking(
      std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
      std::string_view new_name, unsigned flags) override;
  [[nodiscard]] core::Result<core::Inode> unlink(
      std::uint64_t parent, std::string_view name) override;
  [[nodiscard]] core::Result<core::Inode> setattr(
      std::uint64_t inode, const core::ModelSetattr& changes,
      std::uint64_t token) override;
  [[nodiscard]] core::Result<core::Bytes> readlink(std::uint64_t inode) override;
  [[nodiscard]] core::Result<core::Inode> make_node(
      std::uint64_t parent, std::string_view name, std::uint32_t mode,
      std::uint64_t device, std::span<const std::byte> target,
      std::uint32_t uid, std::uint32_t gid) override;
  [[nodiscard]] core::Result<core::Inode> link(
      std::uint64_t inode, std::uint64_t parent,
      std::string_view name) override;
  [[nodiscard]] core::Result<core::Inode> rmdir(
      std::uint64_t parent, std::string_view name) override;
  [[nodiscard]] core::Result<core::ModelDirectory> directory(
      std::uint64_t inode) override;
  [[nodiscard]] core::Result<core::ModelDirectoryPage> directory_page(
      std::uint64_t inode, std::uint64_t offset,
      std::size_t max_entries) override;
  [[nodiscard]] core::Result<core::ModelStatfs> statfs() override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::namespace_ops
