#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/client/core/core.hpp>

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

// Deterministic C++20 namespace state used by the FUSE client boundary.  It
// follows model/namespace: byte names, monotonic inode identities, atomic
// dentry mutations, directory-generation cookies, and POSIX link counts.
// All methods are safe to call concurrently.
class MemoryNamespace final {
 public:
  MemoryNamespace();
  ~MemoryNamespace();
  MemoryNamespace(MemoryNamespace&&) noexcept;
  MemoryNamespace& operator=(MemoryNamespace&&) noexcept;
  MemoryNamespace(const MemoryNamespace&) = delete;
  MemoryNamespace& operator=(const MemoryNamespace&) = delete;

  [[nodiscard]] InodeHandle root() const noexcept;
  [[nodiscard]] core::Result<NodeAttributes> getattr(InodeHandle inode) const;
  [[nodiscard]] core::Result<DentryView> lookup(InodeHandle parent,
                                                std::string_view name) const;

  [[nodiscard]] core::Result<NodeAttributes> create(InodeHandle parent,
                                                    std::string_view name,
                                                    const CreateSpec& spec);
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

  // unlink mirrors the reference-model operation and can remove an empty
  // directory.  rmdir is the POSIX-typed convenience operation and rejects a
  // non-directory.  expected provides compare-and-swap protection for a
  // dentry observed by lookup.
  [[nodiscard]] core::Result<UnlinkResult> unlink(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected = std::nullopt);
  [[nodiscard]] core::Result<UnlinkResult> rmdir(
      InodeHandle parent, std::string_view name,
      std::optional<InodeHandle> expected = std::nullopt);

  [[nodiscard]] core::Result<RenameResult> rename(
      InodeHandle old_parent, std::string_view old_name,
      InodeHandle new_parent, std::string_view new_name,
      RenameMode mode = RenameMode::replace,
      std::optional<InodeHandle> expected_source = std::nullopt);

  [[nodiscard]] core::Result<DirectoryPage> readdir(
      InodeHandle directory, std::optional<DirectoryCookie> cookie,
      std::size_t limit) const;

  [[nodiscard]] std::size_t inode_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::namespace_ops
