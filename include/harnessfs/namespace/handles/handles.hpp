#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <harnessfs/namespace/core/core.hpp>

namespace harnessfs::namespace_handles {

struct ClusterId {
  std::array<std::uint8_t, 16> bytes{};

  [[nodiscard]] static constexpr ClusterId tagged(std::uint8_t tag) noexcept {
    ClusterId result;
    result.bytes[15] = tag;
    return result;
  }

  friend constexpr bool operator==(const ClusterId&, const ClusterId&) =
      default;
  friend constexpr auto operator<=>(const ClusterId&, const ClusterId&) =
      default;
};

// A wire identity is never just an inode number.  A restored cluster receives
// a new ClusterId, and every inode incarnation carries its own generation.
struct FileHandle {
  ClusterId cluster{};
  std::uint64_t inode{};
  std::uint64_t generation{};

  friend constexpr bool operator==(const FileHandle&, const FileHandle&) =
      default;
  friend constexpr auto operator<=>(const FileHandle&, const FileHandle&) =
      default;
};

using EncodedHandle = std::array<std::byte, 32>;

enum class HandleKind : std::uint8_t {
  regular,
  directory,
  symlink,
};

struct ResolvedHandle {
  FileHandle handle{};
  HandleKind kind{HandleKind::regular};
  friend constexpr bool operator==(const ResolvedHandle&,
                                   const ResolvedHandle&) = default;
};

[[nodiscard]] bool valid_cluster_id(ClusterId cluster) noexcept;
[[nodiscard]] bool structurally_valid(FileHandle handle) noexcept;
[[nodiscard]] EncodedHandle encode(FileHandle handle) noexcept;
[[nodiscard]] namespace_core::Result<FileHandle> decode(
    const EncodedHandle& bytes);

// Tracks the authoritative incarnation for each inode.  Publishing the same
// incarnation is idempotent; publishing an older incarnation or resolving any
// retired, superseded, or old-cluster handle returns ESTALE.
class HandleTable final {
 public:
  [[nodiscard]] static namespace_core::Result<std::shared_ptr<HandleTable>>
  create(ClusterId cluster);
  ~HandleTable();

  HandleTable(const HandleTable&) = delete;
  HandleTable& operator=(const HandleTable&) = delete;

  [[nodiscard]] ClusterId cluster() const noexcept;
  [[nodiscard]] namespace_core::Result<FileHandle> publish(
      std::uint64_t inode, std::uint64_t generation, HandleKind kind);
  [[nodiscard]] namespace_core::Result<ResolvedHandle> resolve(
      FileHandle handle) const;
  [[nodiscard]] int retire(FileHandle handle);

  // Disaster recovery changes the cluster identity and atomically fences all
  // handles minted under the prior identity.
  [[nodiscard]] int rotate_cluster(ClusterId replacement);
  [[nodiscard]] std::size_t live_count() const noexcept;

 private:
  struct Impl;
  explicit HandleTable(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_handles
