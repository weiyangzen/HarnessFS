#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/handles/handles.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>

namespace harnessfs::namespace_directory {

using NamespaceSequence = namespace_core::RaftSequence;
using RequestId = namespace_core::RequestId;
using FileHandle = namespace_handles::FileHandle;

enum class EntryKind : std::uint8_t {
  regular,
  directory,
  symlink,
};

struct DirectoryEntry {
  std::string name;
  FileHandle handle{};
  EntryKind kind{EntryKind::regular};
  friend bool operator==(const DirectoryEntry&, const DirectoryEntry&) =
      default;
};

// Cookies are stateless continuations.  They bind the complete directory
// incarnation, key_epoch, one frozen MVCC sequence, its content generation,
// and a byte-sorted position.  The 32-byte HKDF-derived HMAC-SHA-256
// authenticator ("HFS-DC-v2") makes altered or retired-epoch cookies fail with
// ESTALE.
struct DirectoryCookie {
  FileHandle directory{};
  NamespaceSequence snapshot_sequence{};
  std::uint64_t directory_generation{};
  std::uint64_t position{};
  std::uint64_t key_epoch{1};
  std::array<std::uint8_t, 32> authenticator{};
  friend constexpr bool operator==(const DirectoryCookie&,
                                   const DirectoryCookie&) = default;
};

struct DirectoryPage {
  FileHandle directory{};
  NamespaceSequence snapshot_sequence{};
  std::uint64_t directory_generation{};
  std::vector<DirectoryEntry> entries;
  std::optional<DirectoryCookie> next_cookie;
  friend bool operator==(const DirectoryPage&, const DirectoryPage&) = default;
};

struct InstallCommand {
  RequestId request{};
  FileHandle directory{};
};

struct RetireCommand {
  RequestId request{};
  FileHandle directory{};
};

struct PutCommand {
  RequestId request{};
  FileHandle directory{};
  DirectoryEntry entry;
  bool replace{};
};

struct EraseCommand {
  RequestId request{};
  FileHandle directory{};
  std::string name;
  std::optional<FileHandle> expected;
};

struct MutationResult {
  int error{};
  NamespaceSequence committed_sequence{};
  bool replayed{};
  [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct DirectoryReceipt {
  FileHandle directory{};
  NamespaceSequence namespace_sequence{};
  std::uint64_t directory_generation{};
  std::uint64_t key_epoch{1};
  std::array<std::uint8_t, 32> authenticator{};
  friend constexpr bool operator==(const DirectoryReceipt&,
                                   const DirectoryReceipt&) = default;
};

struct FsyncCommand {
  RequestId request{};
  FileHandle directory{};
  NamespaceSequence through_sequence{};
};

struct FsyncResult {
  DirectoryReceipt receipt{};
  int error{};
  bool replayed{};
  [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

struct DirectorySnapshot {
  FileHandle directory{};
  NamespaceSequence namespace_sequence{};
  std::uint64_t directory_generation{};
  std::vector<DirectoryEntry> entries;
  friend bool operator==(const DirectorySnapshot&,
                         const DirectorySnapshot&) = default;
};

// A durable projection of committed directory versions.  apply_* is called in
// Raft apply order and atomically persists both the version and its dedup result.
// readdir pages an immutable sequence.  fsync persists a receipt for exactly
// the caller-supplied committed sequence; recover verifies and opens that exact
// view even when later committed versions also survived the crash.
class DirectoryIndex final {
 public:
  [[nodiscard]] static namespace_core::Result<std::shared_ptr<DirectoryIndex>>
  open(FileHandle root, std::shared_ptr<namespace_core::Storage> storage,
       std::shared_ptr<platform::cluster::HandleKeyRing> keyring = nullptr);
  ~DirectoryIndex();

  DirectoryIndex(const DirectoryIndex&) = delete;
  DirectoryIndex& operator=(const DirectoryIndex&) = delete;

  [[nodiscard]] FileHandle root() const noexcept;
  [[nodiscard]] NamespaceSequence latest_sequence() const noexcept;
  [[nodiscard]] std::optional<std::uint64_t> current_key_epoch() const noexcept;
  [[nodiscard]] std::optional<std::uint64_t> previous_key_epoch()
      const noexcept;

  [[nodiscard]] int rotate_handle_key(
      std::uint64_t new_key_epoch,
      std::optional<std::span<const std::byte>> new_master_key = std::nullopt);
  [[nodiscard]] int retire_previous_handle_key();

  [[nodiscard]] MutationResult apply_install(
      NamespaceSequence committed_sequence, const InstallCommand& command);
  [[nodiscard]] MutationResult apply_retire(
      NamespaceSequence committed_sequence, const RetireCommand& command);
  [[nodiscard]] MutationResult apply_put(
      NamespaceSequence committed_sequence, const PutCommand& command);
  [[nodiscard]] MutationResult apply_erase(
      NamespaceSequence committed_sequence, const EraseCommand& command);

  [[nodiscard]] namespace_core::Result<DirectoryPage> readdir(
      FileHandle directory, std::optional<DirectoryCookie> cookie,
      std::size_t limit) const;

  // Paginates canonical cf_dentries or OverlayDirInode entries from
  // UnifiedMetadataStateMachine in unsigned-byte order with zero KV writes,
  // authenticating continuation cookies with HandleKeyRing ("HFS-DC-v2").
  [[nodiscard]] static namespace_core::Result<DirectoryPage>
  readdir_overlay_or_canonical(
      const namespace_core::UnifiedMetadataStateMachine& sm,
      FileHandle directory, const platform::cluster::HandleKeyRing& keyring,
      std::optional<DirectoryCookie> cookie, std::size_t limit);

  [[nodiscard]] FsyncResult fsync(const FsyncCommand& command);
  [[nodiscard]] namespace_core::Result<DirectorySnapshot> recover(
      const DirectoryReceipt& receipt) const;
  [[nodiscard]] namespace_core::Result<NamespaceSequence> durable_sequence(
      FileHandle directory) const;

  // Retention can explicitly invalidate old cookies without weakening fsync
  // receipts, whose exact versions remain recoverable.
  [[nodiscard]] int expire_cookies_before(NamespaceSequence sequence);

 private:
  struct Impl;
  explicit DirectoryIndex(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_directory
