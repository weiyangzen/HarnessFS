#pragma once

#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace harnessfs::namespace_topology {

using namespace_core::CreateCommand;
using namespace_core::InodeHandle;
using namespace_core::MutationResult;
using namespace_core::RaftSequence;
using namespace_core::RaftTerm;
using namespace_core::RequestId;
using namespace_core::Result;
using namespace_core::Snapshot;
using namespace_core::Storage;
using namespace_core::VersionedInode;

// Values intentionally match Linux renameat2. Keeping the wire-facing flags
// explicit also makes unsupported bits fail without depending on host headers.
inline constexpr std::uint32_t kRenameNoReplace = 1U;
inline constexpr std::uint32_t kRenameExchange = 2U;

struct LinkCommand {
  RequestId request{};
  InodeHandle inode{};
  InodeHandle parent{};
  std::string name;
};

struct UnlinkCommand {
  RequestId request{};
  InodeHandle parent{};
  std::string name;
  std::optional<InodeHandle> expected;
};

struct RenameCommand {
  RequestId request{};
  InodeHandle old_parent{};
  std::string old_name;
  InodeHandle new_parent{};
  std::string new_name;
  std::uint32_t flags{};
  std::optional<InodeHandle> expected_source;
};

struct OpenCommand {
  RequestId request{};
  InodeHandle inode{};
};

struct OpenPin {
  std::uint64_t id{};
  InodeHandle inode{};
  friend constexpr bool operator==(const OpenPin&, const OpenPin&) = default;
};

struct CloseCommand {
  RequestId request{};
  OpenPin pin{};
};

struct Removal {
  InodeHandle inode{};
  bool reclaimed{};
  friend constexpr bool operator==(const Removal&, const Removal&) = default;
};

struct RenameResult {
  InodeHandle inode{};
  std::optional<InodeHandle> replaced;
  bool replaced_reclaimed{};
  friend constexpr bool operator==(const RenameResult&,
                                   const RenameResult&) = default;
};

// A durable topology state machine. The supplied Storage belongs exclusively
// to this instance. Every operation stages inode and dentry versions, the
// request result, and open-pin state, then crosses one atomic replace boundary.
class Topology final {
 public:
  [[nodiscard]] static Result<std::shared_ptr<Topology>> open(
      std::shared_ptr<Storage> storage, RaftTerm initial_term = 1);
  [[nodiscard]] static Result<std::shared_ptr<Topology>> open(
      std::shared_ptr<namespace_core::KvEngine9Cf> kv,
      RaftTerm initial_term = 1);
  [[nodiscard]] static Result<std::shared_ptr<Topology>> open_state_machine(
      std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
      RaftTerm initial_term = 1);
  ~Topology();

  [[nodiscard]] std::shared_ptr<namespace_core::UnifiedMetadataStateMachine>
  state_machine() const noexcept;

  Topology(const Topology&) = delete;
  Topology& operator=(const Topology&) = delete;

  [[nodiscard]] InodeHandle root() const noexcept;
  [[nodiscard]] RaftTerm leader_term() const noexcept;
  [[nodiscard]] RaftSequence latest_sequence() const noexcept;
  [[nodiscard]] Snapshot snapshot() const noexcept;
  [[nodiscard]] int elect(RaftTerm term);

  // Create is included so a topology store can be initialized without an
  // out-of-band namespace editor. Its semantics match namespace_core create.
  [[nodiscard]] MutationResult<VersionedInode> create(
      RaftTerm term, const CreateCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> apply_create(
      RaftTerm term, RaftSequence committed_sequence,
      const CreateCommand& command);

  [[nodiscard]] MutationResult<VersionedInode> link(
      RaftTerm term, const LinkCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> apply_link(
      RaftTerm term, RaftSequence committed_sequence,
      const LinkCommand& command);

  [[nodiscard]] MutationResult<Removal> unlink(
      RaftTerm term, const UnlinkCommand& command);
  [[nodiscard]] MutationResult<Removal> apply_unlink(
      RaftTerm term, RaftSequence committed_sequence,
      const UnlinkCommand& command);

  [[nodiscard]] MutationResult<RenameResult> renameat2(
      RaftTerm term, const RenameCommand& command);
  [[nodiscard]] MutationResult<RenameResult> apply_renameat2(
      RaftTerm term, RaftSequence committed_sequence,
      const RenameCommand& command);

  // POSIX rename uses the same atomic command with flags == 0.
  [[nodiscard]] MutationResult<RenameResult> rename(
      RaftTerm term, const RenameCommand& command);
  [[nodiscard]] MutationResult<RenameResult> apply_rename(
      RaftTerm term, RaftSequence committed_sequence,
      const RenameCommand& command);

  [[nodiscard]] MutationResult<OpenPin> open_inode(
      RaftTerm term, const OpenCommand& command);
  [[nodiscard]] MutationResult<OpenPin> apply_open_inode(
      RaftTerm term, RaftSequence committed_sequence,
      const OpenCommand& command);

  [[nodiscard]] MutationResult<Removal> close_inode(
      RaftTerm term, const CloseCommand& command);
  [[nodiscard]] MutationResult<Removal> apply_close_inode(
      RaftTerm term, RaftSequence committed_sequence,
      const CloseCommand& command);

  [[nodiscard]] Result<VersionedInode> lookup(
      InodeHandle parent, std::string_view name) const;
  [[nodiscard]] Result<VersionedInode> lookup(
      InodeHandle parent, std::string_view name, Snapshot snapshot) const;
  [[nodiscard]] Result<VersionedInode> getattr(InodeHandle inode) const;
  [[nodiscard]] Result<VersionedInode> getattr(
      InodeHandle inode, Snapshot snapshot) const;
  [[nodiscard]] Result<std::uint64_t> open_pin_count(
      InodeHandle inode) const;

  // Performs a full live-state consistency audit. EIO means stored topology,
  // link counts, parent relationships, or pin ownership are inconsistent.
  [[nodiscard]] int validate() const;

 private:
  struct Impl;
  explicit Topology(std::unique_ptr<Impl> impl);

  [[nodiscard]] MutationResult<VersionedInode> create_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const CreateCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> link_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const LinkCommand& command);
  [[nodiscard]] MutationResult<Removal> unlink_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const UnlinkCommand& command);
  [[nodiscard]] MutationResult<RenameResult> rename_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const RenameCommand& command);
  [[nodiscard]] MutationResult<OpenPin> open_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const OpenCommand& command);
  [[nodiscard]] MutationResult<Removal> close_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const CloseCommand& command);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_topology
