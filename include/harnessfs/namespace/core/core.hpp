#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::namespace_core {

using Bytes = std::vector<std::byte>;
using RaftSequence = std::uint64_t;
using RaftTerm = std::uint64_t;

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(int error) {
    Result result;
    result.error_ = error;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & noexcept { return *value_; }
  [[nodiscard]] const T& value() const& noexcept { return *value_; }
  [[nodiscard]] T&& value() && noexcept { return std::move(*value_); }
  [[nodiscard]] int error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  int error_{};
};

struct ClientId {
  std::array<std::uint8_t, 16> bytes{};

  [[nodiscard]] static constexpr ClientId tagged(std::uint8_t tag) noexcept {
    ClientId result;
    result.bytes[15] = tag;
    return result;
  }

  friend constexpr bool operator==(const ClientId&, const ClientId&) = default;
  friend constexpr auto operator<=>(const ClientId&, const ClientId&) = default;
};

struct RequestId {
  ClientId client{};
  std::uint64_t sequence{};
  friend constexpr bool operator==(const RequestId&, const RequestId&) = default;
  friend constexpr auto operator<=>(const RequestId&, const RequestId&) =
      default;
};

struct InodeHandle {
  std::uint64_t inode{};
  std::uint64_t generation{};
  friend constexpr bool operator==(const InodeHandle&, const InodeHandle&) =
      default;
};

enum class InodeKind : std::uint8_t {
  regular,
  directory,
};

inline constexpr std::uint64_t kCanonicalInodeMax = (1ULL << 62U) - 1ULL;
inline constexpr std::uint64_t kOverlayExposedBit = (1ULL << 62U);
inline constexpr std::uint64_t kVirtualInodeBit = (1ULL << 63U);

[[nodiscard]] constexpr bool is_canonical_inode(std::uint64_t ino) noexcept {
  return ino >= 1ULL && ino <= kCanonicalInodeMax;
}

[[nodiscard]] constexpr bool is_overlay_exposed_inode(
    std::uint64_t ino) noexcept {
  return (ino >> 62U) == 1ULL;
}

[[nodiscard]] constexpr bool is_virtual_inode(std::uint64_t ino) noexcept {
  return (ino >> 63U) == 1ULL;
}

using Crc32cProviderFn = std::uint32_t (*)(std::span<const std::byte>) noexcept;
void register_crc32c_provider(Crc32cProviderFn fn) noexcept;

struct Inode {
  InodeHandle handle{};
  InodeKind kind{InodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t nlink{};
  std::uint64_t size{};
  std::uint64_t data_generation{1};
  std::uint64_t attribute_generation{1};
  std::uint64_t directory_generation{};
  RaftSequence changed_sequence{};
  std::array<std::uint8_t, 32> manifest_root{};
  std::array<std::uint8_t, 32> head_version_id{};
  std::array<std::uint8_t, 32> history_chain_root{};
  std::uint64_t retention_policy_id{};
  std::uint64_t retained_version_count{};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};
  std::int64_t crtime_ns{};
  std::vector<std::pair<std::string, Bytes>> xattrs{};
  Bytes access_acl{};
  Bytes default_acl{};
  friend bool operator==(const Inode&, const Inode&) = default;
};

struct VersionedInode {
  Inode inode{};
  RaftSequence version_sequence{};
  RaftSequence visible_sequence{};
  friend bool operator==(const VersionedInode&,
                         const VersionedInode&) = default;
};

struct Snapshot {
  RaftSequence sequence{};
  friend constexpr bool operator==(const Snapshot&, const Snapshot&) = default;
};

struct CreateSpec {
  InodeKind kind{InodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t size{};
  std::uint64_t data_generation{1};

  [[nodiscard]] static constexpr CreateSpec regular(
      std::uint32_t mode, std::uint32_t uid, std::uint32_t gid) noexcept {
    return {InodeKind::regular, mode, uid, gid, 0, 1};
  }

  [[nodiscard]] static constexpr CreateSpec directory(
      std::uint32_t mode, std::uint32_t uid, std::uint32_t gid) noexcept {
    return {InodeKind::directory, mode, uid, gid, 0, 1};
  }
};

struct CreateCommand {
  RequestId request{};
  InodeHandle parent{};
  std::string name;
  CreateSpec inode{};
  std::optional<RaftSequence> expected_parent_version;
};

struct UpdateCommand {
  RequestId request{};
  InodeHandle inode{};
  RaftSequence expected_version{};
  std::optional<std::uint32_t> mode;
  std::optional<std::uint32_t> uid;
  std::optional<std::uint32_t> gid;
  std::optional<std::uint64_t> size;
  std::optional<std::uint64_t> data_generation;
};

// A semantic failure is itself a durable result and therefore has a nonzero
// committed_sequence. Infrastructure, stale-leader, and conflicting-retry
// failures have sequence zero and can be safely retried by the caller.
template <class T>
struct MutationResult {
  T value{};
  int error{};
  RaftSequence committed_sequence{};
  bool replayed{};

  [[nodiscard]] explicit operator bool() const noexcept { return error == 0; }
};

class Storage {
 public:
  virtual ~Storage() = default;
  [[nodiscard]] virtual Result<Bytes> load() const = 0;
  // replace must atomically preserve either the old bytes or all new bytes.
  [[nodiscard]] virtual int replace(std::span<const std::byte> bytes) = 0;
};

class MemoryStorage final : public Storage {
 public:
  MemoryStorage();
  explicit MemoryStorage(Bytes bytes);
  ~MemoryStorage() override;

  [[nodiscard]] Result<Bytes> load() const override;
  [[nodiscard]] int replace(std::span<const std::byte> bytes) override;
  [[nodiscard]] Bytes bytes() const;
  void fail_next_replace(int error);

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

// Durable, sequence-indexed namespace metadata. Mutations are serialized in
// Raft apply order and stage a complete new state before the storage boundary,
// so an inode, its dentry, the parent version, and the exact retry result are
// published together or not at all.
class MvccNamespace final {
 public:
  [[nodiscard]] static Result<std::shared_ptr<MvccNamespace>> open(
      std::shared_ptr<Storage> storage, RaftTerm initial_term = 1);
  ~MvccNamespace();

  MvccNamespace(const MvccNamespace&) = delete;
  MvccNamespace& operator=(const MvccNamespace&) = delete;

  [[nodiscard]] InodeHandle root() const noexcept;
  [[nodiscard]] RaftTerm leader_term() const noexcept;
  [[nodiscard]] RaftSequence latest_sequence() const noexcept;
  [[nodiscard]] Snapshot snapshot() const noexcept;

  // A higher term is persisted before it is exposed. Equal terms are an
  // idempotent no-op; a lower or zero term is rejected with EINVAL.
  [[nodiscard]] int elect(RaftTerm term);

  [[nodiscard]] MutationResult<VersionedInode> create(
      RaftTerm term, const CreateCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> update(
      RaftTerm term, const UpdateCommand& command);

  // Raft state-machine integrations use these entry points so MVCC versions
  // carry the actual committed log sequence. Gaps are valid when intervening
  // entries belong to another metadata operation; regression is rejected.
  [[nodiscard]] MutationResult<VersionedInode> apply_create(
      RaftTerm term, RaftSequence committed_sequence,
      const CreateCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> apply_update(
      RaftTerm term, RaftSequence committed_sequence,
      const UpdateCommand& command);

  [[nodiscard]] Result<VersionedInode> lookup(
      InodeHandle parent, std::string_view name) const;
  [[nodiscard]] Result<VersionedInode> lookup(
      InodeHandle parent, std::string_view name, Snapshot snapshot) const;
  [[nodiscard]] Result<VersionedInode> getattr(InodeHandle inode) const;
  [[nodiscard]] Result<VersionedInode> getattr(InodeHandle inode,
                                               Snapshot snapshot) const;
  [[nodiscard]] Result<VersionedInode> getattr(std::uint64_t inode) const;

 private:
  struct Impl;
  explicit MvccNamespace(std::unique_ptr<Impl> impl);
  [[nodiscard]] MutationResult<VersionedInode> create_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const CreateCommand& command);
  [[nodiscard]] MutationResult<VersionedInode> update_at(
      RaftTerm term, std::optional<RaftSequence> committed_sequence,
      const UpdateCommand& command);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_core
