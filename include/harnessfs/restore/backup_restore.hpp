#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::restore::backup_restore {

using Byte = platform::crypto::Byte;
using Bytes = format::Bytes;
using Digest256 = platform::crypto::Digest256;
using Uuid = format::Uuid;
using Signature512 = format::Signature512;
using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;

inline constexpr std::uint32_t kMinimumCommunityTopology = 2;
inline constexpr std::uint32_t kMaximumCommunityTopology = 4;
inline constexpr std::uint64_t kMetadataRpoTargetSeconds = 24U * 60U * 60U;

enum class Errc : std::uint8_t {
  none = 0, invalid_argument, unsupported_topology, repository_io, corrupt_repository,
  untrusted_signer, no_valid_chain, ambiguous_chain, target_not_empty, source_mismatch,
  stale_credential, not_serving, conflict, key_reuse, epoch_exhausted, incomplete,
  interrupted, rpo_exceeded,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::unsupported_topology: return "unsupported_topology";
    case Errc::repository_io: return "repository_io";
    case Errc::corrupt_repository: return "corrupt_repository";
    case Errc::untrusted_signer: return "untrusted_signer";
    case Errc::no_valid_chain: return "no_valid_chain";
    case Errc::ambiguous_chain: return "ambiguous_chain";
    case Errc::target_not_empty: return "target_not_empty";
    case Errc::source_mismatch: return "source_mismatch";
    case Errc::stale_credential: return "stale_credential";
    case Errc::not_serving: return "not_serving";
    case Errc::conflict: return "conflict";
    case Errc::key_reuse: return "key_reuse";
    case Errc::epoch_exhausted: return "epoch_exhausted";
    case Errc::incomplete: return "incomplete";
    case Errc::interrupted: return "interrupted";
    case Errc::rpo_exceeded: return "rpo_exceeded";
  }
  return "unknown";
}

struct Error { Errc code{Errc::none}; std::size_t index{}; std::string detail; };

template <class T>
class Result {
 public:
  static Result success(T value) { Result r; r.value_.emplace(std::move(value)); return r; }
  static Result failure(Errc code, std::size_t index = 0, std::string detail = {}) {
    Result r; r.error_ = {code, index, std::move(detail)}; return r;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }
 private:
  std::optional<T> value_;
  Error error_{};
};

[[nodiscard]] Digest256 digest_bytes(std::span<const Byte> bytes) noexcept;
[[nodiscard]] std::string to_hex(std::span<const Byte> bytes);
[[nodiscard]] Result<Digest256> parse_digest_hex(std::string_view text);
[[nodiscard]] Result<Uuid> parse_uuid_hex(std::string_view text);

enum class ObjectKind : std::uint8_t {
  metadata_checkpoint = 1, raft_tail = 2, namespace_metadata = 3,
  manifest_block = 4, content = 5, version_catalog = 6,
};

enum class HistoryMode : std::uint8_t { all = 0, pinned = 1, head = 2 };
enum class ChainManifestKind : std::uint8_t { full = 1, incremental = 2 };

struct LogicalObjectId {
  ObjectKind kind{ObjectKind::content}; Digest256 object_id{};
  std::uint64_t generation{}; std::uint64_t extent_index{};
  friend constexpr auto operator<=>(const LogicalObjectId&, const LogicalObjectId&) = default;
};
struct Entry {
  LogicalObjectId logical_id; Digest256 content_digest{}; std::uint64_t byte_length{};
  friend constexpr auto operator<=>(const Entry&, const Entry&) = default;
};
struct RecoveryBoundary {
  std::uint64_t namespace_sequence{}, checkpoint_index{}, checkpoint_term{};
  std::uint64_t membership_epoch{}, raft_tail_first{}, raft_tail_last{};
  friend constexpr bool operator==(const RecoveryBoundary&, const RecoveryBoundary&) = default;
};
struct BoundState {
  Uuid cluster_uuid{}; RecoveryBoundary boundary;
  std::vector<std::string> format_features; Bytes policy_catalog; Bytes identities;
  friend bool operator==(const BoundState&, const BoundState&) = default;
};
struct SignatureEnvelope {
  std::string signer_id; Bytes bytes;
  friend bool operator==(const SignatureEnvelope&, const SignatureEnvelope&) = default;
};
struct InventoryRecord {
  std::uint16_t version{1}; BoundState state; std::optional<Digest256> parent_root; std::vector<Entry> entries;
  friend bool operator==(const InventoryRecord&, const InventoryRecord&) = default;
};
struct BackupRootRecord {
  std::uint16_t version{1}; BoundState state; std::optional<Digest256> parent_root;
  Digest256 inventory_digest{}; SignatureEnvelope signature;
  friend bool operator==(const BackupRootRecord&, const BackupRootRecord&) = default;
};
struct ChainManifestRecord {
  std::uint16_t version{1}; ChainManifestKind kind{ChainManifestKind::full}; std::uint64_t ordinal{};
  std::optional<Digest256> parent_manifest; Digest256 selected_root{}; Digest256 inventory_digest{};
  Uuid cluster_uuid{}; std::uint64_t namespace_sequence{};
  std::vector<Entry> upserts; std::vector<LogicalObjectId> removals; SignatureEnvelope signature;
  friend bool operator==(const ChainManifestRecord&, const ChainManifestRecord&) = default;
};
struct MetadataCheckpointV2 {
  Uuid cluster_uuid{}; std::uint64_t checkpoint_index{}, checkpoint_term{}, namespace_sequence{}, membership_epoch{};
  Digest256 namespace_object_id{}; std::optional<Digest256> version_catalog_id; Digest256 state_root_blake3{};
  friend bool operator==(const MetadataCheckpointV2&, const MetadataCheckpointV2&) = default;
};
struct RaftTailLogEntryV2 {
  std::uint64_t index{}, term{}; format::RaftCommandV2 command;
  friend bool operator==(const RaftTailLogEntryV2&, const RaftTailLogEntryV2&) = default;
};
struct RaftTailV2 {
  Uuid cluster_uuid{}; std::uint64_t first_index{}, last_index{}, base_term{};
  std::vector<RaftTailLogEntryV2> entries;
  friend bool operator==(const RaftTailV2&, const RaftTailV2&) = default;
};
struct NamespaceInodeV2 {
  std::uint64_t ino{}, inode_gen{}, data_gen{}, size_bytes{}; std::uint32_t mode{}, uid{}, gid{};
  std::optional<Digest256> head_version_id, manifest_root; std::string canonical_path;
  friend bool operator==(const NamespaceInodeV2&, const NamespaceInodeV2&) = default;
};
struct NamespaceMetadataV2 {
  Uuid cluster_uuid{}; std::uint64_t namespace_sequence{}; std::vector<NamespaceInodeV2> inodes;
  friend bool operator==(const NamespaceMetadataV2&, const NamespaceMetadataV2&) = default;
};
struct SignedBackupReceiptV2 {
  Uuid cluster_uuid{}; Digest256 root_digest{}, inventory_digest{}; std::optional<Digest256> manifest_digest;
  std::uint64_t namespace_sequence{}; HistoryMode history_mode{HistoryMode::all};
  std::uint64_t logical_objects{}, bytes_verified{}, completed_unix_seconds{}, signer_key_epoch{1};
  std::string signer_id; Signature512 ed25519_sig{};
  friend bool operator==(const SignedBackupReceiptV2&, const SignedBackupReceiptV2&) = default;
};

[[nodiscard]] Result<Bytes> encode_inventory_record(const InventoryRecord&);
[[nodiscard]] Result<InventoryRecord> decode_inventory_record(std::span<const Byte>);
[[nodiscard]] Result<Bytes> root_signing_bytes(const BackupRootRecord&);
[[nodiscard]] Result<Bytes> encode_root_record(const BackupRootRecord&);
[[nodiscard]] Result<BackupRootRecord> decode_root_record(std::span<const Byte>);
[[nodiscard]] Result<Bytes> chain_manifest_signing_bytes(const ChainManifestRecord&);
[[nodiscard]] Result<Bytes> encode_chain_manifest(const ChainManifestRecord&);
[[nodiscard]] Result<ChainManifestRecord> decode_chain_manifest(std::span<const Byte>);

[[nodiscard]] Result<Bytes> encode_metadata_checkpoint_v2(const MetadataCheckpointV2&);
[[nodiscard]] Result<MetadataCheckpointV2> decode_metadata_checkpoint_v2(std::span<const Byte>);
[[nodiscard]] Result<Bytes> encode_raft_tail_v2(const RaftTailV2&);
[[nodiscard]] Result<RaftTailV2> decode_raft_tail_v2(std::span<const Byte>);
[[nodiscard]] Result<Bytes> encode_namespace_metadata_v2(const NamespaceMetadataV2&);
[[nodiscard]] Result<NamespaceMetadataV2> decode_namespace_metadata_v2(std::span<const Byte>);
[[nodiscard]] Result<Bytes> backup_receipt_signing_bytes(const SignedBackupReceiptV2&);
[[nodiscard]] Result<Bytes> encode_backup_receipt_v2(const SignedBackupReceiptV2&);
[[nodiscard]] Result<SignedBackupReceiptV2> decode_backup_receipt_v2(std::span<const Byte>);

class TrustVerifier {
 public:
  virtual ~TrustVerifier() = default;
  [[nodiscard]] virtual bool verify(
      std::string_view signer_id, std::span<const Byte> canonical,
      std::span<const Byte> signature) const noexcept = 0;
};

class Ed25519BackupSigner final {
 public:
  [[nodiscard]] static Result<Ed25519BackupSigner> from_seed(
      std::string signer_id, std::span<const Byte, 32> seed,
      std::uint64_t key_epoch = 1);
  [[nodiscard]] std::string_view signer_id() const noexcept { return signer_id_; }
  [[nodiscard]] std::uint64_t key_epoch() const noexcept { return key_epoch_; }
  [[nodiscard]] const Ed25519PublicKey& public_key() const noexcept { return pub_; }
  [[nodiscard]] Result<Signature512> sign_ed25519(std::span<const Byte> msg) const noexcept;
  [[nodiscard]] Result<SignedBackupReceiptV2> sign_receipt(SignedBackupReceiptV2) const;

 private:
  std::string signer_id_;
  std::uint64_t key_epoch_{1};
  Ed25519PublicKey pub_{};
  platform::crypto::FixedSecret<32> seed_{};
};

class Ed25519TrustAnchor final : public TrustVerifier {
 public:
  Ed25519TrustAnchor() = default;
  Ed25519TrustAnchor(std::string signer_id, const Ed25519PublicKey& public_key);
  void add_trusted_key(std::string signer_id, const Ed25519PublicKey& public_key);
  [[nodiscard]] bool verify(
      std::string_view signer_id, std::span<const Byte> canonical,
      std::span<const Byte> signature) const noexcept override;

 private:
  std::map<std::string, Ed25519PublicKey, std::less<>> keys_;
};

struct RepositoryHeadStatus {
  std::optional<Digest256> head;
  std::size_t object_count{};
  std::size_t manifest_count{};
};

class RepositoryReader {
 public:
  virtual ~RepositoryReader() = default;
  [[nodiscard]] virtual Result<RepositoryHeadStatus> status() const = 0;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get_object(const Digest256&) const = 0;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get_manifest(const Digest256&) const = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list_objects() const = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list_manifests() const = 0;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get_receipt(const Digest256&) const {
    return Result<std::optional<Bytes>>::success(std::nullopt);
  }
};

class DirectoryBackupRepository final : public RepositoryReader {
 public:
  [[nodiscard]] static Result<std::unique_ptr<DirectoryBackupRepository>> open(
      std::filesystem::path root, bool create_if_missing = false);
  ~DirectoryBackupRepository() override;

  [[nodiscard]] const std::filesystem::path& root() const noexcept;
  [[nodiscard]] Result<RepositoryHeadStatus> status() const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_object(const Digest256&) const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_manifest(const Digest256&) const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_objects() const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_manifests() const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_receipt(const Digest256&) const override;

  [[nodiscard]] Result<bool> put_object(const Digest256&, std::span<const Byte>);
  [[nodiscard]] Result<bool> put_receipt(const Digest256& root_digest, std::span<const Byte>);
  [[nodiscard]] Result<bool> commit_manifest(const Digest256&, std::span<const Byte>);

 private:
  struct Impl;
  explicit DirectoryBackupRepository(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

struct RecoveryTiming {
  std::uint64_t selected_backup_completed_unix_seconds{};
  std::uint64_t disaster_declared_unix_seconds{};
  std::uint64_t restore_started_unix_seconds{};
  std::uint64_t serving_unix_seconds{};
  std::uint64_t maximum_measured_schedule_gap_seconds{};
  friend constexpr bool operator==(const RecoveryTiming&, const RecoveryTiming&) = default;
};

struct RecoveryObjectives {
  std::uint64_t metadata_rpo_seconds{};
  std::uint64_t restore_rto_seconds{};
  std::uint64_t maximum_schedule_gap_seconds{};
  std::uint64_t metadata_rpo_target_seconds{kMetadataRpoTargetSeconds};
  bool rpo_target_met{};
  friend constexpr bool operator==(const RecoveryObjectives&, const RecoveryObjectives&) = default;
};

[[nodiscard]] Result<RecoveryObjectives> evaluate_objectives(const RecoveryTiming&);

struct Selection {
  Digest256 manifest_digest{};
  Digest256 selected_root{};
  BoundState state;
  std::vector<Entry> entries;
  std::optional<SignedBackupReceiptV2> receipt;
  std::size_t chain_length{};
  std::size_t invalid_candidates{};
  std::uint64_t bytes_verified{};
};

[[nodiscard]] Result<Selection> select_newest_valid(
    const RepositoryReader& repository, const TrustVerifier& trust,
    const Uuid& expected_source_cluster, bool require_signed_receipt = false);

enum class Phase : std::uint8_t { empty = 0, restoring, read_only, serving, fenced };
enum class MutationKind : std::uint8_t { namespace_update = 1, content_write, repair, deletion, publication };

struct Credential {
  Uuid cluster_uuid{}; std::uint64_t configuration_epoch{};
  Digest256 credential_key_id{}; Ed25519PublicKey ca_public_key{};
  friend bool operator==(const Credential&, const Credential&) = default;
};

struct MutationRequest {
  Credential credential; Digest256 operation_id{}; MutationKind kind{MutationKind::namespace_update};
};
struct MutationReceipt { bool changed{}; std::uint64_t committed_mutations{}; };

struct ClusterStatus {
  Phase phase{Phase::empty}; std::uint32_t topology_nodes{};
  Uuid cluster_uuid{}; Uuid restored_source_cluster{}; std::uint64_t configuration_epoch{};
  Digest256 credential_key_id{}; Digest256 fencing_key_id{};
  Ed25519PublicKey ca_public_key{}; Ed25519PublicKey issuer_public_key{};
  Digest256 selected_manifest{}; Digest256 selected_root{}; Digest256 restoration_id{};
  std::uint64_t namespace_sequence{}; std::size_t imported_objects{};
  std::size_t expected_objects{}; std::uint64_t committed_mutations{};
};

class ReplacementCluster final {
 public:
  [[nodiscard]] static Result<ReplacementCluster> open_target(
      std::vector<std::filesystem::path> node_directories,
      const platform::ports::ErasureCodecPort* codec = nullptr);
  ~ReplacementCluster();
  ReplacementCluster(ReplacementCluster&&) noexcept;
  ReplacementCluster& operator=(ReplacementCluster&&) noexcept;

  [[nodiscard]] ClusterStatus status() const;
  [[nodiscard]] const std::vector<std::filesystem::path>& node_directories() const noexcept;
  [[nodiscard]] Result<Credential> current_credential() const;
  [[nodiscard]] Result<MutationReceipt> authorize_and_apply(const MutationRequest&);
  [[nodiscard]] Result<bool> verify_peer_authority(
      const Uuid& peer_cluster_uuid, std::uint64_t peer_epoch,
      const Ed25519PublicKey& peer_ca_public_key) const;
  [[nodiscard]] Result<platform::cluster::EncodedHandle> mint_handle(
      std::uint64_t ino, std::uint64_t generation) const;
  [[nodiscard]] Result<platform::cluster::FileHandleClaims> verify_handle(
      const platform::cluster::EncodedHandle& handle) const;

  [[nodiscard]] const std::optional<BoundState>& restored_state() const noexcept;
  [[nodiscard]] const std::vector<Entry>& restored_entries() const noexcept;
  [[nodiscard]] Result<Bytes> read_restored_extent(
      const Digest256& object_id, std::uint64_t generation,
      std::uint64_t extent_index, std::optional<std::size_t> omit_node = std::nullopt) const;
  [[nodiscard]] Result<format::ManifestBlockV2> read_restored_manifest(
      const Digest256& object_id) const;
  [[nodiscard]] Result<std::vector<format::VersionRecordV2>> read_restored_versions() const;

 private:
  friend class OffClusterRestoreEngine;
  struct Impl;
  explicit ReplacementCluster(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

struct BootstrapRequest {
  Uuid expected_source_cluster{};
  std::uint64_t prior_epoch_floor{};
  Digest256 operation_id{};
  Digest256 rotation_entropy{};
  RecoveryTiming timing;
  bool acknowledge_rpo_breach{false};
  bool require_signed_receipt{false};
  std::optional<std::size_t> interrupt_after_imported_objects;
};

struct BootstrapReport {
  bool changed{};
  bool rpo_breach_acknowledged{};
  Selection selection;
  RecoveryObjectives objectives;
  Credential replacement_credential;
  Digest256 replacement_fencing_key_id{};
  Digest256 restoration_id{};
  std::size_t objects_imported{};
  std::uint32_t topology_nodes{};
};

class OffClusterRestoreEngine final {
 public:
  [[nodiscard]] Result<BootstrapReport> bootstrap(
      const RepositoryReader& repository, const TrustVerifier& trust,
      const BootstrapRequest& request, ReplacementCluster& replacement) const;
};

}  // namespace harnessfs::restore::backup_restore
