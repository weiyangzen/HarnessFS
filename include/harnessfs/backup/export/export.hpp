#pragma once

#include <harnessfs/backup/inventory/inventory.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::exporter {

using inventory::Byte;
using inventory::Bytes;
using inventory::Digest256;
using inventory::LogicalObjectId;
using inventory::Uuid;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  source_unavailable,
  empty_backup,
  invalid_boundary,
  duplicate_object,
  wrong_cluster,
  boundary_mismatch,
  invalid_record,
  insufficient_verified_sources,
  reconstruction_failed,
  content_mismatch,
  sink_io,
  missing_object,
  corrupt_object,
  extra_object,
  immutable_conflict,
  progress_io,
  progress_conflict,
  malformed_inventory,
  invalid_signature,
  parent_mismatch,
  chain_cycle,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::source_unavailable: return "source_unavailable";
    case Errc::empty_backup: return "empty_backup";
    case Errc::invalid_boundary: return "invalid_boundary";
    case Errc::duplicate_object: return "duplicate_object";
    case Errc::wrong_cluster: return "wrong_cluster";
    case Errc::boundary_mismatch: return "boundary_mismatch";
    case Errc::invalid_record: return "invalid_record";
    case Errc::insufficient_verified_sources:
      return "insufficient_verified_sources";
    case Errc::reconstruction_failed: return "reconstruction_failed";
    case Errc::content_mismatch: return "content_mismatch";
    case Errc::sink_io: return "sink_io";
    case Errc::missing_object: return "missing_object";
    case Errc::corrupt_object: return "corrupt_object";
    case Errc::extra_object: return "extra_object";
    case Errc::immutable_conflict: return "immutable_conflict";
    case Errc::progress_io: return "progress_io";
    case Errc::progress_conflict: return "progress_conflict";
    case Errc::malformed_inventory: return "malformed_inventory";
    case Errc::invalid_signature: return "invalid_signature";
    case Errc::parent_mismatch: return "parent_mismatch";
    case Errc::chain_cycle: return "chain_cycle";
    case Errc::resource_limit: return "resource_limit";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  std::size_t object_index{};
  std::string detail;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::size_t object_index = 0,
                        std::string detail = {}) {
    Result result;
    result.error_ = {code, object_index, std::move(detail)};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

// Self-contained physical record/shard verification descriptors decoupled onto
// PLT-011 ErasureCodecPort + format::v2 (zero sibling-leaf or repair includes).
struct RecordId {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};

  friend constexpr bool operator==(const RecordId&, const RecordId&) = default;
  friend constexpr auto operator<=>(const RecordId&, const RecordId&) = default;
};

struct ShardExpectation {
  std::uint8_t shard_index{};
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};

  friend constexpr bool operator==(const ShardExpectation&,
                                   const ShardExpectation&) = default;
};

struct RecordExpectation {
  Uuid cluster_uuid{};
  RecordId record{};
  std::uint64_t layout_epoch{};
  platform::ports::CodecGeometry geometry{
      platform::ports::CodecFamily::rep2, 1, 1, {}, {}};
  std::uint32_t logical_length{};
  Digest256 content_root{};
  std::vector<ShardExpectation> shards{};

  friend bool operator==(const RecordExpectation&,
                         const RecordExpectation&) = default;
};

struct Candidate {
  format::DurableReceipt receipt{};
  Bytes payload{};
  std::optional<format::DurableReceiptV2> receipt_v2{};
  std::optional<platform::crypto::Ed25519PublicKey> receipt_signer_pubkey{};

  friend bool operator==(const Candidate&, const Candidate&) = default;
};

struct ReachableObject {
  LogicalObjectId logical_id;
  RecordExpectation expectation;
  std::vector<std::optional<Candidate>> candidates;
  std::vector<LogicalObjectId> references;
};

struct PinnedBackup {
  inventory::BoundState state;
  std::vector<ReachableObject> reachable_objects;
  std::vector<LogicalObjectId> roots;
};

class Source {
 public:
  virtual ~Source() = default;
  [[nodiscard]] virtual Result<PinnedBackup> pin(
      std::uint64_t expected_namespace_sequence) = 0;
};

class ObjectSink {
 public:
  virtual ~ObjectSink() = default;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get(
      const Digest256& digest) const = 0;
  [[nodiscard]] virtual Result<bool> put(
      const Digest256& digest, std::span<const std::uint8_t> bytes) = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list() const = 0;
  [[nodiscard]] virtual Result<std::optional<Digest256>> published_root()
      const = 0;
  [[nodiscard]] virtual Result<bool> publish_root(
      const Digest256& root_digest,
      const std::optional<Digest256>& parent) = 0;
};

class MemoryObjectSink final : public ObjectSink {
 public:
  MemoryObjectSink();
  ~MemoryObjectSink() override;
  [[nodiscard]] Result<std::optional<Bytes>> get(
      const Digest256&) const override;
  [[nodiscard]] Result<bool> put(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<std::vector<Digest256>> list() const override;
  [[nodiscard]] Result<std::optional<Digest256>> published_root()
      const override;
  [[nodiscard]] Result<bool> publish_root(
      const Digest256&, const std::optional<Digest256>&) override;
  void erase_for_test(const Digest256&);
  void corrupt_for_test(const Digest256&);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Crash-safe mounted-directory sink (implemented in src/backup/sink/).
// Temporary files are staged exclusively in sibling `.staging/` outside
// `objects/` under `RepositoryLock` with file + parent-directory sync and
// startup orphan sweep.
class DirectoryObjectSink final : public ObjectSink {
 public:
  using PutFaultHook = std::function<void(const std::filesystem::path&)>;

  [[nodiscard]] static Result<std::unique_ptr<DirectoryObjectSink>> open(
      std::filesystem::path repository, bool create);
  ~DirectoryObjectSink() override;
  DirectoryObjectSink(const DirectoryObjectSink&) = delete;
  DirectoryObjectSink& operator=(const DirectoryObjectSink&) = delete;

  [[nodiscard]] Result<std::optional<Bytes>> get(
      const Digest256&) const override;
  [[nodiscard]] Result<bool> put(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<std::vector<Digest256>> list() const override;
  [[nodiscard]] Result<std::optional<Digest256>> published_root()
      const override;
  [[nodiscard]] Result<bool> publish_root(
      const Digest256&, const std::optional<Digest256>&) override;

  [[nodiscard]] std::filesystem::path staging_directory() const;
  [[nodiscard]] std::filesystem::path objects_directory() const;
  [[nodiscard]] std::size_t swept_orphans_on_open() const noexcept;
  void set_put_fault_hook_for_test(PutFaultHook hook);

 private:
  struct Impl;
  explicit DirectoryObjectSink(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

struct ProgressState {
  Digest256 session{};
  std::vector<LogicalObjectId> completed;

  friend bool operator==(const ProgressState&, const ProgressState&) = default;
};

class ProgressStore {
 public:
  virtual ~ProgressStore() = default;
  [[nodiscard]] virtual Result<std::optional<ProgressState>> load() const = 0;
  [[nodiscard]] virtual Result<bool> store(const ProgressState&) = 0;
  [[nodiscard]] virtual Result<bool> clear() = 0;
};

class MemoryProgressStore final : public ProgressStore {
 public:
  [[nodiscard]] Result<std::optional<ProgressState>> load() const override;
  [[nodiscard]] Result<bool> store(const ProgressState&) override;
  [[nodiscard]] Result<bool> clear() override;

 private:
  std::optional<ProgressState> state_;
};

class FileProgressStore final : public ProgressStore {
 public:
  [[nodiscard]] static Result<std::unique_ptr<FileProgressStore>> open(
      std::filesystem::path path);
  ~FileProgressStore() override;
  FileProgressStore(const FileProgressStore&) = delete;
  FileProgressStore& operator=(const FileProgressStore&) = delete;

  [[nodiscard]] Result<std::optional<ProgressState>> load() const override;
  [[nodiscard]] Result<bool> store(const ProgressState&) override;
  [[nodiscard]] Result<bool> clear() override;

 private:
  struct Impl;
  explicit FileProgressStore(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

class RootSigner {
 public:
  virtual ~RootSigner() = default;
  [[nodiscard]] virtual std::string_view signer_id() const noexcept = 0;
  [[nodiscard]] virtual Result<Bytes> sign(
      std::span<const std::uint8_t> canonical_root) const = 0;
};

class RootVerifier {
 public:
  virtual ~RootVerifier() = default;
  [[nodiscard]] virtual bool verify(
      std::string_view signer_id,
      std::span<const std::uint8_t> canonical_root,
      std::span<const std::uint8_t> signature) const noexcept = 0;
};

// Concrete OpenSSL EVP Ed25519 backup root, manifest & receipt signer.
class Ed25519RootSigner final : public RootSigner {
 public:
  [[nodiscard]] static Result<std::unique_ptr<Ed25519RootSigner>> from_seed(
      std::string signer_id, std::span<const Byte, 32> seed,
      std::uint64_t key_epoch = 1);
  [[nodiscard]] static Result<std::unique_ptr<Ed25519RootSigner>> generate(
      std::string signer_id, std::uint64_t key_epoch = 1);

  ~Ed25519RootSigner() override = default;
  Ed25519RootSigner(const Ed25519RootSigner&) = delete;
  Ed25519RootSigner& operator=(const Ed25519RootSigner&) = delete;

  [[nodiscard]] std::string_view signer_id() const noexcept override {
    return signer_id_;
  }
  [[nodiscard]] std::uint64_t key_epoch() const noexcept { return key_epoch_; }
  [[nodiscard]] const platform::crypto::Ed25519PublicKey& public_key()
      const noexcept {
    return keypair_.public_key;
  }

  [[nodiscard]] Result<Bytes> sign(
      std::span<const std::uint8_t> canonical_root) const override;
  [[nodiscard]] Result<inventory::SignedBackupReceiptV2> sign_receipt(
      inventory::SignedBackupReceiptV2 receipt) const;

 private:
  Ed25519RootSigner(std::string signer_id,
                    platform::crypto::Ed25519KeyPair keypair,
                    std::uint64_t key_epoch)
      : signer_id_(std::move(signer_id)),
        keypair_(std::move(keypair)),
        key_epoch_(key_epoch) {}

  std::string signer_id_;
  platform::crypto::Ed25519KeyPair keypair_{};
  std::uint64_t key_epoch_{1};
};

// Concrete OpenSSL EVP Ed25519 backup root, manifest & receipt verifier.
class Ed25519RootVerifier final : public RootVerifier {
 public:
  Ed25519RootVerifier() = default;
  ~Ed25519RootVerifier() override = default;

  [[nodiscard]] bool trust_signer(
      std::string signer_id,
      const platform::crypto::Ed25519PublicKey& public_key,
      std::uint64_t min_key_epoch = 1);
  void revoke_signer(std::string_view signer_id);
  [[nodiscard]] bool is_trusted(std::string_view signer_id) const noexcept;

  [[nodiscard]] bool verify(
      std::string_view signer_id,
      std::span<const std::uint8_t> canonical_root,
      std::span<const std::uint8_t> signature) const noexcept override;
  [[nodiscard]] bool verify_receipt(
      const inventory::SignedBackupReceiptV2& receipt) const noexcept;

 private:
  struct TrustedKey {
    platform::crypto::Ed25519PublicKey public_key{};
    std::uint64_t min_key_epoch{1};
    bool revoked{false};
  };
  std::map<std::string, TrustedKey, std::less<>> trusted_;
};

struct ExportRequest {
  std::uint64_t expected_namespace_sequence{};
  std::optional<Digest256> parent_root;
  inventory::HistoryMode history{inventory::HistoryMode::all};
  std::uint64_t completed_unix_seconds{};
};

struct ExportReport {
  Digest256 root_digest{};
  Digest256 inventory_digest{};
  std::size_t logical_objects{};
  std::size_t objects_written{};
  std::size_t objects_resumed{};
  std::uint64_t bytes_verified{};
  std::optional<inventory::SignedBackupReceiptV2> signed_receipt{};
};

class Exporter final {
 public:
  explicit Exporter(
      const platform::ports::ErasureCodecPort* codec = nullptr,
      const platform::ports::CapabilityAuthPort* auth = nullptr) noexcept
      : codec_(codec), auth_(auth) {}

  [[nodiscard]] Result<ExportReport> run(
      const ExportRequest&, Source&, ObjectSink&, ProgressStore&,
      const RootSigner&) const;

 private:
  const platform::ports::ErasureCodecPort* codec_{nullptr};
  const platform::ports::CapabilityAuthPort* auth_{nullptr};
};

struct VerificationExpectation {
  Uuid cluster_uuid{};
  std::optional<inventory::RecoveryBoundary> boundary;
  bool reject_extra_objects{true};
};

struct VerificationReport {
  Digest256 root_digest{};
  std::size_t roots_verified{};
  std::size_t logical_objects{};
  std::size_t unique_content_objects{};
  std::uint64_t bytes_verified{};
};

// Structurally decodes and cross-checks metadata_checkpoint, raft_tail,
// namespace_metadata, version_catalog, and manifest_block DAG completeness.
using PayloadLoader = std::function<Result<Bytes>(const Digest256&)>;
[[nodiscard]] Result<bool> verify_structural_dag(
    const inventory::BoundState& state,
    std::span<const inventory::Entry> entries,
    const PayloadLoader& load_payload);

[[nodiscard]] Result<Bytes> reconstruct_verified_record(
    const RecordExpectation& expectation,
    std::span<const std::optional<Candidate>> candidates,
    const platform::ports::ErasureCodecPort* codec = nullptr,
    const platform::ports::CapabilityAuthPort* auth = nullptr);

[[nodiscard]] Result<VerificationReport> verify_repository(
    const ObjectSink&, const VerificationExpectation&, const RootVerifier&);

}  // namespace harnessfs::backup::exporter
