#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/ingest/pack_limits.hpp>
#include <harnessfs/git/oid/git_projection.hpp>
#include <harnessfs/git/oid/object_binding.hpp>
#include <harnessfs/git/oid/sha1dc.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/crypto/types.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace harnessfs::git::ingest {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;

enum class PackIngestErrc : std::uint8_t {
  none = 0, invalid_argument = 1, invalid_limits_configuration = 2, pack_limit_exceeded = 3,
  unauthorized_repository_access = 4, unauthorized_thin_pack_base = 5, thin_pack_not_allowed = 6,
  bad_pack_magic = 7, unsupported_pack_version = 8, truncated_pack = 9, bad_pack_checksum = 10,
  trailing_bytes_before_checksum = 11, malformed_pack_entry = 12, zlib_inflate_failed = 13,
  inflated_size_mismatch = 14, missing_delta_base = 15, delta_cycle_detected = 16, malformed_delta_stream = 17,
  sha1_collision_detected = 18, oid_payload_collision = 19, malformed_tree_object = 20,
  unsafe_tree_entry_name = 21, noncanonical_tree_order = 22, malformed_commit_object = 23,
  malformed_tag_object = 24, missing_closure_object = 25, closure_type_mismatch = 26, object_graph_cycle = 27,
  expected_target_missing = 28, expected_target_type_mismatch = 29, internal_promotion_error = 30, };

struct PackIngestError {
  PackIngestErrc code{PackIngestErrc::none};
  LimitViolationKind limit_violation{LimitViolationKind::none};
  std::size_t pack_byte_offset{0};
  oid::Sha1DcDetectionInfo collision_info{};

  friend constexpr bool operator==(const PackIngestError&, const PackIngestError&) = default;
};

template <class T>
class IngestResult {
 public:
  static IngestResult success(T value) {
    IngestResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static IngestResult failure(PackIngestErrc code, LimitViolationKind limit_kind = LimitViolationKind::none,
      std::size_t byte_offset = 0, oid::Sha1DcDetectionInfo coll = {}) {
    IngestResult r;
    r.error_ = {code, limit_kind, byte_offset, coll};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const PackIngestError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  PackIngestError error_{};
};

struct ExternalBaseObject {
  oid::GitObjectKind kind{oid::GitObjectKind::blob};
  format::w6::GitOidV21 oid{};
  Digest256 native_id{};
  Bytes raw_git_body{};
};

enum class ExternalLookupVerdict : std::uint8_t {
  found_authorized = 1, not_found = 2, unauthorized = 3, };

struct ExternalLookupOutcome {
  ExternalLookupVerdict verdict{ExternalLookupVerdict::not_found};
  std::optional<ExternalBaseObject> object{};
};

class PackIngestAuthorizer {
 public:
  virtual ~PackIngestAuthorizer() = default;

  [[nodiscard]] virtual bool authorize_repository_ingest(const Digest256& principal_id,
      const platform::ports::AuthorityScope& authority_scope, const Uuid& repository_id) const = 0;

  [[nodiscard]] virtual ExternalLookupOutcome resolve_authorized_external_object(const Digest256& principal_id,
      const Uuid& repository_id, const format::w6::GitOidV21& oid) const = 0;
};

// Thread-safe repository+CAS target store holding native BlobCID logical
// extents, HFDT directory tries, HFCM commit DAG, GitObjectBindingTable, and
// SignedGitEnvelopeStore, plus per-repository & per-principal authorization
// records so thin-pack delta base lookup cannot probe unauthorized repos.
class QuarantinedRepositoryCasStore final : public PackIngestAuthorizer {
 public:
  QuarantinedRepositoryCasStore() = default;

  void grant_repository_access(const Digest256& principal_id,
      const platform::ports::AuthorityScope& authority_scope, const Uuid& repository_id, bool can_read,
      bool can_ingest);

  void grant_hidden_oid_restriction(const Uuid& repository_id, const format::w6::GitOidV21& restricted_oid,
                                    const Digest256& allowed_principal);

  [[nodiscard]] bool authorize_repository_ingest(const Digest256& principal_id,
      const platform::ports::AuthorityScope& authority_scope, const Uuid& repository_id) const override;

  [[nodiscard]] ExternalLookupOutcome resolve_authorized_external_object(const Digest256& principal_id,
      const Uuid& repository_id, const format::w6::GitOidV21& oid) const override;

  void put_blob_payload(const Digest256& blob_cid, Bytes payload);
  [[nodiscard]] std::optional<Bytes> find_blob_payload(const Digest256& blob_cid) const;
  [[nodiscard]] std::size_t blob_count() const noexcept;

  void record_authorized_repo_object(const Uuid& repository_id, const format::w6::GitOidV21& oid,
                                     oid::GitObjectKind kind, const Digest256& native_id, Bytes raw_git_body);

  [[nodiscard]] bool repository_owns_oid(const Uuid& repository_id, const format::w6::GitOidV21& oid) const;

  tree::HfdtTreeStore& trees() noexcept { return trees_; }
  const tree::HfdtTreeStore& trees() const noexcept { return trees_; }

  tree::HfcmCommitDag& commits() noexcept { return commits_; }
  const tree::HfcmCommitDag& commits() const noexcept { return commits_; }

  oid::GitObjectBindingTable& bindings() noexcept { return bindings_; }
  const oid::GitObjectBindingTable& bindings() const noexcept {
    return bindings_;
  }

  oid::SignedGitEnvelopeStore& envelopes() noexcept { return envelopes_; }
  const oid::SignedGitEnvelopeStore& envelopes() const noexcept {
    return envelopes_;
  }

 private:
  struct RepoAclKey {
    Digest256 principal_id{};
    Uuid repository_id{};
    friend bool operator==(const RepoAclKey&, const RepoAclKey&) = default;
  };
  struct RepoAclKeyHash {
    [[nodiscard]] std::size_t operator()(const RepoAclKey& k) const noexcept;
  };
  struct RepoAclEntry {
    platform::ports::AuthorityScope scope{};
    bool can_read{false};
    bool can_ingest{false};
  };
  struct RepoOidKey {
    Uuid repository_id{};
    std::string oid_hex{};
    friend bool operator==(const RepoOidKey&, const RepoOidKey&) = default;
  };
  struct RepoOidKeyHash {
    [[nodiscard]] std::size_t operator()(const RepoOidKey& k) const noexcept;
  };

  mutable std::mutex mu_;
  std::unordered_map<RepoAclKey, RepoAclEntry, RepoAclKeyHash> acls_;
  std::unordered_map<Digest256, Bytes, tree::Digest256Hash> blobs_;
  std::unordered_map<RepoOidKey, ExternalBaseObject, RepoOidKeyHash>
      repo_objects_;
  std::unordered_map<RepoOidKey, std::unordered_set<Digest256, tree::Digest256Hash>, RepoOidKeyHash>
      restricted_oids_;

  tree::HfdtTreeStore trees_{};
  tree::HfcmCommitDag commits_{};
  oid::GitObjectBindingTable bindings_{};
  oid::SignedGitEnvelopeStore envelopes_{};
};

struct ExpectedRefTarget {
  std::string ref_name{};
  format::w6::GitOidV21 expected_oid{};
  std::optional<oid::GitObjectKind> expected_kind{};
};

struct PackIngestRequest {
  Uuid repository_id{};
  platform::ports::AuthorityScope authority_scope{};
  Digest256 principal_id{};
  format::w6::GitOidAlg oid_alg{format::w6::GitOidAlg::sha1};
  std::span<const Byte> pack_bytes{};
  std::vector<ExpectedRefTarget> expected_targets{};
  bool allow_thin_pack{true};
  const oid::ExternalGitlinkOidMap* gitlink_map{nullptr};
  std::optional<GitLimitsV21> override_limits{};
};

struct IngestedObjectSummary {
  oid::GitObjectKind kind{oid::GitObjectKind::blob};
  format::w6::GitOidV21 git_oid{};
  Digest256 native_id{};
  std::uint64_t logical_bytes{0};
  std::uint32_t delta_depth{0};
};

struct PackIngestReport {
  std::uint32_t declared_objects{0};
  std::uint32_t blobs_ingested{0};
  std::uint32_t trees_ingested{0};
  std::uint32_t commits_ingested{0};
  std::uint32_t tags_ingested{0};
  std::uint32_t delta_objects_resolved{0};
  std::uint32_t external_thin_bases_resolved{0};
  std::uint32_t external_gitlinks_recorded{0};
  std::uint32_t max_observed_delta_depth{0};
  std::uint64_t compressed_pack_bytes{0};
  std::uint64_t total_inflated_bytes{0};
  std::uint64_t total_reconstructed_bytes{0};
  std::uint64_t total_delta_work_units{0};
  std::vector<IngestedObjectSummary> published_objects{};
  std::vector<format::w6::GitOidV21> external_gitlink_oids{};
};

class QuarantinePackIngestor {
 public:
  explicit QuarantinePackIngestor(QuarantineAdmissionTracker& admission_tracker) noexcept
      : admission_(admission_tracker) {}

  [[nodiscard]] IngestResult<PackIngestReport> ingest_pack(const PackIngestRequest& request,
      QuarantinedRepositoryCasStore& target_store, const PackIngestAuthorizer* custom_authorizer = nullptr);

 private:
  QuarantineAdmissionTracker& admission_;
};

}  // namespace harnessfs::git::ingest
