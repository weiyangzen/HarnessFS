#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/oid/object_binding.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/ports/w6/git_forge_and_advisor_port.hpp>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::git::oid {

using GitEmptyDirExportPolicy = platform::ports::w6::GitEmptyDirExportPolicy;

[[nodiscard]] constexpr std::string_view git_wire_mode_for_entry(
    format::w6::HfdtEntryKind kind, std::uint8_t executable) noexcept {
  switch (kind) {
    case format::w6::HfdtEntryKind::file:
      return executable != 0U ? "100755" : "100644";
    case format::w6::HfdtEntryKind::symlink:
      return "120000";
    case format::w6::HfdtEntryKind::dir:
      return "40000";
    case format::w6::HfdtEntryKind::gitlink:
      return "160000";
  }
  return "";
}

[[nodiscard]] bool git_tree_entry_less(std::span<const Byte> name_a, format::w6::HfdtEntryKind kind_a,
    std::span<const Byte> name_b, format::w6::HfdtEntryKind kind_b) noexcept;

[[nodiscard]] OidResult<Sha1Digest> compute_git_sha1_object_oid(
    GitObjectKind kind, std::span<const Byte> body) noexcept;

[[nodiscard]] OidResult<Digest256> compute_git_sha256_object_oid(
    GitObjectKind kind, std::span<const Byte> body) noexcept;

[[nodiscard]] Digest256 compute_exact_git_wire_digest(GitObjectKind kind, std::span<const Byte> sha1_body,
    std::span<const Byte> sha256_body) noexcept;

struct EmptyDirSidecarV21 {
  std::vector<Bytes> empty_dir_paths{};
  Digest256 sidecar_digest{};

  friend bool operator==(const EmptyDirSidecarV21&, const EmptyDirSidecarV21&) = default;
};

[[nodiscard]] OidResult<Bytes> encode_empty_dir_sidecar(const EmptyDirSidecarV21& sidecar);
[[nodiscard]] OidResult<EmptyDirSidecarV21> decode_empty_dir_sidecar(std::span<const Byte> encoded);

class ExternalGitlinkOidMap {
 public:
  void register_pair(const Sha1Digest& sha1, const Digest256& sha256);
  [[nodiscard]] std::optional<format::w6::GitOidV21> translate(const format::w6::GitOidV21& source,
      format::w6::GitOidAlg target_alg) const;

 private:
  std::vector<std::pair<Sha1Digest, Digest256>> pairs_;
};

struct GitTreeProjectionOptions {
  GitEmptyDirExportPolicy empty_dir_policy{
      GitEmptyDirExportPolicy::preserve_sidecar};
  const ExternalGitlinkOidMap* gitlink_map{nullptr};
  bool validate_gitmodules_for_gitlinks{false};
  std::optional<Bytes> root_gitmodules_payload{};
};

struct GitTreeProjectionResult {
  Digest256 hfdt_root_id{};
  Sha1Digest root_sha1_oid{};
  Digest256 root_sha256_oid{};
  Bytes root_sha1_tree_body{};
  Bytes root_sha256_tree_body{};
  std::vector<Bytes> omitted_empty_dirs{};
  std::optional<EmptyDirSidecarV21> sidecar{};
  bool round_trip_git_loss_reported{false};
  std::size_t dropped_empty_dir_count{0};
};

[[nodiscard]] OidResult<GitTreeProjectionResult> project_hfdt_tree_to_git(
    const tree::HfdtTreeStore& tree_store, const Digest256& repo_root_tree_id,
    GitObjectBindingTable& binding_table, const GitTreeProjectionOptions& options = {});

[[nodiscard]] OidResult<Digest256> restore_empty_dirs_from_sidecar(
    tree::HfdtTreeStore& tree_store, const Digest256& imported_root_tree_id,
    const EmptyDirSidecarV21& sidecar);

struct GitIdentityLine {
  std::string name{};
  std::string email{};
  std::int64_t timestamp_s{0};
  std::int16_t tz_offset_minutes{0};

  friend bool operator==(const GitIdentityLine&, const GitIdentityLine&) = default;
};

enum class GitSignatureFlavor : std::uint8_t {
  none = 0, pgp = 1, ssh = 2, x509 = 3,
};

struct GitCommitSpec {
  format::w6::GitOidV21 tree_oid{};
  std::vector<format::w6::GitOidV21> parent_oids{};
  GitIdentityLine author{};
  GitIdentityLine committer{};
  std::vector<std::pair<std::string, std::string>> extra_headers{};
  Bytes message{};

  friend bool operator==(const GitCommitSpec&, const GitCommitSpec&) = default;
};

struct GitTagSpec {
  format::w6::GitOidV21 target_oid{};
  GitObjectKind target_kind{GitObjectKind::commit};
  std::string tag_name{};
  std::optional<GitIdentityLine> tagger{};
  Bytes message_and_signature{};

  friend bool operator==(const GitTagSpec&, const GitTagSpec&) = default;
};

[[nodiscard]] OidResult<Bytes> serialize_git_commit_body(const GitCommitSpec& spec);
[[nodiscard]] OidResult<GitCommitSpec> parse_git_commit_body(
    format::w6::GitOidAlg expected_alg, std::span<const Byte> raw_body);

[[nodiscard]] OidResult<Bytes> serialize_git_tag_body(const GitTagSpec& spec);
[[nodiscard]] OidResult<GitTagSpec> parse_git_tag_body(
    format::w6::GitOidAlg expected_alg, std::span<const Byte> raw_body);

struct PreservedGitEnvelope {
  Digest256 envelope_digest{};
  GitObjectKind object_kind{GitObjectKind::commit};
  format::w6::GitOidAlg original_alg{format::w6::GitOidAlg::sha1};
  format::w6::GitOidV21 original_oid{};
  bool is_signed{false};
  GitSignatureFlavor signature_flavor{GitSignatureFlavor::none};
  Bytes raw_body{};

  friend bool operator==(const PreservedGitEnvelope&, const PreservedGitEnvelope&) = default;
};

struct ProjectedGitEnvelopeView {
  format::w6::GitOidAlg target_alg{format::w6::GitOidAlg::sha1};
  format::w6::GitOidV21 projected_oid{};
  Bytes serialized_body{};
  bool exact_raw_envelope_preserved{false};
  bool original_signature_claimed{false};
  Digest256 source_envelope_digest{};
};

class SignedGitEnvelopeStore {
 public:
  SignedGitEnvelopeStore() = default;

  [[nodiscard]] OidResult<PreservedGitEnvelope> ingest_raw_commit(
      format::w6::GitOidAlg alg, std::span<const Byte> raw_commit_body);

  [[nodiscard]] OidResult<PreservedGitEnvelope> ingest_raw_tag(
      format::w6::GitOidAlg alg, std::span<const Byte> raw_tag_body);

  [[nodiscard]] std::optional<PreservedGitEnvelope> find(const Digest256& envelope_digest) const;

  [[nodiscard]] OidResult<ProjectedGitEnvelopeView> project_commit(
      const Digest256& envelope_digest, format::w6::GitOidAlg target_alg,
      const GitObjectBindingTable& bindings) const;

  [[nodiscard]] OidResult<ProjectedGitEnvelopeView> project_tag(
      const Digest256& envelope_digest, format::w6::GitOidAlg target_alg,
      const GitObjectBindingTable& bindings) const;

 private:
  mutable std::mutex mu_;
  std::unordered_map<Digest256, PreservedGitEnvelope, tree::Digest256Hash>
      envelopes_;
};

}  // namespace harnessfs::git::oid
