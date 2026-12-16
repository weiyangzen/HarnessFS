#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/git/checks/ci_receipts_and_leases.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::views {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;

inline constexpr std::string_view kCliSchemaVersionV21 = "hfs.cli.v2.1";

enum class CliV21ExitCode : int {
  ok = 0,
  invalid_argument = 2,
  conflict_or_cas = 3,
  auth_or_permission = 4,
  transient_or_overloaded = 5,
};

enum class ViewsErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  not_found = 2,
  already_exists = 3,
  permission_denied = 4,
  cas_or_merge_conflict = 5,
  overflow_42bit_rank = 6,
  overlay_slots_exhausted = 7,
  read_only_virtual_view = 8,
  unsafe_path_rejected = 9,
  git_dir_injection_rejected = 10,
  symlink_traversal_escape = 11,
  non_regular_file_rejected = 12,
  io_error = 13,
  format_invalid = 14,
  logical_identity_mismatch = 15,
  physical_transition_invalid = 16,
  command_body_too_large = 17,
};

struct ViewsError {
  ViewsErrc code{ViewsErrc::none};
  int sys_errno{0};
  std::string detail{};

  [[nodiscard]] bool ok() const noexcept { return code == ViewsErrc::none; }
  friend bool operator==(const ViewsError&, const ViewsError&) = default;
};

template <class T>
class ViewsResult {
 public:
  static ViewsResult success(T value) {
    ViewsResult r;
    r.value_.emplace(std::move(value));
    return r;
  }
  static ViewsResult failure(ViewsErrc code, std::string detail = {},
                             int sys_errno = 0) {
    ViewsResult r;
    r.error_ = {code, sys_errno, std::move(detail)};
    return r;
  }
  static ViewsResult failure(ViewsError err) {
    ViewsResult r;
    r.error_ = std::move(err);
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ViewsError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ViewsError error_{};
};

// RFC 4648 lossless Base64 helpers for raw POSIX `path_b64` fields.
[[nodiscard]] std::string encode_base64(std::span<const Byte> raw);
[[nodiscard]] std::string encode_base64(std::string_view raw);
[[nodiscard]] std::optional<Bytes> decode_base64(std::string_view b64);

// Canonical hex / UUID / JSON escaping helpers.
[[nodiscard]] std::string format_hex_lower(std::span<const Byte> raw);
[[nodiscard]] std::string format_uuid_canonical(const Uuid& uuid);
[[nodiscard]] std::string json_quote_string(std::string_view sv);
[[nodiscard]] std::string json_u64_decimal_string(std::uint64_t v);
[[nodiscard]] std::string views_errc_name(ViewsErrc code) noexcept;
[[nodiscard]] CliV21ExitCode views_errc_to_cli_exit(ViewsErrc code) noexcept;

// Additive Wave-6 `hfs.cli.v2.1` envelope: every u64 is encoded as a decimal
// JSON string and every repository/filesystem path as lossless `path_b64`.
struct CliV21Envelope {
  std::string command{};
  bool ok{true};
  CliV21ExitCode exit_code{CliV21ExitCode::ok};
  std::string error_code{};
  AuthorityScope authority_scope{};
  std::uint64_t cluster_epoch{0};
  std::uint64_t raft_index{0};
  std::uint64_t elapsed_ms{0};
  std::string data_json{"{}"};
};

[[nodiscard]] std::string encode_cli_v21_envelope_json(
    const CliV21Envelope& env);

// Strict path containment validator rejecting empty, leading/trailing `/`,
// NUL, `.`, `..`, `.git`, `.hfs`, case/dot/space/8.3/ignorable-Unicode `.git`
// aliases, and oversized segments.
[[nodiscard]] ViewsResult<std::vector<Bytes>> split_and_validate_contained_path(
    std::span<const Byte> raw_path);

[[nodiscard]] bool is_forbidden_git_or_hfs_segment(
    std::span<const Byte> segment) noexcept;

enum class SymlinkExportMode : std::uint8_t {
  // Materialize symlink entries as POSIX symlinks via symlinkat() without EVER
  // following them during tree export or traversal.
  create_unfollowed_symlink = 1,
  // Materialize symlink target bytes into a regular data file (zero OS symlink
  // creation), treating symlinks purely as inert byte data.
  write_inert_target_bytes = 2,
};

using BlobPayloadLookupFn =
    std::function<std::optional<Bytes>(const Digest256& blob_cid)>;

struct TreeExportReport {
  std::size_t directories_created{0};
  std::size_t files_exported{0};
  std::size_t symlinks_exported{0};
  std::size_t gitlinks_skipped{0};
  std::uint64_t total_bytes_written{0};
  bool used_openat2_syscall{false};
};

// Exports an HFDT repository tree into `root_dir` under strict dir-FD
// containment (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` on Linux and
// component-by-component `openat(..., O_NOFOLLOW|O_DIRECTORY)` + `fstat()`
// verification on macOS/POSIX), rejecting `.git`, `..`, and pre-existing
// symlink traps fail-closed.
[[nodiscard]] ViewsResult<TreeExportReport> export_hfdt_tree_contained(
    const tree::HfdtTreeStore& tree_store, const Digest256& tree_root_id,
    const BlobPayloadLookupFn& read_blob,
    const std::filesystem::path& root_dir,
    SymlinkExportMode symlink_mode = SymlinkExportMode::create_unfollowed_symlink);

struct CollectedArtifactFile {
  Bytes relative_path{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  Digest256 blob_cid{};
  Bytes raw_bytes{};
};

struct ArtifactCollectionReport {
  checks::CiArtifactManifestV21 manifest{};
  Digest256 manifest_root{};
  std::vector<CollectedArtifactFile> items{};
  bool used_openat2_syscall{false};
};

// Collects CI artifacts from `artifact_root_dir` under strict dir-FD
// containment (`openat2`/`O_NOFOLLOW`), rejecting `.git`/`.hfs`/escaping paths
// and recording leaf symlinks strictly as raw `readlinkat()` target byte data
// (never dereferencing symlink targets!).
[[nodiscard]] ViewsResult<ArtifactCollectionReport>
collect_ci_artifacts_contained(const std::filesystem::path& artifact_root_dir,
                               const Uuid& repository_id, const Uuid& job_id,
                               std::uint32_t attempt,
                               std::uint64_t created_unix_s,
                               std::size_t max_file_bytes = 64U * 1024U * 1024U,
                               bool allow_inert_leaf_symlinks = true);

// Represents one physical Product-RAID (`HFPR`/`HFPX`) encoding of an object's
// logical byte stream (either single-object stripe or `HFPC` packed container).
struct PhysicalObjectEncodingV22 {
  format::w6::ProductRaidGeometryV22 geometry{};
  format::w6::ProductStripeLayoutV22 hfpx_layout{};
  std::optional<format::w6::PackedContainerV22> packed_container{};
  Digest256 hfpx_layout_digest{};
  std::vector<Bytes> logical_extents{};
  std::vector<tree::LogicalExtentSlice> extent_layout{};
};

// Captures the complete four-identity logical snapshot (`BlobCID`, `VersionID`,
// `TreeID`, `CommitID`) along with physical locator digest for invariance checks.
struct LogicalIdentitySnapshotV21 {
  Digest256 blob_cid{};
  Digest256 version_id{};
  Digest256 tree_id{};
  Digest256 commit_id{};
  Digest256 physical_layout_digest{};
  std::uint64_t physical_layout_epoch{0};
  Uuid active_cell_uuid{};
};

struct TransitionInvarianceReportV22 {
  LogicalIdentitySnapshotV21 before{};
  LogicalIdentitySnapshotV21 after{};
  Digest256 transition_plan_digest{};
  format::w6::HfptOperation operation{format::w6::HfptOperation::restripe};
  bool physical_layout_changed{false};
  bool all_four_logical_ids_invariant{false};
};

// Validates a complete HFPT physical transition (`RESTRIPE`, `APPEND_Q`,
// `DROP_Q`, `CELL_MOVE`, including `HFPC` repacking) through legal HFPT phase
// progression and verifies byte-exact invariance of `BlobCID`, `VersionID`
// (preserving immutable `origin_cluster_uuid`), `TreeID`, and `CommitID`.
[[nodiscard]] ViewsResult<TransitionInvarianceReportV22>
verify_hfpt_logical_identity_invariance(
    const Uuid& repository_id, const format::VersionRecordV2& version_record,
    const format::w6::CommitRecordV21& base_commit_template,
    std::span<const Byte> file_repo_path,
    const PhysicalObjectEncodingV22& source_encoding,
    const PhysicalObjectEncodingV22& target_encoding,
    const format::w6::ProductTransitionPlanV22& planned_hfpt,
    std::span<const format::w6::HfptPhase> phase_progression);

}  // namespace harnessfs::git::views
