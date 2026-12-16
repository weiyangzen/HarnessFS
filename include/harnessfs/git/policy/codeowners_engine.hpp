#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::policy {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;

enum class PolicyErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  codeowners_syntax_error = 2,
  invalid_repo_path = 3,
  missing_codeowners_blob = 4,
  format_invalid = 5,
  signature_invalid = 6,
  signer_untrusted = 7,
  signer_revoked = 8,
  signer_role_violation = 9,
  authority_scope_mismatch = 10,
  direct_push_prohibited = 11,
  force_push_prohibited = 12,
  branch_deletion_prohibited = 13,
  unverified_commit_signature = 14,
  insufficient_approvals = 15,
  codeowners_unsatisfied = 16,
};

struct PolicyError {
  PolicyErrc code{PolicyErrc::none};
  std::size_t line_number{0};
  std::string detail{};

  friend bool operator==(const PolicyError&, const PolicyError&) = default;
};

template <class T>
class PolicyResult {
 public:
  static PolicyResult success(T value) {
    PolicyResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static PolicyResult failure(PolicyErrc code, std::string detail = {},
                              std::size_t line_number = 0) {
    PolicyResult r;
    r.error_ = {code, line_number, std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const PolicyError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  PolicyError error_{};
};

enum class PatternAtomKind : std::uint8_t {
  literal_byte = 1,
  path_sep = 2,
  star = 3,
  double_star = 4,
  question = 5,
};

struct PatternAtom {
  PatternAtomKind kind{PatternAtomKind::literal_byte};
  Byte byte{0};

  friend constexpr bool operator==(const PatternAtom&,
                                   const PatternAtom&) = default;
};

struct CompiledCodeownersPattern {
  Bytes raw_pattern{};
  bool anchored_to_root{false};
  bool directory_subtree_only{false};
  std::vector<PatternAtom> atoms{};

  friend bool operator==(const CompiledCodeownersPattern&,
                         const CompiledCodeownersPattern&) = default;
};

struct CodeownersRuleV21 {
  std::size_t line_number{0};
  std::string section_name{};
  bool optional_section{false};
  std::uint32_t required_approvals{1};
  CompiledCodeownersPattern pattern{};
  std::vector<std::string> owner_handles{};

  friend bool operator==(const CodeownersRuleV21&,
                         const CodeownersRuleV21&) = default;
};

struct CompiledCodeownersFileV21 {
  Bytes canonical_source_path{};
  Digest256 raw_content_digest{};
  std::vector<CodeownersRuleV21> rules{};
};

// Frozen immutable snapshot of users/emails and @group/team expansions.
class FrozenGroupMembershipSnapshot {
 public:
  explicit FrozenGroupMembershipSnapshot(std::uint64_t snapshot_epoch = 1) noexcept;

  [[nodiscard]] PolicyError bind_user_handle(std::string_view handle_or_email,
                                             const Digest256& principal_id);
  [[nodiscard]] PolicyError bind_group_members(
      std::string_view group_handle,
      std::span<const Digest256> member_principals);

  [[nodiscard]] std::uint64_t snapshot_epoch() const noexcept {
    return snapshot_epoch_;
  }
  [[nodiscard]] std::set<Digest256> resolve_owner_token(
      std::string_view owner_token) const;
  [[nodiscard]] Digest256 compute_snapshot_digest() const;

 private:
  std::uint64_t snapshot_epoch_{1};
  std::map<std::string, Digest256> users_;
  std::map<std::string, std::set<Digest256>> groups_;
};

struct SectionOwnershipRequirement {
  std::string section_name{};
  std::size_t winning_rule_line{0};
  bool optional_section{false};
  std::uint32_t required_approvals{0};
  std::vector<std::string> owner_handles{};
  std::set<Digest256> eligible_principals{};
};

struct PathOwnershipEvaluation {
  Bytes path{};
  bool matched_any_rule{false};
  std::vector<SectionOwnershipRequirement> active_requirements{};
};

// Pure bytewise locale/case-independent CODEOWNERS compiler & matcher.
[[nodiscard]] PolicyResult<CompiledCodeownersPattern>
compile_codeowners_pattern(std::span<const Byte> raw_pattern_unescaped_view,
                           std::size_t line_number = 1);

[[nodiscard]] bool match_codeowners_pattern(
    const CompiledCodeownersPattern& pattern,
    std::span<const Byte> repo_relative_path) noexcept;

[[nodiscard]] inline bool match_codeowners_pattern(
    const CompiledCodeownersPattern& pattern,
    std::string_view repo_relative_path) noexcept {
  return match_codeowners_pattern(
      pattern,
      std::span<const Byte>(
          reinterpret_cast<const Byte*>(repo_relative_path.data()),
          repo_relative_path.size()));
}

[[nodiscard]] PolicyResult<CompiledCodeownersFileV21> parse_codeowners_file(
    std::span<const Byte> raw_bytes,
    std::span<const Byte> source_path = {});

[[nodiscard]] PolicyResult<PathOwnershipEvaluation>
evaluate_codeowners_for_path(const CompiledCodeownersFileV21& compiled,
                             const FrozenGroupMembershipSnapshot& groups,
                             std::span<const Byte> repo_relative_path);

[[nodiscard]] inline PolicyResult<PathOwnershipEvaluation>
evaluate_codeowners_for_path(const CompiledCodeownersFileV21& compiled,
                             const FrozenGroupMembershipSnapshot& groups,
                             std::string_view repo_relative_path) {
  return evaluate_codeowners_for_path(
      compiled, groups,
      std::span<const Byte>(
          reinterpret_cast<const Byte*>(repo_relative_path.data()),
          repo_relative_path.size()));
}

[[nodiscard]] bool is_canonical_codeowners_location(
    std::span<const Byte> repo_relative_path) noexcept;

using PolicyBlobReader =
    std::function<PolicyResult<Bytes>(const Digest256& blob_cid)>;

// Strictly resolves CODEOWNERS from the TRUSTED TARGET tree (.gitlab/CODEOWNERS,
// CODEOWNERS, docs/CODEOWNERS in canonical precedence order).
[[nodiscard]] PolicyResult<std::optional<CompiledCodeownersFileV21>>
load_trusted_target_codeowners(const tree::HfdtTreeStore& tree_store,
                               const Digest256& trusted_target_tree_id,
                               const PolicyBlobReader& read_blob);

}  // namespace harnessfs::git::policy
