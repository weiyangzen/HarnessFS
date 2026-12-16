#include <harnessfs/git/policy/codeowners_engine.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <utility>

namespace harnessfs::git::policy {
namespace {

inline constexpr std::string_view kGroupSnapDomain =
    format::w6::domain_tag("HFS-CODEOWNERS-GROUPS-v2.1");

struct RawPatChar {
  Byte ch{0};
  bool escaped{false};
};

[[nodiscard]] constexpr bool is_ws(Byte b) noexcept {
  return b == static_cast<Byte>(' ') || b == static_cast<Byte>('\t');
}

[[nodiscard]] std::string ascii_lower_section(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char ch : s) {
    const auto u = static_cast<unsigned char>(ch);
    out.push_back(static_cast<char>((u >= 'A' && u <= 'Z') ? (u + 32U) : u));
  }
  return out;
}

[[nodiscard]] bool is_valid_owner_handle(std::string_view tok) noexcept {
  if (tok.size() < 2U || tok.size() > 256U) return false;
  if (tok.front() == '@') {
    const std::string_view body = tok.substr(1U);
    if (body.empty() || body.front() == '/' || body.back() == '/') return false;
    bool prev_slash = false;
    for (const char ch : body) {
      const auto u = static_cast<unsigned char>(ch);
      const bool ok = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
                      (u >= '0' && u <= '9') || ch == '_' || ch == '-' ||
                      ch == '.' || ch == '/';
      if (!ok) return false;
      if (ch == '/' && prev_slash) return false;
      prev_slash = (ch == '/');
    }
    return true;
  }

  // Email format: local@domain.tld (single '@', non-empty local & dotted domain)
  const auto at = tok.find('@');
  if (at == std::string_view::npos || at == 0U || at + 3U >= tok.size()) {
    return false;
  }
  if (tok.find('@', at + 1U) != std::string_view::npos) return false;
  const std::string_view domain = tok.substr(at + 1U);
  if (domain.front() == '.' || domain.back() == '.' ||
      domain.find('.') == std::string_view::npos) {
    return false;
  }
  for (const char ch : tok) {
    const auto u = static_cast<unsigned char>(ch);
    if (u <= 0x20U || u >= 0x7FU) return false;
  }
  return true;
}

[[nodiscard]] PolicyResult<CompiledCodeownersPattern> compile_raw_pattern_chars(
    std::span<const RawPatChar> raw_chars, Bytes raw_token_bytes,
    std::size_t line_number) {
  if (raw_chars.empty()) {
    return PolicyResult<CompiledCodeownersPattern>::failure(
        PolicyErrc::codeowners_syntax_error, "empty CODEOWNERS pattern",
        line_number);
  }
  if (!raw_chars.front().escaped &&
      raw_chars.front().ch == static_cast<Byte>('!')) {
    return PolicyResult<CompiledCodeownersPattern>::failure(
        PolicyErrc::codeowners_syntax_error,
        "negation '!' patterns are disallowed in CODEOWNERS", line_number);
  }

  std::span<const RawPatChar> cur = raw_chars;
  bool dir_only = false;
  if (!cur.back().escaped && cur.back().ch == static_cast<Byte>('/')) {
    dir_only = true;
    cur = cur.first(cur.size() - 1U);
    if (cur.empty()) {
      return PolicyResult<CompiledCodeownersPattern>::failure(
          PolicyErrc::codeowners_syntax_error, "bare '/' pattern is invalid",
          line_number);
    }
  }

  bool leading_slash = false;
  if (!cur.front().escaped && cur.front().ch == static_cast<Byte>('/')) {
    leading_slash = true;
    cur = cur.subspan(1U);
    if (cur.empty()) {
      return PolicyResult<CompiledCodeownersPattern>::failure(
          PolicyErrc::codeowners_syntax_error, "empty pattern after '/'",
          line_number);
    }
  }

  // Reject empty '//' segments and '.' or '..' segments.
  bool has_interior_slash = false;
  std::size_t seg_start = 0;
  for (std::size_t i = 0; i <= cur.size(); ++i) {
    const bool at_sep =
        (i == cur.size()) || (!cur[i].escaped && cur[i].ch == '/');
    if (i < cur.size() && !cur[i].escaped && cur[i].ch == '/') {
      has_interior_slash = true;
    }
    if (at_sep) {
      const std::size_t len = i - seg_start;
      if (len == 0U) {
        return PolicyResult<CompiledCodeownersPattern>::failure(
            PolicyErrc::codeowners_syntax_error,
            "empty '//' segment in CODEOWNERS pattern", line_number);
      }
      if (len == 1U && !cur[seg_start].escaped && cur[seg_start].ch == '.') {
        return PolicyResult<CompiledCodeownersPattern>::failure(
            PolicyErrc::codeowners_syntax_error,
            "'.' segment disallowed in CODEOWNERS pattern", line_number);
      }
      if (len == 2U && !cur[seg_start].escaped && cur[seg_start].ch == '.' &&
          !cur[seg_start + 1U].escaped && cur[seg_start + 1U].ch == '.') {
        return PolicyResult<CompiledCodeownersPattern>::failure(
            PolicyErrc::codeowners_syntax_error,
            "'..' segment disallowed in CODEOWNERS pattern", line_number);
      }
      seg_start = i + 1U;
    }
  }

  CompiledCodeownersPattern out;
  out.raw_pattern = std::move(raw_token_bytes);
  out.anchored_to_root = leading_slash || has_interior_slash;
  out.directory_subtree_only = dir_only;
  out.atoms.reserve(cur.size());

  for (std::size_t i = 0; i < cur.size();) {
    if (cur[i].escaped) {
      out.atoms.push_back({PatternAtomKind::literal_byte, cur[i].ch});
      ++i;
      continue;
    }
    if (cur[i].ch == static_cast<Byte>('/')) {
      out.atoms.push_back({PatternAtomKind::path_sep, '/'});
      ++i;
      continue;
    }
    if (cur[i].ch == static_cast<Byte>('?')) {
      out.atoms.push_back({PatternAtomKind::question, '?'});
      ++i;
      continue;
    }
    if (cur[i].ch == static_cast<Byte>('*')) {
      std::size_t run = 1U;
      while (i + run < cur.size() && !cur[i + run].escaped &&
             cur[i + run].ch == static_cast<Byte>('*')) {
        ++run;
      }
      out.atoms.push_back(
          {run >= 2U ? PatternAtomKind::double_star : PatternAtomKind::star,
           '*'});
      i += run;
      continue;
    }
    out.atoms.push_back({PatternAtomKind::literal_byte, cur[i].ch});
    ++i;
  }

  return PolicyResult<CompiledCodeownersPattern>::success(std::move(out));
}

[[nodiscard]] bool match_at_offset(const CompiledCodeownersPattern& pattern,
                                   std::span<const Byte> path,
                                   std::size_t start_offset) noexcept {
  const std::size_t m = pattern.atoms.size();
  const std::size_t n = path.size();

  std::vector<std::uint8_t> row_next2(n + 1U, 0U);
  std::vector<std::uint8_t> row_next(n + 1U, 0U);
  std::vector<std::uint8_t> row_cur(n + 1U, 0U);

  if (!pattern.directory_subtree_only) {
    row_next[n] = 1U;
  } else {
    for (std::size_t j = start_offset; j < n; ++j) {
      if (path[j] == static_cast<Byte>('/')) {
        row_next[j] = 1U;
      }
    }
  }

  for (std::size_t idx = m; idx > 0U; --idx) {
    const std::size_t i = idx - 1U;
    const PatternAtom atom = pattern.atoms[i];
    std::fill(row_cur.begin() + static_cast<std::ptrdiff_t>(start_offset),
              row_cur.end(), 0U);

    for (std::size_t jj = n + 1U; jj > start_offset; --jj) {
      const std::size_t j = jj - 1U;
      bool ok = false;
      switch (atom.kind) {
        case PatternAtomKind::literal_byte:
          ok = (j < n && path[j] == atom.byte && row_next[j + 1U] != 0U);
          break;
        case PatternAtomKind::path_sep:
          ok = (j < n && path[j] == static_cast<Byte>('/') &&
                row_next[j + 1U] != 0U);
          break;
        case PatternAtomKind::question:
          ok = (j < n && path[j] != static_cast<Byte>('/') &&
                row_next[j + 1U] != 0U);
          break;
        case PatternAtomKind::star:
          ok = (row_next[j] != 0U) ||
               (j < n && path[j] != static_cast<Byte>('/') &&
                row_cur[j + 1U] != 0U);
          break;
        case PatternAtomKind::double_star:
          ok = (row_next[j] != 0U) || (j < n && row_cur[j + 1U] != 0U);
          if (!ok && i + 1U < m &&
              pattern.atoms[i + 1U].kind == PatternAtomKind::path_sep) {
            if ((j == start_offset ||
                 path[j - 1U] == static_cast<Byte>('/')) &&
                row_next2[j] != 0U) {
              ok = true;
            }
          }
          break;
      }
      row_cur[j] = ok ? 1U : 0U;
    }

    row_next2.swap(row_next);
    row_next.swap(row_cur);
  }

  return row_next[start_offset] != 0U;
}

struct SectionHeaderState {
  std::string normalized_name{};
  bool optional_section{false};
  std::uint32_t required_approvals{1};
  std::vector<std::string> default_owners{};
};

[[nodiscard]] PolicyResult<SectionHeaderState> parse_section_header(
    std::span<const Byte> line, std::size_t line_no) {
  SectionHeaderState sec;
  std::size_t pos = 0;
  if (line[pos] == static_cast<Byte>('^')) {
    sec.optional_section = true;
    ++pos;
  }
  if (pos >= line.size() || line[pos] != static_cast<Byte>('[')) {
    return PolicyResult<SectionHeaderState>::failure(
        PolicyErrc::codeowners_syntax_error, "expected '[' in section header",
        line_no);
  }
  ++pos;
  const std::size_t name_start = pos;
  while (pos < line.size() && line[pos] != static_cast<Byte>(']')) {
    if (line[pos] == static_cast<Byte>('[')) {
      return PolicyResult<SectionHeaderState>::failure(
          PolicyErrc::codeowners_syntax_error,
          "nested '[' in CODEOWNERS section name", line_no);
    }
    ++pos;
  }
  if (pos >= line.size()) {
    return PolicyResult<SectionHeaderState>::failure(
        PolicyErrc::codeowners_syntax_error, "unclosed '[' in section header",
        line_no);
  }
  std::string_view raw_name(
      reinterpret_cast<const char*>(line.data() + name_start),
      pos - name_start);
  while (!raw_name.empty() &&
         (raw_name.front() == ' ' || raw_name.front() == '\t')) {
    raw_name.remove_prefix(1U);
  }
  while (!raw_name.empty() &&
         (raw_name.back() == ' ' || raw_name.back() == '\t')) {
    raw_name.remove_suffix(1U);
  }
  if (raw_name.empty()) {
    return PolicyResult<SectionHeaderState>::failure(
        PolicyErrc::codeowners_syntax_error, "empty CODEOWNERS section name",
        line_no);
  }
  sec.normalized_name = ascii_lower_section(raw_name);
  ++pos;  // consume ']'

  sec.required_approvals = sec.optional_section ? 0U : 1U;
  if (pos < line.size() && line[pos] == static_cast<Byte>('[')) {
    ++pos;
    const std::size_t cnt_start = pos;
    std::uint32_t count = 0;
    while (pos < line.size() && line[pos] != static_cast<Byte>(']')) {
      if (line[pos] < static_cast<Byte>('0') ||
          line[pos] > static_cast<Byte>('9')) {
        return PolicyResult<SectionHeaderState>::failure(
            PolicyErrc::codeowners_syntax_error,
            "non-numeric section approval count", line_no);
      }
      count = count * 10U + static_cast<std::uint32_t>(line[pos] - '0');
      if (count > 256U) {
        return PolicyResult<SectionHeaderState>::failure(
            PolicyErrc::codeowners_syntax_error,
            "section approval count exceeds 256", line_no);
      }
      ++pos;
    }
    if (pos >= line.size() || pos == cnt_start || count == 0U) {
      return PolicyResult<SectionHeaderState>::failure(
          PolicyErrc::codeowners_syntax_error,
          "invalid [N] approval count in section header", line_no);
    }
    ++pos;  // consume ']'
    if (!sec.optional_section) sec.required_approvals = count;
  }

  while (pos < line.size()) {
    while (pos < line.size() && is_ws(line[pos])) ++pos;
    if (pos >= line.size() || line[pos] == static_cast<Byte>('#')) break;
    const std::size_t tok_start = pos;
    while (pos < line.size() && !is_ws(line[pos])) ++pos;
    const std::string_view tok(
        reinterpret_cast<const char*>(line.data() + tok_start),
        pos - tok_start);
    if (!is_valid_owner_handle(tok)) {
      return PolicyResult<SectionHeaderState>::failure(
          PolicyErrc::codeowners_syntax_error,
          "invalid default owner handle in section header", line_no);
    }
    sec.default_owners.emplace_back(tok);
  }
  return PolicyResult<SectionHeaderState>::success(std::move(sec));
}

}  // namespace

FrozenGroupMembershipSnapshot::FrozenGroupMembershipSnapshot(
    std::uint64_t snapshot_epoch) noexcept
    : snapshot_epoch_(snapshot_epoch) {}

PolicyError FrozenGroupMembershipSnapshot::bind_user_handle(
    std::string_view handle_or_email, const Digest256& principal_id) {
  if (!is_valid_owner_handle(handle_or_email) ||
      format::detail::all_zero(principal_id)) {
    return {PolicyErrc::invalid_argument, 0,
            "invalid user handle/email or zero principal_id"};
  }
  users_[std::string(handle_or_email)] = principal_id;
  return {};
}

PolicyError FrozenGroupMembershipSnapshot::bind_group_members(
    std::string_view group_handle,
    std::span<const Digest256> member_principals) {
  if (group_handle.size() < 2U || group_handle.front() != '@' ||
      !is_valid_owner_handle(group_handle)) {
    return {PolicyErrc::invalid_argument, 0, "invalid @group handle"};
  }
  std::set<Digest256> members;
  for (const auto& pid : member_principals) {
    if (format::detail::all_zero(pid)) {
      return {PolicyErrc::invalid_argument, 0, "zero member principal_id"};
    }
    members.insert(pid);
  }
  groups_[std::string(group_handle)] = std::move(members);
  return {};
}

std::set<Digest256> FrozenGroupMembershipSnapshot::resolve_owner_token(
    std::string_view owner_token) const {
  std::set<Digest256> out;
  const std::string key(owner_token);
  if (const auto uit = users_.find(key); uit != users_.end()) {
    out.insert(uit->second);
  }
  if (const auto git = groups_.find(key); git != groups_.end()) {
    out.insert(git->second.begin(), git->second.end());
  }
  return out;
}

Digest256 FrozenGroupMembershipSnapshot::compute_snapshot_digest() const {
  platform::crypto::Blake3Hasher h;
  h.update(kGroupSnapDomain);
  h.update_le64(snapshot_epoch_);
  h.update_le32(static_cast<std::uint32_t>(users_.size()));
  for (const auto& [handle, pid] : users_) {
    h.update_le16(static_cast<std::uint16_t>(handle.size()));
    h.update(handle);
    h.update(pid);
  }
  h.update_le32(static_cast<std::uint32_t>(groups_.size()));
  for (const auto& [gname, members] : groups_) {
    h.update_le16(static_cast<std::uint16_t>(gname.size()));
    h.update(gname);
    h.update_le32(static_cast<std::uint32_t>(members.size()));
    for (const auto& pid : members) h.update(pid);
  }
  return h.finalize();
}

PolicyResult<CompiledCodeownersPattern> compile_codeowners_pattern(
    std::span<const Byte> raw_pattern, std::size_t line_number) {
  if (raw_pattern.empty()) {
    return PolicyResult<CompiledCodeownersPattern>::failure(
        PolicyErrc::codeowners_syntax_error, "empty pattern", line_number);
  }
  std::vector<RawPatChar> chars;
  chars.reserve(raw_pattern.size());
  for (std::size_t i = 0; i < raw_pattern.size();) {
    if (raw_pattern[i] == 0U) {
      return PolicyResult<CompiledCodeownersPattern>::failure(
          PolicyErrc::codeowners_syntax_error, "NUL byte in pattern",
          line_number);
    }
    if (raw_pattern[i] == static_cast<Byte>('\\')) {
      if (i + 1U >= raw_pattern.size()) {
        return PolicyResult<CompiledCodeownersPattern>::failure(
            PolicyErrc::codeowners_syntax_error, "trailing '\\' in pattern",
            line_number);
      }
      chars.push_back({raw_pattern[i + 1U], true});
      i += 2U;
    } else {
      chars.push_back({raw_pattern[i], false});
      ++i;
    }
  }
  return compile_raw_pattern_chars(
      chars, Bytes(raw_pattern.begin(), raw_pattern.end()), line_number);
}

bool match_codeowners_pattern(
    const CompiledCodeownersPattern& pattern,
    std::span<const Byte> repo_relative_path) noexcept {
  if (!format::w6::is_valid_hfcm_scope_path(repo_relative_path)) {
    return false;
  }
  if (match_at_offset(pattern, repo_relative_path, 0U)) {
    return true;
  }
  if (pattern.anchored_to_root) {
    return false;
  }
  for (std::size_t i = 0; i + 1U < repo_relative_path.size(); ++i) {
    if (repo_relative_path[i] == static_cast<Byte>('/')) {
      if (match_at_offset(pattern, repo_relative_path, i + 1U)) {
        return true;
      }
    }
  }
  return false;
}

PolicyResult<CompiledCodeownersFileV21> parse_codeowners_file(
    std::span<const Byte> raw_bytes, std::span<const Byte> source_path) {
  for (const Byte b : raw_bytes) {
    if (b == 0U) {
      return PolicyResult<CompiledCodeownersFileV21>::failure(
          PolicyErrc::codeowners_syntax_error, "NUL byte in CODEOWNERS file",
          1U);
    }
  }

  CompiledCodeownersFileV21 compiled;
  compiled.canonical_source_path.assign(source_path.begin(), source_path.end());
  compiled.raw_content_digest = platform::crypto::blake3_256(raw_bytes);

  SectionHeaderState active_section{"", false, 1U, {}};

  std::size_t line_no = 0U;
  std::size_t line_start = 0U;
  while (line_start <= raw_bytes.size()) {
    std::size_t line_end = line_start;
    while (line_end < raw_bytes.size() &&
           raw_bytes[line_end] != static_cast<Byte>('\n')) {
      ++line_end;
    }
    ++line_no;

    std::span<const Byte> line =
        raw_bytes.subspan(line_start, line_end - line_start);
    if (!line.empty() && line.back() == static_cast<Byte>('\r')) {
      line = line.first(line.size() - 1U);
    }
    line_start = line_end + 1U;

    std::size_t p = 0U;
    while (p < line.size() && is_ws(line[p])) ++p;
    if (p >= line.size() || line[p] == static_cast<Byte>('#')) {
      continue;
    }
    line = line.subspan(p);

    if (line.front() == static_cast<Byte>('[') ||
        (line.size() >= 2U && line[0] == static_cast<Byte>('^') &&
         line[1] == static_cast<Byte>('['))) {
      auto sec = parse_section_header(line, line_no);
      if (!sec) {
        return PolicyResult<CompiledCodeownersFileV21>::failure(
            sec.error().code, sec.error().detail, sec.error().line_number);
      }
      active_section = std::move(sec.value());
      continue;
    }

    // Parse pattern token with '\' escapes.
    std::vector<RawPatChar> pat_chars;
    std::size_t pos = 0U;
    while (pos < line.size() && !is_ws(line[pos])) {
      if (line[pos] == static_cast<Byte>('\\')) {
        if (pos + 1U >= line.size()) {
          return PolicyResult<CompiledCodeownersFileV21>::failure(
              PolicyErrc::codeowners_syntax_error,
              "trailing '\\' in CODEOWNERS rule", line_no);
        }
        pat_chars.push_back({line[pos + 1U], true});
        pos += 2U;
      } else {
        pat_chars.push_back({line[pos], false});
        ++pos;
      }
    }
    Bytes raw_pat_bytes(line.begin(),
                        line.begin() + static_cast<std::ptrdiff_t>(pos));
    auto pat =
        compile_raw_pattern_chars(pat_chars, std::move(raw_pat_bytes), line_no);
    if (!pat) {
      return PolicyResult<CompiledCodeownersFileV21>::failure(
          pat.error().code, pat.error().detail, pat.error().line_number);
    }

    std::vector<std::string> owners;
    while (pos < line.size()) {
      while (pos < line.size() && is_ws(line[pos])) ++pos;
      if (pos >= line.size() || line[pos] == static_cast<Byte>('#')) break;
      const std::size_t o_start = pos;
      while (pos < line.size() && !is_ws(line[pos])) ++pos;
      const std::string_view otok(
          reinterpret_cast<const char*>(line.data() + o_start), pos - o_start);
      if (!is_valid_owner_handle(otok)) {
        return PolicyResult<CompiledCodeownersFileV21>::failure(
            PolicyErrc::codeowners_syntax_error,
            "invalid owner handle in CODEOWNERS rule", line_no);
      }
      owners.emplace_back(otok);
    }
    if (owners.empty() && !active_section.default_owners.empty()) {
      owners = active_section.default_owners;
    }

    CodeownersRuleV21 rule;
    rule.line_number = line_no;
    rule.section_name = active_section.normalized_name;
    rule.optional_section = active_section.optional_section;
    rule.required_approvals = active_section.required_approvals;
    rule.pattern = std::move(pat.value());
    rule.owner_handles = std::move(owners);
    compiled.rules.push_back(std::move(rule));

    if (line_end >= raw_bytes.size()) break;
  }

  return PolicyResult<CompiledCodeownersFileV21>::success(std::move(compiled));
}

PolicyResult<PathOwnershipEvaluation> evaluate_codeowners_for_path(
    const CompiledCodeownersFileV21& compiled,
    const FrozenGroupMembershipSnapshot& groups,
    std::span<const Byte> repo_relative_path) {
  if (!format::w6::is_valid_hfcm_scope_path(repo_relative_path)) {
    return PolicyResult<PathOwnershipEvaluation>::failure(
        PolicyErrc::invalid_repo_path,
        "invalid repository-relative path for CODEOWNERS evaluation");
  }

  // Last-matching rule wins within each section (preserved in section order).
  std::vector<std::string> section_order;
  std::map<std::string, const CodeownersRuleV21*> winning_by_section;

  for (const auto& rule : compiled.rules) {
    if (match_codeowners_pattern(rule.pattern, repo_relative_path)) {
      if (winning_by_section.find(rule.section_name) ==
          winning_by_section.end()) {
        section_order.push_back(rule.section_name);
      }
      winning_by_section[rule.section_name] = &rule;
    }
  }

  PathOwnershipEvaluation eval;
  eval.path.assign(repo_relative_path.begin(), repo_relative_path.end());
  eval.matched_any_rule = !winning_by_section.empty();

  for (const auto& sec_name : section_order) {
    const CodeownersRuleV21* win = winning_by_section[sec_name];
    if (win->owner_handles.empty()) {
      // Explicit unowned override rule clears ownership in this section.
      continue;
    }
    SectionOwnershipRequirement req;
    req.section_name = win->section_name;
    req.winning_rule_line = win->line_number;
    req.optional_section = win->optional_section;
    req.required_approvals = win->optional_section ? 0U : win->required_approvals;
    req.owner_handles = win->owner_handles;
    for (const auto& handle : win->owner_handles) {
      const auto resolved = groups.resolve_owner_token(handle);
      req.eligible_principals.insert(resolved.begin(), resolved.end());
    }
    eval.active_requirements.push_back(std::move(req));
  }

  return PolicyResult<PathOwnershipEvaluation>::success(std::move(eval));
}

bool is_canonical_codeowners_location(
    std::span<const Byte> repo_relative_path) noexcept {
  const std::string_view sv(
      reinterpret_cast<const char*>(repo_relative_path.data()),
      repo_relative_path.size());
  return sv == ".gitlab/CODEOWNERS" || sv == "CODEOWNERS" ||
         sv == "docs/CODEOWNERS";
}

PolicyResult<std::optional<CompiledCodeownersFileV21>>
load_trusted_target_codeowners(const tree::HfdtTreeStore& tree_store,
                               const Digest256& trusted_target_tree_id,
                               const PolicyBlobReader& read_blob) {
  if (format::detail::all_zero(trusted_target_tree_id) || !read_blob) {
    return PolicyResult<std::optional<CompiledCodeownersFileV21>>::failure(
        PolicyErrc::invalid_argument,
        "invalid trusted_target_tree_id or blob reader");
  }
  static constexpr std::array<std::string_view, 3> kLocations{
      ".gitlab/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"};

  for (const std::string_view loc : kLocations) {
    const auto ent = tree_store.lookup_path(trusted_target_tree_id, loc);
    if (!ent) {
      return PolicyResult<std::optional<CompiledCodeownersFileV21>>::failure(
          PolicyErrc::format_invalid, "HFDT lookup failed on trusted target");
    }
    if (!ent.value().has_value()) continue;
    if (ent.value()->entry_kind != format::w6::HfdtEntryKind::file) {
      return PolicyResult<std::optional<CompiledCodeownersFileV21>>::failure(
          PolicyErrc::codeowners_syntax_error,
          "CODEOWNERS path on trusted target is not a regular file");
    }
    const auto blob = read_blob(ent.value()->target_digest);
    if (!blob) {
      return PolicyResult<std::optional<CompiledCodeownersFileV21>>::failure(
          PolicyErrc::missing_codeowners_blob, blob.error().detail);
    }
    const std::span<const Byte> loc_bytes(
        reinterpret_cast<const Byte*>(loc.data()), loc.size());
    auto parsed = parse_codeowners_file(blob.value(), loc_bytes);
    if (!parsed) {
      return PolicyResult<std::optional<CompiledCodeownersFileV21>>::failure(
          parsed.error().code, parsed.error().detail,
          parsed.error().line_number);
    }
    return PolicyResult<std::optional<CompiledCodeownersFileV21>>::success(
        std::make_optional(std::move(parsed.value())));
  }

  return PolicyResult<std::optional<CompiledCodeownersFileV21>>::success(
      std::nullopt);
}

}  // namespace harnessfs::git::policy
