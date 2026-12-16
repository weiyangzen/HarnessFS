#include <harnessfs/git/receive/ref_validation.hpp>

#include <algorithm>
#include <unordered_set>

namespace harnessfs::git::receive {

RefValidationError validate_receive_ref_name(std::string_view ref_name,
                                             bool allow_internal_namespace) {
  if (ref_name.size() < 6U || ref_name.size() > 1024U) {
    return {RefValidationErrc::empty_or_too_long, std::string(ref_name), {}};
  }
  if (!ref_name.starts_with("refs/")) {
    return {RefValidationErrc::missing_refs_prefix, std::string(ref_name), {}};
  }
  if (!allow_internal_namespace &&
      (ref_name == "refs/hfs-internal" ||
       ref_name.starts_with(kReservedInternalRefPrefix))) {
    return {RefValidationErrc::reserved_internal_namespace,
            std::string(ref_name),
            {}};
  }
  if (ref_name.back() == '/') {
    return {RefValidationErrc::trailing_or_empty_slash_component,
            std::string(ref_name),
            {}};
  }
  if (ref_name.find("..") != std::string_view::npos ||
      ref_name.find("@{") != std::string_view::npos) {
    return {RefValidationErrc::double_dot_or_at_brace,
            std::string(ref_name),
            {}};
  }

  for (const char ch : ref_name) {
    const auto b = static_cast<unsigned char>(ch);
    if (b <= 0x20U || b == 0x7FU || ch == '~' || ch == '^' || ch == ':' ||
        ch == '?' || ch == '*' || ch == '[' || ch == '\\') {
      return {RefValidationErrc::forbidden_control_or_glob_char,
              std::string(ref_name),
              {}};
    }
  }

  // Enforce component-level git-check-ref-format rules:
  // - >= 2 slashes for standard receive-pack hierarchy (refs/<ns>/<name>) OR
  //   non-empty component(s) after "refs/"
  // - no empty "//" component
  // - no component starting with '.'
  // - no component ending with ".lock"
  // - no single "@" component
  std::size_t comp_start = 0U;
  std::size_t component_count = 0U;
  for (std::size_t i = 0U; i <= ref_name.size(); ++i) {
    if (i == ref_name.size() || ref_name[i] == '/') {
      const std::size_t len = i - comp_start;
      if (len == 0U) {
        return {RefValidationErrc::trailing_or_empty_slash_component,
                std::string(ref_name),
                {}};
      }
      const std::string_view comp = ref_name.substr(comp_start, len);
      if (comp.front() == '.') {
        return {RefValidationErrc::leading_dot_in_component,
                std::string(ref_name),
                {}};
      }
      if (comp.ends_with(".lock")) {
        return {RefValidationErrc::dot_lock_component,
                std::string(ref_name),
                {}};
      }
      if (comp == "@") {
        return {RefValidationErrc::forbidden_control_or_glob_char,
                std::string(ref_name),
                {}};
      }
      ++component_count;
      comp_start = i + 1U;
    }
  }

  if (component_count < 3U) {
    // Require qualified refs/<namespace>/<name> (reject bare single-level
    // refs/foo without namespace category on receive-pack).
    return {RefValidationErrc::missing_refs_prefix, std::string(ref_name), {}};
  }

  const std::span<const Byte> raw_bytes(
      reinterpret_cast<const Byte*>(ref_name.data()), ref_name.size());
  if (!format::w6::is_valid_git_ref_name(raw_bytes)) {
    return {RefValidationErrc::forbidden_control_or_glob_char,
            std::string(ref_name),
            {}};
  }
  return {};
}

RefValidationError validate_post_txn_ref_hierarchy(
    std::span<const publication::LiveRefRecordV21> current_live_refs,
    std::span<const ProposedRefMutation> proposed_mutations) {
  std::unordered_set<std::string> seen_in_batch;
  for (const auto& m : proposed_mutations) {
    if (!seen_in_batch.insert(m.ref_name).second) {
      return {RefValidationErrc::duplicate_ref_in_batch, m.ref_name, m.ref_name};
    }
  }

  std::map<Bytes, publication::LiveRefRecordV21> projected;
  for (const auto& live : current_live_refs) {
    projected.emplace(live.ref_name, live);
  }

  // Apply deletions first so atomic replace (delete refs/heads/a + create
  // refs/heads/a/b) succeeds cleanly without false prefix conflict!
  for (const auto& m : proposed_mutations) {
    if (m.is_delete) {
      const Bytes key(reinterpret_cast<const Byte*>(m.ref_name.data()),
                      reinterpret_cast<const Byte*>(m.ref_name.data()) +
                          m.ref_name.size());
      projected.erase(key);
    }
  }

  for (const auto& m : proposed_mutations) {
    if (!m.is_delete) {
      const Bytes key(reinterpret_cast<const Byte*>(m.ref_name.data()),
                      reinterpret_cast<const Byte*>(m.ref_name.data()) +
                          m.ref_name.size());
      publication::LiveRefRecordV21 dummy;
      dummy.ref_name = key;
      projected[key] = std::move(dummy);
    }
  }

  if (!publication::has_ref_hierarchy_prefix_conflict(projected)) {
    return {};
  }

  // Locate exact conflicting pair for diagnostic precision.
  for (auto it = projected.begin(); it != projected.end(); ++it) {
    auto nxt = std::next(it);
    if (nxt == projected.end()) break;
    const auto& a = it->first;
    const auto& b = nxt->first;
    if (b.size() > a.size() && std::equal(a.begin(), a.end(), b.begin()) &&
        b[a.size()] == static_cast<Byte>('/')) {
      return {RefValidationErrc::file_directory_prefix_conflict,
              std::string(reinterpret_cast<const char*>(b.data()), b.size()),
              std::string(reinterpret_cast<const char*>(a.data()), a.size())};
    }
  }
  return {RefValidationErrc::file_directory_prefix_conflict, {}, {}};
}

}  // namespace harnessfs::git::receive
