#include <harnessfs/git/oid/git_projection.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_set>

namespace harnessfs::git::oid {
namespace {

inline constexpr std::array<Byte, 4> kEmptyDirSidecarMagic{'H', 'F', 'E', 'D'};
inline constexpr std::string_view kGitWireDigestDomain = format::w6::domain_tag("HFS-GIT-WIRE-v2.1");
inline constexpr std::string_view kEmptyDirSidecarDomain = format::w6::domain_tag("HFS-EMPTYDIR-SIDECAR-v2.1");
inline constexpr std::string_view kGitEnvelopeDomain = format::w6::domain_tag("HFS-GIT-ENV-v2.1");

[[nodiscard]] Bytes join_rel_path(std::span<const Byte> prefix, std::span<const Byte> name) {
  if (prefix.empty()) return Bytes(name.begin(), name.end());
  Bytes out;
  out.reserve(prefix.size() + 1U + name.size());
  out.insert(out.end(), prefix.begin(), prefix.end());
  out.push_back(static_cast<Byte>('/'));
  out.insert(out.end(), name.begin(), name.end());
  return out;
}

[[nodiscard]] bool valid_identity_token(std::string_view s) noexcept {
  if (s.empty()) return false;
  for (const char c : s) {
    if (c == '\0' || c == '\n' || c == '\r' || c == '<' || c == '>') return false;
  }
  return true;
}

[[nodiscard]] OidResult<std::string> format_identity_line(std::string_view role, const GitIdentityLine& id) {
  if (!valid_identity_token(id.name) || !valid_identity_token(id.email) ||
      id.tz_offset_minutes < -1440 || id.tz_offset_minutes > 1440) {
    return OidResult<std::string>::failure(GitOidErrc::malformed_git_envelope);
  }
  const char sign = id.tz_offset_minutes < 0 ? '-' : '+';
  const int abs_m = std::abs(static_cast<int>(id.tz_offset_minutes));
  char tz_buf[16]{};
  std::snprintf(tz_buf, sizeof(tz_buf), "%c%02d%02d", sign, abs_m / 60, abs_m % 60);
  std::string line;
  line.reserve(role.size() + id.name.size() + id.email.size() + 32U);
  line.append(role);
  line.push_back(' ');
  line.append(id.name);
  line.append(" <");
  line.append(id.email);
  line.append("> ");
  line.append(std::to_string(id.timestamp_s));
  line.push_back(' ');
  line.append(tz_buf);
  line.push_back('\n');
  return OidResult<std::string>::success(std::move(line));
}

[[nodiscard]] OidResult<GitIdentityLine> parse_identity_value(std::string_view val) {
  const std::size_t lt = val.find(" <");
  const std::size_t gt = val.rfind("> ");
  if (lt == std::string_view::npos || gt == std::string_view::npos || gt <= lt + 2U) {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  GitIdentityLine out;
  out.name = std::string(val.substr(0, lt));
  out.email = std::string(val.substr(lt + 2U, gt - (lt + 2U)));
  if (!valid_identity_token(out.name) || !valid_identity_token(out.email)) {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  const std::string_view tail = val.substr(gt + 2U);
  const std::size_t sp = tail.find(' ');
  if (sp == std::string_view::npos || sp == 0U || sp + 6U != tail.size()) {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  const std::string ts_str(tail.substr(0, sp));
  char* endp = nullptr;
  out.timestamp_s = std::strtoll(ts_str.c_str(), &endp, 10);
  if (endp == nullptr || *endp != '\0') {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  const std::string_view tz = tail.substr(sp + 1U);
  if ((tz[0] != '+' && tz[0] != '-') || !std::all_of(tz.begin() + 1, tz.end(),
                   [](char c) { return c >= '0' && c <= '9'; })) {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  const int hh = (tz[1] - '0') * 10 + (tz[2] - '0');
  const int mm = (tz[3] - '0') * 10 + (tz[4] - '0');
  if (hh > 24 || mm >= 60 || (hh == 24 && mm != 0)) {
    return OidResult<GitIdentityLine>::failure(GitOidErrc::malformed_git_envelope);
  }
  const int total_m = hh * 60 + mm;
  out.tz_offset_minutes = static_cast<std::int16_t>(tz[0] == '-' ? -total_m : total_m);
  return OidResult<GitIdentityLine>::success(std::move(out));
}

[[nodiscard]] GitSignatureFlavor classify_signature_text(std::string_view text) noexcept {
  if (text.find("-----BEGIN PGP SIGNATURE-----") != std::string_view::npos &&
      text.find("-----END PGP SIGNATURE-----") != std::string_view::npos) {
    return GitSignatureFlavor::pgp;
  }
  if (text.find("-----BEGIN SSH SIGNATURE-----") != std::string_view::npos &&
      text.find("-----END SSH SIGNATURE-----") != std::string_view::npos) {
    return GitSignatureFlavor::ssh;
  }
  if (text.find("-----BEGIN SIGNED MESSAGE-----") != std::string_view::npos &&
      text.find("-----END SIGNED MESSAGE-----") != std::string_view::npos) {
    return GitSignatureFlavor::x509;
  }
  return GitSignatureFlavor::none;
}

[[nodiscard]] std::optional<std::size_t> find_tag_signature_offset(
    std::string_view msg_and_sig, GitSignatureFlavor& flavor_out) noexcept {
  static constexpr std::array<
      std::pair<std::string_view, GitSignatureFlavor>, 3>
      kMarkers{{
          {"-----BEGIN PGP SIGNATURE-----", GitSignatureFlavor::pgp},
          {"-----BEGIN SSH SIGNATURE-----", GitSignatureFlavor::ssh},
          {"-----BEGIN SIGNED MESSAGE-----", GitSignatureFlavor::x509}, }};
  for (const auto& [marker, flv] : kMarkers) {
    const std::size_t pos = msg_and_sig.find(marker);
    if (pos != std::string_view::npos && (pos == 0U || msg_and_sig[pos - 1U] == '\n')) {
      if (classify_signature_text(msg_and_sig.substr(pos)) == flv) {
        flavor_out = flv;
        return pos;
      }
    }
  }
  flavor_out = GitSignatureFlavor::none;
  return std::nullopt;
}

[[nodiscard]] Digest256 compute_envelope_digest(GitObjectKind kind, format::w6::GitOidAlg alg,
    std::span<const Byte> raw_body) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kGitEnvelopeDomain);
  const std::array<Byte, 2> tags{static_cast<Byte>(kind), static_cast<Byte>(alg)};
  h.update(tags);
  h.update_le64(raw_body.size());
  h.update(raw_body);
  return h.finalize();
}

[[nodiscard]] std::unordered_set<std::string> parse_gitmodules_paths(std::span<const Byte> payload) {
  std::unordered_set<std::string> paths;
  const std::string_view text(reinterpret_cast<const char*>(payload.data()), payload.size());
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t eol = text.find('\n', pos);
    std::string_view line = eol == std::string_view::npos ? text.substr(pos)
                                      : text.substr(pos, eol - pos);
    pos = eol == std::string_view::npos ? text.size() : eol + 1U;
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r')) {
      line.remove_prefix(1);
    }
    while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r')) {
      line.remove_suffix(1);
    }
    if (line.starts_with("path")) {
      std::string_view rest = line.substr(4);
      while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
        rest.remove_prefix(1);
      }
      if (!rest.empty() && rest.front() == '=') {
        rest.remove_prefix(1);
        while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
          rest.remove_prefix(1);
        }
        if (!rest.empty()) paths.emplace(rest);
      }
    }
  }
  return paths;
}

}  // namespace

bool git_tree_entry_less(std::span<const Byte> name_a, format::w6::HfdtEntryKind kind_a,
                         std::span<const Byte> name_b, format::w6::HfdtEntryKind kind_b) noexcept {
  const std::size_t common = std::min(name_a.size(), name_b.size());
  if (common != 0U) {
    const int cmp = std::memcmp(name_a.data(), name_b.data(), common);
    if (cmp != 0) return cmp < 0;
  }
  if (name_a.size() == name_b.size()) return false;
  const unsigned char ca = common < name_a.size()
          ? static_cast<unsigned char>(name_a[common])
          : (kind_a == format::w6::HfdtEntryKind::dir
                 ? static_cast<unsigned char>('/')
                 : 0U);
  const unsigned char cb = common < name_b.size()
          ? static_cast<unsigned char>(name_b[common])
          : (kind_b == format::w6::HfdtEntryKind::dir
                 ? static_cast<unsigned char>('/')
                 : 0U);
  return ca < cb;
}

OidResult<Sha1Digest> compute_git_sha1_object_oid(GitObjectKind kind, std::span<const Byte> body) noexcept {
  std::string hdr = std::string(git_object_kind_name(kind)) + " " + std::to_string(body.size());
  hdr.push_back('\0');
  Sha1DcHasher h;
  h.update(hdr);
  h.update(body);
  const auto out = h.finalize();
  if (out.detection.collision_detected) {
    return OidResult<Sha1Digest>::failure(GitOidErrc::sha1_collision_detected, out.detection);
  }
  Sha1DcDetectionInfo body_det{};
  if (Sha1DcHasher::inspect_aligned_block_pair(body, &body_det)) {
    return OidResult<Sha1Digest>::failure(GitOidErrc::sha1_collision_detected, body_det);
  }
  return OidResult<Sha1Digest>::success(out.standard_sha1);
}

OidResult<Digest256> compute_git_sha256_object_oid(GitObjectKind kind, std::span<const Byte> body) noexcept {
  auto h_res = platform::crypto::Sha256Hasher::create();
  if (!h_res) return OidResult<Digest256>::failure(GitOidErrc::crypto_error);
  std::string hdr = std::string(git_object_kind_name(kind)) + " " + std::to_string(body.size());
  hdr.push_back('\0');
  if (!h_res.value().update(std::string_view(hdr)) || !h_res.value().update(body)) {
    return OidResult<Digest256>::failure(GitOidErrc::crypto_error);
  }
  auto fin = h_res.value().finalize();
  if (!fin) return OidResult<Digest256>::failure(GitOidErrc::crypto_error);
  return OidResult<Digest256>::success(fin.value());
}

Digest256 compute_exact_git_wire_digest(GitObjectKind kind, std::span<const Byte> sha1_body,
    std::span<const Byte> sha256_body) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kGitWireDigestDomain);
  const Byte k = static_cast<Byte>(kind);
  h.update(std::span<const Byte>(&k, 1U));
  h.update_le64(sha1_body.size());
  h.update(sha1_body);
  h.update_le64(sha256_body.size());
  h.update(sha256_body);
  return h.finalize();
}

OidResult<Bytes> encode_empty_dir_sidecar(const EmptyDirSidecarV21& sidecar) {
  if (sidecar.empty_dir_paths.size() > 65535U) {
    return OidResult<Bytes>::failure(GitOidErrc::format_error, {}, {format::FormatErrc::size_limit});
  }
  format::Writer w(16U + sidecar.empty_dir_paths.size() * 32U);
  w.u32(static_cast<std::uint32_t>(sidecar.empty_dir_paths.size()));
  for (std::size_t i = 0; i != sidecar.empty_dir_paths.size(); ++i) {
    const auto& p = sidecar.empty_dir_paths[i];
    if (!tree::is_safe_repo_relative_path(p)) return OidResult<Bytes>::failure(GitOidErrc::invalid_argument);
    if (i != 0U) {
      const auto& prev = sidecar.empty_dir_paths[i - 1U];
      if (!std::lexicographical_compare(prev.begin(), prev.end(), p.begin(), p.end())) {
        return OidResult<Bytes>::failure(GitOidErrc::format_error, {}, {format::FormatErrc::noncanonical});
      }
    }
    w.var16(p);
  }
  platform::crypto::Blake3Hasher h;
  h.update(kEmptyDirSidecarDomain);
  h.update(w.bytes());
  const Digest256 expected_digest = h.finalize();
  if (!format::detail::all_zero(sidecar.sidecar_digest) && sidecar.sidecar_digest != expected_digest) {
    return OidResult<Bytes>::failure(GitOidErrc::format_error, {}, {format::FormatErrc::checksum_mismatch});
  }
  return OidResult<Bytes>::success(format::detail::encode_frame(
      kEmptyDirSidecarMagic, format::w6::kForgeV21Version, w.bytes()));
}

OidResult<EmptyDirSidecarV21> decode_empty_dir_sidecar(std::span<const Byte> encoded) {
  auto frame = format::detail::decode_frame(encoded, kEmptyDirSidecarMagic, {2, 1, 1}, 4U * 1024U * 1024U);
  if (!frame) {
    return OidResult<EmptyDirSidecarV21>::failure(GitOidErrc::format_error, {}, frame.error());
  }
  format::detail::Reader r(frame.value().payload);
  std::uint32_t count = 0;
  if (!r.u32(count) || count > 65535U) {
    return OidResult<EmptyDirSidecarV21>::failure(GitOidErrc::format_error, {}, {format::FormatErrc::invalid_field});
  }
  EmptyDirSidecarV21 out;
  out.empty_dir_paths.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    Bytes p;
    if (!r.var16(p, format::w6::kMaxHfcmScopePathBytes) || !tree::is_safe_repo_relative_path(p)) {
      return OidResult<EmptyDirSidecarV21>::failure(
          GitOidErrc::format_error, {}, {format::FormatErrc::invalid_field});
    }
    if (i != 0U) {
      const auto& prev = out.empty_dir_paths.back();
      if (!std::lexicographical_compare(prev.begin(), prev.end(), p.begin(), p.end())) {
        return OidResult<EmptyDirSidecarV21>::failure(
            GitOidErrc::format_error, {}, {format::FormatErrc::noncanonical});
      }
    }
    out.empty_dir_paths.push_back(std::move(p));
  }
  if (r.remaining() != 0U) {
    return OidResult<EmptyDirSidecarV21>::failure(GitOidErrc::format_error, {}, {format::FormatErrc::trailing_bytes});
  }
  platform::crypto::Blake3Hasher h;
  h.update(kEmptyDirSidecarDomain);
  h.update(frame.value().payload);
  out.sidecar_digest = h.finalize();
  return OidResult<EmptyDirSidecarV21>::success(std::move(out));
}

void ExternalGitlinkOidMap::register_pair(const Sha1Digest& sha1, const Digest256& sha256) {
  pairs_.emplace_back(sha1, sha256);
}

std::optional<format::w6::GitOidV21> ExternalGitlinkOidMap::translate(const format::w6::GitOidV21& source,
    format::w6::GitOidAlg target_alg) const {
  if (!format::w6::is_valid_git_oid(source)) return std::nullopt;
  if (source.alg == target_alg) return source;
  for (const auto& [s1, s256] : pairs_) {
    if (source.alg == format::w6::GitOidAlg::sha1 && std::equal(s1.begin(), s1.end(), source.raw.begin())) {
      return make_sha256_git_oid(s256);
    }
    if (source.alg == format::w6::GitOidAlg::sha256 && std::equal(s256.begin(), s256.end(), source.raw.begin())) {
      return make_sha1_git_oid(s1);
    }
  }
  return std::nullopt;
}

OidResult<GitTreeProjectionResult> project_hfdt_tree_to_git(
    const tree::HfdtTreeStore& tree_store, const Digest256& repo_root_tree_id,
    GitObjectBindingTable& binding_table, const GitTreeProjectionOptions& options) {
  if (const auto err = tree_store.validate_directory_trie(repo_root_tree_id, true);
      err.code != format::FormatErrc::none) {
    return OidResult<GitTreeProjectionResult>::failure(GitOidErrc::format_error, {}, err);
  }

  std::unordered_set<std::string> gitmodules_paths;
  if (options.validate_gitmodules_for_gitlinks && options.root_gitmodules_payload.has_value()) {
    gitmodules_paths = parse_gitmodules_paths(*options.root_gitmodules_payload);
  }

  struct DirOut {
    bool empty_for_git{false};
    Sha1Digest sha1_oid{};
    Digest256 sha256_oid{};
    Bytes sha1_body{};
    Bytes sha256_body{};
  };

  std::vector<Bytes> omitted_empty_dirs;
  std::size_t dropped_count = 0;

  struct ExportItem {
    tree::HfdtEntryView view;
    Sha1Digest sha1{};
    Digest256 sha256{};
  };

  std::function<OidResult<DirOut>(const Digest256&, std::span<const Byte>, bool)>
      project_dir = [&](const Digest256& dir_id, std::span<const Byte> prefix, bool is_root) -> OidResult<DirOut> {
    auto entries_res = tree_store.list_entries(dir_id);
    if (!entries_res) {
      return OidResult<DirOut>::failure(GitOidErrc::format_error, {}, entries_res.error());
    }

    std::vector<ExportItem> items;
    items.reserve(entries_res.value().size());

    for (const auto& e : entries_res.value()) {
      const Bytes full_path = join_rel_path(prefix, e.name);
      if (e.entry_kind == format::w6::HfdtEntryKind::file || e.entry_kind == format::w6::HfdtEntryKind::symlink) {
        auto bnd = binding_table.find_by_native(GitObjectKind::blob, e.target_digest);
        if (!bnd.has_value()) return OidResult<DirOut>::failure(GitOidErrc::missing_object_binding);
        items.push_back({e, bnd->sha1_oid, bnd->sha256_oid});
      } else if (e.entry_kind == format::w6::HfdtEntryKind::gitlink) {
        if (!format::w6::is_valid_git_oid(e.target_gitlink)) {
          return OidResult<DirOut>::failure(GitOidErrc::invalid_argument);
        }
        if (options.validate_gitmodules_for_gitlinks) {
          const std::string rel_s(reinterpret_cast<const char*>(full_path.data()), full_path.size());
          if (!options.root_gitmodules_payload.has_value() ||
              gitmodules_paths.find(rel_s) == gitmodules_paths.end()) {
            return OidResult<DirOut>::failure(GitOidErrc::invalid_gitmodules);
          }
        }
        std::optional<format::w6::GitOidV21> g_sha1;
        std::optional<format::w6::GitOidV21> g_sha256;
        if (e.target_gitlink.alg == format::w6::GitOidAlg::sha1) {
          g_sha1 = e.target_gitlink;
          if (options.gitlink_map != nullptr) {
            g_sha256 = options.gitlink_map->translate(e.target_gitlink, format::w6::GitOidAlg::sha256);
          }
        } else {
          g_sha256 = e.target_gitlink;
          if (options.gitlink_map != nullptr) {
            g_sha1 = options.gitlink_map->translate(e.target_gitlink, format::w6::GitOidAlg::sha1);
          }
        }
        if (!g_sha1.has_value() || !g_sha256.has_value()) {
          return OidResult<DirOut>::failure(GitOidErrc::unmapped_gitlink_projection);
        }
        Sha1Digest s1{};
        Digest256 s256{};
        std::copy_n(g_sha1->raw.begin(), 20U, s1.begin());
        std::copy_n(g_sha256->raw.begin(), 32U, s256.begin());
        items.push_back({e, s1, s256});
      } else {
        auto child_res = project_dir(e.target_digest, full_path, false);
        if (!child_res) return child_res;
        if (child_res.value().empty_for_git) {
          if (options.empty_dir_policy == GitEmptyDirExportPolicy::reject_empty_dir) {
            return OidResult<DirOut>::failure(GitOidErrc::empty_directory_rejected);
          }
          if (options.empty_dir_policy == GitEmptyDirExportPolicy::preserve_sidecar) {
            omitted_empty_dirs.push_back(full_path);
          } else {
            ++dropped_count;
          }
          continue;
        }
        items.push_back({e, child_res.value().sha1_oid, child_res.value().sha256_oid});
      }
    }

    if (!is_root && items.empty()) {
      DirOut empty_sub;
      empty_sub.empty_for_git = true;
      return OidResult<DirOut>::success(empty_sub);
    }

    std::sort(items.begin(), items.end(), [](const ExportItem& a, const ExportItem& b) {
                return git_tree_entry_less(a.view.name, a.view.entry_kind, b.view.name, b.view.entry_kind);
              });

    Bytes body_sha1;
    Bytes body_sha256;
    body_sha1.reserve(items.size() * 40U);
    body_sha256.reserve(items.size() * 52U);

    for (const auto& item : items) {
      const std::string_view mode = git_wire_mode_for_entry(item.view.entry_kind, item.view.executable);
      const auto append_prefix = [&](Bytes& dst) {
        dst.insert(dst.end(), reinterpret_cast<const Byte*>(mode.data()),
                   reinterpret_cast<const Byte*>(mode.data()) + mode.size());
        dst.push_back(static_cast<Byte>(' '));
        dst.insert(dst.end(), item.view.name.begin(), item.view.name.end());
        dst.push_back(0U);
      };
      append_prefix(body_sha1);
      body_sha1.insert(body_sha1.end(), item.sha1.begin(), item.sha1.end());

      append_prefix(body_sha256);
      body_sha256.insert(body_sha256.end(), item.sha256.begin(), item.sha256.end());
    }

    auto t_sha1 = compute_git_sha1_object_oid(GitObjectKind::tree, body_sha1);
    if (!t_sha1) return OidResult<DirOut>::failure(t_sha1.error().code, t_sha1.error().collision_info);
    auto t_sha256 = compute_git_sha256_object_oid(GitObjectKind::tree, body_sha256);
    if (!t_sha256) return OidResult<DirOut>::failure(t_sha256.error().code);

    GitObjectBindingV2 tree_bnd;
    tree_bnd.object_kind = GitObjectKind::tree;
    tree_bnd.native_id = dir_id;
    tree_bnd.exact_payload_digest = compute_exact_git_wire_digest(GitObjectKind::tree, body_sha1, body_sha256);
    tree_bnd.logical_bytes = body_sha1.size();
    tree_bnd.sha1_oid = t_sha1.value();
    tree_bnd.sha256_oid = t_sha256.value();
    tree_bnd.object_generation = 1ULL;
    tree_bnd.disclosed_git_warming_bytes = body_sha1.size() + body_sha256.size();

    // Note: distinct HFDT directories that only differed by stripped empty dirs
    // share one Git tree OID; bind the canonical Git tree payload if unbound.
    if (!binding_table.find_by_sha1(tree_bnd.sha1_oid).has_value()) {
      auto reg = binding_table.register_binding(tree_bnd);
      if (!reg) return OidResult<DirOut>::failure(reg.error().code);
    }

    DirOut out;
    out.empty_for_git = false;
    out.sha1_oid = t_sha1.value();
    out.sha256_oid = t_sha256.value();
    out.sha1_body = std::move(body_sha1);
    out.sha256_body = std::move(body_sha256);
    return OidResult<DirOut>::success(std::move(out));
  };

  auto root_res = project_dir(repo_root_tree_id, {}, true);
  if (!root_res) {
    return OidResult<GitTreeProjectionResult>::failure(root_res.error().code, root_res.error().collision_info,
        root_res.error().format_error);
  }

  std::sort(omitted_empty_dirs.begin(), omitted_empty_dirs.end());
  omitted_empty_dirs.erase(std::unique(omitted_empty_dirs.begin(), omitted_empty_dirs.end()),
      omitted_empty_dirs.end());

  GitTreeProjectionResult result;
  result.hfdt_root_id = repo_root_tree_id;
  result.root_sha1_oid = root_res.value().sha1_oid;
  result.root_sha256_oid = root_res.value().sha256_oid;
  result.root_sha1_tree_body = std::move(root_res.value().sha1_body);
  result.root_sha256_tree_body = std::move(root_res.value().sha256_body);
  result.omitted_empty_dirs = omitted_empty_dirs;
  result.dropped_empty_dir_count = dropped_count;

  if (options.empty_dir_policy == GitEmptyDirExportPolicy::preserve_sidecar) {
    EmptyDirSidecarV21 sc;
    sc.empty_dir_paths = omitted_empty_dirs;
    auto enc = encode_empty_dir_sidecar(sc);
    if (!enc) return OidResult<GitTreeProjectionResult>::failure(enc.error().code);
    auto dec = decode_empty_dir_sidecar(enc.value());
    if (!dec) return OidResult<GitTreeProjectionResult>::failure(dec.error().code);
    result.sidecar = std::move(dec.value());
    result.round_trip_git_loss_reported = !omitted_empty_dirs.empty();
  }
  return OidResult<GitTreeProjectionResult>::success(std::move(result));
}

OidResult<Digest256> restore_empty_dirs_from_sidecar(
    tree::HfdtTreeStore& tree_store, const Digest256& imported_root_tree_id,
    const EmptyDirSidecarV21& sidecar) {
  auto verified_sc = encode_empty_dir_sidecar(sidecar);
  if (!verified_sc) return OidResult<Digest256>::failure(verified_sc.error().code);
  Digest256 cur_root = imported_root_tree_id;
  for (const auto& p : sidecar.empty_dir_paths) {
    auto existing = tree_store.lookup_path(cur_root, p);
    if (!existing) {
      return OidResult<Digest256>::failure(GitOidErrc::format_error, {}, existing.error());
    }
    if (existing.value().has_value()) {
      if (existing.value()->entry_kind != format::w6::HfdtEntryKind::dir) {
        return OidResult<Digest256>::failure(GitOidErrc::invalid_argument);
      }
      continue;
    }
    tree::HfdtEntrySpec empty_dir_spec;
    empty_dir_spec.entry_kind = format::w6::HfdtEntryKind::dir;
    empty_dir_spec.executable = 0U;
    empty_dir_spec.target_digest = tree_store.empty_tree_id();
    auto next = tree_store.upsert_path(cur_root, p, empty_dir_spec);
    if (!next) {
      return OidResult<Digest256>::failure(GitOidErrc::format_error, {}, next.error());
    }
    cur_root = next.value();
  }
  return OidResult<Digest256>::success(cur_root);
}

OidResult<Bytes> serialize_git_commit_body(const GitCommitSpec& spec) {
  if (!format::w6::is_valid_git_oid(spec.tree_oid)) return OidResult<Bytes>::failure(GitOidErrc::invalid_argument);
  for (const auto& p : spec.parent_oids) {
    if (!format::w6::is_valid_git_oid(p) || p.alg != spec.tree_oid.alg) {
      return OidResult<Bytes>::failure(GitOidErrc::invalid_argument);
    }
  }
  auto author_ln = format_identity_line("author", spec.author);
  auto committer_ln = format_identity_line("committer", spec.committer);
  if (!author_ln || !committer_ln) return OidResult<Bytes>::failure(GitOidErrc::malformed_git_envelope);

  std::string out;
  out.reserve(256U + spec.message.size());
  out.append("tree ").append(format_git_oid_hex(spec.tree_oid)).push_back('\n');
  for (const auto& p : spec.parent_oids) {
    out.append("parent ").append(format_git_oid_hex(p)).push_back('\n');
  }
  out.append(author_ln.value());
  out.append(committer_ln.value());

  for (const auto& [k, v] : spec.extra_headers) {
    if (k.empty() || k.find_first_of(" \n\r\0") != std::string::npos) {
      return OidResult<Bytes>::failure(GitOidErrc::malformed_git_envelope);
    }
    out.append(k).push_back(' ');
    for (const char ch : v) {
      if (ch == '\0') return OidResult<Bytes>::failure(GitOidErrc::malformed_git_envelope);
      out.push_back(ch);
      if (ch == '\n') out.push_back(' ');
    }
    out.push_back('\n');
  }
  out.push_back('\n');

  Bytes result(reinterpret_cast<const Byte*>(out.data()), reinterpret_cast<const Byte*>(out.data()) + out.size());
  result.insert(result.end(), spec.message.begin(), spec.message.end());
  return OidResult<Bytes>::success(std::move(result));
}

OidResult<GitCommitSpec> parse_git_commit_body(format::w6::GitOidAlg expected_alg, std::span<const Byte> raw_body) {
  const std::string_view sv(reinterpret_cast<const char*>(raw_body.data()), raw_body.size());
  GitCommitSpec spec;
  bool has_tree = false;
  bool has_author = false;
  bool has_committer = false;

  std::size_t pos = 0;
  while (pos < sv.size()) {
    const std::size_t eol = sv.find('\n', pos);
    if (eol == std::string_view::npos) return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
    if (eol == pos) {
      pos = eol + 1U;
      break;
    }
    const std::string_view first_line = sv.substr(pos, eol - pos);
    const std::size_t sp = first_line.find(' ');
    if (sp == std::string_view::npos || sp == 0U) {
      return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
    }
    const std::string key(first_line.substr(0, sp));
    std::string val(first_line.substr(sp + 1U));
    pos = eol + 1U;

    while (pos < sv.size() && sv[pos] == ' ') {
      const std::size_t cont_eol = sv.find('\n', pos);
      if (cont_eol == std::string_view::npos) {
        return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
      }
      val.push_back('\n');
      val.append(sv.substr(pos + 1U, cont_eol - (pos + 1U)));
      pos = cont_eol + 1U;
    }

    if (key == "tree" && !has_tree) {
      auto oid = parse_git_oid_hex(val);
      if (!oid || oid.value().alg != expected_alg) {
        return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
      }
      spec.tree_oid = std::move(oid.value());
      has_tree = true;
    } else if (key == "parent") {
      auto oid = parse_git_oid_hex(val);
      if (!oid || oid.value().alg != expected_alg) {
        return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
      }
      spec.parent_oids.push_back(std::move(oid.value()));
    } else if (key == "author" && !has_author) {
      auto id = parse_identity_value(val);
      if (!id) return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
      spec.author = std::move(id.value());
      has_author = true;
    } else if (key == "committer" && !has_committer) {
      auto id = parse_identity_value(val);
      if (!id) return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
      spec.committer = std::move(id.value());
      has_committer = true;
    } else {
      spec.extra_headers.emplace_back(key, std::move(val));
    }
  }

  if (!has_tree || !has_author || !has_committer) {
    return OidResult<GitCommitSpec>::failure(GitOidErrc::malformed_git_envelope);
  }
  spec.message.assign(raw_body.begin() + static_cast<std::ptrdiff_t>(pos), raw_body.end());
  return OidResult<GitCommitSpec>::success(std::move(spec));
}

OidResult<Bytes> serialize_git_tag_body(const GitTagSpec& spec) {
  if (!format::w6::is_valid_git_oid(spec.target_oid) || spec.tag_name.empty() ||
      spec.tag_name.find_first_of(" \n\r\0") != std::string::npos) {
    return OidResult<Bytes>::failure(GitOidErrc::malformed_git_envelope);
  }
  std::string out;
  out.reserve(192U + spec.message_and_signature.size());
  out.append("object ").append(format_git_oid_hex(spec.target_oid)).push_back('\n');
  out.append("type ").append(git_object_kind_name(spec.target_kind)).push_back('\n');
  out.append("tag ").append(spec.tag_name).push_back('\n');
  if (spec.tagger.has_value()) {
    auto tagger_ln = format_identity_line("tagger", *spec.tagger);
    if (!tagger_ln) return OidResult<Bytes>::failure(GitOidErrc::malformed_git_envelope);
    out.append(tagger_ln.value());
  }
  out.push_back('\n');

  Bytes result(reinterpret_cast<const Byte*>(out.data()), reinterpret_cast<const Byte*>(out.data()) + out.size());
  result.insert(result.end(), spec.message_and_signature.begin(), spec.message_and_signature.end());
  return OidResult<Bytes>::success(std::move(result));
}

OidResult<GitTagSpec> parse_git_tag_body(format::w6::GitOidAlg expected_alg, std::span<const Byte> raw_body) {
  const std::string_view sv(reinterpret_cast<const char*>(raw_body.data()), raw_body.size());
  GitTagSpec spec;
  bool has_object = false;
  bool has_type = false;
  bool has_tag = false;

  std::size_t pos = 0;
  while (pos < sv.size()) {
    const std::size_t eol = sv.find('\n', pos);
    if (eol == std::string_view::npos) return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
    if (eol == pos) {
      pos = eol + 1U;
      break;
    }
    const std::string_view line = sv.substr(pos, eol - pos);
    const std::size_t sp = line.find(' ');
    if (sp == std::string_view::npos) return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
    const std::string_view key = line.substr(0, sp);
    const std::string_view val = line.substr(sp + 1U);
    pos = eol + 1U;

    if (key == "object" && !has_object) {
      auto oid = parse_git_oid_hex(val);
      if (!oid || oid.value().alg != expected_alg) {
        return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
      }
      spec.target_oid = std::move(oid.value());
      has_object = true;
    } else if (key == "type" && !has_type) {
      if (val == "commit") spec.target_kind = GitObjectKind::commit;
      else if (val == "tree") spec.target_kind = GitObjectKind::tree;
      else if (val == "blob") spec.target_kind = GitObjectKind::blob;
      else if (val == "tag") spec.target_kind = GitObjectKind::tag;
      else {
        return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
      }
      has_type = true;
    } else if (key == "tag" && !has_tag) {
      if (val.empty()) return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
      spec.tag_name = std::string(val);
      has_tag = true;
    } else if (key == "tagger" && !spec.tagger.has_value()) {
      auto id = parse_identity_value(val);
      if (!id) return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
      spec.tagger = std::move(id.value());
    } else {
      return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
    }
  }

  if (!has_object || !has_type || !has_tag) return OidResult<GitTagSpec>::failure(GitOidErrc::malformed_git_envelope);
  spec.message_and_signature.assign(raw_body.begin() + static_cast<std::ptrdiff_t>(pos), raw_body.end());
  return OidResult<GitTagSpec>::success(std::move(spec));
}

OidResult<PreservedGitEnvelope> SignedGitEnvelopeStore::ingest_raw_commit(
    format::w6::GitOidAlg alg, std::span<const Byte> raw_commit_body) {
  auto parsed = parse_git_commit_body(alg, raw_commit_body);
  if (!parsed) return OidResult<PreservedGitEnvelope>::failure(parsed.error().code);

  format::w6::GitOidV21 oid;
  if (alg == format::w6::GitOidAlg::sha1) {
    auto s1 = compute_git_sha1_object_oid(GitObjectKind::commit, raw_commit_body);
    if (!s1) return OidResult<PreservedGitEnvelope>::failure(s1.error().code, s1.error().collision_info);
    oid = make_sha1_git_oid(s1.value());
  } else {
    auto s256 = compute_git_sha256_object_oid(GitObjectKind::commit, raw_commit_body);
    if (!s256) return OidResult<PreservedGitEnvelope>::failure(s256.error().code);
    oid = make_sha256_git_oid(s256.value());
  }

  GitSignatureFlavor flavor = GitSignatureFlavor::none;
  for (const auto& [k, v] : parsed.value().extra_headers) {
    if (k == "gpgsig" || k == "gpgsig-sha256") {
      flavor = classify_signature_text(v);
      if (flavor == GitSignatureFlavor::none) {
        return OidResult<PreservedGitEnvelope>::failure(GitOidErrc::malformed_git_envelope);
      }
    }
  }

  PreservedGitEnvelope env;
  env.envelope_digest = compute_envelope_digest(GitObjectKind::commit, alg, raw_commit_body);
  env.object_kind = GitObjectKind::commit;
  env.original_alg = alg;
  env.original_oid = std::move(oid);
  env.is_signed = flavor != GitSignatureFlavor::none;
  env.signature_flavor = flavor;
  env.raw_body.assign(raw_commit_body.begin(), raw_commit_body.end());

  std::lock_guard<std::mutex> lock(mu_);
  envelopes_[env.envelope_digest] = env;
  return OidResult<PreservedGitEnvelope>::success(std::move(env));
}

OidResult<PreservedGitEnvelope> SignedGitEnvelopeStore::ingest_raw_tag(
    format::w6::GitOidAlg alg, std::span<const Byte> raw_tag_body) {
  auto parsed = parse_git_tag_body(alg, raw_tag_body);
  if (!parsed) return OidResult<PreservedGitEnvelope>::failure(parsed.error().code);

  format::w6::GitOidV21 oid;
  if (alg == format::w6::GitOidAlg::sha1) {
    auto s1 = compute_git_sha1_object_oid(GitObjectKind::tag, raw_tag_body);
    if (!s1) return OidResult<PreservedGitEnvelope>::failure(s1.error().code, s1.error().collision_info);
    oid = make_sha1_git_oid(s1.value());
  } else {
    auto s256 = compute_git_sha256_object_oid(GitObjectKind::tag, raw_tag_body);
    if (!s256) return OidResult<PreservedGitEnvelope>::failure(s256.error().code);
    oid = make_sha256_git_oid(s256.value());
  }

  const std::string_view msg_sv(reinterpret_cast<const char*>(parsed.value().message_and_signature.data()),
      parsed.value().message_and_signature.size());
  GitSignatureFlavor flavor = GitSignatureFlavor::none;
  const auto sig_off = find_tag_signature_offset(msg_sv, flavor);

  PreservedGitEnvelope env;
  env.envelope_digest = compute_envelope_digest(GitObjectKind::tag, alg, raw_tag_body);
  env.object_kind = GitObjectKind::tag;
  env.original_alg = alg;
  env.original_oid = std::move(oid);
  env.is_signed = sig_off.has_value();
  env.signature_flavor = flavor;
  env.raw_body.assign(raw_tag_body.begin(), raw_tag_body.end());

  std::lock_guard<std::mutex> lock(mu_);
  envelopes_[env.envelope_digest] = env;
  return OidResult<PreservedGitEnvelope>::success(std::move(env));
}

std::optional<PreservedGitEnvelope> SignedGitEnvelopeStore::find(const Digest256& envelope_digest) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = envelopes_.find(envelope_digest);
  return it == envelopes_.end() ? std::nullopt : std::make_optional(it->second);
}

OidResult<ProjectedGitEnvelopeView> SignedGitEnvelopeStore::project_commit(
    const Digest256& envelope_digest, format::w6::GitOidAlg target_alg,
    const GitObjectBindingTable& bindings) const {
  auto found = find(envelope_digest);
  if (!found.has_value() || found->object_kind != GitObjectKind::commit) {
    return OidResult<ProjectedGitEnvelopeView>::failure(GitOidErrc::missing_object_binding);
  }
  const auto& env = *found;

  if (target_alg == env.original_alg) {
    ProjectedGitEnvelopeView view;
    view.target_alg = target_alg;
    view.projected_oid = env.original_oid;
    view.serialized_body = env.raw_body;
    view.exact_raw_envelope_preserved = true;
    view.original_signature_claimed = env.is_signed;
    view.source_envelope_digest = env.envelope_digest;
    return OidResult<ProjectedGitEnvelopeView>::success(std::move(view));
  }

  auto parsed = parse_git_commit_body(env.original_alg, env.raw_body);
  if (!parsed) return OidResult<ProjectedGitEnvelopeView>::failure(parsed.error().code);
  auto tree_bnd = bindings.find_by_git_oid(parsed.value().tree_oid);
  if (!tree_bnd.has_value() || tree_bnd->object_kind != GitObjectKind::tree) {
    return OidResult<ProjectedGitEnvelopeView>::failure(GitOidErrc::missing_object_binding);
  }

  GitCommitSpec translated = parsed.value();
  translated.tree_oid = tree_bnd->oid_for(target_alg);
  translated.parent_oids.clear();
  for (const auto& p_oid : parsed.value().parent_oids) {
    auto p_bnd = bindings.find_by_git_oid(p_oid);
    if (!p_bnd.has_value() || p_bnd->object_kind != GitObjectKind::commit) {
      return OidResult<ProjectedGitEnvelopeView>::failure(GitOidErrc::missing_object_binding);
    }
    translated.parent_oids.push_back(p_bnd->oid_for(target_alg));
  }

  // Never claim original SHA-1/SHA-256 signature over cross-algorithm
  // projection (specs/monorepo_gitlab_v21.md §4).
  translated.extra_headers.erase(std::remove_if(translated.extra_headers.begin(),
                     translated.extra_headers.end(), [](const auto& kv) {
                       return kv.first == "gpgsig" || kv.first == "gpgsig-sha256";
                     }), translated.extra_headers.end());

  auto body_res = serialize_git_commit_body(translated);
  if (!body_res) return OidResult<ProjectedGitEnvelopeView>::failure(body_res.error().code);

  format::w6::GitOidV21 proj_oid;
  if (target_alg == format::w6::GitOidAlg::sha1) {
    auto s1 = compute_git_sha1_object_oid(GitObjectKind::commit, body_res.value());
    if (!s1) return OidResult<ProjectedGitEnvelopeView>::failure(s1.error().code, s1.error().collision_info);
    proj_oid = make_sha1_git_oid(s1.value());
  } else {
    auto s256 = compute_git_sha256_object_oid(GitObjectKind::commit, body_res.value());
    if (!s256) return OidResult<ProjectedGitEnvelopeView>::failure(s256.error().code);
    proj_oid = make_sha256_git_oid(s256.value());
  }

  ProjectedGitEnvelopeView view;
  view.target_alg = target_alg;
  view.projected_oid = std::move(proj_oid);
  view.serialized_body = std::move(body_res.value());
  view.exact_raw_envelope_preserved = false;
  view.original_signature_claimed = false;
  view.source_envelope_digest = env.envelope_digest;
  return OidResult<ProjectedGitEnvelopeView>::success(std::move(view));
}

OidResult<ProjectedGitEnvelopeView> SignedGitEnvelopeStore::project_tag(
    const Digest256& envelope_digest, format::w6::GitOidAlg target_alg,
    const GitObjectBindingTable& bindings) const {
  auto found = find(envelope_digest);
  if (!found.has_value() || found->object_kind != GitObjectKind::tag) {
    return OidResult<ProjectedGitEnvelopeView>::failure(GitOidErrc::missing_object_binding);
  }
  const auto& env = *found;

  if (target_alg == env.original_alg) {
    ProjectedGitEnvelopeView view;
    view.target_alg = target_alg;
    view.projected_oid = env.original_oid;
    view.serialized_body = env.raw_body;
    view.exact_raw_envelope_preserved = true;
    view.original_signature_claimed = env.is_signed;
    view.source_envelope_digest = env.envelope_digest;
    return OidResult<ProjectedGitEnvelopeView>::success(std::move(view));
  }

  auto parsed = parse_git_tag_body(env.original_alg, env.raw_body);
  if (!parsed) return OidResult<ProjectedGitEnvelopeView>::failure(parsed.error().code);
  auto target_bnd = bindings.find_by_git_oid(parsed.value().target_oid);
  if (!target_bnd.has_value() || target_bnd->object_kind != parsed.value().target_kind) {
    return OidResult<ProjectedGitEnvelopeView>::failure(GitOidErrc::missing_object_binding);
  }

  GitTagSpec translated = parsed.value();
  translated.target_oid = target_bnd->oid_for(target_alg);

  const std::string_view msg_sv(reinterpret_cast<const char*>(translated.message_and_signature.data()),
      translated.message_and_signature.size());
  GitSignatureFlavor flv = GitSignatureFlavor::none;
  if (const auto sig_off = find_tag_signature_offset(msg_sv, flv);
      sig_off.has_value()) {
    translated.message_and_signature.resize(*sig_off);
  }

  auto body_res = serialize_git_tag_body(translated);
  if (!body_res) return OidResult<ProjectedGitEnvelopeView>::failure(body_res.error().code);

  format::w6::GitOidV21 proj_oid;
  if (target_alg == format::w6::GitOidAlg::sha1) {
    auto s1 = compute_git_sha1_object_oid(GitObjectKind::tag, body_res.value());
    if (!s1) return OidResult<ProjectedGitEnvelopeView>::failure(s1.error().code, s1.error().collision_info);
    proj_oid = make_sha1_git_oid(s1.value());
  } else {
    auto s256 = compute_git_sha256_object_oid(GitObjectKind::tag, body_res.value());
    if (!s256) return OidResult<ProjectedGitEnvelopeView>::failure(s256.error().code);
    proj_oid = make_sha256_git_oid(s256.value());
  }

  ProjectedGitEnvelopeView view;
  view.target_alg = target_alg;
  view.projected_oid = std::move(proj_oid);
  view.serialized_body = std::move(body_res.value());
  view.exact_raw_envelope_preserved = false;
  view.original_signature_claimed = false;
  view.source_envelope_digest = env.envelope_digest;
  return OidResult<ProjectedGitEnvelopeView>::success(std::move(view));
}

}  // namespace harnessfs::git::oid
