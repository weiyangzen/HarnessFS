#include <harnessfs/versioning/w6/hfdt_identity_resolver.hpp>

#include <harnessfs/format/codec.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <map>
#include <set>

namespace harnessfs::versioning::w6 {
namespace {

using PE = platform::ports::PortErrc;
template <class T>
using PR = platform::ports::Result<T>;
using format::w6::HfdtEntryKind;
using format::w6::HfdtNodeKind;
using format::w6::HfdtNodeV21;

inline constexpr std::string_view kHardlinkSidecarDomain = format::w6::domain_tag("HFS-HARDLINK-SIDECAR-v2.1");

template <class T>
PR<T> fail_err(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PR<T>::failure(std::move(pe));
}

[[nodiscard]] bool checked_add_rank(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (a > kMaxHfdtOccurrenceRank || b > kMaxHfdtOccurrenceRank || a > kMaxHfdtOccurrenceRank - b) {
    return false;
  }
  out = a + b;
  return true;
}

[[nodiscard]] platform::ports::Status validate_sidecar_semantics(
    const NativeHardlinkAliasSidecarV21& sc, std::optional<std::uint64_t> max_rank_opt = std::nullopt) {
  if (format::detail::all_zero(sc.tree_root)) {
    return platform::ports::Status::failure(PE::invalid_argument, "sidecar zero tree_root");
  }
  const Digest256 expected = compute_hardlink_sidecar_digest_v21(sc.tree_root, sc.aliases);
  if (sc.sidecar_digest != expected) {
    return platform::ports::Status::failure(PE::checksum_mismatch, "hardlink sidecar digest mismatch");
  }
  std::set<std::uint64_t> aliased_ranks;
  std::uint64_t prev_occ = 0;
  for (std::size_t i = 0; i != sc.aliases.size(); ++i) {
    const auto& e = sc.aliases[i];
    if (e.occurrence_rank == 0ULL || e.canonical_group_rank == 0ULL ||
        e.occurrence_rank > kMaxHfdtOccurrenceRank || e.canonical_group_rank > kMaxHfdtOccurrenceRank) {
      auto pe = platform::ports::make_port_error(PE::no_space, "sidecar rank exceeds 2^42-1", EOVERFLOW);
      pe.sys_errno = EOVERFLOW;
      return platform::ports::Status::failure(std::move(pe));
    }
    if (max_rank_opt.has_value() && (e.occurrence_rank > *max_rank_opt || e.canonical_group_rank > *max_rank_opt)) {
      return platform::ports::Status::failure(PE::invalid_argument, "sidecar rank exceeds tree cardinality");
    }
    if (e.canonical_group_rank >= e.occurrence_rank) {
      return platform::ports::Status::failure(PE::corrupt_data, "canonical_group_rank must be < occurrence_rank");
    }
    if (i != 0U && e.occurrence_rank <= prev_occ) {
      return platform::ports::Status::failure(PE::corrupt_data, "sidecar aliases must be strictly sorted");
    }
    prev_occ = e.occurrence_rank;
    aliased_ranks.insert(e.occurrence_rank);
  }
  // Reject chained aliases: every canonical_group_rank must be a true root (not itself aliased).
  for (const auto& e : sc.aliases) {
    if (aliased_ranks.contains(e.canonical_group_rank)) {
      return platform::ports::Status::failure(PE::corrupt_data, "chained hardlink alias target rejected");
    }
  }
  return platform::ports::Status::success();
}

void apply_sidecar_identity(
    HfdtResolvedIdentityV21& id, const NativeHardlinkAliasSidecarV21* opt_sidecar) {
  id.lower_identity = id.occurrence_rank;
  id.link_count = (id.is_root_dir || id.entry_kind == HfdtEntryKind::dir) ? 2U : 1U;
  if (opt_sidecar == nullptr || id.is_root_dir || id.entry_kind != HfdtEntryKind::file) return;

  // Binary search occurrence_rank in sorted aliases.
  const auto it = std::lower_bound(
      opt_sidecar->aliases.begin(), opt_sidecar->aliases.end(), id.occurrence_rank,
      [](const NativeHardlinkAliasEntryV21& a, std::uint64_t r) { return a.occurrence_rank < r; });
  std::uint64_t canon_rank = id.occurrence_rank;
  if (it != opt_sidecar->aliases.end() && it->occurrence_rank == id.occurrence_rank) {
    canon_rank = it->canonical_group_rank;
  }
  id.lower_identity = canon_rank;

  // Compute exact native hardlink group size (1 canonical member + all aliases pointing to canon_rank).
  std::uint32_t group_size = 1U;
  for (const auto& e : opt_sidecar->aliases) {
    if (e.canonical_group_rank == canon_rank) ++group_size;
  }
  id.link_count = group_size;
}

}  // namespace

Digest256 compute_hardlink_sidecar_digest_v21(
    const Digest256& tree_root, std::span<const NativeHardlinkAliasEntryV21> aliases) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kHardlinkSidecarDomain);
  h.update(tree_root);
  h.update_le64(static_cast<std::uint64_t>(aliases.size()));
  for (const auto& e : aliases) {
    h.update_le64(e.occurrence_rank);
    h.update_le64(e.canonical_group_rank);
  }
  return h.finalize();
}

PR<format::Bytes> encode_hardlink_sidecar_v21(const NativeHardlinkAliasSidecarV21& sidecar) {
  if (auto st = validate_sidecar_semantics(sidecar); !st) {
    return PR<format::Bytes>::failure(st.error());
  }
  format::Writer w(32U + 4U + sidecar.aliases.size() * 16U + 32U);
  w.fixed(sidecar.tree_root);
  w.u32(static_cast<std::uint32_t>(sidecar.aliases.size()));
  for (const auto& e : sidecar.aliases) {
    w.u64(e.occurrence_rank);
    w.u64(e.canonical_group_rank);
  }
  w.fixed(sidecar.sidecar_digest);
  return PR<format::Bytes>::success(std::move(w).take());
}

PR<NativeHardlinkAliasSidecarV21> decode_and_verify_hardlink_sidecar_v21(
    std::span<const format::Byte> bytes, const Digest256& expected_tree_root,
    const Digest256& expected_sidecar_digest) {
  format::detail::Reader r(bytes);
  NativeHardlinkAliasSidecarV21 out{};
  std::uint32_t count = 0;
  if (!r.fixed(out.tree_root) || !r.u32(count)) {
    return fail_err<NativeHardlinkAliasSidecarV21>(PE::corrupt_data, EINVAL, "truncated hardlink sidecar");
  }
  if (count > 1'000'000U) {
    return fail_err<NativeHardlinkAliasSidecarV21>(PE::invalid_argument, E2BIG, "hardlink sidecar exceeds limit");
  }
  out.aliases.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    NativeHardlinkAliasEntryV21 e{};
    if (!r.u64(e.occurrence_rank) || !r.u64(e.canonical_group_rank)) {
      return fail_err<NativeHardlinkAliasSidecarV21>(PE::corrupt_data, EINVAL, "truncated sidecar entry");
    }
    out.aliases.push_back(e);
  }
  if (!r.fixed(out.sidecar_digest) || r.remaining() != 0U) {
    return fail_err<NativeHardlinkAliasSidecarV21>(PE::corrupt_data, EINVAL, "trailing hardlink sidecar bytes");
  }
  if (out.tree_root != expected_tree_root || out.sidecar_digest != expected_sidecar_digest) {
    return fail_err<NativeHardlinkAliasSidecarV21>(PE::checksum_mismatch, EINVAL, "sidecar tree/digest binding mismatch");
  }
  if (auto st = validate_sidecar_semantics(out); !st) {
    return PR<NativeHardlinkAliasSidecarV21>::failure(st.error());
  }
  return PR<NativeHardlinkAliasSidecarV21>::success(std::move(out));
}

PR<HfdtDagValidationReportV21> validate_hfdt_dag_cardinality_pre_publication(
    const Digest256& root_tree_id, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar) {
  if (!lookup_fn || format::detail::all_zero(root_tree_id)) {
    return fail_err<HfdtDagValidationReportV21>(PE::invalid_argument, EINVAL, "invalid HFDT root or lookup");
  }

  std::map<Digest256, std::uint64_t> memo_counts;
  std::set<Digest256> visiting;

  std::function<PR<std::uint64_t>(const Digest256&)> check_node =
      [&](const Digest256& tid) -> PR<std::uint64_t> {
    if (auto mit = memo_counts.find(tid); mit != memo_counts.end()) {
      return PR<std::uint64_t>::success(mit->second);
    }
    if (!visiting.insert(tid).second) {
      return fail_err<std::uint64_t>(PE::corrupt_data, ELOOP, "cyclic HFDT DAG rejected");
    }
    auto nres = lookup_fn(tid);
    if (!nres) return PR<std::uint64_t>::failure(nres.error());
    const HfdtNodeV21& n = nres.value();

    // Check raw subtree_entries overflow BEFORE structural validation so oversized DAGs return EOVERFLOW!
    if (n.subtree_entries > kMaxHfdtOccurrenceRank) {
      return fail_err<std::uint64_t>(PE::no_space, EOVERFLOW, "HFDT subtree_entries exceeds 2^42-1 (EOVERFLOW)");
    }
    if (const auto err = format::w6::validate_hfdt_node_v21(n); err.code != format::FormatErrc::none) {
      const int eno = (err.code == format::FormatErrc::size_limit) ? EOVERFLOW : EINVAL;
      const PE pe = (err.code == format::FormatErrc::size_limit) ? PE::no_space : PE::corrupt_data;
      return fail_err<std::uint64_t>(pe, eno, "HFDT node failed canonical validation");
    }
    auto cid = format::w6::compute_hfdt_tree_id_v21(n);
    if (!cid || cid.value() != tid) {
      return fail_err<std::uint64_t>(PE::checksum_mismatch, EINVAL, "HFDT TreeID digest mismatch");
    }

    std::uint64_t verified_count = 0;
    if (n.kind == HfdtNodeKind::empty) {
      verified_count = 0;
    } else if (n.kind == HfdtNodeKind::branch) {
      auto lc = check_node(n.left_id);
      if (!lc) return lc;
      auto rc = check_node(n.right_id);
      if (!rc) return rc;
      if (!checked_add_rank(lc.value(), rc.value(), verified_count)) {
        return fail_err<std::uint64_t>(PE::no_space, EOVERFLOW, "HFDT BRANCH sum exceeds 2^42-1 (EOVERFLOW)");
      }
      if (verified_count != n.subtree_entries) {
        return fail_err<std::uint64_t>(PE::corrupt_data, EINVAL, "HFDT BRANCH subtree_entries mismatch");
      }
    } else {
      if (n.entry_kind == HfdtEntryKind::dir) {
        auto cc = check_node(n.target_digest);
        if (!cc) return cc;
        if (!checked_add_rank(1ULL, cc.value(), verified_count)) {
          return fail_err<std::uint64_t>(PE::no_space, EOVERFLOW, "HFDT DIR sum exceeds 2^42-1 (EOVERFLOW)");
        }
        if (verified_count != n.subtree_entries) {
          return fail_err<std::uint64_t>(PE::corrupt_data, EINVAL, "HFDT DIR subtree_entries mismatch");
        }
      } else {
        verified_count = 1ULL;
        if (n.subtree_entries != 1ULL) {
          return fail_err<std::uint64_t>(PE::corrupt_data, EINVAL, "HFDT leaf subtree_entries must be 1");
        }
      }
    }

    visiting.erase(tid);
    memo_counts.emplace(tid, verified_count);
    return PR<std::uint64_t>::success(verified_count);
  };

  auto total = check_node(root_tree_id);
  if (!total) return PR<HfdtDagValidationReportV21>::failure(total.error());

  if (opt_sidecar != nullptr) {
    if (opt_sidecar->tree_root != root_tree_id) {
      return fail_err<HfdtDagValidationReportV21>(PE::checksum_mismatch, EINVAL, "sidecar tree_root mismatch");
    }
    if (auto st = validate_sidecar_semantics(*opt_sidecar, total.value()); !st) {
      return PR<HfdtDagValidationReportV21>::failure(st.error());
    }
  }
  return PR<HfdtDagValidationReportV21>::success({root_tree_id, total.value(), memo_counts.size()});
}

PR<HfdtResolvedIdentityV21> resolve_hfdt_lower_identity_v21(
    const Digest256& root_tree_id, std::string_view relative_path, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar) {
  if (opt_sidecar != nullptr) {
    if (opt_sidecar->tree_root != root_tree_id) {
      return fail_err<HfdtResolvedIdentityV21>(PE::checksum_mismatch, EINVAL, "sidecar tree_root mismatch");
    }
    if (auto st = validate_sidecar_semantics(*opt_sidecar); !st) {
      return PR<HfdtResolvedIdentityV21>::failure(st.error());
    }
  }

  auto res = namespace_core::w6::resolve_hfdt_path_and_rank(root_tree_id, relative_path, lookup_fn);
  if (!res) return PR<HfdtResolvedIdentityV21>::failure(res.error());
  const auto& r = res.value();
  if (r.preorder_occurrence_rank > kMaxHfdtOccurrenceRank) {
    return fail_err<HfdtResolvedIdentityV21>(PE::no_space, EOVERFLOW, "HFDT rank exceeds 2^42-1");
  }

  HfdtResolvedIdentityV21 out{};
  out.occurrence_rank = r.preorder_occurrence_rank;
  out.is_root_dir = r.is_root_dir;
  out.entry_kind = r.entry_kind;
  out.executable = r.executable;
  out.target_digest = r.target_digest;
  out.target_gitlink = r.target_gitlink;
  out.subtree_entries = r.subtree_entries;

  // Reject sidecar attempting to alias a non-FILE entry!
  if (opt_sidecar != nullptr && !out.is_root_dir && out.entry_kind != HfdtEntryKind::file) {
    const auto it = std::lower_bound(
        opt_sidecar->aliases.begin(), opt_sidecar->aliases.end(), out.occurrence_rank,
        [](const NativeHardlinkAliasEntryV21& a, std::uint64_t rank) { return a.occurrence_rank < rank; });
    if (it != opt_sidecar->aliases.end() && it->occurrence_rank == out.occurrence_rank) {
      return fail_err<HfdtResolvedIdentityV21>(PE::corrupt_data, EINVAL, "hardlink alias on non-FILE entry rejected");
    }
  }
  apply_sidecar_identity(out, opt_sidecar);
  return PR<HfdtResolvedIdentityV21>::success(std::move(out));
}

PR<std::vector<HfdtDirChildIdentityV21>> list_hfdt_dir_identities_v21(
    const Digest256& root_tree_id, std::string_view dir_relative_path, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar) {
  auto dir_res = resolve_hfdt_lower_identity_v21(root_tree_id, dir_relative_path, lookup_fn, opt_sidecar);
  if (!dir_res) return PR<std::vector<HfdtDirChildIdentityV21>>::failure(dir_res.error());
  if (!dir_res.value().is_root_dir && dir_res.value().entry_kind != HfdtEntryKind::dir) {
    return fail_err<std::vector<HfdtDirChildIdentityV21>>(PE::invalid_argument, ENOTDIR, "not a directory");
  }
  const Digest256 dir_tree_id = dir_res.value().is_root_dir ? root_tree_id : dir_res.value().target_digest;
  auto entries = namespace_core::w6::list_hfdt_directory_entries(dir_tree_id, lookup_fn);
  if (!entries) return PR<std::vector<HfdtDirChildIdentityV21>>::failure(entries.error());

  std::uint64_t next_rank = dir_res.value().occurrence_rank;
  std::vector<HfdtDirChildIdentityV21> out;
  out.reserve(entries.value().size());
  for (const auto& e : entries.value()) {
    if (!checked_add_rank(next_rank, 1ULL, next_rank)) {
      return fail_err<std::vector<HfdtDirChildIdentityV21>>(PE::no_space, EOVERFLOW, "readdir rank overflow");
    }
    HfdtResolvedIdentityV21 child{};
    child.occurrence_rank = next_rank;
    child.is_root_dir = false;
    child.entry_kind = e.entry_kind;
    child.executable = e.executable;
    child.target_digest = e.target_digest;
    child.target_gitlink = e.target_gitlink;
    child.subtree_entries = e.subtree_entries;
    apply_sidecar_identity(child, opt_sidecar);

    const std::string cname(reinterpret_cast<const char*>(e.name.data()), e.name.size());
    out.push_back({cname, child});

    // Advance next_rank past child directory's descendants (entry itself already counted by +1).
    if (e.entry_kind == HfdtEntryKind::dir && e.subtree_entries > 1ULL) {
      if (!checked_add_rank(next_rank, e.subtree_entries - 1ULL, next_rank)) {
        return fail_err<std::vector<HfdtDirChildIdentityV21>>(PE::no_space, EOVERFLOW, "readdir subtree overflow");
      }
    }
  }
  return PR<std::vector<HfdtDirChildIdentityV21>>::success(std::move(out));
}

}  // namespace harnessfs::versioning::w6
