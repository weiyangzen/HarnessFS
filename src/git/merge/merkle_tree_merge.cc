#include <harnessfs/git/merge/merkle_tree_merge.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <set>
#include <tuple>
#include <utility>

namespace harnessfs::git::merge {
namespace {

inline constexpr std::array<Byte, 4> kMergeConflictMagic{'H', 'F', 'M', 'C'};
inline constexpr std::string_view kMergeConflictDigestDomain =
    format::w6::domain_tag("HFS-MERGE-CONFLICT-v2.1");

[[nodiscard]] bool same_entry_target(const tree::HfdtEntryView& a,
                                     const tree::HfdtEntryView& b) noexcept {
  if (a.entry_kind != b.entry_kind || a.executable != b.executable) {
    return false;
  }
  if (a.entry_kind == format::w6::HfdtEntryKind::gitlink) {
    return a.target_gitlink == b.target_gitlink;
  }
  return a.target_digest == b.target_digest;
}

[[nodiscard]] tree::HfdtEntrySpec to_entry_spec(
    const tree::HfdtEntryView& v) {
  return {v.name, v.entry_kind, v.executable, v.target_digest,
          v.target_gitlink};
}

[[nodiscard]] Bytes join_repo_path(std::span<const Byte> prefix,
                                   std::span<const Byte> name) {
  if (prefix.empty()) return Bytes(name.begin(), name.end());
  Bytes out;
  out.reserve(prefix.size() + 1U + name.size());
  out.insert(out.end(), prefix.begin(), prefix.end());
  out.push_back(static_cast<Byte>('/'));
  out.insert(out.end(), name.begin(), name.end());
  return out;
}

void write_opt_entry_view(format::Writer& w,
                          const std::optional<tree::HfdtEntryView>& opt) {
  if (!opt.has_value()) {
    w.u8(0U);
    return;
  }
  w.u8(1U);
  w.fixed(opt->node_id);
  w.var16(opt->name);
  w.u8(static_cast<Byte>(opt->entry_kind));
  w.u8(opt->executable);
  w.u64(opt->subtree_entries);
  if (opt->entry_kind == format::w6::HfdtEntryKind::gitlink) {
    w.u8(static_cast<Byte>(opt->target_gitlink.alg));
    w.raw(opt->target_gitlink.raw);
  } else {
    w.fixed(opt->target_digest);
  }
}

[[nodiscard]] bool read_opt_entry_view(
    format::detail::Reader& r, std::optional<tree::HfdtEntryView>& out) {
  Byte tag = 0U;
  if (!r.u8(tag) || tag > 1U) return false;
  if (tag == 0U) {
    out.reset();
    return true;
  }
  tree::HfdtEntryView v;
  Byte ek = 0U;
  if (!r.fixed(v.node_id) || !r.var16(v.name, 255U) || !r.u8(ek) ||
      !r.u8(v.executable) || !r.u64(v.subtree_entries) || ek < 1U || ek > 4U) {
    return false;
  }
  v.entry_kind = static_cast<format::w6::HfdtEntryKind>(ek);
  if (v.entry_kind == format::w6::HfdtEntryKind::gitlink) {
    Byte alg = 0U;
    if (!r.u8(alg) || (alg != 1U && alg != 2U)) return false;
    v.target_gitlink.alg = static_cast<format::w6::GitOidAlg>(alg);
    const std::size_t glen = (alg == 1U) ? 20U : 32U;
    if (!r.raw(glen, v.target_gitlink.raw)) return false;
  } else {
    if (!r.fixed(v.target_digest)) return false;
  }
  out = std::move(v);
  return true;
}

[[nodiscard]] Bytes encode_conflict_body_without_digest(
    const MergeConflictV2& c) {
  format::Writer w(512U + c.conflicts.size() * 128U);
  w.fixed(c.repository_id);
  w.fixed(c.base_tree_id);
  w.fixed(c.left_tree_id);
  w.fixed(c.right_tree_id);
  w.opt_d32(c.base_commit_id);
  w.opt_d32(c.left_commit_id);
  w.opt_d32(c.right_commit_id);
  w.u32(static_cast<std::uint32_t>(c.conflicts.size()));
  for (const auto& e : c.conflicts) {
    w.u8(static_cast<Byte>(e.kind));
    w.var16(e.primary_path);
    if (e.secondary_path.has_value()) {
      w.u8(1U);
      w.var16(*e.secondary_path);
    } else {
      w.u8(0U);
    }
    write_opt_entry_view(w, e.base_entry);
    write_opt_entry_view(w, e.left_entry);
    write_opt_entry_view(w, e.right_entry);
    w.u32(static_cast<std::uint32_t>(e.text_hunks.size()));
    for (const auto& th : e.text_hunks) {
      w.u32(th.base_start_line);
      w.u32(th.base_line_count);
      w.u32(th.left_start_line);
      w.u32(th.left_line_count);
      w.u32(th.right_start_line);
      w.u32(th.right_line_count);
      w.var32(th.base_bytes);
      w.var32(th.left_bytes);
      w.var32(th.right_bytes);
    }
    w.var32(e.conflict_marker_preview);
  }
  return std::move(w).take();
}

void sort_conflict_entries(std::vector<MergeConflictEntryV2>& entries) {
  std::sort(entries.begin(), entries.end(),
            [](const MergeConflictEntryV2& a, const MergeConflictEntryV2& b) {
              if (a.primary_path != b.primary_path) {
                return std::lexicographical_compare(
                    a.primary_path.begin(), a.primary_path.end(),
                    b.primary_path.begin(), b.primary_path.end());
              }
              if (a.kind != b.kind) {
                return static_cast<std::uint8_t>(a.kind) <
                       static_cast<std::uint8_t>(b.kind);
              }
              const Bytes sa = a.secondary_path.value_or(Bytes{});
              const Bytes sb = b.secondary_path.value_or(Bytes{});
              return std::lexicographical_compare(sa.begin(), sa.end(),
                                                  sb.begin(), sb.end());
            });
}

[[nodiscard]] MergeResult<std::map<Bytes, tree::HfdtEntryView>>
load_dir_entry_map(const tree::HfdtTreeStore& tree_store,
                   const Digest256& dir_id) {
  auto list_res = tree_store.list_entries(dir_id);
  if (!list_res) {
    return MergeResult<std::map<Bytes, tree::HfdtEntryView>>::failure(
        MergeErrc::missing_tree_or_commit, "HFDT list_entries failed");
  }
  std::map<Bytes, tree::HfdtEntryView> out;
  for (auto& ev : list_res.value()) {
    Bytes key = ev.name;
    out.emplace(std::move(key), std::move(ev));
  }
  return MergeResult<std::map<Bytes, tree::HfdtEntryView>>::success(
      std::move(out));
}

struct RecursiveMergeState {
  tree::HfdtTreeStore& tree_store;
  MergeBlobStorePort& blob_store;
  const TreeMergeOptionsV21& options;
  std::set<Bytes> rename_handled_paths;
  std::vector<MergeConflictEntryV2> conflicts;
  std::size_t skipped_identical_subtrees{0};
  std::size_t diff3_merged_files{0};

  [[nodiscard]] MergeResult<Digest256> merge_dir(const Digest256& b_dir,
                                                 const Digest256& l_dir,
                                                 const Digest256& r_dir,
                                                 std::span<const Byte> prefix) {
    // O(1) Merkle HFDT subtree-skipping fast paths!
    if (l_dir == r_dir) {
      ++skipped_identical_subtrees;
      return MergeResult<Digest256>::success(l_dir);
    }
    if (l_dir == b_dir) {
      ++skipped_identical_subtrees;
      return MergeResult<Digest256>::success(r_dir);
    }
    if (r_dir == b_dir) {
      ++skipped_identical_subtrees;
      return MergeResult<Digest256>::success(l_dir);
    }

    auto b_map_res = load_dir_entry_map(tree_store, b_dir);
    if (!b_map_res) {
      return MergeResult<Digest256>::failure(b_map_res.error().code,
                                             b_map_res.error().detail);
    }
    auto l_map_res = load_dir_entry_map(tree_store, l_dir);
    if (!l_map_res) {
      return MergeResult<Digest256>::failure(l_map_res.error().code,
                                             l_map_res.error().detail);
    }
    auto r_map_res = load_dir_entry_map(tree_store, r_dir);
    if (!r_map_res) {
      return MergeResult<Digest256>::failure(r_map_res.error().code,
                                             r_map_res.error().detail);
    }

    const auto& b_map = b_map_res.value();
    const auto& l_map = l_map_res.value();
    const auto& r_map = r_map_res.value();

    std::set<Bytes> all_names;
    for (const auto& [k, _] : b_map) all_names.insert(k);
    for (const auto& [k, _] : l_map) all_names.insert(k);
    for (const auto& [k, _] : r_map) all_names.insert(k);

    Digest256 merged_dir = tree_store.empty_tree_id();
    auto put_spec = [&](const tree::HfdtEntrySpec& spec) -> MergeError {
      auto up = tree_store.upsert_entry(merged_dir, spec);
      if (!up) {
        return {MergeErrc::format_invalid, "HFDT upsert_entry failed"};
      }
      merged_dir = up.value();
      return {};
    };

    for (const auto& name : all_names) {
      const Bytes full_path = join_repo_path(prefix, name);
      if (rename_handled_paths.find(full_path) != rename_handled_paths.end()) {
        continue;
      }

      const auto bit = b_map.find(name);
      const auto lit = l_map.find(name);
      const auto rit = r_map.find(name);
      const std::optional<tree::HfdtEntryView> eb =
          bit == b_map.end() ? std::nullopt : std::make_optional(bit->second);
      const std::optional<tree::HfdtEntryView> el =
          lit == l_map.end() ? std::nullopt : std::make_optional(lit->second);
      const std::optional<tree::HfdtEntryView> er =
          rit == r_map.end() ? std::nullopt : std::make_optional(rit->second);

      // 1. Both deleted
      if (!el.has_value() && !er.has_value()) continue;

      // 2. Both converged identically
      if (el.has_value() && er.has_value() && same_entry_target(*el, *er)) {
        if (el->entry_kind == format::w6::HfdtEntryKind::dir) {
          ++skipped_identical_subtrees;
        }
        if (const auto err = put_spec(to_entry_spec(*el));
            err.code != MergeErrc::none) {
          return MergeResult<Digest256>::failure(err.code, err.detail);
        }
        continue;
      }

      // 3. Left unchanged relative to Base -> take Right
      if (eb.has_value() == el.has_value() &&
          (!eb.has_value() || same_entry_target(*eb, *el))) {
        if (eb.has_value() &&
            eb->entry_kind == format::w6::HfdtEntryKind::dir) {
          ++skipped_identical_subtrees;
        }
        if (er.has_value()) {
          if (const auto err = put_spec(to_entry_spec(*er));
              err.code != MergeErrc::none) {
            return MergeResult<Digest256>::failure(err.code, err.detail);
          }
        }
        continue;
      }

      // 4. Right unchanged relative to Base -> take Left
      if (eb.has_value() == er.has_value() &&
          (!eb.has_value() || same_entry_target(*eb, *er))) {
        if (eb.has_value() &&
            eb->entry_kind == format::w6::HfdtEntryKind::dir) {
          ++skipped_identical_subtrees;
        }
        if (el.has_value()) {
          if (const auto err = put_spec(to_entry_spec(*el));
              err.code != MergeErrc::none) {
            return MergeResult<Digest256>::failure(err.code, err.detail);
          }
        }
        continue;
      }

      // 5. Both sides changed relative to Base and L != R!
      // 5a. Delete/Modify conflict
      if (!el.has_value() || !er.has_value()) {
        conflicts.push_back({MergeConflictKind::delete_modify,
                             full_path,
                             std::nullopt,
                             eb,
                             el,
                             er,
                             {},
                             {}});
        continue;
      }

      // 5b. Both sides are directories -> recurse
      if (el->entry_kind == format::w6::HfdtEntryKind::dir &&
          er->entry_kind == format::w6::HfdtEntryKind::dir) {
        const Digest256 sub_b =
            (eb.has_value() && eb->entry_kind == format::w6::HfdtEntryKind::dir)
                ? eb->target_digest
                : tree_store.empty_tree_id();
        auto sub_res =
            merge_dir(sub_b, el->target_digest, er->target_digest, full_path);
        if (!sub_res) return sub_res;
        if (sub_res.value() != tree_store.empty_tree_id() ||
            (el->target_digest == tree_store.empty_tree_id() &&
             er->target_digest == tree_store.empty_tree_id())) {
          if (const auto err =
                  put_spec({name, format::w6::HfdtEntryKind::dir, 0U,
                            sub_res.value(), {}});
              err.code != MergeErrc::none) {
            return MergeResult<Digest256>::failure(err.code, err.detail);
          }
        }
        continue;
      }

      // 5c. Directory vs File/Symlink/Gitlink conflict
      if (el->entry_kind == format::w6::HfdtEntryKind::dir ||
          er->entry_kind == format::w6::HfdtEntryKind::dir) {
        conflicts.push_back({MergeConflictKind::directory_file,
                             full_path,
                             std::nullopt,
                             eb,
                             el,
                             er,
                             {},
                             {}});
        continue;
      }

      // 5d. Both sides are leaf entries (FILE / SYMLINK / GITLINK)
      if (!eb.has_value() || eb->entry_kind == format::w6::HfdtEntryKind::dir) {
        // Independent Add/Add (or both replaced DIR with divergent leaves)
        if (el->entry_kind != er->entry_kind ||
            el->executable != er->executable) {
          conflicts.push_back({MergeConflictKind::mode_or_kind_mismatch,
                               full_path,
                               std::nullopt,
                               eb,
                               el,
                               er,
                               {},
                               {}});
        } else {
          MergeConflictKind add_kind = MergeConflictKind::add_add_divergent;
          if (el->entry_kind == format::w6::HfdtEntryKind::file) {
            const auto lb = blob_store.read_blob(el->target_digest);
            const auto rb = blob_store.read_blob(er->target_digest);
            if (!lb || !rb) {
              return MergeResult<Digest256>::failure(
                  MergeErrc::missing_blob_payload, "missing add/add blob");
            }
            if (!is_eligible_diff3_text_blob(lb.value(),
                                             options.max_diff3_text_bytes) ||
                !is_eligible_diff3_text_blob(rb.value(),
                                             options.max_diff3_text_bytes)) {
              add_kind = MergeConflictKind::binary_content;
            }
          }
          conflicts.push_back(
              {add_kind, full_path, std::nullopt, eb, el, er, {}, {}});
        }
        continue;
      }

      if (el->entry_kind != er->entry_kind ||
          el->entry_kind != format::w6::HfdtEntryKind::file ||
          eb->entry_kind != format::w6::HfdtEntryKind::file) {
        conflicts.push_back({MergeConflictKind::mode_or_kind_mismatch,
                             full_path,
                             std::nullopt,
                             eb,
                             el,
                             er,
                             {},
                             {}});
        continue;
      }

      // Both Base, Left, and Right are FILE entries!
      std::uint8_t merged_exec = eb->executable;
      if (el->executable == eb->executable) {
        merged_exec = er->executable;
      } else if (er->executable == eb->executable ||
                 el->executable == er->executable) {
        merged_exec = el->executable;
      }

      if (el->target_digest == eb->target_digest) {
        // Left only changed mode, Right only changed content!
        if (const auto err =
                put_spec({name, format::w6::HfdtEntryKind::file, merged_exec,
                          er->target_digest, {}});
            err.code != MergeErrc::none) {
          return MergeResult<Digest256>::failure(err.code, err.detail);
        }
        continue;
      }
      if (er->target_digest == eb->target_digest) {
        // Right only changed mode, Left only changed content!
        if (const auto err =
                put_spec({name, format::w6::HfdtEntryKind::file, merged_exec,
                          el->target_digest, {}});
            err.code != MergeErrc::none) {
          return MergeResult<Digest256>::failure(err.code, err.detail);
        }
        continue;
      }

      // Both sides modified FILE bytes differently: inspect binary vs UTF-8 text.
      const auto bb = blob_store.read_blob(eb->target_digest);
      const auto lb = blob_store.read_blob(el->target_digest);
      const auto rb = blob_store.read_blob(er->target_digest);
      if (!bb || !lb || !rb) {
        return MergeResult<Digest256>::failure(
            MergeErrc::missing_blob_payload,
            "missing base/left/right blob payload during FILE 3-way merge");
      }

      if (!is_eligible_diff3_text_blob(bb.value(),
                                       options.max_diff3_text_bytes) ||
          !is_eligible_diff3_text_blob(lb.value(),
                                       options.max_diff3_text_bytes) ||
          !is_eligible_diff3_text_blob(rb.value(),
                                       options.max_diff3_text_bytes)) {
        conflicts.push_back({MergeConflictKind::binary_content,
                             full_path,
                             std::nullopt,
                             eb,
                             el,
                             er,
                             {},
                             {}});
        continue;
      }

      auto d3 = diff3_merge_text_v21(bb.value(), lb.value(), rb.value());
      if (!d3.has_conflicts) {
        auto mcid = blob_store.store_merged_blob(d3.merged_bytes);
        if (!mcid) {
          return MergeResult<Digest256>::failure(mcid.error().code,
                                                 mcid.error().detail);
        }
        ++diff3_merged_files;
        if (const auto err = put_spec({name, format::w6::HfdtEntryKind::file,
                                       merged_exec, mcid.value(), {}});
            err.code != MergeErrc::none) {
          return MergeResult<Digest256>::failure(err.code, err.detail);
        }
      } else {
        conflicts.push_back({MergeConflictKind::text_hunk_overlap, full_path,
                             std::nullopt, eb, el, er,
                             std::move(d3.conflict_hunks),
                             std::move(d3.merged_bytes)});
      }
    }

    return MergeResult<Digest256>::success(merged_dir);
  }
};

[[nodiscard]] MergeError check_explicit_renames(
    const tree::HfdtTreeStore& tree_store, const Digest256& base_tree,
    const Digest256& left_tree, const Digest256& right_tree,
    const std::map<Bytes, Bytes>& left_renames,
    const std::map<Bytes, Bytes>& right_renames,
    std::set<Bytes>& out_handled_paths,
    std::vector<MergeConflictEntryV2>& out_conflicts) {
  // 1. Rename/Rename (1 -> 2)
  for (const auto& [old_p, l_new] : left_renames) {
    if (!format::w6::is_valid_hfcm_scope_path(old_p) ||
        !format::w6::is_valid_hfcm_scope_path(l_new)) {
      return {MergeErrc::invalid_argument, "invalid path in left_renames"};
    }
    const auto rit = right_renames.find(old_p);
    if (rit != right_renames.end()) {
      if (rit->second != l_new) {
        const auto be = tree_store.lookup_path(base_tree, old_p);
        const auto le = tree_store.lookup_path(left_tree, l_new);
        const auto re = tree_store.lookup_path(right_tree, rit->second);
        out_conflicts.push_back(
            {MergeConflictKind::rename_conflict,
             old_p,
             l_new,
             be ? be.value() : std::nullopt,
             le ? le.value() : std::nullopt,
             re ? re.value() : std::nullopt,
             {},
             {}});
        out_handled_paths.insert(old_p);
        out_handled_paths.insert(l_new);
        out_handled_paths.insert(rit->second);
      }
      continue;
    }

    // Rename/Delete or Rename/Modify on Right
    const auto be = tree_store.lookup_path(base_tree, old_p);
    const auto re = tree_store.lookup_path(right_tree, old_p);
    const auto le = tree_store.lookup_path(left_tree, l_new);
    if (be && be.value().has_value() &&
        (!re || !re.value().has_value() ||
         !same_entry_target(*be.value(), *re.value()))) {
      out_conflicts.push_back({MergeConflictKind::rename_conflict,
                               old_p,
                               l_new,
                               be.value(),
                               le ? le.value() : std::nullopt,
                               re ? re.value() : std::nullopt,
                               {},
                               {}});
      out_handled_paths.insert(old_p);
      out_handled_paths.insert(l_new);
    }
  }

  for (const auto& [old_p, r_new] : right_renames) {
    if (!format::w6::is_valid_hfcm_scope_path(old_p) ||
        !format::w6::is_valid_hfcm_scope_path(r_new)) {
      return {MergeErrc::invalid_argument, "invalid path in right_renames"};
    }
    if (left_renames.find(old_p) != left_renames.end()) continue;

    // 2. Rename/Rename (2 -> 1): distinct old_l and old_p renamed to same r_new
    bool collided_dst = false;
    for (const auto& [old_l, l_new] : left_renames) {
      if (l_new == r_new && old_l != old_p) {
        const auto le = tree_store.lookup_path(left_tree, l_new);
        const auto re = tree_store.lookup_path(right_tree, r_new);
        out_conflicts.push_back({MergeConflictKind::rename_conflict,
                                 r_new,
                                 old_l,
                                 std::nullopt,
                                 le ? le.value() : std::nullopt,
                                 re ? re.value() : std::nullopt,
                                 {},
                                 {}});
        out_handled_paths.insert(old_l);
        out_handled_paths.insert(old_p);
        out_handled_paths.insert(r_new);
        collided_dst = true;
      }
    }
    if (collided_dst) continue;

    // Rename/Delete or Rename/Modify on Left
    const auto be = tree_store.lookup_path(base_tree, old_p);
    const auto le = tree_store.lookup_path(left_tree, old_p);
    const auto re = tree_store.lookup_path(right_tree, r_new);
    if (be && be.value().has_value() &&
        (!le || !le.value().has_value() ||
         !same_entry_target(*be.value(), *le.value()))) {
      out_conflicts.push_back({MergeConflictKind::rename_conflict,
                               old_p,
                               r_new,
                               be.value(),
                               le ? le.value() : std::nullopt,
                               re ? re.value() : std::nullopt,
                               {},
                               {}});
      out_handled_paths.insert(old_p);
      out_handled_paths.insert(r_new);
    }
  }
  return {};
}

}  // namespace

Digest256 compute_merge_conflict_v2_digest(const MergeConflictV2& conflict) {
  const Bytes body = encode_conflict_body_without_digest(conflict);
  platform::crypto::Blake3Hasher h;
  h.update(kMergeConflictDigestDomain);
  h.update(body);
  return h.finalize();
}

MergeResult<Bytes> encode_merge_conflict_v2(const MergeConflictV2& conflict) {
  if (format::detail::all_zero(conflict.repository_id) ||
      format::detail::all_zero(conflict.base_tree_id) ||
      format::detail::all_zero(conflict.left_tree_id) ||
      format::detail::all_zero(conflict.right_tree_id) ||
      conflict.conflicts.empty()) {
    return MergeResult<Bytes>::failure(MergeErrc::invalid_argument,
                                       "invalid or empty MergeConflictV2");
  }
  const Digest256 expected_digest = compute_merge_conflict_v2_digest(conflict);
  if (!format::detail::all_zero(conflict.conflict_digest) &&
      conflict.conflict_digest != expected_digest) {
    return MergeResult<Bytes>::failure(MergeErrc::format_invalid,
                                       "MergeConflictV2 digest mismatch");
  }
  const Bytes body = encode_conflict_body_without_digest(conflict);
  format::Writer w(body.size() + 32U);
  w.raw(body);
  w.fixed(expected_digest);
  return MergeResult<Bytes>::success(format::detail::encode_frame(
      kMergeConflictMagic, format::w6::kForgeV21Version, w.bytes()));
}

MergeResult<MergeConflictV2> decode_merge_conflict_v2(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(
      bytes, kMergeConflictMagic, {2, 1, 1}, 16U * 1024U * 1024U);
  if (!frame) {
    return MergeResult<MergeConflictV2>::failure(MergeErrc::format_invalid,
                                                 "bad HFMC frame");
  }
  format::detail::Reader r(frame.value().payload);
  MergeConflictV2 out;
  bool nc = false;
  std::uint32_t entry_cnt = 0;
  if (!r.fixed(out.repository_id) || !r.fixed(out.base_tree_id) ||
      !r.fixed(out.left_tree_id) || !r.fixed(out.right_tree_id) ||
      !r.opt_d32(out.base_commit_id, nc) ||
      !r.opt_d32(out.left_commit_id, nc) ||
      !r.opt_d32(out.right_commit_id, nc) || !r.u32(entry_cnt) ||
      entry_cnt == 0U || entry_cnt > 100000U) {
    return MergeResult<MergeConflictV2>::failure(
        MergeErrc::format_invalid, "malformed MergeConflictV2 header");
  }
  out.conflicts.reserve(entry_cnt);
  for (std::uint32_t i = 0; i < entry_cnt; ++i) {
    MergeConflictEntryV2 e;
    Byte kind_raw = 0;
    Byte has_sec = 0;
    std::uint32_t hunk_cnt = 0;
    if (!r.u8(kind_raw) || kind_raw < 1U || kind_raw > 8U ||
        !r.var16(e.primary_path, format::w6::kMaxHfcmScopePathBytes) ||
        !r.u8(has_sec) || has_sec > 1U) {
      return MergeResult<MergeConflictV2>::failure(
          MergeErrc::format_invalid, "malformed MergeConflictEntryV2");
    }
    e.kind = static_cast<MergeConflictKind>(kind_raw);
    if (has_sec == 1U) {
      Bytes sp;
      if (!r.var16(sp, format::w6::kMaxHfcmScopePathBytes)) {
        return MergeResult<MergeConflictV2>::failure(
            MergeErrc::format_invalid, "truncated secondary_path");
      }
      e.secondary_path = std::move(sp);
    }
    if (!read_opt_entry_view(r, e.base_entry) ||
        !read_opt_entry_view(r, e.left_entry) ||
        !read_opt_entry_view(r, e.right_entry) || !r.u32(hunk_cnt) ||
        hunk_cnt > 100000U) {
      return MergeResult<MergeConflictV2>::failure(
          MergeErrc::format_invalid, "malformed conflict entry views");
    }
    e.text_hunks.reserve(hunk_cnt);
    for (std::uint32_t j = 0; j < hunk_cnt; ++j) {
      Diff3ConflictHunk th;
      if (!r.u32(th.base_start_line) || !r.u32(th.base_line_count) ||
          !r.u32(th.left_start_line) || !r.u32(th.left_line_count) ||
          !r.u32(th.right_start_line) || !r.u32(th.right_line_count) ||
          !r.var32(th.base_bytes, kDefaultMaxDiff3TextBlobBytes) ||
          !r.var32(th.left_bytes, kDefaultMaxDiff3TextBlobBytes) ||
          !r.var32(th.right_bytes, kDefaultMaxDiff3TextBlobBytes)) {
        return MergeResult<MergeConflictV2>::failure(
            MergeErrc::format_invalid, "truncated Diff3ConflictHunk");
      }
      e.text_hunks.push_back(std::move(th));
    }
    if (!r.var32(e.conflict_marker_preview,
                 2U * kDefaultMaxDiff3TextBlobBytes)) {
      return MergeResult<MergeConflictV2>::failure(
          MergeErrc::format_invalid, "truncated conflict_marker_preview");
    }
    out.conflicts.push_back(std::move(e));
  }
  if (!r.fixed(out.conflict_digest) || r.remaining() != 0U) {
    return MergeResult<MergeConflictV2>::failure(
        MergeErrc::format_invalid, "trailing bytes in MergeConflictV2");
  }
  if (out.conflict_digest != compute_merge_conflict_v2_digest(out)) {
    return MergeResult<MergeConflictV2>::failure(
        MergeErrc::format_invalid, "MergeConflictV2 conflict_digest mismatch");
  }
  return MergeResult<MergeConflictV2>::success(std::move(out));
}

Bytes make_cf_merge_conflict_key_0x47(const Uuid& repository_id,
                                      const Digest256& conflict_digest) {
  format::Writer w(49U);
  w.u8(kMergeConflictPrefix0x47);
  w.fixed(repository_id);
  w.fixed(conflict_digest);
  return std::move(w).take();
}

MergeResult<ConflictMergeRequestRecordV21> build_conflict_mr_record_v21(
    const Uuid& conflict_mr_id, std::span<const Byte> conflict_source_ref,
    std::span<const Byte> target_ref,
    const Digest256& left_or_right_head_commit,
    const MergeConflictV2& conflict) {
  if (format::detail::all_zero(conflict_mr_id) ||
      !format::w6::is_valid_git_ref_name(conflict_source_ref) ||
      !format::w6::is_valid_git_ref_name(target_ref) ||
      std::equal(conflict_source_ref.begin(), conflict_source_ref.end(),
                 target_ref.begin(), target_ref.end()) ||
      format::detail::all_zero(left_or_right_head_commit)) {
    return MergeResult<ConflictMergeRequestRecordV21>::failure(
        MergeErrc::invalid_argument,
        "invalid ConflictMergeRequestRecordV21 parameters");
  }

  ConflictMergeRequestRecordV21 rec;
  rec.conflict_mr_id = conflict_mr_id;
  rec.conflict_source_ref.assign(conflict_source_ref.begin(),
                                 conflict_source_ref.end());
  rec.target_ref.assign(target_ref.begin(), target_ref.end());
  rec.durable_conflict = conflict;
  rec.durable_conflict.conflict_digest =
      compute_merge_conflict_v2_digest(rec.durable_conflict);

  auto enc_conf = encode_merge_conflict_v2(rec.durable_conflict);
  if (!enc_conf) {
    return MergeResult<ConflictMergeRequestRecordV21>::failure(
        enc_conf.error().code, enc_conf.error().detail);
  }

  rec.mr_created_payload.mr_id = conflict_mr_id;
  rec.mr_created_payload.src_ref = rec.conflict_source_ref;
  rec.mr_created_payload.dst_ref = rec.target_ref;
  rec.mr_created_payload.head_commit = left_or_right_head_commit;
  rec.mr_created_payload.title_digest = rec.durable_conflict.conflict_digest;

  rec.kv_delta_0x47.cf_id = publication::kCfVersionRefsId;
  rec.kv_delta_0x47.key = make_cf_merge_conflict_key_0x47(
      rec.durable_conflict.repository_id, rec.durable_conflict.conflict_digest);
  rec.kv_delta_0x47.op = format::w6::ApplyKvOp::put;
  rec.kv_delta_0x47.value = std::move(enc_conf.value());
  return MergeResult<ConflictMergeRequestRecordV21>::success(std::move(rec));
}

MergeResult<TreeMergeOutcomeV21> merge_hfdt_trees_3way_v21(
    tree::HfdtTreeStore& tree_store, MergeBlobStorePort& blob_store,
    const Digest256& base_tree_id, const Digest256& left_tree_id,
    const Digest256& right_tree_id, const TreeMergeOptionsV21& options) {
  if (format::detail::all_zero(options.repository_id) ||
      format::detail::all_zero(base_tree_id) ||
      format::detail::all_zero(left_tree_id) ||
      format::detail::all_zero(right_tree_id)) {
    return MergeResult<TreeMergeOutcomeV21>::failure(
        MergeErrc::invalid_argument,
        "zero repository_id or base/left/right tree_id");
  }
  if (!tree_store.contains(base_tree_id) ||
      !tree_store.contains(left_tree_id) ||
      !tree_store.contains(right_tree_id)) {
    return MergeResult<TreeMergeOutcomeV21>::failure(
        MergeErrc::missing_tree_or_commit,
        "base, left, or right HFDT root missing from HfdtTreeStore");
  }

  RecursiveMergeState st{tree_store, blob_store, options, {}, {}, 0U, 0U};
  if (const auto rerr = check_explicit_renames(
          tree_store, base_tree_id, left_tree_id, right_tree_id,
          options.left_renames, options.right_renames, st.rename_handled_paths,
          st.conflicts);
      rerr.code != MergeErrc::none) {
    return MergeResult<TreeMergeOutcomeV21>::failure(rerr.code, rerr.detail);
  }

  auto merged_root =
      st.merge_dir(base_tree_id, left_tree_id, right_tree_id, {});
  if (!merged_root) {
    return MergeResult<TreeMergeOutcomeV21>::failure(
        merged_root.error().code, merged_root.error().detail);
  }

  TreeMergeOutcomeV21 out;
  out.effective_base_tree_id = base_tree_id;
  out.skipped_identical_subtrees = st.skipped_identical_subtrees;
  out.diff3_merged_files = st.diff3_merged_files;

  if (st.conflicts.empty()) {
    out.clean = true;
    out.merged_tree_id = merged_root.value();
    return MergeResult<TreeMergeOutcomeV21>::success(std::move(out));
  }

  sort_conflict_entries(st.conflicts);
  MergeConflictV2 conf;
  conf.repository_id = options.repository_id;
  conf.base_tree_id = base_tree_id;
  conf.left_tree_id = left_tree_id;
  conf.right_tree_id = right_tree_id;
  conf.conflicts = std::move(st.conflicts);
  conf.conflict_digest = compute_merge_conflict_v2_digest(conf);

  out.clean = false;
  out.merged_tree_id = merged_root.value();
  out.conflict = std::move(conf);
  return MergeResult<TreeMergeOutcomeV21>::success(std::move(out));
}

namespace {

[[nodiscard]] MergeResult<TreeMergeOutcomeV21> merge_commits_recursive(
    tree::HfdtTreeStore& tree_store, const tree::HfcmCommitDag& commit_dag,
    MergeBlobStorePort& blob_store, const Digest256& left_commit_id,
    const Digest256& right_commit_id, const TreeMergeOptionsV21& options,
    std::uint32_t depth) {
  const auto lc = commit_dag.get_commit(left_commit_id);
  const auto rc = commit_dag.get_commit(right_commit_id);
  if (!lc || !rc) {
    return MergeResult<TreeMergeOutcomeV21>::failure(
        MergeErrc::missing_tree_or_commit, "left or right HFCM commit missing");
  }

  auto bases_res = commit_dag.find_merge_bases(left_commit_id, right_commit_id);
  if (!bases_res) {
    return MergeResult<TreeMergeOutcomeV21>::failure(
        MergeErrc::missing_tree_or_commit, "find_merge_bases failed");
  }
  auto bases = std::move(bases_res.value());
  std::sort(bases.begin(), bases.end());

  if (bases.empty()) {
    if (!options.allow_unrelated_histories) {
      return MergeResult<TreeMergeOutcomeV21>::failure(
          MergeErrc::unrelated_histories_disallowed,
          "no common merge base between commits");
    }
    auto res = merge_hfdt_trees_3way_v21(
        tree_store, blob_store, tree_store.empty_tree_id(),
        lc.value().tree_root, rc.value().tree_root, options);
    if (res && res.value().conflict.has_value()) {
      res.value().conflict->left_commit_id = left_commit_id;
      res.value().conflict->right_commit_id = right_commit_id;
      res.value().conflict->conflict_digest =
          compute_merge_conflict_v2_digest(*res.value().conflict);
    }
    return res;
  }

  if (bases.size() == 1U) {
    const auto bc = commit_dag.get_commit(bases.front());
    if (!bc) {
      return MergeResult<TreeMergeOutcomeV21>::failure(
          MergeErrc::missing_tree_or_commit, "LCA commit missing");
    }
    auto res = merge_hfdt_trees_3way_v21(tree_store, blob_store,
                                         bc.value().tree_root,
                                         lc.value().tree_root,
                                         rc.value().tree_root, options);
    if (res && res.value().conflict.has_value()) {
      res.value().conflict->base_commit_id = bases.front();
      res.value().conflict->left_commit_id = left_commit_id;
      res.value().conflict->right_commit_id = right_commit_id;
      res.value().conflict->conflict_digest =
          compute_merge_conflict_v2_digest(*res.value().conflict);
    }
    return res;
  }

  // Criss-cross multiple LCAs (>= 2): either fail closed into a Conflict MR or
  // recursively construct a depth-bounded deterministic virtual merge base!
  auto make_criss_cross_conflict = [&]() -> MergeResult<TreeMergeOutcomeV21> {
    const auto b0 = commit_dag.get_commit(bases.front());
    const Digest256 b0_tree =
        b0 ? b0.value().tree_root : tree_store.empty_tree_id();
    MergeConflictV2 conf;
    conf.repository_id = options.repository_id;
    conf.base_tree_id = b0_tree;
    conf.left_tree_id = lc.value().tree_root;
    conf.right_tree_id = rc.value().tree_root;
    conf.base_commit_id = bases.front();
    conf.left_commit_id = left_commit_id;
    conf.right_commit_id = right_commit_id;
    conf.conflicts.push_back(
        {MergeConflictKind::criss_cross_ambiguous_lca,
         Bytes{'.', 'h', 'f', 's', '_', 'c', 'r', 'i', 's', 's', '_', 'c', 'r',
               'o', 's', 's'},
         std::nullopt,
         std::nullopt,
         std::nullopt,
         std::nullopt,
         {},
         {}});
    conf.conflict_digest = compute_merge_conflict_v2_digest(conf);

    TreeMergeOutcomeV21 out;
    out.clean = false;
    out.effective_base_tree_id = b0_tree;
    out.conflict = std::move(conf);
    return MergeResult<TreeMergeOutcomeV21>::success(std::move(out));
  };

  if (options.criss_cross_policy ==
          CrissCrossMergePolicy::fail_closed_conflict_mr ||
      depth >= options.max_virtual_lca_depth) {
    return make_criss_cross_conflict();
  }

  // Fold sorted LCAs deterministically into one virtual base tree.
  TreeMergeOptionsV21 lca_opts = options;
  lca_opts.left_renames.clear();
  lca_opts.right_renames.clear();

  auto first_pair = merge_commits_recursive(tree_store, commit_dag, blob_store,
                                            bases[0], bases[1], lca_opts,
                                            depth + 1U);
  if (!first_pair) return first_pair;
  if (!first_pair.value().clean) {
    return make_criss_cross_conflict();
  }
  Digest256 virtual_base_tree = first_pair.value().merged_tree_id;
  std::size_t virtual_merges = 1U + first_pair.value().virtual_lca_merges;

  for (std::size_t i = 2U; i < bases.size(); ++i) {
    if (depth + static_cast<std::uint32_t>(i) >
        options.max_virtual_lca_depth) {
      return make_criss_cross_conflict();
    }
    const auto next_b = commit_dag.get_commit(bases[i]);
    if (!next_b) return make_criss_cross_conflict();
    auto fold = merge_hfdt_trees_3way_v21(
        tree_store, blob_store, first_pair.value().effective_base_tree_id,
        virtual_base_tree, next_b.value().tree_root, lca_opts);
    if (!fold) return fold;
    if (!fold.value().clean) return make_criss_cross_conflict();
    virtual_base_tree = fold.value().merged_tree_id;
    ++virtual_merges;
  }

  auto final_merge = merge_hfdt_trees_3way_v21(
      tree_store, blob_store, virtual_base_tree, lc.value().tree_root,
      rc.value().tree_root, options);
  if (!final_merge) return final_merge;
  final_merge.value().virtual_lca_merges = virtual_merges;
  if (final_merge.value().conflict.has_value()) {
    final_merge.value().conflict->left_commit_id = left_commit_id;
    final_merge.value().conflict->right_commit_id = right_commit_id;
    final_merge.value().conflict->conflict_digest =
        compute_merge_conflict_v2_digest(*final_merge.value().conflict);
  }
  return final_merge;
}

}  // namespace

MergeResult<TreeMergeOutcomeV21> merge_hfcm_commits_3way_v21(
    tree::HfdtTreeStore& tree_store, const tree::HfcmCommitDag& commit_dag,
    MergeBlobStorePort& blob_store, const Digest256& left_commit_id,
    const Digest256& right_commit_id, const TreeMergeOptionsV21& options) {
  return merge_commits_recursive(tree_store, commit_dag, blob_store,
                                 left_commit_id, right_commit_id, options, 0U);
}

}  // namespace harnessfs::git::merge
