#include <harnessfs/git/pack/reachability_bitmap.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <deque>
#include <limits>
#include <unordered_set>

namespace harnessfs::git::pack {
namespace {

inline constexpr std::string_view kSecCtxDomain =
    format::w6::domain_tag("HFS-GIT-SECCTX-v2.1");

template <std::size_t N>
[[nodiscard]] bool is_all_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

[[nodiscard]] std::uint32_t mix_path_token(std::uint32_t seed, std::span<const Byte> name) noexcept {
  // Simple polynomial shift-add path grouping key for delta window locality
  // (intentionally distinct from any cryptographic or FNV/CRC constant).
  std::uint32_t h = seed ^ static_cast<std::uint32_t>(name.size() * 257U);
  for (const Byte b : name) {
    h = (h * 131U) + static_cast<std::uint32_t>(b) + 17U;
  }
  return h;
}

inline void set_bit(std::vector<std::uint64_t>& bm, std::size_t bit) noexcept {
  bm[bit >> 6U] |= (1ULL << (bit & 63U));
}

[[nodiscard]] inline bool test_bit(const std::vector<std::uint64_t>& bm, std::size_t bit) noexcept {
  return ((bm[bit >> 6U] >> (bit & 63U)) & 1ULL) != 0ULL;
}

inline void or_bitmap(std::vector<std::uint64_t>& dst, const std::vector<std::uint64_t>& src) noexcept {
  const std::size_t n = std::min(dst.size(), src.size());
  for (std::size_t i = 0; i != n; ++i) dst[i] |= src[i];
}

[[nodiscard]] std::string hex_digest_prefix(const Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(16U);
  for (std::size_t i = 0; i != 8U; ++i) {
    s.push_back(kHex[(d[i] >> 4U) & 0x0FU]);
    s.push_back(kHex[d[i] & 0x0FU]);
  }
  return s;
}

}  // namespace

Digest256 SecurityPartitionContext::compute_security_context_digest()
    const noexcept {
  std::vector<std::string> sorted_refs = authorized_ref_names;
  std::sort(sorted_refs.begin(), sorted_refs.end());
  sorted_refs.erase(std::unique(sorted_refs.begin(), sorted_refs.end()), sorted_refs.end());

  platform::crypto::Blake3Hasher h;
  h.update(kSecCtxDomain);
  h.update(repository_id);
  h.update(authority_scope.cluster_uuid);
  h.update(authority_scope.cell_uuid);
  h.update(authority_scope.authority_scope_id);
  h.update_le64(authority_scope.authority_epoch);
  h.update(principal_id);
  h.update_le64(policy_epoch);
  h.update_le64(sorted_refs.size());
  for (const auto& r : sorted_refs) {
    h.update_le64(r.size());
    h.update(r);
  }
  return h.finalize();
}

std::size_t SecurityPartitionKeyHash::operator()(const SecurityPartitionKey& k) const noexcept {
  std::size_t h1 = 0;
  std::size_t h2 = 0;
  std::memcpy(&h1, k.repository_id.data(), sizeof(h1));
  std::memcpy(&h2, k.security_context_digest.data(), sizeof(h2));
  return h1 ^ (h2 << 1U) ^ (static_cast<std::size_t>(k.oid_alg) << 3U);
}

SecurityPartitionKey make_security_partition_key(
    const SecurityPartitionContext& ctx, format::w6::GitOidAlg oid_alg) noexcept {
  return {ctx.repository_id, ctx.compute_security_context_digest(), oid_alg};
}

PackResult<PartialCloneFilterSpec> PartialCloneFilterSpec::parse(std::string_view text) noexcept {
  if (text.empty()) return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
  if (text == "blob:none") {
    return PackResult<PartialCloneFilterSpec>::success({PartialCloneFilterKind::blob_none, 0ULL, 0U});
  }
  if (text.starts_with("blob:limit=")) {
    std::string_view num_sv = text.substr(11U);
    if (num_sv.empty()) return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
    std::uint64_t mult = 1ULL;
    const char last = num_sv.back();
    if (last == 'k' || last == 'K') {
      mult = 1024ULL;
      num_sv.remove_suffix(1U);
    } else if (last == 'm' || last == 'M') {
      mult = 1024ULL * 1024ULL;
      num_sv.remove_suffix(1U);
    } else if (last == 'g' || last == 'G') {
      mult = 1024ULL * 1024ULL * 1024ULL;
      num_sv.remove_suffix(1U);
    }
    if (num_sv.empty()) return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
    std::uint64_t val = 0ULL;
    const auto [ptr, ec] = std::from_chars(num_sv.data(), num_sv.data() + num_sv.size(), val);
    if (ec != std::errc{} || ptr != num_sv.data() + num_sv.size() ||
        val > std::numeric_limits<std::uint64_t>::max() / mult) {
      return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
    }
    return PackResult<PartialCloneFilterSpec>::success({PartialCloneFilterKind::blob_limit, val * mult, 0U});
  }
  if (text.starts_with("tree:")) {
    const std::string_view depth_sv = text.substr(5U);
    if (depth_sv.empty()) return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
    std::uint32_t d = 0U;
    const auto [ptr, ec] = std::from_chars(depth_sv.data(), depth_sv.data() + depth_sv.size(), d);
    if (ec != std::errc{} || ptr != depth_sv.data() + depth_sv.size()) {
      return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
    }
    return PackResult<PartialCloneFilterSpec>::success({PartialCloneFilterKind::tree_depth, 0ULL, d});
  }
  return PackResult<PartialCloneFilterSpec>::failure(GitPackErrc::invalid_filter_spec);
}

std::string PartialCloneFilterSpec::to_canonical_string() const {
  switch (kind) {
    case PartialCloneFilterKind::none: return "none";
    case PartialCloneFilterKind::blob_none: return "blob:none";
    case PartialCloneFilterKind::blob_limit: return "blob:limit=" + std::to_string(blob_limit_bytes);
    case PartialCloneFilterKind::tree_depth: return "tree:" + std::to_string(max_tree_depth);
  }
  return "none";
}

void NativeRepositoryPackSource::put_blob(const Digest256& blob_cid, Bytes logical_bytes) {
  std::lock_guard<std::mutex> lock(mu_);
  blobs_[blob_cid] = std::move(logical_bytes);
}

std::optional<Bytes> NativeRepositoryPackSource::read_blob(const Digest256& blob_cid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = blobs_.find(blob_cid);
  return it == blobs_.end() ? std::nullopt : std::make_optional(it->second);
}

std::size_t NativeRepositoryPackSource::blob_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return blobs_.size();
}

void NativeRepositoryPackSource::put_cached_tree_wire(const format::w6::GitOidV21& tree_oid, Bytes wire_body) {
  const std::string hex = oid::format_git_oid_hex(tree_oid);
  if (hex.empty()) return;
  std::lock_guard<std::mutex> lock(mu_);
  tree_wire_cache_[hex] = std::move(wire_body);
}

std::optional<Bytes> NativeRepositoryPackSource::find_cached_tree_wire(
    const format::w6::GitOidV21& tree_oid) const {
  const std::string hex = oid::format_git_oid_hex(tree_oid);
  if (hex.empty()) return std::nullopt;
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = tree_wire_cache_.find(hex);
  return it == tree_wire_cache_.end() ? std::nullopt
                                      : std::make_optional(it->second);
}

PackResult<Bytes> NativeRepositoryPackSource::materialize_git_object_body(
    const oid::GitObjectBindingV2& binding, format::w6::GitOidAlg target_alg,
    oid::GitEmptyDirExportPolicy empty_dir_policy) {
  if (binding.object_kind == oid::GitObjectKind::blob) {
    auto b = read_blob(binding.native_id);
    if (!b.has_value()) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
    return PackResult<Bytes>::success(std::move(*b));
  }

  if (binding.object_kind == oid::GitObjectKind::tree) {
    const auto target_oid = binding.oid_for(target_alg);
    if (auto cached = find_cached_tree_wire(target_oid); cached.has_value()) {
      return PackResult<Bytes>::success(std::move(*cached));
    }

    auto entries_res = trees_.list_entries(binding.native_id);
    if (!entries_res) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);

    struct Item { tree::HfdtEntryView view{};
      Bytes raw_oid{};
    };
    std::vector<Item> items;
    items.reserve(entries_res.value().size());

    for (const auto& e : entries_res.value()) {
      if (e.entry_kind == format::w6::HfdtEntryKind::file || e.entry_kind == format::w6::HfdtEntryKind::symlink) {
        const auto cb = bindings_.find_by_native(oid::GitObjectKind::blob, e.target_digest);
        if (!cb.has_value()) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
        items.push_back({e, cb->oid_for(target_alg).raw});
      } else if (e.entry_kind == format::w6::HfdtEntryKind::gitlink) {
        if (e.target_gitlink.alg != target_alg) {
          return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
        }
        items.push_back({e, e.target_gitlink.raw});
      } else {
        auto child_node = trees_.get_node(e.target_digest);
        if (!child_node) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
        if (child_node.value().subtree_entries == 0ULL) {
          if (empty_dir_policy == oid::GitEmptyDirExportPolicy::reject_empty_dir) {
            return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
          }
          continue;
        }
        auto cb = bindings_.find_by_native(oid::GitObjectKind::tree, e.target_digest);
        if (!cb.has_value()) {
          oid::GitTreeProjectionOptions opts;
          opts.empty_dir_policy = empty_dir_policy;
          auto proj = oid::project_hfdt_tree_to_git(trees_, e.target_digest, bindings_, opts);
          if (!proj) return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
          if (proj.value().root_sha1_tree_body.empty() && e.target_digest != trees_.empty_tree_id()) continue;
          cb = bindings_.find_by_native(oid::GitObjectKind::tree, e.target_digest);
          if (!cb.has_value()) return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
        }
        items.push_back({e, cb->oid_for(target_alg).raw});
      }
    }

    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
      return oid::git_tree_entry_less(a.view.name, a.view.entry_kind, b.view.name, b.view.entry_kind);
    });

    Bytes wire;
    wire.reserve(items.size() * 44U);
    for (const auto& it : items) {
      const std::string_view mode = oid::git_wire_mode_for_entry(it.view.entry_kind, it.view.executable);
      wire.insert(wire.end(), reinterpret_cast<const Byte*>(mode.data()),
                  reinterpret_cast<const Byte*>(mode.data()) + mode.size());
      wire.push_back(static_cast<Byte>(' '));
      wire.insert(wire.end(), it.view.name.begin(), it.view.name.end());
      wire.push_back(0U);
      wire.insert(wire.end(), it.raw_oid.begin(), it.raw_oid.end());
    }
    put_cached_tree_wire(target_oid, wire);
    return PackResult<Bytes>::success(std::move(wire));
  }

  if (binding.object_kind == oid::GitObjectKind::commit) {
    auto crec = commits_.get_commit(binding.native_id);
    if (!crec) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
    if (crec.value().imported_git_envelope.has_value()) {
      auto proj = envelopes_.project_commit(*crec.value().imported_git_envelope, target_alg, bindings_);
      if (!proj) return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
      return PackResult<Bytes>::success(std::move(proj.value().serialized_body));
    }

    // Native HFCM v2.1 commit without imported Git envelope: synthesize
    // canonical Git commit payload directly from native DAG state.
    const auto tbnd = bindings_.find_by_native(oid::GitObjectKind::tree, crec.value().tree_root);
    if (!tbnd.has_value()) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
    oid::GitCommitSpec spec;
    spec.tree_oid = tbnd->oid_for(target_alg);
    for (const auto& p_id : crec.value().parents) {
      const auto pbnd = bindings_.find_by_native(oid::GitObjectKind::commit, p_id);
      if (!pbnd.has_value()) return PackResult<Bytes>::failure(GitPackErrc::missing_native_object);
      spec.parent_oids.push_back(pbnd->oid_for(target_alg));
    }
    const std::string a_tag = hex_digest_prefix(crec.value().author_record);
    const std::string c_tag = hex_digest_prefix(crec.value().committer_record);
    spec.author = {"hfs-" + a_tag, a_tag + "@forge.harnessfs.local",
                   crec.value().authored_s, crec.value().authored_off_m};
    spec.committer = {"hfs-" + c_tag, c_tag + "@forge.harnessfs.local",
                      crec.value().committed_s, crec.value().committed_off_m};
    if (auto msg_blob = read_blob(crec.value().message_object); msg_blob.has_value()) {
      spec.message = std::move(*msg_blob);
    } else {
      const std::string fallback = "native-hfcm\n";
      spec.message.assign(fallback.begin(), fallback.end());
    }
    auto ser = oid::serialize_git_commit_body(spec);
    if (!ser) return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
    return PackResult<Bytes>::success(std::move(ser.value()));
  }

  auto proj_tag = envelopes_.project_tag(binding.native_id, target_alg, bindings_);
  if (!proj_tag) return PackResult<Bytes>::failure(GitPackErrc::projection_failed);
  return PackResult<Bytes>::success(std::move(proj_tag.value().serialized_body));
}

PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>
CommitGenerationBitmapSnapshot::build(const SecurityPartitionKey& partition_key,
    NativeRepositoryPackSource& source, std::span<const AuthorizedRefTip> authorized_tips,
    std::uint32_t checkpoint_stride, oid::GitEmptyDirExportPolicy empty_dir_policy) {
  if (is_all_zero(partition_key.repository_id) || is_all_zero(partition_key.security_context_digest) ||
      checkpoint_stride == 0U) {
    return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::
        failure(GitPackErrc::invalid_argument);
  }

  std::shared_ptr<CommitGenerationBitmapSnapshot> snap(new CommitGenerationBitmapSnapshot());
  snap->partition_key_ = partition_key;
  const format::w6::GitOidAlg alg = partition_key.oid_alg;

  const auto intern_object = [&](const oid::GitObjectBindingV2& bnd, std::uint32_t gen,
          std::uint32_t depth, std::uint32_t path_hash) -> std::size_t {
    const auto git_oid = bnd.oid_for(alg);
    const std::string hex = oid::format_git_oid_hex(git_oid);
    const auto it = snap->oid_hex_to_bit_.find(hex);
    if (it != snap->oid_hex_to_bit_.end()) {
      auto& existing = snap->objects_[it->second];
      existing.min_tree_depth = std::min(existing.min_tree_depth, depth);
      if (existing.path_hash == 0U && path_hash != 0U) existing.path_hash = path_hash;
      return it->second;
    }
    const std::size_t bit = snap->objects_.size();
    snap->objects_.push_back({bnd.object_kind, git_oid, bnd.native_id, bnd.logical_bytes, gen, depth, path_hash});
    snap->oid_hex_to_bit_.emplace(hex, bit);
    return bit;
  };

  // Incremental directory binder & indexer (visits each distinct HFDT directory
  // ID at most once across the entire repository history!).
  std::unordered_map<Digest256, std::optional<std::size_t>, tree::Digest256Hash>
      indexed_hfdt_dirs;

  std::function<PackResult<std::optional<std::size_t>>(const Digest256&, bool, std::uint32_t, std::uint32_t)>
      ensure_and_index_dir = [&](const Digest256& dir_id, bool is_root, std::uint32_t depth,
              std::uint32_t dir_path_hash)
      -> PackResult<std::optional<std::size_t>> {
    if (const auto dit = indexed_hfdt_dirs.find(dir_id); dit != indexed_hfdt_dirs.end()) {
      if (dit->second.has_value()) {
        auto& tobj = snap->objects_[*dit->second];
        tobj.min_tree_depth = std::min(tobj.min_tree_depth, depth);
      }
      return PackResult<std::optional<std::size_t>>::success(dit->second);
    }

    auto entries_res = source.trees().list_entries(dir_id);
    if (!entries_res) {
      return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::missing_native_object);
    }

    struct RawChild { tree::HfdtEntryView view{};
      oid::Sha1Digest sha1{};
      Digest256 sha256{};
      std::size_t child_bit{0};
      bool has_child_bit{false};
      bool is_dir{false};
    };
    std::vector<RawChild> children;
    children.reserve(entries_res.value().size());

    for (const auto& e : entries_res.value()) {
      const std::uint32_t child_hash = mix_path_token(0U, e.name);
      if (e.entry_kind == format::w6::HfdtEntryKind::file || e.entry_kind == format::w6::HfdtEntryKind::symlink) {
        const auto bb = source.bindings().find_by_native(oid::GitObjectKind::blob, e.target_digest);
        if (!bb.has_value()) {
          return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::missing_native_object);
        }
        const std::size_t bbit = intern_object(*bb, 0U, depth + 1U, child_hash);
        children.push_back({e, bb->sha1_oid, bb->sha256_oid, bbit, true, false});
      } else if (e.entry_kind == format::w6::HfdtEntryKind::gitlink) { oid::Sha1Digest s1{};
        Digest256 s256{};
        if (e.target_gitlink.alg == format::w6::GitOidAlg::sha1) {
          std::copy_n(e.target_gitlink.raw.begin(), 20U, s1.begin());
        } else {
          std::copy_n(e.target_gitlink.raw.begin(), 32U, s256.begin());
        }
        children.push_back({e, s1, s256, 0U, false, false});
      } else {
        auto sub = ensure_and_index_dir(e.target_digest, false, depth + 1U, mix_path_token(dir_path_hash, e.name));
        if (!sub) return sub;
        if (!sub.value().has_value()) continue;
        const auto cb = source.bindings().find_by_native(oid::GitObjectKind::tree, e.target_digest);
        if (!cb.has_value()) {
          return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::projection_failed);
        }
        children.push_back({e, cb->sha1_oid, cb->sha256_oid, *sub.value(), true, true});
      }
    }

    if (!is_root && children.empty()) {
      if (empty_dir_policy == oid::GitEmptyDirExportPolicy::reject_empty_dir) {
        return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::projection_failed);
      }
      indexed_hfdt_dirs.emplace(dir_id, std::nullopt);
      return PackResult<std::optional<std::size_t>>::success(std::nullopt);
    }

    auto tbnd = source.bindings().find_by_native(oid::GitObjectKind::tree, dir_id);
    if (!tbnd.has_value()) {
      std::sort(children.begin(), children.end(), [](const RawChild& a, const RawChild& b) {
                  return oid::git_tree_entry_less(a.view.name, a.view.entry_kind, b.view.name, b.view.entry_kind);
                });
      Bytes body_s1;
      Bytes body_s256;
      body_s1.reserve(children.size() * 40U);
      body_s256.reserve(children.size() * 52U);
      for (const auto& c : children) {
        const std::string_view m = oid::git_wire_mode_for_entry(c.view.entry_kind, c.view.executable);
        const auto add_hdr = [&](Bytes& dst) {
          dst.insert(dst.end(), reinterpret_cast<const Byte*>(m.data()),
                     reinterpret_cast<const Byte*>(m.data()) + m.size());
          dst.push_back(static_cast<Byte>(' '));
          dst.insert(dst.end(), c.view.name.begin(), c.view.name.end());
          dst.push_back(0U);
        };
        add_hdr(body_s1);
        body_s1.insert(body_s1.end(), c.sha1.begin(), c.sha1.end());
        add_hdr(body_s256);
        body_s256.insert(body_s256.end(), c.sha256.begin(), c.sha256.end());
      }
      auto s1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::tree, body_s1);
      auto s256 = oid::compute_git_sha256_object_oid(oid::GitObjectKind::tree, body_s256);
      if (!s1 || !s256) return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::projection_failed);
      oid::GitObjectBindingV2 nb;
      nb.object_kind = oid::GitObjectKind::tree;
      nb.native_id = dir_id;
      nb.exact_payload_digest = oid::compute_exact_git_wire_digest(oid::GitObjectKind::tree, body_s1, body_s256);
      nb.logical_bytes = (alg == format::w6::GitOidAlg::sha1) ? body_s1.size()
                                               : body_s256.size();
      nb.sha1_oid = s1.value();
      nb.sha256_oid = s256.value();
      nb.object_generation = 1ULL;
      if (!source.bindings().find_by_sha1(nb.sha1_oid).has_value()) {
        auto reg = source.bindings().register_binding(nb);
        if (!reg) return PackResult<std::optional<std::size_t>>::failure(GitPackErrc::projection_failed);
      }
      source.put_cached_tree_wire(oid::make_sha1_git_oid(nb.sha1_oid), std::move(body_s1));
      source.put_cached_tree_wire(oid::make_sha256_git_oid(nb.sha256_oid), std::move(body_s256));
      tbnd = nb;
    }

    const std::size_t tbit = intern_object(*tbnd, 0U, depth, dir_path_hash);
    TreeGraphEntry tge;
    tge.children_obj_bits.reserve(children.size());
    for (const auto& c : children) {
      if (c.has_child_bit) tge.children_obj_bits.emplace_back(c.child_bit, c.is_dir);
    }
    snap->tree_children_[tbit] = std::move(tge);
    indexed_hfdt_dirs.emplace(dir_id, tbit);
    return PackResult<std::optional<std::size_t>>::success(tbit);
  };

  // Collect reachable native HFCM commit tips and tag chains from authorized_tips.
  std::vector<Digest256> tip_hfcm_commits;
  std::unordered_set<Digest256, tree::Digest256Hash> tip_commit_set;

  struct PendingTag { oid::GitObjectBindingV2 tag_bnd{};
    format::w6::GitOidV21 target_oid{};
  };
  std::vector<PendingTag> pending_tags;

  for (const auto& tip : authorized_tips) {
    if (!format::w6::is_valid_git_oid(tip.target_oid) || tip.target_oid.alg != alg) {
      return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::
          failure(GitPackErrc::invalid_argument);
    }
    format::w6::GitOidV21 cur_oid = tip.target_oid;
    for (std::size_t depth = 0; depth < 32U; ++depth) {
      auto bnd = source.bindings().find_by_git_oid(cur_oid);
      if (!bnd.has_value()) {
        return PackResult<
            std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::missing_native_object);
      }
      if (bnd->object_kind == oid::GitObjectKind::tag) {
        auto proj_tag = source.envelopes().project_tag(bnd->native_id, alg, source.bindings());
        if (!proj_tag) {
          return PackResult<
              std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
        }
        auto parsed_tag = oid::parse_git_tag_body(alg, proj_tag.value().serialized_body);
        if (!parsed_tag) {
          return PackResult<
              std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
        }
        pending_tags.push_back({*bnd, parsed_tag.value().target_oid});
        cur_oid = parsed_tag.value().target_oid;
        continue;
      }
      if (bnd->object_kind == oid::GitObjectKind::commit) {
        if (tip_commit_set.insert(bnd->native_id).second) tip_hfcm_commits.push_back(bnd->native_id);
      } else if (bnd->object_kind == oid::GitObjectKind::tree) {
        auto tr = ensure_and_index_dir(bnd->native_id, true, 0U, 1U);
        if (!tr) {
          return PackResult<
              std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(tr.error());
        }
      } else {
        (void)intern_object(*bnd, 0U, 0U, 0U);
      }
      break;
    }
  }

  // Post-order DFS over HfcmCommitDag so parents always precede children!
  std::vector<Digest256> topo_commits;
  std::unordered_map<Digest256, std::uint8_t, tree::Digest256Hash> visit_state;
  for (const auto& tip_cid : tip_hfcm_commits) {
    if (visit_state[tip_cid] == 2U) continue;
    std::vector<std::pair<Digest256, bool>> stack{{tip_cid, false}};
    while (!stack.empty()) {
      const auto [cid, expanded] = stack.back();
      stack.pop_back();
      const std::uint8_t st = visit_state[cid];
      if (st == 2U) continue;
      if (expanded) {
        visit_state[cid] = 2U;
        topo_commits.push_back(cid);
        continue;
      }
      visit_state[cid] = 1U;
      stack.emplace_back(cid, true);
      auto crec = source.commits().get_commit(cid);
      if (!crec) {
        return PackResult<
            std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::missing_native_object);
      }
      for (const auto& pid : crec.value().parents) {
        const std::uint8_t pst = visit_state[pid];
        if (pst == 1U) {
          return PackResult<
              std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
        }
        if (pst == 0U) stack.emplace_back(pid, false);
      }
    }
  }

  std::unordered_map<Digest256, std::size_t, tree::Digest256Hash>
      hfcm_to_commit_idx;
  hfcm_to_commit_idx.reserve(topo_commits.size());
  snap->commit_nodes_.reserve(topo_commits.size());

  for (const auto& cid : topo_commits) {
    auto crec = source.commits().get_commit(cid);
    if (!crec) {
      return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::
          failure(GitPackErrc::missing_native_object);
    }

    auto tr = ensure_and_index_dir(crec.value().tree_root, true, 0U, 1U);
    if (!tr || !tr.value().has_value()) {
      return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::
          failure(tr ? GitPackErrc::projection_failed : tr.error());
    }

    auto cbnd = source.bindings().find_by_native(oid::GitObjectKind::commit, cid);
    if (!cbnd.has_value()) {
      // Synthesize dual-hash binding for natively authored HFCM commit!
      oid::GitObjectBindingV2 dummy_sha1;
      dummy_sha1.object_kind = oid::GitObjectKind::commit;
      dummy_sha1.native_id = cid;
      auto body_s1 = source.materialize_git_object_body(dummy_sha1, format::w6::GitOidAlg::sha1, empty_dir_policy);
      auto body_s256 = source.materialize_git_object_body(
          dummy_sha1, format::w6::GitOidAlg::sha256, empty_dir_policy);
      if (!body_s1 || !body_s256) {
        return PackResult<
            std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
      }
      auto s1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::commit, body_s1.value());
      auto s256 = oid::compute_git_sha256_object_oid(oid::GitObjectKind::commit, body_s256.value());
      if (!s1 || !s256) {
        return PackResult<
            std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
      }
      oid::GitObjectBindingV2 nb;
      nb.object_kind = oid::GitObjectKind::commit;
      nb.native_id = cid;
      nb.exact_payload_digest = oid::compute_exact_git_wire_digest(
          oid::GitObjectKind::commit, body_s1.value(), body_s256.value());
      nb.logical_bytes = (alg == format::w6::GitOidAlg::sha1) ? body_s1.value().size()
                                               : body_s256.value().size();
      nb.sha1_oid = s1.value();
      nb.sha256_oid = s256.value();
      nb.object_generation = 1ULL;
      auto reg = source.bindings().register_binding(nb);
      if (!reg) {
        return PackResult<
            std::shared_ptr<const CommitGenerationBitmapSnapshot>>::failure(GitPackErrc::projection_failed);
      }
      cbnd = nb;
    }

    CommitDagEntry cnode;
    cnode.committed_s = crec.value().committed_s;
    cnode.root_tree_obj_bit = *tr.value();
    std::uint32_t max_parent_gen = 0U;
    for (const auto& pid : crec.value().parents) {
      const std::size_t pidx = hfcm_to_commit_idx.at(pid);
      cnode.parent_commit_indices.push_back(pidx);
      max_parent_gen = std::max(max_parent_gen, snap->commit_nodes_[pidx].generation);
    }
    cnode.generation = max_parent_gen + 1U;
    cnode.object_bit = intern_object(*cbnd, cnode.generation, 0U, 0U);
    snap->objects_[cnode.object_bit].commit_generation = cnode.generation;

    const std::size_t cidx = snap->commit_nodes_.size();
    hfcm_to_commit_idx.emplace(cid, cidx);
    snap->obj_bit_to_commit_idx_.emplace(cnode.object_bit, cidx);
    snap->commit_nodes_.push_back(std::move(cnode));
  }

  // Intern reachable annotated tags (reverse order so inner targets exist).
  for (auto it = pending_tags.rbegin(); it != pending_tags.rend(); ++it) {
    const std::size_t tbit = intern_object(it->tag_bnd, 0U, 0U, 0U);
    const std::string target_hex = oid::format_git_oid_hex(it->target_oid);
    const auto tgt_it = snap->oid_hex_to_bit_.find(target_hex);
    if (tgt_it == snap->oid_hex_to_bit_.end()) {
      return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::
          failure(GitPackErrc::missing_native_object);
    }
    snap->tag_target_bit_[tbit] = tgt_it->second;
  }

  snap->words_per_bitmap_ = (snap->objects_.size() + 63U) / 64U;

  // Build immutable checkpoint bitmaps across the topological commit order!
  const auto mark_tree_closure_into = [&](std::vector<std::uint64_t>& bm, std::size_t root_tbit) {
    if (test_bit(bm, root_tbit)) return;
    std::vector<std::size_t> stack{root_tbit};
    while (!stack.empty()) {
      const std::size_t cur = stack.back();
      stack.pop_back();
      if (test_bit(bm, cur)) continue;
      set_bit(bm, cur);
      if (const auto tit = snap->tree_children_.find(cur); tit != snap->tree_children_.end()) {
        for (const auto& [cbit, is_dir] : tit->second.children_obj_bits) {
          if (is_dir) {
            if (!test_bit(bm, cbit)) stack.push_back(cbit);
          } else {
            set_bit(bm, cbit);
          }
        }
      }
    }
  };

  // Maintain rolling bitvectors only for commits still needed by future children
  // or saved into checkpoint_bitmaps_ -> O(frontier + checkpoints) memory!
  std::vector<std::size_t> remaining_children(snap->commit_nodes_.size(), 0U);
  for (const auto& cn : snap->commit_nodes_) {
    for (const std::size_t pidx : cn.parent_commit_indices) {
      ++remaining_children[pidx];
    }
  }
  std::vector<std::vector<std::uint64_t>> transient_bm(snap->commit_nodes_.size());

  for (std::size_t cidx = 0; cidx != snap->commit_nodes_.size(); ++cidx) {
    auto& cn = snap->commit_nodes_[cidx];
    std::vector<std::uint64_t> bm(snap->words_per_bitmap_, 0ULL);
    for (const std::size_t pidx : cn.parent_commit_indices) {
      if (snap->commit_nodes_[pidx].checkpoint_slot.has_value()) {
        or_bitmap(bm, snap->checkpoint_bitmaps_[*snap->commit_nodes_[pidx].checkpoint_slot]);
      } else {
        or_bitmap(bm, transient_bm[pidx]);
      }
      if (--remaining_children[pidx] == 0U) std::vector<std::uint64_t>{}.swap(transient_bm[pidx]);
    }
    set_bit(bm, cn.object_bit);
    mark_tree_closure_into(bm, cn.root_tree_obj_bit);

    const bool is_tip = tip_commit_set.find(snap->objects_[cn.object_bit].native_id) != tip_commit_set.end();
    const bool is_stride = ((cidx + 1U) % checkpoint_stride) == 0U;
    if (is_tip || is_stride) {
      cn.checkpoint_slot = snap->checkpoint_bitmaps_.size();
      snap->checkpoint_bitmaps_.push_back(std::move(bm));
    } else if (remaining_children[cidx] > 0U) {
      transient_bm[cidx] = std::move(bm);
    }
  }

  return PackResult<std::shared_ptr<const CommitGenerationBitmapSnapshot>>::success(snap);
}

bool CommitGenerationBitmapSnapshot::contains_authorized_closure_oid(const format::w6::GitOidV21& oid) const {
  if (oid.alg != partition_key_.oid_alg) return false;
  return oid_hex_to_bit_.find(oid::format_git_oid_hex(oid)) != oid_hex_to_bit_.end();
}

std::optional<oid::GitObjectKind>
CommitGenerationBitmapSnapshot::lookup_authorized_kind(const format::w6::GitOidV21& oid) const {
  if (oid.alg != partition_key_.oid_alg) return std::nullopt;
  const auto it = oid_hex_to_bit_.find(oid::format_git_oid_hex(oid));
  if (it == oid_hex_to_bit_.end()) return std::nullopt;
  return objects_[it->second].kind;
}

std::optional<std::uint32_t> CommitGenerationBitmapSnapshot::commit_generation(
    const format::w6::GitOidV21& commit_oid) const {
  if (commit_oid.alg != partition_key_.oid_alg) return std::nullopt;
  const auto it = oid_hex_to_bit_.find(oid::format_git_oid_hex(commit_oid));
  if (it == oid_hex_to_bit_.end()) return std::nullopt;
  const auto cit = obj_bit_to_commit_idx_.find(it->second);
  if (cit == obj_bit_to_commit_idx_.end()) return std::nullopt;
  return commit_nodes_[cit->second].generation;
}

PackResult<std::vector<format::w6::GitOidV21>>
CommitGenerationBitmapSnapshot::compute_deepen_shallow_boundaries(
    std::span<const format::w6::GitOidV21> want_tips, std::uint32_t deepen_depth,
    std::optional<std::int64_t> deepen_since_s, std::span<const format::w6::GitOidV21> deepen_not_tips,
    std::uint32_t max_visited_commits, std::uint32_t* visited_out) const {
  std::uint32_t visited = 0U;

  // Mark commits excluded by deepen-not.
  std::vector<std::uint8_t> excluded_commits(commit_nodes_.size(), 0U);
  for (const auto& not_oid : deepen_not_tips) {
    const auto bit_it = oid_hex_to_bit_.find(oid::format_git_oid_hex(not_oid));
    if (bit_it == oid_hex_to_bit_.end()) continue;
    std::size_t obj_bit = bit_it->second;
    while (objects_[obj_bit].kind == oid::GitObjectKind::tag) {
      obj_bit = tag_target_bit_.at(obj_bit);
    }
    const auto cit = obj_bit_to_commit_idx_.find(obj_bit);
    if (cit == obj_bit_to_commit_idx_.end()) continue;
    std::deque<std::size_t> q{cit->second};
    while (!q.empty()) {
      const std::size_t cur = q.front();
      q.pop_front();
      if (excluded_commits[cur] != 0U) continue;
      if (++visited > max_visited_commits) {
        return PackResult<std::vector<format::w6::GitOidV21>>::failure(GitPackErrc::visited_commit_cap_exceeded);
      }
      excluded_commits[cur] = 1U;
      for (const std::size_t p : commit_nodes_[cur].parent_commit_indices) {
        if (excluded_commits[p] == 0U) q.push_back(p);
      }
    }
  }

  std::vector<std::uint32_t> best_depth(commit_nodes_.size(), std::numeric_limits<std::uint32_t>::max());
  std::deque<std::pair<std::size_t, std::uint32_t>> bfs;

  for (const auto& w_oid : want_tips) {
    const auto bit_it = oid_hex_to_bit_.find(oid::format_git_oid_hex(w_oid));
    if (bit_it == oid_hex_to_bit_.end()) {
      return PackResult<std::vector<format::w6::GitOidV21>>::failure(GitPackErrc::unauthorized_object);
    }
    std::size_t obj_bit = bit_it->second;
    while (objects_[obj_bit].kind == oid::GitObjectKind::tag) {
      obj_bit = tag_target_bit_.at(obj_bit);
    }
    const auto cit = obj_bit_to_commit_idx_.find(obj_bit);
    if (cit == obj_bit_to_commit_idx_.end()) continue;
    const std::size_t cidx = cit->second;
    if (excluded_commits[cidx] != 0U) continue;
    if (deepen_since_s.has_value() && commit_nodes_[cidx].committed_s < *deepen_since_s) continue;
    if (best_depth[cidx] > 1U) {
      best_depth[cidx] = 1U;
      bfs.emplace_back(cidx, 1U);
    }
  }

  std::unordered_set<std::size_t> boundary_indices;
  while (!bfs.empty()) {
    const auto [cidx, d] = bfs.front();
    bfs.pop_front();
    if (d > best_depth[cidx]) continue;
    if (++visited > max_visited_commits) {
      return PackResult<std::vector<format::w6::GitOidV21>>::failure(GitPackErrc::visited_commit_cap_exceeded);
    }

    const auto& cn = commit_nodes_[cidx];
    const bool at_depth_cap = (deepen_depth > 0U && d >= deepen_depth);
    bool cut_parent = false;
    if (!at_depth_cap) {
      for (const std::size_t pidx : cn.parent_commit_indices) {
        if (excluded_commits[pidx] != 0U || (deepen_since_s.has_value() &&
             commit_nodes_[pidx].committed_s < *deepen_since_s)) {
          cut_parent = true;
          continue;
        }
        if (d + 1U < best_depth[pidx]) {
          best_depth[pidx] = d + 1U;
          bfs.emplace_back(pidx, d + 1U);
        }
      }
    } else if (!cn.parent_commit_indices.empty()) {
      cut_parent = true;
    }

    if (cut_parent) boundary_indices.insert(cidx);
  }

  if (visited_out != nullptr) *visited_out = visited;
  std::vector<format::w6::GitOidV21> out;
  out.reserve(boundary_indices.size());
  for (const std::size_t idx : boundary_indices) {
    out.push_back(objects_[commit_nodes_[idx].object_bit].git_oid);
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.raw < b.raw; });
  return PackResult<std::vector<format::w6::GitOidV21>>::success(std::move(out));
}

PackResult<BitmapSelectionReport> CommitGenerationBitmapSnapshot::select_objects(
    const SecurityPartitionKey& caller_key, const BitmapSelectionRequest& request) const {
  if (!(caller_key == partition_key_)) {
    return PackResult<BitmapSelectionReport>::failure(GitPackErrc::security_context_mismatch);
  }
  if (request.wants.empty()) return PackResult<BitmapSelectionReport>::success({});

  std::uint32_t visited_commits = 0U;
  std::uint32_t checkpoints_used = 0U;

  std::unordered_set<std::size_t> shallow_commit_indices;
  for (const auto& s_oid : request.shallow_boundary_commits) {
    const auto bit_it = oid_hex_to_bit_.find(oid::format_git_oid_hex(s_oid));
    if (bit_it != oid_hex_to_bit_.end()) {
      if (const auto cit = obj_bit_to_commit_idx_.find(bit_it->second); cit != obj_bit_to_commit_idx_.end()) {
        shallow_commit_indices.insert(cit->second);
      }
    }
  }
  const bool has_shallow = !shallow_commit_indices.empty();
  const bool has_filter = request.filter.kind != PartialCloneFilterKind::none;

  const auto expand_tree_filtered = [&](std::vector<std::uint64_t>& bm, std::size_t root_tbit,
                                        const PartialCloneFilterSpec& flt) {
    if (flt.kind == PartialCloneFilterKind::tree_depth && flt.max_tree_depth == 0U) return;
    std::vector<std::pair<std::size_t, std::uint32_t>> stack{{root_tbit, 0U}};
    while (!stack.empty()) {
      const auto [tbit, d] = stack.back();
      stack.pop_back();
      if (flt.kind != PartialCloneFilterKind::tree_depth && test_bit(bm, tbit)) continue;
      set_bit(bm, tbit);
      const auto tit = tree_children_.find(tbit);
      if (tit == tree_children_.end()) continue;
      for (const auto& [cbit, is_dir] : tit->second.children_obj_bits) {
        if (is_dir) {
          if (flt.kind == PartialCloneFilterKind::tree_depth && d + 1U >= flt.max_tree_depth) continue;
          stack.emplace_back(cbit, d + 1U);
        } else {
          if (flt.kind == PartialCloneFilterKind::blob_none || flt.kind == PartialCloneFilterKind::tree_depth) {
            continue;
          }
          if (flt.kind == PartialCloneFilterKind::blob_limit &&
              objects_[cbit].logical_bytes >= flt.blob_limit_bytes) {
            continue;
          }
          set_bit(bm, cbit);
        }
      }
    }
  };

  // 1. Build 'have' exclusion bitmap (ignoring unknown client-only haves).
  std::vector<std::uint64_t> have_bm(words_per_bitmap_, 0ULL);
  std::vector<std::uint8_t> have_seen_commit(commit_nodes_.size(), 0U);
  for (const auto& h_oid : request.haves) {
    if (h_oid.alg != partition_key_.oid_alg) continue;
    const auto bit_it = oid_hex_to_bit_.find(oid::format_git_oid_hex(h_oid));
    if (bit_it == oid_hex_to_bit_.end()) continue;
    std::size_t cur_bit = bit_it->second;
    set_bit(have_bm, cur_bit);
    while (objects_[cur_bit].kind == oid::GitObjectKind::tag) {
      cur_bit = tag_target_bit_.at(cur_bit);
      set_bit(have_bm, cur_bit);
    }
    if (objects_[cur_bit].kind == oid::GitObjectKind::commit) {
      const std::size_t start_cidx = obj_bit_to_commit_idx_.at(cur_bit);
      std::deque<std::size_t> q{start_cidx};
      while (!q.empty()) {
        const std::size_t cidx = q.front();
        q.pop_front();
        if (have_seen_commit[cidx] != 0U) continue;
        have_seen_commit[cidx] = 1U;
        if (++visited_commits > request.max_visited_commits) {
          return PackResult<BitmapSelectionReport>::failure(GitPackErrc::visited_commit_cap_exceeded);
        }
        const auto& cn = commit_nodes_[cidx];
        if (!has_shallow && cn.checkpoint_slot.has_value()) {
          or_bitmap(have_bm, checkpoint_bitmaps_[*cn.checkpoint_slot]);
          ++checkpoints_used;
          continue;
        }
        set_bit(have_bm, cn.object_bit);
        expand_tree_filtered(have_bm, cn.root_tree_obj_bit, {});
        if (shallow_commit_indices.find(cidx) != shallow_commit_indices.end()) continue;
        for (const std::size_t pidx : cn.parent_commit_indices) {
          if (have_seen_commit[pidx] == 0U && !test_bit(have_bm, commit_nodes_[pidx].object_bit)) {
            q.push_back(pidx);
          }
        }
      }
    } else if (objects_[cur_bit].kind == oid::GitObjectKind::tree) {
      expand_tree_filtered(have_bm, cur_bit, {});
    }
  }

  // 2. Validate & expand 'want' OIDs within authorized reachable/promisor closure.
  std::vector<std::uint64_t> want_bm(words_per_bitmap_, 0ULL);
  std::vector<std::uint8_t> want_seen_commit(commit_nodes_.size(), 0U);

  for (const auto& w_oid : request.wants) {
    if (!format::w6::is_valid_git_oid(w_oid) || w_oid.alg != partition_key_.oid_alg) {
      return PackResult<BitmapSelectionReport>::failure(GitPackErrc::unauthorized_object);
    }
    const auto bit_it = oid_hex_to_bit_.find(oid::format_git_oid_hex(w_oid));
    if (bit_it == oid_hex_to_bit_.end()) {
      return PackResult<BitmapSelectionReport>::failure(GitPackErrc::unauthorized_object);
    }

    std::size_t cur_bit = bit_it->second;
    // Explicitly wanted object (including direct promisor blob or tree want!)
    // is ALWAYS marked into want_bm!
    set_bit(want_bm, cur_bit);

    while (objects_[cur_bit].kind == oid::GitObjectKind::tag) {
      cur_bit = tag_target_bit_.at(cur_bit);
      set_bit(want_bm, cur_bit);
    }

    if (objects_[cur_bit].kind == oid::GitObjectKind::tree) {
      // Explicit tree want (e.g. tree:0 demand hydration of one tree or subtree):
      // the explicitly wanted root tree bit is already set above; expand children
      // relative to this tree if filter allows deeper trees/blobs.
      if (request.filter.kind == PartialCloneFilterKind::tree_depth && request.filter.max_tree_depth == 0U) {
        // tree:0 with explicit tree want hydrates just that tree object itself!
      } else {
        expand_tree_filtered(want_bm, cur_bit, request.filter);
      }
    } else if (objects_[cur_bit].kind == oid::GitObjectKind::commit) {
      const std::size_t start_cidx = obj_bit_to_commit_idx_.at(cur_bit);
      std::deque<std::size_t> q{start_cidx};
      while (!q.empty()) {
        const std::size_t cidx = q.front();
        q.pop_front();
        if (want_seen_commit[cidx] != 0U || test_bit(have_bm, commit_nodes_[cidx].object_bit)) continue;
        want_seen_commit[cidx] = 1U;
        if (++visited_commits > request.max_visited_commits) {
          return PackResult<BitmapSelectionReport>::failure(GitPackErrc::visited_commit_cap_exceeded);
        }
        const auto& cn = commit_nodes_[cidx];
        if (!has_shallow && !has_filter && cn.checkpoint_slot.has_value()) {
          or_bitmap(want_bm, checkpoint_bitmaps_[*cn.checkpoint_slot]);
          ++checkpoints_used;
          continue;
        }
        set_bit(want_bm, cn.object_bit);
        expand_tree_filtered(want_bm, cn.root_tree_obj_bit, request.filter);
        if (shallow_commit_indices.find(cidx) != shallow_commit_indices.end()) continue;
        for (const std::size_t pidx : cn.parent_commit_indices) {
          if (want_seen_commit[pidx] == 0U && !test_bit(have_bm, commit_nodes_[pidx].object_bit)) {
            q.push_back(pidx);
          }
        }
      }
    }
  }

  // 3. Word-level difference: result = want_bm & ~have_bm
  BitmapSelectionReport report;
  report.visited_commits = visited_commits;
  report.bitmap_checkpoints_used = checkpoints_used;

  for (std::size_t w = 0; w != words_per_bitmap_; ++w) {
    std::uint64_t diff = want_bm[w] & ~have_bm[w];
    while (diff != 0ULL) {
      const unsigned tz = static_cast<unsigned>(__builtin_ctzll(diff));
      const std::size_t bit = (w << 6U) + tz;
      if (bit < objects_.size()) {
        const auto& o = objects_[bit];
        report.objects.push_back({o.kind, o.git_oid, o.native_id, o.logical_bytes, o.commit_generation,
                                  o.min_tree_depth, o.path_hash});
      }
      diff &= (diff - 1ULL);
    }
  }

  return PackResult<BitmapSelectionReport>::success(std::move(report));
}

void SecurityPartitionedBitmapRegistry::put_snapshot(
    std::shared_ptr<const CommitGenerationBitmapSnapshot> snapshot) {
  if (!snapshot) return;
  std::lock_guard<std::mutex> lock(mu_);
  snapshots_[snapshot->partition_key()] = std::move(snapshot);
}

std::shared_ptr<const CommitGenerationBitmapSnapshot>
SecurityPartitionedBitmapRegistry::find_snapshot(const SecurityPartitionKey& partition_key) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = snapshots_.find(partition_key);
  if (it == snapshots_.end()) {
    ++misses_;
    return nullptr;
  }
  ++hits_;
  return it->second;
}

void SecurityPartitionedBitmapRegistry::invalidate_repository(const Uuid& repository_id) {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto it = snapshots_.begin(); it != snapshots_.end();) {
    if (it->first.repository_id == repository_id) {
      it = snapshots_.erase(it);
    } else {
      ++it;
    }
  }
}

void SecurityPartitionedBitmapRegistry::clear() noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  snapshots_.clear();
}

std::size_t SecurityPartitionedBitmapRegistry::snapshot_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return snapshots_.size();
}

std::uint64_t SecurityPartitionedBitmapRegistry::lookup_hits() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return hits_;
}

std::uint64_t SecurityPartitionedBitmapRegistry::lookup_misses()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return misses_;
}

}  // namespace harnessfs::git::pack
