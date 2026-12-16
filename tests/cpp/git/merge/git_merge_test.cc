#include <harnessfs/git/merge/merge.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git::merge;
using namespace harnessfs::git::tree;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-011 CHECK FAILED at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

std::string as_str(std::span<const Byte> b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

Uuid make_uuid(std::uint8_t tag, std::uint64_t lo = 1) {
  Uuid u{};
  u[0] = tag;
  for (std::size_t i = 0; i < 8; ++i) {
    u[8 + i] = static_cast<Byte>((lo >> (i * 8U)) & 0xFFU);
  }
  return u;
}

Digest256 make_digest(std::string_view label) {
  return platform::crypto::blake3_256(label);
}

class InMemoryMergeBlobStore final : public MergeBlobStorePort {
 public:
  Digest256 put_str(std::string_view text) {
    return store_merged_blob(to_bytes(text)).value();
  }

  Digest256 put_raw(std::span<const Byte> bytes) {
    return store_merged_blob(bytes).value();
  }

  MergeResult<Bytes> read_blob(const Digest256& blob_cid) const override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = blobs_.find(blob_cid);
    if (it == blobs_.end()) {
      return MergeResult<Bytes>::failure(MergeErrc::missing_blob_payload,
                                         "unknown BlobCID");
    }
    return MergeResult<Bytes>::success(it->second);
  }

  MergeResult<Digest256> store_merged_blob(
      std::span<const Byte> logical_bytes) override {
    BlobCidStreamHasher bh(logical_bytes.size());
    HFS_CHECK(bh.append_bytes(logical_bytes).code == format::FormatErrc::none);
    const Digest256 cid = bh.finalize().value();
    std::lock_guard<std::mutex> lock(mu_);
    blobs_[cid].assign(logical_bytes.begin(), logical_bytes.end());
    return MergeResult<Digest256>::success(cid);
  }

 private:
  mutable std::mutex mu_;
  std::map<Digest256, Bytes> blobs_;
};

void test_pinned_diff3_golden_vectors_and_binary_classification() {
  // 1. UTF-8 / ASCII text eligibility vs NUL / invalid UTF-8 binary detection
  HFS_CHECK(is_eligible_diff3_text_blob(to_bytes("")));
  HFS_CHECK(is_eligible_diff3_text_blob(to_bytes("hello UTF-8 世界\n")));
  const Bytes nul_bin{'E', 'L', 'F', 0x00U, 0x01U};
  HFS_CHECK(!is_eligible_diff3_text_blob(nul_bin));
  const Bytes bad_utf8{0xFFU, 0xFEU, 0x0AU};
  HFS_CHECK(!is_eligible_diff3_text_blob(bad_utf8));

  // 2. Clean disjoint multi-hunk + converged identical edit vector
  const std::string base_txt =
      "int a = 1;\n"
      "int b = 2;\n"
      "int c = 3;\n"
      "int d = 4;\n"
      "int e = 5;\n"
      "int f = 6;\n";
  const std::string left_txt =
      "int a = 10;\n"      // Left changed line 1
      "int b = 2;\n"
      "int c = 300;\n"     // Both Left & Right converged on line 3!
      "int d = 4;\n"
      "int e = 5;\n"
      "int f = 6;\n";
  const std::string right_txt =
      "int a = 1;\n"
      "int b = 2;\n"
      "int c = 300;\n"     // Identical edit on line 3
      "int d = 4;\n"
      "int e = 50;\n"      // Right changed line 5
      "int extra = 55;\n"  // Right inserted after line 5
      "int f = 6;\n";

  const auto clean_m = diff3_merge_text_v21(
      to_bytes(base_txt), to_bytes(left_txt), to_bytes(right_txt));
  HFS_CHECK(!clean_m.has_conflicts && clean_m.conflict_hunks.empty());
  const std::string expected_clean =
      "int a = 10;\n"
      "int b = 2;\n"
      "int c = 300;\n"
      "int d = 4;\n"
      "int e = 50;\n"
      "int extra = 55;\n"
      "int f = 6;\n";
  HFS_CHECK(as_str(clean_m.merged_bytes) == expected_clean);

  // Pinned cross-architecture (x86_64 / arm64) golden digest check
  const Digest256 clean_golden =
      platform::crypto::blake3_256(std::string_view(expected_clean));
  HFS_CHECK(platform::crypto::blake3_256(clean_m.merged_bytes) == clean_golden);

  // 3. Conflicting overlapping edit produces deterministic diff3 conflict hunk
  const std::string r_conflict =
      "int a = 99;\n"  // Conflicts with Left's int a = 10;
      "int b = 2;\n"
      "int c = 300;\n"
      "int d = 4;\n"
      "int e = 5;\n"
      "int f = 6;\n";
  const auto conf_m = diff3_merge_text_v21(
      to_bytes(base_txt), to_bytes(left_txt), to_bytes(r_conflict));
  HFS_CHECK(conf_m.has_conflicts && conf_m.conflict_hunks.size() == 1U);
  HFS_CHECK(conf_m.conflict_hunks[0].base_start_line == 1U &&
            conf_m.conflict_hunks[0].base_line_count == 1U);
  const std::string expected_markers =
      "<<<<<<< ours\n"
      "int a = 10;\n"
      "||||||| base\n"
      "int a = 1;\n"
      "=======\n"
      "int a = 99;\n"
      ">>>>>>> theirs\n"
      "int b = 2;\n"
      "int c = 300;\n"
      "int d = 4;\n"
      "int e = 5;\n"
      "int f = 6;\n";
  HFS_CHECK(as_str(conf_m.merged_bytes) == expected_markers);
}

void test_o1_subtree_skipping_clean_merge_and_inert_gitattributes() {
  const Uuid repo_id = make_uuid(0xB1, 11);
  HfdtTreeStore trees;
  InMemoryMergeBlobStore blobs;

  // Untrusted .gitattributes specifying a custom merge driver MUST remain
  // completely inert in hfsd!
  const Digest256 attr_cid =
      blobs.put_str("*.cc merge=untrusted_repo_driver\n");
  const Digest256 common_cid = blobs.put_str("unchanged payload\n");
  const Digest256 svc_base =
      blobs.put_str("line1\nline2\nline3\nline4\nline5\n");
  const Digest256 svc_left =
      blobs.put_str("line1_LEFT\nline2\nline3\nline4\nline5\n");
  const Digest256 svc_right =
      blobs.put_str("line1\nline2\nline3\nline4\nline5_RIGHT\n");
  const Digest256 sh_v1 = blobs.put_str("#!/bin/sh\necho v1\n");
  const Digest256 sh_v2 = blobs.put_str("#!/bin/sh\necho v2\n");

  Digest256 t_base = trees.empty_tree_id();
  t_base = trees
               .upsert_path(t_base, ".gitattributes",
                            {to_bytes(".gitattributes"),
                             format::w6::HfdtEntryKind::file, 0U, attr_cid, {}})
               .value();
  for (int i = 0; i < 8; ++i) {
    const std::string dir = "untouched_" + std::to_string(i);
    for (int j = 0; j < 4; ++j) {
      const std::string fp = dir + "/f_" + std::to_string(j) + ".txt";
      t_base = trees
                   .upsert_path(t_base, fp,
                                {to_bytes("f_" + std::to_string(j) + ".txt"),
                                 format::w6::HfdtEntryKind::file, 0U,
                                 common_cid, {}})
                   .value();
    }
  }
  t_base = trees
               .upsert_path(t_base, "active/service.cc",
                            {to_bytes("service.cc"),
                             format::w6::HfdtEntryKind::file, 0U, svc_base, {}})
               .value();
  t_base = trees
               .upsert_path(t_base, "active/run.sh",
                            {to_bytes("run.sh"),
                             format::w6::HfdtEntryKind::file, 0U, sh_v1, {}})
               .value();
  t_base = trees
               .upsert_path(t_base, "active/obsolete.txt",
                            {to_bytes("obsolete.txt"),
                             format::w6::HfdtEntryKind::file, 0U, common_cid,
                             {}})
               .value();

  // Left: edits top of service.cc, marks run.sh executable=1, adds left_only.cc
  Digest256 t_left =
      trees
          .upsert_path(t_base, "active/service.cc",
                       {to_bytes("service.cc"), format::w6::HfdtEntryKind::file,
                        0U, svc_left, {}})
          .value();
  t_left =
      trees
          .upsert_path(t_left, "active/run.sh",
                       {to_bytes("run.sh"), format::w6::HfdtEntryKind::file, 1U,
                        sh_v1, {}})
          .value();
  t_left = trees
               .upsert_path(t_left, "active/left_only.cc",
                            {to_bytes("left_only.cc"),
                             format::w6::HfdtEntryKind::file, 0U, common_cid,
                             {}})
               .value();

  // Right: edits bottom of service.cc, updates run.sh content, deletes obsolete.txt
  Digest256 t_right =
      trees
          .upsert_path(t_base, "active/service.cc",
                       {to_bytes("service.cc"), format::w6::HfdtEntryKind::file,
                        0U, svc_right, {}})
          .value();
  t_right =
      trees
          .upsert_path(t_right, "active/run.sh",
                       {to_bytes("run.sh"), format::w6::HfdtEntryKind::file, 0U,
                        sh_v2, {}})
          .value();
  t_right = trees.erase_path(t_right, "active/obsolete.txt", false).value();

  TreeMergeOptionsV21 opts;
  opts.repository_id = repo_id;
  const auto res =
      merge_hfdt_trees_3way_v21(trees, blobs, t_base, t_left, t_right, opts);
  HFS_CHECK(res.has_value() && res.value().clean &&
            !res.value().conflict.has_value());
  HFS_CHECK(res.value().skipped_identical_subtrees >= 8U);
  HFS_CHECK(res.value().diff3_merged_files == 1U);

  const Digest256 m_root = res.value().merged_tree_id;
  const auto svc_ent = trees.lookup_path(m_root, "active/service.cc").value();
  HFS_CHECK(svc_ent.has_value());
  const auto svc_merged_bytes = blobs.read_blob(svc_ent->target_digest).value();
  HFS_CHECK(as_str(svc_merged_bytes) ==
            "line1_LEFT\nline2\nline3\nline4\nline5_RIGHT\n");

  // run.sh combines Left's executable=1 AND Right's sh_v2 content!
  const auto run_ent = trees.lookup_path(m_root, "active/run.sh").value();
  HFS_CHECK(run_ent.has_value() && run_ent->executable == 1U &&
            run_ent->target_digest == sh_v2);
  HFS_CHECK(!trees.lookup_path(m_root, "active/obsolete.txt")
                 .value()
                 .has_value());
  HFS_CHECK(trees.lookup_path(m_root, "active/left_only.cc")
                .value()
                .has_value());
}

void test_g15_all_conflict_kinds_and_durable_conflict_mr_codec() {
  const Uuid repo_id = make_uuid(0xB2, 22);
  HfdtTreeStore trees;
  InMemoryMergeBlobStore blobs;

  const Digest256 bin_b = blobs.put_raw(Bytes{0x89U, 'P', 'N', 'G', 0x00U, 1U});
  const Digest256 bin_l = blobs.put_raw(Bytes{0x89U, 'P', 'N', 'G', 0x00U, 2U});
  const Digest256 bin_r = blobs.put_raw(Bytes{0x89U, 'P', 'N', 'G', 0x00U, 3U});
  const Digest256 txt_1 = blobs.put_str("alpha\n");
  const Digest256 txt_2 = blobs.put_str("beta\n");
  const Digest256 txt_3 = blobs.put_str("gamma\n");

  Digest256 tb = trees.empty_tree_id();
  tb = trees
           .upsert_path(tb, "assets/logo.bin",
                        {to_bytes("logo.bin"), format::w6::HfdtEntryKind::file,
                         0U, bin_b, {}})
           .value();
  tb = trees
           .upsert_path(tb, "cfg/del_mod.txt",
                        {to_bytes("del_mod.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_1, {}})
           .value();
  tb = trees
           .upsert_path(tb, "src/overlap.txt",
                        {to_bytes("overlap.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_1, {}})
           .value();
  tb = trees
           .upsert_path(tb, "ren/orig.txt",
                        {to_bytes("orig.txt"), format::w6::HfdtEntryKind::file,
                         0U, txt_1, {}})
           .value();

  // Left tree: modifies logo.bin (binary), deletes del_mod.txt, edits overlap,
  // adds mode_clash.sh (exec=0), adds dir_clash/child.txt (DIR), adds add_add,
  // renames ren/orig.txt -> ren/left_name.txt
  Digest256 tl =
      trees
          .upsert_path(tb, "assets/logo.bin",
                       {to_bytes("logo.bin"), format::w6::HfdtEntryKind::file,
                        0U, bin_l, {}})
          .value();
  tl = trees.erase_path(tl, "cfg/del_mod.txt", false).value();
  tl = trees
           .upsert_path(tl, "src/overlap.txt",
                        {to_bytes("overlap.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_2, {}})
           .value();
  tl = trees
           .upsert_path(tl, "scripts/mode_clash.sh",
                        {to_bytes("mode_clash.sh"),
                         format::w6::HfdtEntryKind::file, 0U, txt_1, {}})
           .value();
  tl = trees
           .upsert_path(tl, "dir_clash/child.txt",
                        {to_bytes("child.txt"), format::w6::HfdtEntryKind::file,
                         0U, txt_1, {}})
           .value();
  tl = trees
           .upsert_path(tl, "new_file.txt",
                        {to_bytes("new_file.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_2, {}})
           .value();
  tl = trees.erase_path(tl, "ren/orig.txt", false).value();
  tl = trees
           .upsert_path(tl, "ren/left_name.txt",
                        {to_bytes("left_name.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_1, {}})
           .value();

  // Right tree: modifies logo.bin (binary), modifies del_mod.txt, edits overlap,
  // adds mode_clash.sh (exec=1), adds dir_clash (FILE!), adds add_add,
  // renames ren/orig.txt -> ren/right_name.txt
  Digest256 tr =
      trees
          .upsert_path(tb, "assets/logo.bin",
                       {to_bytes("logo.bin"), format::w6::HfdtEntryKind::file,
                        0U, bin_r, {}})
          .value();
  tr = trees
           .upsert_path(tr, "cfg/del_mod.txt",
                        {to_bytes("del_mod.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_2, {}})
           .value();
  tr = trees
           .upsert_path(tr, "src/overlap.txt",
                        {to_bytes("overlap.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_3, {}})
           .value();
  tr = trees
           .upsert_path(tr, "scripts/mode_clash.sh",
                        {to_bytes("mode_clash.sh"),
                         format::w6::HfdtEntryKind::file, 1U, txt_1, {}})
           .value();
  tr = trees
           .upsert_path(tr, "dir_clash",
                        {to_bytes("dir_clash"), format::w6::HfdtEntryKind::file,
                         0U, txt_2, {}})
           .value();
  tr = trees
           .upsert_path(tr, "new_file.txt",
                        {to_bytes("new_file.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_3, {}})
           .value();
  tr = trees.erase_path(tr, "ren/orig.txt", false).value();
  tr = trees
           .upsert_path(tr, "ren/right_name.txt",
                        {to_bytes("right_name.txt"),
                         format::w6::HfdtEntryKind::file, 0U, txt_1, {}})
           .value();

  TreeMergeOptionsV21 opts;
  opts.repository_id = repo_id;
  opts.left_renames = {{to_bytes("ren/orig.txt"), to_bytes("ren/left_name.txt")}};
  opts.right_renames = {
      {to_bytes("ren/orig.txt"), to_bytes("ren/right_name.txt")}};

  const auto out = merge_hfdt_trees_3way_v21(trees, blobs, tb, tl, tr, opts);
  HFS_CHECK(out.has_value() && !out.value().clean &&
            out.value().conflict.has_value());
  const auto& conf = *out.value().conflict;
  HFS_CHECK(conf.conflicts.size() == 7U);

  auto find_kind = [&](std::string_view p) -> MergeConflictKind {
    const Bytes pb = to_bytes(p);
    for (const auto& e : conf.conflicts) {
      if (e.primary_path == pb) return e.kind;
    }
    std::abort();
  };
  HFS_CHECK(find_kind("assets/logo.bin") == MergeConflictKind::binary_content);
  HFS_CHECK(find_kind("cfg/del_mod.txt") == MergeConflictKind::delete_modify);
  HFS_CHECK(find_kind("dir_clash") == MergeConflictKind::directory_file);
  HFS_CHECK(find_kind("new_file.txt") == MergeConflictKind::add_add_divergent);
  HFS_CHECK(find_kind("ren/orig.txt") == MergeConflictKind::rename_conflict);
  HFS_CHECK(find_kind("scripts/mode_clash.sh") ==
            MergeConflictKind::mode_or_kind_mismatch);
  HFS_CHECK(find_kind("src/overlap.txt") ==
            MergeConflictKind::text_hunk_overlap);

  // Wire round-trip of MergeConflictV2 + durable 0x47 Conflict MR builder
  const auto enc = encode_merge_conflict_v2(conf);
  HFS_CHECK(enc.has_value());
  const auto dec = decode_merge_conflict_v2(enc.value());
  HFS_CHECK(dec.has_value() && dec.value() == conf);

  const auto cmr = build_conflict_mr_record_v21(
      make_uuid(0xCC, 1), to_bytes("refs/heads/conflict/mr-1"),
      to_bytes("refs/heads/main"), make_digest("c-head"), conf);
  HFS_CHECK(cmr.has_value());
  HFS_CHECK(!cmr.value().kv_delta_0x47.key.empty() &&
            cmr.value().kv_delta_0x47.key.front() == kMergeConflictPrefix0x47);
  const auto cmr_dec =
      decode_merge_conflict_v2(cmr.value().kv_delta_0x47.value);
  HFS_CHECK(cmr_dec.has_value() &&
            cmr_dec.value().conflict_digest == conf.conflict_digest);
}

void test_g15_criss_cross_lca_virtual_base_and_fail_closed_conflict_mr() {
  const Uuid repo_id = make_uuid(0xB3, 33);
  HfdtTreeStore trees;
  HfcmCommitDag dag;
  InMemoryMergeBlobStore blobs;

  auto mk_commit = [&](const Digest256& tree_root,
                       std::vector<Digest256> parents,
                       std::string_view tag) -> Digest256 {
    format::w6::CommitRecordV21 c;
    c.repository_id = repo_id;
    c.tree_root = tree_root;
    c.parents = std::move(parents);
    c.author_record = make_digest("a");
    c.committer_record = make_digest("c");
    c.message_object = make_digest(tag);
    return dag.ingest_commit(c, !c.parents.empty(), &trees).value();
  };

  const Digest256 b_shared0 = blobs.put_str("top\nmid\nbot\n");
  const Digest256 b_shared_l = blobs.put_str("top_L\nmid\nbot\n");
  const Digest256 b_shared_r = blobs.put_str("top\nmid\nbot_R\n");
  const Digest256 b_a = blobs.put_str("from-A1\n");
  const Digest256 b_b = blobs.put_str("from-B1\n");

  // Root C0: shared.txt
  Digest256 t0 =
      trees
          .upsert_path(trees.empty_tree_id(), "shared.txt",
                       {to_bytes("shared.txt"), format::w6::HfdtEntryKind::file,
                        0U, b_shared0, {}})
          .value();
  const Digest256 c0 = mk_commit(t0, {}, "c0");

  // LCA1 (A1): adds a.txt
  const Digest256 t_a1 =
      trees
          .upsert_path(t0, "a.txt",
                       {to_bytes("a.txt"), format::w6::HfdtEntryKind::file, 0U,
                        b_a, {}})
          .value();
  const Digest256 c_a1 = mk_commit(t_a1, {c0}, "a1");

  // LCA2 (B1): adds b.txt
  const Digest256 t_b1 =
      trees
          .upsert_path(t0, "b.txt",
                       {to_bytes("b.txt"), format::w6::HfdtEntryKind::file, 0U,
                        b_b, {}})
          .value();
  const Digest256 c_b1 = mk_commit(t_b1, {c0}, "b1");

  // Criss-cross tip L2 (parents={A1, B1}, edits top of shared.txt)
  Digest256 t_ab =
      trees
          .upsert_path(t_a1, "b.txt",
                       {to_bytes("b.txt"), format::w6::HfdtEntryKind::file, 0U,
                        b_b, {}})
          .value();
  const Digest256 t_l2 =
      trees
          .upsert_path(t_ab, "shared.txt",
                       {to_bytes("shared.txt"), format::w6::HfdtEntryKind::file,
                        0U, b_shared_l, {}})
          .value();
  const Digest256 c_l2 = mk_commit(t_l2, {c_a1, c_b1}, "criss-left");

  // Criss-cross tip R2 (parents={A1, B1}, edits bottom of shared.txt)
  const Digest256 t_r2 =
      trees
          .upsert_path(t_ab, "shared.txt",
                       {to_bytes("shared.txt"), format::w6::HfdtEntryKind::file,
                        0U, b_shared_r, {}})
          .value();
  const Digest256 c_r2 = mk_commit(t_r2, {c_a1, c_b1}, "criss-right");

  HFS_CHECK(dag.find_merge_bases(c_l2, c_r2).value().size() == 2U);

  // 1. Bounded virtual merge base merges compatible LCAs {A1, B1} cleanly and
  // is symmetric across (L2, R2) vs (R2, L2)!
  TreeMergeOptionsV21 v_opts;
  v_opts.repository_id = repo_id;
  v_opts.criss_cross_policy =
      CrissCrossMergePolicy::bounded_virtual_merge_base;
  const auto vm_lr =
      merge_hfcm_commits_3way_v21(trees, dag, blobs, c_l2, c_r2, v_opts);
  const auto vm_rl =
      merge_hfcm_commits_3way_v21(trees, dag, blobs, c_r2, c_l2, v_opts);
  HFS_CHECK(vm_lr.has_value() && vm_lr.value().clean &&
            vm_lr.value().virtual_lca_merges == 1U);
  HFS_CHECK(vm_rl.has_value() && vm_rl.value().clean &&
            vm_lr.value().merged_tree_id == vm_rl.value().merged_tree_id);

  // 2. Fail-closed policy OR conflicting criss-cross LCAs emits durable
  // criss_cross_ambiguous_lca MergeConflictV2!
  TreeMergeOptionsV21 fc_opts = v_opts;
  fc_opts.criss_cross_policy = CrissCrossMergePolicy::fail_closed_conflict_mr;
  const auto fc_out =
      merge_hfcm_commits_3way_v21(trees, dag, blobs, c_l2, c_r2, fc_opts);
  HFS_CHECK(fc_out.has_value() && !fc_out.value().clean &&
            fc_out.value().conflict.has_value() &&
            fc_out.value().conflict->conflicts[0].kind ==
                MergeConflictKind::criss_cross_ambiguous_lca);

  // Conflicting LCAs {A1_bad, B1_bad} also fail closed under bounded_virtual_merge_base!
  const Digest256 t_a1_bad =
      trees
          .upsert_path(t0, "clash.txt",
                       {to_bytes("clash.txt"), format::w6::HfdtEntryKind::file,
                        0U, b_a, {}})
          .value();
  const Digest256 t_b1_bad =
      trees
          .upsert_path(t0, "clash.txt",
                       {to_bytes("clash.txt"), format::w6::HfdtEntryKind::file,
                        0U, b_b, {}})
          .value();
  const Digest256 c_a1_bad = mk_commit(t_a1_bad, {c0}, "a1-bad");
  const Digest256 c_b1_bad = mk_commit(t_b1_bad, {c0}, "b1-bad");
  const Digest256 c_l3 = mk_commit(t_l2, {c_a1_bad, c_b1_bad}, "l3-bad");
  const Digest256 c_r3 = mk_commit(t_r2, {c_a1_bad, c_b1_bad}, "r3-bad");

  const auto bad_lca_out =
      merge_hfcm_commits_3way_v21(trees, dag, blobs, c_l3, c_r3, v_opts);
  HFS_CHECK(bad_lca_out.has_value() && !bad_lca_out.value().clean &&
            bad_lca_out.value().conflict.has_value() &&
            bad_lca_out.value().conflict->conflicts[0].kind ==
                MergeConflictKind::criss_cross_ambiguous_lca);

  // Concurrent TSan determinism stress
  std::vector<std::thread> workers;
  std::atomic<std::size_t> done{0};
  for (std::size_t tid = 0; tid < 6U; ++tid) {
    workers.emplace_back([&]() {
      auto r =
          merge_hfcm_commits_3way_v21(trees, dag, blobs, c_l2, c_r2, v_opts);
      HFS_CHECK(r.has_value() && r.value().clean &&
                r.value().merged_tree_id == vm_lr.value().merged_tree_id);
      done.fetch_add(1U, std::memory_order_relaxed);
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(done.load() == 6U);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_merge_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_pinned_diff3_golden_vectors_and_binary_classification();
  test_o1_subtree_skipping_clean_merge_and_inert_gitattributes();
  test_g15_all_conflict_kinds_and_durable_conflict_mr_codec();
  test_g15_criss_cross_lca_virtual_base_and_fail_closed_conflict_mr();

  if (g_verbose) {
    std::cout << "git_merge_test: all G-15 3-way Merkle merge & MergeConflictV2 checks passed\n";
  }
  return 0;
}
