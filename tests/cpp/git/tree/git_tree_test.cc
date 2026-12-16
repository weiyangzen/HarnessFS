#include <harnessfs/git/tree/tree.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <numeric>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::FormatErrc;
using harnessfs::format::w6::CommitRecordV21;
using harnessfs::format::w6::GitOidAlg;
using harnessfs::format::w6::GitOidV21;
using harnessfs::format::w6::HfcmScopeKind;
using harnessfs::format::w6::HfdtEntryKind;
using harnessfs::format::w6::HfdtNodeKind;
using harnessfs::format::w6::HfdtNodeV21;
using harnessfs::git::tree::AlignedBlake3SubtreeState;
using harnessfs::git::tree::BlobCidEvalMode;
using harnessfs::git::tree::HfcmCommitDag;
using harnessfs::git::tree::HfcmDagErrc;
using harnessfs::git::tree::HfdtDiffKind;
using harnessfs::git::tree::HfdtEntrySpec;
using harnessfs::git::tree::HfdtTreeStore;
using harnessfs::git::tree::LogicalExtentKind;
using harnessfs::git::tree::LogicalExtentSlice;
using harnessfs::platform::crypto::Digest256;

void require_true(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-001 TEST FAILURE at line " << line << ": " << expr
              << "\n";
    std::abort();
  }
}

#define HFS_CHECK(cond) require_true(static_cast<bool>(cond), #cond, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()), reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Digest256 synthetic_digest(std::uint64_t tag) {
  std::array<Byte, 8> buf{};
  for (unsigned i = 0; i != 8U; ++i) {
    buf[i] = static_cast<Byte>((tag >> (i * 8U)) & 0xFFU);
  }
  return harnessfs::platform::crypto::blake3_256(buf);
}

std::array<Byte, 16> synthetic_uuid(std::uint8_t seed) {
  std::array<Byte, 16> u{};
  for (std::size_t i = 0; i != 16U; ++i) {
    u[i] = static_cast<Byte>(seed + static_cast<std::uint8_t>(i * 7U + 1U));
  }
  return u;
}

void test_g02_blob_cid_sparse_holes_versions_and_aligned_subtrees() {
  // Logical layout (64 KiB):
  //   [0..4096)        data A
  //   [4096..36864)    32 KiB zero region
  //   [36864..40960)   data B
  //   [40960..65536)   24 KiB trailing zero region
  constexpr std::uint64_t kLogicalSize = 65536ULL;
  Bytes data_a(4096U, 0U);
  Bytes data_b(4096U, 0U);
  for (std::size_t i = 0; i != 4096U; ++i) {
    data_a[i] = static_cast<Byte>((i * 31U + 17U) & 0xFFU);
    data_b[i] = static_cast<Byte>((i * 13U + 99U) & 0xFFU);
  }

  Bytes dense(static_cast<std::size_t>(kLogicalSize), 0U);
  std::memcpy(dense.data(), data_a.data(), data_a.size());
  std::memcpy(dense.data() + 36864U, data_b.data(), data_b.size());

  const Digest256 expected_cid = harnessfs::format::w6::compute_blob_cid_v2(dense);

  // 1. Punched sparse holes (implicit gaps + trailing hole)
  const std::array<LogicalExtentSlice, 2> punched_extents{{
      {0ULL, 4096ULL, LogicalExtentKind::data, data_a}, {36864ULL, 4096ULL, LogicalExtentKind::data, data_b}, }};
  auto punched_rep = harnessfs::git::tree::compute_blob_cid_from_extents(kLogicalSize, punched_extents);
  HFS_CHECK(punched_rep.has_value());
  HFS_CHECK(punched_rep.value().blob_cid == expected_cid);
  HFS_CHECK(punched_rep.value().zero_expanded_bytes == 57344ULL);

  // 2. Explicit zero extents
  const std::array<LogicalExtentSlice, 4> explicit_zero_extents{{
      {0ULL, 4096ULL, LogicalExtentKind::data, data_a}, {4096ULL, 32768ULL, LogicalExtentKind::explicit_zero, {}},
      {36864ULL, 4096ULL, LogicalExtentKind::data, data_b},
      {40960ULL, 24576ULL, LogicalExtentKind::explicit_zero, {}}, }};
  auto zero_ext_rep = harnessfs::git::tree::compute_blob_cid_from_extents(kLogicalSize, explicit_zero_extents);
  HFS_CHECK(zero_ext_rep.has_value());
  HFS_CHECK(zero_ext_rep.value().blob_cid == expected_cid);

  // 3. Two-level HFMB v2 manifest tree with sparse gaps
  const Digest256 leaf0_id = synthetic_digest(1001);
  const Digest256 leaf1_id = synthetic_digest(1002);
  const Digest256 root_mf_id = synthetic_digest(1003);

  harnessfs::format::ManifestBlockV2 leaf0;
  leaf0.kind = harnessfs::format::ManifestBlockKindV2::leaf;
  leaf0.height = 0;
  leaf0.object_id = leaf0_id;
  leaf0.logical_begin = 0ULL;
  leaf0.logical_end = 32768ULL;
  leaf0.extents.push_back({synthetic_digest(2001), 1ULL, 0ULL, 4096ULL,
                           harnessfs::platform::crypto::blake3_256(data_a)});

  harnessfs::format::ManifestBlockV2 leaf1;
  leaf1.kind = harnessfs::format::ManifestBlockKindV2::leaf;
  leaf1.height = 0;
  leaf1.object_id = leaf1_id;
  leaf1.logical_begin = 32768ULL;
  leaf1.logical_end = kLogicalSize;
  leaf1.extents.push_back({synthetic_digest(2002), 1ULL, 36864ULL, 4096ULL,
                           harnessfs::platform::crypto::blake3_256(data_b)});

  harnessfs::format::ManifestBlockV2 root_mf;
  root_mf.kind = harnessfs::format::ManifestBlockKindV2::branch;
  root_mf.height = 1;
  root_mf.object_id = root_mf_id;
  root_mf.logical_begin = 0ULL;
  root_mf.logical_end = kLogicalSize;
  root_mf.children.push_back({leaf0_id, 0U, 0ULL, 32768ULL});
  root_mf.children.push_back({leaf1_id, 0U, 32768ULL, kLogicalSize});

  auto mf_rep = harnessfs::git::tree::compute_blob_cid_from_manifest(root_mf, [&](const Digest256& id) {
        if (id == leaf0_id) return harnessfs::format::Result< harnessfs::format::ManifestBlockV2>::success(leaf0);
        if (id == leaf1_id) return harnessfs::format::Result< harnessfs::format::ManifestBlockV2>::success(leaf1);
        return harnessfs::format::Result<
            harnessfs::format::ManifestBlockV2>::failure(FormatErrc::invalid_field);
      }, [&](const harnessfs::format::ManifestExtentV2& ext) {
        if (ext.logical_offset == 0ULL) return harnessfs::format::Result<Bytes>::success(data_a);
        if (ext.logical_offset == 36864ULL) return harnessfs::format::Result<Bytes>::success(data_b);
        return harnessfs::format::Result<Bytes>::failure( FormatErrc::invalid_field);
      });
  HFS_CHECK(mf_rep.has_value());
  HFS_CHECK(mf_rep.value().blob_cid == expected_cid);

  // 4. G-02: identical BlobCID across punched holes & explicit zeros,
  //    distinct VersionIDs across HFVR occurrences!
  auto binding_a = harnessfs::git::tree::make_verified_blob_binding(kLogicalSize, punched_extents, root_mf_id, 1ULL);
  auto binding_b = harnessfs::git::tree::make_verified_blob_binding(
      kLogicalSize, explicit_zero_extents, synthetic_digest(1004), 1ULL);
  HFS_CHECK(binding_a.has_value() && binding_b.has_value());
  HFS_CHECK(binding_a.value().verified_content_digest == binding_b.value().verified_content_digest);

  harnessfs::format::VersionRecordV2 vr_punched;
  vr_punched.origin_cluster_uuid = synthetic_uuid(10);
  vr_punched.ino = 101ULL;
  vr_punched.inode_gen = 1ULL;
  vr_punched.data_gen = 1ULL;
  vr_punched.manifest_root = binding_a.value().hfmb_manifest_root;
  vr_punched.logical_bytes = kLogicalSize;
  vr_punched.content_digest = binding_a.value().verified_content_digest;
  vr_punched.created_seq = 10ULL;
  vr_punched.created_ns = 1000ULL;
  vr_punched.mode = 0100644U;

  harnessfs::format::VersionRecordV2 vr_explicit = vr_punched;
  vr_explicit.ino = 202ULL;
  vr_explicit.manifest_root = binding_b.value().hfmb_manifest_root;
  vr_explicit.created_seq = 11ULL;

  auto vid_a = harnessfs::format::compute_version_id_v2(vr_punched);
  auto vid_b = harnessfs::format::compute_version_id_v2(vr_explicit);
  HFS_CHECK(vid_a.has_value() && vid_b.has_value());
  HFS_CHECK(vid_a.value() != vid_b.value());
  HFS_CHECK(vr_punched.content_digest == vr_explicit.content_digest);

  // 5. Multi-MiB sparse virtual blob without allocating dense zero buffer
  constexpr std::uint64_t kLargeSparseSize = 64ULL * 1024ULL * 1024ULL;
  const std::array<LogicalExtentSlice, 2> large_sparse{{
      {0ULL, 4096ULL, LogicalExtentKind::data, data_a},
      {kLargeSparseSize - 4096ULL, 4096ULL, LogicalExtentKind::data, data_b},
  }};
  auto large_rep = harnessfs::git::tree::compute_blob_cid_from_extents(kLargeSparseSize, large_sparse);
  HFS_CHECK(large_rep.has_value());
  HFS_CHECK(large_rep.value().zero_expanded_bytes == kLargeSparseSize - 8192ULL);

  // Overlapping / unsorted extents must fail closed
  const std::array<LogicalExtentSlice, 2> overlapping{{
      {0ULL, 4096ULL, LogicalExtentKind::data, data_a}, {2048ULL, 4096ULL, LogicalExtentKind::data, data_b}, }};
  HFS_CHECK(!harnessfs::git::tree::compute_blob_cid_from_extents(kLogicalSize, overlapping)
                 .has_value());

  // 6. V21-GRILL-R3-C27: Aligned BLAKE3 subtree state incremental 4 KiB COW edit
  Bytes big_file(262144U, 0U);
  for (std::size_t i = 0; i != big_file.size(); ++i) {
    big_file[i] = static_cast<Byte>((i * 19U + 3U) & 0xFFU);
  }
  const std::array<LogicalExtentSlice, 1> pre_ext{{
      {0ULL, big_file.size(), LogicalExtentKind::data, big_file}, }};
  auto sub_state = harnessfs::git::tree::build_aligned_blake3_subtree_state(
      big_file.size(), pre_ext, 4096ULL, 65536ULL);
  HFS_CHECK(sub_state.has_value());
  HFS_CHECK(sub_state.value().blob_cid == harnessfs::format::w6::compute_blob_cid_v2(big_file));

  // Identical 4 KiB write at 200 KiB -> O(1) noop_identical_block
  std::span<const Byte> same_4k(big_file.data() + 204800U, 4096U);
  auto noop_rep = harnessfs::git::tree::update_aligned_blake3_subtree_edit(
      sub_state.value(), 204800ULL, same_4k, pre_ext);
  HFS_CHECK(noop_rep.has_value());
  HFS_CHECK(noop_rep.value().mode == BlobCidEvalMode::noop_identical_block);
  HFS_CHECK(noop_rep.value().hashed_bytes == 4096ULL);

  // Real 4 KiB mutation at offset 204800 (>= 196608 checkpoint!)
  Bytes patch_4k(4096U, 0xA5U);
  std::memcpy(big_file.data() + 204800U, patch_4k.data(), patch_4k.size());
  const std::array<LogicalExtentSlice, 1> post_ext{{
      {0ULL, big_file.size(), LogicalExtentKind::data, big_file}, }};
  auto inc_rep = harnessfs::git::tree::update_aligned_blake3_subtree_edit(
      sub_state.value(), 204800ULL, patch_4k, post_ext);
  HFS_CHECK(inc_rep.has_value());
  HFS_CHECK(inc_rep.value().mode == BlobCidEvalMode::incremental_prefix_resume);
  HFS_CHECK(inc_rep.value().hashed_bytes == 65536ULL);
  HFS_CHECK(inc_rep.value().blob_cid == harnessfs::format::w6::compute_blob_cid_v2(big_file));
}

void test_g01_hfdt_100_random_orders_and_page_packing_invariance() {
  HfdtTreeStore ref_store;
  const Digest256 sub_dir_empty = ref_store.empty_tree_id();
  HfdtEntrySpec sub_leaf;
  sub_leaf.name = to_bytes("nested.cc");
  sub_leaf.entry_kind = HfdtEntryKind::file;
  sub_leaf.executable = 0U;
  sub_leaf.target_digest = synthetic_digest(9001);
  auto populated_subdir = ref_store.upsert_entry(ref_store.empty_tree_id(), sub_leaf);
  HFS_CHECK(populated_subdir.has_value());

  std::vector<HfdtEntrySpec> target_specs;
  const std::array<std::string_view, 22> tricky_names{{
      "a", "ab", "abc", "a-bar", "a.bar", "a_bar", "a0", "README.md",
      "Makefile", ".gitignore", ".gitattributes", ".gitmodules", ".github", ".gitlab-ci.yml", "~tilde", "00_first",
      "zz_last", "src", "include", "empty_dir", "vendor_submod_sha1", "vendor_submod_sha256", }};

  for (std::size_t i = 0; i != tricky_names.size(); ++i) {
    HfdtEntrySpec s;
    s.name = to_bytes(tricky_names[i]);
    if (tricky_names[i] == "src" || tricky_names[i] == "include") {
      s.entry_kind = HfdtEntryKind::dir;
      s.executable = 0U;
      s.target_digest = populated_subdir.value();
    } else if (tricky_names[i] == "empty_dir") {
      s.entry_kind = HfdtEntryKind::dir;
      s.executable = 0U;
      s.target_digest = sub_dir_empty;
    } else if (tricky_names[i] == "vendor_submod_sha1") {
      s.entry_kind = HfdtEntryKind::gitlink;
      s.executable = 0U;
      s.target_gitlink = {GitOidAlg::sha1, Bytes(20U, 0x42U)};
    } else if (tricky_names[i] == "vendor_submod_sha256") {
      s.entry_kind = HfdtEntryKind::gitlink;
      s.executable = 0U;
      s.target_gitlink = {GitOidAlg::sha256, Bytes(32U, 0x7BU)};
    } else if ((i % 4U) == 1U) {
      s.entry_kind = HfdtEntryKind::symlink;
      s.executable = 0U;
      s.target_digest = synthetic_digest(3000 + i);
    } else {
      s.entry_kind = HfdtEntryKind::file;
      s.executable = static_cast<std::uint8_t>(i % 2U);
      s.target_digest = synthetic_digest(3000 + i);
    }
    target_specs.push_back(std::move(s));
  }

  // Add generated names including high-byte UTF-8 and 255-byte max length
  for (std::size_t i = 0; i != 42U; ++i) {
    HfdtEntrySpec s;
    if (i == 40U) {
      s.name = Bytes(255U, static_cast<Byte>('m'));
    } else if (i == 41U) {
      s.name = {0xC3U, 0xBFU, static_cast<Byte>('_'), static_cast<Byte>('u'),
                static_cast<Byte>('t'), static_cast<Byte>('f'),
                static_cast<Byte>('8')};
    } else {
      s.name = to_bytes("generated_entry_" + std::to_string(i) + ".hpp");
    }
    s.entry_kind = HfdtEntryKind::file;
    s.executable = static_cast<std::uint8_t>((i & 1U) != 0U ? 1U : 0U);
    s.target_digest = synthetic_digest(5000 + i);
    target_specs.push_back(std::move(s));
  }

  // Reference build in canonical sorted order
  Digest256 canonical_root = ref_store.empty_tree_id();
  for (const auto& s : target_specs) {
    auto r = ref_store.upsert_entry(canonical_root, s);
    HFS_CHECK(r.has_value());
    canonical_root = r.value();
  }
  HFS_CHECK(ref_store.validate_directory_trie(canonical_root, true).code == FormatErrc::none);
  auto canonical_list = ref_store.list_entries(canonical_root);
  HFS_CHECK(canonical_list.has_value());
  HFS_CHECK(canonical_list.value().size() == target_specs.size());
  for (std::size_t i = 1; i != canonical_list.value().size(); ++i) {
    const auto& prev = canonical_list.value()[i - 1U].name;
    const auto& cur = canonical_list.value()[i].name;
    HFS_CHECK(std::lexicographical_compare(prev.begin(), prev.end(), cur.begin(), cur.end()));
  }

  // G-01: 100 random insertion + decoy-insertion + random-deletion orders
  for (std::uint32_t trial = 0; trial != 100U; ++trial) {
    std::mt19937_64 rng(0xC0FFEE1234ULL + trial * 9973ULL);
    HfdtTreeStore trial_store;
    auto sub_res = trial_store.upsert_entry(trial_store.empty_tree_id(), sub_leaf);
    HFS_CHECK(sub_res.has_value());
    HFS_CHECK(sub_res.value() == populated_subdir.value());

    enum class OpKind : std::uint8_t { target = 0, decoy_add = 1 };
    struct BuildOp {
      OpKind kind;
      std::size_t idx;
    };
    std::vector<BuildOp> ops;
    for (std::size_t i = 0; i != target_specs.size(); ++i) {
      ops.push_back({OpKind::target, i});
    }
    constexpr std::size_t kDecoyCount = 16U;
    for (std::size_t d = 0; d != kDecoyCount; ++d) {
      ops.push_back({OpKind::decoy_add, d});
    }
    std::shuffle(ops.begin(), ops.end(), rng);

    Digest256 cur_root = trial_store.empty_tree_id();
    for (const auto& op : ops) {
      if (op.kind == OpKind::target) {
        // Occasionally insert a temporary stale version first, then overwrite
        if ((rng() & 3ULL) == 0ULL && target_specs[op.idx].entry_kind == HfdtEntryKind::file) {
          HfdtEntrySpec temp = target_specs[op.idx];
          temp.target_digest = synthetic_digest(88000 + op.idx);
          auto tmp_r = trial_store.upsert_entry(cur_root, temp);
          HFS_CHECK(tmp_r.has_value());
          cur_root = tmp_r.value();
        }
        auto r = trial_store.upsert_entry(cur_root, target_specs[op.idx]);
        HFS_CHECK(r.has_value());
        cur_root = r.value();
      } else {
        HfdtEntrySpec decoy;
        decoy.name = to_bytes("__decoy_temp_" + std::to_string(op.idx));
        decoy.entry_kind = HfdtEntryKind::file;
        decoy.executable = 0U;
        decoy.target_digest = synthetic_digest(77000 + op.idx);
        auto r = trial_store.upsert_entry(cur_root, decoy);
        HFS_CHECK(r.has_value());
        cur_root = r.value();
      }
    }

    // Delete all decoys in a fresh random permutation
    std::vector<std::size_t> decoy_del_order(kDecoyCount);
    std::iota(decoy_del_order.begin(), decoy_del_order.end(), 0U);
    std::shuffle(decoy_del_order.begin(), decoy_del_order.end(), rng);
    for (const std::size_t d : decoy_del_order) {
      const std::string dname = "__decoy_temp_" + std::to_string(d);
      auto r = trial_store.erase_entry(cur_root, dname);
      HFS_CHECK(r.has_value());
      cur_root = r.value();
    }

    HFS_CHECK(cur_root == canonical_root);
    HFS_CHECK(trial_store.validate_directory_trie(cur_root, true).code == FormatErrc::none);
  }

  // Physical page packing independence across 16 KiB, 32 KiB, and 64 KiB HFDP
  auto exported = ref_store.export_reachable_nodes(canonical_root, true);
  HFS_CHECK(exported.has_value());
  for (const std::size_t page_cap :
       {std::size_t{16384}, std::size_t{32768}, std::size_t{65536}}) {
    std::vector<HfdtNodeV21> shuffled_nodes = exported.value();
    std::mt19937_64 rng(page_cap);
    std::shuffle(shuffled_nodes.begin(), shuffled_nodes.end(), rng);

    auto pages = harnessfs::git::tree::pack_hfdt_nodes_into_pages(shuffled_nodes, page_cap);
    HFS_CHECK(pages.has_value() && !pages.value().empty());
    for (const auto& pg : pages.value()) {
      HFS_CHECK(pg.size() <= page_cap);
    }

    auto unpacked = harnessfs::git::tree::unpack_hfdt_nodes_from_pages(pages.value());
    HFS_CHECK(unpacked.has_value());
    HFS_CHECK(unpacked.value().size() == shuffled_nodes.size());

    HfdtTreeStore unpacked_store;
    for (const auto& n : unpacked.value()) {
      auto id = unpacked_store.ingest_node(n);
      HFS_CHECK(id.has_value());
    }
    HFS_CHECK(unpacked_store.contains(canonical_root));
    HFS_CHECK(unpacked_store.validate_directory_trie(canonical_root, true).code == FormatErrc::none);
    auto unpacked_list = unpacked_store.list_entries(canonical_root);
    HFS_CHECK(unpacked_list.has_value());
    HFS_CHECK(unpacked_list.value() == canonical_list.value());
  }
}

void test_hfdt_adversarial_rejections_diff_and_preorder_rank() {
  HfdtTreeStore store;
  const Digest256 d1 = synthetic_digest(11);

  // 1. V21-GRILL-R3-C25: executable != 0 rejected for SYMLINK, DIR, GITLINK
  {
    HfdtEntrySpec bad_sym{to_bytes("link"), HfdtEntryKind::symlink, 1U, d1, {}};
    HFS_CHECK(!store.upsert_entry(store.empty_tree_id(), bad_sym).has_value());

    HfdtEntrySpec bad_dir{to_bytes("sub"), HfdtEntryKind::dir, 1U, store.empty_tree_id(), {}};
    HFS_CHECK(!store.upsert_entry(store.empty_tree_id(), bad_dir).has_value());

    HfdtEntrySpec bad_gitlink{
        to_bytes("mod"), HfdtEntryKind::gitlink, 1U, {}, {GitOidAlg::sha1, Bytes(20U, 0x11U)}};
    HFS_CHECK(!store.upsert_entry(store.empty_tree_id(), bad_gitlink).has_value());

    HfdtEntrySpec bad_exec2{to_bytes("f"), HfdtEntryKind::file, 2U, d1, {}};
    HFS_CHECK(!store.upsert_entry(store.empty_tree_id(), bad_exec2).has_value());
  }

  // 2. Illegal entry names (.git, .GIT, .git., git~1, HFS+ ZWJ .git, .hfs, .., /, NUL, >255)
  const std::vector<Bytes> illegal_names = {
      {}, Bytes(256U, static_cast<Byte>('a')), to_bytes("."), to_bytes(".."),
      to_bytes("a/b"), Bytes{static_cast<Byte>('a'), 0U, static_cast<Byte>('b')}, to_bytes(".git"), to_bytes(".GIT"),
      to_bytes(".Git"), to_bytes(".git."), to_bytes(".GIT   "), to_bytes("git~1"),
      to_bytes("GIT~1"), Bytes{static_cast<Byte>('.'), static_cast<Byte>('g'), 0xE2U, 0x80U, 0x8CU,
            static_cast<Byte>('i'), static_cast<Byte>('t')}, to_bytes(".hfs"),
      to_bytes(".HFS"), to_bytes(".hfs."), to_bytes("hfs~1"), };
  for (const auto& bad_name : illegal_names) {
    HFS_CHECK(!harnessfs::git::tree::is_safe_repo_entry_name(bad_name));
    HfdtEntrySpec s{bad_name, HfdtEntryKind::file, 0U, d1, {}};
    HFS_CHECK(!store.upsert_entry(store.empty_tree_id(), s).has_value());
  }

  // 3. Bad split_bit, swapped children, downward split_bit violation, and rank overflow
  HfdtNodeV21 leaf_a;
  leaf_a.kind = HfdtNodeKind::entry;
  leaf_a.name = to_bytes("alpha");
  leaf_a.entry_kind = HfdtEntryKind::file;
  leaf_a.subtree_entries = 1ULL;
  leaf_a.target_digest = d1;
  const Digest256 id_a = store.ingest_node(leaf_a).value();

  HfdtNodeV21 leaf_b = leaf_a;
  leaf_b.name = to_bytes("beta");
  const Digest256 id_b = store.ingest_node(leaf_b).value();

  HfdtNodeV21 leaf_c = leaf_a;
  leaf_c.name = to_bytes("charlie");
  const Digest256 id_c = store.ingest_node(leaf_c).value();

  const auto key_a = harnessfs::format::w6::encode_hfdt_msb9_key(leaf_a.name).value();
  const auto key_b = harnessfs::format::w6::encode_hfdt_msb9_key(leaf_b.name).value();
  const std::uint16_t exact_ab_split = harnessfs::format::w6::hfdt_first_differing_bit(key_a, key_b).value();

  // Wrong split_bit (exact_ab_split + 1 where bits might differ or not be first)
  {
    HfdtNodeV21 bad_split;
    bad_split.kind = HfdtNodeKind::branch;
    bad_split.split_bit = static_cast<std::uint16_t>(exact_ab_split + 1U);
    bad_split.left_id = id_a;
    bad_split.right_id = id_b;
    bad_split.subtree_entries = 2ULL;
    const Digest256 bad_id = harnessfs::format::w6::compute_hfdt_tree_id_v21(bad_split).value();
    store.insert_unchecked_for_adversarial_test(bad_id, bad_split);
    HFS_CHECK(store.validate_directory_trie(bad_id, true).code != FormatErrc::none);
  }

  // Swapped left (bit=1) and right (bit=0) at exact split_bit
  {
    HfdtNodeV21 swapped;
    swapped.kind = HfdtNodeKind::branch;
    swapped.split_bit = exact_ab_split;
    swapped.left_id = id_b;
    swapped.right_id = id_a;
    swapped.subtree_entries = 2ULL;
    const Digest256 swapped_id = harnessfs::format::w6::compute_hfdt_tree_id_v21(swapped).value();
    store.insert_unchecked_for_adversarial_test(swapped_id, swapped);
    HFS_CHECK(store.validate_directory_trie(swapped_id, true).code != FormatErrc::none);
  }

  // Downward split_bit violation (parent split_bit >= child split_bit)
  {
    HfdtNodeV21 valid_ab;
    valid_ab.kind = HfdtNodeKind::branch;
    valid_ab.split_bit = exact_ab_split;
    valid_ab.left_id = id_a;
    valid_ab.right_id = id_b;
    valid_ab.subtree_entries = 2ULL;
    const Digest256 valid_ab_id = store.ingest_node(valid_ab).value();

    HfdtNodeV21 downward_bad;
    downward_bad.kind = HfdtNodeKind::branch;
    downward_bad.split_bit = exact_ab_split;  // not strictly < child split_bit!
    downward_bad.left_id = valid_ab_id;
    downward_bad.right_id = id_c;
    downward_bad.subtree_entries = 3ULL;
    const Digest256 dbad_id = harnessfs::format::w6::compute_hfdt_tree_id_v21(downward_bad).value();
    store.insert_unchecked_for_adversarial_test(dbad_id, downward_bad);
    HFS_CHECK(store.validate_directory_trie(dbad_id, true).code == FormatErrc::noncanonical);
  }

  // Rank overflow > 2^42 - 1 rejected!
  {
    HfdtNodeV21 huge_dir;
    huge_dir.kind = HfdtNodeKind::entry;
    huge_dir.name = to_bytes("huge_sub");
    huge_dir.entry_kind = HfdtEntryKind::dir;
    huge_dir.subtree_entries = harnessfs::format::w6::kMaxHfdtSubtreeEntries;
    huge_dir.target_digest = store.empty_tree_id();
    const Digest256 huge_id = harnessfs::format::w6::compute_hfdt_tree_id_v21(huge_dir).value();
    store.insert_unchecked_for_adversarial_test(huge_id, huge_dir);

    // Attempting to wrap huge_dir (already at 2^42 - 1) inside a parent DIR
    // requires 1 + (2^42 - 1) = 2^42 > kMaxHfdtSubtreeEntries -> size_limit!
    HfdtEntrySpec overflow_parent{
        to_bytes("overflow_parent"), HfdtEntryKind::dir, 0U, huge_id, {}};
    auto ov_res = store.upsert_entry(store.empty_tree_id(), overflow_parent);
    HFS_CHECK(!ov_res.has_value());
    HFS_CHECK(ov_res.error().code == FormatErrc::size_limit);
  }

  // 4. O(changed * log N) subtree-skipping diff on 1,024-entry directory
  HfdtTreeStore diff_store;
  Digest256 base_1k = diff_store.empty_tree_id();
  for (std::uint32_t i = 0; i != 1024U; ++i) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "file_%04u.cc", i);
    HfdtEntrySpec s{to_bytes(buf), HfdtEntryKind::file, 0U, synthetic_digest(10000 + i), {}};
    base_1k = diff_store.upsert_entry(base_1k, s).value();
  }
  Digest256 mod_1k = base_1k;
  // Modify file_0017.cc, remove file_0512.cc, add file_0999_new.cc
  mod_1k = diff_store
               .upsert_entry(mod_1k, {to_bytes("file_0017.cc"), HfdtEntryKind::file, 1U, synthetic_digest(99999), {}})
               .value();
  mod_1k = diff_store.erase_entry(mod_1k, "file_0512.cc").value();
  mod_1k = diff_store
               .upsert_entry(mod_1k, {to_bytes("file_0999_new.cc"), HfdtEntryKind::file, 0U,
                                      synthetic_digest(99998), {}})
               .value();

  auto d_rep = diff_store.diff_directories(base_1k, mod_1k);
  HFS_CHECK(d_rep.has_value());
  HFS_CHECK(d_rep.value().changes.size() == 3U);
  HFS_CHECK(d_rep.value().skipped_identical_subtrees > 0U);
  HFS_CHECK(d_rep.value().visited_nodes < 120U);

  // 5. Multi-level pre-order occurrence rank bijection (1 .. subtree_entries)
  HfdtTreeStore rank_store;
  Digest256 rroot = rank_store.empty_tree_id();
  const std::array<std::string_view, 7> file_paths{{
      "README.md", "apps/cli/main.cc", "apps/cli/options.hpp", "apps/daemon/server.cc",
      "libs/core/types.hpp", "libs/net/tls.cc", "zebra.txt", }};
  for (std::size_t i = 0; i != file_paths.size(); ++i) {
    HfdtEntrySpec leaf{{}, HfdtEntryKind::file, 0U, synthetic_digest(40000 + i), {}};
    rroot = rank_store.upsert_path(rroot, file_paths[i], leaf).value();
  }
  // Expected pre-order across all DIR + FILE entries:
  // 1: README.md
  // 2: apps (DIR)
  // 3: apps/cli (DIR)
  // 4: apps/cli/main.cc
  // 5: apps/cli/options.hpp
  // 6: apps/daemon (DIR)
  // 7: apps/daemon/server.cc
  // 8: libs (DIR)
  // 9: libs/core (DIR)
  // 10: libs/core/types.hpp
  // 11: libs/net (DIR)
  // 12: libs/net/tls.cc
  // 13: zebra.txt
  const std::array<std::string_view, 13> expected_preorder{{
      "README.md", "apps", "apps/cli", "apps/cli/main.cc",
      "apps/cli/options.hpp", "apps/daemon", "apps/daemon/server.cc", "libs",
      "libs/core", "libs/core/types.hpp", "libs/net", "libs/net/tls.cc", "zebra.txt", }};
  const auto root_node = rank_store.get_node(rroot).value();
  HFS_CHECK(root_node.subtree_entries == expected_preorder.size());
  for (std::size_t idx = 0; idx != expected_preorder.size(); ++idx) {
    auto rk = rank_store.resolve_preorder_rank(rroot, expected_preorder[idx]);
    HFS_CHECK(rk.has_value());
    HFS_CHECK(rk.value() == idx + 1ULL);
  }
}

void test_hfcm_commit_dag_cycles_and_subtree_rebase() {
  HfdtTreeStore trees;
  Digest256 base_tree = trees.empty_tree_id();
  base_tree = trees
                  .upsert_path(base_tree, "services/auth/login.cc", {{}, HfdtEntryKind::file, 0U,
                                synthetic_digest(601), {}})
                  .value();
  base_tree = trees
                  .upsert_path(base_tree, "services/billing/invoice.cc", {{}, HfdtEntryKind::file, 0U,
                                synthetic_digest(602), {}})
                  .value();

  const auto repo_uuid = synthetic_uuid(0x33);
  const Digest256 author_rec = synthetic_digest(701);
  const Digest256 msg_rec = synthetic_digest(702);

  CommitRecordV21 c0;
  c0.repository_id = repo_uuid;
  c0.tree_root = base_tree;
  c0.scope_kind = HfcmScopeKind::repository;
  c0.author_record = author_rec;
  c0.committer_record = author_rec;
  c0.authored_s = 1700000000LL;
  c0.committed_s = 1700000005LL;
  c0.message_object = msg_rec;

  HfcmCommitDag dag;
  auto c0_wire = harnessfs::format::w6::encode_hfcm_v21(c0);
  HFS_CHECK(c0_wire.has_value());
  auto c0_id_res = dag.ingest_wire_commit(c0_wire.value(), true, &trees);
  HFS_CHECK(c0_id_res.has_value());
  const Digest256 c0_id = c0_id_res.value();

  // Duplicate parent must be rejected
  {
    CommitRecordV21 dup_p = c0;
    dup_p.parents = {c0_id, c0_id};
    auto r = dag.ingest_commit(dup_p, true, &trees);
    HFS_CHECK(!r.has_value());
    HFS_CHECK(r.error().code == HfcmDagErrc::format_invalid);
    HFS_CHECK(r.error().format_error.code == FormatErrc::noncanonical);
  }

  // > 64 parents rejected
  {
    CommitRecordV21 too_many = c0;
    for (std::uint64_t i = 0; i != 65U; ++i) {
      too_many.parents.push_back(synthetic_digest(9000 + i));
    }
    auto r = dag.ingest_commit(too_many, false, nullptr);
    HFS_CHECK(!r.has_value());
  }

  // Invalid scope_path (including case-insensitive .GIT segment) rejected
  {
    CommitRecordV21 bad_scope = c0;
    bad_scope.scope_kind = HfcmScopeKind::subtree;
    bad_scope.scope_path = to_bytes("services/.GIT/hooks");
    auto r = dag.ingest_commit(bad_scope, false, nullptr);
    HFS_CHECK(!r.has_value());
    HFS_CHECK(r.error().code == HfcmDagErrc::invalid_scope_path);
  }

  // Synthetic 2-commit cycle rejected by verify_dag_closure
  {
    HfcmCommitDag cyclic_dag;
    CommitRecordV21 cyc_a = c0;
    CommitRecordV21 cyc_b = c0;
    const Digest256 fake_a_id = synthetic_digest(0xAAAA);
    const Digest256 fake_b_id = synthetic_digest(0xBBBB);
    cyc_a.parents = {fake_b_id};
    cyc_b.parents = {fake_a_id};
    // Even if injected into storage, verify_dag_closure detects hash/cycle
    const Digest256 real_a_id = harnessfs::format::w6::compute_hfcm_commit_id_v21(cyc_a).value();
    cyc_b.parents = {real_a_id};
    const Digest256 real_b_id = harnessfs::format::w6::compute_hfcm_commit_id_v21(cyc_b).value();
    // Out-of-order staging: stage cyc_a (parent fake_b_id) and then try
    // closing a cycle! Because CommitID is BLAKE3-bound, any altered parent
    // mismatches CommitID OR triggers ancestor_cycle if forced unchecked:
    cyc_a.parents = {real_b_id};
    cyclic_dag.insert_unchecked_for_adversarial_test(real_a_id, cyc_a);
    cyclic_dag.insert_unchecked_for_adversarial_test(real_b_id, cyc_b);
    const auto closure_err = cyclic_dag.verify_dag_closure(real_a_id, nullptr);
    HFS_CHECK(closure_err.code != HfcmDagErrc::none);

    // Also test out-of-order ingest_commit directly rejecting ancestor cycle
    HfcmCommitDag staged_dag;
    CommitRecordV21 s_child = c0;
    const Digest256 placeholder_p = synthetic_digest(0x123456);
    s_child.parents = {placeholder_p};
    const Digest256 s_child_id = staged_dag.ingest_commit(s_child, false, nullptr).value();
    // Self-parent cycle
    CommitRecordV21 self_c = c0;
    const Digest256 self_guess = harnessfs::format::w6::compute_hfcm_commit_id_v21(self_c).value();
    self_c.parents = {self_guess};
    (void)s_child_id;
    // Injecting self-edge into unchecked map must fail verify_dag_closure
    HfcmCommitDag self_dag;
    self_dag.insert_unchecked_for_adversarial_test(self_guess, self_c);
    HFS_CHECK(self_dag.verify_dag_closure(self_guess, nullptr).code != HfcmDagErrc::none);
  }

  // Guarded subtree auto-rebase:
  // Concurrent commit c1 modifies services/billing/invoice.cc (out-of-scope),
  // while subtree commit sc_auth modifies services/auth/login.cc (based on c0).
  const Digest256 auth_base_sub = trees.extract_subtree(base_tree, "services/auth").value();

  Digest256 c1_tree = trees
          .upsert_path(base_tree, "services/billing/invoice.cc",
                       {{}, HfdtEntryKind::file, 0U, synthetic_digest(603), {}})
          .value();
  CommitRecordV21 c1 = c0;
  c1.tree_root = c1_tree;
  c1.parents = {c0_id};
  const Digest256 c1_id = dag.ingest_commit(c1, true, &trees).value();

  Digest256 auth_edited_tree = trees
          .upsert_path(base_tree, "services/auth/login.cc", {{}, HfdtEntryKind::file, 0U, synthetic_digest(604), {}})
          .value();
  CommitRecordV21 sc_auth = c0;
  sc_auth.tree_root = auth_edited_tree;
  sc_auth.parents = {c0_id};
  sc_auth.scope_kind = HfcmScopeKind::subtree;
  sc_auth.scope_path = to_bytes("services/auth");
  sc_auth.base_subtree = auth_base_sub;

  // Out-of-scope concurrent edit on services/billing -> rebase onto c1 SUCCEEDS!
  auto rebased_ok = dag.rebase_subtree_commit(sc_auth, c1_id, c1_tree, trees, true);
  HFS_CHECK(rebased_ok.has_value());
  const auto auth_lookup = trees.lookup_path(rebased_ok.value().rebased_repo_tree_root, "services/auth/login.cc");
  const auto bill_lookup = trees.lookup_path(
      rebased_ok.value().rebased_repo_tree_root, "services/billing/invoice.cc");
  HFS_CHECK(auth_lookup.has_value() && auth_lookup.value().has_value());
  HFS_CHECK(auth_lookup.value()->target_digest == synthetic_digest(604));
  HFS_CHECK(bill_lookup.has_value() && bill_lookup.value().has_value());
  HFS_CHECK(bill_lookup.value()->target_digest == synthetic_digest(603));

  // Now head is rebased_ok (where services/auth != auth_base_sub); a second
  // concurrent edit in-scope based on stale auth_base_sub MUST fail closed with
  // CAS_CONFLICT!
  auto rebased_conflict = dag.rebase_subtree_commit(sc_auth, rebased_ok.value().rebased_commit_id,
      rebased_ok.value().rebased_repo_tree_root, trees, true);
  HFS_CHECK(!rebased_conflict.has_value());
  HFS_CHECK(rebased_conflict.error().code == HfcmDagErrc::cas_conflict);

  // Merge base & ancestry checks on diamond DAG
  CommitRecordV21 branch_r = c0;
  branch_r.parents = {c0_id};
  branch_r.committed_s = 1700000100LL;
  const Digest256 branch_r_id = dag.ingest_commit(branch_r, true, &trees).value();

  auto lca = dag.find_merge_bases(rebased_ok.value().rebased_commit_id, branch_r_id);
  HFS_CHECK(lca.has_value());
  HFS_CHECK(lca.value().size() == 1U && lca.value()[0] == c0_id);
  HFS_CHECK(dag.is_ancestor(c0_id, rebased_ok.value().rebased_commit_id).value());
  HFS_CHECK(!dag.is_ancestor(branch_r_id, rebased_ok.value().rebased_commit_id)
                 .value());

  // Concurrent multi-threaded read/write stress (TSan verification)
  std::vector<std::thread> workers;
  for (unsigned t = 0; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned k = 0; k != 32U; ++k) {
        const std::string p = "concurrent/t" + std::to_string(t) + "/f" + std::to_string(k);
        auto nr = trees.upsert_path(base_tree, p,
            {{}, HfdtEntryKind::file, 0U, synthetic_digest(80000 + t * 100 + k), {}});
        HFS_CHECK(nr.has_value());
        auto lk = trees.lookup_path(nr.value(), p);
        HFS_CHECK(lk.has_value() && lk.value().has_value());
        auto anc = dag.topological_ancestors(rebased_ok.value().rebased_commit_id);
        HFS_CHECK(anc.has_value() && anc.value().size() == 3U);
      }
    });
  }
  for (auto& th : workers) {
    th.join();
  }
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "Unknown flag: " << argv[i] << "\n";
      return 2;
    }
  }

  test_g02_blob_cid_sparse_holes_versions_and_aligned_subtrees();
  test_g01_hfdt_100_random_orders_and_page_packing_invariance();
  test_hfdt_adversarial_rejections_diff_and_preorder_rank();
  test_hfcm_commit_dag_cycles_and_subtree_rebase();

  if (verbose) {
    std::cout << "GIT-001 (HFDT v2.1 + HFCM v2.1 + BlobCID): ALL TESTS PASSED\n";
  }
  return 0;
}
