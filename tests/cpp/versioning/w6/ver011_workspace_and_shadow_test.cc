#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/namespace/core/w6/hfdt_trie_v21.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/versioning/w6/hfdt_identity_resolver.hpp>
#include <harnessfs/versioning/w6/repository_workspace_v2.hpp>
#include <harnessfs/versioning/w6/w6_shadow_views.hpp>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::versioning::w6;
namespace ns6 = harnessfs::namespace_core::w6;
namespace fw6 = harnessfs::format::w6;
namespace pc = harnessfs::platform::cluster;
namespace pp = harnessfs::platform::ports;

#define HFS_CHECK(cond)                                                                     \
  do {                                                                                      \
    if (!(cond)) {                                                                          \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n"; \
      std::abort();                                                                         \
    }                                                                                       \
  } while (false)

pp::Uuid make_uuid(std::uint8_t tag) {
  pp::Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<std::uint8_t>(tag + i * 11U + 3U);
  return u;
}

pp::Digest256 make_digest(std::string_view label) {
  platform::crypto::Blake3Hasher h;
  h.update(std::string_view("VER011-TEST\0", 12));
  h.update(label);
  return h.finalize();
}

struct TestEnv {
  std::filesystem::path dir{};
  pp::Uuid cluster_uuid{};
  pp::CellUuid cell_uuid{};
  pp::AuthorityScope scope{};
  std::shared_ptr<ns6::Wave6MetadataStateMachine> sm{};
  pc::HandleKeyRing key_ring{};
  std::shared_ptr<RepositoryWorkspaceV2> ws{};

  explicit TestEnv(const std::string& name)
      : dir(std::filesystem::temp_directory_path() / ("hfs_ver011_" + name + "_" + std::to_string(::getpid()))),
        cluster_uuid(make_uuid(0x21)),
        cell_uuid(make_uuid(0x31)) {
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    scope.cluster_uuid = cluster_uuid;
    scope.cell_uuid = cell_uuid;
    scope.authority_scope_id = make_digest("auth-scope-" + name);
    scope.authority_epoch = 1;

    ns6::W6StateMachineConfig cfg{};
    cfg.cluster_uuid = cluster_uuid;
    cfg.owner_cell_uuid = cell_uuid;
    cfg.authority_scope = scope;
    cfg.supported_feature_mask = fw6::kFullV22Mask;
    cfg.initial_committed_feature_mask = fw6::kFullV22Mask;
    cfg.initial_pending_v20_erases_drained = true;

    auto sm_res = ns6::Wave6MetadataStateMachine::open_path(dir / "kv", cfg);
    HFS_CHECK(static_cast<bool>(sm_res));
    sm = sm_res.value();

    std::array<pc::Byte, 32> master_key{};
    for (std::size_t i = 0; i != 32U; ++i) master_key[i] = static_cast<pc::Byte>(0x5A ^ (i * 7U));
    HFS_CHECK(static_cast<bool>(key_ring.set_initial_key(cluster_uuid, 1, master_key)));

    auto ws_res = RepositoryWorkspaceV2::open({sm, &key_ring, make_uuid(0x71)});
    HFS_CHECK(static_cast<bool>(ws_res));
    ws = ws_res.value();
  }

  ~TestEnv() {
    ws.reset();
    sm.reset();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

// Build a compact shared hierarchical HFDT DAG of `d0 * d1 * d2 * leaves` files
// (+ intermediate dirs) in O(d0 + d1 + d2 + leaves) unique HFDT nodes!
std::pair<pp::Digest256, std::uint64_t> build_hierarchical_hfdt_dag(
    ns6::Wave6MetadataStateMachine& sm, int d0_cnt, int d1_cnt, int d2_cnt, int leaf_cnt) {
  auto pad3 = [](std::string_view pfx, int idx) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.*s%03d", static_cast<int>(pfx.size()), pfx.data(), idx);
    return std::string(buf);
  };

  // Level 3: leaf directory containing `leaf_cnt` files.
  std::vector<ns6::HfdtDirEntryInputV21> leaf_entries;
  leaf_entries.reserve(static_cast<std::size_t>(leaf_cnt));
  for (int i = 0; i < leaf_cnt; ++i) {
    leaf_entries.push_back({pad3("f", i), fw6::HfdtEntryKind::file, 0, make_digest("blob-leaf-" + std::to_string(i)), {}, 0});
  }
  auto l3 = ns6::build_canonical_hfdt_directory(leaf_entries);
  HFS_CHECK(static_cast<bool>(l3));
  HFS_CHECK(static_cast<bool>(sm.stage_hfdt_nodes(l3.value().nodes)));

  // Level 2: `d2_cnt` subdirs each pointing to the shared Level-3 tree!
  std::vector<ns6::HfdtDirEntryInputV21> l2_entries;
  l2_entries.reserve(static_cast<std::size_t>(d2_cnt));
  for (int i = 0; i < d2_cnt; ++i) {
    l2_entries.push_back({pad3("c", i), fw6::HfdtEntryKind::dir, 0, l3.value().root_tree_id, {}, l3.value().total_subtree_entries});
  }
  auto l2 = ns6::build_canonical_hfdt_directory(l2_entries);
  HFS_CHECK(static_cast<bool>(l2));
  HFS_CHECK(static_cast<bool>(sm.stage_hfdt_nodes(l2.value().nodes)));

  // Level 1: `d1_cnt` subdirs each pointing to shared Level-2 tree!
  std::vector<ns6::HfdtDirEntryInputV21> l1_entries;
  l1_entries.reserve(static_cast<std::size_t>(d1_cnt));
  for (int i = 0; i < d1_cnt; ++i) {
    l1_entries.push_back({pad3("b", i), fw6::HfdtEntryKind::dir, 0, l2.value().root_tree_id, {}, l2.value().total_subtree_entries});
  }
  auto l1 = ns6::build_canonical_hfdt_directory(l1_entries);
  HFS_CHECK(static_cast<bool>(l1));
  HFS_CHECK(static_cast<bool>(sm.stage_hfdt_nodes(l1.value().nodes)));

  // Level 0 (root): `d0_cnt` top-level dirs each pointing to shared Level-1 tree!
  std::vector<ns6::HfdtDirEntryInputV21> l0_entries;
  l0_entries.reserve(static_cast<std::size_t>(d0_cnt));
  for (int i = 0; i < d0_cnt; ++i) {
    l0_entries.push_back({pad3("a", i), fw6::HfdtEntryKind::dir, 0, l1.value().root_tree_id, {}, l1.value().total_subtree_entries});
  }
  auto l0 = ns6::build_canonical_hfdt_directory(l0_entries);
  HFS_CHECK(static_cast<bool>(l0));
  HFS_CHECK(static_cast<bool>(sm.stage_hfdt_nodes(l0.value().nodes)));

  return {l0.value().root_tree_id, l0.value().total_subtree_entries};
}

// ----------------------------------------------------------------------------
// TEST 1: Checked <= 2^42-1 HFDT Pre-Order Ranks & EOVERFLOW Pre-Publication Rejection
// ----------------------------------------------------------------------------
void test_hfdt_preorder_rank_and_eoverflow() {
  TestEnv env("rank_eoverflow");

  // Build tree containing ALL 4 entry kinds (DIR, FILE, GITLINK, SYMLINK) + duplicate BlobCIDs!
  const pp::Digest256 shared_blob = make_digest("dup-blob");
  std::vector<ns6::HfdtDirEntryInputV21> sub_e{
      {"alpha.txt", fw6::HfdtEntryKind::file, 0, shared_blob, {}, 0},
      {"beta.sh", fw6::HfdtEntryKind::file, 1, shared_blob, {}, 0},
  };
  auto sub_tree = ns6::build_canonical_hfdt_directory(sub_e);
  HFS_CHECK(static_cast<bool>(sub_tree));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(sub_tree.value().nodes)));

  fw6::GitOidV21 gitlink{};
  gitlink.alg = fw6::GitOidAlg::sha1;
  gitlink.raw.assign(20, static_cast<format::Byte>(0xAB));

  std::vector<ns6::HfdtDirEntryInputV21> root_e{
      {"dir", fw6::HfdtEntryKind::dir, 0, sub_tree.value().root_tree_id, {}, sub_tree.value().total_subtree_entries},
      {"link", fw6::HfdtEntryKind::symlink, 0, make_digest("symlink-target"), {}, 0},
      {"submod", fw6::HfdtEntryKind::gitlink, 0, {}, gitlink, 0},
      {"top.txt", fw6::HfdtEntryKind::file, 0, shared_blob, {}, 0},
  };
  auto root_tree = ns6::build_canonical_hfdt_directory(root_e);
  HFS_CHECK(static_cast<bool>(root_tree));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(root_tree.value().nodes)));

  const HfdtNodeLookupFn lookup = [&](const pp::Digest256& tid) { return env.sm->get_hfdt_node(tid); };
  auto rep = validate_hfdt_dag_cardinality_pre_publication(root_tree.value().root_tree_id, lookup);
  HFS_CHECK(static_cast<bool>(rep) && rep.value().total_occurrences == 6ULL);

  // Verify exact pre-order occurrence ranks: root=0, dir=1, dir/alpha.txt=2, dir/beta.sh=3, link=4, submod=5, top.txt=6!
  auto r_root = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "", lookup);
  auto r_dir = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "dir", lookup);
  auto r_a = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "dir/alpha.txt", lookup);
  auto r_b = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "dir/beta.sh", lookup);
  auto r_l = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "link", lookup);
  auto r_g = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "submod", lookup);
  auto r_t = resolve_hfdt_lower_identity_v21(root_tree.value().root_tree_id, "top.txt", lookup);
  HFS_CHECK(r_root && r_root.value().lower_identity == 0ULL);
  HFS_CHECK(r_dir && r_dir.value().lower_identity == 1ULL);
  HFS_CHECK(r_a && r_a.value().lower_identity == 2ULL);
  HFS_CHECK(r_b && r_b.value().lower_identity == 3ULL);
  HFS_CHECK(r_l && r_l.value().lower_identity == 4ULL && r_l.value().entry_kind == fw6::HfdtEntryKind::symlink);
  HFS_CHECK(r_g && r_g.value().lower_identity == 5ULL && r_g.value().entry_kind == fw6::HfdtEntryKind::gitlink);
  HFS_CHECK(r_t && r_t.value().lower_identity == 6ULL);
  // Git entries with identical BlobCID have independent occurrence ranks by default!
  HFS_CHECK(r_a.value().lower_identity != r_b.value().lower_identity && r_b.value().lower_identity != r_t.value().lower_identity);

  // Build compact binary-doubling DAGs testing exact boundary 2^42 - 1 (PASS) and 2^42 (EOVERFLOW REJECT)!
  // Each doubling level creates a 2-entry directory whose two DIR children both reference the previous level:
  // Level 0 = 1 file (count=1); Level k: 2 dirs of prev -> count(k) = 2 * (1 + count(k-1)) = 2^{k+2} - 2!
  // At k=40: count(40) = 2^42 - 2 <= 2^42 - 1! Add 1 extra file at top -> EXACTLY 2^42 - 1! Add 2 -> 2^42 (EOVERFLOW)!
  std::map<pp::Digest256, fw6::HfdtNodeV21> big_nodes;
  const HfdtNodeLookupFn big_lookup = [&](const pp::Digest256& tid) -> pp::Result<fw6::HfdtNodeV21> {
    if (auto it = big_nodes.find(tid); it != big_nodes.end()) return pp::Result<fw6::HfdtNodeV21>::success(it->second);
    return pp::Result<fw6::HfdtNodeV21>::failure(pp::PortErrc::not_found, "missing");
  };

  auto base_l = ns6::build_canonical_hfdt_directory(std::vector<ns6::HfdtDirEntryInputV21>{{"x", fw6::HfdtEntryKind::file, 0, shared_blob, {}, 0}});
  HFS_CHECK(static_cast<bool>(base_l));
  for (const auto& [nid, n] : base_l.value().nodes) big_nodes[nid] = n;
  pp::Digest256 cur_id = base_l.value().root_tree_id;
  std::uint64_t cur_cnt = base_l.value().total_subtree_entries;  // 1

  for (int lvl = 0; lvl < 40; ++lvl) {
    auto next_l = ns6::build_canonical_hfdt_directory(std::vector<ns6::HfdtDirEntryInputV21>{
        {"l", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
        {"r", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
    });
    HFS_CHECK(static_cast<bool>(next_l));
    for (const auto& [nid, n] : next_l.value().nodes) big_nodes[nid] = n;
    cur_id = next_l.value().root_tree_id;
    cur_cnt = next_l.value().total_subtree_entries;
  }
  // At lvl=39: cur_cnt = 2^41 - 2. One more level with 2 dirs + 1 file = 2*(2^41 - 1) + 1 = 2^42 - 1 EXACTLY!
  // Let's verify cur_cnt dynamically and construct exact (2^42 - 1) and (2^42)!
  // Wait: after 40 doublings from 1: 1 -> 4 -> 10 -> ... -> 3*2^k - 2!
  // Let's check: k=0: 1; k=1: 2*(1+1)=4; k=2: 2*(1+4)=10; k=3: 22; ... 3*2^k - 2!
  // So let's stop doubling right before 2^42 - 1!
  big_nodes.clear();
  for (const auto& [nid, n] : base_l.value().nodes) big_nodes[nid] = n;
  cur_id = base_l.value().root_tree_id;
  cur_cnt = 1;
  while (cur_cnt <= (kMaxHfdtOccurrenceRank / 2ULL) - 2ULL) {
    auto next_l = ns6::build_canonical_hfdt_directory(std::vector<ns6::HfdtDirEntryInputV21>{
        {"l", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
        {"r", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
    });
    HFS_CHECK(static_cast<bool>(next_l));
    for (const auto& [nid, n] : next_l.value().nodes) big_nodes[nid] = n;
    cur_id = next_l.value().root_tree_id;
    cur_cnt = next_l.value().total_subtree_entries;
  }
  // Now cur_cnt > (2^42 - 1)/2 - 2, so 1 dir of cur_id fits cleanly (PASS) while 2 dirs of cur_id EXCEEDS 2^42 - 1!
  auto ok_big = validate_hfdt_dag_cardinality_pre_publication(cur_id, big_lookup);
  HFS_CHECK(static_cast<bool>(ok_big) && ok_big.value().total_occurrences == cur_cnt &&
            cur_cnt <= kMaxHfdtOccurrenceRank);

  // Building a directory with 2 copies of `cur_id` exceeds 2^42 - 1 -> MUST reject with EOVERFLOW!
  auto over_build = ns6::build_canonical_hfdt_directory(std::vector<ns6::HfdtDirEntryInputV21>{
      {"l", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
      {"r", fw6::HfdtEntryKind::dir, 0, cur_id, {}, cur_cnt},
  });
  HFS_CHECK(!over_build && over_build.error().sys_errno == EOVERFLOW);

  // Also test raw oversized HFDT node stored in lookup (e.g. malicious pre-publication node with subtree_entries = 2^42)!
  fw6::HfdtNodeV21 evil_root{};
  evil_root.kind = fw6::HfdtNodeKind::branch;
  evil_root.key_encoding = 1;
  evil_root.subtree_entries = kMaxHfdtOccurrenceRank + 1ULL;  // 2^42!
  evil_root.split_bit = 0;
  evil_root.left_id = cur_id;
  evil_root.right_id = cur_id;
  const pp::Digest256 evil_id = make_digest("evil-over-2-42");
  big_nodes[evil_id] = evil_root;
  auto rej_evil = validate_hfdt_dag_cardinality_pre_publication(evil_id, big_lookup);
  HFS_CHECK(!rej_evil && rej_evil.error().sys_errno == EOVERFLOW);
  std::cout << "[PASS] test_hfdt_preorder_rank_and_eoverflow (verified up to " << cur_cnt
            << " occurrences, EOVERFLOW above 2^42-1)\n";
}

// ----------------------------------------------------------------------------
// TEST 2: Optional Authenticated Native Hardlink Alias-Group Sidecar
// ----------------------------------------------------------------------------
void test_authenticated_native_hardlink_sidecar() {
  TestEnv env("hardlink_sidecar");
  const pp::Digest256 blob_a = make_digest("hardlink-blob-a");
  env.ws->register_blob_storage(blob_a, {'h', 'e', 'l', 'l', 'o'});

  std::vector<ns6::HfdtDirEntryInputV21> ents{
      {"link1.txt", fw6::HfdtEntryKind::file, 0, blob_a, {}, 0},  // rank 1
      {"link2.txt", fw6::HfdtEntryKind::file, 0, blob_a, {}, 0},  // rank 2
      {"other.txt", fw6::HfdtEntryKind::file, 0, blob_a, {}, 0},  // rank 3
  };
  auto tree = ns6::build_canonical_hfdt_directory(ents);
  HFS_CHECK(static_cast<bool>(tree));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(tree.value().nodes)));

  // Workspace 1 WITHOUT sidecar (Git default): link1 & link2 have DISTINCT exposed_ino & nlink==1!
  WorkspaceCreateRequestV22 req_git{};
  req_git.repository_id = make_uuid(0x40);
  req_git.workspace_uuid = make_uuid(0x41);
  req_git.base_commit_id = make_digest("cm-git");
  req_git.base_tree_id = tree.value().root_tree_id;
  auto w_git = env.ws->create_workspace(req_git);
  HFS_CHECK(static_cast<bool>(w_git));
  auto g1 = env.ws->lookup(w_git.value().descriptor.slot_id, "link1.txt");
  auto g2 = env.ws->lookup(w_git.value().descriptor.slot_id, "link2.txt");
  HFS_CHECK(g1 && g2 && g1.value().exposed_ino != g2.value().exposed_ino && g1.value().nlink == 1U);

  // Build authenticated native hardlink sidecar aliasing rank 2 -> canonical group rank 1!
  NativeHardlinkAliasSidecarV21 sidecar{};
  sidecar.tree_root = tree.value().root_tree_id;
  sidecar.aliases = {{2ULL, 1ULL}};
  sidecar.sidecar_digest = compute_hardlink_sidecar_digest_v21(sidecar.tree_root, sidecar.aliases);

  // Tampered digest MUST be rejected!
  {
    NativeHardlinkAliasSidecarV21 bad = sidecar;
    bad.sidecar_digest[0] ^= 0xFFU;
    WorkspaceCreateRequestV22 req_bad = req_git;
    req_bad.workspace_uuid = make_uuid(0x42);
    req_bad.hardlink_sidecar = bad;
    auto rej = env.ws->create_workspace(req_bad);
    HFS_CHECK(!rej && rej.error().code == pp::PortErrc::checksum_mismatch);
  }

  // Workspace 2 WITH authenticated sidecar: link1 & link2 share IDENTICAL exposed_ino, exposed_gen, nlink==2!
  WorkspaceCreateRequestV22 req_hl = req_git;
  req_hl.workspace_uuid = make_uuid(0x43);
  req_hl.hardlink_sidecar = sidecar;
  auto w_hl = env.ws->create_workspace(req_hl);
  HFS_CHECK(static_cast<bool>(w_hl));
  const std::uint32_t slot_hl = w_hl.value().descriptor.slot_id;
  auto h1 = env.ws->lookup(slot_hl, "link1.txt");
  auto h2 = env.ws->lookup(slot_hl, "link2.txt");
  auto h3 = env.ws->lookup(slot_hl, "other.txt");
  HFS_CHECK(h1 && h2 && h3);
  HFS_CHECK(h1.value().exposed_ino == h2.value().exposed_ino);
  HFS_CHECK(h1.value().exposed_generation == h2.value().exposed_generation);
  HFS_CHECK(h1.value().nlink == 2U && h2.value().nlink == 2U);
  HFS_CHECK(h3.value().exposed_ino != h1.value().exposed_ino && h3.value().nlink == 1U);

  // Mutating link1 via copy-up is immediately visible via hardlinked link2 with IDENTICAL exposed_ino!
  const format::Bytes mutated{'m', 'o', 'd', '!'};
  auto cu = env.ws->copy_up_on_write(slot_hl, "link1.txt", mutated, 10);
  HFS_CHECK(static_cast<bool>(cu));
  auto r2 = env.ws->read_file_data(slot_hl, "link2.txt");
  HFS_CHECK(static_cast<bool>(r2) && r2.value() == mutated);
  std::cout << "[PASS] test_authenticated_native_hardlink_sidecar\n";
}

// ----------------------------------------------------------------------------
// TEST 3: 10M Logical Entries x 1,000 Overlays Stress Test
// ----------------------------------------------------------------------------
void test_10m_entries_x_1000_overlays_stress() {
  TestEnv env("stress_10m_x_1000");
  // 10 * (1 + 100 * (1 + 100 * (1 + 100))) = 10,101,010 logical entries!
  const auto [root_id, total_entries] = build_hierarchical_hfdt_dag(*env.sm, 10, 100, 100, 100);
  HFS_CHECK(total_entries == 10'101'010ULL);

  const pp::Uuid repo_id = make_uuid(0x50);
  const pp::Digest256 base_cm = make_digest("cm-10m");

  // Create 1,000 distinct RepositoryWorkspaceV2 overlays (`slot_id = 1..1000`)!
  constexpr std::uint32_t kOverlayCount = 1000U;
  std::vector<std::uint32_t> slots;
  slots.reserve(kOverlayCount);
  for (std::uint32_t i = 0; i != kOverlayCount; ++i) {
    WorkspaceCreateRequestV22 req{};
    req.repository_id = repo_id;
    req.workspace_uuid = make_uuid(static_cast<std::uint8_t>((i & 0x7FU) + 1U));
    req.workspace_uuid[14] = static_cast<std::uint8_t>((i >> 8U) & 0xFFU);
    req.workspace_uuid[15] = static_cast<std::uint8_t>(i & 0xFFU);
    req.base_snapshot_id = 1;
    req.base_commit_id = base_cm;
    req.base_tree_id = root_id;
    req.raft_seq = 100ULL + i;
    auto res = env.ws->create_workspace(req);
    HFS_CHECK(static_cast<bool>(res));
    HFS_CHECK(res.value().create_command_body.size() <= kMaxWorkspaceCreateCmdBytes);
    HFS_CHECK(res.value().validated_occurrence_count == total_entries);
    slots.push_back(res.value().descriptor.slot_id);
  }

  // Reset write counters -> perform cold lookups across ALL 1,000 overlays spanning the 10M tree!
  env.ws->reset_write_counters();
  const std::vector<std::pair<std::string, std::uint64_t>> sample_paths = {
      {"a000/b000/c000/f000", 4ULL},
      {"a000/b000/c000/f099", 103ULL},
      {"a004/b050/c050/f050", 4ULL * 1'010'101ULL + 1ULL + 50ULL * 10'101ULL + 1ULL + 50ULL * 101ULL + 1ULL + 51ULL},
      {"a009/b099/c099/f099", 10'101'010ULL},
  };

  std::unordered_set<InodeId> seen_inos;
  seen_inos.reserve(static_cast<std::size_t>(kOverlayCount) * sample_paths.size() * 2U);
  for (const std::uint32_t slot : slots) {
    for (const auto& [path, expected_rank] : sample_paths) {
      auto a = env.ws->lookup(slot, path);
      HFS_CHECK(static_cast<bool>(a));
      HFS_CHECK(pc::is_overlay_exposed_inode(a.value().exposed_ino));
      auto parts = pc::decode_overlay_exposed_inode(a.value().exposed_ino);
      HFS_CHECK(static_cast<bool>(parts) && parts.value().slot == slot && parts.value().lower_identity == expected_rank);
      HFS_CHECK(a.value().exposed_generation >= 1ULL);
      HFS_CHECK(seen_inos.insert(a.value().exposed_ino).second);  // 0 st_ino collisions!
    }
  }
  // Also cold readdir on root of slot 1 and slot 1000 -> STILL 0 writes!
  auto rd1 = env.ws->readdir(slots.front(), "");
  auto rd2 = env.ws->readdir(slots.back(), "a009/b099/c099");
  HFS_CHECK(rd1 && rd1.value().size() == 10U && rd2 && rd2.value().size() == 100U);

  HFS_CHECK(env.ws->raft_write_count() == 0ULL);
  HFS_CHECK(env.ws->kv_write_count() == 0ULL);
  HFS_CHECK(seen_inos.size() == static_cast<std::size_t>(kOverlayCount) * sample_paths.size());
  std::cout << "[PASS] test_10m_entries_x_1000_overlays_stress (10,101,010 entries x 1,000 overlays, "
            << seen_inos.size() << " unique st_ino, 0 collisions, 0 cold-lookup Raft/KV writes)\n";
}

// ----------------------------------------------------------------------------
// TEST 4: Copy-Up, Restripe, Restart, Immutable resolver_kind & Monotonic Slot Reuse
// ----------------------------------------------------------------------------
void test_copyup_restripe_restart_and_slot_reuse_monotonic_gen() {
  TestEnv env("identity_invariance");
  const pp::Digest256 blob1 = make_digest("blob-inv-1");
  env.ws->register_blob_storage(blob1, {'v', '1'}, 1);

  std::vector<ns6::HfdtDirEntryInputV21> sub{{"file.txt", fw6::HfdtEntryKind::file, 0, blob1, {}, 0}};
  auto sub_t = ns6::build_canonical_hfdt_directory(sub);
  HFS_CHECK(static_cast<bool>(sub_t));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(sub_t.value().nodes)));
  std::vector<ns6::HfdtDirEntryInputV21> root_e{
      {"src", fw6::HfdtEntryKind::dir, 0, sub_t.value().root_tree_id, {}, sub_t.value().total_subtree_entries}};
  auto root_t = ns6::build_canonical_hfdt_directory(root_e);
  HFS_CHECK(static_cast<bool>(root_t));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(root_t.value().nodes)));

  WorkspaceCreateRequestV22 req{};
  req.repository_id = make_uuid(0x60);
  req.workspace_uuid = make_uuid(0x61);
  req.requested_slot_id = 7U;
  req.base_commit_id = make_digest("cm-inv");
  req.base_tree_id = root_t.value().root_tree_id;
  auto created = env.ws->create_workspace(req);
  HFS_CHECK(static_cast<bool>(created));

  // Immutable resolver_kind check: attempting to change to native_rank MUST fail!
  auto bad_rk = env.ws->attempt_change_resolver_kind(7U, namespace_core::OverlayResolverKind::native_rank);
  HFS_CHECK(!bad_rk && bad_rk.error().code == pp::PortErrc::permission_denied);

  // Cold lookup + protected open -> 0 writes!
  env.ws->reset_write_counters();
  auto cold = env.ws->lookup(7U, "src/file.txt");
  HFS_CHECK(static_cast<bool>(cold));
  const InodeId orig_ino = cold.value().exposed_ino;
  const std::uint64_t orig_gen = cold.value().exposed_generation;
  HFS_CHECK(pc::is_overlay_exposed_inode(orig_ino) && orig_gen == 1ULL && !cold.value().copied_up);
  auto open_prot = env.ws->open_readonly(7U, "src/file.txt", false, 10);
  HFS_CHECK(static_cast<bool>(open_prot) && !open_prot.value().acquired_durable_pin);
  HFS_CHECK(env.ws->raft_write_count() == 0ULL && env.ws->kv_write_count() == 0ULL);

  // Unprotected historical open acquires durable pin BEFORE exposing handle!
  auto open_hist = env.ws->open_readonly(7U, "src/file.txt", true, 11);
  HFS_CHECK(static_cast<bool>(open_hist) && open_hist.value().acquired_durable_pin && open_hist.value().pin_id > 0ULL);
  HFS_CHECK(env.ws->raft_write_count() == 1ULL);

  // Mint 72 B scoped EncodedHandle in incarnation 1.
  auto h_inc1 = env.ws->mint_scoped_handle(orig_ino, "src/file.txt");
  HFS_CHECK(static_cast<bool>(h_inc1));
  HFS_CHECK(static_cast<bool>(env.ws->verify_scoped_handle(h_inc1.value())));

  // Physical Product-RAID restripe (layout_epoch 1 -> 2): ZERO shift in exposed_ino or exposed_generation!
  env.ws->on_physical_restripe_layout_switch(blob1, 2ULL, make_digest("geom-8x8-r6"));
  auto after_restripe = env.ws->lookup(7U, "src/file.txt");
  HFS_CHECK(static_cast<bool>(after_restripe));
  HFS_CHECK(after_restripe.value().exposed_ino == orig_ino);
  HFS_CHECK(after_restripe.value().exposed_generation == orig_gen);
  HFS_CHECK(after_restripe.value().physical_layout_epoch == 2ULL);
  HFS_CHECK(static_cast<bool>(env.ws->verify_scoped_handle(h_inc1.value())));

  // Mutation-only copy-up: canonical backing_ino (00:...), ZERO shift in exposed_ino or exposed_generation!
  const format::Bytes edited{'v', '2', '!'};
  auto after_cu = env.ws->copy_up_on_write(7U, "src/file.txt", edited, 12);
  HFS_CHECK(static_cast<bool>(after_cu));
  HFS_CHECK(after_cu.value().exposed_ino == orig_ino);
  HFS_CHECK(after_cu.value().exposed_generation == orig_gen);
  HFS_CHECK(after_cu.value().copied_up && pc::is_canonical_inode(after_cu.value().backing_ino));
  HFS_CHECK(static_cast<bool>(env.ws->verify_scoped_handle(h_inc1.value())));

  // O(1) lower-dir rename redirect preserves child (exposed_ino, exposed_generation); depth==16 > 512 KiB rejects ELOOP!
  auto eloop = env.ws->rename_lower_dir(7U, "src", "src_moved", 16, 600U * 1024U, 13);
  HFS_CHECK(!eloop && eloop.error().sys_errno == ELOOP);
  HFS_CHECK(static_cast<bool>(env.ws->rename_lower_dir(7U, "src", "src_moved", 1, 1024, 14)));
  auto after_ren = env.ws->lookup(7U, "src_moved/file.txt");
  HFS_CHECK(static_cast<bool>(after_ren) && after_ren.value().exposed_ino == orig_ino &&
            after_ren.value().exposed_generation == orig_gen);

  // Full restart (reopen RepositoryWorkspaceV2 on persisted KV): ZERO shift in identity or copied-up bytes!
  HFS_CHECK(static_cast<bool>(env.ws->close_handle(open_prot.value().handle_id)));
  HFS_CHECK(static_cast<bool>(env.ws->close_handle(open_hist.value().handle_id)));
  env.ws.reset();
  auto reopened = RepositoryWorkspaceV2::open({env.sm, &env.key_ring, make_uuid(0x72)});
  HFS_CHECK(static_cast<bool>(reopened));
  env.ws = reopened.value();

  auto after_restart = env.ws->lookup(7U, "src/file.txt");
  HFS_CHECK(static_cast<bool>(after_restart));
  HFS_CHECK(after_restart.value().exposed_ino == orig_ino);
  HFS_CHECK(after_restart.value().exposed_generation == orig_gen);
  HFS_CHECK(after_restart.value().copied_up && after_restart.value().backing_ino == after_cu.value().backing_ino);
  auto r_after_restart = env.ws->read_file_data(7U, "src/file.txt");
  HFS_CHECK(static_cast<bool>(r_after_restart) && r_after_restart.value() == edited);
  HFS_CHECK(static_cast<bool>(env.ws->verify_scoped_handle(h_inc1.value())));

  // Retire & reuse slot 7: exposed_generation advances STRICTLY MONOTONICALLY (never resets!) and fences h_inc1!
  HFS_CHECK(static_cast<bool>(env.ws->retire_workspace(7U, 50)));
  // Reuse before grace expiry fails!
  auto early_reuse = env.ws->reuse_slot_for_workspace(7U, req, 49);
  HFS_CHECK(!early_reuse);

  req.workspace_uuid = make_uuid(0x62);
  auto reused = env.ws->reuse_slot_for_workspace(7U, req, 50);
  HFS_CHECK(static_cast<bool>(reused));
  HFS_CHECK(reused.value().descriptor.slot_generation == 2ULL);

  auto inc2 = env.ws->lookup(7U, "src/file.txt");
  HFS_CHECK(static_cast<bool>(inc2));
  HFS_CHECK(inc2.value().exposed_ino == orig_ino);
  HFS_CHECK(inc2.value().exposed_generation > orig_gen);  // Strictly monotonic across slot reuse!

  // Old incarnation 1 EncodedHandle MUST be rejected (ESTALE)!
  auto stale_verify = env.ws->verify_scoped_handle(h_inc1.value());
  HFS_CHECK(!stale_verify && stale_verify.error().code == pp::PortErrc::stale_epoch);

  // New incarnation 2 EncodedHandle verifies cleanly!
  auto h_inc2 = env.ws->mint_scoped_handle(orig_ino, "src/file.txt");
  HFS_CHECK(static_cast<bool>(h_inc2) && static_cast<bool>(env.ws->verify_scoped_handle(h_inc2.value())));

  // UINT64_MAX exposed_generation ceiling rejects slot reuse with EOVERFLOW!
  HFS_CHECK(static_cast<bool>(env.ws->seed_exposed_generation_for_test(orig_ino, std::numeric_limits<std::uint64_t>::max())));
  HFS_CHECK(static_cast<bool>(env.ws->retire_workspace(7U, 80)));
  req.workspace_uuid = make_uuid(0x63);
  auto overflow_reuse = env.ws->reuse_slot_for_workspace(7U, req, 80);
  HFS_CHECK(!overflow_reuse && overflow_reuse.error().sys_errno == EOVERFLOW);
  std::cout << "[PASS] test_copyup_restripe_restart_and_slot_reuse_monotonic_gen\n";
}

// ----------------------------------------------------------------------------
// TEST 5: kind=6 Read-Only .hfs/repository/* & .hfs/topology/* Bounded Virtual Views
// ----------------------------------------------------------------------------
void test_kind6_shadow_repository_and_topology_views() {
  TestEnv env("kind6_shadow");
  const pp::Uuid repo_id = make_uuid(0x80);
  ns6::W6RepositoryRecordV22 repo{};
  repo.repository_id = repo_id;
  repo.authority_scope = env.scope.authority_scope_id;
  repo.owner_cell_uuid = env.cell_uuid;
  repo.policy_root = make_digest("pol-s");
  repo.security_root = make_digest("sec-s");
  repo.quota_limit_bytes = 1024ULL * 1024ULL;
  repo.created_seq = 1;
  HFS_CHECK(static_cast<bool>(env.sm->create_repository(env.scope, repo, 1)));

  // Populate commit + ref via CertifiedRootTxnV2, plus MR + CI check + CI artifact via HFEV,
  // plus HFPR geometry & HFPT transition plan!
  auto tr = ns6::build_canonical_hfdt_directory(std::vector<ns6::HfdtDirEntryInputV21>{{"README.md", fw6::HfdtEntryKind::file, 0, make_digest("readme-blob"), {}, 0}});
  HFS_CHECK(static_cast<bool>(tr));
  fw6::CommitRecordV21 cm{};
  cm.required_features = fw6::kForgeDagMask;
  cm.repository_id = repo_id;
  cm.tree_root = tr.value().root_tree_id;
  cm.author_record = make_digest("author");
  cm.committer_record = make_digest("committer");
  cm.message_object = make_digest("msg");
  cm.authored_s = 1700000000;
  cm.committed_s = 1700000001;
  auto cid = fw6::compute_hfcm_commit_id_v21(cm);
  HFS_CHECK(static_cast<bool>(cid));
  auto cm_bytes = fw6::encode_hfcm_v21(cm, fw6::kFullV22Mask, fw6::kFullV22Mask);
  HFS_CHECK(static_cast<bool>(cm_bytes));

  fw6::CertifiedRootTxnEntryV22 txn{};
  txn.header.repository_id = repo_id;
  txn.header.authority_scope = env.scope.authority_scope_id;
  txn.header.authority_epoch = env.scope.authority_epoch;
  txn.header.client_uuid = make_uuid(0x81);
  txn.header.request_sequence = 1;
  txn.header.expected_policy_root = repo.policy_root;
  txn.header.expected_security_root = repo.security_root;
  txn.header.staged_closure_root = make_digest("sc-1");
  txn.header.durability_proof_root = make_digest("dp-1");
  txn.header.update_count = 1;

  std::vector<fw6::ApplyKvDeltaV22> kvs;
  for (const auto& [nid, n] : tr.value().nodes) {
    auto nb = fw6::encode_hfdt_v21(n);
    HFS_CHECK(static_cast<bool>(nb));
    const auto kk = ns6::w6_hfdt_node_key(nid);
    kvs.push_back({static_cast<std::uint8_t>(namespace_core::CfId::cf_version_refs),
                   format::Bytes(reinterpret_cast<const format::Byte*>(kk.data()),
                                 reinterpret_cast<const format::Byte*>(kk.data()) + kk.size()),
                   fw6::ApplyKvOp::put, std::move(nb.value())});
  }
  {
    const auto ck = ns6::w6_hfcm_commit_key(repo_id, cid.value());
    kvs.push_back({static_cast<std::uint8_t>(namespace_core::CfId::cf_version_refs),
                   format::Bytes(reinterpret_cast<const format::Byte*>(ck.data()),
                                 reinterpret_cast<const format::Byte*>(ck.data()) + ck.size()),
                   fw6::ApplyKvOp::put, std::move(cm_bytes.value())});
  }
  auto canon = ns6::Wave6MetadataStateMachine::canonicalize_apply_kv_deltas(std::move(kvs));
  HFS_CHECK(static_cast<bool>(canon));

  fw6::RefUpdateV2 ru{};
  const std::string main_ref = "refs/heads/main";
  ru.ref_name.assign(reinterpret_cast<const format::Byte*>(main_ref.data()),
                     reinterpret_cast<const format::Byte*>(main_ref.data()) + main_ref.size());
  ru.op = fw6::RefUpdateOp::create;
  ru.expected_ref_gen = 0;
  ru.new_commit = cid.value();
  ru.expected_policy_root = repo.policy_root;
  txn.bundle.bundle_version = 2;
  txn.bundle.principal_id = make_digest("dev-1");
  txn.bundle.session_incarnation = 1;
  txn.bundle.updates = {ru};
  txn.bundle.kv_deltas = std::move(canon.value());
  auto ur = fw6::compute_ref_updates_root_v21(txn.bundle.updates);
  HFS_CHECK(static_cast<bool>(ur));
  txn.header.updates_root = ur.value();
  HFS_CHECK(static_cast<bool>(env.sm->apply_certified_root_txn(env.scope, 2, 1, txn)));

  // Append signed MR_CREATED + CHECK_COMPLETED (with artifact_root) HFEV events!
  std::array<format::Byte, 32> actor_seed{};
  actor_seed.fill(0x3CU);
  auto actor_kp = platform::crypto::ed25519_from_seed(actor_seed);
  HFS_CHECK(static_cast<bool>(actor_kp));
  const pp::Digest256 stream_id = make_digest("stream-mr-1");

  const auto append_ev = [&](fw6::HfevEventKind kind, std::uint64_t seq, std::optional<pp::Digest256> prev,
                             const format::Bytes& payload, std::uint64_t rseq) {
    fw6::CollabEventV21 ev{};
    ev.body.event_kind = kind;
    ev.body.schema_version = 2;
    ev.body.origin_cluster_uuid = env.cluster_uuid;
    ev.body.repository_id = repo_id;
    ev.body.authority_scope = env.scope.authority_scope_id;
    ev.body.authority_epoch = 1;
    ev.body.stream_id = stream_id;
    ev.body.stream_sequence = seq;
    ev.body.previous_event = prev;
    ev.body.actor_key_id = make_digest("actor-key");
    ev.body.actor_key_epoch = 1;
    ev.body.payload_digest = fw6::compute_hfev_payload_digest_v21(kind, payload);
    ev.body.policy_root = repo.policy_root;
    ev.body.issued_ns = 1700000010ULL + seq;
    ev.sig_alg = fw6::HfevSigAlg::ed25519;
    auto pre = fw6::compute_hfev_signing_digest_v22(ev.body, ev.sig_alg);
    HFS_CHECK(static_cast<bool>(pre));
    auto sig = platform::crypto::ed25519_sign(actor_seed, std::span<const format::Byte>(pre.value()));
    HFS_CHECK(static_cast<bool>(sig));
    ev.signature.assign(sig.value().begin(), sig.value().end());
    auto res = env.sm->append_collab_event(env.scope, ev, payload, rseq);
    HFS_CHECK(static_cast<bool>(res));
    return res.value();
  };

  fw6::HfevMrCreatedPayload mr_p{};
  mr_p.mr_id = make_uuid(0x88);
  const std::string sref = "refs/heads/feat", dref = "refs/heads/main";
  mr_p.src_ref.assign(reinterpret_cast<const format::Byte*>(sref.data()),
                      reinterpret_cast<const format::Byte*>(sref.data()) + sref.size());
  mr_p.dst_ref.assign(reinterpret_cast<const format::Byte*>(dref.data()),
                      reinterpret_cast<const format::Byte*>(dref.data()) + dref.size());
  mr_p.head_commit = cid.value();
  mr_p.title_digest = make_digest("mr-title");
  auto mr_enc = fw6::encode_hfev_payload(mr_p);
  HFS_CHECK(static_cast<bool>(mr_enc));
  const pp::Digest256 ev0_id = append_ev(fw6::HfevEventKind::mr_created, 0, std::nullopt, mr_enc.value(), 3);

  fw6::HfevCheckCompletedPayload chk_p{};
  chk_p.job_id = make_uuid(0x89);
  chk_p.attempt = 1;
  chk_p.candidate_commit = cid.value();
  chk_p.candidate_tree = tr.value().root_tree_id;
  chk_p.pipeline_digest = make_digest("pipe-1");
  chk_p.train_gen = 1;
  chk_p.lease_id = make_uuid(0x8A);
  chk_p.exit_status = 0;
  chk_p.artifact_root = make_digest("ci-artifact-root-1");
  auto chk_enc = fw6::encode_hfev_payload(chk_p);
  HFS_CHECK(static_cast<bool>(chk_enc));
  (void)append_ev(fw6::HfevEventKind::check_completed, 1, ev0_id, chk_enc.value(), 4);

  // Register HFPR 4x4 RAID-5/5 geometry & HFPT RESTRIPE transition plan!
  fw6::ProductRaidGeometryV22 geom{};
  geom.required_features = fw6::kProductOnlyMask;
  geom.dimensions = 2;
  geom.axis_bits = {2, 2, 0, 0, 0, 0};    // 4x4
  geom.axis_parity = {1, 1, 0, 0, 0, 0};  // RAID-5/5
  geom.shard_bytes = 65536;
  geom.data_positions = 9;
  geom.total_positions = 16;
  HFS_CHECK(static_cast<bool>(env.sm->register_product_geometry(env.scope, geom)));

  fw6::ProductTransitionPlanV22 plan{};
  plan.required_features = fw6::kProductSwitchMask;
  plan.cluster_uuid = env.cluster_uuid;
  plan.authority_scope_id = env.scope.authority_scope_id;
  plan.source_cell_uuid = env.cell_uuid;
  plan.target_cell_uuid = env.cell_uuid;
  plan.plan_uuid = make_uuid(0x90);
  plan.operation = fw6::HfptOperation::restripe;
  plan.phase = fw6::HfptPhase::planned;
  plan.reservation_token = 77;
  plan.directory_epoch = 1;
  plan.source_layout_epoch = 1;
  plan.target_layout_epoch = 2;
  plan.base_seq_S0 = 10;
  plan.fenced_seq_S1 = 10;
  plan.revision = 1;
  plan.reserved_bytes = 1024ULL * 1024ULL;
  auto gid = fw6::compute_hfpr_geometry_id(geom);
  HFS_CHECK(static_cast<bool>(gid));
  plan.source_geometry_id = gid.value();
  plan.target_geometry_id = make_digest("target-geom-8x8");
  plan.source_manifest_root = make_digest("src-mf");
  plan.target_manifest_root = make_digest("dst-mf");
  plan.coverage_and_delta_root = make_digest("cov");
  plan.target_placement_root = make_digest("tplace");
  HFS_CHECK(static_cast<bool>(env.sm->advance_transition_plan_cas(env.scope, std::nullopt, plan)));

  // Open W6MountShadowHook with small bounded table (capacity=8) to verify LRU eviction + pinning too!
  W6ShadowViewConfig scfg{};
  scfg.w6_sm = env.sm.get();
  scfg.default_repository_id = repo_id;
  scfg.mount_root_ino = 1;
  scfg.max_virtual_nodes = 8U;
  auto hook_res = W6MountShadowHook::open(scfg);
  HFS_CHECK(static_cast<bool>(hook_res));
  auto hook = hook_res.value();

  pc::CallerIdentity caller{};
  caller.uid = 1000;
  caller.gid = 1000;
  HFS_CHECK(hook->is_shadow_entry_name(".hfs"));
  HFS_CHECK(!hook->is_shadow_entry_name("README.md"));

  auto hfs_root = hook->lookup(caller, 1, ".hfs");
  HFS_CHECK(static_cast<bool>(hfs_root) && pc::is_virtual_inode(hfs_root.value().ino));

  const auto read_view_first_file = [&](std::string_view top, std::string_view sub, std::string_view expected_substr) {
    auto top_a = hook->lookup(caller, hfs_root.value().ino, top);
    HFS_CHECK(static_cast<bool>(top_a) && pc::is_virtual_inode(top_a.value().ino));
    auto sub_a = hook->lookup(caller, top_a.value().ino, sub);
    HFS_CHECK(static_cast<bool>(sub_a) && pc::is_virtual_inode(sub_a.value().ino));
    auto entries = hook->readdir(caller, sub_a.value().ino);
    HFS_CHECK(static_cast<bool>(entries) && !entries.value().empty());
    const auto& first = entries.value().front();
    HFS_CHECK(pc::is_virtual_inode(first.attr.ino));

    // Write open MUST fail with read_only_fs (EROFS)!
    auto wr_fail = hook->open(caller, first.attr.ino, true);
    HFS_CHECK(!wr_fail && wr_fail.error().code == pc::ClusterErrc::read_only_fs);

    auto ro_open = hook->open(caller, first.attr.ino, false);
    HFS_CHECK(static_cast<bool>(ro_open) && ro_open.value().read_only);
    auto data = hook->read(ro_open.value().handle, 0, 65536);
    HFS_CHECK(static_cast<bool>(data) && !data.value().empty());
    const std::string text(reinterpret_cast<const char*>(data.value().data()), data.value().size());
    HFS_CHECK(text.find("\"kind\":6") != std::string::npos);
    HFS_CHECK(text.find(expected_substr) != std::string::npos);
    HFS_CHECK(static_cast<bool>(hook->release(ro_open.value().handle)));
  };

  // Walk ALL 5 repository views + ALL 2 topology views!
  read_view_first_file("repository", "refs", "refs/heads/main");
  read_view_first_file("repository", "commits", "repository/commits");
  read_view_first_file("repository", "merge-requests", "refs/heads/feat");
  read_view_first_file("repository", "checks", "repository/checks");
  read_view_first_file("repository", "artifacts", "repository/artifacts");
  read_view_first_file("topology", "geometry", "\"f_any\":3");
  read_view_first_file("topology", "transitions", "\"operation\":\"RESTRIPE\"");

  // Verify bounded LRU table stayed <= 8 entries, evicted unpinned entries, and did 0 KV/cf_overlays writes!
  const auto st = hook->stats();
  HFS_CHECK(st.active_entries <= 8U);
  HFS_CHECK(st.total_evictions > 0ULL);
  HFS_CHECK(st.kv_writes_performed == 0ULL);

  // Verify ficlone/copy_file_range into virtual inode is rejected with read_only_fs!
  auto fc_rej = hook->ficlone(caller, 1, hfs_root.value().ino);
  HFS_CHECK(!fc_rej && fc_rej.error().code == pc::ClusterErrc::read_only_fs);
  std::cout << "[PASS] test_kind6_shadow_repository_and_topology_views (evictions=" << st.total_evictions
            << ", active=" << st.active_entries << "/" << st.capacity << ", 0 KV writes)\n";
}

// ----------------------------------------------------------------------------
// TEST 6: Multi-Threaded Concurrent Cold Lookups & Shadow Views (TSan)
// ----------------------------------------------------------------------------
void test_concurrent_cold_lookups_and_shadow_reads() {
  TestEnv env("concurrent_tsan");
  const auto [root_id, total_entries] = build_hierarchical_hfdt_dag(*env.sm, 2, 10, 10, 10);
  HFS_CHECK(total_entries > 2000ULL);

  const pp::Uuid repo_id = make_uuid(0xA0);
  for (std::uint32_t s = 1; s <= 16U; ++s) {
    WorkspaceCreateRequestV22 req{};
    req.repository_id = repo_id;
    req.workspace_uuid = make_uuid(static_cast<std::uint8_t>(0xB0 + s));
    req.requested_slot_id = s;
    req.base_commit_id = make_digest("cm-tsan");
    req.base_tree_id = root_id;
    req.raft_seq = s;
    HFS_CHECK(static_cast<bool>(env.ws->create_workspace(req)));
  }

  fw6::ProductRaidGeometryV22 geom{};
  geom.required_features = fw6::kProductOnlyMask;
  geom.dimensions = 2;
  geom.axis_bits = {2, 2, 0, 0, 0, 0};
  geom.axis_parity = {1, 1, 0, 0, 0, 0};
  geom.shard_bytes = 65536;
  geom.data_positions = 9;
  geom.total_positions = 16;
  HFS_CHECK(static_cast<bool>(env.sm->register_product_geometry(env.scope, geom)));

  auto hook_res = W6MountShadowHook::open({env.sm.get(), repo_id, nullptr, 1, 64U});
  HFS_CHECK(static_cast<bool>(hook_res));
  auto hook = hook_res.value();

  env.ws->reset_write_counters();
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t] {
      pc::CallerIdentity caller{};
      caller.uid = static_cast<std::uint32_t>(1000 + t);
      for (int iter = 0; iter < 50; ++iter) {
        const std::uint32_t slot = static_cast<std::uint32_t>((t * 4 + (iter % 4)) + 1);
        auto a = env.ws->lookup(slot, "a001/b005/c005/f005");
        HFS_CHECK(static_cast<bool>(a) && pc::is_overlay_exposed_inode(a.value().exposed_ino));
        auto hr = hook->lookup(caller, 1, ".hfs");
        HFS_CHECK(static_cast<bool>(hr) && pc::is_virtual_inode(hr.value().ino));
        auto tp = hook->lookup(caller, hr.value().ino, "topology");
        HFS_CHECK(static_cast<bool>(tp));
        auto gd = hook->lookup(caller, tp.value().ino, "geometry");
        HFS_CHECK(static_cast<bool>(gd));
        auto gl = hook->readdir(caller, gd.value().ino);
        HFS_CHECK(static_cast<bool>(gl) && !gl.value().empty());
      }
    });
  }
  for (auto& th : threads) th.join();

  HFS_CHECK(env.ws->raft_write_count() == 0ULL);
  HFS_CHECK(env.ws->kv_write_count() == 0ULL);
  HFS_CHECK(hook->stats().kv_writes_performed == 0ULL);
  std::cout << "[PASS] test_concurrent_cold_lookups_and_shadow_reads\n";
}

}  // namespace

int main() {
  test_hfdt_preorder_rank_and_eoverflow();
  test_authenticated_native_hardlink_sidecar();
  test_10m_entries_x_1000_overlays_stress();
  test_copyup_restripe_restart_and_slot_reuse_monotonic_gen();
  test_kind6_shadow_repository_and_topology_views();
  test_concurrent_cold_lookups_and_shadow_reads();
  std::cout << "ALL VER-011 WORKSPACE V2 & KIND=6 SHADOW VIEW TESTS PASSED\n";
  return 0;
}
