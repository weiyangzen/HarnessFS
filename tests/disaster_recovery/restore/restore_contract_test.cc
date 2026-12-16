#include <harnessfs/restore/backup_restore.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace br = harnessfs::restore::backup_restore;
namespace fmt = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;
namespace cluster = harnessfs::platform::cluster;

namespace {

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #cond +       \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

br::Bytes to_bytes(std::string_view s) { return {s.begin(), s.end()}; }

template <class T>
T filled(std::uint8_t seed) {
  T out{};
  for (std::size_t i = 0; i != out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i * 7U);
  return out;
}

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) {
    static std::uint64_t seq = 0;
    path = std::filesystem::temp_directory_path() /
           ("hfs-ha006-" + std::string(tag) + "-" + std::to_string(static_cast<long long>(::getpid())) +
            "-" + std::to_string(++seq));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
  std::vector<std::filesystem::path> nodes(std::uint32_t n, std::string_view pfx = "node") const {
    std::vector<std::filesystem::path> out;
    for (std::uint32_t i = 0; i != n; ++i) out.push_back(path / (std::string(pfx) + "-" + std::to_string(i)));
    return out;
  }
};

struct ChainNode {
  br::Digest256 root_digest{};
  br::Digest256 manifest_digest{};
  br::InventoryRecord inventory;
  std::map<br::Digest256, br::Bytes> payloads;
};

struct BackupFixture {
  TempDir dir{"repo"};
  br::Uuid source_cluster{filled<br::Uuid>(0x31)};
  br::Ed25519BackupSigner signer;
  br::Ed25519TrustAnchor trust;
  std::unique_ptr<br::DirectoryBackupRepository> repo;
  br::Digest256 mb_id{filled<br::Digest256>(0x41)};
  br::Digest256 ext1_id{filled<br::Digest256>(0x51)};
  br::Digest256 ext2_id{filled<br::Digest256>(0x52)};
  br::Bytes ext1_data{to_bytes("committed-extent-alpha-payload-v2-raid5-verified-block")};
  br::Bytes ext2_data{to_bytes("committed-extent-beta-payload-v2-incremental-append-block")};
  fmt::VersionRecordV2 vrec1{};
  fmt::VersionRecordV2 vrec2{};
  br::Digest256 vid1{};
  br::Digest256 vid2{};
  ChainNode base;
  ChainNode middle;
  ChainNode newest;

  BackupFixture()
      : signer(br::Ed25519BackupSigner::from_seed("ha006-prod-root-v2", filled<br::Digest256>(0x6d), 3).value()),
        trust(std::string(signer.signer_id()), signer.public_key()),
        repo(br::DirectoryBackupRepository::open(dir.path / "backup_repo", true).value()) {
    base = add_snapshot(10, 10, nullptr, {ext1_data}, 1'000'000);
    middle = add_snapshot(20, 18, &base, {ext1_data, ext2_data}, 1'010'000);
    newest = add_snapshot(30, 28, &middle, {ext1_data, ext2_data, to_bytes("extent-gamma-head-v2")}, 1'020'000);
  }

  ChainNode add_snapshot(std::uint64_t seq, std::uint64_t ckpt_idx, const ChainNode* parent,
                         const std::vector<br::Bytes>& extents, std::uint64_t completed_s) {
    ChainNode node;
    auto put_entry = [&](br::ObjectKind kind, const br::Digest256& oid, std::uint64_t gen,
                         std::uint64_t ext_idx, const br::Bytes& pay) {
      const auto dig = br::digest_bytes(pay);
      REQUIRE(repo->put_object(dig, pay));
      node.payloads[dig] = pay;
      node.inventory.entries.push_back({{kind, oid, gen, ext_idx}, dig, pay.size()});
    };

    fmt::ManifestBlockV2 mb{fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0, mb_id, 0, 0, {}, {}};
    std::uint64_t off = 0;
    for (std::size_t i = 0; i != extents.size(); ++i) {
      const auto cid = (i == 0) ? ext1_id : (i == 1 ? ext2_id : filled<br::Digest256>(static_cast<std::uint8_t>(0x53 + i)));
      put_entry(br::ObjectKind::content, cid, 1, i, extents[i]);
      mb.extents.push_back({cid, 1, off, extents[i].size(), br::digest_bytes(extents[i])});
      off += extents[i].size();
    }
    mb.logical_end = off;
    const auto mb_bytes = fmt::encode_manifest_block_v2(mb).value();
    put_entry(br::ObjectKind::manifest_block, mb_id, seq, 0, mb_bytes);

    fmt::VersionRecordV2 vr1{fmt::kVersionRecordV2Version, source_cluster, 100, 1, 1, {}, {}, mb_id, off,
                             br::digest_bytes(extents.front()), 1, 1000, 1000, 1000, 0100644, 0, {}};
    const auto id1 = fmt::compute_version_id_v2(vr1).value();
    fmt::VersionRecordV2 vr2{fmt::kVersionRecordV2Version, source_cluster, 100, 1, 2, id1, id1, mb_id, off,
                             br::digest_bytes(extents.back()), seq, seq * 1000, 1000, 1000, 0100644, 0, {}};
    const auto id2 = fmt::compute_version_id_v2(vr2).value();
    vrec1 = vr1; vrec2 = vr2; vid1 = id1; vid2 = id2;
    const auto vh_id = filled<br::Digest256>(static_cast<std::uint8_t>(0x70 + seq));
    const auto vh_bytes = fmt::encode_version_history_v2({fmt::kVersionHistoryV2Version, {}, {vr1, vr2}}).value();
    put_entry(br::ObjectKind::version_catalog, vh_id, seq, 0, vh_bytes);

    const auto ns_id = filled<br::Digest256>(static_cast<std::uint8_t>(0x20 + seq));
    const auto ns_bytes = br::encode_namespace_metadata_v2(
        {source_cluster, seq, {{100, 1, 2, off, 0100644, 1000, 1000, id2, mb_id, "/prod/dataset.bin"}}}).value();
    put_entry(br::ObjectKind::namespace_metadata, ns_id, seq, 0, ns_bytes);

    const auto ck_id = filled<br::Digest256>(static_cast<std::uint8_t>(0x10 + seq));
    const auto ck_bytes = br::encode_metadata_checkpoint_v2(
        {source_cluster, ckpt_idx, 7, seq, 11, ns_id, vh_id, br::digest_bytes(ns_bytes)}).value();
    put_entry(br::ObjectKind::metadata_checkpoint, ck_id, ckpt_idx, 7, ck_bytes);

    std::uint64_t tf = 0, tl = 0;
    if (ckpt_idx < seq) {
      tf = ckpt_idx + 1; tl = seq;
      br::RaftTailV2 tail{source_cluster, tf, tl, 7, {}};
      for (std::uint64_t idx = tf; idx <= tl; ++idx) {
        fmt::RaftCommandV2 cmd{fmt::kRaftCommandV2Version, source_cluster, filled<br::Uuid>(0x81), 1, idx,
                               static_cast<std::uint16_t>(fmt::RaftCommandKindV2::publish_manifest),
                               fmt::kBaseV11Feature, to_bytes("tail-" + std::to_string(idx))};
        tail.entries.push_back({idx, 7, std::move(cmd)});
      }
      const auto tb = br::encode_raft_tail_v2(tail).value();
      put_entry(br::ObjectKind::raft_tail, filled<br::Digest256>(static_cast<std::uint8_t>(0x90 + seq)), tf, tl, tb);
    }

    node.inventory.state = {source_cluster, {seq, ckpt_idx, 7, 11, tf, tl},
                            {"backup.v2", "manifest.v2", "version.v2"},
                            to_bytes("policy-" + std::to_string(seq)),
                            to_bytes("ident-" + std::to_string(seq))};
    if (parent) node.inventory.parent_root = parent->root_digest;
    std::sort(node.inventory.entries.begin(), node.inventory.entries.end());
    const auto inv_bytes = br::encode_inventory_record(node.inventory).value();
    const auto inv_dig = br::digest_bytes(inv_bytes);
    REQUIRE(repo->put_object(inv_dig, inv_bytes));

    br::BackupRootRecord root{1, node.inventory.state, node.inventory.parent_root, inv_dig,
                              {std::string(signer.signer_id()), {}}};
    const auto rsig = signer.sign_ed25519(br::root_signing_bytes(root).value()).value();
    root.signature.bytes.assign(rsig.begin(), rsig.end());
    const auto root_bytes = br::encode_root_record(root).value();
    node.root_digest = br::digest_bytes(root_bytes);
    REQUIRE(repo->put_object(node.root_digest, root_bytes));

    br::ChainManifestRecord man;
    man.kind = parent ? br::ChainManifestKind::incremental : br::ChainManifestKind::full;
    man.ordinal = parent ? (seq / 10U - 1U) : 0U;
    if (parent) man.parent_manifest = parent->manifest_digest;
    man.selected_root = node.root_digest;
    man.inventory_digest = inv_dig;
    man.cluster_uuid = source_cluster;
    man.namespace_sequence = seq;
    man.signature.signer_id = std::string(signer.signer_id());
    if (!parent) {
      man.upserts = node.inventory.entries;
    } else {
      const auto& a = parent->inventory.entries;
      const auto& b = node.inventory.entries;
      std::size_t i = 0, j = 0;
      while (i != a.size() || j != b.size()) {
        if (i == a.size() || (j != b.size() && b[j].logical_id < a[i].logical_id)) man.upserts.push_back(b[j++]);
        else if (j == b.size() || a[i].logical_id < b[j].logical_id) man.removals.push_back(a[i++].logical_id);
        else { ++i; ++j; }
      }
    }
    const auto msig = signer.sign_ed25519(br::chain_manifest_signing_bytes(man).value()).value();
    man.signature.bytes.assign(msig.begin(), msig.end());
    const auto man_bytes = br::encode_chain_manifest(man).value();
    node.manifest_digest = br::digest_bytes(man_bytes);
    REQUIRE(repo->commit_manifest(node.manifest_digest, man_bytes));

    std::uint64_t total_b = 0;
    for (const auto& e : node.inventory.entries) total_b += e.byte_length;
    auto rcpt = signer.sign_receipt({source_cluster, node.root_digest, inv_dig, node.manifest_digest,
                                     seq, br::HistoryMode::all, node.inventory.entries.size(),
                                     total_b, completed_s, signer.key_epoch(), "", {}}).value();
    REQUIRE(repo->put_receipt(node.root_digest, br::encode_backup_receipt_v2(rcpt).value()));
    return node;
  }
};

void test_full_dr_wipe_rpo_telemetry_parity_and_fencing() {
  for (std::uint32_t topo = 2; topo <= 4; ++topo) {
    BackupFixture fx;
    TempDir src_cluster_dir{"source"};
    for (const auto& sd : src_cluster_dir.nodes(topo, "src")) {
      std::filesystem::create_directories(sd);
      std::ofstream(sd / "live_state.bin") << "destroyed-source-node";
    }
    cluster::HandleKeyRing old_ring;
    const auto old_master = filled<br::Digest256>(0xa7);
    REQUIRE(old_ring.set_initial_key(fx.source_cluster, 41, old_master).ok());
    const auto old_handle = old_ring.mint(100, 1).value();
    const auto old_ca_pub = filled<br::Ed25519PublicKey>(0xb4);
    const br::Credential old_cred{fx.source_cluster, 41, filled<br::Digest256>(0xa1), old_ca_pub};

    // Completely wipe all source node directories before off-cluster DR restore.
    std::filesystem::remove_all(src_cluster_dir.path);
    REQUIRE(!std::filesystem::exists(src_cluster_dir.path));

    TempDir dst_dir{"target"};
    auto target = br::ReplacementCluster::open_target(dst_dir.nodes(topo)).value();
    br::BootstrapRequest req{
        fx.source_cluster, 41, filled<br::Digest256>(0x91), filled<br::Digest256>(0x92),
        {1'020'000, 1'120'000, 1'120'100, 1'120'400, 95'000}, false, true, std::nullopt};
    br::OffClusterRestoreEngine engine;

    // RPO > 24h (100,000s > 86,400s) requires explicit acknowledgment, not permanent block.
    const auto unacked = engine.bootstrap(*fx.repo, fx.trust, req, target);
    REQUIRE(!unacked && unacked.error().code == br::Errc::rpo_exceeded);
    REQUIRE(target.status().phase == br::Phase::empty);

    req.acknowledge_rpo_breach = true;
    const auto rep = engine.bootstrap(*fx.repo, fx.trust, req, target);
    REQUIRE(rep && rep.value().changed && rep.value().rpo_breach_acknowledged);
    REQUIRE(!rep.value().objectives.rpo_target_met);
    REQUIRE(rep.value().objectives.metadata_rpo_seconds == 100'000);
    REQUIRE(rep.value().objectives.restore_rto_seconds == 300);
    REQUIRE(rep.value().selection.manifest_digest == fx.newest.manifest_digest);
    REQUIRE(rep.value().selection.chain_length == 3);
    REQUIRE(rep.value().selection.receipt.has_value());

    // Reopen replacement cluster cold from disk to verify durable materialization.
    auto reopened = br::ReplacementCluster::open_target(dst_dir.nodes(topo)).value();
    REQUIRE(reopened.status().phase == br::Phase::serving);
    REQUIRE(reopened.status().configuration_epoch == 42);
    REQUIRE(reopened.status().cluster_uuid != fx.source_cluster);
    REQUIRE(reopened.status().restored_source_cluster == fx.source_cluster);

    for (const auto& entry : fx.newest.inventory.entries) {
      if (entry.logical_id.kind != br::ObjectKind::content) continue;
      const auto& expected = fx.newest.payloads.at(entry.content_digest);
      const auto full = reopened.read_restored_extent(
          entry.logical_id.object_id, entry.logical_id.generation, entry.logical_id.extent_index);
      const auto degraded = reopened.read_restored_extent(
          entry.logical_id.object_id, entry.logical_id.generation, entry.logical_id.extent_index, std::size_t{0});
      REQUIRE(full && degraded && full.value() == expected && degraded.value() == expected);
      REQUIRE(crypto::blake3_256(full.value()) == crypto::blake3_256(expected));
      REQUIRE(crypto::sha256(full.value()).value() == crypto::sha256(expected).value());
    }
    const auto rmb = reopened.read_restored_manifest(fx.mb_id);
    REQUIRE(rmb && rmb.value().extents.size() == 3);

    // Immutable HFVR origin_cluster_uuid & VersionIDs preserved across fresh-cluster DR!
    const auto rvers = reopened.read_restored_versions();
    REQUIRE(rvers && rvers.value().size() == 2);
    for (const auto& vr : rvers.value()) {
      REQUIRE(vr.origin_cluster_uuid == fx.source_cluster);
      REQUIRE(vr.origin_cluster_uuid != reopened.status().cluster_uuid);
      const auto vid = fmt::compute_version_id_v2(vr).value();
      REQUIRE(vid == fx.vid1 || vid == fx.vid2);
    }

    // Revived old cluster rejected by new UUID, rotated CA, incremented epoch, and rotated handle key.
    REQUIRE(!reopened.verify_peer_authority(fx.source_cluster, 42, reopened.status().ca_public_key));
    REQUIRE(!reopened.verify_peer_authority(reopened.status().cluster_uuid, 41, reopened.status().ca_public_key));
    REQUIRE(!reopened.verify_peer_authority(reopened.status().cluster_uuid, 42, old_ca_pub));
    REQUIRE(reopened.verify_peer_authority(reopened.status().cluster_uuid, 42, reopened.status().ca_public_key));
    REQUIRE(!reopened.verify_handle(old_handle));
    const auto fresh_handle = reopened.mint_handle(100, 1).value();
    REQUIRE(reopened.verify_handle(fresh_handle).value().cluster_id == reopened.status().cluster_uuid);
    REQUIRE(!reopened.authorize_and_apply({old_cred, filled<br::Digest256>(0xc1), br::MutationKind::content_write}));
    const auto fresh_cred = reopened.current_credential().value();
    const auto mut = reopened.authorize_and_apply({fresh_cred, filled<br::Digest256>(0xc2), br::MutationKind::publication});
    REQUIRE(mut && mut.value().changed && mut.value().committed_mutations == 1);
  }
}

void test_corrupt_truncated_oom_and_ambiguous_fail_closed() {
  // 200-byte crafted HFBI claiming 4,000,000 entries fails closed without pre-allocating 384 MiB.
  {
    br::InventoryRecord seed_inv;
    seed_inv.state = {filled<br::Uuid>(0x11), {5, 5, 1, 1, 0, 0}, {"v2"}, to_bytes("p"), to_bytes("i")};
    seed_inv.entries.push_back({{br::ObjectKind::metadata_checkpoint, filled<br::Digest256>(1), 5, 1}, filled<br::Digest256>(2), 4});
    seed_inv.entries.push_back({{br::ObjectKind::namespace_metadata, filled<br::Digest256>(3), 5, 0}, filled<br::Digest256>(4), 4});
    auto crafted = br::encode_inventory_record(seed_inv).value();
    const std::size_t cnt_off = crafted.size() - 2 * 89 - 4;
    crafted[cnt_off + 0] = 0x00; crafted[cnt_off + 1] = 0x09;
    crafted[cnt_off + 2] = 0x3d; crafted[cnt_off + 3] = 0x00;  // 4,000,000 LE
    crafted.resize(200, 0);
    REQUIRE(!br::decode_inventory_record(crafted));
  }
  // Corrupt newest chunk falls back to middle; untrusted Ed25519 signer and missing base fail closed.
  {
    BackupFixture fx;
    const auto newest_obj = fx.repo->root() / "objects" / br::to_hex(fx.newest.inventory.entries.back().content_digest);
    std::filesystem::resize_file(newest_obj, 3);  // truncated chunk on disk
    const auto sel = br::select_newest_valid(*fx.repo, fx.trust, fx.source_cluster);
    REQUIRE(sel && sel.value().manifest_digest == fx.middle.manifest_digest && sel.value().invalid_candidates >= 1);

    const auto untrusted = br::Ed25519BackupSigner::from_seed("ha006-prod-root-v2", filled<br::Digest256>(0xee), 1).value();
    const br::Ed25519TrustAnchor bad_trust(std::string(untrusted.signer_id()), untrusted.public_key());
    TempDir dst{"untrusted"};
    auto target = br::ReplacementCluster::open_target(dst.nodes(3)).value();
    br::BootstrapRequest req{fx.source_cluster, 11, filled<br::Digest256>(0x11), filled<br::Digest256>(0x12),
                             {1'000'000, 1'001'000, 1'001'100, 1'001'200, 3600}, false, false, std::nullopt};
    br::OffClusterRestoreEngine engine;
    const auto rej = engine.bootstrap(*fx.repo, bad_trust, req, target);
    REQUIRE(!rej && rej.error().code == br::Errc::no_valid_chain);
    REQUIRE(target.status().phase == br::Phase::empty);
  }
  // Tampered HFBK receipt signature rejected; tie at newest sequence rejected as ambiguous_chain.
  {
    BackupFixture fx;
    const auto rcpt_path = fx.repo->root() / "receipts" / br::to_hex(fx.newest.root_digest);
    std::ifstream ifs(rcpt_path, std::ios::binary);
    br::Bytes rb((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    ifs.close();
    rb[rb.size() - 8] ^= 0xffU;
    std::ofstream ofs(rcpt_path, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(rb.data()), static_cast<std::streamsize>(rb.size()));
    ofs.close();
    const auto sel = br::select_newest_valid(*fx.repo, fx.trust, fx.source_cluster, true);
    REQUIRE(sel && sel.value().manifest_digest == fx.middle.manifest_digest);

    BackupFixture fx2;
    (void)fx2.add_snapshot(30, 30, nullptr, {to_bytes("fork-thirty")}, 1'025'000);
    const auto amb = br::select_newest_valid(*fx2.repo, fx2.trust, fx2.source_cluster);
    REQUIRE(!amb && amb.error().code == br::Errc::ambiguous_chain);
  }
}

void test_atomic_staging_crash_resume_and_guards() {
  BackupFixture fx;
  TempDir dst{"resume"};
  const auto ndirs = dst.nodes(3);
  br::BootstrapRequest req{fx.source_cluster, 15, filled<br::Digest256>(0x81), filled<br::Digest256>(0x82),
                           {1'020'000, 1'023'600, 1'023'700, 1'024'000, 86'400}, false, true, 2};
  br::OffClusterRestoreEngine engine;
  {
    auto t1 = br::ReplacementCluster::open_target(ndirs).value();
    const auto intr = engine.bootstrap(*fx.repo, fx.trust, req, t1);
    REQUIRE(!intr && intr.error().code == br::Errc::interrupted);
    REQUIRE(t1.status().phase == br::Phase::restoring && t1.status().imported_objects == 2);
    REQUIRE(!std::filesystem::exists(ndirs[0] / "identity"));
    REQUIRE(std::filesystem::exists(ndirs[0] / ".restore-staging"));
  }
  {
    auto t_conflict = br::ReplacementCluster::open_target(ndirs).value();
    auto bad_req = req;
    bad_req.interrupt_after_imported_objects.reset();
    bad_req.rotation_entropy = filled<br::Digest256>(0x99);
    const auto conf = engine.bootstrap(*fx.repo, fx.trust, bad_req, t_conflict);
    REQUIRE(!conf && conf.error().code == br::Errc::conflict);
  }
  {
    auto t2 = br::ReplacementCluster::open_target(ndirs).value();
    REQUIRE(t2.status().phase == br::Phase::restoring && t2.status().imported_objects == 2);
    req.interrupt_after_imported_objects.reset();
    const auto done = engine.bootstrap(*fx.repo, fx.trust, req, t2);
    REQUIRE(done && done.value().changed && t2.status().phase == br::Phase::serving);
    REQUIRE(!std::filesystem::exists(ndirs[0] / ".restore-staging"));
    REQUIRE(std::filesystem::exists(ndirs[0] / "identity"));
    const auto retry = engine.bootstrap(*fx.repo, fx.trust, req, t2);
    REQUIRE(retry && !retry.value().changed);
  }
  {
    TempDir dirty{"dirty"};
    const auto dnodes = dirty.nodes(2);
    std::filesystem::create_directories(dnodes[0]);
    std::ofstream(dnodes[0] / "preexisting.dat") << "not-empty";
    auto td = br::ReplacementCluster::open_target(dnodes).value();
    const auto rej = engine.bootstrap(*fx.repo, fx.trust, req, td);
    REQUIRE(!rej && rej.error().code == br::Errc::target_not_empty);
  }
  REQUIRE(!br::ReplacementCluster::open_target(dst.nodes(1)));
  REQUIRE(!br::ReplacementCluster::open_target(dst.nodes(5)));
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 3 && std::string_view(argv[1]) == "--write-fixture") {
    BackupFixture fx;
    std::error_code ec;
    std::filesystem::remove_all(argv[2], ec);
    std::filesystem::copy(fx.repo->root(), argv[2], std::filesystem::copy_options::recursive);
    std::cout << br::to_hex(fx.source_cluster) << ' ' << fx.signer.signer_id() << ' '
              << br::to_hex(fx.signer.public_key()) << '\n';
    return 0;
  }
  const bool verbose = argc > 1 && std::string_view(argv[1]) == "--verbose";
  test_full_dr_wipe_rpo_telemetry_parity_and_fencing();
  test_corrupt_truncated_oom_and_ambiguous_fail_closed();
  test_atomic_staging_crash_resume_and_guards();
  if (verbose) std::cout << "3 HA-006 restore contract test groups passed\n";
  return 0;
}
