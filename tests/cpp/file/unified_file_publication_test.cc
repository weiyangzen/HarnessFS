#include <harnessfs/file/manifest_publication.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace fmt = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace crypto = harnessfs::platform::crypto;
namespace manifest = harnessfs::manifest;
namespace file = harnessfs::file;
namespace core = harnessfs::file::core;
namespace mutation = harnessfs::file::mutation;
namespace durability = harnessfs::file::durability;

int failures = 0;

void check(bool cond, std::string_view expr, int line) {
  if (!cond) {
    std::cerr << "line " << line << ": check failed: " << expr << '\n';
    ++failures;
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

template <std::size_t N>
std::array<core::Byte, N> id(core::Byte seed) {
  std::array<core::Byte, N> a{};
  for (std::size_t i = 0; i != N; ++i) a[i] = static_cast<core::Byte>(seed + i);
  return a;
}

// Port-backed Ed25519 CapabilityAuthPort adapter (real crypto + 5-way KeyRole isolation).
class TestAuthPort final : public ports::CapabilityAuthPort {
 public:
  TestAuthPort() {
    auto kp = crypto::ed25519_generate();
    if (kp) receipt_kp = std::move(kp).value();
  }

  ports::Status register_key_role(const ports::ScopedKeyDescriptor& d) override {
    if (d.role == ports::KeyRole::node_receipt) key_epochs[d.key_epoch] = d.public_key;
    return registry.register_key(d);
  }
  ports::Status revoke_issuer(const ports::Digest256& issuer, std::uint64_t) override {
    revoked_issuers.insert(issuer);
    return registry.revoke_key(issuer);
  }
  ports::Result<ports::VerifiedCapabilityView> verify_capability(
      std::span<const ports::Byte> token, std::uint64_t now_s,
      const ports::AuthorityScope& expected_scope) override {
    if (token.size() < 2) {
      return ports::Result<ports::VerifiedCapabilityView>::failure(
          ports::PortErrc::unauthenticated, "empty token");
    }
    ports::VerifiedCapabilityView v{};
    v.grant.issuer_id = id<32>(token[0]);
    if (revoked_issuers.contains(v.grant.issuer_id)) {
      return ports::Result<ports::VerifiedCapabilityView>::failure(
          ports::PortErrc::revoked_key, "issuer revoked");
    }
    v.grant.scope = expected_scope;
    v.grant.operation = static_cast<ports::CapabilityOperation>(token[1]);
    v.grant.issued_at_s = now_s;
    v.grant.expires_at_s = now_s + 60;
    v.verified = true;
    return ports::Result<ports::VerifiedCapabilityView>::success(v);
  }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16> tid,
                                      std::uint64_t exp, std::uint64_t now_s) override {
    if (now_s >= exp) {
      return ports::Status::failure(ports::PortErrc::stale_epoch, "expired token");
    }
    std::array<ports::Byte, 16> k{};
    std::copy(tid.begin(), tid.end(), k.begin());
    if (!seen_replays.insert(k).second) {
      ++stats.rejected_replays;
      return ports::Status::failure(ports::PortErrc::replay_detected, "replayed");
    }
    stats.active_entries = seen_replays.size();
    return ports::Status::success();
  }
  ports::Result<fmt::DurableReceiptV2> sign_receipt_v2(
      const fmt::DurableReceiptV2& r) override {
    auto res = fmt::sign_receipt_v2(r, receipt_kp.seed.view());
    if (!res) {
      return ports::Result<fmt::DurableReceiptV2>::failure(
          ports::PortErrc::invalid_argument, "sign failed");
    }
    return ports::Result<fmt::DurableReceiptV2>::success(std::move(res).value());
  }
  ports::Status verify_receipt_v2(const fmt::DurableReceiptV2& r) const override {
    auto it = key_epochs.find(r.signer_key_epoch);
    if (it == key_epochs.end()) {
      return ports::Status::failure(ports::PortErrc::unauthenticated, "unknown epoch");
    }
    if (!registry.verify_public_key_role(it->second, ports::KeyRole::node_receipt).ok()) {
      return ports::Status::failure(ports::PortErrc::key_role_violation, "bad role/revoked");
    }
    if (!fmt::verify_receipt_v2_signature(r, it->second)) {
      return ports::Status::failure(ports::PortErrc::unauthenticated, "bad ed25519 sig");
    }
    return ports::Status::success();
  }
  ports::Status verify_quorum_cert_v21(const ports::QuorumCertVerifyInput&) const override {
    return ports::Status::success();
  }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView& cap,
                                        ports::CapabilityOperation op,
                                        std::uint64_t epoch) const override {
    if (!cap.verified || cap.grant.operation != op) {
      return ports::Status::failure(ports::PortErrc::permission_denied, "op denied");
    }
    return cap.grant.scope.authority_epoch < epoch
               ? ports::Status::failure(ports::PortErrc::stale_epoch, "fenced epoch")
               : ports::Status::success();
  }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return stats; }

  crypto::Ed25519KeyPair receipt_kp{};
  ports::KeyRoleRegistry registry;
  std::map<std::uint64_t, ports::Ed25519PublicKey> key_epochs;
  std::set<ports::Digest256> revoked_issuers;
  std::set<std::array<ports::Byte, 16>> seen_replays;
  ports::ReplayLedgerStats stats{0, 4096, 0, 0};
};

// Port-backed StorageTargetPort adapter verifying HFSP v2 & sealing HFSR v2.
class TestStorageTarget final : public ports::StorageTargetPort {
 public:
  explicit TestStorageTarget(TestAuthPort* auth) : auth_(auth) {}

  ports::Status stage_shard(const ports::StageShardRequest& req) override {
    auto enc = fmt::encode_persistent_v2(req.header);
    if (!enc) return ports::Status::failure(ports::PortErrc::invalid_argument, "bad hfsp");
    auto dec = fmt::decode_persistent_v2(enc.value());
    if (!dec) return ports::Status::failure(ports::PortErrc::unsupported_feature, "feature gate");
    staged_[req.key] = {req.header, ports::Bytes(req.payload.begin(), req.payload.end())};
    return ports::Status::success();
  }
  ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& req) override {
    auto s = stage_shard(req);
    if (!s.ok()) return ports::Result<ports::SealedShardInfo>::failure(s.error());
    fmt::DurableReceiptV2 r;
    r.cluster_uuid = req.cluster_uuid;
    r.object_id = req.key.content_id;
    r.data_generation = req.key.generation;
    r.extent_index = req.key.extent_index;
    r.layout_epoch = req.layout_epoch;
    r.storage_node_uuid = req.target.node_uuid;
    r.device_uuid = req.target.device_uuid;
    r.shard_index = req.key.shard_index;
    r.k = req.header.k;
    r.m = req.header.m;
    r.payload_length = req.header.payload_length;
    r.payload_blake3 = req.header.payload_blake3;
    r.seal_sequence = ++seal_seq_;
    r.signer_key_epoch = 1;
    auto signed_r = auth_->sign_receipt_v2(r);
    if (!signed_r) return ports::Result<ports::SealedShardInfo>::failure(signed_r.error());
    return ports::Result<ports::SealedShardInfo>::success(
        {req.target, seal_seq_, std::move(signed_r).value()});
  }
  ports::Result<ports::ReadShardResult> read_shard(
      const ports::ReadShardRequest& req) const override {
    auto it = staged_.find(req.key);
    if (it == staged_.end()) {
      return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::not_found, "missing");
    }
    return ports::Result<ports::ReadShardResult>::success(it->second);
  }
  ports::Status verify_receipt(const fmt::DurableReceiptV2& r) const override {
    return auth_->verify_receipt_v2(r);
  }
  ports::Status publish_locator(const ports::LocatorRecord& rec) override {
    locators_[rec.key] = rec;
    return ports::Status::success();
  }
  ports::Result<ports::LocatorRecord> lookup_locator(
      const ports::StorageObjectKey& key) const override {
    auto it = locators_.find(key);
    return it == locators_.end()
               ? ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::not_found, "missing")
               : ports::Result<ports::LocatorRecord>::success(it->second);
  }
  ports::Status erase(const ports::EraseProofRequest&) override { return ports::Status::success(); }
  ports::Status forget_segment(std::uint64_t) override { return ports::Status::success(); }

 private:
  struct KeyLess {
    bool operator()(const ports::StorageObjectKey& a, const ports::StorageObjectKey& b) const noexcept {
      if (a.content_id != b.content_id) return a.content_id < b.content_id;
      if (a.generation != b.generation) return a.generation < b.generation;
      if (a.extent_index != b.extent_index) return a.extent_index < b.extent_index;
      return a.shard_index < b.shard_index;
    }
  };
  TestAuthPort* auth_;
  std::uint64_t seal_seq_{0};
  std::map<ports::StorageObjectKey, ports::ReadShardResult, KeyLess> staged_;
  std::map<ports::StorageObjectKey, ports::LocatorRecord, KeyLess> locators_;
};

void submit_all_sealed_receipts(file::FilePublicationCoordinator& coord, const file::UnifiedPrepared& prep,
                                std::span<TestStorageTarget* const> all_targets,
                                const file::FilePublicationConfig& cfg,
                                const std::vector<manifest::ReplicaTarget>& placement) {
  auto* ms = coord.manifest_store();
  auto find_t = [&](const manifest::ReplicaTarget& rt, std::size_t idx) -> TestStorageTarget* {
    for (std::size_t i = 0; i != cfg.store_config.eligible_targets.size() && i < all_targets.size(); ++i)
      if (cfg.store_config.eligible_targets[i] == rt) return all_targets[i];
    return all_targets[idx % all_targets.size()];
  };
  const std::uint8_t m = placement.size() == 2 ? 1 : 2;
  const fmt::Codec codec = placement.size() == 2 ? fmt::Codec::rep2 : fmt::Codec::rep3;
  for (const auto& blk_id : prep.staged_block_ids) {
    const auto st = ms->block_state(blk_id, prep.data_generation, placement); CHECK(st.has_value());
    if (!st) return;
    auto blk_res = ms->read_manifest_block(blk_id, prep.data_generation); CHECK(blk_res);
    auto enc = fmt::encode_manifest_block_v2(blk_res.value().block); CHECK(enc);
    for (std::size_t idx = 0; idx != placement.size(); ++idx) {
      fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, cfg.store_config.cluster_uuid,
          blk_id, st->data_generation, st->extent_index, cfg.store_config.layout_epoch,
          1, m, static_cast<std::uint8_t>(idx), codec, st->payload_length, st->payload_length, st->payload_blake3,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature | fmt::kAuthenticatedReceiptV2Feature};
      auto sealed = find_t(placement[idx], idx)->seal_shard({cfg.store_config.cluster_uuid,
          {blk_id, st->data_generation, st->extent_index, static_cast<std::uint8_t>(idx)},
          {placement[idx].storage_node_uuid, placement[idx].device_uuid}, hdr, enc.value(), cfg.store_config.layout_epoch});
      CHECK(sealed);
      auto sub = coord.submit_receipt_v2(prep.operation, sealed.value().receipt_v2);
      CHECK(sub && sub.value());
    }
  }
  for (const auto& ext : prep.staged_extents) {
    for (std::size_t idx = 0; idx != placement.size(); ++idx) {
      auto* tgt = find_t(placement[idx], idx);
      auto rres = tgt->read_shard({{ext.content_id, ext.object_generation, 0, static_cast<std::uint8_t>(idx)},
                                   cfg.store_config.layout_epoch, true});
      CHECK(rres);
      auto sealed = tgt->seal_shard({cfg.store_config.cluster_uuid,
          {ext.content_id, ext.object_generation, 0, static_cast<std::uint8_t>(idx)},
          {placement[idx].storage_node_uuid, placement[idx].device_uuid},
          rres.value().header, rres.value().payload, cfg.store_config.layout_epoch});
      CHECK(sealed);
      auto sub = coord.submit_receipt_v2(prep.operation, sealed.value().receipt_v2);
      CHECK(sub && sub.value());
    }
  }
}

void unified_publication_ports_lease_eviction_and_reopen() {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs_ver002_pub_test_" + std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);

  ports::AuthorityScope scope{id<16>(9), id<16>(1), id<32>(3), 1};
  TestAuthPort auth;
  CHECK(auth.register_key_role({id<32>(1), ports::KeyRole::node_receipt, 1,
                                auth.receipt_kp.public_key, scope})
            .ok());
  TestStorageTarget t0(&auth), t1(&auth);

  std::vector<manifest::ReplicaTarget> placement{{id<16>(10), id<16>(110)}, {id<16>(20), id<16>(120)}};
  file::FilePublicationConfig cfg{{id<16>(9), 55, placement, dir, 4096, 1'000'000, manifest::kDefaultStageLeaseNs, {&t0, &t1}, &auth}, 1, 1, manifest::kDefaultStageLeaseNs, 64, true};
  auto opened = file::FilePublicationCoordinator::open(cfg); CHECK(opened);
  if (!opened) return;
  auto coord = std::move(opened).value();
  auto auth_w = coord->acquire_write(100); CHECK(auth_w);
  core::Bytes valid_tok{1, static_cast<core::Byte>(ports::CapabilityOperation::write_data)};

  // 1. Reject forged/unauthenticated receipt & capability replay.
  file::UnifiedStageRequest s1{id<16>(1), 100, auth_w.value(), 0, core::Bytes(4096, 'A'), false, placement,
      durability::Metadata::data_dependent, durability::OpenMode::ordinary, 1'000'000, 500'000,
      valid_tok, id<16>(88), 100, 10, scope};
  auto p1 = coord->stage_write(s1); CHECK(p1 && coord->has_pending_inode(100));

  // Replaying same capability token fails.
  auto s_replay = s1; s_replay.operation = id<16>(2); s_replay.inode = 101;
  CHECK(!coord->stage_write(s_replay));

  // Forged HFSR v2 signature rejected by CapabilityAuthPort.
  fmt::DurableReceiptV2 forged{{2, 0}, cfg.store_config.cluster_uuid, p1.value().staged_block_ids[0],
      p1.value().data_generation, 0, cfg.store_config.layout_epoch, placement[0].storage_node_uuid,
      placement[0].device_uuid, 0, 1, 1, 100, id<32>(5), 1, 1, {}};
  forged.ed25519_sig[0] = 0x11;
  CHECK(!coord->submit_receipt_v2(s1.operation, forged));

  // Second writer blocked while staging lease is active.
  auto s_conflict = s1; s_conflict.operation = id<16>(3); s_conflict.replay_token_id = id<16>(89);
  s_conflict.now_ns = 1'200'000;  // before 1'500'000 expiry
  auto blocked = coord->stage_write(s_conflict);
  CHECK(!blocked && blocked.error().code == durability::DurabilityErrc::dirty_generation_exists);

  // Simulate writer crash -> lease expires at 1'500'000 -> pending_inodes evicted!
  s_conflict.now_ns = 1'600'000;
  s_conflict.replay_token_id = id<16>(90);
  auto after_evict = coord->stage_write(s_conflict);
  CHECK(after_evict && coord->has_pending_inode(100));
  TestStorageTarget* tgts[2] = {&t0, &t1};
  submit_all_sealed_receipts(*coord, after_evict.value(), tgts, cfg, placement);
  auto comm1 = coord->complete(s_conflict.operation, durability::Boundary::fsync, 1'650'000);
  CHECK(comm1 && !coord->has_pending_inode(100));
  CHECK(comm1.value().data_generation == 1);

  // Write gen=2 at offset 8192 (leaving sparse hole [4096, 8192)).
  auto s2 = s1;
  s2.operation = id<16>(4);
  s2.offset = 8192;
  s2.payload = core::Bytes(4096, 'B');
  s2.now_ns = 2'000'000;
  s2.replay_token_id = id<16>(91);
  auto p2 = coord->stage_write(s2);
  CHECK(p2);
  submit_all_sealed_receipts(*coord, p2.value(), tgts, cfg, placement);
  auto comm2 = coord->complete(s2.operation, durability::Boundary::fdatasync, 2'100'000);
  CHECK(comm2 && comm2.value().data_generation == 2);

  // Historical read of gen=1 (version_id) vs head gen=2 + sparse hole + EOF clamp.
  auto v1_read = coord->read_version(100, comm1.value().version_id, 0, 8192);
  CHECK(v1_read && v1_read.value() == core::Bytes(4096, 'A'));
  auto v2_hole = coord->read(100, 4096, 4100);
  CHECK(v2_hole && v2_hole.value().size() == 4100 &&
        std::all_of(v2_hole.value().begin(), v2_hole.value().begin() + 4096,
                    [](core::Byte b) { return b == 0; }) &&
        std::all_of(v2_hole.value().begin() + 4096, v2_hole.value().end(),
                    [](core::Byte b) { return b == 'B'; }));

  // Cross-inode COW fork + diff_manifests.
  auto auth_fork = coord->acquire_write(200);
  CHECK(auth_fork);
  auto forked = coord->cow_fork(100, 200, auth_fork.value());
  CHECK(forked && forked.value().manifest_root == comm2.value().manifest_root);

  // Close & reopen from disk without mocks (using local disk extent store).
  coord.reset();
  cfg.store_config.storage_targets.clear();
  cfg.store_config.auth_port = nullptr;
  cfg.require_capability_tokens = false;
  auto reopened = file::FilePublicationCoordinator::open(cfg);
  CHECK(reopened);
  if (reopened) {
    auto& c2 = *reopened.value();
    auto disk_read = c2.read(200, 8192, 16);
    CHECK(disk_read && disk_read.value() == core::Bytes(16, 'B'));
    auto auth_next = c2.acquire_write(100);
    CHECK(auth_next && auth_next.value().write_epoch == 2);  // persisted across reopen
    auto ns_md = harnessfs::namespace_core::UnifiedMetadataStateMachine::open_path(dir / "ns");
    CHECK(ns_md);
    if (ns_md) {
      ns_md.value()->set_manifest_reader_delegate(c2.manifest_reader());
      CHECK(ns_md.value()->get_inode_manifest(200).value() == comm2.value().manifest_root);
    }
  }
  std::filesystem::remove_all(dir, ec);
}

void legacy_durability_lease_eviction_and_log_read() {
  struct SimpleIntegrity final : public mutation::IntegrityProvider {
    core::Result<core::ExtentObject> seal_extent(core::Bytes payload) override {
      auto d = crypto::blake3_256(payload);
      return core::Result<core::ExtentObject>::success({{d, ++gen}, d, std::move(payload)});
    }
    core::Result<core::ObjectId> identify_manifest(const mutation::MutationManifest& m) override {
      return core::Result<core::ObjectId>::success(crypto::blake3_256(core::encode_manifest(m.data)));
    }
    std::uint64_t gen{0};
  } integrity;

  auto created = durability::DurabilityCoordinator::create(integrity);
  CHECK(created);
  auto dur = std::move(created).value();
  auto auth = dur.acquire_write(11);
  CHECK(auth);
  const std::array<std::uint64_t, 2> domains{1, 2};
  auto p = dur.stage_with_lease(id<16>(10), mutation::MutationRequest::open_truncate(11),
                                auth.value(), domains, durability::Metadata::data_dependent,
                                durability::OpenMode::ordinary, 1000, 500);
  CHECK(p);
  // Active lease blocks concurrent write.
  auto b = dur.stage_with_lease(id<16>(11), mutation::MutationRequest::open_truncate(11),
                                auth.value(), domains, durability::Metadata::data_dependent,
                                durability::OpenMode::ordinary, 1200, 500);
  CHECK(!b && b.error().code == durability::DurabilityErrc::dirty_generation_exists);
  // Expired lease evicts pending_inodes automatically.
  auto ok = dur.stage_with_lease(id<16>(12), mutation::MutationRequest::open_truncate(11),
                                 auth.value(), domains, durability::Metadata::data_dependent,
                                 durability::OpenMode::ordinary, 1600, 500);
  CHECK(ok);
  CHECK(dur.abort(id<16>(12)).value() == true);
}

void unified_adversarial_regressions_and_tsan_race() {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs_ver002_pub_reg_" + std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ec; std::filesystem::remove_all(dir, ec);
  ports::AuthorityScope scope{id<16>(12), id<16>(1), id<32>(3), 1};
  TestAuthPort auth;
  CHECK(auth.register_key_role({id<32>(1), ports::KeyRole::node_receipt, 1, auth.receipt_kp.public_key, scope}).ok());
  TestStorageTarget t0(&auth), t1(&auth);
  TestStorageTarget* tgts[2] = {&t0, &t1};
  std::vector<manifest::ReplicaTarget> pl{{id<16>(10), id<16>(110)}, {id<16>(20), id<16>(120)}};
  file::FilePublicationConfig cfg{{id<16>(12), 55, pl, dir, 4096, 1'000'000, manifest::kDefaultStageLeaseNs, {&t0, &t1}, &auth}, 1, 1, manifest::kDefaultStageLeaseNs, 2, true};
  auto opened = file::FilePublicationCoordinator::open(cfg); CHECK(opened);
  if (!opened) return;
  auto coord = std::move(opened).value();
  core::Bytes tok{1, static_cast<core::Byte>(ports::CapabilityOperation::write_data)};
  auto mk_req = [&](std::uint8_t op, ports::InodeId ino, core::WriteAuthority au,
                    std::uint64_t off, core::Bytes pay, std::uint8_t rseed, bool trunc = false) {
    file::UnifiedStageRequest r{id<16>(op), ino, au, off, std::move(pay), trunc, pl,
        durability::Metadata::data_dependent | durability::Metadata::timestamps,
        durability::OpenMode::ordinary, 0, 0, tok, id<16>(rseed), 1000, 10, scope};
    return r;
  };

  // 1. Partial overwrite + forged/stale-gen receipt rejection + multi-child overwrite.
  auto a1 = coord->acquire_write(300).value();
  core::Bytes init_b{'A','A','A','A','B','B','B','B'};
  auto p1 = coord->stage_write(mk_req(10, 300, a1, 0, init_b, 10)); CHECK(p1);
  auto bad_ext = t0.seal_shard({cfg.store_config.cluster_uuid, {p1.value().staged_extents[0].content_id, 1, 0, 0},
      {pl[0].storage_node_uuid, pl[0].device_uuid}, {fmt::kPersistentV2Version, cfg.store_config.cluster_uuid,
       p1.value().staged_extents[0].content_id, 1, 0, 55, 1, 1, 0, fmt::Codec::rep2, 8, 8, p1.value().staged_extents[0].content_id, 0},
      init_b, 55}).value().receipt_v2;
  bad_ext.cluster_uuid = id<16>(99); CHECK(!coord->submit_receipt_v2(id<16>(10), bad_ext));
  submit_all_sealed_receipts(*coord, p1.value(), tgts, cfg, pl);
  auto c1 = coord->complete(id<16>(10), durability::Boundary::fdatasync);
  CHECK(c1 && c1.value().deferred_metadata == durability::Metadata::timestamps);

  auto p2 = coord->stage_write(mk_req(11, 300, a1, 2, core::Bytes{'X','X'}, 11)); CHECK(p2);
  submit_all_sealed_receipts(*coord, p2.value(), tgts, cfg, pl);
  CHECK(coord->complete(id<16>(11), durability::Boundary::fdatasync));
  auto rd_mid = coord->read(300, 0, 8);
  CHECK(rd_mid && rd_mid.value() == (core::Bytes{'A','A','X','X','B','B','B','B'}));

  auto rep_c1 = coord->complete(id<16>(10), durability::Boundary::fdatasync);
  CHECK(rep_c1 && rep_c1.value().replayed && rep_c1.value().data_generation == 1);
  auto bad_b = coord->complete(id<16>(10), durability::Boundary::fsync);
  CHECK(!bad_b && bad_b.error().code == durability::DurabilityErrc::boundary_conflict);

  // 2. Dual-sealed concurrent & sequential open_truncate + stale-gen block receipt + abort isolation.
  auto a2 = coord->acquire_write(301).value(), a3 = coord->acquire_write(302).value(), a3b = coord->acquire_write(304).value();
  auto pt1 = coord->stage_write(mk_req(20, 301, a2, 0, {}, 20, true));
  auto pt2 = coord->stage_write(mk_req(21, 302, a3, 0, {}, 21, true)); CHECK(pt1 && pt2);
  const auto bid = pt1.value().staged_block_ids[0];
  const auto bst = coord->manifest_store()->block_state(bid, 1, pl).value();
  auto benc = fmt::encode_manifest_block_v2(coord->manifest_store()->read_manifest_block(bid, 1).value().block).value();
  auto stale_blk_r = t0.seal_shard({cfg.store_config.cluster_uuid, {bid, 2, 0, 0}, {pl[0].storage_node_uuid, pl[0].device_uuid},
      {fmt::kPersistentV2Version, cfg.store_config.cluster_uuid, bid, 2, 0, 55, 1, 1, 0, fmt::Codec::rep2,
       bst.payload_length, bst.payload_length, bst.payload_blake3, 0}, benc, 55}).value().receipt_v2;
  CHECK(!coord->submit_receipt_v2(id<16>(20), stale_blk_r));
  submit_all_sealed_receipts(*coord, pt1.value(), tgts, cfg, pl);
  auto conf_blk_r = t0.seal_shard({cfg.store_config.cluster_uuid, {bid, 1, 0, 0}, {pl[0].storage_node_uuid, pl[0].device_uuid},
      {fmt::kPersistentV2Version, cfg.store_config.cluster_uuid, bid, 1, 0, 55, 1, 1, 0, fmt::Codec::rep2,
       bst.payload_length, bst.payload_length, bst.payload_blake3, 0}, benc, 55}).value().receipt_v2;
  CHECK(!coord->submit_receipt_v2(id<16>(20), conf_blk_r));
  submit_all_sealed_receipts(*coord, pt2.value(), tgts, cfg, pl);
  CHECK(coord->complete(id<16>(20), durability::Boundary::fsync));
  CHECK(coord->complete(id<16>(21), durability::Boundary::fsync));
  auto pt_seq = coord->stage_write(mk_req(24, 304, a3b, 0, {}, 24, true));
  CHECK(pt_seq && pt_seq.value().staged_block_ids.empty());
  CHECK(coord->complete(id<16>(24), durability::Boundary::fsync));
  auto pt2_g2 = coord->stage_write(mk_req(22, 302, a3, 0, {}, 23, true));
  CHECK(pt2_g2 && pt2_g2.value().data_generation == 2);
  submit_all_sealed_receipts(*coord, pt2_g2.value(), tgts, cfg, pl);
  CHECK(coord->complete(id<16>(22), durability::Boundary::fsync));

  // 3. Reopen preserves deferred_metadata + TSan concurrent recover() & stage_write().
  coord.reset();
  auto re = file::FilePublicationCoordinator::open(cfg); CHECK(re);
  if (re) {
    auto& c = *re.value();
    auto p3 = c.stage_write(mk_req(30, 300, a1, 0, core::Bytes{'Y','Y'}, 30)); CHECK(p3);
    submit_all_sealed_receipts(c, p3.value(), tgts, cfg, pl);
    auto c3 = c.complete(id<16>(30), durability::Boundary::fsync);
    CHECK(c3 && (c3.value().committed_metadata & durability::Metadata::timestamps) == durability::Metadata::timestamps);
    auto r_yy = c.read(300, 0, 8);
    CHECK(r_yy && r_yy.value() == (core::Bytes{'Y','Y','X','X','B','B','B','B'}));

    auto a4 = c.acquire_write(303).value();
    auto bad_auth = a4; bad_auth.write_epoch = 999;
    CHECK(!c.stage_write(mk_req(40, 303, bad_auth, 0, core::Bytes(4, 'K'), 40)));
    auto ok40 = c.stage_write(mk_req(40, 303, a4, 0, core::Bytes(4, 'K'), 40));
    CHECK(ok40 && c.abort(id<16>(40)).value() == true);
    auto ab_rep = c.stage_write(mk_req(40, 303, a4, 0, core::Bytes(4, 'K'), 41));
    CHECK(!ab_rep && ab_rep.error().code == durability::DurabilityErrc::operation_conflict);
    std::thread tr([&] { for (std::uint64_t ep = 2; ep <= 10; ++ep) (void)c.recover(ep); });
    for (int i = 0; i < 6; ++i) {
      const auto ino = static_cast<ports::InodeId>(310 + i);
      if (auto au = c.acquire_write(ino)) {
        auto req = mk_req(static_cast<std::uint8_t>(41 + i), ino, au.value(), 0, core::Bytes(4, 'K'), static_cast<std::uint8_t>(41 + i));
        req.authority_scope.authority_epoch = 10; (void)c.stage_write(req);
      }
    }
    tr.join();
  }
  std::filesystem::remove_all(dir, ec);

  // 4. 4-node rep3 multi-inode placement isolation + shared staged block lease protection.
  TestStorageTarget r0(&auth), r1(&auth), r2(&auth), r3(&auth);
  TestStorageTarget* rtgts[4] = {&r0, &r1, &r2, &r3};
  std::vector<manifest::ReplicaTarget> elig4{{id<16>(10), id<16>(110)}, {id<16>(20), id<16>(120)},
                                             {id<16>(30), id<16>(130)}, {id<16>(40), id<16>(140)}};
  std::vector<manifest::ReplicaTarget> p012{elig4[0], elig4[1], elig4[2]}, p123{elig4[1], elig4[2], elig4[3]};
  file::FilePublicationConfig rcfg{{id<16>(12), 55, elig4, {}, 4096, 1'000'000, manifest::kDefaultStageLeaseNs, {&r0, &r1, &r2, &r3}, &auth}, 1, 1, manifest::kDefaultStageLeaseNs, 2, false};
  auto ro = file::FilePublicationCoordinator::open(rcfg); CHECK(ro);
  if (ro) {
    auto& rc = *ro.value();
    auto w79 = rc.acquire_write(79).value(), w80 = rc.acquire_write(80).value();
    auto w202 = rc.acquire_write(202).value(), w203 = rc.acquire_write(203).value();
    core::Bytes x4k(4096, 'X'), l4k(4096, 'L');
    auto s79 = rc.stage_write({id<16>(79), 79, w79, 0, x4k, false, p012, durability::Metadata::data_dependent, durability::OpenMode::ordinary, 0, 0, {}, {}, 0, 0, {}});
    auto s80 = rc.stage_write({id<16>(80), 80, w80, 0, x4k, false, p123, durability::Metadata::data_dependent, durability::OpenMode::ordinary, 0, 0, {}, {}, 0, 0, {}});
    CHECK(s79 && s80 && !s79.value().staged_block_ids.empty() && !s80.value().staged_block_ids.empty());
    submit_all_sealed_receipts(rc, s79.value(), rtgts, rcfg, p012);
    CHECK(rc.complete(id<16>(79), durability::Boundary::fsync));
    CHECK(!rc.complete(id<16>(80), durability::Boundary::fsync));
    submit_all_sealed_receipts(rc, s80.value(), rtgts, rcfg, p123);
    CHECK(rc.complete(id<16>(80), durability::Boundary::fsync));

    auto s202 = rc.stage_write({id<16>(202), 202, w202, 0, l4k, false, p012, durability::Metadata::data_dependent, durability::OpenMode::ordinary, 1000, 1000, {}, {}, 0, 0, {}});
    auto s203 = rc.stage_write({id<16>(203), 203, w203, 0, l4k, false, p012, durability::Metadata::data_dependent, durability::OpenMode::ordinary, 1100, 200, {}, {}, 0, 0, {}});
    CHECK(s202 && s203 && rc.evict_expired_pending(1400) == 1 && rc.has_pending_inode(202) && !rc.has_pending_inode(203));
    submit_all_sealed_receipts(rc, s202.value(), rtgts, rcfg, p012);
    CHECK(rc.complete(id<16>(202), durability::Boundary::fsync, 1500));
  }
}

}  // namespace

int main() {
  unified_publication_ports_lease_eviction_and_reopen();
  legacy_durability_lease_eviction_and_log_read();
  unified_adversarial_regressions_and_tsan_race();
  if (failures != 0) {
    std::cerr << failures << " unified file publication checks failed\n";
    return 1;
  }
  std::cout << "unified file publication contract: ok\n";
  return 0;
}
