#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/gc/proof/w6/hfgp_v21_coordinator.hpp>
#include <harnessfs/gc/proof/w6/repo_quota_ledger_v22.hpp>
#include <harnessfs/gc/proof/w6/root_inventory_v21.hpp>
#include <harnessfs/namespace/core/w6/hfdt_trie_v21.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>

#include <atomic>
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::gc::proof::w6;
namespace ns6 = harnessfs::namespace_core::w6;
namespace fw6 = harnessfs::format::w6;
namespace pp = harnessfs::platform::ports;

#define HFS_CHECK(cond)                                                                      \
  do {                                                                                       \
    if (!(cond)) {                                                                           \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";  \
      std::abort();                                                                          \
    }                                                                                        \
  } while (false)

pp::Uuid make_uuid(std::uint8_t tag) {
  pp::Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<std::uint8_t>(tag + i * 7U + 1U);
  return u;
}

pp::Digest256 make_digest(std::string_view label) {
  platform::crypto::Blake3Hasher h;
  h.update(std::string_view("VER010-TEST\0", 12));
  h.update(label);
  return h.finalize();
}

struct TestVoterSet {
  format::ResolvedVoterConfig cfg{};
  std::vector<W6VoterSignerKey> keys{};
};

TestVoterSet make_voters(std::uint64_t base_node_id, std::size_t count, std::uint8_t role_mask, std::uint8_t seed_salt) {
  TestVoterSet out{};
  platform::crypto::Blake3Hasher ch;
  ch.update(std::string_view("VER010-VOTER-CFG\0", 17));
  for (std::size_t i = 0; i != count; ++i) {
    std::array<format::Byte, 32> seed{};
    for (std::size_t b = 0; b != 32U; ++b) {
      seed[b] = static_cast<format::Byte>(seed_salt + i * 19U + b * 3U + 1U);
    }
    auto kp = platform::crypto::ed25519_from_seed(seed);
    HFS_CHECK(static_cast<bool>(kp));
    const std::uint64_t nid = base_node_id + static_cast<std::uint64_t>(i);
    out.cfg.voters.push_back({nid, 1ULL, kp.value().public_key, false});
    out.keys.push_back({nid, 1ULL, role_mask, seed, kp.value().public_key, false});
    ch.update_le64(nid);
    ch.update(kp.value().public_key);
  }
  out.cfg.config_digest = ch.finalize();
  return out;
}

class MockLogicalTarget final : public pp::StorageTargetPort {
 public:
  pp::Status stage_shard(const pp::StageShardRequest&) override { return pp::Status::success(); }
  pp::Result<pp::SealedShardInfo> seal_shard(const pp::StageShardRequest&) override {
    return pp::Result<pp::SealedShardInfo>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::ReadShardResult> read_shard(const pp::ReadShardRequest&) const override {
    return pp::Result<pp::ReadShardResult>::failure(pp::PortErrc::not_found);
  }
  pp::Status verify_receipt(const format::DurableReceiptV2&) const override { return pp::Status::success(); }
  pp::Status publish_locator(const pp::LocatorRecord&) override { return pp::Status::success(); }
  pp::Result<pp::LocatorRecord> lookup_locator(const pp::StorageObjectKey&) const override {
    return pp::Result<pp::LocatorRecord>::failure(pp::PortErrc::not_found);
  }
  pp::Status erase(const pp::EraseProofRequest& req) override {
    std::lock_guard lk(mu_);
    erased_logical_.insert({req.key.content_id, req.key.generation});
    return pp::Status::success();
  }
  pp::Status forget_segment(std::uint64_t) override { return pp::Status::success(); }

  bool was_erased(const ObjectGeneration& obj) const {
    std::lock_guard lk(mu_);
    return erased_logical_.contains(obj);
  }
  std::size_t erase_count() const {
    std::lock_guard lk(mu_);
    return erased_logical_.size();
  }

 private:
  mutable std::mutex mu_;
  std::set<ObjectGeneration, ObjectGenerationLess> erased_logical_{};
};

class MockPhysicalLayoutStore final : public pp::w6::ProductLayoutStorePort {
 public:
  pp::Status stage_shard(const pp::StageShardRequest&) override { return pp::Status::success(); }
  pp::Result<pp::SealedShardInfo> seal_shard(const pp::StageShardRequest&) override {
    return pp::Result<pp::SealedShardInfo>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::ReadShardResult> read_shard(const pp::ReadShardRequest&) const override {
    return pp::Result<pp::ReadShardResult>::failure(pp::PortErrc::not_found);
  }
  pp::Status verify_receipt(const format::DurableReceiptV2&) const override { return pp::Status::success(); }
  pp::Status publish_locator(const pp::LocatorRecord&) override { return pp::Status::success(); }
  pp::Result<pp::LocatorRecord> lookup_locator(const pp::StorageObjectKey&) const override {
    return pp::Result<pp::LocatorRecord>::failure(pp::PortErrc::not_found);
  }
  pp::Status erase(const pp::EraseProofRequest&) override { return pp::Status::success(); }
  pp::Status forget_segment(std::uint64_t) override { return pp::Status::success(); }

  pp::Status stage_product_shard(
      const pp::w6::ProductShardAddressV22&, const fw6::ProductRaidGeometryV22&,
      std::span<const pp::Byte>) override {
    return pp::Status::success();
  }
  pp::Result<fw6::ProductWriteReceiptV22> seal_product_shard(
      const pp::w6::ProductShardAddressV22&, const fw6::ProductRaidGeometryV22&,
      std::span<const pp::Byte>) override {
    return pp::Result<fw6::ProductWriteReceiptV22>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::Bytes> read_product_shard(const pp::w6::ProductShardAddressV22&) const override {
    return pp::Result<pp::Bytes>::failure(pp::PortErrc::not_found);
  }
  pp::Status persist_packed_container(const fw6::PackedContainerV22&) override { return pp::Status::success(); }
  pp::Result<fw6::PackedContainerV22> read_packed_container(const pp::Digest256&) const override {
    return pp::Result<fw6::PackedContainerV22>::failure(pp::PortErrc::not_found);
  }
  pp::Status publish_product_locator_root(
      const pp::w6::ProductLocatorCommitRootV22&, std::span<const fw6::ProductWriteReceiptV22>) override {
    return pp::Status::success();
  }
  pp::Result<pp::w6::ProductLocatorCommitRootV22> lookup_product_locator_root(
      const pp::Digest256&, std::uint64_t, std::uint64_t) const override {
    return pp::Result<pp::w6::ProductLocatorCommitRootV22>::failure(pp::PortErrc::not_found);
  }
  pp::Status erase_physical_layout(const pp::w6::PhysicalLayoutEraseRequestV22& req) override {
    if (req.gc_proof_v21.quorum_cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v21_physical_layout ||
        !req.gc_proof_v21.layout_retire_ext.has_value()) {
      return pp::Status::failure(pp::PortErrc::permission_denied, "requires purpose_tag=6");
    }
    std::lock_guard lk(mu_);
    erased_layouts_.insert({
        req.address.cell_uuid,
        req.gc_proof_v21.layout_retire_ext->layout_digest,
        req.gc_proof_v21.layout_retire_ext->layout_epoch,
        req.gc_proof_v21.layout_retire_ext->device_incarnation});
    return pp::Status::success();
  }

  bool was_layout_erased(const PhysicalLayoutKeyV22& k) const {
    std::lock_guard lk(mu_);
    return erased_layouts_.contains(k);
  }

 private:
  mutable std::mutex mu_;
  std::set<PhysicalLayoutKeyV22> erased_layouts_{};
};

class MockCrossCellAuthority final : public pp::w6::CertifiedAuthorityPort {
 public:
  std::uint64_t min_dir_epoch{1};
  std::uint64_t min_src_seq{1};
  std::uint64_t min_dst_seq{1};

  pp::Status verify_read_barrier(const pp::AuthorityScope&, std::uint64_t) const override {
    return pp::Status::success();
  }
  pp::Status verify_quorum_proof(const pp::QuorumProof&, std::uint64_t) const override {
    return pp::Status::success();
  }
  bool is_leader(const pp::AuthorityScope&) const noexcept override { return true; }
  pp::Result<pp::RaftProposeResult> propose(const pp::RaftProposeRequest&) override {
    return pp::Result<pp::RaftProposeResult>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::RaftProgressSnapshot> current_progress(const pp::AuthorityScope&) const override {
    return pp::Result<pp::RaftProgressSnapshot>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::RaftLogIndex last_applied_index(const pp::AuthorityScope&) const noexcept override { return 1; }
  pp::Result<pp::RaftLogIndex> submit_trust_command(const pp::AuthorityScope&, std::span<const pp::Byte>) override {
    return pp::Result<pp::RaftLogIndex>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::RaftLogIndex> submit_joint_config(const pp::AuthorityScope&, std::span<const pp::Byte>) override {
    return pp::Result<pp::RaftLogIndex>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<format::QuorumCertV21> certify_quorum_cert(const pp::AuthorityScope&, const format::QuorumCertV21&) override {
    return pp::Result<format::QuorumCertV21>::failure(pp::PortErrc::unsupported_feature);
  }

  pp::w6::AuthorityGroupKind authority_group_kind() const noexcept override {
    return pp::w6::AuthorityGroupKind::federation_directory;
  }
  std::uint16_t configured_voter_count(const pp::AuthorityScope&) const noexcept override { return 3U; }
  pp::Result<pp::w6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const pp::AuthorityScope&, const fw6::CertifiedRootTxnEntryV22&) override {
    return pp::Result<pp::w6::CertifiedRootTxnCommitResult>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<std::uint64_t> propose_feature_activation_cas(
      const pp::AuthorityScope&, const fw6::Wave6FeatureActivationCasV22&) override {
    return pp::Result<std::uint64_t>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<pp::RaftProposeResult> propose_cell_move_commit(
      const pp::AuthorityScope&, const fw6::ProductTransitionPlanV22&, const pp::w6::DestinationReadyCertV22&) override {
    return pp::Result<pp::RaftProposeResult>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Result<format::QuorumCertV21> certify_purpose_barrier(
      const pp::AuthorityScope&, format::QuorumPurposeTag, const pp::Digest256&) override {
    return pp::Result<format::QuorumCertV21>::failure(pp::PortErrc::unsupported_feature);
  }
  pp::Status verify_cross_cell_gc_barrier(
      const pp::w6::CrossCellGcVectorWatermark& wm, std::uint64_t) const override {
    if (wm.directory_epoch < min_dir_epoch || wm.source_watermark_seq < min_src_seq ||
        wm.target_watermark_seq < min_dst_seq || wm.source_cell_uuid == wm.target_cell_uuid) {
      return pp::Status::failure(pp::PortErrc::stale_epoch, "cross-cell watermark below certified floor");
    }
    return pp::Status::success();
  }
};

struct TestEnv {
  std::filesystem::path dir{};
  pp::Uuid cluster_uuid{};
  pp::CellUuid cell_uuid{};
  pp::AuthorityScope scope{};
  std::shared_ptr<ns6::Wave6MetadataStateMachine> sm{};
  std::shared_ptr<W6RootInventoryScanner> scanner{};
  MockLogicalTarget logical_target{};
  MockPhysicalLayoutStore physical_store{};
  MockCrossCellAuthority cross_cell_auth{};
  std::unique_ptr<W6GcCoordinatorV21> gc{};

  explicit TestEnv(const std::string& name, std::uint64_t initial_mask = fw6::kFullV22Mask)
      : dir(std::filesystem::temp_directory_path() / ("hfs_ver010_" + name + "_" + std::to_string(::getpid()))),
        cluster_uuid(make_uuid(0x11)),
        cell_uuid(make_uuid(0x22)) {
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    scope.cluster_uuid = cluster_uuid;
    scope.authority_scope_id = make_digest("auth-scope-" + name);
    scope.authority_epoch = 1;
    scope.cell_uuid = cell_uuid;

    ns6::W6StateMachineConfig cfg{};
    cfg.cluster_uuid = cluster_uuid;
    cfg.owner_cell_uuid = cell_uuid;
    cfg.authority_scope = scope;
    cfg.supported_feature_mask = fw6::kFullV22Mask;
    cfg.initial_committed_feature_mask = initial_mask;
    cfg.initial_pending_v20_erases_drained = true;

    auto sm_res = ns6::Wave6MetadataStateMachine::open_path(dir / "kv", cfg);
    HFS_CHECK(static_cast<bool>(sm_res));
    sm = sm_res.value();
    scanner = std::make_shared<W6RootInventoryScanner>(sm);

    W6GcCoordinatorConfig gcfg{};
    gcfg.w6_sm = sm;
    gcfg.scanner = scanner;
    gcfg.logical_storage_target = &logical_target;
    gcfg.physical_layout_store = &physical_store;
    gcfg.cross_cell_authority = &cross_cell_auth;
    gcfg.initial_cluster_epoch = 1;
    gcfg.initial_grace_epoch = 1;
    gc = std::make_unique<W6GcCoordinatorV21>(std::move(gcfg));
    gc->attach_to_state_machine();
  }

  ~TestEnv() {
    gc.reset();
    scanner.reset();
    sm.reset();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

fw6::ProductStripeLayoutV22 make_test_layout(
    const pp::Uuid& cluster_uuid, const pp::Digest256& scope_id, const pp::CellUuid& cell_uuid,
    const ObjectGeneration& obj, std::uint64_t layout_epoch,
    fw6::HfpxContainerKind kind = fw6::HfpxContainerKind::single_object,
    const pp::Digest256& packed_root = {}) {
  fw6::ProductStripeLayoutV22 l{};
  l.required_features = fw6::kProductOnlyMask;
  l.cluster_uuid = cluster_uuid;
  l.authority_scope_id = scope_id;
  l.cell_uuid = cell_uuid;
  l.container_kind = kind;
  l.object_or_container_id = obj.content_id;
  l.object_generation = obj.generation;
  l.stripe_index = 0;
  l.logical_offset = 0;
  l.logical_bytes = 4096;
  l.authority_epoch = 1;
  l.allocation_gen = layout_epoch;
  l.layout_epoch = layout_epoch;
  l.placement_epoch = 1;
  l.geometry_id = make_digest("geom-4x4");
  l.logical_content_digest = make_digest("logical-content");
  l.packed_index_root = packed_root;
  l.shard_merkle_root = make_digest("shard-merkle-" + std::to_string(layout_epoch));
  l.placement_root = make_digest("placement-" + std::to_string(layout_epoch));
  l.membership_root = make_digest("membership-" + std::to_string(layout_epoch));
  return l;
}

void test_hfgp_v21_wire_and_zero_trust_qc() {
  TestEnv env("wire_qc", fw6::kFullV22Mask);
  auto old_voters = make_voters(1, 3, format::kQuorumRoleOld, 0x10);
  auto new_voters = make_voters(2, 3, format::kQuorumRoleNew, 0x50);
  new_voters.cfg.voters[0] = old_voters.cfg.voters[1];
  new_voters.cfg.voters[1] = old_voters.cfg.voters[2];
  new_voters.keys[0] = old_voters.keys[1];
  new_voters.keys[0].role_mask = format::kQuorumRoleOld | format::kQuorumRoleNew;
  new_voters.keys[1] = old_voters.keys[2];
  new_voters.keys[1].role_mask = format::kQuorumRoleOld | format::kQuorumRoleNew;
  {
    platform::crypto::Blake3Hasher ch;
    ch.update(std::string_view("VER010-NEW-CFG\0", 15));
    for (const auto& v : new_voters.cfg.voters) {
      ch.update_le64(v.node_id);
      ch.update(v.public_key);
    }
    new_voters.cfg.config_digest = ch.finalize();
  }

  W6HfgpV21EraseVerifier verifier(fw6::kFullV22Mask, fw6::kFullV22Mask, 0);
  auto inv = env.gc->commit_freeze_barrier(env.scope, 10, 11, 1);
  HFS_CHECK(static_cast<bool>(inv));

  const ObjectGeneration dead_obj{make_digest("dead-logical-1"), 1};
  auto tomb = env.gc->commit_logical_tombstone(env.scope, inv.value(), dead_obj, 10, 2, 12, 1);
  HFS_CHECK(static_cast<bool>(tomb));

  W6QuorumSigningContext sctx{};
  sctx.cert_kind = format::QuorumCertKind::cft_single;
  sctx.raft_term = 1;
  sctx.config_epoch = 1;
  sctx.old_cfg = old_voters.cfg;
  sctx.signers = {old_voters.keys[0], old_voters.keys[1]};
  auto early = env.gc->certify_and_erase_logical_v21(inv.value(), tomb.value(), sctx, verifier, 13);
  HFS_CHECK(!early && early.error().code == W6GcErrc::grace_not_expired);

  env.gc->set_grace_epoch(2);
  auto wire = env.gc->certify_and_erase_logical_v21(inv.value(), tomb.value(), sctx, verifier, 13);
  HFS_CHECK(static_cast<bool>(wire));
  HFS_CHECK(env.logical_target.was_erased(dead_obj));
  HFS_CHECK(wire.value().size() == 12U + 320U + 200U + 2U * 81U + 4U);

  // Tamper old_quorum_min -> zero-trust verifier rejects!
  {
    auto bad = wire.value();
    bad[12 + 320 + 2] = 1U;
    const std::uint32_t crc = platform::crypto::crc32c(std::span<const format::Byte>(bad.data(), bad.size() - 4U));
    bad[bad.size() - 4U] = static_cast<format::Byte>(crc & 0xFFU);
    bad[bad.size() - 3U] = static_cast<format::Byte>((crc >> 8U) & 0xFFU);
    bad[bad.size() - 2U] = static_cast<format::Byte>((crc >> 16U) & 0xFFU);
    bad[bad.size() - 1U] = static_cast<format::Byte>((crc >> 24U) & 0xFFU);
    auto vr = verifier.verify_logical_erase_wire(bad, 0, env.cluster_uuid, env.scope.authority_scope_id, dead_obj, old_voters.cfg);
    HFS_CHECK(!vr);
  }

  // Tamper config_role_mask -> zero-trust verifier rejects!
  {
    auto bad = wire.value();
    bad[12 + 320 + 200 + 16] = format::kQuorumRoleNew;
    const std::uint32_t crc = platform::crypto::crc32c(std::span<const format::Byte>(bad.data(), bad.size() - 4U));
    bad[bad.size() - 4U] = static_cast<format::Byte>(crc & 0xFFU);
    bad[bad.size() - 3U] = static_cast<format::Byte>((crc >> 8U) & 0xFFU);
    bad[bad.size() - 2U] = static_cast<format::Byte>((crc >> 16U) & 0xFFU);
    bad[bad.size() - 1U] = static_cast<format::Byte>((crc >> 24U) & 0xFFU);
    auto vr = verifier.verify_logical_erase_wire(bad, 0, env.cluster_uuid, env.scope.authority_scope_id, dead_obj, old_voters.cfg);
    HFS_CHECK(!vr);
  }

  // Revoked voter -> zero-trust verifier rejects!
  {
    auto revoked_cfg = old_voters.cfg;
    revoked_cfg.voters[0].revoked = true;
    auto vr = verifier.verify_logical_erase_wire(wire.value(), 0, env.cluster_uuid, env.scope.authority_scope_id, dead_obj, revoked_cfg);
    HFS_CHECK(!vr);
  }

  // Joint consensus C_old,new!
  const ObjectGeneration dead_obj2{make_digest("dead-logical-joint"), 1};
  auto tomb2 = env.gc->commit_logical_tombstone(env.scope, inv.value(), dead_obj2, 10, 2, 14, 1);
  HFS_CHECK(static_cast<bool>(tomb2));
  {
    W6QuorumSigningContext jctx{};
    jctx.cert_kind = format::QuorumCertKind::cft_joint_old_new;
    jctx.raft_term = 2;
    jctx.config_epoch = 2;
    jctx.old_cfg = old_voters.cfg;
    jctx.new_cfg = new_voters.cfg;
    jctx.signers = {old_voters.keys[0], new_voters.keys[0]};
    auto fail_joint = env.gc->certify_and_erase_logical_v21(inv.value(), tomb2.value(), jctx, verifier, 15);
    HFS_CHECK(!fail_joint);

    jctx.signers.push_back(new_voters.keys[1]);
    auto ok_joint = env.gc->certify_and_erase_logical_v21(inv.value(), tomb2.value(), jctx, verifier, 15);
    HFS_CHECK(static_cast<bool>(ok_joint));
    HFS_CHECK(env.logical_target.was_erased(dead_obj2));
  }
  std::cout << "[PASS] test_hfgp_v21_wire_and_zero_trust_qc\n";
}

void test_feature_neutral_opcodes_all_masks() {
  {
    TestEnv env("mask_community", fw6::kCommunityMask);
    auto f = env.gc->commit_freeze_barrier(env.scope, 5, 6, 1);
    HFS_CHECK(!f && f.error().code == W6GcErrc::unsupported_feature);
  }
  const std::vector<std::uint64_t> active_masks = {
      fw6::kForgeDagMask,
      fw6::kForgeCollabMask,
      fw6::kProductOnlyMask,
      fw6::kProductSwitchMask,
      fw6::kProductFederationMask,
      fw6::kProductSwitchFederationMask,
      fw6::kFullV22Mask,
  };
  for (std::size_t idx = 0; idx != active_masks.size(); ++idx) {
    TestEnv env("mask_" + std::to_string(idx), active_masks[idx]);
    auto inv = env.gc->commit_freeze_barrier(env.scope, 10, 11, 1);
    HFS_CHECK(static_cast<bool>(inv));
    const ObjectGeneration dead{make_digest("dead-m-" + std::to_string(idx)), 1};
    auto t = env.gc->commit_logical_tombstone(env.scope, inv.value(), dead, 10, 1, 12, 1);
    HFS_CHECK(static_cast<bool>(t));
  }
  {
    W6HfgpV21EraseVerifier bad_v(fw6::kFullV22Mask, fw6::kFullV22Mask | fw6::kRetiredFeatureMask, 0);
    auto r = bad_v.verify_logical_erase_wire({}, 0, make_uuid(1), make_digest("s"), {make_digest("o"), 1}, {});
    HFS_CHECK(!r && r.error().code == W6GcErrc::retired_feature_bits);
  }
  std::cout << "[PASS] test_feature_neutral_opcodes_all_masks\n";
}

void test_v20_drain_and_post_activation_rejection() {
  TestEnv env("v20_drain", fw6::kCommunityMask);
  W6ActivationDrainController drain(env.sm);
  auto voters = make_voters(10, 3, format::kQuorumRoleOld, 0x33);

  const gc::proof::IntentId id1 = make_digest("v20-intent-1");
  const gc::proof::IntentId id2 = make_digest("v20-intent-2");
  const gc::proof::IntentId id3 = make_digest("v20-intent-3");
  const ObjectGeneration obj3{make_digest("v20-recert-target"), 1};
  HFS_CHECK(static_cast<bool>(drain.enqueue_v20_delete_intent(id1, {make_digest("o1"), 1}, 1)));
  HFS_CHECK(static_cast<bool>(drain.enqueue_v20_delete_intent(id2, {make_digest("o2"), 1}, 1)));
  HFS_CHECK(static_cast<bool>(drain.enqueue_v20_delete_intent(id3, obj3, 1)));
  HFS_CHECK(drain.pending_v20_intent_count() == 3U);

  auto bad_ret = drain.begin_activation_drain(env.scope, fw6::kRetiredFeatureMask, 2);
  HFS_CHECK(!bad_ret && bad_ret.error.code == W6GcErrc::retired_feature_bits);

  HFS_CHECK(static_cast<bool>(drain.begin_activation_drain(env.scope, fw6::kWave6GcMandateMask, 3)));
  HFS_CHECK(drain.activation_state() == fw6::Wave6ActivationState::draining_pending_v20_erases);
  auto blocked_new = drain.enqueue_v20_delete_intent(make_digest("v20-late"), {make_digest("late"), 1}, 1);
  HFS_CHECK(!blocked_new && blocked_new.error.code == W6GcErrc::activation_draining);

  auto premature = drain.commit_wave6_activation_cas(env.scope, fw6::kWave6GcMandateMask, 4);
  HFS_CHECK(!premature && premature.error().code == W6GcErrc::activation_draining);
  HFS_CHECK(env.sm->w6_super_state().committed_feature_mask == fw6::kCommunityMask);

  HFS_CHECK(static_cast<bool>(drain.complete_v20_intent(id1)));
  HFS_CHECK(static_cast<bool>(drain.cancel_v20_intent(id2)));
  HFS_CHECK(drain.pending_v20_intent_count() == 1U);
  auto still_one = drain.commit_wave6_activation_cas(env.scope, fw6::kWave6GcMandateMask, 5);
  HFS_CHECK(!still_one && still_one.error().code == W6GcErrc::activation_draining);

  HFS_CHECK(static_cast<bool>(drain.mark_recertified_to_v21(id3)));
  HFS_CHECK(drain.pending_v20_intent_count() == 0U);
  HFS_CHECK(drain.recertify_queue().size() == 1U && drain.recertify_queue()[0] == obj3);

  auto committed = drain.commit_wave6_activation_cas(env.scope, fw6::kWave6GcMandateMask, 6);
  HFS_CHECK(static_cast<bool>(committed));
  HFS_CHECK(committed.value() == fw6::kFullV22Mask);
  const std::uint64_t act_epoch = drain.activation_epoch();
  HFS_CHECK(act_epoch >= 2ULL);

  W6HfgpV21EraseVerifier verifier(fw6::kFullV22Mask, committed.value(), act_epoch);
  format::GcProofV2 v20_proof{};
  v20_proof.cluster_epoch = 1;
  v20_proof.frozen_seq = 5;
  v20_proof.target_content_id = obj3.content_id;
  v20_proof.target_generation = obj3.generation;
  v20_proof.grace_epoch = 1;
  for (auto& f : v20_proof.ref_fences) f = {5, 0};
  v20_proof.blake3_proof = format::compute_gc_proof_v2_digest(v20_proof);
  v20_proof.quorum_cert.cert_kind = format::QuorumCertKind::cft_single;
  v20_proof.quorum_cert.purpose_tag = format::QuorumPurposeTag::gc_erase_v20;
  v20_proof.quorum_cert.old_quorum_min = 2;
  v20_proof.quorum_cert.cluster_uuid = env.cluster_uuid;
  v20_proof.quorum_cert.raft_term = 1;
  v20_proof.quorum_cert.committed_index = 6;
  v20_proof.quorum_cert.config_epoch = 1;
  v20_proof.quorum_cert.old_config_digest = voters.cfg.config_digest;
  v20_proof.quorum_cert.target_digest = format::compute_gc_proof_v2_target_digest(
      env.cluster_uuid, voters.cfg.config_digest, 6, v20_proof.blake3_proof);
  for (int i = 0; i < 2; ++i) {
    auto se = format::sign_quorum_cert_entry(
        v20_proof.quorum_cert, voters.keys[i].node_id, voters.keys[i].key_epoch,
        voters.keys[i].role_mask, voters.keys[i].ed25519_seed);
    HFS_CHECK(static_cast<bool>(se));
    v20_proof.quorum_cert.signers.push_back(se.value());
  }
  auto v20_wire = format::encode_gc_proof_v2(v20_proof);
  HFS_CHECK(static_cast<bool>(v20_wire));

  auto rej_v20 = verifier.verify_logical_erase_wire(
      v20_wire.value(), act_epoch, env.cluster_uuid, env.scope.authority_scope_id, obj3, voters.cfg);
  HFS_CHECK(!rej_v20 && rej_v20.error().code == W6GcErrc::v20_proof_rejected_post_activation);

  format::Bytes v1_wire{'H', 'F', 'S', 'G', 'C', 'P', 0, 1};
  auto rej_v1 = verifier.verify_logical_erase_wire(
      v1_wire, act_epoch, env.cluster_uuid, env.scope.authority_scope_id, obj3, voters.cfg);
  HFS_CHECK(!rej_v1 && rej_v1.error().code == W6GcErrc::v20_proof_rejected_post_activation);

  auto inv = env.gc->commit_freeze_barrier(env.scope, 20, 21, 1);
  HFS_CHECK(static_cast<bool>(inv));
  auto tomb = env.gc->commit_logical_tombstone(env.scope, inv.value(), obj3, 20, 1, 22, 1);
  HFS_CHECK(static_cast<bool>(tomb));
  W6QuorumSigningContext sctx{};
  sctx.old_cfg = voters.cfg;
  sctx.signers = {voters.keys[0], voters.keys[1]};
  auto v21_wire = env.gc->certify_and_erase_logical_v21(inv.value(), tomb.value(), sctx, verifier, 23);
  HFS_CHECK(static_cast<bool>(v21_wire));

  auto stale_ep = verifier.verify_logical_erase_wire(
      v21_wire.value(), act_epoch - 1ULL, env.cluster_uuid, env.scope.authority_scope_id, obj3, voters.cfg);
  HFS_CHECK(!stale_ep && stale_ep.error().code == W6GcErrc::stale_activation_epoch);
  std::cout << "[PASS] test_v20_drain_and_post_activation_rejection\n";
}

void test_six_slot_registry_and_dirty_root_restart() {
  TestEnv env("six_slots", fw6::kFullV22Mask);
  const pp::Uuid repo_id = make_uuid(0x44);

  ns6::W6RepositoryRecordV22 repo{};
  repo.repository_id = repo_id;
  repo.authority_scope = env.scope.authority_scope_id;
  repo.owner_cell_uuid = env.cell_uuid;
  repo.policy_root = make_digest("policy-1");
  repo.security_root = make_digest("sec-1");
  repo.quota_limit_bytes = 1024ULL * 1024ULL * 1024ULL;
  repo.created_seq = 1;
  HFS_CHECK(static_cast<bool>(env.sm->create_repository(env.scope, repo, 1)));

  const ObjectGeneration leaf_d3{make_digest("leaf-d3-extent"), 1};
  const pp::Digest256 hfmb_d3 = make_digest("hfmb-d3");
  const pp::Digest256 blob_d3 = make_digest("blob-d3");
  HFS_CHECK(static_cast<bool>(env.sm->stage_blob_binding({blob_d3, 4096, hfmb_d3, 1})));
  env.scanner->register_dag_edges(hfmb_d3, {{}, {leaf_d3}, {}});

  std::vector<ns6::HfdtDirEntryInputV21> entries_d3{{"main.cc", fw6::HfdtEntryKind::file, 0, blob_d3, {}, 0}};
  auto tree_d3 = ns6::build_canonical_hfdt_directory(entries_d3);
  HFS_CHECK(static_cast<bool>(tree_d3));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(tree_d3.value().nodes)));

  fw6::CommitRecordV21 cm_d3{};
  cm_d3.required_features = fw6::kForgeDagMask;
  cm_d3.repository_id = repo_id;
  cm_d3.tree_root = tree_d3.value().root_tree_id;
  cm_d3.author_record = make_digest("author-d3");
  cm_d3.committer_record = make_digest("committer-d3");
  cm_d3.message_object = make_digest("msg-d3");
  auto cid_d3 = env.sm->stage_hfcm_commit(cm_d3);
  HFS_CHECK(static_cast<bool>(cid_d3));

  const ObjectGeneration obj_d0{make_digest("d0-hfvh-extent"), 1};
  const ObjectGeneration obj_d1{make_digest("d1-backup-pin-extent"), 1};
  const ObjectGeneration obj_d2{make_digest("d2-workspace-extent"), 1};
  const ObjectGeneration obj_d4_mr{make_digest("d4-mr-extent"), 1};
  const ObjectGeneration obj_d4_ci{make_digest("d4-ci-artifact-extent"), 1};
  const ObjectGeneration obj_d4_outbox{make_digest("d4-outbox-extent"), 1};
  const ObjectGeneration obj_d5_ret{make_digest("d5-retention-extent"), 1};

  env.scanner->register_dag_edges(make_digest("r-d0"), {{}, {obj_d0}, {}});
  env.scanner->register_dag_edges(make_digest("r-d1"), {{}, {obj_d1}, {}});
  env.scanner->register_dag_edges(make_digest("r-d2"), {{}, {obj_d2}, {}});
  env.scanner->register_dag_edges(make_digest("r-d4-mr"), {{}, {obj_d4_mr}, {}});
  env.scanner->register_dag_edges(make_digest("r-d4-ci"), {{}, {obj_d4_ci}, {}});
  env.scanner->register_dag_edges(make_digest("r-d4-ob"), {{}, {obj_d4_outbox}, {}});
  env.scanner->register_dag_edges(make_digest("r-d5-ret"), {{}, {obj_d5_ret}, {}});

  env.scanner->register_external_root(W6GcRootKind::cold_hfvh_chain, make_digest("r-d0"));
  env.scanner->register_external_root(W6GcRootKind::backup_export_pin, make_digest("r-d1"));
  env.scanner->register_external_root(W6GcRootKind::workspace_root, make_digest("r-d2"));
  env.scanner->register_external_root(W6GcRootKind::repo_ref, cid_d3.value());
  env.scanner->register_external_root(W6GcRootKind::open_mr, make_digest("r-d4-mr"));
  env.scanner->register_external_root(W6GcRootKind::ci_artifact_root, make_digest("r-d4-ci"));
  env.scanner->register_external_root(W6GcRootKind::outbox_payload, make_digest("r-d4-ob"));
  env.scanner->register_external_root(W6GcRootKind::retention_and_migration_root, make_digest("r-d5-ret"));

  auto inv = env.gc->commit_freeze_barrier(env.scope, 50, 51, 1);
  HFS_CHECK(static_cast<bool>(inv));

  for (const auto& live : {obj_d0, obj_d1, obj_d2, leaf_d3, obj_d4_mr, obj_d4_ci, obj_d4_outbox, obj_d5_ret}) {
    auto rej = env.gc->commit_logical_tombstone(env.scope, inv.value(), live, 50, 1, 52, 1);
    HFS_CHECK(!rej && rej.error().code == W6GcErrc::object_reachable);
  }

  const ObjectGeneration dirty_leaf{make_digest("dirty-leaf-extent"), 1};
  const pp::Digest256 dirty_hfmb = make_digest("dirty-hfmb");
  const pp::Digest256 dirty_blob = make_digest("dirty-blob");
  HFS_CHECK(static_cast<bool>(env.sm->stage_blob_binding({dirty_blob, 8192, dirty_hfmb, 1})));
  env.scanner->register_dag_edges(dirty_hfmb, {{}, {dirty_leaf}, {}});
  std::vector<ns6::HfdtDirEntryInputV21> dirty_entries{{"late.cc", fw6::HfdtEntryKind::file, 0, dirty_blob, {}, 0}};
  auto dirty_tree = ns6::build_canonical_hfdt_directory(dirty_entries);
  HFS_CHECK(static_cast<bool>(dirty_tree));
  HFS_CHECK(static_cast<bool>(env.sm->stage_hfdt_nodes(dirty_tree.value().nodes)));
  fw6::CommitRecordV21 dirty_cm = cm_d3;
  dirty_cm.tree_root = dirty_tree.value().root_tree_id;
  dirty_cm.message_object = make_digest("dirty-msg");
  auto dirty_cid = env.sm->stage_hfcm_commit(dirty_cm);
  HFS_CHECK(static_cast<bool>(dirty_cid));

  HFS_CHECK(static_cast<bool>(env.scanner->record_dirty_root(W6GcRootKind::merge_train_slot, dirty_cid.value(), 55)));

  auto snap = env.sm->create_snapshot_image();
  HFS_CHECK(static_cast<bool>(snap));

  TestEnv restarted("six_slots_restarted", fw6::kFullV22Mask);
  HFS_CHECK(static_cast<bool>(restarted.sm->restore_snapshot_image(snap.value())));
  restarted.scanner->register_dag_edges(dirty_hfmb, {{}, {dirty_leaf}, {}});

  const ObjectGeneration unref_obj{make_digest("true-garbage"), 1};
  W6FrozenInventoryV21 inv_copy = inv.value();
  inv_copy.authority_scope_id = restarted.sm->w6_super_state().authority_scope_id;
  auto stale = restarted.gc->commit_logical_tombstone(env.scope, inv_copy, unref_obj, 52, 1, 60, 1);
  HFS_CHECK(!stale && stale.error().code == W6GcErrc::stale_dirty_root_barrier);

  auto saved = restarted.gc->commit_logical_tombstone(env.scope, inv_copy, dirty_leaf, 55, 1, 61, 1);
  HFS_CHECK(!saved && saved.error().code == W6GcErrc::object_reachable);
  HFS_CHECK(inv_copy.dirty_roots_reconciled[static_cast<std::size_t>(W6GcRootSlot::d4_collab_and_ci_roots)] >= 1U);

  auto ok_gc = restarted.gc->commit_logical_tombstone(env.scope, inv_copy, unref_obj, 55, 1, 62, 1);
  HFS_CHECK(static_cast<bool>(ok_gc));
  std::cout << "[PASS] test_six_slot_registry_and_dirty_root_restart\n";
}

void test_anti_resurrection_invariant() {
  TestEnv env("anti_resurrect", fw6::kFullV22Mask);
  const pp::Uuid repo_id = make_uuid(0x55);
  ns6::W6RepositoryRecordV22 repo{};
  repo.repository_id = repo_id;
  repo.authority_scope = env.scope.authority_scope_id;
  repo.owner_cell_uuid = env.cell_uuid;
  repo.policy_root = make_digest("pol-ar");
  repo.security_root = make_digest("sec-ar");
  repo.quota_limit_bytes = 1024ULL * 1024ULL;
  repo.created_seq = 1;
  HFS_CHECK(static_cast<bool>(env.sm->create_repository(env.scope, repo, 1)));

  auto inv = env.gc->commit_freeze_barrier(env.scope, 10, 11, 1);
  HFS_CHECK(static_cast<bool>(inv));

  const pp::Digest256 tomb_blob = make_digest("live-blob-cid");
  const pp::Digest256 tomb_mf = make_digest("tombstoned-hfmb-manifest");
  const ObjectGeneration tomb_gen1{tomb_mf, 1};
  auto t = env.gc->commit_logical_tombstone(env.scope, inv.value(), tomb_gen1, 10, 1, 12, 1);
  HFS_CHECK(static_cast<bool>(t));
  HFS_CHECK(env.gc->is_logically_tombstoned(tomb_gen1));

  const auto build_txn = [&](std::uint64_t obj_gen, std::uint64_t req_seq) {
    fw6::CertifiedRootTxnEntryV22 entry{};
    entry.header.repository_id = repo_id;
    entry.header.authority_scope = env.scope.authority_scope_id;
    entry.header.authority_epoch = env.scope.authority_epoch;
    entry.header.client_uuid = make_uuid(0x99);
    entry.header.request_sequence = req_seq;
    entry.header.expected_policy_root = repo.policy_root;
    entry.header.expected_security_root = repo.security_root;
    entry.header.staged_closure_root = make_digest("closure-" + std::to_string(req_seq));
    entry.header.durability_proof_root = make_digest("dur-" + std::to_string(req_seq));
    entry.header.update_count = 1;

    std::vector<ns6::HfdtDirEntryInputV21> ents{{"f.bin", fw6::HfdtEntryKind::file, 0, tomb_blob, {}, 0}};
    auto tr = ns6::build_canonical_hfdt_directory(ents);
    HFS_CHECK(static_cast<bool>(tr));
    fw6::CommitRecordV21 cm{};
    cm.required_features = fw6::kForgeDagMask;
    cm.repository_id = repo_id;
    cm.tree_root = tr.value().root_tree_id;
    cm.author_record = make_digest("a");
    cm.committer_record = make_digest("c");
    cm.message_object = make_digest("m-" + std::to_string(req_seq));
    auto cid = fw6::compute_hfcm_commit_id_v21(cm);
    HFS_CHECK(static_cast<bool>(cid));
    auto cm_bytes = fw6::encode_hfcm_v21(cm, fw6::kFullV22Mask, fw6::kFullV22Mask);
    HFS_CHECK(static_cast<bool>(cm_bytes));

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
    {
      const auto bk = ns6::w6_blob_binding_key(tomb_blob);
      const auto bv = ns6::encode_w6_blob_binding({tomb_blob, 4096, tomb_mf, obj_gen});
      kvs.push_back({static_cast<std::uint8_t>(namespace_core::CfId::cf_version_refs),
                     format::Bytes(reinterpret_cast<const format::Byte*>(bk.data()),
                                   reinterpret_cast<const format::Byte*>(bk.data()) + bk.size()),
                     fw6::ApplyKvOp::put,
                     format::Bytes(reinterpret_cast<const format::Byte*>(bv.data()),
                                   reinterpret_cast<const format::Byte*>(bv.data()) + bv.size())});
    }
    auto canon = ns6::Wave6MetadataStateMachine::canonicalize_apply_kv_deltas(std::move(kvs));
    HFS_CHECK(static_cast<bool>(canon));

    fw6::RefUpdateV2 ru{};
    const std::string rname = "refs/heads/main";
    ru.ref_name.assign(reinterpret_cast<const format::Byte*>(rname.data()),
                       reinterpret_cast<const format::Byte*>(rname.data()) + rname.size());
    ru.op = fw6::RefUpdateOp::create;
    ru.expected_ref_gen = 0;
    ru.new_commit = cid.value();
    ru.expected_policy_root = repo.policy_root;

    entry.bundle.bundle_version = 2;
    entry.bundle.principal_id = make_digest("principal-1");
    entry.bundle.session_incarnation = 1;
    entry.bundle.updates = {ru};
    entry.bundle.kv_deltas = std::move(canon.value());
    auto ur = fw6::compute_ref_updates_root_v21(entry.bundle.updates);
    HFS_CHECK(static_cast<bool>(ur));
    entry.header.updates_root = ur.value();
    return entry;
  };

  auto resurrect_attempt = env.sm->apply_certified_root_txn(env.scope, 13, 1, build_txn(1, 1));
  HFS_CHECK(!resurrect_attempt);

  auto fresh_gen = env.sm->apply_certified_root_txn(env.scope, 14, 1, build_txn(2, 2));
  HFS_CHECK(static_cast<bool>(fresh_gen));
  std::cout << "[PASS] test_anti_resurrection_invariant\n";
}

void test_physical_layout_retire_and_hfpc_separation() {
  TestEnv env("phys_vs_log", fw6::kFullV22Mask);
  auto voters = make_voters(1, 3, format::kQuorumRoleOld, 0x77);
  W6HfgpV21EraseVerifier verifier(fw6::kFullV22Mask, fw6::kFullV22Mask, 0);

  const ObjectGeneration live_obj{make_digest("live-restriped-blob"), 1};
  env.scanner->register_external_root(W6GcRootKind::repo_ref, live_obj.content_id);
  env.scanner->register_dag_edges(live_obj.content_id, {{}, {live_obj}, {}});

  const auto src_layout = make_test_layout(env.cluster_uuid, env.scope.authority_scope_id, env.cell_uuid, live_obj, 1);
  const auto dst_layout = make_test_layout(env.cluster_uuid, env.scope.authority_scope_id, env.cell_uuid, live_obj, 2);
  const auto src_digest = fw6::compute_hfpx_layout_digest(src_layout);
  const auto dst_digest = fw6::compute_hfpx_layout_digest(dst_layout);
  HFS_CHECK(static_cast<bool>(src_digest) && static_cast<bool>(dst_digest));

  const PhysicalLayoutKeyV22 src_key{env.cell_uuid, src_digest.value(), 1, make_uuid(0xA1)};
  const PhysicalLayoutKeyV22 dst_key{env.cell_uuid, dst_digest.value(), 2, make_uuid(0xA2)};
  env.scanner->register_physical_layout({src_key, src_layout, true, true, std::nullopt});

  fw6::ProductTransitionPlanV22 plan{};
  plan.required_features = fw6::kProductSwitchMask;
  plan.cluster_uuid = env.cluster_uuid;
  plan.authority_scope_id = env.scope.authority_scope_id;
  plan.source_cell_uuid = env.cell_uuid;
  plan.target_cell_uuid = env.cell_uuid;
  plan.plan_uuid = make_uuid(0xB1);
  plan.operation = fw6::HfptOperation::restripe;
  plan.phase = fw6::HfptPhase::planned;
  plan.reservation_token = 100;
  plan.directory_epoch = 1;
  plan.source_layout_epoch = 1;
  plan.target_layout_epoch = 2;
  plan.base_seq_S0 = 10;
  plan.fenced_seq_S1 = 10;
  plan.revision = 1;
  plan.reserved_bytes = 65536;
  plan.source_geometry_id = make_digest("geom-src");
  plan.target_geometry_id = make_digest("geom-dst");
  plan.source_manifest_root = live_obj.content_id;
  plan.target_manifest_root = live_obj.content_id;
  plan.coverage_and_delta_root = make_digest("cov-1");
  plan.target_placement_root = make_digest("tplace-1");
  auto p0 = env.sm->advance_transition_plan_cas(env.scope, std::nullopt, plan);
  HFS_CHECK(static_cast<bool>(p0));

  auto inv1 = env.gc->commit_freeze_barrier(env.scope, 20, 21, 1);
  HFS_CHECK(static_cast<bool>(inv1));
  auto rej_mid = env.gc->commit_physical_layout_retire(env.scope, inv1.value(), src_key, live_obj, 20, 1, 22, 1);
  HFS_CHECK(!rej_mid && rej_mid.error().code == W6GcErrc::last_source_layout_protected);

  auto prev_dig = p0.value();
  for (fw6::HfptPhase ph : {fw6::HfptPhase::pinned_and_fenced, fw6::HfptPhase::copying,
                            fw6::HfptPhase::drain_and_replay, fw6::HfptPhase::verified_final,
                            fw6::HfptPhase::committed, fw6::HfptPhase::retiring, fw6::HfptPhase::done}) {
    plan.phase = ph;
    plan.revision += 1;
    plan.previous_plan_digest = prev_dig;
    auto adv = env.sm->advance_transition_plan_cas(env.scope, prev_dig, plan);
    HFS_CHECK(static_cast<bool>(adv));
    prev_dig = adv.value();
  }
  env.scanner->register_physical_layout({dst_key, dst_layout, true, false, std::nullopt});
  env.scanner->set_physical_layout_active(src_key, false, true);
  auto inv2 = env.gc->commit_freeze_barrier(env.scope, 30, 31, 1);
  HFS_CHECK(static_cast<bool>(inv2));
  auto rej_rdr = env.gc->commit_physical_layout_retire(env.scope, inv2.value(), src_key, live_obj, 30, 1, 32, 1);
  HFS_CHECK(!rej_rdr && rej_rdr.error().code == W6GcErrc::layout_still_referenced);

  env.scanner->set_physical_layout_active(src_key, false, false);
  auto inv3 = env.gc->commit_freeze_barrier(env.scope, 40, 41, 1);
  HFS_CHECK(static_cast<bool>(inv3));
  auto ret_st = env.gc->commit_physical_layout_retire(env.scope, inv3.value(), src_key, live_obj, 40, 1, 42, 1);
  HFS_CHECK(static_cast<bool>(ret_st));

  W6QuorumSigningContext sctx{};
  sctx.old_cfg = voters.cfg;
  sctx.signers = {voters.keys[0], voters.keys[1]};
  auto phys_wire = env.gc->certify_and_erase_physical_layout_v21(inv3.value(), ret_st.value(), sctx, verifier, 43);
  HFS_CHECK(static_cast<bool>(phys_wire));
  HFS_CHECK(phys_wire.value().size() == 12U + 320U + 56U + 200U + 2U * 81U + 4U);
  HFS_CHECK(env.physical_store.was_layout_erased(src_key));
  HFS_CHECK(!env.physical_store.was_layout_erased(dst_key));

  HFS_CHECK(!env.gc->is_logically_tombstoned(live_obj));
  HFS_CHECK(env.gc->is_physical_layout_retired(src_key));
  HFS_CHECK(!env.gc->is_physical_layout_retired(dst_key));

  auto cross_fail = verifier.verify_logical_erase_wire(
      phys_wire.value(), 0, env.cluster_uuid, env.scope.authority_scope_id, live_obj, voters.cfg);
  HFS_CHECK(!cross_fail && cross_fail.error().code == W6GcErrc::purpose_tag_mismatch);

  const ObjectGeneration e1{make_digest("hfpc-e1"), 1};
  const ObjectGeneration e2{make_digest("hfpc-e2"), 1};
  fw6::PackedContainerV22 pc{};
  pc.container_id = make_digest("hfpc-container-1");
  pc.stripe_capacity_bytes = 65536;
  pc.entries = {
      {e1.content_id, e1.generation, 0, 4096, 0, make_digest("ed1")},
      {e2.content_id, e2.generation, 0, 4096, 4096, make_digest("ed2")},
  };
  auto proot = fw6::compute_hfpx_packed_index_root(pc.entries, pc.stripe_capacity_bytes);
  HFS_CHECK(static_cast<bool>(proot));
  auto pc_layout = make_test_layout(
      env.cluster_uuid, env.scope.authority_scope_id, env.cell_uuid, {pc.container_id, 1}, 5,
      fw6::HfpxContainerKind::packed_container_hfpc, proot.value());
  auto pc_digest = fw6::compute_hfpx_layout_digest(pc_layout);
  HFS_CHECK(static_cast<bool>(pc_digest));
  const PhysicalLayoutKeyV22 pc_key{env.cell_uuid, pc_digest.value(), 5, make_uuid(0xC5)};
  env.scanner->register_physical_layout({pc_key, pc_layout, false, false, pc});
  env.scanner->register_external_root(W6GcRootKind::repo_ref, e1.content_id);
  env.scanner->register_dag_edges(e1.content_id, {{}, {e1}, {}});

  auto inv4 = env.gc->commit_freeze_barrier(env.scope, 50, 51, 1);
  HFS_CHECK(static_cast<bool>(inv4));
  auto rej_hfpc = env.gc->commit_physical_layout_retire(
      env.scope, inv4.value(), pc_key, {pc.container_id, 1}, 50, 1, 52, 1);
  HFS_CHECK(!rej_hfpc && rej_hfpc.error().code == W6GcErrc::hfpc_container_has_live_extents);

  env.scanner->unregister_external_root(W6GcRootKind::repo_ref, e1.content_id);
  auto inv5 = env.gc->commit_freeze_barrier(env.scope, 60, 61, 1);
  HFS_CHECK(static_cast<bool>(inv5));
  auto ok_hfpc = env.gc->commit_physical_layout_retire(
      env.scope, inv5.value(), pc_key, {pc.container_id, 1}, 60, 1, 62, 1);
  HFS_CHECK(static_cast<bool>(ok_hfpc));
  std::cout << "[PASS] test_physical_layout_retire_and_hfpc_separation\n";
}

void test_cross_cell_vector_watermark_barrier() {
  TestEnv env("cross_cell", fw6::kFullV22Mask);
  auto fed_voters = make_voters(100, 3, format::kQuorumRoleOld, 0x91);
  const pp::CellUuid dst_cell = make_uuid(0xEE);

  const ObjectGeneration moved_obj{make_digest("moved-obj"), 1};
  const auto src_layout = make_test_layout(env.cluster_uuid, env.scope.authority_scope_id, env.cell_uuid, moved_obj, 1);
  const auto src_dig = fw6::compute_hfpx_layout_digest(src_layout);
  HFS_CHECK(static_cast<bool>(src_dig));
  const PhysicalLayoutKeyV22 src_key{env.cell_uuid, src_dig.value(), 1, make_uuid(0xD1)};
  env.scanner->register_physical_layout({src_key, src_layout, false, false, std::nullopt});

  env.cross_cell_auth.min_dir_epoch = 5;
  env.cross_cell_auth.min_src_seq = 100;
  env.cross_cell_auth.min_dst_seq = 200;

  const auto make_barrier = [&](std::uint64_t dir_ep, std::uint64_t src_wm, std::uint64_t dst_wm,
                                format::QuorumPurposeTag tag) {
    W6CrossCellBarrierProof b{};
    b.plan_digest = make_digest("cell-move-plan");
    b.watermark = {dir_ep, env.cell_uuid, src_wm, dst_cell, dst_wm};
    b.min_directory_epoch = 5;
    b.required_source_watermark = 100;
    b.required_target_watermark = 200;
    b.federation_old_cfg = fed_voters.cfg;

    format::QuorumCertV21 qc{};
    qc.cert_kind = format::QuorumCertKind::cft_single;
    qc.purpose_tag = tag;
    qc.old_quorum_min = 2;
    qc.cluster_uuid = env.cluster_uuid;
    qc.cell_uuid = dst_cell;
    qc.authority_scope_id = env.scope.authority_scope_id;
    qc.authority_epoch = 1;
    qc.raft_term = 1;
    qc.committed_index = 500;
    qc.config_epoch = 1;
    qc.old_config_digest = fed_voters.cfg.config_digest;
    qc.target_digest = fw6::compute_qc_target_federation_move_v22(b.plan_digest, env.cell_uuid, dst_cell, dir_ep);
    for (int i = 0; i < 2; ++i) {
      auto se = format::sign_quorum_cert_entry(
          qc, fed_voters.keys[i].node_id, fed_voters.keys[i].key_epoch,
          fed_voters.keys[i].role_mask, fed_voters.keys[i].ed25519_seed);
      HFS_CHECK(static_cast<bool>(se));
      qc.signers.push_back(se.value());
    }
    b.federation_cert = std::move(qc);
    return b;
  };

  auto inv = env.gc->commit_freeze_barrier(env.scope, 10, 11, 1);
  HFS_CHECK(static_cast<bool>(inv));

  auto b_lag = make_barrier(5, 100, 199, format::QuorumPurposeTag::federation_move);
  auto r_lag = env.gc->commit_physical_layout_retire(env.scope, inv.value(), src_key, moved_obj, 10, 1, 12, 1, b_lag);
  HFS_CHECK(!r_lag && r_lag.error().code == W6GcErrc::cross_cell_barrier_invalid);

  auto b_tag = make_barrier(5, 100, 200, format::QuorumPurposeTag::hfpt_cutover);
  auto r_tag = env.gc->commit_physical_layout_retire(env.scope, inv.value(), src_key, moved_obj, 10, 1, 13, 1, b_tag);
  HFS_CHECK(!r_tag && r_tag.error().code == W6GcErrc::purpose_tag_mismatch);

  auto b_ok = make_barrier(5, 120, 250, format::QuorumPurposeTag::federation_move);
  auto r_ok = env.gc->commit_physical_layout_retire(env.scope, inv.value(), src_key, moved_obj, 10, 1, 14, 1, b_ok);
  HFS_CHECK(static_cast<bool>(r_ok));
  std::cout << "[PASS] test_cross_cell_vector_watermark_barrier\n";
}

void test_concurrent_gc_race_stress() {
  TestEnv env("race_stress", fw6::kFullV22Mask);
  auto voters = make_voters(1, 3, format::kQuorumRoleOld, 0x62);
  W6HfgpV21EraseVerifier verifier(fw6::kFullV22Mask, fw6::kFullV22Mask, 0);

  constexpr int kLiveCount = 40;
  constexpr int kGarbageCount = 40;
  std::vector<ObjectGeneration> live_objs;
  std::vector<ObjectGeneration> garbage_objs;
  for (int i = 0; i < kLiveCount; ++i) {
    ObjectGeneration og{make_digest("race-live-" + std::to_string(i)), 1};
    live_objs.push_back(og);
    env.scanner->register_external_root(W6GcRootKind::repo_ref, og.content_id);
    env.scanner->register_dag_edges(og.content_id, {{}, {og}, {}});
  }
  for (int i = 0; i < kGarbageCount; ++i) {
    garbage_objs.push_back({make_digest("race-dead-" + std::to_string(i)), 1});
  }

  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> seq{100};
  std::thread mutator([&] {
    int round = 0;
    while (!stop.load(std::memory_order_relaxed)) {
      const auto s = seq.fetch_add(1, std::memory_order_acq_rel);
      const auto& live = live_objs[static_cast<std::size_t>(round % kLiveCount)];
      (void)env.scanner->record_dirty_root(W6GcRootKind::workspace_root, live.content_id, s);
      ++round;
      if (round >= 60) break;
    }
  });

  W6QuorumSigningContext sctx{};
  sctx.old_cfg = voters.cfg;
  sctx.signers = {voters.keys[0], voters.keys[1]};

  std::uint64_t raft_idx = 500;
  for (int i = 0; i < 15; ++i) {
    const auto fseq = seq.load(std::memory_order_acquire);
    auto inv = env.gc->commit_freeze_barrier(env.scope, fseq, raft_idx++, 1);
    HFS_CHECK(static_cast<bool>(inv));
    const auto& live = live_objs[static_cast<std::size_t>(i % kLiveCount)];
    const auto bseq = seq.load(std::memory_order_acquire) + 1000ULL;
    auto rej = env.gc->commit_logical_tombstone(env.scope, inv.value(), live, bseq, 1, raft_idx++, 1);
    HFS_CHECK(!rej && rej.error().code == W6GcErrc::object_reachable);
  }
  stop.store(true, std::memory_order_relaxed);
  mutator.join();

  const auto final_seq = seq.load(std::memory_order_acquire) + 10ULL;
  auto inv_final = env.gc->commit_freeze_barrier(env.scope, final_seq, raft_idx++, 1);
  HFS_CHECK(static_cast<bool>(inv_final));
  for (int i = 0; i < 10; ++i) {
    auto t = env.gc->commit_logical_tombstone(env.scope, inv_final.value(), garbage_objs[i], final_seq, 1, raft_idx++, 1);
    HFS_CHECK(static_cast<bool>(t));
    auto er = env.gc->certify_and_erase_logical_v21(inv_final.value(), t.value(), sctx, verifier, raft_idx++);
    HFS_CHECK(static_cast<bool>(er));
  }
  for (const auto& live : live_objs) {
    HFS_CHECK(!env.logical_target.was_erased(live));
  }
  HFS_CHECK(env.logical_target.erase_count() == 10U);
  std::cout << "[PASS] test_concurrent_gc_race_stress\n";
}

void test_dedup_repo_artifact_quota_and_repair_reserve() {
  TestEnv env("repo_quota", fw6::kFullV22Mask);
  const pp::Uuid dev_id = make_uuid(0xF1);
  const pp::Uuid repo_id = make_uuid(0xF2);

  constexpr std::uint64_t kMiB = 1024ULL * 1024ULL;
  pp::QuotaDeviceConfig dcfg{};
  dcfg.device_uuid = dev_id;
  dcfg.total_bytes = 10ULL * kMiB;
  dcfg.urgent_repair_reserve_bytes = 1ULL * kMiB;
  auto reserve_res = quota::reserve::QuotaReserveAdapter::open(std::span<const pp::QuotaDeviceConfig>(&dcfg, 1));
  HFS_CHECK(static_cast<bool>(reserve_res));
  auto reserve = reserve_res.value();

  auto ledger_res = quota::w6::W6RepoQuotaLedgerV22::open({env.sm->kv_engine(), reserve.get()});
  HFS_CHECK(static_cast<bool>(ledger_res));
  auto ledger = ledger_res.value();
  HFS_CHECK(static_cast<bool>(ledger->configure_repository_quota(repo_id, 20ULL * kMiB)));

  const ObjectGeneration shared_blob{make_digest("shared-1mib-blob"), 1};
  std::vector<quota::w6::W6QuotaObjectCharge> batch_20;
  for (int i = 0; i < 20; ++i) {
    batch_20.push_back({quota::w6::W6QuotaObjectClass::repo_object, shared_blob, 1ULL * kMiB, 1ULL * kMiB, dev_id});
  }
  auto u1 = ledger->charge_dedup_objects(repo_id, batch_20);
  HFS_CHECK(static_cast<bool>(u1));
  HFS_CHECK(u1.value().repo_dedup_raw_bytes == 1ULL * kMiB);
  HFS_CHECK(u1.value().artifact_dedup_raw_bytes == 0ULL);
  HFS_CHECK(u1.value().logical_bytes == 20ULL * kMiB);

  auto ver009_view = env.sm->get_repo_quota_usage(repo_id);
  HFS_CHECK(static_cast<bool>(ver009_view) && ver009_view.value() == u1.value());

  const ObjectGeneration ci_art{make_digest("ci-art-2mib"), 1};
  std::vector<quota::w6::W6QuotaObjectCharge> art_batch(
      5, {quota::w6::W6QuotaObjectClass::ci_artifact, ci_art, 2ULL * kMiB, 2ULL * kMiB, dev_id});
  auto u2 = ledger->charge_dedup_objects(repo_id, art_batch);
  HFS_CHECK(static_cast<bool>(u2));
  HFS_CHECK(u2.value().repo_dedup_raw_bytes == 1ULL * kMiB);
  HFS_CHECK(u2.value().artifact_dedup_raw_bytes == 2ULL * kMiB);

  const ObjectGeneration mid_blob{make_digest("mid-flight-2mib"), 1};
  quota::w6::W6QuotaObjectCharge mid_c{quota::w6::W6QuotaObjectClass::repo_object, mid_blob, 2ULL * kMiB, 2ULL * kMiB, dev_id};
  auto hold = ledger->begin_dedup_charge(repo_id, std::span(&mid_c, 1));
  HFS_CHECK(static_cast<bool>(hold));
  HFS_CHECK(static_cast<bool>(ledger->replace_repository_quota_limit(repo_id, 4ULL * kMiB)));
  auto fail_commit = ledger->commit_dedup_charge(hold.value().hold_id);
  HFS_CHECK(!fail_commit && fail_commit.error().code == pp::PortErrc::no_space);
  HFS_CHECK(ledger->held_raw_bytes_for_repo(repo_id) == 0ULL);

  HFS_CHECK(static_cast<bool>(ledger->replace_repository_quota_limit(repo_id, 20ULL * kMiB)));
  for (int i = 0; i < 6; ++i) {
    quota::w6::W6QuotaObjectCharge c{
        quota::w6::W6QuotaObjectClass::repo_object,
        {make_digest("fill-" + std::to_string(i)), 1},
        1ULL * kMiB, 1ULL * kMiB, dev_id};
    HFS_CHECK(static_cast<bool>(ledger->charge_dedup_objects(repo_id, std::span(&c, 1))));
  }
  quota::w6::W6QuotaObjectCharge over_90{
      quota::w6::W6QuotaObjectClass::repo_object, {make_digest("breach-90"), 1}, 4096ULL, 4096ULL, dev_id};
  auto rej_90 = ledger->charge_dedup_objects(repo_id, std::span(&over_90, 1));
  HFS_CHECK(!rej_90);
  HFS_CHECK(reserve->foreground_reserve_invariant());

  pp::QuotaDeviceCharge repair_charge{dev_id, 512ULL * 1024ULL, pp::QuotaChargeClass::urgent_repair};
  auto repair_hold = reserve->hold_reserve(repair_charge);
  HFS_CHECK(static_cast<bool>(repair_hold));
  HFS_CHECK(static_cast<bool>(reserve->release_hold(repair_hold.value())));

  for (int i = 0; i < 19; ++i) {
    auto r = ledger->release_dedup_object(repo_id, quota::w6::W6QuotaObjectClass::repo_object, shared_blob, false);
    HFS_CHECK(static_cast<bool>(r) && r.value().reclaimed_raw_bytes == 0ULL);
  }
  auto r20_no_gc = ledger->release_dedup_object(repo_id, quota::w6::W6QuotaObjectClass::repo_object, shared_blob, false);
  HFS_CHECK(static_cast<bool>(r20_no_gc) && r20_no_gc.value().remaining_refs == 0ULL &&
            r20_no_gc.value().reclaimed_raw_bytes == 0ULL);
  auto r20_gc = ledger->release_dedup_object(repo_id, quota::w6::W6QuotaObjectClass::repo_object, shared_blob, true);
  HFS_CHECK(static_cast<bool>(r20_gc) && r20_gc.value().reclaimed_raw_bytes == 1ULL * kMiB);

  auto reopened = quota::w6::W6RepoQuotaLedgerV22::open({env.sm->kv_engine(), reserve.get()});
  HFS_CHECK(static_cast<bool>(reopened));
  auto u_after = reopened.value()->get_usage(repo_id);
  HFS_CHECK(static_cast<bool>(u_after));
  HFS_CHECK(u_after.value().repo_dedup_raw_bytes == 6ULL * kMiB);
  HFS_CHECK(u_after.value().artifact_dedup_raw_bytes == 2ULL * kMiB);
  std::cout << "[PASS] test_dedup_repo_artifact_quota_and_repair_reserve\n";
}

}  // namespace

int main() {
  test_hfgp_v21_wire_and_zero_trust_qc();
  test_feature_neutral_opcodes_all_masks();
  test_v20_drain_and_post_activation_rejection();
  test_six_slot_registry_and_dirty_root_restart();
  test_anti_resurrection_invariant();
  test_physical_layout_retire_and_hfpc_separation();
  test_cross_cell_vector_watermark_barrier();
  test_concurrent_gc_race_stress();
  test_dedup_repo_artifact_quota_and_repair_reserve();
  std::cout << "ALL VER-010 GC v2.1 & QUOTA CONTRACT TESTS PASSED\n";
  return 0;
}
