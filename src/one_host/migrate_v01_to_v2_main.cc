#include <harnessfs/one_host/importer.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/store/target/storage_target.hpp>
#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>

namespace {
namespace one = harnessfs::one_host; namespace ports = harnessfs::platform::ports; namespace format = harnessfs::format; namespace crypto = harnessfs::platform::crypto;
struct LocalRaft final : public ports::RaftLogPort {
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override { return ports::Status::success(); } ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override { return ports::Status::success(); }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; } ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override { return idx; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest&) override { return ports::Result<ports::RaftProposeResult>::success({++idx, 1, {}}); }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope& s) const override { return ports::Result<ports::RaftProgressSnapshot>::success({s, ports::RaftRole::leader, 1, idx, idx, 1, true}); }
  ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(++idx); }
  ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(++idx); }
  ports::Result<format::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&, const format::QuorumCertV21& t) override { return ports::Result<format::QuorumCertV21>::success(t); }
  ports::RaftLogIndex idx{0};
};
struct LocalMeta final : public ports::MetadataStateMachinePort {
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found); } ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override { return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found); }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); } ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { return ports::Result<bool>::success(true); }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
  ports::Result<ports::MetadataApplyResult> apply_committed(const ports::MetadataApplyRequest& req) override {
    crypto::Blake3Hasher h; h.update(last); h.update_le64(req.raft_index); h.update(req.command.body); last = h.finalize();
    return ports::Result<ports::MetadataApplyResult>::success({req.raft_index, last, {}});
  }
  ports::Result<ports::InodeId> lookup(ports::InodeId, std::string_view) const override { return ports::Result<ports::InodeId>::failure(ports::PortErrc::not_found); } ports::Result<ports::InodeMetadataView> getattr(ports::InodeId) const override { return ports::Result<ports::InodeMetadataView>::failure(ports::PortErrc::not_found); }
  ports::Status record_dirty_root(const ports::DirtyRootEntry&) override { return ports::Status::success(); } ports::Result<bool> check_tombstone_safe(const ports::Digest256&, std::uint64_t, std::uint64_t) const override { return ports::Result<bool>::success(true); }
  ports::Status register_locator_epoch(std::uint64_t) override { return ports::Status::success(); }
  ports::Digest256 last{};
};
}  // namespace

int main(int argc, char** argv) {
  std::string mode, cluster = "one-host"; std::filesystem::path device, target_dir;
  for (int i = 1; i < argc; ++i) {
    const std::string_view a(argv[i]);
    if (a == "--probe" || a == "--inspect" || a == "--plan" || a == "--apply") mode = std::string(a);
    else if (a == "--device" && i + 1 < argc) device = argv[++i];
    else if (a == "--cluster" && i + 1 < argc) cluster = argv[++i];
    else if (a == "--target-dir" && i + 1 < argc) target_dir = argv[++i];
    else if (a == "--help") { std::cout << "usage: migrate-v01-to-v2 [--probe|--inspect|--plan|--apply] --device PATH [--cluster ID] [--target-dir DIR]\n"; return 0; }
    else { std::cerr << "unknown argument: " << a << '\n'; return 2; }
  }
  if (mode.empty() || device.empty()) { std::cerr << "missing required mode or --device\n"; return 2; }
  if (mode == "--probe") { auto r = one::probe_legacy_v01_device(device); if (!r) { std::cerr << one::to_string(r.error().code) << ": " << r.error().detail << '\n'; return 1; } std::cout << "{\"legacy_v01_detected\":false}\n"; return 0; }
  if (mode == "--inspect") { auto r = one::inspect(device, cluster); if (!r) { std::cerr << one::to_string(r.error().code) << ": " << r.error().detail << '\n'; return 1; } std::cout << "{\"cluster_id\":\"" << r.value().cluster_id << "\",\"sequence\":" << r.value().sequence << ",\"files\":" << r.value().files << "}\n"; return 0; }
  auto plan = one::plan_migrate_v01_to_v2(device, cluster);
  if (!plan) { std::cerr << one::to_string(plan.error().code) << ": " << plan.error().detail << '\n'; return 1; }
  if (mode == "--plan") { std::cout << "{\"inodes\":" << plan.value().inode_count << ",\"regular_files\":" << plan.value().regular_file_count << ",\"total_payload_bytes\":" << plan.value().total_payload_bytes << "}\n"; return 0; }
  if (target_dir.empty()) { std::cerr << "--apply requires --target-dir\n"; return 2; }
  std::array<ports::Byte, 32> seed{}; const auto cid_digest = crypto::blake3_256(cluster); std::copy_n(cid_digest.begin(), 32, seed.begin());
  auto kp = crypto::ed25519_from_seed(seed); if (!kp) return 1;
  harnessfs::store::target::LocalStorageTargetConfig tcfg; tcfg.segment_directory = target_dir / "segments"; tcfg.index_state_directory = target_dir / "index"; tcfg.locator_state_directory = target_dir / "locator"; tcfg.local_signing_seed = seed; tcfg.local_public_key = kp.value().public_key;
  auto tgt = harnessfs::store::target::LocalStorageTarget::open(tcfg);
  if (!tgt) { std::cerr << "target open failed: " << tgt.error().message << '\n'; return 1; }
  LocalRaft raft; LocalMeta meta; one::MigrationTargetPorts mports; std::copy_n(cid_digest.begin(), 16, mports.cluster_uuid.begin());
  mports.scope = {mports.cluster_uuid, mports.cluster_uuid, cid_digest, 1}; mports.storage_targets.push_back(tgt.value().get()); mports.metadata = &meta; mports.raft = &raft;
  auto rep = one::apply_migrate_v01_to_v2(plan.value(), mports);
  if (!rep) { std::cerr << one::to_string(rep.error().code) << ": " << rep.error().detail << '\n'; return 1; }
  std::cout << "{\"imported_inodes\":" << rep.value().imported_inodes << ",\"imported_extents\":" << rep.value().imported_extents << ",\"sealed_shards\":" << rep.value().sealed_shards << "}\n";
  return 0;
}
