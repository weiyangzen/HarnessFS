#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/one_host/importer.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>
#include <harnessfs/store/target/storage_target.hpp>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <limits>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace one = harnessfs::one_host;
namespace ports = harnessfs::platform::ports;
namespace crypto = harnessfs::platform::crypto;

namespace {
int failures = 0;
template <class T> void check(T&& cond, std::string_view msg) { if (!static_cast<bool>(cond)) { std::cerr << "FAIL: " << msg << '\n'; ++failures; } }
void put_u32(std::vector<std::uint8_t>& o, std::uint32_t v) { for (unsigned i = 0; i != 4; ++i) o.push_back(static_cast<std::uint8_t>(v >> (i * 8U))); }
void put_u64(std::vector<std::uint8_t>& o, std::uint64_t v) { for (unsigned i = 0; i != 8; ++i) o.push_back(static_cast<std::uint8_t>(v >> (i * 8U))); }
void set_u32(std::span<std::uint8_t> o, std::size_t off, std::uint32_t v) { for (unsigned i = 0; i != 4; ++i) o[off + i] = static_cast<std::uint8_t>(v >> (i * 8U)); }
void set_u64(std::span<std::uint8_t> o, std::size_t off, std::uint64_t v) { for (unsigned i = 0; i != 8; ++i) o[off + i] = static_cast<std::uint8_t>(v >> (i * 8U)); }
std::uint64_t blake3_u64(std::span<const std::uint8_t> b) {
  const auto d = crypto::blake3_256(b); std::uint64_t v = 0;
  for (unsigned i = 0; i != 8; ++i) v |= static_cast<std::uint64_t>(d[i]) << (i * 8U);
  return v;
}
std::filesystem::path make_device(const std::filesystem::path& root, std::string_view name) {
  const auto path = root / name; const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600); check(fd >= 0, "sparse device opens");
  if (fd >= 0) { check(::ftruncate(fd, 260LL * 1024 * 1024) == 0, "device is 260 MiB"); check(::close(fd) == 0, "device closes"); }
  return path;
}
struct GoldenEntry {
  std::uint64_t ino; std::uint32_t mode; std::uint64_t claimed_size; std::string name, data;
  std::uint64_t parent{1}; std::int64_t atime_ns{10}, mtime_ns{10}, ctime_ns{10};
  std::vector<std::pair<std::string, std::vector<std::uint8_t>>> xattrs{};
  std::vector<std::pair<std::uint64_t, std::string>> aliases{};
};

void write_v01_slot(const std::filesystem::path& dev, std::uint64_t slot_off, std::string_view cluster,
                    one::Phase phase, std::uint64_t seq, std::span<const GoldenEntry> entries, bool bad_crc = false) {
  std::vector<std::uint8_t> payload{'H', 'F', 'S', 'N', 'S', '0', '0', '2'};
  std::uint64_t max_ino = 1; for (const auto& e : entries) max_ino = std::max(max_ino, e.ino);
  put_u64(payload, max_ino + 1); put_u64(payload, entries.size());
  for (const auto& e : entries) {
    put_u64(payload, e.ino); put_u64(payload, 1); put_u64(payload, 1); put_u64(payload, e.claimed_size);
    put_u32(payload, e.mode); put_u32(payload, 1000); put_u32(payload, 1000); put_u32(payload, static_cast<std::uint32_t>(1 + e.aliases.size()));
    put_u64(payload, 0); put_u64(payload, static_cast<std::uint64_t>(e.atime_ns)); put_u64(payload, static_cast<std::uint64_t>(e.mtime_ns)); put_u64(payload, static_cast<std::uint64_t>(e.ctime_ns)); put_u64(payload, e.parent);
    put_u32(payload, static_cast<std::uint32_t>(e.name.size())); payload.insert(payload.end(), e.name.begin(), e.name.end());
    put_u64(payload, e.data.size()); payload.insert(payload.end(), e.data.begin(), e.data.end());
    put_u64(payload, e.data.empty() ? 0 : 1);
    if (!e.data.empty()) { put_u64(payload, 0); put_u64(payload, e.data.size()); }
    put_u64(payload, e.xattrs.size());
    for (const auto& [xk, xv] : e.xattrs) { put_u32(payload, static_cast<std::uint32_t>(xk.size())); payload.insert(payload.end(), xk.begin(), xk.end()); put_u64(payload, xv.size()); payload.insert(payload.end(), xv.begin(), xv.end()); }
    put_u64(payload, e.aliases.size());
    for (const auto& [ap, an] : e.aliases) { put_u64(payload, ap); put_u32(payload, static_cast<std::uint32_t>(an.size())); payload.insert(payload.end(), an.begin(), an.end()); }
  }
  std::vector<std::uint8_t> hdr(4096, 0); const std::string_view magic = "HFS1HOSTSNAP0001";
  std::copy(magic.begin(), magic.end(), hdr.begin());
  set_u32(hdr, 16, 1); set_u32(hdr, 20, static_cast<std::uint32_t>(phase)); set_u64(hdr, 24, seq);
  set_u64(hdr, 32, payload.size()); set_u64(hdr, 40, blake3_u64(payload));
  set_u32(hdr, 48, static_cast<std::uint32_t>(cluster.size())); std::copy(cluster.begin(), cluster.end(), hdr.begin() + 64);
  set_u64(hdr, 56, blake3_u64(hdr) ^ (bad_crc ? 0xffULL : 0ULL));
  const int fd = ::open(dev.c_str(), O_RDWR); check(fd >= 0, "open golden image rw");
  if (fd >= 0) {
    check(::pwrite(fd, hdr.data(), hdr.size(), static_cast<off_t>(slot_off)) == static_cast<ssize_t>(hdr.size()), "write hdr");
    check(::pwrite(fd, payload.data(), payload.size(), static_cast<off_t>(slot_off + 4096)) == static_cast<ssize_t>(payload.size()), "write payload");
    ::close(fd);
  }
}

struct TestRaft final : public ports::RaftLogPort {
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override { return ports::Status::success(); }
  ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override { return ports::Status::success(); }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& r) override { opcodes.push_back(r.opcode); return ports::Result<ports::RaftProposeResult>::success({++idx_, 1, {}}); }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope& s) const override { return ports::Result<ports::RaftProgressSnapshot>::success({s, ports::RaftRole::leader, 1, idx_, idx_, 1, true}); }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override { return idx_; }
  ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(++idx_); }
  ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(++idx_); }
  ports::Result<harnessfs::format::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&, const harnessfs::format::QuorumCertV21& t) override { return ports::Result<harnessfs::format::QuorumCertV21>::success(t); }
  ports::RaftLogIndex idx_{0}; std::vector<std::uint16_t> opcodes;
};

struct TestMeta final : public ports::MetadataStateMachinePort {
  static std::uint32_t u32(std::span<const harnessfs::format::Byte> b, std::size_t o) { std::uint32_t v{}; for (unsigned i = 0; i != 4; ++i) v |= static_cast<std::uint32_t>(b[o + i]) << (i * 8U); return v; }
  static std::uint64_t u64(std::span<const harnessfs::format::Byte> b, std::size_t o) { std::uint64_t v{}; for (unsigned i = 0; i != 8; ++i) v |= static_cast<std::uint64_t>(b[o + i]) << (i * 8U); return v; }
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found); }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override { return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found); }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
  ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { return ports::Result<bool>::success(true); }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
  ports::Result<ports::MetadataApplyResult> apply_committed(const ports::MetadataApplyRequest& r) override {
    if (strict_tree) {
      const auto& b = r.command.body;
      if (r.command.opcode == static_cast<std::uint16_t>(harnessfs::format::RaftCommandKindV2::create)) {
        if (seen_link || b.size() < 56) return ports::Result<ports::MetadataApplyResult>::failure(ports::PortErrc::invalid_argument, "create after link or short body");
        const auto ino = u64(b, 0), parent = u64(b, 8); const auto mode = u32(b, 16);
        if (parent != 1 && !dirs.contains(parent)) return ports::Result<ports::MetadataApplyResult>::failure(ports::PortErrc::not_found, "missing parent dir");
        inodes.insert(ino); if (S_ISDIR(mode)) dirs.insert(ino);
        create_order.push_back(ino);
        if (ino == 2) { ino2_atime = u64(b, 28); ino2_mtime = u64(b, 36); ino2_ctime = u64(b, 44); }
      } else if (r.command.opcode == static_cast<std::uint16_t>(harnessfs::format::RaftCommandKindV2::link)) {
        if (b.size() < 20) return ports::Result<ports::MetadataApplyResult>::failure(ports::PortErrc::invalid_argument, "short link");
        const auto ino = u64(b, 0), parent = u64(b, 8);
        if (!inodes.contains(ino) || (parent != 1 && !dirs.contains(parent))) return ports::Result<ports::MetadataApplyResult>::failure(ports::PortErrc::not_found, "missing link target/parent");
        seen_link = true; ++link_count;
      }
    }
    return ports::Result<ports::MetadataApplyResult>::success({r.raft_index, crypto::blake3_256(r.command.body), {}});
  }
  ports::Result<ports::InodeId> lookup(ports::InodeId, std::string_view) const override { return ports::Result<ports::InodeId>::failure(ports::PortErrc::not_found); }
  ports::Result<ports::InodeMetadataView> getattr(ports::InodeId) const override { return ports::Result<ports::InodeMetadataView>::failure(ports::PortErrc::not_found); }
  ports::Status record_dirty_root(const ports::DirtyRootEntry&) override { return ports::Status::success(); }
  ports::Result<bool> check_tombstone_safe(const ports::Digest256&, std::uint64_t, std::uint64_t) const override { return ports::Result<bool>::success(true); }
  ports::Status register_locator_epoch(std::uint64_t e) override { locator_epoch = e; return ports::Status::success(); }
  std::uint64_t locator_epoch{0}, ino2_atime{0}, ino2_mtime{0}, ino2_ctime{0}, link_count{0};
  bool strict_tree{false}, seen_link{false}; std::set<std::uint64_t> inodes, dirs; std::vector<std::uint64_t> create_order;
};

void legacy_probe_retired_write_and_ab_fallback(const std::filesystem::path& root) {
  const auto blank = make_device(root, "blank");
  check(one::initialize(blank, "c1").error().code == one::Errc::not_serving, "blank initialize retired");
  check(one::open_model(blank, "c1").error().code == one::Errc::not_serving, "blank open_model retired");
  const auto fifo = root / "fifo_dev"; check(::mkfifo(fifo.c_str(), 0600) == 0, "mkfifo created");
  check(one::probe_legacy_v01_format(fifo).error().code == one::Errc::invalid_argument, "fifo probe fails without hanging");
  check(one::inspect(fifo, "c1").error().code == one::Errc::invalid_argument, "fifo inspect fails without hanging");

  const auto v01 = make_device(root, "v01");
  const std::array<GoldenEntry, 2> entries{GoldenEntry{2, S_IFDIR | 0755, 0, "dir", ""}, GoldenEntry{3, S_IFREG | 0644, 14, "hello.txt", "hello-v01-data"}};
  write_v01_slot(v01, 1024ULL * 1024ULL, "c1", one::Phase::serving, 5, entries);
  write_v01_slot(v01, 129ULL * 1024ULL * 1024ULL, "c1", one::Phase::serving, 6, entries, true);
  for (const auto& d : {one::initialize(v01, "c1").error().detail, one::promote_serving(v01, "c1").error().detail, one::open_model(v01, "c1").error().detail})
    check(d.find("legacy_v01_one_host_format_detected") != std::string::npos, "v0.1 format rejected");
  auto probe = one::probe_legacy_v01_device(v01);
  check(!probe && probe.error().code == one::MigrateErrc::legacy_v01_one_host_format_detected && probe.error().offset == 1024ULL * 1024ULL, "probe detects 1 MiB offset");
  auto info = one::inspect(v01, "c1"); check(info && info.value().sequence == 5 && info.value().files == 2, "inspect falls back to valid slot 0");
  auto snap = one::read_v01_snapshot(v01, "c1"); check(snap && snap.value().used_fallback_slot, "snapshot reports fallback");
  write_v01_slot(v01, 1024ULL * 1024ULL, "c1", one::Phase::serving, 5, entries, true);
  check(one::inspect(v01, "c1").error().code == one::Errc::corrupt, "dual-slot corruption fails closed");
}

void safety_fixes_and_crafted_snapshot_checks(const std::filesystem::path& root) {
  const auto bad = make_device(root, "bad-size");
  const std::array<GoldenEntry, 1> crafted{GoldenEntry{2, S_IFREG | 0644, 4096, "evil", "tiny"}};
  write_v01_slot(bad, 1024ULL * 1024ULL, "c1", one::Phase::serving, 1, crafted);
  check(one::inspect(bad, "c1").error().code == one::Errc::corrupt, "crafted size mismatch rejected");
  const std::uint64_t umax = std::numeric_limits<std::uint64_t>::max();
  check(one::v01_lock_ranges_overlap(umax - 10, 20, umax - 5, 10), "near-UINT64_MAX locks overlap");
  check(one::v01_lock_ranges_overlap(umax, 1, umax, 1), "exact UINT64_MAX 1-byte locks overlap");
  check(one::v01_lock_ranges_overlap(umax - 5, 10, umax, 1), "UINT64_MAX tail overlap");
  check(!one::v01_lock_ranges_overlap(0, 10, umax - 5, 20), "near-UINT64_MAX lock does not wrap onto offset 0");
  check(one::v01_statfs_free_inodes(1'000'005, 1'000'000) == 0, "statfs free inodes saturates at 0");
  check(one::v01_bounded_read_length(4096, 4, 0, 100) == 4, "bounded read clamps to actual buffer");
  one::V01InodeAttrs attrs{S_IFREG | 0644, 10, 10, 128, 1, 1, 1, 3};
  one::V01SetattrDelta delta{one::V01SetattrDelta::kMode | one::V01SetattrDelta::kSize, {0600, 0, 0, 256, 0, 0, 0, 0}};
  auto fail_set = one::v01_validate_and_apply_setattr(attrs, delta, 4096, false);
  check(!fail_set && (attrs.mode & 07777U) == 0644 && attrs.size == 128 && attrs.data_generation == 3, "failed setattr rolls back");
}

void lossless_migrate_v01_to_v2(const std::filesystem::path& root) {
  const auto v01 = make_device(root, "mig-v01");
  const std::array<GoldenEntry, 3> entries{
      GoldenEntry{2, S_IFDIR | 0755, 0, "work", ""},
      GoldenEntry{3, S_IFREG | 0644, 19, "payload.bin", "lossless-v01-to-v2!"},
      GoldenEntry{4, S_IFLNK | 0777, 11, "sym", "/target/foo"},
  };
  write_v01_slot(v01, 129ULL * 1024ULL * 1024ULL, "mig-cluster", one::Phase::serving, 9, entries);
  auto plan = one::plan_migrate_v01_to_v2(v01, "mig-cluster");
  check(plan && plan.value().inode_count == 3 && plan.value().regular_file_count == 1 &&
            plan.value().symlink_count == 1 && plan.value().total_payload_bytes == 30, "migration plan matches v0.1 contents");
  std::array<ports::Byte, 32> seed{}; seed.fill(0x5a); auto kp = crypto::ed25519_from_seed(seed).value();
  harnessfs::store::target::LocalStorageTargetConfig tc;
  tc.segment_directory = root / "v2_seg"; tc.index_state_directory = root / "v2_idx"; tc.locator_state_directory = root / "v2_loc";
  tc.local_signing_seed = seed; tc.local_public_key = kp.public_key;
  auto target = harnessfs::store::target::LocalStorageTarget::open(tc).value();
  TestRaft raft; TestMeta meta; one::MigrationTargetPorts mports; mports.cluster_uuid.fill(0x33);
  mports.scope = {mports.cluster_uuid, mports.cluster_uuid, crypto::blake3_256("mig"), 1};
  mports.storage_targets.push_back(target.get()); mports.metadata = &meta; mports.raft = &raft;
  auto bad_plan = plan.value(); bad_plan.inode_count = 999;
  check(one::apply_migrate_v01_to_v2(bad_plan, mports).error().code == one::MigrateErrc::plan_mismatch, "mutated plan rejected");
  auto rep = one::apply_migrate_v01_to_v2(plan.value(), mports);
  check(rep && rep.value().imported_inodes == 3 && rep.value().imported_extents == 2 &&
            rep.value().sealed_shards == 4 && rep.value().committed_raft_entries == 8 && meta.locator_epoch == 1,
        "migration applies losslessly including symlink");
  if (rep && rep.value().manifest_blocks.size() == 2) {
    const auto& ext0 = rep.value().manifest_blocks[0].extents[0];
    auto rd0 = target->read_shard({{ext0.content_id, ext0.object_generation, 0, 0}, 1, true});
    check(rd0 && std::string(reinterpret_cast<const char*>(rd0.value().payload.data()), rd0.value().payload.size()) == "lossless-v01-to-v2!", "migrated regular file matches");
    const auto& ext1 = rep.value().manifest_blocks[1].extents[0];
    auto rd1 = target->read_shard({{ext1.content_id, ext1.object_generation, 0, 0}, 1, true});
    check(rd1 && std::string(reinterpret_cast<const char*>(rd1.value().payload.data()), rd1.value().payload.size()) == "/target/foo", "migrated symlink payload matches");
  }
}

void regression_1char_topo_and_xattr_limit_checks(const std::filesystem::path& root) {
  std::array<ports::Byte, 32> seed{}; seed.fill(0x5b); auto kp = crypto::ed25519_from_seed(seed).value();
  harnessfs::store::target::LocalStorageTargetConfig tc;
  tc.segment_directory = root / "r_seg"; tc.index_state_directory = root / "r_idx"; tc.locator_state_directory = root / "r_loc";
  tc.local_signing_seed = seed; tc.local_public_key = kp.public_key;
  auto target = harnessfs::store::target::LocalStorageTarget::open(tc).value();
  auto make_ports = [&](TestRaft& r, TestMeta& m) {
    one::MigrationTargetPorts mp; mp.cluster_uuid.fill(0x44);
    mp.scope = {mp.cluster_uuid, mp.cluster_uuid, crypto::blake3_256("reg"), 1};
    mp.storage_targets.push_back(target.get()); mp.metadata = &m; mp.raft = &r; return mp;
  };
  {
    const auto d1 = make_device(root, "v01-1char");
    const std::array<GoldenEntry, 2> e1{GoldenEntry{2, S_IFDIR | 0755, 0, "d", ""}, GoldenEntry{3, S_IFREG | 0644, 0, "f", ""}};
    write_v01_slot(d1, 1024ULL * 1024ULL, "c1", one::Phase::serving, 2, e1);
    auto snap = one::read_v01_snapshot(d1, "c1"); auto plan = one::plan_migrate_v01_to_v2(d1, "c1");
    check(snap && snap.value().entries.size() == 2 && plan, "1-char dir/file snapshot and plan succeed");
    TestRaft r; TestMeta m; m.strict_tree = true;
    auto rep = one::apply_migrate_v01_to_v2(plan.value(), make_ports(r, m));
    check(rep && rep.value().imported_inodes == 2, "1-char dir/file migration succeeds");
  }
  {
    const auto d2 = make_device(root, "v01-topo");
    const std::array<GoldenEntry, 3> e2{
        GoldenEntry{2, S_IFREG | 0644, 2, "c", "hi", 3, 1111, 5555, 9999, {{"k", {1, 2}}}, {{4, "lk"}}},
        GoldenEntry{3, S_IFDIR | 0755, 0, "p", "", 1}, GoldenEntry{4, S_IFDIR | 0755, 0, "q", "", 1}};
    write_v01_slot(d2, 1024ULL * 1024ULL, "c1", one::Phase::serving, 3, e2);
    auto plan = one::plan_migrate_v01_to_v2(d2, "c1"); check(plan, "topo plan succeeds");
    TestRaft r; TestMeta m; m.strict_tree = true;
    auto rep = one::apply_migrate_v01_to_v2(plan.value(), make_ports(r, m));
    check(rep && rep.value().imported_inodes == 3 && m.create_order == std::vector<std::uint64_t>{3, 2, 4} && m.link_count == 1, "topological create before child and link after create");
    check(m.ino2_atime == 1111 && m.ino2_mtime == 5555 && m.ino2_ctime == 9999 && rep && rep.value().version_records[1].created_ns == 9999, "timestamps preserved in create body and VersionRecordV2");
  }
  {
    const auto d3 = make_device(root, "v01-bigx");
    std::vector<std::pair<std::string, std::vector<std::uint8_t>>> bx;
    for (int i = 0; i != 17; ++i) bx.emplace_back("x" + std::to_string(i), std::vector<std::uint8_t>(65536, 0x41));
    const std::array<GoldenEntry, 1> e3{GoldenEntry{2, S_IFREG | 0644, 0, "big", "", 1, 10, 10, 10, std::move(bx)}};
    write_v01_slot(d3, 1024ULL * 1024ULL, "c1", one::Phase::serving, 4, e3);
    auto plan = one::plan_migrate_v01_to_v2(d3, "c1"); check(plan, ">1MiB xattr plan succeeds");
    TestRaft r; TestMeta m;
    auto rep = one::apply_migrate_v01_to_v2(plan.value(), make_ports(r, m));
    check(!rep && rep.error().code == one::MigrateErrc::resource_limit && r.opcodes.empty(), ">1MiB xattr fails closed before proposing Raft commands");
  }
}
}  // namespace

int main() {
  std::array<char, 64> pat{}; std::snprintf(pat.data(), pat.size(), "/tmp/hfs-one-host-%ld-XXXXXX", static_cast<long>(::getpid()));
  char* made = ::mkdtemp(pat.data()); if (!made) return 1; const std::filesystem::path root(made);
  legacy_probe_retired_write_and_ab_fallback(root); safety_fixes_and_crafted_snapshot_checks(root); lossless_migrate_v01_to_v2(root); regression_1char_topo_and_xattr_limit_checks(root);
  std::error_code ec; std::filesystem::remove_all(root, ec);
  if (failures != 0) { std::cerr << failures << " one_host contract checks failed\n"; return 1; }
  std::cout << "one_host contract checks passed\n";
  return 0;
}
