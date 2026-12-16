#include <harnessfs/namespace/quota/quota.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/quota/admission/admission.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <unistd.h>

namespace admission = harnessfs::quota::admission;
namespace core = harnessfs::namespace_core;
namespace handles = harnessfs::namespace_handles;
namespace ns_quota = harnessfs::namespace_quota;
namespace ports = harnessfs::platform::ports;
namespace reserve = harnessfs::quota::reserve;
namespace snapshot = harnessfs::snapshot;
namespace versioning = harnessfs::versioning;

namespace {

int g_failures = 0;

void check_impl(bool cond, std::string_view expr, int line) {
  if (!cond) { std::cerr << "VER-005 FAIL at line " << line << ": " << expr << '\n'; ++g_failures; }
}
#define CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) {
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    path = std::filesystem::temp_directory_path() /
           ("hfs_ver005_" + std::string(tag) + "_" + std::to_string(::getpid()) + "_" + std::to_string(ts));
    std::filesystem::create_directories(path);
  }
  ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};

ports::Uuid make_uuid(std::uint8_t tag) { ports::Uuid u{}; u[0] = 0x55; u[15] = tag; return u; }
ports::Digest256 make_digest(std::uint8_t tag, std::uint64_t idx = 0) {
  ports::Digest256 d{}; d[0] = tag;
  for (int i = 0; i < 8; ++i) d[24 + i] = static_cast<std::uint8_t>((idx >> (i * 8)) & 0xffULL);
  return d;
}
admission::OperationId make_op(std::uint32_t seq) {
  admission::OperationId op{}; op[0] = 0xa5;
  for (int i = 0; i < 4; ++i) op[12 + i] = static_cast<std::uint8_t>((seq >> (i * 8)) & 0xffU);
  return op;
}

void test_quota_reserve_port_adapter() {
  const auto dev_a = make_uuid(1), dev_b = make_uuid(2);
  const ports::QuotaDeviceConfig cfgs[2]{{dev_a, 1000, 150, 90}, {dev_b, 1000, 150, 90}};
  auto opened = reserve::QuotaReserveAdapter::open(cfgs);
  CHECK(opened);
  auto adapter = opened.value();
  ports::QuotaReservePort& port = *adapter;

  auto h1 = port.hold_reserve({dev_a, 700, ports::QuotaChargeClass::foreground, 0});
  CHECK(h1 && port.commit_hold(h1.value()));
  CHECK(adapter->retain_version_bytes(dev_a, 150, false));
  auto st_a = port.device_status(dev_a);
  CHECK(st_a && st_a.value().committed_bytes == 850);
  auto det_a = adapter->device_detail(dev_a);
  CHECK(det_a && det_a.value().live_committed_bytes == 700 &&
        det_a.value().version_retained_raw_bytes == 150 &&
        det_a.value().total_used_bytes == 850 && det_a.value().repair_reserve_intact);

  auto over_fg = port.hold_reserve({dev_a, 1, ports::QuotaChargeClass::foreground, 0});
  CHECK(!over_fg && over_fg.error().code == ports::PortErrc::repair_reserve_protected);
  CHECK(!adapter->retain_version_bytes(dev_a, 1, false));

  auto h_urg = port.hold_reserve({dev_a, 100, ports::QuotaChargeClass::urgent_repair, 0});
  CHECK(h_urg && !adapter->foreground_reserve_invariant());
  auto frozen_b = port.hold_reserve({dev_b, 1, ports::QuotaChargeClass::foreground, 0});
  CHECK(!frozen_b && frozen_b.error().code == ports::PortErrc::repair_reserve_protected);

  CHECK(port.release_hold(h_urg.value()) && adapter->foreground_reserve_invariant());
  auto ok_b = port.hold_reserve({dev_b, 10, ports::QuotaChargeClass::foreground, 0});
  CHECK(ok_b && port.release_hold(ok_b.value()));
}

void test_hardlink_single_charge_and_open_unlinked_retention() {
  {
    const auto cluster = handles::ClusterId::tagged(11);
    const handles::FileHandle root{cluster, 1, 1}, file{cluster, 2, 1};
    auto storage = std::make_shared<core::MemoryStorage>();
    bool held_by_ver_pin = false;
    auto opened = ns_quota::NamespaceLedger::open_inode_version_aware(root, storage, 1, [&](std::uint64_t ino) {
      ns_quota::InodeRetentionHoldFlags f{};
      if (ino == 2 && held_by_ver_pin) f.held_by_open_version_pin = true;
      return f;
    });
    CHECK(opened && opened.value()->is_inode_version_aware());
    auto ledger = opened.value();
    const auto req = [](std::uint64_t s) { return core::RequestId{core::ClientId::tagged(1), s}; };
    CHECK(ledger->apply_set_quota(1, 1, {req(1), root, {{100}, {200}}}));
    CHECK(ledger->apply_create(1, 2, {req(2), root, "a", file,
        harnessfs::namespace_attributes::InodeKind::regular, 0644, 0, 0, 60, 90}));
    CHECK((ledger->get_quota(root).value().usage == ns_quota::QuotaUsage{60, 90}));

    for (std::uint64_t i = 0; i < 5; ++i)
      CHECK(ledger->apply_link(1, 3 + i, {req(3 + i), file, root, "hl_" + std::to_string(i)}));
    CHECK((ledger->get_quota(root).value().usage == ns_quota::QuotaUsage{60, 90}));

    auto opn = ledger->apply_open(1, 10, {req(10), file});
    CHECK(opn && opn.pin.has_value());
    CHECK(ledger->apply_unlink(1, 11, {req(11), root, "a", file}));
    for (std::uint64_t i = 0; i < 5; ++i)
      CHECK(ledger->apply_unlink(1, 12 + i, {req(12 + i), root, "hl_" + std::to_string(i), file}));
    CHECK(ledger->getattr(file).value().nlink == 0);
    CHECK((ledger->get_quota(root).value().usage == ns_quota::QuotaUsage{60, 90}));

    held_by_ver_pin = true;
    CHECK(ledger->apply_close(1, 20, {req(20), *opn.pin}) && ledger->getattr(file));
    auto bd = ledger->get_quota_breakdown(root);
    CHECK(bd && bd.value().live_logical_bytes == 0 && bd.value().live_raw_bytes == 0 &&
          bd.value().version_retained_raw_bytes == 90);
    CHECK(ledger->try_reclaim_unlinked(2) == EBUSY);

    held_by_ver_pin = false;
    CHECK(ledger->try_reclaim_unlinked(2) == 0 && !ledger->getattr(file));
    CHECK((ledger->get_quota(root).value().usage == ns_quota::QuotaUsage{0, 0}));
  }

  TempDir dir("cf_ledger");
  {
    auto kv_res = core::KvEngine9Cf::open_durable(dir.path); CHECK(kv_res);
    auto ql_res = ns_quota::RocksDbQuotaLedgerV2::open({kv_res.value()}); CHECK(ql_res);
    auto ql = ql_res.value();
    CHECK(ql->set_quota_limits(1, {{500}, {1000}}));
    const ns_quota::QuotaExtentDescriptorV2 exts[1]{{make_digest(1, 1), 1, 256}};
    auto c1 = ql->charge_inode_extents(1, 100, 200, exts);
    CHECK(c1 && c1.value().live_logical_bytes == 200 && c1.value().live_raw_bytes == 256 &&
          c1.value().version_retained_raw_bytes == 0);
    for (int i = 0; i < 10; ++i) {
      auto lr = ql->link_inode(1, 100);
      CHECK(lr && lr.value().live_logical_bytes == 200 && lr.value().live_raw_bytes == 256);
    }
    CHECK(ql->acquire_open_pin(100));
    for (int i = 0; i < 11; ++i) {
      auto ur = ql->unlink_inode_link(1, 100);
      CHECK(ur && ur.value().live_logical_bytes == 200 && ur.value().live_raw_bytes == 256);
    }
    CHECK(!ql->reclaim_unlinked(100));
  }
  {
    auto kv_res = core::KvEngine9Cf::open_durable(dir.path); CHECK(kv_res);
    auto ql_res = ns_quota::RocksDbQuotaLedgerV2::open({kv_res.value()}); CHECK(ql_res);
    auto ql = ql_res.value();
    auto acct = ql->get_quota_account(1);
    CHECK(acct && acct.value().live_logical_bytes == 200 && acct.value().live_raw_bytes == 256);
    const ns_quota::QuotaExtentDescriptorV2 exts[1]{{make_digest(1, 1), 1, 256}};
    const auto v1_id = make_digest(0x77, 1);
    CHECK(ql->retain_version_extents(1, 100, v1_id, true, 1, exts));
    acct = ql->get_quota_account(1);
    CHECK(acct && acct.value().live_raw_bytes == 256 && acct.value().version_retained_raw_bytes == 0);

    CHECK(ql->release_open_pin(100));
    acct = ql->get_quota_account(1);
    CHECK(acct && acct.value().live_logical_bytes == 0 && acct.value().live_raw_bytes == 0 &&
          acct.value().version_retained_raw_bytes == 256);
    CHECK(!ql->reclaim_unlinked(100));

    auto freed = ql->prune_retained_version(100, v1_id);
    CHECK(freed && freed.value() == 256 && ql->reclaim_unlinked(100));
    CHECK(ql->get_quota_account(1).value().total_raw_bytes() == 0);
  }
}

void test_10gib_cow_fork_delta_charging() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  auto ql_res = ns_quota::RocksDbQuotaLedgerV2::open({kv}); CHECK(ql_res);
  auto ql = ql_res.value();
  constexpr std::uint64_t kOneGiB = 1ULL << 30U, kTenGiB = 10ULL * kOneGiB, kOneMiB = 1ULL << 20U;
  CHECK(ql->set_quota_limits(1, {{30ULL * kOneGiB}, {12ULL * kOneGiB}}));

  std::vector<ns_quota::QuotaExtentDescriptorV2> base_extents;
  for (std::uint64_t i = 0; i < 10; ++i) base_extents.push_back({make_digest(0x10, i + 1), 1, kOneGiB});
  base_extents.push_back({make_digest(0x11, 1), 1, 4096});

  auto base_acct = ql->charge_inode_extents(1, 10, kTenGiB, base_extents); CHECK(base_acct);
  const std::uint64_t raw_before_fork = base_acct.value().total_raw_bytes();
  CHECK(raw_before_fork == kTenGiB + 4096ULL);

  auto fork_pure = ql->charge_cow_file_fork(1, 10, 11);
  CHECK(fork_pure && fork_pure.value().total_raw_bytes() - raw_before_fork == 0ULL);

  const ns_quota::QuotaExtentDescriptorV2 delta_exts[2]{{make_digest(0x20, 1), 2, 4096}, {make_digest(0x21, 1), 2, 8192}};
  auto fork_delta = ql->charge_cow_file_fork(1, 10, 12, delta_exts); CHECK(fork_delta);
  const std::uint64_t fork_raw_increase = fork_delta.value().total_raw_bytes() - raw_before_fork;
  CHECK(fork_raw_increase == 12288ULL && fork_raw_increase < kOneMiB);

  const ns_quota::QuotaExtentDescriptorV2 ws_meta[1]{{make_digest(0x30, 1), 1, 512}};
  auto ws_fork = ql->charge_cow_workspace_fork(1, 500, ws_meta);
  CHECK(ws_fork && ws_fork.value().total_raw_bytes() - raw_before_fork == 12800ULL &&
        ws_fork.value().total_raw_bytes() - raw_before_fork < kOneMiB);
}

void test_all_five_holds_block_reclaim_unlinked() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  ports::AuthorityScope scope{}; scope.cluster_uuid = make_uuid(0x42);
  auto sm_res = core::UnifiedMetadataStateMachine::open(kv, scope); CHECK(sm_res);
  auto sm = sm_res.value();

  snapshot::SnapshotCatalogV2 snap_cat;
  sm->set_snapshot_resolver(&snap_cat); snap_cat.register_handlers(*sm);
  versioning::VersionCatalogConfig vcfg{}; vcfg.cluster_uuid = scope.cluster_uuid; vcfg.snapshot_catalog = &snap_cat;
  versioning::VersionCatalog ver_cat(vcfg); ver_cat.register_handlers(*sm);

  auto ql_res = ns_quota::RocksDbQuotaLedgerV2::open({kv, sm.get(), nullptr, &ver_cat, &snap_cat}); CHECK(ql_res);
  auto ql = ql_res.value(); sm->set_lifecycle_observer(ql.get());

  std::uint64_t seq = 1;
  const auto apply_cmd = [&](ports::InodeId, std::uint16_t opcode, const ports::Bytes& body) {
    harnessfs::format::RaftCommandV2 cmd{};
    cmd.cluster_uuid = scope.cluster_uuid; cmd.client_uuid = make_uuid(0x99);
    cmd.session_epoch = 1; cmd.request_sequence = seq; cmd.opcode = opcode;
    cmd.required_features = harnessfs::format::kBaseV11Feature | harnessfs::format::kFileVersionControlFeature;
    cmd.body = body;
    ports::MetadataApplyRequest req{scope, seq++, 1, std::move(cmd)};
    return sm->apply_committed(req);
  };

  auto f_a = sm->create_node(1, "alpha", core::InodeKindV2::regular, 0644, 0, 0, seq++); CHECK(f_a);
  const ns_quota::QuotaExtentDescriptorV2 ext_a[1]{{make_digest(0x41, 1), 1, 4096}};
  CHECK(ql->charge_inode_extents(1, f_a.value().ino, 4096, ext_a));
  CHECK(ql->unlink_inode_link(1, f_a.value().ino));

  auto f_b = sm->create_node(1, "beta", core::InodeKindV2::regular, 0644, 0, 0, seq++); CHECK(f_b);
  const ports::InodeId ino_b = f_b.value().ino;
  CHECK(ql->charge_inode_extents(1, ino_b, 4096, ext_a));
  CHECK(apply_cmd(1, 20, snapshot::SnapshotCatalogV2::encode_create_body({sm->super_state().last_applied_index, 1000, "snap1"})));
  CHECK(sm->unlink_node(1, "beta", std::nullopt, seq++));
  CHECK(ql->inspect_reclaim_blockers(ino_b).has_snapshot_hold && !ql->reclaim_unlinked(ino_b));
  CHECK(apply_cmd(1, 21, snapshot::SnapshotCatalogV2::encode_delete_body({"snap1"})));

  auto f_c = sm->create_node(1, "gamma", core::InodeKindV2::regular, 0644, 0, 0, seq++); CHECK(f_c);
  const ports::InodeId ino_c = f_c.value().ino;
  CHECK(ql->charge_inode_extents(1, ino_c, 4096, ext_a));
  auto cv = apply_cmd(1, 10, versioning::VersionCatalog::encode_commit_body(
      {ino_c, 1, make_digest(0x51, 1), 4096, make_digest(0x52, 1), 2000, 0, 0, 0644, 0, false}));
  CHECK(cv && cv.value().response_payload.size() == 32);
  ports::Digest256 vid_c{};
  std::copy(cv.value().response_payload.begin(), cv.value().response_payload.end(), vid_c.begin());
  CHECK(apply_cmd(1, 26, versioning::VersionCatalog::encode_open_version_pin_body({make_uuid(0x71), ino_c, vid_c})));
  const auto blk_c = ql->inspect_reclaim_blockers(ino_c);
  CHECK(blk_c.has_retained_version && blk_c.has_open_version_pin && !ql->reclaim_unlinked(ino_c));

  auto ov_dir = sm->create_node(1, "ws_base", core::InodeKindV2::directory, 0755, 0, 0, seq++); CHECK(ov_dir);
  CHECK(apply_cmd(1, 19, versioning::VersionCatalog::encode_overlay_fork_tree_body(
      {ov_dir.value().ino, 0, core::OverlayResolverKind::native_direct_lt42, 1, make_digest(0x61, 1), 3000})));
  CHECK(ql->inspect_reclaim_blockers(ino_b).has_overlay_hold && !ql->reclaim_unlinked(ino_b));

  auto ar_dir = sm->create_node(1, "arc_dir", core::InodeKindV2::directory, 0755, 0, 0, seq++); CHECK(ar_dir);
  versioning::VersionRetentionPolicy pol{};
  pol.mode = versioning::RetentionMode::full_auto; pol.archive_on_unlink = true; pol.inheritable = true;
  pol.policy_id = versioning::compute_retention_policy_id(pol);
  CHECK(apply_cmd(1, 16, versioning::VersionCatalog::encode_set_policy_body({ar_dir.value().ino, pol})));
  auto ar_file = sm->create_node(ar_dir.value().ino, "keep_me", core::InodeKindV2::regular, 0644, 0, 0, seq++); CHECK(ar_file);
  auto unl_ar = sm->unlink_node(ar_dir.value().ino, "keep_me", std::nullopt, seq++);
  CHECK(unl_ar && !unl_ar.value().reclaimed);
  CHECK(ql->inspect_reclaim_blockers(ar_file.value().ino).has_unlink_archive && !ql->reclaim_unlinked(ar_file.value().ino));
}

void test_90_percent_auto_shed_and_strict_repair_reserve_protection() {
  const auto dev_id = make_uuid(0x88);
  const ports::QuotaDeviceConfig cfgs[1]{{dev_id, 1000, 100, 90}};
  auto dev_res = reserve::QuotaReserveAdapter::open(cfgs); CHECK(dev_res);
  auto dev = dev_res.value();
  auto kv = core::KvEngine9Cf::open_in_memory();
  versioning::VersionCatalog ver_cat;
  auto ql_res = ns_quota::RocksDbQuotaLedgerV2::open({kv, nullptr, nullptr, &ver_cat, nullptr, dev.get(), dev_id});
  CHECK(ql_res);
  auto ql = ql_res.value();

  const ns_quota::QuotaExtentDescriptorV2 live_ext[1]{{make_digest(0x90, 1), 1, 500}};
  CHECK(ql->charge_inode_extents(1, 200, 500, live_ext));
  const auto v_auto_1 = make_digest(0x91, 1), v_auto_2 = make_digest(0x91, 2);
  const ns_quota::QuotaExtentDescriptorV2 ext_v1[1]{{make_digest(0x92, 1), 1, 200}};
  const ns_quota::QuotaExtentDescriptorV2 ext_v2[1]{{make_digest(0x92, 2), 1, 200}};
  CHECK(ql->retain_version_extents(1, 200, v_auto_1, true, 1, ext_v1));
  CHECK(ql->retain_version_extents(1, 200, v_auto_2, true, 2, ext_v2));
  CHECK(dev->device_detail(dev_id).value().total_used_bytes == 900);
  CHECK(dev->device_detail(dev_id).value().version_retained_raw_bytes == 400);

  const ns_quota::QuotaExtentDescriptorV2 new_live[1]{{make_digest(0x93, 1), 1, 150}};
  auto after_shed = ql->charge_inode_extents(1, 201, 150, new_live);
  CHECK(after_shed && after_shed.value().live_raw_bytes == 650 && after_shed.value().version_retained_raw_bytes == 200);
  CHECK(dev->device_detail(dev_id).value().total_used_bytes == 850 && dev->foreground_reserve_invariant());

  {
    core::KvBytes pk, pv;
    core::kv_codec::append_u8(pk, 0x05U); core::kv_codec::append_be64(pk, 200); core::kv_codec::append_raw(pk, v_auto_2);
    core::kv_codec::append_le64(pv, 1ULL);
    core::KvWriteBatch b; b.put(core::CfId::cf_version_refs, pk, pv); CHECK(kv->write_batch(b, false));
  }
  const ns_quota::QuotaExtentDescriptorV2 blocked_live[1]{{make_digest(0x94, 1), 1, 100}};
  auto enospc = ql->charge_inode_extents(1, 202, 100, blocked_live);
  CHECK(!enospc && ports::to_errno(enospc.error().code) == ENOSPC);
  const auto final_det = dev->device_detail(dev_id).value();
  CHECK(final_det.total_used_bytes == 850 && final_det.repair_reserve_intact && dev->foreground_reserve_invariant());
}

void test_admission_wal_pruning_and_replace_quota_race() {
  TempDir wal_dir("admission_wal");
  const handles::FileHandle dir_h{handles::ClusterId::tagged(5), 1, 1};
  {
    admission::CoordinatorOptions opts{}; opts.wal_dir = wal_dir.path; opts.max_completed_operations = 16;
    auto opened = admission::Coordinator::open({{dir_h, 1, {0, 0}, {{100'000}, {100'000}}}}, {{"d0", 200'000, 0, 20'000}}, opts);
    CHECK(opened);
    auto gate = opened.coordinator;
    for (std::uint32_t i = 1; i <= 120; ++i) {
      admission::WriteRequest w{make_op(i), dir_h, 1, {10, 20}, {{"d0", 20}}};
      CHECK(gate->admit(w) && gate->begin_staging(w.operation) && gate->resolve(w.operation, admission::Outcome::committed));
    }
    for (std::uint32_t i = 1; i <= 80; ++i)
      CHECK(gate->reclaim({make_op(10'000 + i), dir_h, 1, {5, 10}, {{"d0", 10}}}));
    CHECK(gate->tracked_write_count() <= 16 && gate->tracked_reclaim_count() <= 16);

    const auto op_held = make_op(5001), op_stg = make_op(5002), op_post = make_op(5003);
    CHECK(gate->admit({op_held, dir_h, 1, {100, 200}, {{"d0", 200}}}));
    CHECK(gate->admit({op_stg, dir_h, 1, {150, 300}, {{"d0", 300}}}) && gate->begin_staging(op_stg));
    CHECK(gate->checkpoint_wal() == admission::Errc::none);
    CHECK(gate->admit({op_post, dir_h, 1, {50, 100}, {{"d0", 100}}}) && gate->active_write_count() == 3);
  }
  {
    admission::CoordinatorOptions opts{}; opts.wal_dir = wal_dir.path; opts.max_completed_operations = 16;
    auto reopened = admission::Coordinator::open({{dir_h, 1, {0, 0}, {{100'000}, {100'000}}}}, {{"d0", 200'000, 0, 20'000}}, opts);
    CHECK(reopened);
    auto gate = reopened.coordinator;
    const auto qsnap = gate->quota(dir_h);
    CHECK(qsnap.has_value() && qsnap->account.committed == (admission::Amounts{800, 1600}) &&
          qsnap->held == (admission::Amounts{300, 600}) && gate->devices()[0].foreground_held_bytes == 600);
    CHECK(gate->operation(make_op(5001)) == admission::Lifecycle::held &&
          gate->operation(make_op(5002)) == admission::Lifecycle::staging &&
          gate->operation(make_op(5003)) == admission::Lifecycle::held);

    CHECK(gate->replace_quota({dir_h, 2, {800, 1600}, {{1000}, {1950}}}) == admission::Errc::none);
    CHECK((gate->quota(dir_h)->held == admission::Amounts{150, 300}) && gate->devices()[0].foreground_held_bytes == 300);
    auto rev1 = gate->begin_staging(make_op(5001)), rev3 = gate->begin_staging(make_op(5003));
    CHECK(!rev1 && admission::to_errno(rev1.error) == EDQUOT && !rev3 && admission::to_errno(rev3.error) == EDQUOT);

    CHECK(gate->replace_quota({dir_h, 3, {800, 1600}, {{1000}, {1800}}}) == admission::Errc::none);
    auto rev2 = gate->resolve(make_op(5002), admission::Outcome::committed);
    CHECK(!rev2 && admission::to_errno(rev2.error) == EDQUOT);
    CHECK(gate->quota(dir_h)->account.committed.raw_bytes == 1600 && gate->devices()[0].foreground_held_bytes == 0);
  }
  {
    auto opened = admission::Coordinator::open({{dir_h, 1, {0, 0}, {{5000}, {5000}}}}, {{"d0", 50'000, 0, 5'000}});
    CHECK(opened);
    auto gate = opened.coordinator;
    std::atomic<std::uint64_t> cur_gen{1}; std::atomic<bool> stop{false};
    std::vector<std::thread> workers;
    for (unsigned t = 0; t < 4; ++t) {
      workers.emplace_back([&, t]() {
        for (std::uint32_t i = 1; i <= 80; ++i) {
          const auto op = make_op(20'000 + t * 1000 + i);
          if (!gate->admit({op, dir_h, cur_gen.load(std::memory_order_acquire), {25, 25}, {{"d0", 25}}})) continue;
          if (!gate->begin_staging(op)) continue;
          (void)gate->resolve(op, admission::Outcome::committed);
        }
      });
    }
    std::thread admin([&]() {
      std::uint64_t limit = 4000;
      for (std::uint64_t g = 2; g <= 12 && !stop.load(); ++g) {
        const auto cur = gate->quota(dir_h)->account.committed;
        const std::uint64_t next_lim = std::max<std::uint64_t>(cur.raw_bytes, limit);
        if (gate->replace_quota({dir_h, g, cur, {{next_lim}, {next_lim}}}) == admission::Errc::none)
          cur_gen.store(g, std::memory_order_release);
        if (limit > 500) limit -= 350;
        std::this_thread::yield();
      }
    });
    for (auto& w : workers) w.join();
    stop.store(true); admin.join();
    const auto final_q = gate->quota(dir_h).value();
    CHECK(final_q.account.committed.logical_bytes <= *final_q.account.limits.logical_bytes &&
          final_q.account.committed.raw_bytes <= *final_q.account.limits.raw_bytes &&
          final_q.held == admission::Amounts{});
  }
}

}  // namespace

int main() {
  test_quota_reserve_port_adapter();
  test_hardlink_single_charge_and_open_unlinked_retention();
  test_10gib_cow_fork_delta_charging();
  test_all_five_holds_block_reclaim_unlinked();
  test_90_percent_auto_shed_and_strict_repair_reserve_protection();
  test_admission_wal_pruning_and_replace_quota_race();
  if (g_failures != 0) { std::cerr << g_failures << " VER-005 test check(s) failed\n"; return 1; }
  std::cout << "VER-005 quota & repair-reserve adversarial tests passed\n";
  return 0;
}
