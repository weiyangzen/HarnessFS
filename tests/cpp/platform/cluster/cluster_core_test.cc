#include "harnessfs/platform/cluster/cluster.hpp"

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs::platform::cluster;

ClusterId make_cluster_id(Byte seed) {
  ClusterId id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    id[i] = static_cast<Byte>(seed + i + 1U);
  }
  return id;
}

std::array<Byte, 32> make_key(Byte seed) {
  std::array<Byte, 32> key{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = static_cast<Byte>(seed ^ (i * 17U + 3U));
  }
  return key;
}

Digest256 make_scope_id(Byte seed) {
  Digest256 scope{};
  for (std::size_t i = 0; i < scope.size(); ++i) {
    scope[i] = static_cast<Byte>(seed + i * 5U + 1U);
  }
  return scope;
}

std::uint64_t decode_le64_manual(const std::array<Byte, 72>& bytes,
                                 std::size_t offset) {
  std::uint64_t val = 0;
  for (std::size_t i = 0; i < 8U; ++i) {
    val |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8U);
  }
  return val;
}

void test_encoded_handle_wire_and_domains() {
  static_assert(sizeof(EncodedHandle) == 72U);

  const ClusterId cid = make_cluster_id(0x10U);
  const auto key1 = make_key(0xA1U);
  const auto scope_a = make_scope_id(0x31U);
  const auto scope_b = make_scope_id(0x71U);

  HandleKeyRing ring;
  assert(!ring.has_active_epoch());
  assert(ring.mint(100ULL, 1ULL).error().code == ClusterErrc::unavailable);

  // Reject invalid initialization parameters.
  ClusterId zero_cid{};
  std::array<Byte, 32> zero_key{};
  std::array<Byte, 16> short_key{};
  short_key.fill(1U);
  assert(ring.set_initial_key(zero_cid, 1ULL, key1).error().code ==
         ClusterErrc::invalid_argument);
  assert(ring.set_initial_key(cid, 0ULL, key1).error().code ==
         ClusterErrc::invalid_argument);
  assert(ring.set_initial_key(cid, 1ULL, zero_key).error().code ==
         ClusterErrc::invalid_argument);
  assert(ring.set_initial_key(cid, 1ULL, short_key).error().code ==
         ClusterErrc::invalid_argument);

  assert(ring.set_initial_key(cid, 7ULL, key1).ok());
  assert(ring.has_active_epoch());
  assert(!ring.has_previous_epoch());
  assert(ring.current_epoch() == 7ULL);
  assert(ring.set_initial_key(cid, 8ULL, key1).error().code ==
         ClusterErrc::conflict);

  // Invalid mint inputs.
  assert(ring.mint(0ULL, 1ULL).error().code == ClusterErrc::invalid_argument);
  assert(ring.mint(42ULL, 0ULL).error().code == ClusterErrc::invalid_argument);
  assert(ring.mint(42ULL, 1ULL, HandleDomain::directory_cookie_v2)
             .error()
             .code == ClusterErrc::invalid_argument);
  assert(ring.mint(42ULL, 1ULL, HandleDomain::scoped_file_handle_v22)
             .error()
             .code == ClusterErrc::invalid_argument);

  // Standard v2.0 EncodedHandle layout & verification.
  constexpr InodeId kIno = 0x0102030405060708ULL;
  constexpr std::uint64_t kGen = 0x1112131415161718ULL;
  const auto minted = ring.mint(kIno, kGen);
  assert(minted.has_value());
  const EncodedHandle& h = minted.value();
  assert(std::memcmp(h.bytes.data(), cid.data(), 16U) == 0);
  assert(decode_le64_manual(h.bytes, 16U) == 7ULL);
  assert(decode_le64_manual(h.bytes, 24U) == kIno);
  assert(decode_le64_manual(h.bytes, 32U) == kGen);
  assert(!is_all_zero(h.hmac_sha256()));

  const auto verified = ring.verify(h);
  assert(verified.has_value());
  assert(verified.value().cluster_id == cid);
  assert(verified.value().key_epoch == 7ULL);
  assert(verified.value().exposed_ino == kIno);
  assert(verified.value().exposed_generation == kGen);

  // Single-bit tamper rejection across all 72 bytes.
  for (std::size_t byte_idx = 0; byte_idx < kEncodedHandleBytes; ++byte_idx) {
    EncodedHandle tampered = h;
    tampered.bytes[byte_idx] ^= 0x01U;
    const auto res = ring.verify(tampered);
    assert(!res.has_value());
  }

  // Wave-6 scoped handle domain separation ("HFS-FH-v2.2").
  const auto scoped = ring.mint(kIno, kGen,
                                HandleDomain::scoped_file_handle_v22, scope_a);
  assert(scoped.has_value());
  assert(scoped.value().hmac_sha256() != h.hmac_sha256());
  assert(ring.verify(scoped.value(), HandleDomain::file_handle_v2).error().code ==
         ClusterErrc::unauthenticated);
  assert(ring.verify(scoped.value(), HandleDomain::scoped_file_handle_v22,
                     scope_b)
             .error()
             .code == ClusterErrc::unauthenticated);
  assert(ring.verify(scoped.value(), HandleDomain::scoped_file_handle_v22,
                     scope_a)
             .has_value());

  // Directory cookie & receipt domain separation ("HFS-DC-v2" vs "HFS-DR-v2").
  const DirectoryAuthInput dir_in{
      .cluster_id = cid,
      .key_epoch = 7ULL,
      .dir_ino = 555ULL,
      .sequence = 12ULL,
      .generation = 3ULL,
      .position = 99ULL,
  };
  const auto cookie_tag = ring.sign_directory_cookie(dir_in);
  const auto receipt_tag = ring.sign_directory_receipt(dir_in);
  assert(cookie_tag.has_value() && receipt_tag.has_value());
  assert(cookie_tag.value() != receipt_tag.value());
  assert(ring.verify_directory_cookie(dir_in, cookie_tag.value()).ok());
  assert(ring.verify_directory_receipt(dir_in, receipt_tag.value()).ok());
  assert(ring.verify_directory_cookie(dir_in, receipt_tag.value())
             .error()
             .code == ClusterErrc::unauthenticated);
  assert(ring.verify_directory_receipt(dir_in, cookie_tag.value())
             .error()
             .code == ClusterErrc::unauthenticated);

  // Pairwise uniqueness across all 4 HKDF domains.
  const std::vector<Byte> msg = {1, 2, 3, 4, 5};
  const auto d1 = ring.compute_domain_hmac(7ULL, HandleDomain::file_handle_v2, msg);
  const auto d2 =
      ring.compute_domain_hmac(7ULL, HandleDomain::directory_cookie_v2, msg);
  const auto d3 =
      ring.compute_domain_hmac(7ULL, HandleDomain::directory_receipt_v2, msg);
  const auto d4 =
      ring.compute_domain_hmac(7ULL, HandleDomain::scoped_file_handle_v22, msg);
  assert(d1.has_value() && d2.has_value() && d3.has_value() && d4.has_value());
  assert(d1.value() != d2.value() && d1.value() != d3.value() &&
         d1.value() != d4.value() && d2.value() != d3.value() &&
         d2.value() != d4.value() && d3.value() != d4.value());
  assert(domain_info(HandleDomain::file_handle_v2) == "HFS-FH-v2");
  assert(domain_info(HandleDomain::directory_cookie_v2) == "HFS-DC-v2");
  assert(domain_info(HandleDomain::directory_receipt_v2) == "HFS-DR-v2");
  assert(domain_info(HandleDomain::scoped_file_handle_v22) == "HFS-FH-v2.2");
}

void test_key_rotation_monotonic_gen_and_threads() {
  const ClusterId cid = make_cluster_id(0x22U);
  const auto k1 = make_key(0x11U);
  const auto k2 = make_key(0x22U);
  const auto k3 = make_key(0x33U);

  HandleKeyRing ring;
  assert(ring.rotate_key(2ULL, k2).error().code == ClusterErrc::unavailable);
  assert(ring.set_initial_key(cid, 1ULL, k1).ok());

  const auto h1 = ring.mint(10ULL, 1ULL).value();

  // Reject non-monotonic or invalid rotation.
  assert(ring.rotate_key(0ULL, k2).error().code ==
         ClusterErrc::invalid_argument);
  assert(ring.rotate_key(1ULL, k2).error().code ==
         ClusterErrc::invalid_argument);
  assert(ring.rotate_key(2ULL, k2).ok());
  assert(ring.current_epoch() == 2ULL);
  assert(ring.previous_epoch() == 1ULL);

  const auto h2 = ring.mint(10ULL, 2ULL).value();
  assert(ring.verify(h1).has_value());
  assert(ring.verify(h1).value().key_epoch == 1ULL);
  assert(ring.verify(h2).has_value());

  // Rotating to epoch 3 evicts epoch 1.
  assert(ring.rotate_key(3ULL, k3).ok());
  assert(ring.verify(h1).error().code == ClusterErrc::stale_epoch);
  assert(ring.verify(h2).has_value());
  const auto h3 = ring.mint(10ULL, 3ULL).value();
  assert(ring.verify(h3).has_value());

  // Explicit retirement cleanses previous epoch 2.
  assert(ring.retire_previous_key().ok());
  assert(!ring.has_previous_epoch());
  assert(ring.verify(h2).error().code == ClusterErrc::stale_epoch);
  assert(ring.verify(h3).has_value());

  // MonotonicExposureGen ceiling check.
  assert(MonotonicExposureGen::next(0ULL).value() == 1ULL);
  assert(MonotonicExposureGen::next(41ULL).value() == 42ULL);
  const auto max_minus_1 = std::numeric_limits<std::uint64_t>::max() - 1ULL;
  assert(MonotonicExposureGen::next(max_minus_1).value() ==
         std::numeric_limits<std::uint64_t>::max());
  const auto overflow_res =
      MonotonicExposureGen::next(std::numeric_limits<std::uint64_t>::max());
  assert(!overflow_res.has_value());
  assert(overflow_res.error().code == ClusterErrc::overflow);
  assert(overflow_res.error().sys_errno == EOVERFLOW);

  // Concurrent rotation + mint/verify stress under ASan/UBSan.
  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&ring, &cid, t]() {
      for (std::uint64_t i = 1; i <= 80; ++i) {
        const auto minted =
            ring.mint(static_cast<InodeId>(1000ULL + t * 100ULL + i), i);
        if (minted.has_value()) {
          const auto v = ring.verify(minted.value());
          if (v.has_value()) {
            assert(v.value().cluster_id == cid);
          } else {
            assert(v.error().code == ClusterErrc::stale_epoch);
          }
        }
      }
    });
  }
  std::thread rotator([&ring]() {
    for (std::uint64_t e = 4; e <= 20; ++e) {
      const auto ke = make_key(static_cast<Byte>(0x40U + e));
      assert(ring.rotate_key(e, ke).ok());
      if (e % 5 == 0) {
        assert(ring.retire_previous_key().ok());
      }
    }
  });
  rotator.join();
  for (auto& w : workers) {
    w.join();
  }

  ring.clear();
  assert(!ring.has_active_epoch());
  assert(ring.verify(h3).error().code == ClusterErrc::stale_epoch);
}

std::array<Byte, 56> encode_dir_auth_manual(const DirectoryAuthInput& in) {
  std::array<Byte, 56> buf{};
  std::memcpy(buf.data(), in.cluster_id.data(), 16U);
  auto write64 = [&buf](std::size_t off, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) {
      buf[off + i] = static_cast<Byte>((v >> (i * 8U)) & 0xffU);
    }
  };
  write64(16U, in.key_epoch);
  write64(24U, in.dir_ino);
  write64(32U, in.sequence);
  write64(40U, in.generation);
  write64(48U, in.position);
  return buf;
}

void test_directory_auth_toctou_regression() {
  const ClusterId cid_a = make_cluster_id(0x41U);
  const ClusterId cid_b = make_cluster_id(0x82U);
  const auto key_a = make_key(0x5AU);
  const auto key_b = make_key(0xB3U);

  const DirectoryAuthInput din_a{
      .cluster_id = cid_a,
      .key_epoch = 7ULL,
      .dir_ino = 9001ULL,
      .sequence = 42ULL,
      .generation = 9ULL,
      .position = 128ULL,
  };
  const auto serialized_a = encode_dir_auth_manual(din_a);

  HandleKeyRing ring_a;
  HandleKeyRing ring_b;
  assert(ring_a.set_initial_key(cid_a, 7ULL, key_a).ok());
  assert(ring_b.set_initial_key(cid_b, 7ULL, key_b).ok());

  const auto expected_cookie_a = ring_a.sign_directory_cookie(din_a).value();
  const auto expected_receipt_a = ring_a.sign_directory_receipt(din_a).value();
  assert(ring_a.compute_domain_hmac(7ULL, HandleDomain::directory_cookie_v2,
                                    serialized_a)
             .value() == expected_cookie_a);
  assert(ring_a.compute_domain_hmac(7ULL, HandleDomain::directory_receipt_v2,
                                    serialized_a)
             .value() == expected_receipt_a);

  const auto forged_cookie_b =
      ring_b
          .compute_domain_hmac(7ULL, HandleDomain::directory_cookie_v2,
                               serialized_a)
          .value();
  const auto forged_receipt_b =
      ring_b
          .compute_domain_hmac(7ULL, HandleDomain::directory_receipt_v2,
                               serialized_a)
          .value();
  assert(forged_cookie_b != expected_cookie_a);
  assert(forged_receipt_b != expected_receipt_a);

  HandleKeyRing shared_ring;
  assert(shared_ring.set_initial_key(cid_a, 7ULL, key_a).ok());

  std::atomic<bool> stop{false};
  std::atomic<std::size_t> cross_cluster_signed{0};
  std::atomic<std::size_t> cross_cluster_verified{0};
  std::atomic<std::size_t> switches{0};

  std::thread switcher([&]() {
    while (!stop.load(std::memory_order_relaxed)) {
      shared_ring.clear();
      assert(shared_ring.set_initial_key(cid_b, 7ULL, key_b).ok());
      shared_ring.clear();
      assert(shared_ring.set_initial_key(cid_a, 7ULL, key_a).ok());
      switches.fetch_add(1U, std::memory_order_relaxed);
    }
  });

  constexpr std::size_t kItersPerThread = 15000U;
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&]() {
      for (std::size_t i = 0; i < kItersPerThread; ++i) {
        const auto sc = shared_ring.sign_directory_cookie(din_a);
        if (sc.has_value()) {
          if (sc.value() != expected_cookie_a) {
            cross_cluster_signed.fetch_add(1U, std::memory_order_relaxed);
          }
        } else {
          assert(sc.error().code == ClusterErrc::unavailable ||
                 sc.error().code == ClusterErrc::stale_handle);
        }

        const auto vc = shared_ring.verify_directory_cookie(din_a, forged_cookie_b);
        if (vc.ok()) {
          cross_cluster_verified.fetch_add(1U, std::memory_order_relaxed);
        } else {
          assert(vc.error().code == ClusterErrc::stale_epoch ||
                 vc.error().code == ClusterErrc::stale_handle ||
                 vc.error().code == ClusterErrc::unauthenticated);
        }

        const auto sr = shared_ring.sign_directory_receipt(din_a);
        if (sr.has_value()) {
          if (sr.value() != expected_receipt_a) {
            cross_cluster_signed.fetch_add(1U, std::memory_order_relaxed);
          }
        } else {
          assert(sr.error().code == ClusterErrc::unavailable ||
                 sr.error().code == ClusterErrc::stale_handle);
        }

        const auto vr =
            shared_ring.verify_directory_receipt(din_a, forged_receipt_b);
        if (vr.ok()) {
          cross_cluster_verified.fetch_add(1U, std::memory_order_relaxed);
        } else {
          assert(vr.error().code == ClusterErrc::stale_epoch ||
                 vr.error().code == ClusterErrc::stale_handle ||
                 vr.error().code == ClusterErrc::unauthenticated);
        }
      }
    });
  }

  for (auto& r : readers) {
    r.join();
  }
  stop.store(true, std::memory_order_relaxed);
  switcher.join();

  assert(switches.load() > 0U);
  assert(cross_cluster_signed.load() == 0U);
  assert(cross_cluster_verified.load() == 0U);
}

void test_inode_partition_and_shadow_hook() {
  assert(!is_canonical_inode(0ULL));
  assert(!is_overlay_exposed_inode(0ULL));
  assert(!is_virtual_inode(0ULL));

  assert(is_canonical_inode(1ULL));
  assert(is_canonical_inode(kCanonicalInodeMax));
  assert(!is_overlay_exposed_inode(kCanonicalInodeMax));
  assert(!is_virtual_inode(kCanonicalInodeMax));

  const auto ov1 = encode_overlay_exposed_inode(1U, 0ULL);
  assert(ov1.has_value());
  assert(is_overlay_exposed_inode(ov1.value()));
  assert(!is_canonical_inode(ov1.value()));
  assert(!is_virtual_inode(ov1.value()));
  assert(decode_overlay_exposed_inode(ov1.value()).value() ==
         (OverlayInodeParts{1U, 0ULL}));

  const auto ov_max =
      encode_overlay_exposed_inode(kMaxOverlaySlots, kMaxLowerIdentity);
  assert(ov_max.has_value());
  assert(is_overlay_exposed_inode(ov_max.value()));
  assert(decode_overlay_exposed_inode(ov_max.value()).value() ==
         (OverlayInodeParts{kMaxOverlaySlots, kMaxLowerIdentity}));

  assert(!encode_overlay_exposed_inode(0U, 1ULL).has_value());
  assert(!encode_overlay_exposed_inode(kMaxOverlaySlots + 1U, 1ULL).has_value());
  assert(!encode_overlay_exposed_inode(1U, kMaxLowerIdentity + 1ULL).has_value());
  assert(!decode_overlay_exposed_inode(1ULL).has_value());
  assert(!decode_overlay_exposed_inode(kOverlayExposedBit).has_value());

  assert(is_virtual_inode(kVirtualInodeBit));
  assert(is_virtual_inode(std::numeric_limits<std::uint64_t>::max()));
  assert(!is_canonical_inode(kVirtualInodeBit));
  assert(!is_overlay_exposed_inode(kVirtualInodeBit));

  NoopVersionShadowHook hook;
  assert(hook.is_shadow_entry_name(".hfs"));
  assert(!hook.is_shadow_entry_name(".git"));
  assert(hook.handles_inode(kVirtualInodeBit | 42ULL));
  assert(!hook.handles_inode(42ULL));

  const CallerIdentity caller{1000U, 1000U, {}};
  assert(hook.lookup(caller, 1ULL, ".hfs").error().code ==
         ClusterErrc::not_found);
  assert(hook.getattr(caller, kVirtualInodeBit | 1ULL).error().code ==
         ClusterErrc::not_found);
  assert(hook.getattr(caller, 1ULL).error().code ==
         ClusterErrc::invalid_argument);
  assert(hook.open(caller, kVirtualInodeBit | 1ULL, true).error().code ==
         ClusterErrc::read_only_fs);
  assert(hook.open(caller, kVirtualInodeBit | 1ULL, false).error().code ==
         ClusterErrc::not_found);
  assert(hook.read(1ULL, 0ULL, 64U).error().code == ClusterErrc::not_found);
  assert(hook.readdir(caller, kVirtualInodeBit | 1ULL).error().code ==
         ClusterErrc::not_found);
  assert(hook.release(1ULL).error().code == ClusterErrc::not_found);
  assert(hook.ficlone(caller, 1ULL, 2ULL).error().code ==
         ClusterErrc::not_supported);
  assert(hook.copy_file_range(caller, {1ULL, 0ULL, 2ULL, 0ULL, 64U, 0U})
             .error()
             .code == ClusterErrc::not_supported);
}

void test_capacity_snapshot() {
  TopologyCapacitySnapshot default_topo;
  assert(!default_topo.hot.has_value());
  assert(!default_topo.cold.has_value());
  GeometrySpec empty_geom;
  assert(!empty_geom.is_configured());
  assert(empty_geom.width() == 0U);

  CapacitySnapshot snap;
  assert(validate_capacity_snapshot(snap).error().code ==
         ClusterErrc::invalid_argument);

  snap.event_sequence = 12ULL;
  snap.topology.generation = 4ULL;
  snap.topology.devices = {
      {"node-1", "dev-a", 1000ULL, 200ULL, 100ULL, 90U, true},
      {"node-2", "dev-b", 1000ULL, 500ULL, 200ULL, 80U, false},
  };
  const auto summary = summarize_capacity(snap);
  assert(summary.has_value());
  assert(summary.value().discovered_total_bytes == 2000ULL);
  assert(summary.value().discovered_used_bytes == 700ULL);
  assert(summary.value().discovered_free_bytes == 1300ULL);
  assert(summary.value().eligible_total_bytes == 1000ULL);
  assert(summary.value().eligible_used_bytes == 200ULL);
  assert(summary.value().eligible_free_bytes == 800ULL);
  assert(summary.value().total_repair_reserved_bytes == 300ULL);
  // min(1000-100=900, 90% of 1000=900) - 200 = 700
  assert(summary.value().writable_headroom_bytes == 700ULL);

  // Unconfigured geometry rejected.
  snap.topology.hot = GeometrySpec{0U, 2U};
  assert(validate_capacity_snapshot(snap).error().code ==
         ClusterErrc::invalid_argument);
  snap.topology.hot = GeometrySpec{1U, 2U};
  assert(validate_capacity_snapshot(snap).ok());

  // Duplicate device rejected.
  snap.topology.devices.push_back(
      {"node-1", "dev-a", 500ULL, 0ULL, 0ULL, 90U, true});
  assert(validate_capacity_snapshot(snap).error().code ==
         ClusterErrc::conflict);
  snap.topology.devices.pop_back();

  // Overflow detection.
  snap.topology.devices[0].total_bytes = std::numeric_limits<std::uint64_t>::max();
  assert(validate_capacity_snapshot(snap).error().code ==
         ClusterErrc::overflow);
}

void test_posix_auth_enforcer() {
  const auto bad_caller =
      canonicalize_caller_identity({kInvalidUnixId, 100U, {}});
  assert(bad_caller.error().code == ClusterErrc::access_denied);

  const auto bad_squash = canonicalize_caller_identity(
      {0U, 0U, {}}, RootSquashPolicy{true, 0U, 65534U});
  assert(bad_squash.error().code == ClusterErrc::invalid_argument);

  const auto squashed = canonicalize_caller_identity(
      {0U, 0U, {30U, 0U, 20U, 30U}}, RootSquashPolicy{true, 65534U, 65534U});
  assert(squashed.has_value());
  assert(squashed.value().uid == 65534U);
  assert(squashed.value().gid == 65534U);
  assert((squashed.value().supplementary_groups ==
          std::vector<std::uint32_t>{20U, 30U, 65534U}));

  StandardPosixAuthEnforcer auth;
  const CallerIdentity root{0U, 0U, {}};
  const CallerIdentity alice{1000U, 1000U, {2000U, 3000U}};
  const CallerIdentity bob{1001U, 1001U, {}};

  // Mode + supplementary group + root file execute check.
  const InodeAuthMetadata file_meta{
      .ino = 10ULL,
      .kind = InodeKind::regular,
      .mode = 0640U,
      .uid = 500U,
      .gid = 2000U,
  };
  assert(auth.check_access(alice, file_meta, AccessMask::read).ok());
  assert(auth.check_access(alice, file_meta, AccessMask::write).error().code ==
         ClusterErrc::access_denied);
  assert(auth.check_access(bob, file_meta, AccessMask::read).error().code ==
         ClusterErrc::access_denied);
  assert(auth.check_access(root, file_meta, AccessMask::write).ok());
  assert(auth.check_access(root, file_meta, AccessMask::execute).error().code ==
         ClusterErrc::access_denied);

  // ACL mask evaluation & symlink ACL rejection.
  const std::vector<PosixAclEntry> ext_acl = {
      {PosixAclTag::user_obj, std::nullopt, 6U},
      {PosixAclTag::user, 1001U, 7U},
      {PosixAclTag::group_obj, std::nullopt, 4U},
      {PosixAclTag::mask, std::nullopt, 4U},
      {PosixAclTag::other, std::nullopt, 0U},
  };
  assert(auth.validate_acl(InodeKind::symlink, AclType::access, ext_acl)
             .error()
             .code == ClusterErrc::not_supported);
  assert(auth.validate_acl(InodeKind::regular, AclType::default_acl, ext_acl)
             .error()
             .code == ClusterErrc::not_a_directory);

  const InodeAuthMetadata acl_file{
      .ino = 11ULL,
      .kind = InodeKind::regular,
      .mode = 0640U,
      .uid = 500U,
      .gid = 500U,
      .access_acl = ext_acl,
  };
  // Bob has ACL_USER 7, masked by ACL_MASK 4 -> only read allowed.
  assert(auth.check_access(bob, acl_file, AccessMask::read).ok());
  assert(auth.check_access(bob, acl_file, AccessMask::write).error().code ==
         ClusterErrc::access_denied);

  // AUD-SEC-09 SGID clearing on create and chmod.
  const InodeAuthMetadata sgid_dir{
      .ino = 20ULL,
      .kind = InodeKind::directory,
      .mode = 02777U | kModeStickyBit,
      .uid = 500U,
      .gid = 9999U,
  };
  const auto created_dir = auth.resolve_create_mode_and_gid(
      alice, sgid_dir, InodeKind::directory, 02755U);
  assert(created_dir.has_value());
  assert(created_dir.value().second == 9999U);
  assert((created_dir.value().first & kModeSetGidBit) == 0U);

  std::uint32_t chmod_mode = 02755U;
  const InodeAuthMetadata alice_file{
      .ino = 21ULL,
      .kind = InodeKind::regular,
      .mode = 0644U,
      .uid = 1000U,
      .gid = 9999U,
  };
  assert(auth.check_chmod(alice, alice_file, chmod_mode).ok());
  assert((chmod_mode & kModeSetGidBit) == 0U);

  // Chown clears SUID|SGID on change; non-root cannot change uid.
  std::uint32_t suid_mode = 06755U;
  const InodeAuthMetadata suid_file{
      .ino = 22ULL,
      .kind = InodeKind::regular,
      .mode = suid_mode,
      .uid = 1000U,
      .gid = 1000U,
  };
  assert(auth.check_chown(alice, suid_file, 1001U, std::nullopt, suid_mode)
             .error()
             .code == ClusterErrc::permission_denied);
  assert(auth.check_chown(alice, suid_file, std::nullopt, 2000U, suid_mode)
             .ok());
  assert((suid_mode & (kModeSetUidBit | kModeSetGidBit)) == 0U);

  // Sticky bit enforcement.
  assert(auth.check_sticky_remove(bob, sgid_dir, alice_file).error().code ==
         ClusterErrc::permission_denied);
  assert(auth.check_sticky_remove(alice, sgid_dir, alice_file).ok());
  assert(auth.check_sticky_remove(root, sgid_dir, alice_file).ok());

  // Xattr quota (name + value bytes and <= 1024 entry count) & symlink block.
  const InodeAuthMetadata writable_file{
      .ino = 23ULL,
      .kind = InodeKind::regular,
      .mode = 0644U,
      .uid = 1000U,
      .gid = 1000U,
  };
  const InodeAuthMetadata symlink_inode{
      .ino = 24ULL,
      .kind = InodeKind::symlink,
      .mode = 0777U,
      .uid = 1000U,
      .gid = 1000U,
  };
  assert(auth.check_xattr_set(alice, symlink_inode, "user.tag", 4U, 0U, 0U,
                              0U, false)
             .error()
             .code == ClusterErrc::permission_denied);
  assert(auth.check_xattr_set(alice, writable_file, "security.cap", 4U, 0U,
                              0U, 0U, false)
             .error()
             .code == ClusterErrc::invalid_argument);
  // Count cap at 1024: new fails, replace succeeds.
  assert(auth.check_xattr_set(alice, writable_file, "user.k", 10U, 0U, 100U,
                              kMaxXattrCountPerInode, false)
             .error()
             .code == ClusterErrc::no_space);
  assert(auth.check_xattr_set(alice, writable_file, "user.k", 10U, 16U, 100U,
                              kMaxXattrCountPerInode, true)
             .ok());
  // Byte quota counts name.size() + value_size.
  assert(auth.check_xattr_set(alice, writable_file, "user.k", 10U, 0U,
                              kMaxXattrBytesPerInode - 10U, 1U, false)
             .error()
             .code == ClusterErrc::no_space);
}

void test_control_status_no_hardcoded_defaults() {
  ClusterStatus st;
  assert(st.phase == ClusterPhase::uninitialized);
  assert(st.policy.empty());
  assert(st.cold_layout.empty());
  assert(st.hot_layout.empty());
  assert(validate_cluster_status(st).ok());

  PolicySpec spec;
  assert(spec.policy.empty());
  assert(spec.cold_layout.empty());
  assert(spec.hot_layout.empty());
  assert(validate_policy_spec(spec).error().code ==
         ClusterErrc::invalid_argument);

  st.phase = ClusterPhase::serving;
  st.cluster_id = "cluster-a";
  st.node_id = "node-1";
  st.total_nodes = 3U;
  st.healthy_nodes = 3U;
  st.total_voters = 3U;
  st.healthy_voters = 3U;
  assert(validate_cluster_status(st).error().code ==
         ClusterErrc::invalid_argument);

  st.policy = "ec";
  st.cold_layout = "4+2";
  st.hot_layout = "mirror2";
  assert(validate_cluster_status(st).ok());

  spec.policy = st.policy;
  spec.cold_layout = st.cold_layout;
  spec.hot_layout = st.hot_layout;
  assert(validate_policy_spec(spec).ok());
}

}  // namespace

int main() {
  test_encoded_handle_wire_and_domains();
  test_key_rotation_monotonic_gen_and_threads();
  test_directory_auth_toctou_regression();
  test_inode_partition_and_shadow_hook();
  test_capacity_snapshot();
  test_posix_auth_enforcer();
  test_control_status_no_hardcoded_defaults();
  std::cout << "platform_cluster_test: ALL PASSED\n";
  return 0;
}
