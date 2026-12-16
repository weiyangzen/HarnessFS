#pragma once

#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raid/advisor/advisor.hpp>
#include <harnessfs/raid/append_q/append_q.hpp>
#include <harnessfs/raid/codec/product_codec.hpp>
#include <harnessfs/raid/coldify/coldify.hpp>
#include <harnessfs/raid/federation/federation.hpp>
#include <harnessfs/raid/geometry/geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>
#include <harnessfs/raid/repair/repair.hpp>
#include <harnessfs/raid/transition/transition.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::raid::w6_gate {

#define HFS_GATE_CHECK(cond)                                                  \
  do {                                                                        \
    if (!(cond)) {                                                            \
      std::fprintf(stderr, "HRAID-011 ORACLE FAILED at %s:%d: %s\n",          \
                   __FILE__, __LINE__, #cond);                                \
      std::abort();                                                           \
    }                                                                         \
  } while (false)

struct OracleReport {
  std::string id{};
  std::string summary{};
};

inline format::Uuid make_uuid(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID011-UUID");
  h.update_le32(seed);
  const auto d = h.finalize();
  format::Uuid u{};
  std::copy_n(d.begin(), u.size(), u.begin());
  return u;
}

inline format::Digest256 make_digest(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID011-DIGEST");
  h.update_le32(seed);
  return h.finalize();
}

inline std::array<format::Byte, 32> make_seed(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID011-SEED");
  h.update_le32(seed);
  return h.finalize();
}

inline format::Bytes make_pattern(std::size_t len, std::uint64_t seed) {
  format::Bytes out(len);
  std::uint64_t s = seed ^ 0xD1B54A32D192ED03ULL;
  for (std::size_t i = 0U; i != len; ++i) {
    s ^= s >> 12U;
    s ^= s << 25U;
    s ^= s >> 27U;
    out[i] = static_cast<format::Byte>((s * 0x2545F4914F6CDD1DULL) >> 56U);
  }
  return out;
}

struct ManagedCellFixture {
  format::Uuid cluster_uuid{};
  format::Uuid cell_uuid{};
  platform::ports::AuthorityScope scope{};
  geometry::ProductGeometryDescriptor geom{};
  std::vector<federation::SmallRaftAuthorityGroupV22::VoterSignerConfig>
      voters{};
  std::unique_ptr<federation::SmallRaftAuthorityGroupV22> authority{};
  placement::OrthogonalDomainPlacementResolverV22 placement{};
  layout::NodeReceiptSignerRegistry signers{};
  std::unique_ptr<layout::PagedProductLayoutStoreV22> store{};
  std::vector<placement::PhysicalDeviceInventoryEntry> devices{};
  std::vector<std::array<format::Byte, 32>> node_seeds{};
  format::Digest256 membership_root{};
  layout::LiveStripeFreshnessContext freshness{};

  ManagedCellFixture(const format::Uuid& cluster_id, std::uint32_t tag_base,
                     const geometry::ProductGeometryDescriptor& g,
                     std::uint64_t per_dev_free = (1ULL << 36U),
                     std::optional<format::Uuid> fixed_cell_uuid = std::nullopt)
      : cluster_uuid(cluster_id),
        cell_uuid(fixed_cell_uuid.value_or(make_uuid(tag_base))),
        scope{cluster_id, cell_uuid, make_digest(tag_base + 1U)},
        geom(g) {
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      voters.push_back({1000ULL + tag_base + i, 1ULL,
                        make_seed(tag_base + 10U + i), false});
    }
    authority = std::make_unique<federation::SmallRaftAuthorityGroupV22>(
        platform::ports::w6::AuthorityGroupKind::cell_placement, scope, 5ULL,
        voters);
    store = std::make_unique<layout::PagedProductLayoutStoreV22>(
        cluster_uuid, scope.authority_scope_id,
        authority->resolved_voter_config());

    const std::uint32_t n_c = geom.total_positions();
    devices.resize(n_c);
    node_seeds.resize(n_c);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      placement::PhysicalDeviceInventoryEntry d{};
      d.cell_scoped_device_id = 1ULL + f;
      d.node_id = 5000ULL + static_cast<std::uint64_t>(tag_base) * 100ULL + f;
      d.device_uuid = make_uuid(tag_base * 1000U + 100U + f);
      d.device_incarnation = make_uuid(tag_base * 1000U + 500U + f);
      d.key_epoch = 1ULL;
      d.rack_id = "rack-" + std::to_string(c[0]);
      d.az_id = "az-" + std::to_string(c[1]);
      d.power_id = "pdu-" + std::to_string(f % 4U);
      d.tor_id = "tor-" + std::to_string(c[0]);
      d.capacity_bytes = per_dev_free * 2ULL;
      d.free_bytes = per_dev_free;
      devices[f] = d;

      node_seeds[f] = make_seed(tag_base * 1000U + 800U + f);
      const auto kp = platform::crypto::ed25519_from_seed(node_seeds[f]).value();
      HFS_GATE_CHECK(
          signers
              .register_signer_key(
                  d.node_id, d.key_epoch, platform::ports::KeyRole::node_receipt,
                  scope, kp.public_key, make_digest(tag_base * 1000U + 900U + f))
              .ok());
      store->configure_node_seal_credential(
          f, {d.node_id, d.key_epoch, d.device_incarnation, node_seeds[f]});
    }

    placement::CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = geometry::EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    if (geom.dimensions() >= 2U) {
      pcfg.axis_domain_kinds = {placement::FaultDomainAxisKind::rack,
                                placement::FaultDomainAxisKind::az};
    } else {
      pcfg.axis_domain_kinds = {placement::FaultDomainAxisKind::rack};
    }
    pcfg.placement_epoch = 1ULL;
    pcfg.roster_epoch = 1ULL;
    pcfg.active_grid_devices = devices;
    const auto reg = placement.bind_and_register_cell(pcfg).value();
    membership_root = reg.membership_root;

    freshness.cluster_uuid = cluster_uuid;
    freshness.authority_scope_id = scope.authority_scope_id;
    freshness.cell_uuid = cell_uuid;
    freshness.live_authority_epoch = 5ULL;
    freshness.live_allocation_gen = 1ULL;
    freshness.live_placement_epoch = 1ULL;
    freshness.expected_membership_root = membership_root;
  }

  [[nodiscard]] transition::TransitionCellRuntimeV22 runtime() {
    std::vector<std::uint64_t> frees;
    frees.reserve(devices.size());
    for (const auto& d : devices) frees.push_back(d.free_bytes);
    return transition::TransitionCellRuntimeV22{
        cell_uuid,      geom,      scope, authority.get(),  &placement,
        &signers,       store.get(), 1ULL, 1ULL,
        membership_root, std::move(frees)};
  }

  [[nodiscard]] format::w6::GcProofV21 make_gc_proof(
      const format::Digest256& layout_digest, bool physical_tag6) const {
    using namespace format;
    using namespace format::w6;
    GcProofV21 gp{};
    gp.cluster_epoch = 5ULL;
    gp.frozen_seq = 50ULL;
    gp.target_content_id = layout_digest;
    gp.target_generation = 1ULL;
    gp.grace_epoch = 4ULL;
    std::array<Digest256, 6> inv{};
    for (std::size_t i = 0U; i != 6U; ++i) {
      gp.ref_fences[i] = {55ULL + i, 0ULL};
      inv[i] = make_digest(static_cast<std::uint32_t>(800U + i));
    }
    gp.required_features = kProductOnlyMask;
    gp.cluster_uuid = cluster_uuid;
    gp.authority_scope_id = scope.authority_scope_id;
    gp.tombstone_seq = 70ULL;
    gp.authority_config_digest = authority->resolved_voter_config().config_digest;
    gp.typed_fence_root = compute_gc_typed_fence_root_from_inventories_v21(
        gp.frozen_seq, gp.ref_fences, inv);
    gp.blake3_proof = compute_gc_proof_v21_digest(gp);

    Digest256 target{};
    QuorumPurposeTag tag = QuorumPurposeTag::gc_erase_v21_logical;
    if (physical_tag6) {
      tag = QuorumPurposeTag::gc_erase_v21_physical_layout;
      gp.layout_retire_ext =
          PhysicalLayoutRetireExtV22{layout_digest, 1ULL, make_uuid(999U)};
      target = compute_gc_target_v22_physical_layout(
          cell_uuid, *gp.layout_retire_ext, gp.blake3_proof);
    } else {
      target = compute_gc_target_v21_logical(
          cluster_uuid, scope.authority_scope_id, gp.tombstone_seq,
          gp.blake3_proof);
    }
    gp.quorum_cert = {QuorumCertKind::cft_single,
                      tag,
                      2U,
                      0U,
                      cluster_uuid,
                      cell_uuid,
                      scope.authority_scope_id,
                      5ULL,
                      2ULL,
                      71ULL,
                      1ULL,
                      authority->resolved_voter_config().config_digest,
                      {},
                      target,
                      {}};
    gp.quorum_cert.signers = {
        sign_quorum_cert_entry(gp.quorum_cert, voters[0].node_id,
                               voters[0].key_epoch, kQuorumRoleOld,
                               voters[0].ed25519_seed)
            .value(),
        sign_quorum_cert_entry(gp.quorum_cert, voters[1].node_id,
                               voters[1].key_epoch, kQuorumRoleOld,
                               voters[1].ed25519_seed)
            .value()};
    return gp;
  }
};

// Part 1: R-01..R-07 (GF(2^8), ISA-L/SIMD, 720 orders, 196,860 masks, residual
// rank det=0x05/0, R_repair/T_repair_min, HFPR/HFPX/HFWR/HFPC/durability).
[[nodiscard]] std::vector<OracleReport> run_oracles_r01_to_r07();

// Part 2: R-08..R-15 + TSan stress (3/3/2 & 5/1/1/1 domain overload, 9-phase
// HFPT crash matrix & CELL_MOVE, compact-stride 6-cond APPEND_Q/DROP_Q, 1M
// paged roster & 2^K federation, sparse 65,536 opcodes & 0x0E3F lattice,
// model_w6_certificate.json, advisor truth/port & TSan stress).
[[nodiscard]] std::vector<OracleReport> run_oracles_r08_to_r15(
    const std::filesystem::path& repo_root);

}  // namespace harnessfs::raid::w6_gate
