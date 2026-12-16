#include <harnessfs/raid/layout/layout.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raid/codec/product_erasure_codec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-004 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(Byte tag) {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>(tag + i);
  }
  return u;
}

Digest256 make_digest(Byte tag) {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) {
    d[i] = static_cast<Byte>(tag + i * 3U + 1U);
  }
  return d;
}

std::array<Byte, 32> make_seed(Byte tag) {
  std::array<Byte, 32> s{};
  for (std::size_t i = 0U; i != s.size(); ++i) {
    s[i] = static_cast<Byte>(tag ^ static_cast<Byte>(0x5AU + i * 7U));
  }
  return s;
}

Bytes str_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

std::string to_hex(std::span<const Byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (const Byte b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

void rewrite_frame_crc(Bytes& framed) {
  HFS_CHECK(framed.size() >= 16U);
  const std::uint32_t crc = platform::crypto::crc32c(
      std::span<const Byte>(framed.data(), framed.size() - 4U));
  for (unsigned i = 0U; i != 4U; ++i) {
    framed[framed.size() - 4U + i] =
        static_cast<Byte>((crc >> (i * 8U)) & 0xFFU);
  }
}

void test_r09_golden_vectors_and_hfpx_mutations() {
  const auto geom_res = ProductGeometryDescriptor::from_axis_bits(
      std::array<std::uint8_t, 2>{2U, 2U},
      std::array<std::uint8_t, 2>{1U, 1U}, 65536U, kProductOnlyMask);
  HFS_CHECK(geom_res.has_value());
  const auto& geom_4x4 = geom_res.value();
  HFS_CHECK(to_hex(geom_4x4.geometry_id()) ==
            "d31f05aeb16dae5283015151d0cb574310e9626aa877244a760838161c849d14");

  const Bytes sample_data = str_bytes("HarnessFS-v2.2-Product-Stripe-Payload");
  const std::array<std::pair<std::string_view, std::string_view>, 2> dom_path{
      {{"az", "az-1"}, {"rack", "r-01"}}};
  const Digest256 dom_dig = compute_hfs_domain_path_digest(dom_path);

  const Digest256 shard_root = compute_hfpx_merkle_parent(
      1U, 0U, compute_hfpx_shard_leaf(0U, sample_data),
      compute_hfpx_shard_leaf(1U, sample_data));
  const Digest256 place_root = compute_hfpx_placement_parent(
      1U, 0U,
      compute_hfpx_placement_leaf(0U, 101ULL, make_uuid(0x70), make_uuid(0x71),
                                  1ULL, dom_dig),
      compute_hfpx_placement_leaf(1U, 102ULL, make_uuid(0x72), make_uuid(0x73),
                                  1ULL, dom_dig));
  const Digest256 mem_root = compute_hfs_membership_root(
      make_uuid(0x09), 3ULL, compute_hfs_roster_page_digest(sample_data));

  LiveStripeFreshnessContext freshness{};
  freshness.cluster_uuid = make_uuid(0x01);
  freshness.authority_scope_id = make_digest(0x02);
  freshness.cell_uuid = make_uuid(0x09);
  freshness.live_authority_epoch = 5ULL;
  freshness.live_allocation_gen = 2ULL;
  freshness.live_placement_epoch = 3ULL;
  freshness.expected_membership_root = mem_root;

  const auto hfpx_res = build_validated_hfpx_layout_v22(
      geom_4x4, freshness, HfpxContainerKind::single_object, make_digest(0x44),
      1ULL, 0ULL, 0ULL, sample_data.size(), 7ULL,
      compute_hfpx_logical_content_digest(sample_data), Digest256{}, shard_root,
      place_root);
  HFS_CHECK(hfpx_res.has_value());
  const auto& hfpx = hfpx_res.value();

  const auto layout_id = compute_hfpx_layout_digest(hfpx);
  HFS_CHECK(layout_id.has_value());
  HFS_CHECK(to_hex(layout_id.value()) ==
            "0492c4262db2d2c8f6b7c977547a80b4269a6ec8ad0b459a69153d7d0ac9354b");

  const auto hfpx_wire = encode_hfpx_v22(hfpx);
  HFS_CHECK(hfpx_wire.has_value() &&
            hfpx_wire.value().size() == kHfpxV22FrameSize);
  HFS_CHECK(decode_hfpx_v22(hfpx_wire.value()).value() == hfpx);

  // Non-zero reserved padding in HFPX wire frame must fail with noncanonical.
  {
    Bytes nz_px = hfpx_wire.value();
    nz_px[12U + 75U] = 0x01U;
    rewrite_frame_crc(nz_px);
    HFS_CHECK(decode_hfpx_v22(nz_px).error().code == FormatErrc::noncanonical);
  }

  // Golden HFPC packed_index_root vector.
  PackedContainerV22 hfpc{
      kProductRaidV22Version,
      make_digest(0x55),
      9ULL * 65536ULL,
      {{make_digest(0x56), 1ULL, 0ULL, 4096ULL, 0ULL, make_digest(0x57)},
       {make_digest(0x58), 2ULL, 8192ULL, 4096ULL, 4096ULL,
        make_digest(0x59)}}};
  const auto packed_root =
      compute_hfpx_packed_index_root(hfpc.entries, hfpc.stripe_capacity_bytes);
  HFS_CHECK(packed_root.has_value());
  HFS_CHECK(to_hex(packed_root.value()) ==
            "89553c0dff068b5e4d0132a32d496430c761ded2f5bdd6e1bb5b3431e4bcb177");

  // Golden HFWR v2.2 signing digest vector (260 B payload / 276 B framed).
  const auto node_seed = make_seed(0x44);
  ProductWriteReceiptV22 hfwr_u{
      kProductRaidV22Version,
      kProductOnlyMask,
      hfpx.cluster_uuid,
      hfpx.authority_scope_id,
      hfpx.cell_uuid,
      layout_id.value(),
      hfpx.placement_epoch,
      4U,
      {0U, 1U, 0U, 0U, 0U, 0U},
      geom_4x4.shard_bytes(),
      compute_hfpx_shard_leaf(4U, sample_data),
      make_uuid(0x71),
      104ULL,
      1ULL,
      {}};
  const auto sig_dig = hfwr_v22_signing_digest(hfwr_u);
  HFS_CHECK(sig_dig.has_value());
  HFS_CHECK(to_hex(sig_dig.value()) ==
            "35b7626bbc505c5dcd32df6cb5b80b9c6ba037ed5bf54ccb936299182d9b3a1e");
  const auto signed_hfwr = sign_hfwr_v22(hfwr_u, node_seed);
  HFS_CHECK(signed_hfwr.has_value());
  const auto hfwr_frame = encode_hfwr_v22(signed_hfwr.value());
  HFS_CHECK(hfwr_frame.has_value() && hfwr_frame.value().size() == 276U);

  // Single-field HFPX mutations must alter layout_digest or fail validation.
  {
    auto m = hfpx;
    m.allocation_gen += 1ULL;
    const auto d = compute_hfpx_layout_digest(m);
    HFS_CHECK(d.has_value() && d.value() != layout_id.value());
  }
  {
    auto m = hfpx;
    m.authority_epoch += 1ULL;
    const auto d = compute_hfpx_layout_digest(m);
    HFS_CHECK(d.has_value() && d.value() != layout_id.value());
  }
  {
    // single_object with non-zero packed_index_root is noncanonical.
    const auto bad = build_validated_hfpx_layout_v22(
        geom_4x4, freshness, HfpxContainerKind::single_object,
        make_digest(0x44), 1ULL, 0ULL, 0ULL, sample_data.size(), 7ULL,
        compute_hfpx_logical_content_digest(sample_data), packed_root.value(),
        shard_root, place_root);
    HFS_CHECK(!bad.has_value());
  }
  {
    // packed_container_hfpc with zero packed_index_root or non-zero offset fails.
    const auto bad1 = build_validated_hfpx_layout_v22(
        geom_4x4, freshness, HfpxContainerKind::packed_container_hfpc,
        make_digest(0x55), 1ULL, 0ULL, 0ULL, sample_data.size(), 7ULL,
        compute_hfpx_logical_content_digest(sample_data), Digest256{},
        shard_root, place_root);
    HFS_CHECK(!bad1.has_value());
    const auto bad2 = build_validated_hfpx_layout_v22(
        geom_4x4, freshness, HfpxContainerKind::packed_container_hfpc,
        make_digest(0x55), 1ULL, 0ULL, 4096ULL, sample_data.size(), 7ULL,
        compute_hfpx_logical_content_digest(sample_data), packed_root.value(),
        shard_root, place_root);
    HFS_CHECK(!bad2.has_value());
  }
  {
    // logical_bytes exceeding D * B_shard fails geometry cross-check.
    const auto too_large = build_validated_hfpx_layout_v22(
        geom_4x4, freshness, HfpxContainerKind::single_object,
        make_digest(0x44), 1ULL, 0ULL, 0ULL,
        geom_4x4.metrics().stripe_data_bytes + 1ULL, 7ULL,
        compute_hfpx_logical_content_digest(sample_data), Digest256{},
        shard_root, place_root);
    HFS_CHECK(!too_large.has_value());
  }
}

void test_merkle_trees_and_hfpc_packed_containers() {
  const auto geom = ProductGeometryDescriptor::from_axis_bits(
                        std::array<std::uint8_t, 2>{2U, 2U},
                        std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                        .value();
  const std::uint64_t cap = geom.metrics().stripe_data_bytes;  // 9 * 4096

  // Pack 4 distinct objects with 4096 B alignment into one HFPC COLD stripe.
  HfpcPackedContainerBuilderV22 builder(make_digest(0xC0), cap);
  std::vector<Bytes> payloads;
  for (std::uint32_t i = 0U; i != 4U; ++i) {
    Bytes ext(1500U + i * 333U);
    for (std::size_t b = 0U; b != ext.size(); ++b) {
      ext[b] = static_cast<Byte>((i * 53U + b * 17U) & 0xFFU);
    }
    const auto e = builder.append_extent(
        make_digest(static_cast<Byte>(0xD0U + i)), 10ULL + i, i * 8192ULL, ext,
        4096ULL);
    HFS_CHECK(e.has_value());
    HFS_CHECK((e.value().stripe_offset % 4096ULL) == 0ULL);
    payloads.push_back(std::move(ext));
  }

  // Duplicate extent key must be rejected.
  HFS_CHECK(builder
                .append_extent(make_digest(0xD0), 10ULL, 0ULL, payloads[0],
                               4096ULL)
                .error()
                .code == PortErrc::already_exists);

  // Overflowing stripe capacity must be rejected without corrupting builder.
  Bytes huge(static_cast<std::size_t>(cap), 0xABU);
  HFS_CHECK(builder
                .append_extent(make_digest(0xEF), 1ULL, 0ULL, huge, 4096ULL)
                .error()
                .code == PortErrc::no_space);

  const auto packed_out = builder.finalize();
  HFS_CHECK(packed_out.has_value());
  HFS_CHECK(packed_out.value().container.entries.size() == 4U);
  const auto decoded_hfpc =
      decode_hfpc_v22(packed_out.value().encoded_hfpc_frame);
  HFS_CHECK(decoded_hfpc.has_value() &&
            decoded_hfpc.value() == packed_out.value().container);

  // Encode packed stripe via ProductErasureCodecV22 -> build Shard Merkle Tree.
  ProductErasureCodecV22 codec;
  const auto enc = codec.encode_product_stripe(
      geom.wire(), packed_out.value().stripe_logical_payload);
  HFS_CHECK(enc.has_value() && enc.value().size() == 16U);

  const auto shard_tree =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(geom, enc.value());
  HFS_CHECK(shard_tree.has_value());
  HFS_CHECK(shard_tree.value().leaf_count() == 16U &&
            shard_tree.value().height() == 4U);

  for (std::uint32_t f = 0U; f != 16U; ++f) {
    const auto proof = shard_tree.value().build_inclusion_proof(f);
    HFS_CHECK(proof.has_value());
    HFS_CHECK(CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
        proof.value(), shard_tree.value().root()));

    // Mutate sibling digest, leaf_index, or domain -> proof must fail.
    auto bad_sib = proof.value();
    bad_sib.sibling_digests[1][0] ^= 0x01U;
    HFS_CHECK(!CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
        bad_sib, shard_tree.value().root()));

    auto bad_dom = proof.value();
    bad_dom.domain = MerkleTreeDomainKind::placement_merkle;
    HFS_CHECK(!CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
        bad_dom, shard_tree.value().root()));
  }

  // Non-power-of-two leaf counts must be rejected.
  std::vector<Digest256> three_leaves(3U, make_digest(0x11));
  HFS_CHECK(!CanonicalBinaryMerkleTreeV22::from_leaves(
      MerkleTreeDomainKind::shard_merkle, three_leaves));

  // Verify independent extent extraction for all 4 packed objects.
  for (std::uint32_t i = 0U; i != 4U; ++i) {
    const auto extracted = extract_verified_hfpc_extent(
        packed_out.value().container, packed_out.value().packed_index_root,
        packed_out.value().stripe_logical_payload,
        make_digest(static_cast<Byte>(0xD0U + i)), 10ULL + i, i * 8192ULL);
    HFS_CHECK(extracted.has_value() && extracted.value() == payloads[i]);
  }

  // Corrupted stripe bytes or wrong packed_index_root must fail checksum.
  Bytes corrupted_stripe = packed_out.value().stripe_logical_payload;
  corrupted_stripe[4100] ^= 0xFFU;
  HFS_CHECK(extract_verified_hfpc_extent(
                packed_out.value().container,
                packed_out.value().packed_index_root, corrupted_stripe,
                make_digest(0xD1), 11ULL, 8192ULL)
                .error()
                .code == PortErrc::checksum_mismatch);
  HFS_CHECK(extract_verified_hfpc_extent(
                packed_out.value().container, make_digest(0xFE),
                packed_out.value().stripe_logical_payload, make_digest(0xD0),
                10ULL, 0ULL)
                .error()
                .code == PortErrc::checksum_mismatch);
}

void test_hfwr_v22_complete_publication_and_attack_rejections() {
  const auto geom = ProductGeometryDescriptor::from_axis_bits(
                        std::array<std::uint8_t, 2>{2U, 2U},
                        std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                        .value();
  const std::uint32_t n_c = geom.total_positions();  // 16

  Bytes logical_data(20000U);
  for (std::size_t i = 0U; i != logical_data.size(); ++i) {
    logical_data[i] = static_cast<Byte>((i * 29U + 7U) & 0xFFU);
  }
  ProductErasureCodecV22 codec;
  const auto enc_shards =
      codec.encode_product_stripe(geom.wire(), logical_data).value();
  const Digest256 logical_dig =
      compute_hfpx_logical_content_digest(logical_data);
  const auto shard_tree =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(geom, enc_shards)
          .value();

  const Uuid cluster_uuid = make_uuid(0x10);
  const Digest256 auth_scope = make_digest(0x20);
  const Uuid cell_uuid = make_uuid(0x30);
  const AuthorityScope key_scope{cluster_uuid, cell_uuid, auth_scope};

  // Build 16 certified placement targets & register 16 KeyRole::node_receipt keys.
  NodeReceiptSignerRegistry signer_reg;
  PagedProductLayoutStoreV22 store(cluster_uuid, auth_scope);
  std::vector<ProductShardPlacementTargetV22> targets(n_c);
  std::vector<std::array<Byte, 32>> node_seeds(n_c);

  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const auto coord = geom.coord_from_flat_index(f).value();
    const std::string rack = "rack-" + std::to_string(coord[0]);
    const std::string az = "az-" + std::to_string(coord[1]);
    const std::array<std::pair<std::string_view, std::string_view>, 2> dpath{
        {{"az", az}, {"rack", rack}}};

    ProductShardPlacementTargetV22 t{};
    t.flat_index = f;
    t.axis_coordinates = coord;
    t.node_id = 200ULL + f;
    t.device_uuid = make_uuid(static_cast<Byte>(0x40U + f));
    t.device_incarnation = make_uuid(static_cast<Byte>(0x60U + f));
    t.key_epoch = 1ULL;
    t.domain_path_digest = compute_hfs_domain_path_digest(dpath);
    targets[f] = t;

    node_seeds[f] = make_seed(static_cast<Byte>(0x80U + f));
    const auto kp = platform::crypto::ed25519_from_seed(node_seeds[f]).value();
    HFS_CHECK(signer_reg
                  .register_signer_key(
                      t.node_id, t.key_epoch, KeyRole::node_receipt, key_scope,
                      kp.public_key, make_digest(static_cast<Byte>(0xA0U + f)))
                  .ok());
    store.configure_node_seal_credential(
        f, {t.node_id, t.key_epoch, t.device_incarnation, node_seeds[f]});
  }

  const auto place_tree =
      CanonicalBinaryMerkleTreeV22::from_placement_targets(geom, targets)
          .value();

  LiveStripeFreshnessContext freshness{};
  freshness.cluster_uuid = cluster_uuid;
  freshness.authority_scope_id = auth_scope;
  freshness.cell_uuid = cell_uuid;
  freshness.live_authority_epoch = 11ULL;
  freshness.live_allocation_gen = 2ULL;
  freshness.live_placement_epoch = 4ULL;
  freshness.expected_membership_root = make_digest(0xEE);

  const auto live_hfpx =
      build_validated_hfpx_layout_v22(
          geom, freshness, HfpxContainerKind::single_object, make_digest(0x99),
          1ULL, 0ULL, 0ULL, logical_data.size(), 9ULL, logical_dig, Digest256{},
          shard_tree.root(), place_tree.root())
          .value();
  const Digest256 live_ldig = compute_hfpx_layout_digest(live_hfpx).value();

  // Stage & seal all 16 shards and build candidate receipts + Merkle proofs.
  std::vector<ReceiptCandidateWithProofsV22> candidates(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{
        cell_uuid, live_ldig, f, freshness.live_placement_epoch,
        freshness.live_allocation_gen};
    HFS_CHECK(
        store.stage_product_shard(addr, geom.wire(), enc_shards[f]).ok());
    const auto sealed =
        store.seal_product_shard(addr, geom.wire(), enc_shards[f]);
    HFS_CHECK(sealed.has_value());
    // Re-staging an already sealed immutable shard must fail.
    HFS_CHECK(store.stage_product_shard(addr, geom.wire(), enc_shards[f])
                  .error()
                  .code == PortErrc::already_exists);

    candidates[f].framed_hfwr = encode_hfwr_v22(sealed.value()).value();
    HFS_CHECK(candidates[f].framed_hfwr.size() == 276U);
    candidates[f].shard_merkle_proof =
        shard_tree.build_inclusion_proof(f).value();
    candidates[f].placement_merkle_proof =
        place_tree.build_inclusion_proof(f).value();
    candidates[f].expected_target = targets[f];
  }

  // 1. Positive complete N_c = 16 publication succeeds and stays <= 1 KiB.
  const auto bundle_res = verify_and_bundle_complete_stripe_receipts_v22(
      geom, live_hfpx, freshness, signer_reg, candidates);
  HFS_CHECK(bundle_res.has_value());
  const auto& bundle = bundle_res.value();
  HFS_CHECK(bundle.commit_root.distinct_receipt_count == 16U);
  HFS_CHECK(bundle.raft_root_only_command_frame.size() == 452U);
  HFS_CHECK(bundle.raft_root_only_command_frame.size() <=
            kMaxRaftRootOnlyPublishBytes);

  const auto decoded_cmd = decode_raft_locator_publish_command_v22(
      bundle.raft_root_only_command_frame);
  HFS_CHECK(decoded_cmd.has_value());
  HFS_CHECK(decoded_cmd.value().layout == live_hfpx);
  HFS_CHECK(decoded_cmd.value().layout_digest == live_ldig);
  HFS_CHECK(decoded_cmd.value().receipt_merkle_root ==
            bundle.commit_root.receipt_merkle_root);

  // 2. Reject legacy v2.1 HFWR frame (major=2, minor=1, 264 B payload) fail-closed!
  {
    auto legacy_cand = candidates[4];
    legacy_cand.framed_hfwr =
        detail::encode_frame(kHfwrMagic, {2, 1}, Bytes(264U, 0x21U));
    const auto r = verify_framed_hfwr_receipt_v22(geom, live_hfpx, freshness,
                                                  signer_reg, legacy_cand);
    HFS_CHECK(!r.has_value() &&
              r.error().code == PortErrc::unsupported_feature);
  }

  // 3. Reject degraded under-protected publication (< N_c: 15 of 16 receipts)!
  {
    std::vector<ReceiptCandidateWithProofsV22> under(candidates.begin(),
                                                     candidates.end() - 1);
    const auto r = verify_and_bundle_complete_stripe_receipts_v22(
        geom, live_hfpx, freshness, signer_reg, under);
    HFS_CHECK(!r.has_value() &&
              r.error().code == PortErrc::insufficient_shards);
    HFS_CHECK(store
                  .publish_product_locator_root(
                      bundle.commit_root,
                      std::span<const ProductWriteReceiptV22>(
                          bundle.ordered_receipts.data(), 15U))
                  .error()
                  .code == PortErrc::insufficient_shards);
  }

  // 4. Reject duplicate-coordinate inflation (16 receipts with duplicate flat=4)!
  {
    auto dup_cands = candidates;
    dup_cands[15] = candidates[4];
    const auto r = verify_and_bundle_complete_stripe_receipts_v22(
        geom, live_hfpx, freshness, signer_reg, dup_cands);
    HFS_CHECK(!r.has_value() && r.error().code == PortErrc::replay_detected);
  }

  // 5. Reject interrupted-staging stale allocation_gen replay (V22-GRILL-R2-29)!
  {
    auto bumped_freshness = freshness;
    bumped_freshness.live_allocation_gen = 3ULL;
    const auto bumped_hfpx =
        build_validated_hfpx_layout_v22(
            geom, bumped_freshness, HfpxContainerKind::single_object,
            make_digest(0x99), 1ULL, 0ULL, 0ULL, logical_data.size(), 9ULL,
            logical_dig, Digest256{}, shard_tree.root(), place_tree.root())
            .value();
    // Replay old allocation_gen=2 receipts against bumped allocation_gen=3 HFPX.
    const auto r = verify_and_bundle_complete_stripe_receipts_v22(
        geom, bumped_hfpx, bumped_freshness, signer_reg, candidates);
    HFS_CHECK(!r.has_value() && r.error().code == PortErrc::stale_epoch);

    // Also reject live_hfpx (gen=2) when live authority context moved to gen=3.
    const auto r2 = verify_framed_hfwr_receipt_v22(
        geom, live_hfpx, bumped_freshness, signer_reg, candidates[0]);
    HFS_CHECK(!r2.has_value() && r2.error().code == PortErrc::stale_epoch);
  }

  // 6. Reject axis_coordinates <-> flat_index bijection mismatch even when signed!
  {
    ProductWriteReceiptV22 forged = bundle.ordered_receipts[4];
    forged.axis_coordinates = {3U, 0U, 0U, 0U, 0U, 0U};  // flat=3 != 4!
    forged.ed25519_signature = {};
    const auto signed_forged = sign_hfwr_v22(forged, node_seeds[4]).value();
    auto bad_coord_cand = candidates[4];
    bad_coord_cand.framed_hfwr = encode_hfwr_v22(signed_forged).value();
    const auto r = verify_framed_hfwr_receipt_v22(
        geom, live_hfpx, freshness, signer_reg, bad_coord_cand);
    HFS_CHECK(!r.has_value() &&
              r.error().code == PortErrc::invalid_argument);
  }

  // 7. Reject stale device_incarnation after disk replacement!
  {
    auto stale_inc = candidates[2];
    stale_inc.expected_target.device_incarnation = make_uuid(0xFE);
    const auto r = verify_framed_hfwr_receipt_v22(geom, live_hfpx, freshness,
                                                  signer_reg, stale_inc);
    HFS_CHECK(!r.has_value() &&
              r.error().code == PortErrc::permission_denied);
  }

  // 8. Reject wrong KeyRole (consensus_voter signing HFWR) & revoked receipt key!
  {
    const auto voter_seed = make_seed(0xEE);
    const auto voter_kp =
        platform::crypto::ed25519_from_seed(voter_seed).value();
    HFS_CHECK(signer_reg
                  .register_signer_key(targets[0].node_id, 2ULL,
                                       KeyRole::consensus_voter, key_scope,
                                       voter_kp.public_key, make_digest(0xFD))
                  .ok());
    ProductWriteReceiptV22 wrong_role = bundle.ordered_receipts[0];
    wrong_role.signer_key_epoch = 2ULL;
    wrong_role.ed25519_signature = {};
    const auto signed_wr = sign_hfwr_v22(wrong_role, voter_seed).value();
    auto wr_cand = candidates[0];
    wr_cand.framed_hfwr = encode_hfwr_v22(signed_wr).value();
    wr_cand.expected_target.key_epoch = 2ULL;
    // Recompute placement tree so placement proof passes and reaches key-role check!
    auto mod_targets = targets;
    mod_targets[0].key_epoch = 2ULL;
    const auto mod_ptree =
        CanonicalBinaryMerkleTreeV22::from_placement_targets(geom, mod_targets)
            .value();
    auto mod_hfpx = live_hfpx;
    mod_hfpx.placement_root = mod_ptree.root();
    const Digest256 mod_ldig = compute_hfpx_layout_digest(mod_hfpx).value();
    ProductWriteReceiptV22 wrong_role2 = signed_wr;
    wrong_role2.layout_digest = mod_ldig;
    wrong_role2.ed25519_signature = {};
    const auto signed_wr2 = sign_hfwr_v22(wrong_role2, voter_seed).value();
    wr_cand.framed_hfwr = encode_hfwr_v22(signed_wr2).value();
    wr_cand.placement_merkle_proof = mod_ptree.build_inclusion_proof(0U).value();

    const auto r = verify_framed_hfwr_receipt_v22(geom, mod_hfpx, freshness,
                                                  signer_reg, wr_cand);
    HFS_CHECK(!r.has_value() &&
              r.error().code == PortErrc::key_role_violation);

    // Revoke node 5's receipt key -> must reject with revoked_key!
    HFS_CHECK(
        signer_reg.revoke_key(make_digest(static_cast<Byte>(0xA0U + 5U))).ok());
    const auto rev_r = verify_framed_hfwr_receipt_v22(
        geom, live_hfpx, freshness, signer_reg, candidates[5]);
    HFS_CHECK(!rev_r.has_value() &&
              rev_r.error().code == PortErrc::revoked_key);
  }

  // 9. Publish into PagedProductLayoutStoreV22, test TSan concurrent reads, and
  // test HFGP v2.1 purpose_tag=6 physical layout retirement!
  HFS_CHECK(store
                .publish_product_locator_root(bundle.commit_root,
                                              bundle.ordered_receipts)
                .ok());

  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned iter = 0U; iter != 25U; ++iter) {
        const std::uint32_t f = (t * 4U + iter) % n_c;
        const ProductShardAddressV22 addr{
            cell_uuid, live_ldig, f, freshness.live_placement_epoch,
            freshness.live_allocation_gen};
        const auto sh = store.read_product_shard(addr);
        HFS_CHECK(sh.has_value() && sh.value() == enc_shards[f]);
        const auto loc = store.lookup_product_locator_root(
            live_hfpx.object_or_container_id, 1ULL, 0ULL);
        HFS_CHECK(loc.has_value() && loc.value().layout_digest == live_ldig);
        const auto recs = store.read_paged_receipts(live_ldig);
        HFS_CHECK(recs.has_value() && recs.value().size() == n_c);
      }
    });
  }
  for (auto& th : workers) th.join();

  // Configure 3-voter CFT authority on store and test HFGP v2.1 retirement.
  const auto v1_s = make_seed(0x11), v2_s = make_seed(0x22),
             v3_s = make_seed(0x33);
  const auto v1_kp = platform::crypto::ed25519_from_seed(v1_s).value();
  const auto v2_kp = platform::crypto::ed25519_from_seed(v2_s).value();
  const auto v3_kp = platform::crypto::ed25519_from_seed(v3_s).value();
  ResolvedVoterConfig vcfg{make_digest(0xB0),
                           {{101, 1, v1_kp.public_key, false},
                            {102, 1, v2_kp.public_key, false},
                            {103, 1, v3_kp.public_key, false}}};
  store.set_voter_config(vcfg);

  GcProofV21 gp_log{};
  gp_log.cluster_epoch = 11ULL;
  gp_log.frozen_seq = 100ULL;
  gp_log.target_content_id = live_hfpx.object_or_container_id;
  gp_log.target_generation = 1ULL;
  gp_log.grace_epoch = 10ULL;
  std::array<Digest256, 6> inv{};
  for (std::size_t i = 0U; i != 6U; ++i) {
    gp_log.ref_fences[i] = {105ULL + i, 0ULL};
    inv[i] = make_digest(static_cast<Byte>(0x30U + i));
  }
  gp_log.required_features = kProductOnlyMask;
  gp_log.cluster_uuid = cluster_uuid;
  gp_log.authority_scope_id = auth_scope;
  gp_log.tombstone_seq = 120ULL;
  gp_log.authority_config_digest = vcfg.config_digest;
  gp_log.typed_fence_root = compute_gc_typed_fence_root_from_inventories_v21(
      gp_log.frozen_seq, gp_log.ref_fences, inv);
  gp_log.blake3_proof = compute_gc_proof_v21_digest(gp_log);
  gp_log.quorum_cert = {QuorumCertKind::cft_single,
                        QuorumPurposeTag::gc_erase_v21_logical,
                        2U,
                        0U,
                        cluster_uuid,
                        cell_uuid,
                        auth_scope,
                        11ULL,
                        4ULL,
                        121ULL,
                        1ULL,
                        vcfg.config_digest,
                        {},
                        compute_gc_target_v21_logical(cluster_uuid, auth_scope,
                                                      gp_log.tombstone_seq,
                                                      gp_log.blake3_proof),
                        {}};
  gp_log.quorum_cert.signers = {
      sign_quorum_cert_entry(gp_log.quorum_cert, 101ULL, 1ULL, kQuorumRoleOld,
                             v1_s)
          .value(),
      sign_quorum_cert_entry(gp_log.quorum_cert, 102ULL, 1ULL, kQuorumRoleOld,
                             v2_s)
          .value()};

  const ProductShardAddressV22 target_addr{
      cell_uuid, live_ldig, 0U, freshness.live_placement_epoch,
      freshness.live_allocation_gen};

  // Logical purpose_tag=2 MUST be rejected for physical layout retirement!
  HFS_CHECK(store.erase_physical_layout({target_addr, gp_log}).error().code ==
            PortErrc::permission_denied);

  // Physical purpose_tag=6 for matching layout_digest MUST succeed!
  GcProofV21 gp_phys = gp_log;
  gp_phys.layout_retire_ext =
      PhysicalLayoutRetireExtV22{live_ldig, 10ULL, make_uuid(0xCC)};
  gp_phys.quorum_cert.purpose_tag =
      QuorumPurposeTag::gc_erase_v21_physical_layout;
  gp_phys.quorum_cert.target_digest = compute_gc_target_v22_physical_layout(
      cell_uuid, *gp_phys.layout_retire_ext, gp_phys.blake3_proof);
  gp_phys.quorum_cert.signers = {
      sign_quorum_cert_entry(gp_phys.quorum_cert, 101ULL, 1ULL, kQuorumRoleOld,
                             v1_s)
          .value(),
      sign_quorum_cert_entry(gp_phys.quorum_cert, 103ULL, 1ULL, kQuorumRoleOld,
                             v3_s)
          .value()};

  HFS_CHECK(store.erase_physical_layout({target_addr, gp_phys}).ok());
  HFS_CHECK(store.read_product_shard(target_addr).error().code ==
            PortErrc::not_found);
}

}  // namespace

int main() {
  test_r09_golden_vectors_and_hfpx_mutations();
  test_merkle_trees_and_hfpc_packed_containers();
  test_hfwr_v22_complete_publication_and_attack_rejections();
  std::printf("HRAID-004 T0 SUITE (R-09): ALL CHECKS PASSED\n");
  return 0;
}
