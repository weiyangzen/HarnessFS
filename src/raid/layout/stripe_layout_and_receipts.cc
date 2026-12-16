#include <harnessfs/raid/layout/stripe_layout_and_receipts.hpp>

#include <algorithm>
#include <utility>

namespace harnessfs::raid::layout {

namespace {

using format::Byte;
using format::Bytes;
using format::Digest256;
using format::FormatErrc;
using format::Uuid;
using format::w6::HfpxContainerKind;
using format::w6::ProductStripeLayoutV22;
using format::w6::ProductWriteReceiptV22;
using platform::ports::AuthorityScope;
using platform::ports::Ed25519PublicKey;
using platform::ports::KeyRole;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::ScopedKeyDescriptor;
using platform::ports::Status;
using platform::ports::w6::PhysicalLayoutEraseRequestV22;
using platform::ports::w6::ProductLocatorCommitRootV22;
using platform::ports::w6::ProductShardAddressV22;

PortErrc map_format_errc(FormatErrc code) noexcept {
  switch (code) {
    case FormatErrc::none:
      return PortErrc::none;
    case FormatErrc::unsupported_feature:
    case FormatErrc::unsupported_version:
      return PortErrc::unsupported_feature;
    case FormatErrc::checksum_mismatch:
      return PortErrc::checksum_mismatch;
    case FormatErrc::size_limit:
      return PortErrc::no_space;
    default:
      return PortErrc::corrupt_data;
  }
}

}  // namespace

Status NodeReceiptSignerRegistry::register_signer_key(
    std::uint64_t node_id, std::uint64_t key_epoch, KeyRole role,
    const AuthorityScope& scope, const Ed25519PublicKey& public_key,
    const Digest256& key_id) {
  if (node_id == 0ULL || key_epoch == 0ULL ||
      format::detail::all_zero(key_id) ||
      format::detail::all_zero(public_key)) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid node receipt signer key parameters");
  }
  std::lock_guard<std::mutex> lock(mu_);
  ScopedKeyDescriptor desc{key_id, role, key_epoch, public_key, scope};
  const auto st = role_registry_.register_key(desc);
  if (!st.ok()) return st;
  by_node_epoch_[{node_id, key_epoch}] = std::move(desc);
  return Status::success();
}

Status NodeReceiptSignerRegistry::revoke_key(const Digest256& key_id) {
  std::lock_guard<std::mutex> lock(mu_);
  return role_registry_.revoke_key(key_id);
}

Result<Ed25519PublicKey>
NodeReceiptSignerRegistry::resolve_active_receipt_signer(
    std::uint64_t node_id, std::uint64_t key_epoch,
    const Uuid& expected_cluster_uuid,
    const Uuid& expected_cell_uuid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_node_epoch_.find({node_id, key_epoch});
  if (it == by_node_epoch_.end()) {
    return Result<Ed25519PublicKey>::failure(
        PortErrc::unauthenticated,
        "unknown (signer_node_id, signer_key_epoch) in receipt signer registry");
  }
  const auto& desc = it->second;
  if (desc.scope.cluster_uuid != expected_cluster_uuid ||
      desc.scope.cell_uuid != expected_cell_uuid) {
    return Result<Ed25519PublicKey>::failure(
        PortErrc::permission_denied,
        "receipt signer key belongs to a different cluster or cell");
  }
  // Enforce strict 5-way key-role isolation (KeyRole::node_receipt ONLY) +
  // revocation check via KeyRoleRegistry.
  const auto role_st =
      role_registry_.verify_role(desc.key_id, KeyRole::node_receipt);
  if (!role_st.ok()) {
    return Result<Ed25519PublicKey>::failure(role_st.error());
  }
  return Result<Ed25519PublicKey>::success(desc.public_key);
}

Result<ProductStripeLayoutV22> build_validated_hfpx_layout_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const LiveStripeFreshnessContext& freshness,
    HfpxContainerKind container_kind, const Digest256& object_or_container_id,
    std::uint64_t object_generation, std::uint64_t stripe_index,
    std::uint64_t logical_offset, std::uint64_t logical_bytes,
    std::uint64_t layout_epoch, const Digest256& logical_content_digest,
    const Digest256& packed_index_root, const Digest256& shard_merkle_root,
    const Digest256& placement_root) {
  ProductStripeLayoutV22 x{};
  x.version = format::w6::kProductRaidV22Version;
  x.required_features = geometry.wire().required_features;
  x.cluster_uuid = freshness.cluster_uuid;
  x.authority_scope_id = freshness.authority_scope_id;
  x.cell_uuid = freshness.cell_uuid;
  x.container_kind = container_kind;
  x.object_or_container_id = object_or_container_id;
  x.object_generation = object_generation;
  x.stripe_index = stripe_index;
  x.logical_offset = logical_offset;
  x.logical_bytes = logical_bytes;
  x.authority_epoch = freshness.live_authority_epoch;
  x.allocation_gen = freshness.live_allocation_gen;
  x.layout_epoch = layout_epoch;
  x.placement_epoch = freshness.live_placement_epoch;
  x.geometry_id = geometry.geometry_id();
  x.logical_content_digest = logical_content_digest;
  x.packed_index_root = packed_index_root;
  x.shard_merkle_root = shard_merkle_root;
  x.placement_root = placement_root;
  x.membership_root = freshness.expected_membership_root;

  if (container_kind == HfpxContainerKind::packed_container_hfpc &&
      logical_offset != 0ULL) {
    return Result<ProductStripeLayoutV22>::failure(
        PortErrc::corrupt_data,
        "HFPC packed container HFPX layout requires logical_offset == 0");
  }
  if (const auto err = format::w6::validate_hfpx_v22(
          x, freshness.supported_features, freshness.committed_features);
      err.code != FormatErrc::none) {
    return Result<ProductStripeLayoutV22>::failure(
        map_format_errc(err.code), "HFPX v2.2 layout validation failed");
  }
  if (const auto gerr =
          format::w6::validate_hfpx_against_geometry(x, geometry.wire());
      gerr.code != FormatErrc::none) {
    return Result<ProductStripeLayoutV22>::failure(
        map_format_errc(gerr.code),
        "HFPX v2.2 layout incompatible with HFPR geometry");
  }
  return Result<ProductStripeLayoutV22>::success(std::move(x));
}

Result<ProductWriteReceiptV22> verify_framed_hfwr_receipt_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const ProductStripeLayoutV22& live_layout,
    const LiveStripeFreshnessContext& freshness,
    const NodeReceiptSignerRegistry& signer_registry,
    const ReceiptCandidateWithProofsV22& candidate) {
  // 1. Validate live HFPX freshness against live authority_epoch, allocation_gen,
  // placement_epoch, and membership_root (V22-GRILL-R2-29).
  if (const auto lerr = format::w6::validate_hfpx_v22(
          live_layout, freshness.supported_features,
          freshness.committed_features);
      lerr.code != FormatErrc::none) {
    return Result<ProductWriteReceiptV22>::failure(
        map_format_errc(lerr.code), "invalid live HFPX v2.2 layout");
  }
  if (const auto gerr = format::w6::validate_hfpx_against_geometry(
          live_layout, geometry.wire());
      gerr.code != FormatErrc::none) {
    return Result<ProductWriteReceiptV22>::failure(
        map_format_errc(gerr.code), "live HFPX geometry_id mismatch");
  }
  if (live_layout.cluster_uuid != freshness.cluster_uuid ||
      live_layout.authority_scope_id != freshness.authority_scope_id ||
      live_layout.cell_uuid != freshness.cell_uuid ||
      live_layout.authority_epoch != freshness.live_authority_epoch ||
      live_layout.allocation_gen != freshness.live_allocation_gen ||
      live_layout.placement_epoch != freshness.live_placement_epoch ||
      live_layout.membership_root != freshness.expected_membership_root) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::stale_epoch,
        "live HFPX layout fails authority_epoch / allocation_gen / membership freshness");
  }

  // 2. Strict wire decode on (magic='HFWR', major=2, minor=2, payload=260 B),
  // rejecting legacy v2.1 (264 B) fail-closed!
  const auto decoded_res = format::w6::decode_hfwr_v22(
      candidate.framed_hfwr, freshness.supported_features,
      freshness.committed_features);
  if (!decoded_res) {
    return Result<ProductWriteReceiptV22>::failure(
        map_format_errc(decoded_res.error().code),
        "HFWR v2.2 wire decode rejected (v2.1 or corrupt frame)");
  }
  if (candidate.framed_hfwr.size() != format::w6::kHfwrV22FrameSize) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::corrupt_data, "HFWR v2.2 frame length != 276 B");
  }
  const ProductWriteReceiptV22& receipt = decoded_res.value();

  // 3. Exact axis_coordinates <-> flat_index match & live layout_digest match
  // (rejecting interrupted-staging stale allocation_gen replays!).
  const auto live_ldigest = format::w6::compute_hfpx_layout_digest(live_layout);
  if (!live_ldigest) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::corrupt_data, "failed to compute live HFPX layout_digest");
  }
  if (receipt.layout_digest != live_ldigest.value()) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::stale_epoch,
        "HFWR layout_digest does not match live allocation_gen / authority_epoch HFPX");
  }
  const auto expected_flat = geometry.flat_index(receipt.axis_coordinates);
  if (!expected_flat || expected_flat.value() != receipt.flat_index) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::invalid_argument,
        "HFWR axis_coordinates <-> flat_index bijection mismatch");
  }
  if (const auto rel_err = format::w6::validate_hfwr_against_layout(
          receipt, geometry.wire(), live_layout);
      rel_err.code != FormatErrc::none) {
    return Result<ProductWriteReceiptV22>::failure(
        map_format_errc(rel_err.code),
        "HFWR fields mismatch live HFPX layout/geometry");
  }

  // 4. Certified placement target, device_incarnation & placement Merkle proof.
  const auto& tgt = candidate.expected_target;
  if (tgt.flat_index != receipt.flat_index ||
      tgt.axis_coordinates != receipt.axis_coordinates ||
      tgt.node_id != receipt.signer_node_id ||
      tgt.device_incarnation != receipt.device_incarnation ||
      tgt.key_epoch != receipt.signer_key_epoch) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::permission_denied,
        "HFWR signer/incarnation/key_epoch mismatches certified placement target");
  }
  const Digest256 expected_place_leaf = format::w6::compute_hfpx_placement_leaf(
      tgt.flat_index, tgt.node_id, tgt.device_uuid, tgt.device_incarnation,
      tgt.key_epoch, tgt.domain_path_digest);
  if (candidate.placement_merkle_proof.domain !=
          MerkleTreeDomainKind::placement_merkle ||
      candidate.placement_merkle_proof.leaf_index != receipt.flat_index ||
      candidate.placement_merkle_proof.total_leaves !=
          geometry.total_positions() ||
      candidate.placement_merkle_proof.leaf_digest != expected_place_leaf ||
      !CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
          candidate.placement_merkle_proof, live_layout.placement_root)) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::checksum_mismatch,
        "HFWR placement target failed Merkle inclusion against HFPX.placement_root");
  }

  // 5. Shard Merkle inclusion proof against HFPX.shard_merkle_root.
  if (candidate.shard_merkle_proof.domain !=
          MerkleTreeDomainKind::shard_merkle ||
      candidate.shard_merkle_proof.leaf_index != receipt.flat_index ||
      candidate.shard_merkle_proof.total_leaves != geometry.total_positions() ||
      candidate.shard_merkle_proof.leaf_digest != receipt.shard_leaf_digest ||
      !CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
          candidate.shard_merkle_proof, live_layout.shard_merkle_root)) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::checksum_mismatch,
        "HFWR shard_leaf_digest failed Merkle inclusion against HFPX.shard_merkle_root");
  }

  // 6. Non-revoked KeyRole::node_receipt Ed25519 signature verification (PLT-001).
  const auto pubkey_res = signer_registry.resolve_active_receipt_signer(
      receipt.signer_node_id, receipt.signer_key_epoch,
      live_layout.cluster_uuid, live_layout.cell_uuid);
  if (!pubkey_res) {
    return Result<ProductWriteReceiptV22>::failure(pubkey_res.error());
  }
  if (!format::w6::verify_hfwr_v22_signature(receipt, pubkey_res.value())) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::unauthenticated, "HFWR v2.2 Ed25519 signature invalid");
  }

  return Result<ProductWriteReceiptV22>::success(receipt);
}

Result<Bytes> encode_raft_locator_publish_command_v22(
    const ProductLocatorCommitRootV22& root, std::uint64_t supported_mask,
    std::uint64_t committed_mask) {
  if (const auto err = format::w6::validate_hfpx_v22(
          root.layout, supported_mask, committed_mask);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(map_format_errc(err.code),
                                  "invalid HFPX in Raft publish command");
  }
  const auto ldig = format::w6::compute_hfpx_layout_digest(root.layout);
  if (!ldig || ldig.value() != root.layout_digest ||
      format::detail::all_zero(root.receipt_merkle_root) ||
      root.distinct_receipt_count < 2U ||
      !geometry::is_power_of_two_u64(root.distinct_receipt_count)) {
    return Result<Bytes>::failure(
        PortErrc::invalid_argument,
        "invalid layout_digest, receipt_merkle_root, or receipt count in publish root");
  }

  Bytes framed = format::detail::encode_framed_with(
      kHflpPublishCmdMagic, format::w6::kProductRaidV22Version,
      kHflpPublishCmdPayloadSize, [&](format::Writer& w) {
        format::w6::write_hfpx_v22_payload(w, root.layout);
        w.fixed(root.layout_digest);
        w.fixed(root.receipt_merkle_root);
        w.u32(root.distinct_receipt_count);
      });
  if (framed.size() > kMaxRaftRootOnlyPublishBytes) {
    return Result<Bytes>::failure(
        PortErrc::no_space, "Raft publish command exceeds 1 KiB bound");
  }
  return Result<Bytes>::success(std::move(framed));
}

Result<ProductLocatorCommitRootV22> decode_raft_locator_publish_command_v22(
    std::span<const Byte> framed_cmd, std::uint64_t supported_mask,
    std::uint64_t committed_mask) {
  if (framed_cmd.size() > kMaxRaftRootOnlyPublishBytes) {
    return Result<ProductLocatorCommitRootV22>::failure(
        PortErrc::no_space, "Raft publish command exceeds 1 KiB bound");
  }
  const auto frame = format::detail::decode_frame(
      framed_cmd, kHflpPublishCmdMagic, {2, 2, 2}, kHflpPublishCmdPayloadSize);
  if (!frame || frame.value().payload.size() != kHflpPublishCmdPayloadSize) {
    return Result<ProductLocatorCommitRootV22>::failure(
        frame ? PortErrc::corrupt_data : map_format_errc(frame.error().code),
        "malformed HFLP Raft publish command frame");
  }
  const auto pay = frame.value().payload;
  const Bytes hfpx_frame = format::detail::encode_frame(
      format::w6::kHfpxMagic, format::w6::kProductRaidV22Version,
      pay.subspan(0U, format::w6::kHfpxV22PayloadSize));
  const auto decoded_hfpx =
      format::w6::decode_hfpx_v22(hfpx_frame, supported_mask, committed_mask);
  if (!decoded_hfpx) {
    return Result<ProductLocatorCommitRootV22>::failure(
        map_format_errc(decoded_hfpx.error().code),
        "invalid embedded HFPX in Raft publish command");
  }

  format::detail::Reader rd(pay.subspan(format::w6::kHfpxV22PayloadSize));
  ProductLocatorCommitRootV22 out{};
  out.layout = decoded_hfpx.value();
  if (!rd.fixed(out.layout_digest) || !rd.fixed(out.receipt_merkle_root) ||
      !rd.u32(out.distinct_receipt_count) || rd.remaining() != 0U) {
    return Result<ProductLocatorCommitRootV22>::failure(
        PortErrc::corrupt_data, "truncated HFLP Raft publish trailer");
  }
  const auto exp_ldig = format::w6::compute_hfpx_layout_digest(out.layout);
  if (!exp_ldig || exp_ldig.value() != out.layout_digest ||
      format::detail::all_zero(out.receipt_merkle_root) ||
      out.distinct_receipt_count < 2U ||
      !geometry::is_power_of_two_u64(out.distinct_receipt_count)) {
    return Result<ProductLocatorCommitRootV22>::failure(
        PortErrc::checksum_mismatch,
        "HFLP layout_digest or receipt count verification failed");
  }
  return Result<ProductLocatorCommitRootV22>::success(std::move(out));
}

Result<CompleteStripePublicationBundleV22>
verify_and_bundle_complete_stripe_receipts_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const ProductStripeLayoutV22& live_layout,
    const LiveStripeFreshnessContext& freshness,
    const NodeReceiptSignerRegistry& signer_registry,
    std::span<const ReceiptCandidateWithProofsV22> candidates) {
  const std::uint32_t n_c = geometry.total_positions();
  // V22-GRILL-R2-13: Degraded publication (< N_c) is unconditionally rejected!
  if (candidates.size() < n_c) {
    return Result<CompleteStripePublicationBundleV22>::failure(
        PortErrc::insufficient_shards,
        "V22-GRILL-R2-13 violation: degraded publication (< N_c receipts) forbidden");
  }
  if (candidates.size() > n_c) {
    return Result<CompleteStripePublicationBundleV22>::failure(
        PortErrc::replay_detected,
        "duplicate/excess receipt candidates supplied (> N_c)");
  }

  std::vector<std::uint8_t> seen_flat(n_c, 0U);
  std::vector<ProductWriteReceiptV22> ordered_receipts(n_c);
  std::vector<Bytes> ordered_frames(n_c);

  for (const auto& cand : candidates) {
    const auto verified = verify_framed_hfwr_receipt_v22(
        geometry, live_layout, freshness, signer_registry, cand);
    if (!verified) {
      return Result<CompleteStripePublicationBundleV22>::failure(
          verified.error());
    }
    const std::uint32_t fidx = verified.value().flat_index;
    if (fidx >= n_c || seen_flat[fidx] != 0U) {
      return Result<CompleteStripePublicationBundleV22>::failure(
          PortErrc::replay_detected,
          "duplicate-coordinate inflation detected in HFWR publication set");
    }
    seen_flat[fidx] = 1U;
    ordered_receipts[fidx] = verified.value();
    ordered_frames[fidx] = cand.framed_hfwr;
  }

  if (!std::all_of(seen_flat.begin(), seen_flat.end(),
                   [](std::uint8_t v) { return v == 1U; })) {
    return Result<CompleteStripePublicationBundleV22>::failure(
        PortErrc::insufficient_shards,
        "incomplete distinct coordinate coverage across 0..N_c-1");
  }

  const auto rtree = CanonicalBinaryMerkleTreeV22::from_encoded_receipt_frames(
      n_c, ordered_frames);
  if (!rtree) {
    return Result<CompleteStripePublicationBundleV22>::failure(rtree.error());
  }
  const auto ldigest = format::w6::compute_hfpx_layout_digest(live_layout);
  if (!ldigest) {
    return Result<CompleteStripePublicationBundleV22>::failure(
        PortErrc::corrupt_data, "failed to compute HFPX layout_digest");
  }

  CompleteStripePublicationBundleV22 bundle{};
  bundle.commit_root.layout = live_layout;
  bundle.commit_root.layout_digest = ldigest.value();
  bundle.commit_root.receipt_merkle_root =
      format::w6::compute_hfwr_receipt_merkle_root(ldigest.value(), n_c,
                                                   rtree.value().root());
  bundle.commit_root.distinct_receipt_count = n_c;

  const auto cmd_frame = encode_raft_locator_publish_command_v22(
      bundle.commit_root, freshness.supported_features,
      freshness.committed_features);
  if (!cmd_frame) {
    return Result<CompleteStripePublicationBundleV22>::failure(
        cmd_frame.error());
  }
  bundle.raft_root_only_command_frame = cmd_frame.value();
  bundle.ordered_receipts = std::move(ordered_receipts);
  bundle.ordered_receipt_frames = std::move(ordered_frames);
  return Result<CompleteStripePublicationBundleV22>::success(std::move(bundle));
}

// --- PagedProductLayoutStoreV22 ---

PagedProductLayoutStoreV22::PagedProductLayoutStoreV22(
    Uuid cluster_uuid, Digest256 authority_scope_id,
    std::optional<format::ResolvedVoterConfig> voter_config)
    : cluster_uuid_(cluster_uuid),
      authority_scope_id_(authority_scope_id),
      voter_config_(std::move(voter_config)) {}

void PagedProductLayoutStoreV22::configure_node_seal_credential(
    std::uint32_t flat_index, const NodeSealCredential& cred) {
  std::lock_guard<std::mutex> lock(mu_);
  creds_by_flat_[flat_index] = cred;
}

void PagedProductLayoutStoreV22::set_voter_config(
    format::ResolvedVoterConfig cfg) {
  std::lock_guard<std::mutex> lock(mu_);
  voter_config_ = std::move(cfg);
}

Status PagedProductLayoutStoreV22::stage_product_shard(
    const ProductShardAddressV22& address,
    const format::w6::ProductRaidGeometryV22& geometry,
    std::span<const Byte> shard_payload) {
  const auto desc =
      geometry::ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc) {
    return Status::failure(PortErrc::invalid_argument, desc.error().detail);
  }
  if (format::detail::all_zero(address.cell_uuid) ||
      format::detail::all_zero(address.layout_digest) ||
      address.placement_epoch == 0ULL || address.allocation_gen == 0ULL ||
      address.flat_index >= desc.value().total_positions() ||
      shard_payload.size() != desc.value().shard_bytes()) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid ProductShardAddressV22 or shard_payload");
  }

  std::lock_guard<std::mutex> lock(mu_);
  const ShardKey key{address.cell_uuid, address.layout_digest,
                     address.flat_index, address.placement_epoch,
                     address.allocation_gen};
  const auto it = shards_.find(key);
  if (it != shards_.end() && it->second.sealed) {
    return Status::failure(PortErrc::already_exists,
                           "immutable product shard already sealed");
  }
  shards_[key] = StagedOrSealedShard{
      Bytes(shard_payload.begin(), shard_payload.end()), false};
  return Status::success();
}

Result<ProductWriteReceiptV22> PagedProductLayoutStoreV22::seal_product_shard(
    const ProductShardAddressV22& address,
    const format::w6::ProductRaidGeometryV22& geometry,
    std::span<const Byte> shard_payload) {
  const auto desc_res =
      geometry::ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc_res) {
    return Result<ProductWriteReceiptV22>::failure(PortErrc::invalid_argument,
                                                   desc_res.error().detail);
  }
  const auto& desc = desc_res.value();
  if (format::detail::all_zero(address.cell_uuid) ||
      format::detail::all_zero(address.layout_digest) ||
      address.placement_epoch == 0ULL || address.allocation_gen == 0ULL ||
      address.flat_index >= desc.total_positions() ||
      shard_payload.size() != desc.shard_bytes()) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::invalid_argument, "invalid seal_product_shard arguments");
  }

  std::lock_guard<std::mutex> lock(mu_);
  const auto cred_it = creds_by_flat_.find(address.flat_index);
  if (cred_it == creds_by_flat_.end()) {
    return Result<ProductWriteReceiptV22>::failure(
        PortErrc::unauthenticated,
        "missing node receipt signing credential for flat_index");
  }
  const ShardKey key{address.cell_uuid, address.layout_digest,
                     address.flat_index, address.placement_epoch,
                     address.allocation_gen};
  shards_[key] = StagedOrSealedShard{
      Bytes(shard_payload.begin(), shard_payload.end()), true};

  ProductWriteReceiptV22 unsigned_r{};
  unsigned_r.version = format::w6::kProductRaidV22Version;
  unsigned_r.required_features = geometry.required_features;
  unsigned_r.cluster_uuid = cluster_uuid_;
  unsigned_r.authority_scope_id = authority_scope_id_;
  unsigned_r.cell_uuid = address.cell_uuid;
  unsigned_r.layout_digest = address.layout_digest;
  unsigned_r.placement_epoch = address.placement_epoch;
  unsigned_r.flat_index = address.flat_index;
  unsigned_r.axis_coordinates =
      desc.coord_from_flat_index(address.flat_index).value();
  unsigned_r.shard_bytes = desc.shard_bytes();
  unsigned_r.shard_leaf_digest =
      format::w6::compute_hfpx_shard_leaf(address.flat_index, shard_payload);
  unsigned_r.device_incarnation = cred_it->second.device_incarnation;
  unsigned_r.signer_node_id = cred_it->second.node_id;
  unsigned_r.signer_key_epoch = cred_it->second.key_epoch;

  const auto signed_r =
      format::w6::sign_hfwr_v22(unsigned_r, cred_it->second.ed25519_seed);
  if (!signed_r) {
    return Result<ProductWriteReceiptV22>::failure(
        map_format_errc(signed_r.error().code), "failed to sign HFWR v2.2");
  }
  return Result<ProductWriteReceiptV22>::success(signed_r.value());
}

Result<Bytes> PagedProductLayoutStoreV22::read_product_shard(
    const ProductShardAddressV22& address) const {
  std::lock_guard<std::mutex> lock(mu_);
  const ShardKey key{address.cell_uuid, address.layout_digest,
                     address.flat_index, address.placement_epoch,
                     address.allocation_gen};
  const auto it = shards_.find(key);
  if (it == shards_.end() || !it->second.sealed) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "sealed product shard not found");
  }
  return Result<Bytes>::success(it->second.payload);
}

Status PagedProductLayoutStoreV22::persist_packed_container(
    const format::w6::PackedContainerV22& container) {
  const auto enc = format::w6::encode_hfpc_v22(container);
  if (!enc) {
    return Status::failure(map_format_errc(enc.error().code),
                           "invalid HFPC packed container");
  }
  std::lock_guard<std::mutex> lock(mu_);
  containers_[container.container_id] = container;
  return Status::success();
}

Result<format::w6::PackedContainerV22>
PagedProductLayoutStoreV22::read_packed_container(
    const Digest256& container_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = containers_.find(container_id);
  if (it == containers_.end()) {
    return Result<format::w6::PackedContainerV22>::failure(
        PortErrc::not_found, "HFPC container not found");
  }
  return Result<format::w6::PackedContainerV22>::success(it->second);
}

Status PagedProductLayoutStoreV22::publish_product_locator_root(
    const ProductLocatorCommitRootV22& commit_root,
    std::span<const ProductWriteReceiptV22> full_receipts) {
  const auto cmd_frame = encode_raft_locator_publish_command_v22(commit_root);
  if (!cmd_frame) return Status::failure(cmd_frame.error());

  if (full_receipts.size() != commit_root.distinct_receipt_count) {
    return Status::failure(
        PortErrc::insufficient_shards,
        "publish_product_locator_root requires complete N_c distinct receipts");
  }

  const std::uint32_t n_c = commit_root.distinct_receipt_count;
  std::vector<std::uint8_t> seen(n_c, 0U);
  std::vector<ProductWriteReceiptV22> ordered(n_c);
  std::vector<Bytes> frames(n_c);

  for (const auto& r : full_receipts) {
    if (r.flat_index >= n_c || r.layout_digest != commit_root.layout_digest) {
      return Status::failure(
          PortErrc::stale_epoch,
          "receipt flat_index or layout_digest mismatch on publish");
    }
    if (seen[r.flat_index] != 0U) {
      return Status::failure(
          PortErrc::replay_detected,
          "duplicate flat_index in publish_product_locator_root");
    }
    const auto fw = format::w6::encode_hfwr_v22(r);
    if (!fw) {
      return Status::failure(map_format_errc(fw.error().code),
                             "invalid HFWR receipt in publish");
    }
    seen[r.flat_index] = 1U;
    ordered[r.flat_index] = r;
    frames[r.flat_index] = fw.value();
  }

  const auto rtree =
      CanonicalBinaryMerkleTreeV22::from_encoded_receipt_frames(n_c, frames);
  if (!rtree) return Status::failure(rtree.error());
  const Digest256 expected_rmr = format::w6::compute_hfwr_receipt_merkle_root(
      commit_root.layout_digest, n_c, rtree.value().root());
  if (expected_rmr != commit_root.receipt_merkle_root) {
    return Status::failure(PortErrc::checksum_mismatch,
                           "receipt_merkle_root mismatch against full receipts");
  }

  std::lock_guard<std::mutex> lock(mu_);
  if (commit_root.layout.container_kind ==
          HfpxContainerKind::packed_container_hfpc &&
      containers_.find(commit_root.layout.object_or_container_id) ==
          containers_.end()) {
    return Status::failure(
        PortErrc::not_found,
        "cannot publish HFPC locator before persisting packed container");
  }
  const LocatorKey lkey{commit_root.layout.object_or_container_id,
                        commit_root.layout.object_generation,
                        commit_root.layout.stripe_index};
  published_roots_[lkey] = commit_root;
  paged_receipts_[commit_root.layout_digest] = std::move(ordered);
  return Status::success();
}

Result<ProductLocatorCommitRootV22>
PagedProductLayoutStoreV22::lookup_product_locator_root(
    const Digest256& object_or_container_id, std::uint64_t object_generation,
    std::uint64_t stripe_index) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = published_roots_.find(
      {object_or_container_id, object_generation, stripe_index});
  if (it == published_roots_.end()) {
    return Result<ProductLocatorCommitRootV22>::failure(
        PortErrc::not_found, "published HFPX locator root not found");
  }
  return Result<ProductLocatorCommitRootV22>::success(it->second);
}

Result<std::vector<ProductWriteReceiptV22>>
PagedProductLayoutStoreV22::read_paged_receipts(
    const Digest256& layout_digest) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = paged_receipts_.find(layout_digest);
  if (it == paged_receipts_.end()) {
    return Result<std::vector<ProductWriteReceiptV22>>::failure(
        PortErrc::not_found, "paged HFWR receipts not found for layout_digest");
  }
  return Result<std::vector<ProductWriteReceiptV22>>::success(it->second);
}

Status PagedProductLayoutStoreV22::erase_physical_layout(
    const PhysicalLayoutEraseRequestV22& request) {
  // V22-GRILL-R2-23: Physical layout retirement requires HFGP v2.1
  // purpose_tag == 6 (gc_erase_v21_physical_layout) binding exact cell_uuid
  // and layout_digest (rejecting logical purpose_tag == 2!).
  const auto& gp = request.gc_proof_v21;
  if (gp.quorum_cert.purpose_tag !=
          format::QuorumPurposeTag::gc_erase_v21_physical_layout ||
      !gp.layout_retire_ext.has_value()) {
    return Status::failure(
        PortErrc::permission_denied,
        "physical layout retirement requires HFGP v2.1 purpose_tag=6");
  }
  if (const auto err = format::w6::validate_gc_proof_v21(gp);
      err.code != FormatErrc::none) {
    return Status::failure(map_format_errc(err.code),
                           "HFGP v2.1 physical layout proof invalid");
  }
  if (gp.quorum_cert.cell_uuid != request.address.cell_uuid ||
      gp.layout_retire_ext->layout_digest != request.address.layout_digest) {
    return Status::failure(
        PortErrc::permission_denied,
        "HFGP v2.1 physical layout proof does not match target layout_digest");
  }

  std::lock_guard<std::mutex> lock(mu_);
  if (voter_config_.has_value()) {
    const Digest256 target = format::w6::compute_gc_target_v22_physical_layout(
        gp.quorum_cert.cell_uuid, *gp.layout_retire_ext, gp.blake3_proof);
    if (const auto qerr = format::verify_quorum_cert_v21(
            gp.quorum_cert, target, *voter_config_, std::nullopt,
            format::w6::kFullV22Mask);
        qerr.code != FormatErrc::none) {
      return Status::failure(map_format_errc(qerr.code),
                             "QuorumCertV21 signature verification failed");
    }
  }

  const ShardKey key{request.address.cell_uuid, request.address.layout_digest,
                     request.address.flat_index,
                     request.address.placement_epoch,
                     request.address.allocation_gen};
  shards_.erase(key);
  return Status::success();
}

// Base v2.0 StorageTargetPort methods fail closed with unsupported_feature on
// dedicated Wave-6 ProductLayoutStoreV22.
Status PagedProductLayoutStoreV22::stage_shard(
    const platform::ports::StageShardRequest&) {
  return Status::failure(PortErrc::unsupported_feature, "use stage_product_shard");
}
Result<platform::ports::SealedShardInfo> PagedProductLayoutStoreV22::seal_shard(
    const platform::ports::StageShardRequest&) {
  return Result<platform::ports::SealedShardInfo>::failure(
      PortErrc::unsupported_feature, "use seal_product_shard");
}
Result<platform::ports::ReadShardResult> PagedProductLayoutStoreV22::read_shard(
    const platform::ports::ReadShardRequest&) const {
  return Result<platform::ports::ReadShardResult>::failure(
      PortErrc::unsupported_feature, "use read_product_shard");
}
Status PagedProductLayoutStoreV22::verify_receipt(
    const format::DurableReceiptV2&) const {
  return Status::failure(PortErrc::unsupported_feature, "use HFWR v2.2 verifier");
}
Status PagedProductLayoutStoreV22::publish_locator(
    const platform::ports::LocatorRecord&) {
  return Status::failure(PortErrc::unsupported_feature,
                         "use publish_product_locator_root");
}
Result<platform::ports::LocatorRecord>
PagedProductLayoutStoreV22::lookup_locator(
    const platform::ports::StorageObjectKey&) const {
  return Result<platform::ports::LocatorRecord>::failure(
      PortErrc::unsupported_feature, "use lookup_product_locator_root");
}
Status PagedProductLayoutStoreV22::erase(
    const platform::ports::EraseProofRequest&) {
  return Status::failure(PortErrc::unsupported_feature,
                         "use erase_physical_layout (HFGP v2.1 tag=6)");
}
Status PagedProductLayoutStoreV22::forget_segment(std::uint64_t) {
  return Status::success();
}

}  // namespace harnessfs::raid::layout
