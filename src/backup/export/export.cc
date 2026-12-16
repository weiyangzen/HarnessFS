#include <harnessfs/backup/export/export.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <set>

namespace harnessfs::backup::exporter {
namespace {

template <std::size_t Size>
bool zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

std::uint8_t gf256_mul(std::uint8_t a, std::uint8_t b) noexcept {
  std::uint8_t p = 0;
  for (int i = 0; i != 8; ++i) {
    if (b & 1U) p ^= a;
    const bool carry = (a & 0x80U) != 0;
    a = static_cast<std::uint8_t>(a << 1U);
    if (carry) a ^= 0x1dU;
    b = static_cast<std::uint8_t>(b >> 1U);
  }
  return p;
}

std::uint8_t gf256_inv(std::uint8_t a) noexcept {
  std::uint8_t acc = 1, base = a;
  for (unsigned exp = 254; exp != 0; exp >>= 1U) {
    if (exp & 1U) acc = gf256_mul(acc, base);
    base = gf256_mul(base, base);
  }
  return acc;
}

Result<Bytes> fallback_decode_stripe(
    const platform::ports::CodecGeometry& geom, std::size_t logical_size,
    std::span<const std::optional<Bytes>> shards) {
  if (geom.family == platform::ports::CodecFamily::rep2 ||
      geom.family == platform::ports::CodecFamily::rep3) {
    for (const auto& s : shards) {
      if (s && s->size() == logical_size) return Result<Bytes>::success(*s);
    }
    return Result<Bytes>::failure(Errc::insufficient_verified_sources);
  }
  if ((geom.family != platform::ports::CodecFamily::xor_p &&
       geom.family != platform::ports::CodecFamily::reed_solomon_pq) ||
      geom.k == 0 || geom.k > 16 || geom.m == 0 || geom.m > 2 ||
      shards.size() != static_cast<std::size_t>(geom.k) + geom.m) {
    return Result<Bytes>::failure(Errc::reconstruction_failed);
  }
  const std::size_t k = geom.k, slen = (logical_size + k - 1U) / k;
  std::vector<std::size_t> chosen;
  for (std::size_t i = 0; i != shards.size() && chosen.size() < k; ++i) {
    if (shards[i] && shards[i]->size() == slen) chosen.push_back(i);
  }
  if (chosen.size() < k) return Result<Bytes>::failure(Errc::insufficient_verified_sources);

  std::vector<std::vector<std::uint8_t>> mat(k, std::vector<std::uint8_t>(2 * k, 0));
  for (std::size_t r = 0; r != k; ++r) {
    if (chosen[r] < k) mat[r][chosen[r]] = 1;
    else if (chosen[r] == k) for (std::size_t c = 0; c != k; ++c) mat[r][c] = 1;
    else { std::uint8_t c = 1; for (std::size_t j = 0; j != k; ++j) { mat[r][j] = c; c = gf256_mul(c, 0x02U); } }
    mat[r][k + r] = 1;
  }
  for (std::size_t c = 0; c != k; ++c) {
    std::size_t piv = c;
    while (piv < k && mat[piv][c] == 0) ++piv;
    if (piv == k) return Result<Bytes>::failure(Errc::reconstruction_failed);
    std::swap(mat[piv], mat[c]);
    const std::uint8_t inv = gf256_inv(mat[c][c]);
    for (std::size_t j = c; j != 2 * k; ++j) mat[c][j] = gf256_mul(mat[c][j], inv);
    for (std::size_t r = 0; r != k; ++r) {
      if (r == c || mat[r][c] == 0) continue;
      const std::uint8_t f = mat[r][c];
      for (std::size_t j = c; j != 2 * k; ++j) mat[r][j] ^= gf256_mul(f, mat[c][j]);
    }
  }
  Bytes out(k * slen, 0);
  for (std::size_t d = 0; d != k; ++d) {
    for (std::size_t r = 0; r != k; ++r) {
      const std::uint8_t coeff = mat[d][k + r];
      if (!coeff) continue;
      for (std::size_t b = 0; b != slen; ++b) {
        out[d * slen + b] ^= gf256_mul(coeff, (*shards[chosen[r]])[b]);
      }
    }
  }
  for (std::size_t pad = logical_size; pad < out.size(); ++pad) {
    if (out[pad] != 0) return Result<Bytes>::failure(Errc::reconstruction_failed);
  }
  out.resize(logical_size);
  return Result<Bytes>::success(std::move(out));
}

bool valid_expectation(const RecordExpectation& exp) noexcept {
  if (zero(exp.cluster_uuid) || zero(exp.record.object_id) ||
      exp.record.data_generation == 0 || exp.layout_epoch == 0 ||
      exp.logical_length == 0 || exp.logical_length > format::kMaximumLogicalRecord ||
      zero(exp.content_root) || !platform::ports::validate_codec_geometry(exp.geometry).ok()) {
    return false;
  }
  if (exp.geometry.k == 0 || exp.shards.size() != static_cast<std::size_t>(exp.geometry.k) + exp.geometry.m) {
    return false;
  }
  const std::uint32_t expected_len = (exp.logical_length + exp.geometry.k - 1U) / exp.geometry.k;
  std::set<Uuid> nodes, devs;
  for (std::size_t i = 0; i != exp.shards.size(); ++i) {
    const auto& s = exp.shards[i];
    if (s.shard_index != i || zero(s.storage_node_uuid) || zero(s.device_uuid) ||
        s.payload_length != expected_len || zero(s.payload_blake3) ||
        !nodes.insert(s.storage_node_uuid).second || !devs.insert(s.device_uuid).second) {
      return false;
    }
  }
  return true;
}

bool verify_candidate_shard(const RecordExpectation& exp, const ShardExpectation& sexp,
                            const Candidate& cand,
                            const platform::ports::CapabilityAuthPort* auth) noexcept {
  if (cand.payload.size() != sexp.payload_length ||
      inventory::digest(cand.payload) != sexp.payload_blake3) return false;
  if (cand.receipt_v2) {
    const auto& r2 = *cand.receipt_v2;
    if (r2.cluster_uuid != exp.cluster_uuid || r2.object_id != exp.record.object_id ||
        r2.data_generation != exp.record.data_generation || r2.extent_index != exp.record.extent_index ||
        r2.layout_epoch != exp.layout_epoch || r2.storage_node_uuid != sexp.storage_node_uuid ||
        r2.device_uuid != sexp.device_uuid || r2.shard_index != sexp.shard_index ||
        r2.k != exp.geometry.k || r2.m != exp.geometry.m || r2.payload_length != sexp.payload_length ||
        r2.payload_blake3 != sexp.payload_blake3 || r2.seal_sequence == 0 || r2.signer_key_epoch == 0) {
      return false;
    }
    if (auth != nullptr) return auth->verify_receipt_v2(r2).ok();
    if (cand.receipt_signer_pubkey) return format::verify_receipt_v2_signature(r2, *cand.receipt_signer_pubkey);
    return !zero(r2.ed25519_sig);
  }
  const auto& r = cand.receipt;
  return r.cluster_uuid == exp.cluster_uuid && r.object_id == exp.record.object_id &&
         r.data_generation == exp.record.data_generation && r.extent_index == exp.record.extent_index &&
         r.layout_epoch == exp.layout_epoch && r.storage_node_uuid == sexp.storage_node_uuid &&
         r.device_uuid == sexp.device_uuid && r.shard_index == sexp.shard_index &&
         r.k == exp.geometry.k && r.m == exp.geometry.m && r.payload_length == sexp.payload_length &&
         r.payload_blake3 == sexp.payload_blake3 && r.seal_sequence != 0;
}

bool valid_object_contract(const ReachableObject& object,
                           const inventory::BoundState& state) noexcept {
  return object.logical_id.object_id == object.expectation.record.object_id &&
         object.logical_id.generation ==
             object.expectation.record.data_generation &&
         object.logical_id.extent_index ==
             object.expectation.record.extent_index &&
         object.expectation.cluster_uuid == state.cluster_uuid &&
         valid_expectation(object.expectation) &&
         object.candidates.size() == object.expectation.shards.size();
}

Result<bool> store_verified(ObjectSink& sink, const Digest256& address,
                            std::span<const std::uint8_t> bytes,
                            std::size_t index) {
  auto present = sink.get(address);
  if (!present) return Result<bool>::failure(present.error().code, index);
  if (present.value()) {
    if (present.value()->size() != bytes.size() ||
        inventory::digest(*present.value()) != address ||
        !std::equal(present.value()->begin(), present.value()->end(),
                    bytes.begin(), bytes.end())) {
      return Result<bool>::failure(Errc::corrupt_object, index,
                                   inventory::digest_hex(address));
    }
    return Result<bool>::success(false);
  }
  auto written = sink.put(address, bytes);
  if (!written) return Result<bool>::failure(written.error().code, index);
  auto reread = sink.get(address);
  if (!reread || !reread.value() || reread.value()->size() != bytes.size() ||
      inventory::digest(*reread.value()) != address ||
      !std::equal(reread.value()->begin(), reread.value()->end(),
                  bytes.begin(), bytes.end())) {
    return Result<bool>::failure(Errc::corrupt_object, index,
                                 inventory::digest_hex(address));
  }
  return Result<bool>::success(true);
}

Result<inventory::BackupRoot> load_root(const ObjectSink& sink,
                                        const Digest256& address) {
  auto bytes = sink.get(address);
  if (!bytes) return Result<inventory::BackupRoot>::failure(bytes.error().code);
  if (!bytes.value()) {
    return Result<inventory::BackupRoot>::failure(
        Errc::missing_object, 0, inventory::digest_hex(address));
  }
  if (inventory::digest(*bytes.value()) != address) {
    return Result<inventory::BackupRoot>::failure(
        Errc::corrupt_object, 0, inventory::digest_hex(address));
  }
  auto root = inventory::decode_root(*bytes.value());
  if (!root) {
    return Result<inventory::BackupRoot>::failure(Errc::malformed_inventory);
  }
  return Result<inventory::BackupRoot>::success(std::move(root).value());
}

Result<bool> apply_history_filter(
    inventory::HistoryMode mode, PinnedBackup& pinned,
    std::map<LogicalObjectId, Bytes>& payloads) {
  if (mode == inventory::HistoryMode::all) return Result<bool>::success(false);
  std::set<Digest256> head_vids, head_mroots;
  std::map<Digest256, LogicalObjectId> mb_map;
  for (const auto& obj : pinned.reachable_objects) {
    if (obj.logical_id.kind == inventory::ObjectKind::manifest_block) {
      mb_map.emplace(obj.logical_id.object_id, obj.logical_id);
    } else if (obj.logical_id.kind == inventory::ObjectKind::namespace_metadata &&
               inventory::has_v2_frame_magic(payloads.at(obj.logical_id))) {
      auto ns = inventory::decode_namespace_metadata_v2(payloads.at(obj.logical_id));
      if (!ns) return Result<bool>::failure(Errc::invalid_record);
      for (const auto& ino : ns.value().inodes) {
        if (ino.head_version_id) head_vids.insert(*ino.head_version_id);
        if (ino.manifest_root) head_mroots.insert(*ino.manifest_root);
      }
    }
  }
  std::set<LogicalObjectId> dropped;
  bool changed = false;
  for (auto& obj : pinned.reachable_objects) {
    if (obj.logical_id.kind != inventory::ObjectKind::version_catalog) continue;
    auto& raw = payloads.at(obj.logical_id);
    auto hist = format::decode_version_history_v2(raw);
    if (!hist) return Result<bool>::failure(Errc::invalid_record);
    std::vector<format::VersionRecordV2> kept;
    for (const auto& rec : hist.value().records) {
      auto vid = format::compute_version_id_v2(rec);
      if (!vid) return Result<bool>::failure(Errc::invalid_record);
      const bool head = head_vids.contains(vid.value()) ||
                        (head_vids.empty() && head_mroots.contains(rec.manifest_root));
      if (head || (mode == inventory::HistoryMode::pinned && rec.immutable_flags != 0)) {
        kept.push_back(rec);
      } else {
        changed = true;
      }
    }
    if (kept.empty()) { dropped.insert(obj.logical_id); changed = true; continue; }
    if (kept.size() != hist.value().records.size()) {
      hist.value().records = std::move(kept);
      auto enc = format::encode_version_history_v2(hist.value());
      if (!enc) return Result<bool>::failure(Errc::invalid_record);
      raw = std::move(enc).value();
      obj.expectation.content_root = inventory::digest(raw);
      obj.expectation.logical_length = static_cast<std::uint32_t>(raw.size());
      obj.references.clear();
      for (const auto& rec : hist.value().records) {
        if (auto it = mb_map.find(rec.manifest_root); it != mb_map.end()) obj.references.push_back(it->second);
      }
    }
  }
  if (!changed) return Result<bool>::success(false);
  if (!dropped.empty()) {
    for (auto& obj : pinned.reachable_objects) {
      if (obj.logical_id.kind != inventory::ObjectKind::metadata_checkpoint) continue;
      obj.references.erase(std::remove_if(obj.references.begin(), obj.references.end(),
                                          [&](const auto& id) { return dropped.contains(id); }),
                           obj.references.end());
      auto& raw = payloads.at(obj.logical_id);
      if (inventory::has_v2_frame_magic(raw)) {
        auto ck = inventory::decode_metadata_checkpoint_v2(raw);
        if (!ck) return Result<bool>::failure(Errc::invalid_record);
        ck.value().version_catalog_id.reset();
        auto enc = inventory::encode_metadata_checkpoint_v2(ck.value());
        if (!enc) return Result<bool>::failure(Errc::invalid_record);
        raw = std::move(enc).value();
        obj.expectation.content_root = inventory::digest(raw);
        obj.expectation.logical_length = static_cast<std::uint32_t>(raw.size());
      }
    }
  }
  std::map<LogicalObjectId, std::size_t> by_id;
  for (std::size_t i = 0; i != pinned.reachable_objects.size(); ++i) by_id.emplace(pinned.reachable_objects[i].logical_id, i);
  std::set<LogicalObjectId> live;
  std::vector<LogicalObjectId> st = pinned.roots;
  while (!st.empty()) {
    const auto cur = st.back(); st.pop_back();
    if (dropped.contains(cur) || !live.insert(cur).second) continue;
    if (auto it = by_id.find(cur); it != by_id.end()) {
      for (const auto& r : pinned.reachable_objects[it->second].references) if (!dropped.contains(r)) st.push_back(r);
    }
  }
  std::vector<ReachableObject> pruned;
  for (auto& obj : pinned.reachable_objects) {
    if (live.contains(obj.logical_id)) pruned.push_back(std::move(obj));
    else payloads.erase(obj.logical_id);
  }
  pinned.reachable_objects = std::move(pruned);
  return Result<bool>::success(true);
}

}  // namespace

Result<Bytes> reconstruct_verified_record(
    const RecordExpectation& exp,
    std::span<const std::optional<Candidate>> candidates,
    const platform::ports::ErasureCodecPort* codec,
    const platform::ports::CapabilityAuthPort* auth) {
  if (!valid_expectation(exp) || candidates.size() != exp.shards.size()) {
    return Result<Bytes>::failure(Errc::invalid_record);
  }
  std::vector<std::optional<Bytes>> verified(exp.shards.size());
  std::size_t count = 0;
  for (std::size_t i = 0; i != exp.shards.size(); ++i) {
    if (candidates[i] && verify_candidate_shard(exp, exp.shards[i], *candidates[i], auth)) {
      verified[i] = candidates[i]->payload;
      ++count;
    }
  }
  if (count < exp.geometry.k) return Result<Bytes>::failure(Errc::insufficient_verified_sources);
  Bytes decoded;
  if (codec != nullptr) {
    auto res = codec->reconstruct(exp.geometry, exp.logical_length, verified);
    if (!res) return Result<Bytes>::failure(Errc::reconstruction_failed, 0, res.error().message);
    decoded = std::move(res).value();
  } else {
    auto res = fallback_decode_stripe(exp.geometry, exp.logical_length, verified);
    if (!res) return res;
    decoded = std::move(res).value();
  }
  if (decoded.size() != exp.logical_length || inventory::digest(decoded) != exp.content_root) {
    return Result<Bytes>::failure(Errc::content_mismatch);
  }
  return Result<Bytes>::success(std::move(decoded));
}

Result<bool> verify_structural_dag(
    const inventory::BoundState& state,
    std::span<const inventory::Entry> entries,
    const PayloadLoader& load_payload) {
  std::map<Digest256, Bytes> payloads;
  bool any_v2 = inventory::state_declares_v2_payloads(state);
  for (const auto& entry : entries) {
    auto ld = load_payload(entry.content_digest);
    if (!ld) return Result<bool>::failure(ld.error().code, 0, ld.error().detail);
    if (ld.value().size() != entry.byte_length || inventory::digest(ld.value()) != entry.content_digest) {
      return Result<bool>::failure(Errc::corrupt_object);
    }
    if (entry.logical_id.kind == inventory::ObjectKind::version_catalog ||
        inventory::has_v2_frame_magic(ld.value())) any_v2 = true;
    payloads.emplace(entry.content_digest, std::move(ld).value());
  }
  if (!any_v2) return Result<bool>::success(true);

  std::map<Digest256, format::ManifestBlockV2> mbs;
  std::map<std::pair<Digest256, std::uint64_t>, std::vector<inventory::Entry>> contents;
  std::map<Digest256, inventory::Entry> ns_map, vc_map;
  std::optional<inventory::Entry> ckpt_e, tail_e;
  for (const auto& e : entries) {
    if (e.logical_id.kind == inventory::ObjectKind::metadata_checkpoint) {
      if (ckpt_e) return Result<bool>::failure(Errc::corrupt_object);
      ckpt_e = e;
    } else if (e.logical_id.kind == inventory::ObjectKind::raft_tail) {
      if (tail_e) return Result<bool>::failure(Errc::corrupt_object);
      tail_e = e;
    } else if (e.logical_id.kind == inventory::ObjectKind::namespace_metadata) {
      ns_map.emplace(e.logical_id.object_id, e);
    } else if (e.logical_id.kind == inventory::ObjectKind::version_catalog) {
      vc_map.emplace(e.logical_id.object_id, e);
    } else if (e.logical_id.kind == inventory::ObjectKind::manifest_block) {
      auto blk = format::decode_manifest_block_v2(payloads.at(e.content_digest));
      if (!blk || blk.value().object_id != e.logical_id.object_id ||
          !mbs.emplace(e.logical_id.object_id, std::move(blk).value()).second) {
        return Result<bool>::failure(Errc::corrupt_object);
      }
    } else {
      contents[{e.logical_id.object_id, e.logical_id.generation}].push_back(e);
    }
  }
  if (!ckpt_e) return Result<bool>::failure(Errc::corrupt_object);
  auto ck = inventory::decode_metadata_checkpoint_v2(payloads.at(ckpt_e->content_digest));
  if (!ck || ck.value().cluster_uuid != state.cluster_uuid ||
      ck.value().checkpoint_index != state.boundary.checkpoint_index ||
      ck.value().checkpoint_term != state.boundary.checkpoint_term ||
      ck.value().namespace_sequence != state.boundary.namespace_sequence ||
      ck.value().membership_epoch != state.boundary.membership_epoch ||
      !ns_map.contains(ck.value().namespace_object_id) ||
      (ck.value().version_catalog_id && !vc_map.contains(*ck.value().version_catalog_id)) ||
      (!ck.value().version_catalog_id && !vc_map.empty())) {
    return Result<bool>::failure(Errc::corrupt_object);
  }
  if (state.boundary.raft_tail_first != 0) {
    if (!tail_e) return Result<bool>::failure(Errc::corrupt_object);
    auto tl = inventory::decode_raft_tail_v2(payloads.at(tail_e->content_digest));
    if (!tl || tl.value().cluster_uuid != state.cluster_uuid ||
        tl.value().first_index != state.boundary.raft_tail_first ||
        tl.value().last_index != state.boundary.raft_tail_last ||
        tl.value().first_index != state.boundary.checkpoint_index + 1 ||
        tl.value().last_index != state.boundary.namespace_sequence ||
        tl.value().base_term < state.boundary.checkpoint_term ||
        tl.value().entries.size() != (state.boundary.raft_tail_last - state.boundary.raft_tail_first + 1ULL)) {
      return Result<bool>::failure(Errc::corrupt_object);
    }
  } else if (tail_e) {
    return Result<bool>::failure(Errc::corrupt_object);
  }
  for (const auto& [bid, blk] : mbs) {
    (void)bid;
    if (blk.kind == format::ManifestBlockKindV2::branch) {
      for (const auto& ch : blk.children) {
        auto it = mbs.find(ch.object_id);
        if (it == mbs.end() || it->second.height != ch.height || it->second.height >= blk.height ||
            it->second.logical_begin != ch.logical_begin || it->second.logical_end != ch.logical_end) {
          return Result<bool>::failure(Errc::corrupt_object);
        }
      }
    } else {
      for (const auto& ext : blk.extents) {
        auto it = contents.find({ext.content_id, ext.object_generation});
        if (it == contents.end() ||
            std::none_of(it->second.begin(), it->second.end(), [&](const auto& ce) {
              return ce.content_digest == ext.content_root && ce.byte_length == ext.logical_length;
            })) {
          return Result<bool>::failure(Errc::corrupt_object);
        }
      }
    }
  }
  std::set<Digest256> vids;
  for (const auto& [vcid, vce] : vc_map) {
    (void)vcid;
    const auto& raw = payloads.at(vce.content_digest);
    std::vector<format::VersionRecordV2> recs;
    if (auto h = format::decode_version_history_v2(raw)) recs = std::move(h.value().records);
    else if (auto s = format::decode_version_record_v2(raw)) recs.push_back(std::move(s.value()));
    else return Result<bool>::failure(Errc::corrupt_object);
    for (const auto& r : recs) {
      auto vid = format::compute_version_id_v2(r);
      if (!vid || r.created_seq > state.boundary.namespace_sequence) return Result<bool>::failure(Errc::corrupt_object);
      vids.insert(vid.value());
      if (r.logical_bytes > 0 || !zero(r.manifest_root)) {
        auto mit = mbs.find(r.manifest_root);
        if (mit == mbs.end() || mit->second.logical_end < r.logical_bytes) return Result<bool>::failure(Errc::corrupt_object);
      }
    }
  }
  for (const auto& [nsid, nse] : ns_map) {
    (void)nsid;
    auto ns = inventory::decode_namespace_metadata_v2(payloads.at(nse.content_digest));
    if (!ns || ns.value().cluster_uuid != state.cluster_uuid ||
        ns.value().namespace_sequence != state.boundary.namespace_sequence) {
      return Result<bool>::failure(Errc::corrupt_object);
    }
    for (const auto& ino : ns.value().inodes) {
      if (ino.manifest_root) {
        auto mit = mbs.find(*ino.manifest_root);
        if (mit == mbs.end() || mit->second.logical_end < ino.size_bytes) return Result<bool>::failure(Errc::corrupt_object);
      }
      if (ino.head_version_id && !vc_map.empty() && !vids.contains(*ino.head_version_id)) {
        return Result<bool>::failure(Errc::corrupt_object);
      }
    }
  }
  return Result<bool>::success(true);
}

Result<std::unique_ptr<Ed25519RootSigner>> Ed25519RootSigner::from_seed(
    std::string id, std::span<const Byte, 32> seed, std::uint64_t epoch) {
  if (id.empty() || epoch == 0) return Result<std::unique_ptr<Ed25519RootSigner>>::failure(Errc::invalid_argument);
  auto kp = platform::crypto::ed25519_from_seed(seed);
  if (!kp) return Result<std::unique_ptr<Ed25519RootSigner>>::failure(Errc::invalid_signature);
  return Result<std::unique_ptr<Ed25519RootSigner>>::success(
      std::unique_ptr<Ed25519RootSigner>(new Ed25519RootSigner(std::move(id), std::move(kp).value(), epoch)));
}

Result<std::unique_ptr<Ed25519RootSigner>> Ed25519RootSigner::generate(std::string id, std::uint64_t epoch) {
  if (id.empty() || epoch == 0) return Result<std::unique_ptr<Ed25519RootSigner>>::failure(Errc::invalid_argument);
  auto kp = platform::crypto::ed25519_generate();
  if (!kp) return Result<std::unique_ptr<Ed25519RootSigner>>::failure(Errc::invalid_signature);
  return Result<std::unique_ptr<Ed25519RootSigner>>::success(
      std::unique_ptr<Ed25519RootSigner>(new Ed25519RootSigner(std::move(id), std::move(kp).value(), epoch)));
}

Result<Bytes> Ed25519RootSigner::sign(std::span<const std::uint8_t> canonical) const {
  if (canonical.empty()) return Result<Bytes>::failure(Errc::invalid_argument);
  auto sig = platform::crypto::ed25519_sign(keypair_.seed, canonical);
  if (!sig) return Result<Bytes>::failure(Errc::invalid_signature);
  return Result<Bytes>::success(Bytes(sig.value().begin(), sig.value().end()));
}

Result<inventory::SignedBackupReceiptV2> Ed25519RootSigner::sign_receipt(inventory::SignedBackupReceiptV2 rcpt) const {
  rcpt.signer_id = signer_id_;
  rcpt.signer_key_epoch = key_epoch_;
  auto sb = inventory::backup_receipt_signing_bytes(rcpt);
  if (!sb) return Result<inventory::SignedBackupReceiptV2>::failure(Errc::invalid_argument);
  auto sig = platform::crypto::ed25519_sign(keypair_.seed, sb.value());
  if (!sig) return Result<inventory::SignedBackupReceiptV2>::failure(Errc::invalid_signature);
  rcpt.ed25519_sig = sig.value();
  return Result<inventory::SignedBackupReceiptV2>::success(std::move(rcpt));
}

bool Ed25519RootVerifier::trust_signer(std::string id, const platform::crypto::Ed25519PublicKey& pk, std::uint64_t epoch) {
  if (id.empty() || zero(pk) || epoch == 0) return false;
  trusted_[std::move(id)] = {pk, epoch, false};
  return true;
}
void Ed25519RootVerifier::revoke_signer(std::string_view id) {
  if (auto it = trusted_.find(id); it != trusted_.end()) it->second.revoked = true;
}
bool Ed25519RootVerifier::is_trusted(std::string_view id) const noexcept {
  const auto it = trusted_.find(id);
  return it != trusted_.end() && !it->second.revoked;
}
bool Ed25519RootVerifier::verify(std::string_view id, std::span<const std::uint8_t> msg,
                                 std::span<const std::uint8_t> sig) const noexcept {
  const auto it = trusted_.find(id);
  if (msg.empty() || sig.size() != 64 || it == trusted_.end() || it->second.revoked) return false;
  return platform::crypto::ed25519_verify(it->second.public_key, msg, std::span<const Byte, 64>(sig.data(), 64));
}
bool Ed25519RootVerifier::verify_receipt(const inventory::SignedBackupReceiptV2& rcpt) const noexcept {
  const auto it = trusted_.find(rcpt.signer_id);
  if (it == trusted_.end() || it->second.revoked || rcpt.signer_key_epoch < it->second.min_key_epoch) return false;
  auto sb = inventory::backup_receipt_signing_bytes(rcpt);
  return sb && platform::crypto::ed25519_verify(it->second.public_key, sb.value(), rcpt.ed25519_sig);
}

struct MemoryObjectSink::Impl {
  mutable std::mutex mutex;
  std::map<Digest256, Bytes> objects;
  std::optional<Digest256> root;
};

MemoryObjectSink::MemoryObjectSink() : impl_(std::make_unique<Impl>()) {}
MemoryObjectSink::~MemoryObjectSink() = default;

Result<std::optional<Bytes>> MemoryObjectSink::get(
    const Digest256& address) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->objects.find(address);
  return Result<std::optional<Bytes>>::success(
      found == impl_->objects.end() ? std::nullopt
                                    : std::optional<Bytes>(found->second));
}

Result<bool> MemoryObjectSink::put(
    const Digest256& address, std::span<const std::uint8_t> bytes) {
  if (zero(address) || inventory::digest(bytes) != address) {
    return Result<bool>::failure(Errc::content_mismatch);
  }
  std::lock_guard lock(impl_->mutex);
  auto [found, inserted] = impl_->objects.emplace(
      address, Bytes(bytes.begin(), bytes.end()));
  if (!inserted && (found->second.size() != bytes.size() ||
                    !std::equal(found->second.begin(), found->second.end(),
                                bytes.begin(), bytes.end()))) {
    return Result<bool>::failure(Errc::immutable_conflict);
  }
  return Result<bool>::success(inserted);
}

Result<std::vector<Digest256>> MemoryObjectSink::list() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<Digest256> result;
  result.reserve(impl_->objects.size());
  for (const auto& [address, ignored] : impl_->objects) {
    (void)ignored;
    result.push_back(address);
  }
  return Result<std::vector<Digest256>>::success(std::move(result));
}

Result<std::optional<Digest256>> MemoryObjectSink::published_root() const {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<Digest256>>::success(impl_->root);
}

Result<bool> MemoryObjectSink::publish_root(
    const Digest256& address, const std::optional<Digest256>& parent) {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->objects.contains(address)) {
    return Result<bool>::failure(Errc::missing_object);
  }
  if (impl_->root == address) return Result<bool>::success(false);
  if (impl_->root != parent) {
    return Result<bool>::failure(Errc::parent_mismatch);
  }
  impl_->root = address;
  return Result<bool>::success(true);
}

void MemoryObjectSink::erase_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  impl_->objects.erase(address);
}

void MemoryObjectSink::corrupt_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->objects.find(address);
  if (found != impl_->objects.end() && !found->second.empty()) {
    found->second.front() ^= 0x80U;
  }
}

Result<std::optional<ProgressState>> MemoryProgressStore::load() const {
  return Result<std::optional<ProgressState>>::success(state_);
}
Result<bool> MemoryProgressStore::store(const ProgressState& state) {
  state_ = state;
  return Result<bool>::success(true);
}
Result<bool> MemoryProgressStore::clear() {
  const bool changed = state_.has_value();
  state_.reset();
  return Result<bool>::success(changed);
}

Result<ExportReport> Exporter::run(
    const ExportRequest& request, Source& source, ObjectSink& sink,
    ProgressStore& progress_store, const RootSigner& signer) const {
  if (request.expected_namespace_sequence == 0 || signer.signer_id().empty()) {
    return Result<ExportReport>::failure(Errc::invalid_argument);
  }
  auto pinned = source.pin(request.expected_namespace_sequence);
  if (!pinned) return Result<ExportReport>::failure(pinned.error().code);
  if (pinned.value().state.boundary.namespace_sequence !=
      request.expected_namespace_sequence) {
    return Result<ExportReport>::failure(Errc::boundary_mismatch);
  }
  if (const auto error = inventory::validate_state(pinned.value().state);
      error != inventory::Errc::none) {
    return Result<ExportReport>::failure(Errc::invalid_boundary);
  }
  if (pinned.value().reachable_objects.empty()) {
    return Result<ExportReport>::failure(Errc::empty_backup);
  }

  std::sort(pinned.value().reachable_objects.begin(),
            pinned.value().reachable_objects.end(),
            [](const ReachableObject& left, const ReachableObject& right) {
              return left.logical_id < right.logical_id;
            });
  std::sort(pinned.value().roots.begin(), pinned.value().roots.end());
  if (pinned.value().roots.size() != 1 ||
      pinned.value().roots.front().kind !=
          inventory::ObjectKind::metadata_checkpoint ||
      std::adjacent_find(pinned.value().roots.begin(),
                         pinned.value().roots.end()) !=
          pinned.value().roots.end()) {
    return Result<ExportReport>::failure(Errc::duplicate_object);
  }
  std::map<LogicalObjectId, std::size_t> object_indices;
  for (std::size_t index = 0;
       index != pinned.value().reachable_objects.size(); ++index) {
    if (!object_indices.emplace(
            pinned.value().reachable_objects[index].logical_id, index)
             .second) {
      return Result<ExportReport>::failure(Errc::duplicate_object, index);
    }
  }
  std::set<LogicalObjectId> reachable;
  std::vector<LogicalObjectId> pending = pinned.value().roots;
  while (!pending.empty()) {
    const auto current = pending.back();
    pending.pop_back();
    if (!reachable.insert(current).second) continue;
    const auto found = object_indices.find(current);
    if (found == object_indices.end()) {
      return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                           "missing reachable object");
    }
    const auto& references =
        pinned.value().reachable_objects[found->second].references;
    pending.insert(pending.end(), references.begin(), references.end());
  }
  if (reachable.size() != pinned.value().reachable_objects.size()) {
    return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                         "unreachable inventory object");
  }
  std::map<LogicalObjectId, std::size_t> indegree;
  for (const auto& [identity, ignored] : object_indices) {
    (void)ignored;
    indegree.emplace(identity, 0);
  }
  for (const auto& object : pinned.value().reachable_objects) {
    for (const auto& reference : object.references) {
      auto found = indegree.find(reference);
      if (found == indegree.end()) {
        return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                             "missing reachable object");
      }
      ++found->second;
    }
  }
  std::vector<LogicalObjectId> acyclic;
  for (const auto& [identity, count] : indegree) {
    if (count == 0) acyclic.push_back(identity);
  }
  std::size_t graph_objects = 0;
  while (!acyclic.empty()) {
    const auto current = acyclic.back();
    acyclic.pop_back();
    ++graph_objects;
    const auto& object =
        pinned.value().reachable_objects[object_indices.at(current)];
    for (const auto& reference : object.references) {
      auto& count = indegree.at(reference);
      if (--count == 0) acyclic.push_back(reference);
    }
  }
  if (graph_objects != pinned.value().reachable_objects.size()) {
    return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                         "cyclic reachable graph");
  }

  std::map<LogicalObjectId, Bytes> recovered_by_id;
  for (std::size_t i = 0; i != pinned.value().reachable_objects.size(); ++i) {
    const auto& object = pinned.value().reachable_objects[i];
    if (!valid_object_contract(object, pinned.value().state)) {
      return Result<ExportReport>::failure(Errc::invalid_record, i);
    }
    auto bytes = reconstruct_verified_record(object.expectation, object.candidates, codec_, auth_);
    if (!bytes) return Result<ExportReport>::failure(bytes.error().code, i, bytes.error().detail);
    recovered_by_id.emplace(object.logical_id, std::move(bytes).value());
  }
  auto filtered = apply_history_filter(request.history, pinned.value(), recovered_by_id);
  if (!filtered) return Result<ExportReport>::failure(filtered.error().code);

  object_indices.clear();
  inventory::Inventory document;
  document.state = pinned.value().state;
  document.parent_root = request.parent_root;
  document.entries.reserve(pinned.value().reachable_objects.size());
  std::map<Digest256, Bytes> by_dig;
  for (std::size_t index = 0;
       index != pinned.value().reachable_objects.size(); ++index) {
    const auto& object = pinned.value().reachable_objects[index];
    object_indices.emplace(object.logical_id, index);
    const auto& raw = recovered_by_id.at(object.logical_id);
    document.entries.push_back(
        {object.logical_id, object.expectation.content_root, raw.size()});
    by_dig.emplace(object.expectation.content_root, raw);
  }
  auto dag_ok = verify_structural_dag(document.state, document.entries, [&](const Digest256& d) -> Result<Bytes> {
    const auto it = by_dig.find(d);
    return it == by_dig.end() ? Result<Bytes>::failure(Errc::missing_object) : Result<Bytes>::success(it->second);
  });
  if (!dag_ok) return Result<ExportReport>::failure(Errc::invalid_record);

  auto inventory_bytes = inventory::encode_inventory(document);
  if (!inventory_bytes) {
    const auto code = inventory_bytes.error().code ==
                              inventory::Errc::duplicate_object
                          ? Errc::duplicate_object
                          : Errc::invalid_boundary;
    return Result<ExportReport>::failure(code);
  }
  const Digest256 inventory_digest =
      inventory::digest(inventory_bytes.value());

  if (request.parent_root) {
    auto parent = load_root(sink, *request.parent_root);
    if (!parent || parent.value().state.cluster_uuid != document.state.cluster_uuid ||
        parent.value().state.boundary.namespace_sequence >=
            document.state.boundary.namespace_sequence) {
      return Result<ExportReport>::failure(Errc::parent_mismatch);
    }
  }
  auto published = sink.published_root();
  if (!published) return Result<ExportReport>::failure(published.error().code);
  if (published.value() != request.parent_root) {
    return Result<ExportReport>::failure(Errc::parent_mismatch);
  }

  auto progress = progress_store.load();
  if (!progress) return Result<ExportReport>::failure(Errc::progress_io);
  ProgressState state{inventory_digest, {}};
  if (progress.value()) {
    if (progress.value()->session != inventory_digest ||
        !std::is_sorted(progress.value()->completed.begin(),
                        progress.value()->completed.end()) ||
        std::adjacent_find(progress.value()->completed.begin(),
                           progress.value()->completed.end()) !=
            progress.value()->completed.end()) {
      return Result<ExportReport>::failure(Errc::progress_conflict);
    }
    state = *progress.value();
    for (const auto& completed : state.completed) {
      if (!object_indices.contains(completed)) {
        return Result<ExportReport>::failure(Errc::progress_conflict);
      }
    }
  }
  const std::set<LogicalObjectId> resumed(state.completed.begin(),
                                          state.completed.end());

  ExportReport report;
  report.inventory_digest = inventory_digest;
  report.logical_objects = document.entries.size();
  for (std::size_t index = 0; index != document.entries.size(); ++index) {
    const auto& object = pinned.value().reachable_objects[index];
    const auto& bytes = recovered_by_id.at(object.logical_id);
    if (bytes.size() != document.entries[index].byte_length) {
      return Result<ExportReport>::failure(Errc::content_mismatch, index);
    }
    auto stored = store_verified(sink, document.entries[index].content_digest,
                                 bytes, index);
    if (!stored) return Result<ExportReport>::failure(
        stored.error().code, index, stored.error().detail);
    report.bytes_verified += bytes.size();
    if (stored.value()) ++report.objects_written;
    if (resumed.contains(object.logical_id) || !stored.value()) {
      ++report.objects_resumed;
    }
    if (!std::binary_search(state.completed.begin(), state.completed.end(),
                            object.logical_id)) {
      state.completed.insert(
          std::lower_bound(state.completed.begin(), state.completed.end(),
                           object.logical_id),
          object.logical_id);
      auto saved = progress_store.store(state);
      if (!saved) return Result<ExportReport>::failure(Errc::progress_io,
                                                       index);
    }
  }

  auto inventory_stored = store_verified(sink, inventory_digest,
                                         inventory_bytes.value(),
                                         document.entries.size());
  if (!inventory_stored) {
    return Result<ExportReport>::failure(inventory_stored.error().code);
  }
  inventory::BackupRoot root;
  root.state = document.state;
  root.parent_root = request.parent_root;
  root.inventory_digest = inventory_digest;
  root.signature.signer_id = std::string(signer.signer_id());
  root.signature.bytes = {1};
  auto signing_bytes = inventory::root_signing_bytes(root);
  if (!signing_bytes) {
    return Result<ExportReport>::failure(Errc::invalid_argument);
  }
  auto signature = signer.sign(signing_bytes.value());
  if (!signature || signature.value().empty()) {
    return Result<ExportReport>::failure(Errc::invalid_signature);
  }
  root.signature.bytes = std::move(signature).value();
  auto root_bytes = inventory::encode_root(root);
  if (!root_bytes) return Result<ExportReport>::failure(Errc::invalid_signature);
  report.root_digest = inventory::digest(root_bytes.value());
  auto root_stored = store_verified(sink, report.root_digest,
                                    root_bytes.value(),
                                    document.entries.size() + 1);
  if (!root_stored) {
    return Result<ExportReport>::failure(root_stored.error().code);
  }
  auto made_current = sink.publish_root(report.root_digest, request.parent_root);
  if (!made_current) {
    return Result<ExportReport>::failure(made_current.error().code);
  }
  auto cleared = progress_store.clear();
  if (!cleared) return Result<ExportReport>::failure(Errc::progress_io);
  if (const auto* ed = dynamic_cast<const Ed25519RootSigner*>(&signer)) {
    auto sr = ed->sign_receipt({document.state.cluster_uuid, report.root_digest,
        report.inventory_digest, std::nullopt, document.state.boundary.namespace_sequence,
        request.history, report.logical_objects, report.bytes_verified,
        request.completed_unix_seconds, ed->key_epoch(), std::string(ed->signer_id()), {}});
    if (!sr) return Result<ExportReport>::failure(Errc::invalid_signature);
    report.signed_receipt = std::move(sr).value();
  }
  return Result<ExportReport>::success(std::move(report));
}

Result<VerificationReport> verify_repository(
    const ObjectSink& sink, const VerificationExpectation& expectation,
    const RootVerifier& verifier) {
  if (zero(expectation.cluster_uuid)) {
    return Result<VerificationReport>::failure(Errc::invalid_argument);
  }
  auto published = sink.published_root();
  if (!published) return Result<VerificationReport>::failure(
      published.error().code);
  if (!published.value()) {
    return Result<VerificationReport>::failure(Errc::missing_object);
  }
  VerificationReport report;
  report.root_digest = *published.value();
  std::set<Digest256> allowed;
  std::set<Digest256> roots;
  std::set<Digest256> content;
  std::optional<inventory::BackupRoot> child;
  std::optional<Digest256> current = published.value();
  while (current) {
    if (roots.size() >= 1024) {
      return Result<VerificationReport>::failure(Errc::resource_limit);
    }
    if (!roots.insert(*current).second) {
      return Result<VerificationReport>::failure(Errc::chain_cycle);
    }
    auto root_bytes = sink.get(*current);
    if (!root_bytes) return Result<VerificationReport>::failure(
        root_bytes.error().code);
    if (!root_bytes.value()) {
      return Result<VerificationReport>::failure(
          Errc::missing_object, 0, inventory::digest_hex(*current));
    }
    if (inventory::digest(*root_bytes.value()) != *current) {
      return Result<VerificationReport>::failure(
          Errc::corrupt_object, 0, inventory::digest_hex(*current));
    }
    auto root = inventory::decode_root(*root_bytes.value());
    if (!root) {
      return Result<VerificationReport>::failure(Errc::malformed_inventory);
    }
    if (root.value().state.cluster_uuid != expectation.cluster_uuid) {
      return Result<VerificationReport>::failure(Errc::wrong_cluster);
    }
    if (!child && expectation.boundary &&
        root.value().state.boundary != *expectation.boundary) {
      return Result<VerificationReport>::failure(Errc::boundary_mismatch);
    }
    if (child &&
        (child->parent_root != current ||
         child->state.cluster_uuid != root.value().state.cluster_uuid ||
         child->state.boundary.namespace_sequence <=
             root.value().state.boundary.namespace_sequence)) {
      return Result<VerificationReport>::failure(Errc::parent_mismatch);
    }
    auto signing = inventory::root_signing_bytes(root.value());
    if (!signing ||
        !verifier.verify(root.value().signature.signer_id, signing.value(),
                         root.value().signature.bytes)) {
      return Result<VerificationReport>::failure(Errc::invalid_signature);
    }
    auto inventory_bytes = sink.get(root.value().inventory_digest);
    if (!inventory_bytes) return Result<VerificationReport>::failure(
        inventory_bytes.error().code);
    if (!inventory_bytes.value()) {
      return Result<VerificationReport>::failure(
          Errc::missing_object, 0,
          inventory::digest_hex(root.value().inventory_digest));
    }
    if (inventory::digest(*inventory_bytes.value()) !=
        root.value().inventory_digest) {
      return Result<VerificationReport>::failure(Errc::corrupt_object);
    }
    auto document = inventory::decode_inventory(*inventory_bytes.value());
    if (!document || document.value().state != root.value().state ||
        document.value().parent_root != root.value().parent_root) {
      return Result<VerificationReport>::failure(Errc::boundary_mismatch);
    }
    allowed.insert(*current);
    allowed.insert(root.value().inventory_digest);
    std::map<Digest256, Bytes> root_payloads;
    for (const auto& entry : document.value().entries) {
      auto object = sink.get(entry.content_digest);
      if (!object) return Result<VerificationReport>::failure(
          object.error().code);
      if (!object.value()) {
        return Result<VerificationReport>::failure(
            Errc::missing_object, report.logical_objects,
            inventory::digest_hex(entry.content_digest));
      }
      if (object.value()->size() != entry.byte_length ||
          inventory::digest(*object.value()) != entry.content_digest) {
        return Result<VerificationReport>::failure(
            Errc::corrupt_object, report.logical_objects,
            inventory::digest_hex(entry.content_digest));
      }
      allowed.insert(entry.content_digest);
      content.insert(entry.content_digest);
      ++report.logical_objects;
      report.bytes_verified += object.value()->size();
      root_payloads.emplace(entry.content_digest, std::move(*object.value()));
    }
    auto dag_ok = verify_structural_dag(document.value().state, document.value().entries,
        [&](const Digest256& d) -> Result<Bytes> {
          const auto it = root_payloads.find(d);
          return it == root_payloads.end() ? Result<Bytes>::failure(Errc::missing_object)
                                           : Result<Bytes>::success(it->second);
        });
    if (!dag_ok) return Result<VerificationReport>::failure(dag_ok.error().code);
    ++report.roots_verified;
    child = std::move(root).value();
    current = child->parent_root;
  }
  report.unique_content_objects = content.size();
  if (expectation.reject_extra_objects) {
    auto listed = sink.list();
    if (!listed) return Result<VerificationReport>::failure(
        listed.error().code);
    for (const auto& object : listed.value()) {
      if (!allowed.contains(object)) {
        return Result<VerificationReport>::failure(
            Errc::extra_object, 0, inventory::digest_hex(object));
      }
    }
  }
  return Result<VerificationReport>::success(report);
}

}  // namespace harnessfs::backup::exporter
