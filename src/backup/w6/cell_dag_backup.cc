#include "cell_dag_backup.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <set>
#include <unordered_map>

namespace harnessfs::backup::w6 {
namespace {

namespace fw6 = format::w6;
namespace ports = platform::ports;
namespace wal = platform::wal;

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;
using PortErrc = ports::PortErrc;
using Status = ports::Status;
template <class T>
using Result = ports::Result<T>;

constexpr std::string_view kDrSignDomain = fw6::domain_tag("HFS-W6-DR-MANIFEST-v2.2");
constexpr std::string_view kDrIdDomain = fw6::domain_tag("HFS-W6-DR-BUNDLE-ID-v2.2");
constexpr std::array<Byte, 4> kBundleMagic{'H', 'F', 'D', 'B'};

template <std::size_t N>
bool is_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

struct DigestHash {
  std::size_t operator()(const Digest256& d) const noexcept {
    std::size_t h = 0U;
    std::memcpy(&h, d.data(), sizeof(h));
    return h;
  }
};

std::string hex_digest(const Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64U);
  for (const Byte b : d) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

struct BufWriter {
  Bytes buf;
  void u8(std::uint8_t v) { buf.push_back(v); }
  void u32(std::uint32_t v) {
    for (unsigned s = 0U; s < 32U; s += 8U) buf.push_back(static_cast<Byte>((v >> s) & 0xFFU));
  }
  void u64(std::uint64_t v) {
    for (unsigned s = 0U; s < 64U; s += 8U) buf.push_back(static_cast<Byte>((v >> s) & 0xFFU));
  }
  template <std::size_t N>
  void fixed(const std::array<Byte, N>& a) {
    buf.insert(buf.end(), a.begin(), a.end());
  }
  void bytes32(std::span<const Byte> b) {
    u32(static_cast<std::uint32_t>(b.size()));
    buf.insert(buf.end(), b.begin(), b.end());
  }
  void str(std::string_view s) {
    bytes32(std::span<const Byte>(reinterpret_cast<const Byte*>(s.data()), s.size()));
  }
};

struct BufReader {
  std::span<const Byte> sp;
  bool u8(std::uint8_t& out) noexcept {
    if (sp.empty()) return false;
    out = sp[0];
    sp = sp.subspan(1U);
    return true;
  }
  bool u32(std::uint32_t& out) noexcept {
    if (sp.size() < 4U) return false;
    out = static_cast<std::uint32_t>(sp[0]) | (static_cast<std::uint32_t>(sp[1]) << 8U) |
          (static_cast<std::uint32_t>(sp[2]) << 16U) | (static_cast<std::uint32_t>(sp[3]) << 24U);
    sp = sp.subspan(4U);
    return true;
  }
  bool u64(std::uint64_t& out) noexcept {
    if (sp.size() < 8U) return false;
    out = 0U;
    for (unsigned i = 0U; i < 8U; ++i) out |= static_cast<std::uint64_t>(sp[i]) << (i * 8U);
    sp = sp.subspan(8U);
    return true;
  }
  template <std::size_t N>
  bool fixed(std::array<Byte, N>& a) noexcept {
    if (sp.size() < N) return false;
    std::copy_n(sp.begin(), N, a.begin());
    sp = sp.subspan(N);
    return true;
  }
  bool bytes32(Bytes& out, std::size_t max_len = 64ULL * 1024ULL * 1024ULL) {
    std::uint32_t n = 0U;
    if (!u32(n) || n > max_len || sp.size() < n) return false;
    out.assign(sp.begin(), sp.begin() + n);
    sp = sp.subspan(n);
    return true;
  }
  bool str(std::string& out, std::size_t max_len = 16384U) {
    Bytes b;
    if (!bytes32(b, max_len)) return false;
    out.assign(reinterpret_cast<const char*>(b.data()), b.size());
    return true;
  }
};

}  // namespace

Status validate_cross_cell_sink_isolation(
    const Uuid& source_cluster_uuid, const Uuid& source_cell_uuid,
    std::string_view source_fault_domain_id, const Uuid& sink_cluster_uuid,
    const Uuid& sink_cell_uuid, std::string_view sink_fault_domain_id,
    bool require_whole_cell_dr) {
  if (is_zero(source_cluster_uuid) || is_zero(source_cell_uuid) || is_zero(sink_cluster_uuid) ||
      is_zero(sink_cell_uuid)) {
    return Status::failure(PortErrc::invalid_argument,
                           "zero cluster_uuid or cell_uuid in DR sink placement");
  }
  if (require_whole_cell_dr) {
    if (sink_cell_uuid == source_cell_uuid) {
      return Status::failure(
          PortErrc::invalid_argument,
          "SAME_CELL_NOT_WHOLE_CELL_DR: intra-cell Product RAID does not protect whole-cell loss");
    }
    if (!source_fault_domain_id.empty() && source_fault_domain_id == sink_fault_domain_id) {
      return Status::failure(
          PortErrc::invalid_argument,
          "SAME_CELL_NOT_WHOLE_CELL_DR: backup sink shares source cell fault domain");
    }
  }
  return Status::success();
}

Status validate_cell_dag_bundle_integrity(const CellDagBackupBundleV22& bundle) {
  if (is_zero(bundle.origin_cluster_uuid) || is_zero(bundle.source_cluster_uuid) ||
      is_zero(bundle.source_cell_uuid) || is_zero(bundle.source_authority_scope_id) ||
      bundle.source_authority_epoch == 0U || bundle.exported_at_unix_s == 0U) {
    return Status::failure(PortErrc::invalid_argument, "missing required cell backup identity");
  }
  auto gid = fw6::compute_hfpr_geometry_id(bundle.source_geometry);
  if (!gid || gid.value() != bundle.source_geometry_id) {
    return Status::failure(PortErrc::invalid_argument, "invalid source HFPR v2.2 geometry");
  }
  for (const auto& lx : bundle.source_layouts) {
    if (fw6::validate_hfpx_v22(lx).code != format::FormatErrc::none) {
      return Status::failure(PortErrc::invalid_argument, "invalid source HFPX v2.2 layout");
    }
  }
  for (const auto& pc : bundle.packed_containers) {
    if (!fw6::encode_hfpc_v22(pc)) {
      return Status::failure(PortErrc::invalid_argument, "invalid HFPC v2.2 container");
    }
  }
  for (const auto& pt : bundle.active_transition_plans) {
    if (fw6::validate_hfpt_v22(pt).code != format::FormatErrc::none) {
      return Status::failure(PortErrc::invalid_argument, "invalid HFPT v2.2 transition plan");
    }
  }

  std::unordered_map<Digest256, const PackedBlobRecordV22*, DigestHash> blob_map;
  for (const auto& b : bundle.blobs) {
    if (is_zero(b.blob_cid) || !blob_map.emplace(b.blob_cid, &b).second) {
      return Status::failure(PortErrc::invalid_argument, "zero or duplicate BlobCID in backup");
    }
    if (b.payload_present) {
      if (b.logical_payload.size() != b.logical_bytes ||
          fw6::compute_blob_cid_v2(b.logical_payload) != b.blob_cid) {
        return Status::failure(PortErrc::checksum_mismatch, "BlobCID digest mismatch in backup");
      }
    } else if (!b.logical_payload.empty()) {
      return Status::failure(PortErrc::invalid_argument,
                             "absent/unavailable blob must not carry fabricated payload bytes");
    }
  }

  std::unordered_map<Digest256, const fw6::HfdtNodeV21*, DigestHash> hfdt_map;
  for (const auto& [tid, node] : bundle.hfdt_nodes) {
    const auto computed = fw6::compute_hfdt_tree_id_v21(node);
    if (!computed || computed.value() != tid || !hfdt_map.emplace(tid, &node).second) {
      return Status::failure(PortErrc::checksum_mismatch, "HFDT v2.1 TreeID mismatch or duplicate");
    }
  }
  // Iterative DAG / cycle / target verification across all HFDT nodes (OOM-safe, zero recursion!)
  for (const auto& [root_tid, root_node] : bundle.hfdt_nodes) {
    static_cast<void>(root_node);
    std::deque<std::pair<Digest256, std::uint32_t>> q{{root_tid, 0U}};
    std::set<Digest256> seen;
    while (!q.empty()) {
      const auto [cur_id, depth] = q.front();
      q.pop_front();
      if (depth > fw6::kMaxHfdtMsb9Bits + 16U) {
        return Status::failure(PortErrc::corrupt_data, "HFDT depth limit / cycle detected");
      }
      if (!seen.insert(cur_id).second) continue;
      auto it = hfdt_map.find(cur_id);
      if (it == hfdt_map.end()) {
        return Status::failure(PortErrc::corrupt_data, "dangling HFDT child reference");
      }
      const auto& n = *it->second;
      if (n.kind == fw6::HfdtNodeKind::branch) {
        if (n.left_id == cur_id || n.right_id == cur_id) {
          return Status::failure(PortErrc::corrupt_data, "HFDT self-loop");
        }
        q.emplace_back(n.left_id, depth + 1U);
        q.emplace_back(n.right_id, depth + 1U);
      } else if (n.kind == fw6::HfdtNodeKind::entry) {
        if (n.entry_kind == fw6::HfdtEntryKind::dir) {
          if (n.target_digest == cur_id || hfdt_map.find(n.target_digest) == hfdt_map.end()) {
            return Status::failure(PortErrc::corrupt_data, "dangling HFDT subdirectory target");
          }
          q.emplace_back(n.target_digest, depth + 1U);
        } else if (n.entry_kind != fw6::HfdtEntryKind::gitlink) {
          if (blob_map.find(n.target_digest) == blob_map.end()) {
            return Status::failure(PortErrc::corrupt_data, "dangling HFDT blob/symlink target");
          }
        }
      }
    }
  }

  std::unordered_map<Digest256, const fw6::CommitRecordV21*, DigestHash> hfcm_map;
  for (const auto& [cid, c] : bundle.hfcm_commits) {
    const auto computed = fw6::compute_hfcm_commit_id_v21(c);
    if (!computed || computed.value() != cid || !hfcm_map.emplace(cid, &c).second) {
      return Status::failure(PortErrc::checksum_mismatch, "HFCM v2.1 CommitID mismatch");
    }
    if (hfdt_map.find(c.tree_root) == hfdt_map.end() ||
        blob_map.find(c.message_object) == blob_map.end()) {
      return Status::failure(PortErrc::corrupt_data,
                             "HFCM v2.1 commit missing tree_root or message_object");
    }
  }

  std::unordered_map<Digest256, const fw6::CollabEventV21*, DigestHash> hfev_map;
  for (const auto& [eid, ev] : bundle.hfev_events) {
    const auto computed = fw6::compute_hfev_event_id_v21(ev);
    if (!computed || computed.value() != eid || !hfev_map.emplace(eid, &ev).second) {
      return Status::failure(PortErrc::checksum_mismatch, "HFEV v2.1 EventID mismatch");
    }
    if (ev.body.origin_cluster_uuid != bundle.origin_cluster_uuid) {
      return Status::failure(PortErrc::invalid_argument,
                             "HFEV v2.1 origin_cluster_uuid does not match bundle origin");
    }
    if (ev.sig_alg == fw6::HfevSigAlg::ed25519) {
      auto kit = bundle.hfev_actor_public_keys.find(ev.body.actor_key_id);
      if (kit == bundle.hfev_actor_public_keys.end() ||
          !fw6::verify_hfev_ed25519_v21(ev, kit->second)) {
        return Status::failure(PortErrc::unauthenticated,
                               "HFEV v2.1 actor signature verification failed");
      }
    }
  }
  for (const auto& [eid, ev] : bundle.hfev_events) {
    static_cast<void>(eid);
    if (ev.body.stream_sequence > 0U) {
      if (!ev.body.previous_event.has_value()) {
        return Status::failure(PortErrc::corrupt_data, "HFEV missing previous_event");
      }
      auto pit = hfev_map.find(*ev.body.previous_event);
      if (pit == hfev_map.end() || pit->second->body.stream_id != ev.body.stream_id ||
          pit->second->body.stream_sequence + 1U != ev.body.stream_sequence) {
        return Status::failure(PortErrc::corrupt_data, "broken HFEV v2.1 hash chain");
      }
    }
  }

  for (const auto& ref : bundle.repository_refs) {
    const std::span<const Byte> rn(reinterpret_cast<const Byte*>(ref.ref_name.data()),
                                   ref.ref_name.size());
    if (is_zero(ref.repository_id) || !fw6::is_valid_git_ref_name(rn) ||
        ref.ref_generation == 0U || hfcm_map.find(ref.head_commit_id) == hfcm_map.end()) {
      return Status::failure(PortErrc::invalid_argument, "invalid repository ref binding");
    }
  }

  std::set<std::string> seen_paths;
  for (const auto& pb : bundle.path_bindings) {
    if (pb.canonical_path.empty() || pb.canonical_path.front() != '/' ||
        !seen_paths.insert(pb.canonical_path).second || pb.object_generation == 0U) {
      return Status::failure(PortErrc::invalid_argument, "invalid or duplicate canonical_path");
    }
    if (pb.version_record.origin_cluster_uuid != bundle.origin_cluster_uuid) {
      return Status::failure(PortErrc::invalid_argument,
                             "HFVR origin_cluster_uuid mismatch with bundle origin_cluster_uuid");
    }
    if (!format::compute_version_id_v2(pb.version_record)) {
      return Status::failure(PortErrc::invalid_argument, "invalid HFVR v2.0 record");
    }
    auto bit = blob_map.find(pb.blob_cid);
    if (bit == blob_map.end() || bit->second->logical_bytes != pb.version_record.logical_bytes) {
      return Status::failure(PortErrc::corrupt_data, "path binding BlobCID or size mismatch");
    }
  }
  return Status::success();
}

Result<Bytes> encode_cell_dag_unsigned_body(const CellDagBackupBundleV22& bundle) {
  if (auto st = validate_cell_dag_bundle_integrity(bundle); !st) {
    return Result<Bytes>::failure(st.error());
  }
  BufWriter w;
  w.fixed(bundle.origin_cluster_uuid);
  w.fixed(bundle.source_cluster_uuid);
  w.fixed(bundle.source_cell_uuid);
  w.fixed(bundle.source_authority_scope_id);
  w.u64(bundle.source_authority_epoch);
  w.str(bundle.source_fault_domain_id);
  w.u64(bundle.exported_at_unix_s);

  auto enc_g = fw6::encode_hfpr_v22(bundle.source_geometry);
  if (!enc_g) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFPR failed");
  w.bytes32(enc_g.value());
  w.fixed(bundle.source_geometry_id);

  w.u32(static_cast<std::uint32_t>(bundle.source_layouts.size()));
  for (const auto& lx : bundle.source_layouts) {
    auto enc = fw6::encode_hfpx_v22(lx);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFPX failed");
    w.bytes32(enc.value());
  }
  w.u32(static_cast<std::uint32_t>(bundle.packed_containers.size()));
  for (const auto& pc : bundle.packed_containers) {
    auto enc = fw6::encode_hfpc_v22(pc);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFPC failed");
    w.bytes32(enc.value());
  }
  w.u32(static_cast<std::uint32_t>(bundle.active_transition_plans.size()));
  for (const auto& pt : bundle.active_transition_plans) {
    auto enc = fw6::encode_hfpt_v22(pt);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFPT failed");
    w.bytes32(enc.value());
  }

  w.u32(static_cast<std::uint32_t>(bundle.hfdt_nodes.size()));
  for (const auto& [tid, node] : bundle.hfdt_nodes) {
    auto enc = fw6::encode_hfdt_v21(node);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFDT failed");
    w.fixed(tid);
    w.bytes32(enc.value());
  }
  w.u32(static_cast<std::uint32_t>(bundle.hfcm_commits.size()));
  for (const auto& [cid, c] : bundle.hfcm_commits) {
    auto enc = fw6::encode_hfcm_v21(c);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFCM failed");
    w.fixed(cid);
    w.bytes32(enc.value());
  }
  w.u32(static_cast<std::uint32_t>(bundle.hfev_events.size()));
  for (const auto& [eid, ev] : bundle.hfev_events) {
    auto enc = fw6::encode_hfev_v21(ev);
    if (!enc) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFEV failed");
    w.fixed(eid);
    w.bytes32(enc.value());
  }
  w.u32(static_cast<std::uint32_t>(bundle.hfev_actor_public_keys.size()));
  for (const auto& [kid, pub] : bundle.hfev_actor_public_keys) {
    w.fixed(kid);
    w.fixed(pub);
  }
  w.u32(static_cast<std::uint32_t>(bundle.repository_refs.size()));
  for (const auto& r : bundle.repository_refs) {
    w.fixed(r.repository_id);
    w.str(r.ref_name);
    w.u64(r.ref_generation);
    w.fixed(r.head_commit_id);
  }
  w.u32(static_cast<std::uint32_t>(bundle.path_bindings.size()));
  for (const auto& pb : bundle.path_bindings) {
    auto enc_vr = format::encode_version_record_v2(pb.version_record);
    if (!enc_vr) return Result<Bytes>::failure(PortErrc::invalid_argument, "encode HFVR failed");
    w.str(pb.canonical_path);
    w.bytes32(enc_vr.value());
    w.fixed(pb.blob_cid);
    w.u64(pb.object_generation);
  }
  w.u32(static_cast<std::uint32_t>(bundle.blobs.size()));
  for (const auto& b : bundle.blobs) {
    w.fixed(b.blob_cid);
    w.u64(b.logical_bytes);
    w.u8(b.payload_present ? 1U : 0U);
    w.bytes32(b.logical_payload);
  }
  w.str(bundle.signer_id);
  w.u64(bundle.signer_key_epoch);
  return Result<Bytes>::success(std::move(w.buf));
}

Result<Digest256> compute_cell_dag_signing_digest(std::span<const Byte> unsigned_body) {
  if (unsigned_body.empty()) {
    return Result<Digest256>::failure(PortErrc::invalid_argument, "empty unsigned body");
  }
  platform::crypto::Blake3Hasher h;
  h.update(kDrSignDomain);
  h.update_le64(unsigned_body.size());
  h.update(unsigned_body);
  return Result<Digest256>::success(h.finalize());
}

Result<Digest256> write_signed_cell_dag_bundle(const std::filesystem::path& repository_dir,
                                               const CellDagBackupBundleV22& signed_bundle) {
  if (repository_dir.empty() || signed_bundle.signer_id.empty() ||
      is_zero(signed_bundle.ed25519_signature)) {
    return Result<Digest256>::failure(PortErrc::invalid_argument,
                                      "missing repository_dir or signature");
  }
  auto unsigned_body = encode_cell_dag_unsigned_body(signed_bundle);
  if (!unsigned_body) return Result<Digest256>::failure(unsigned_body.error());

  BufWriter env;
  env.fixed(kBundleMagic);
  env.u32(202U);
  env.bytes32(unsigned_body.value());
  env.fixed(signed_bundle.ed25519_signature);
  const std::uint32_t crc = platform::crypto::crc32c(env.buf);
  env.u32(crc);

  platform::crypto::Blake3Hasher id_h;
  id_h.update(kDrIdDomain);
  id_h.update(env.buf);
  const Digest256 manifest_digest = id_h.finalize();

  std::error_code ec;
  const auto bundles_dir = repository_dir / "w6_cell_bundles";
  std::filesystem::create_directories(bundles_dir, ec);
  if (ec) return Result<Digest256>::failure(PortErrc::io_error, ec.message());
  auto dfd = wal::open_directory_nofollow(bundles_dir, true);
  if (!dfd) return Result<Digest256>::failure(PortErrc::io_error, dfd.error().message);

  const std::string fname = hex_digest(manifest_digest) + ".hfdb";
  if (auto wst = wal::write_atomic_file(
          dfd.value().get(), fname, std::as_bytes(std::span<const Byte>(env.buf)), "hfdb");
      !wst) {
    return Result<Digest256>::failure(PortErrc::io_error, wst.error().message);
  }
  if (auto dst = wal::sync_dir(dfd.value().get()); !dst) {
    return Result<Digest256>::failure(PortErrc::io_error, dst.error().message);
  }
  return Result<Digest256>::success(manifest_digest);
}

Result<std::pair<CellDagBackupBundleV22, Bytes>> read_signed_cell_dag_bundle(
    const std::filesystem::path& repository_dir, const Digest256& manifest_digest) {
  const auto bundles_dir = repository_dir / "w6_cell_bundles";
  auto dfd = wal::open_directory_nofollow(bundles_dir, false);
  if (!dfd) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::not_found,
                                                                     "backup directory missing");
  }
  auto fd = wal::openat_readonly_nofollow(dfd.value().get(), hex_digest(manifest_digest) + ".hfdb");
  if (!fd) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::not_found,
                                                                     "backup bundle not found");
  }
  auto fsz = wal::regular_file_size(fd.value().get());
  if (!fsz || fsz.value() < 80U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "truncated backup bundle");
  }
  std::vector<std::byte> raw(static_cast<std::size_t>(fsz.value()));
  if (auto rst = wal::pread_all(fd.value().get(), raw, 0U); !rst) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::io_error,
                                                                     rst.error().message);
  }
  const std::span<const Byte> all(reinterpret_cast<const Byte*>(raw.data()), raw.size());
  platform::crypto::Blake3Hasher id_h;
  id_h.update(kDrIdDomain);
  id_h.update(all);
  if (id_h.finalize() != manifest_digest) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(
        PortErrc::checksum_mismatch, "backup bundle digest mismatch");
  }

  BufReader env{all.first(all.size() - 4U)};
  BufReader crc_rd{all.last(4U)};
  std::uint32_t stored_crc = 0U;
  if (!crc_rd.u32(stored_crc) ||
      stored_crc != platform::crypto::crc32c(all.first(all.size() - 4U))) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::checksum_mismatch,
                                                                     "backup bundle CRC32C failed");
  }
  std::array<Byte, 4> magic{};
  std::uint32_t ver = 0U;
  Bytes unsigned_body;
  CellDagBackupBundleV22 out;
  if (!env.fixed(magic) || magic != kBundleMagic || !env.u32(ver) || ver != 202U ||
      !env.bytes32(unsigned_body) || !env.fixed(out.ed25519_signature) || !env.sp.empty()) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "corrupt bundle envelope");
  }

  BufReader r{unsigned_body};
  Bytes tmp;
  if (!r.fixed(out.origin_cluster_uuid) || !r.fixed(out.source_cluster_uuid) ||
      !r.fixed(out.source_cell_uuid) || !r.fixed(out.source_authority_scope_id) ||
      !r.u64(out.source_authority_epoch) || !r.str(out.source_fault_domain_id) ||
      !r.u64(out.exported_at_unix_s) || !r.bytes32(tmp)) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "corrupt bundle header");
  }
  auto g = fw6::decode_hfpr_v22(tmp);
  if (!g || !r.fixed(out.source_geometry_id)) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "corrupt bundle HFPR");
  }
  out.source_geometry = g.value();

  std::uint32_t cnt = 0U;
  if (!r.u32(cnt) || cnt > 262144U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFPX count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    if (!r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFPX bytes");
    }
    auto lx = fw6::decode_hfpx_v22(tmp);
    if (!lx) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFPX record");
    }
    out.source_layouts.push_back(lx.value());
  }
  if (!r.u32(cnt) || cnt > 65536U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFPC count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    if (!r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFPC bytes");
    }
    auto pc = fw6::decode_hfpc_v22(tmp);
    if (!pc) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFPC record");
    }
    out.packed_containers.push_back(std::move(pc).value());
  }
  if (!r.u32(cnt) || cnt > 65536U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFPT count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    if (!r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFPT bytes");
    }
    auto pt = fw6::decode_hfpt_v22(tmp);
    if (!pt) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFPT record");
    }
    out.active_transition_plans.push_back(pt.value());
  }

  if (!r.u32(cnt) || cnt > 524288U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFDT count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    Digest256 id{};
    if (!r.fixed(id) || !r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFDT entry");
    }
    auto n = fw6::decode_hfdt_v21(tmp);
    if (!n) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFDT node");
    }
    out.hfdt_nodes.emplace_back(id, std::move(n).value());
  }
  if (!r.u32(cnt) || cnt > 262144U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFCM count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    Digest256 id{};
    if (!r.fixed(id) || !r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFCM entry");
    }
    auto c = fw6::decode_hfcm_v21(tmp);
    if (!c) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFCM commit");
    }
    out.hfcm_commits.emplace_back(id, std::move(c).value());
  }
  if (!r.u32(cnt) || cnt > 262144U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFEV count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    Digest256 id{};
    if (!r.fixed(id) || !r.bytes32(tmp)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFEV entry");
    }
    auto ev = fw6::decode_hfev_v21(tmp);
    if (!ev) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "bad HFEV event");
    }
    out.hfev_events.emplace_back(id, std::move(ev).value());
  }
  if (!r.u32(cnt) || cnt > 65536U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad actor key count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    Digest256 kid{};
    ports::Ed25519PublicKey pub{};
    if (!r.fixed(kid) || !r.fixed(pub)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt actor key");
    }
    out.hfev_actor_public_keys[kid] = pub;
  }
  if (!r.u32(cnt) || cnt > 65536U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad ref count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    PackedRefRecordV22 ref;
    if (!r.fixed(ref.repository_id) || !r.str(ref.ref_name) || !r.u64(ref.ref_generation) ||
        !r.fixed(ref.head_commit_id)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt ref record");
    }
    out.repository_refs.push_back(std::move(ref));
  }
  if (!r.u32(cnt) || cnt > 262144U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad path count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    PackedPathRecordV22 pb;
    if (!r.str(pb.canonical_path) || !r.bytes32(tmp) || !r.fixed(pb.blob_cid) ||
        !r.u64(pb.object_generation)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt path record");
    }
    auto vr = format::decode_version_record_v2(tmp);
    if (!vr) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt HFVR record");
    }
    pb.version_record = vr.value();
    out.path_bindings.push_back(std::move(pb));
  }
  if (!r.u32(cnt) || cnt > 262144U) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "bad blob count");
  }
  for (std::uint32_t i = 0U; i != cnt; ++i) {
    PackedBlobRecordV22 b;
    std::uint8_t present = 0U;
    if (!r.fixed(b.blob_cid) || !r.u64(b.logical_bytes) || !r.u8(present) || present > 1U ||
        !r.bytes32(b.logical_payload)) {
      return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt blob record");
    }
    b.payload_present = (present == 1U);
    out.blobs.push_back(std::move(b));
  }
  if (!r.str(out.signer_id) || !r.u64(out.signer_key_epoch) || !r.sp.empty()) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(PortErrc::corrupt_data,
                                                                     "corrupt signer footer");
  }
  if (auto vst = validate_cell_dag_bundle_integrity(out); !vst) {
    return Result<std::pair<CellDagBackupBundleV22, Bytes>>::failure(vst.error());
  }
  return Result<std::pair<CellDagBackupBundleV22, Bytes>>::success(
      {std::move(out), std::move(unsigned_body)});
}

}  // namespace harnessfs::backup::w6
