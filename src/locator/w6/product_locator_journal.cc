#include "product_locator_journal.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

namespace harnessfs::locator::w6 {
namespace {

namespace fw6 = format::w6;
namespace ports = platform::ports;
namespace ports_w6 = platform::ports::w6;
namespace wal = platform::wal;

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using PortErrc = ports::PortErrc;
using Status = ports::Status;
template <class T>
using Result = ports::Result<T>;

constexpr std::uint32_t kWalRecordGeometry = 1U;
constexpr std::uint32_t kWalRecordLocatorRoot = 2U;
constexpr std::uint32_t kWalRecordRetireLayout = 3U;
constexpr std::size_t kMaxRootCommitBytes = 1024U;
constexpr std::string_view kHfwrLeafV22Domain = fw6::domain_tag("HFWR-LEAF-v2.2");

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

std::string page_file_name(const Digest256& layout_digest, std::uint32_t page_idx) {
  return "hfwr_" + hex_digest(layout_digest) + "_p" + std::to_string(page_idx) + ".page";
}

void put_u32(Bytes& out, std::uint32_t v) {
  for (unsigned s = 0U; s < 32U; s += 8U) out.push_back(static_cast<Byte>((v >> s) & 0xFFU));
}

bool get_u32(std::span<const Byte>& in, std::uint32_t& out) noexcept {
  if (in.size() < 4U) return false;
  out = static_cast<std::uint32_t>(in[0]) | (static_cast<std::uint32_t>(in[1]) << 8U) |
        (static_cast<std::uint32_t>(in[2]) << 16U) | (static_cast<std::uint32_t>(in[3]) << 24U);
  in = in.subspan(4U);
  return true;
}

Result<Bytes> encode_root_wal_payload(const ports_w6::ProductLocatorCommitRootV22& root,
                                      std::uint32_t page_count, std::uint64_t sup,
                                      std::uint64_t com) {
  auto enc_hfpx = fw6::encode_hfpx_v22(root.layout, sup, com);
  if (!enc_hfpx) {
    return Result<Bytes>::failure(PortErrc::invalid_argument, "invalid HFPX v2.2 layout");
  }
  Bytes buf;
  buf.reserve(enc_hfpx.value().size() + 72U);
  buf.insert(buf.end(), enc_hfpx.value().begin(), enc_hfpx.value().end());
  buf.insert(buf.end(), root.layout_digest.begin(), root.layout_digest.end());
  buf.insert(buf.end(), root.receipt_merkle_root.begin(), root.receipt_merkle_root.end());
  put_u32(buf, root.distinct_receipt_count);
  put_u32(buf, page_count);
  if (buf.size() > kMaxRootCommitBytes) {
    return Result<Bytes>::failure(PortErrc::invalid_argument, "root commitment exceeds 1 KiB");
  }
  return Result<Bytes>::success(std::move(buf));
}

struct DecodedRootRecord {
  ports_w6::ProductLocatorCommitRootV22 root{};
  std::uint32_t page_count{};
};

Result<DecodedRootRecord> decode_root_wal_payload(std::span<const Byte> in, std::uint64_t sup,
                                                  std::uint64_t com) {
  if (in.size() != fw6::kHfpxV22FrameSize + 72U) {
    return Result<DecodedRootRecord>::failure(PortErrc::corrupt_data, "bad root WAL length");
  }
  auto dec_hfpx = fw6::decode_hfpx_v22(in.first(fw6::kHfpxV22FrameSize), sup, com);
  if (!dec_hfpx) {
    return Result<DecodedRootRecord>::failure(PortErrc::corrupt_data, "corrupt HFPX in WAL");
  }
  DecodedRootRecord out;
  out.root.layout = dec_hfpx.value();
  auto tail = in.subspan(fw6::kHfpxV22FrameSize);
  std::copy_n(tail.begin(), 32U, out.root.layout_digest.begin());
  tail = tail.subspan(32U);
  std::copy_n(tail.begin(), 32U, out.root.receipt_merkle_root.begin());
  tail = tail.subspan(32U);
  if (!get_u32(tail, out.root.distinct_receipt_count) || !get_u32(tail, out.page_count)) {
    return Result<DecodedRootRecord>::failure(PortErrc::corrupt_data, "truncated root WAL tail");
  }
  return Result<DecodedRootRecord>::success(out);
}

}  // namespace

Result<Digest256> compute_binary_merkle_root_v22(std::span<const Digest256> leaves) {
  if (leaves.empty() || leaves.size() > 65536U) {
    return Result<Digest256>::failure(PortErrc::invalid_argument, "invalid Merkle leaf count");
  }
  if (leaves.size() == 1U) return Result<Digest256>::success(leaves[0]);
  std::vector<Digest256> cur(leaves.begin(), leaves.end());
  std::uint16_t level = 1U;
  while (cur.size() > 1U) {
    const std::size_t pairs = (cur.size() + 1U) / 2U;
    std::vector<Digest256> next(pairs);
    for (std::size_t j = 0U; j != pairs; ++j) {
      const auto& left = cur[j * 2U];
      const auto& right = (j * 2U + 1U < cur.size()) ? cur[j * 2U + 1U] : left;
      next[j] = fw6::compute_hfpx_merkle_parent(level, static_cast<std::uint32_t>(j), left, right);
    }
    cur = std::move(next);
    ++level;
  }
  return Result<Digest256>::success(cur[0]);
}

Result<Digest256> compute_receipt_merkle_root_v22(
    const Digest256& layout_digest, std::uint32_t expected_total_positions,
    std::span<const fw6::ProductWriteReceiptV22> receipts, std::uint64_t supported_features,
    std::uint64_t committed_features) {
  if (is_zero(layout_digest) || expected_total_positions == 0U ||
      expected_total_positions > 65536U || receipts.size() != expected_total_positions) {
    return Result<Digest256>::failure(PortErrc::invalid_argument,
                                      "V22-GRILL-R2-13: incomplete receipt set for Merkle root");
  }
  std::vector<const fw6::ProductWriteReceiptV22*> ordered(expected_total_positions, nullptr);
  for (const auto& r : receipts) {
    if (r.flat_index >= expected_total_positions || ordered[r.flat_index] != nullptr) {
      return Result<Digest256>::failure(PortErrc::invalid_argument,
                                        "duplicate or out-of-range HFWR flat_index");
    }
    ordered[r.flat_index] = &r;
  }
  std::vector<Digest256> leaves(expected_total_positions);
  for (std::uint32_t i = 0U; i != expected_total_positions; ++i) {
    auto enc = fw6::encode_hfwr_v22(*ordered[i], supported_features, committed_features);
    if (!enc) {
      return Result<Digest256>::failure(PortErrc::invalid_argument, "invalid HFWR v2.2 in set");
    }
    platform::crypto::Blake3Hasher h;
    h.update(kHfwrLeafV22Domain);
    h.update_le32(i);
    h.update(enc.value());
    leaves[i] = h.finalize();
  }
  auto tree_root = compute_binary_merkle_root_v22(leaves);
  if (!tree_root) return tree_root;
  return Result<Digest256>::success(fw6::compute_hfwr_receipt_merkle_root(
      layout_digest, expected_total_positions, tree_root.value()));
}

struct ProductLocatorJournal::Impl {
  ProductLocatorJournalConfig config;
  mutable std::mutex mu;
  std::unique_ptr<wal::WalLog> wal_log;
  wal::UniqueFd pages_dir_fd;
  std::filesystem::path pages_dir;
  std::unordered_map<Digest256, fw6::ProductRaidGeometryV22, DigestHash> geometries;
  std::map<ProductLocatorKeyV22, ports_w6::ProductLocatorCommitRootV22> active_roots;
  std::unordered_map<Digest256, ports_w6::ProductLocatorCommitRootV22, DigestHash> layouts_by_id;
  std::unordered_map<Digest256, std::uint32_t, DigestHash> page_counts;
  std::set<Digest256> retired_layouts;

  Status apply_replay_record(const wal::WalRecordView& rec) {
    const std::span<const Byte> raw(reinterpret_cast<const Byte*>(rec.payload.data()),
                                    rec.payload.size());
    if (rec.record_type == kWalRecordGeometry) {
      auto g = fw6::decode_hfpr_v22(raw, config.supported_features, config.committed_features);
      if (!g) return Status::failure(PortErrc::corrupt_data, "corrupt HFPR in WAL");
      auto gid = fw6::compute_hfpr_geometry_id(g.value());
      if (!gid) return Status::failure(PortErrc::corrupt_data, "corrupt HFPR id");
      geometries[gid.value()] = g.value();
      return Status::success();
    }
    if (rec.record_type == kWalRecordLocatorRoot) {
      auto dec = decode_root_wal_payload(raw, config.supported_features, config.committed_features);
      if (!dec) return Status::failure(dec.error());
      const auto& r = dec.value().root;
      const ProductLocatorKeyV22 key{r.layout.object_or_container_id, r.layout.object_generation,
                                     r.layout.stripe_index};
      active_roots[key] = r;
      layouts_by_id[r.layout_digest] = r;
      page_counts[r.layout_digest] = dec.value().page_count;
      return Status::success();
    }
    if (rec.record_type == kWalRecordRetireLayout) {
      if (raw.size() != 32U) return Status::failure(PortErrc::corrupt_data, "bad retire WAL size");
      Digest256 ld{};
      std::copy_n(raw.begin(), 32U, ld.begin());
      retired_layouts.insert(ld);
      if (auto lit = layouts_by_id.find(ld); lit != layouts_by_id.end()) {
        const ProductLocatorKeyV22 key{lit->second.layout.object_or_container_id,
                                       lit->second.layout.object_generation,
                                       lit->second.layout.stripe_index};
        if (auto ait = active_roots.find(key);
            ait != active_roots.end() && ait->second.layout_digest == ld) {
          active_roots.erase(ait);
        }
        layouts_by_id.erase(lit);
      }
      page_counts.erase(ld);
      return Status::success();
    }
    return Status::failure(PortErrc::corrupt_data, "unknown locator_w6 WAL record_type");
  }
};

ProductLocatorJournal::ProductLocatorJournal(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
ProductLocatorJournal::~ProductLocatorJournal() = default;

Result<std::unique_ptr<ProductLocatorJournal>> ProductLocatorJournal::open(
    ProductLocatorJournalConfig config) {
  if (config.state_directory.empty() || is_zero(config.authority_scope.cluster_uuid) ||
      is_zero(config.authority_scope.cell_uuid) ||
      is_zero(config.authority_scope.authority_scope_id) ||
      config.authority_scope.authority_epoch == 0U ||
      config.max_receipt_page_bytes < fw6::kHfwrV22FrameSize + 16U ||
      config.max_receipt_page_bytes > 65536U) {
    return Result<std::unique_ptr<ProductLocatorJournal>>::failure(
        PortErrc::invalid_argument, "invalid ProductLocatorJournalConfig");
  }
  std::error_code ec;
  const auto pages_dir = config.state_directory / "receipt_pages";
  std::filesystem::create_directories(pages_dir, ec);
  if (ec) {
    return Result<std::unique_ptr<ProductLocatorJournal>>::failure(PortErrc::io_error, ec.message());
  }
  auto pdir_fd = wal::open_directory_nofollow(pages_dir, true);
  if (!pdir_fd) {
    return Result<std::unique_ptr<ProductLocatorJournal>>::failure(
        PortErrc::io_error, pdir_fd.error().message);
  }
  (void)wal::sweep_temp_orphans(pdir_fd.value().get());

  auto impl = std::make_unique<Impl>();
  impl->config = std::move(config);
  impl->pages_dir = pages_dir;
  impl->pages_dir_fd = std::move(pdir_fd).value();

  wal::WalOptions wopts;
  wopts.wal_filename = "product_locator.wal";
  wopts.lock_filename = "product_locator.lock";
  Impl* raw_impl = impl.get();
  auto wres = wal::WalLog::open(
      impl->config.state_directory, wopts, [raw_impl](const wal::WalRecordView& rec) {
        auto st = raw_impl->apply_replay_record(rec);
        return st ? wal::Status::success()
                  : wal::Status::failure(wal::WalErrc::corrupt_wal, 0, st.error().message);
      });
  if (!wres) {
    return Result<std::unique_ptr<ProductLocatorJournal>>::failure(
        wres.error().code == wal::WalErrc::corrupt_wal ? PortErrc::corrupt_data
                                                       : PortErrc::io_error,
        wres.error().message);
  }
  impl->wal_log = std::move(wres).value();
  return Result<std::unique_ptr<ProductLocatorJournal>>::success(
      std::unique_ptr<ProductLocatorJournal>(new ProductLocatorJournal(std::move(impl))));
}

Result<Digest256> ProductLocatorJournal::register_geometry(
    const fw6::ProductRaidGeometryV22& geometry) {
  auto enc = fw6::encode_hfpr_v22(geometry, impl_->config.supported_features,
                                  impl_->config.committed_features);
  if (!enc) {
    return Result<Digest256>::failure(
        enc.error().code == format::FormatErrc::unsupported_feature ? PortErrc::unsupported_feature
                                                                    : PortErrc::invalid_argument,
        "invalid HFPR v2.2 geometry");
  }
  auto gid = fw6::compute_hfpr_geometry_id(geometry);
  if (!gid) return Result<Digest256>::failure(PortErrc::invalid_argument, "HFPR digest failed");

  std::lock_guard<std::mutex> lk(impl_->mu);
  if (auto it = impl_->geometries.find(gid.value()); it != impl_->geometries.end()) {
    return Result<Digest256>::success(gid.value());
  }
  if (impl_->config.raft_log != nullptr) {
    ports::RaftProposeRequest req{
        impl_->config.authority_scope, impl_->config.authority_scope.cell_uuid,
        impl_->config.authority_scope.authority_epoch, 0U,
        static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::product_geometry_register),
        geometry.required_features, enc.value()};
    if (auto pr = impl_->config.raft_log->propose(req); !pr) {
      return Result<Digest256>::failure(pr.error());
    }
  }
  auto app = impl_->wal_log->append(kWalRecordGeometry,
                                    std::as_bytes(std::span<const Byte>(enc.value())));
  if (!app) return Result<Digest256>::failure(PortErrc::io_error, app.error().message);
  impl_->geometries[gid.value()] = geometry;
  return Result<Digest256>::success(gid.value());
}

Result<fw6::ProductRaidGeometryV22> ProductLocatorJournal::lookup_geometry(
    const Digest256& geometry_id) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->geometries.find(geometry_id);
  if (it == impl_->geometries.end()) {
    return Result<fw6::ProductRaidGeometryV22>::failure(PortErrc::not_found, "geometry not found");
  }
  return Result<fw6::ProductRaidGeometryV22>::success(it->second);
}

Status ProductLocatorJournal::publish_root(
    const ports_w6::ProductLocatorCommitRootV22& commit_root,
    std::span<const fw6::ProductWriteReceiptV22> full_receipts) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  const auto& x = commit_root.layout;
  const auto& sc = impl_->config.authority_scope;
  if (x.cluster_uuid != sc.cluster_uuid || x.cell_uuid != sc.cell_uuid ||
      x.authority_scope_id != sc.authority_scope_id) {
    return Status::failure(PortErrc::invalid_argument, "HFPX scope mismatch");
  }
  if (x.authority_epoch < sc.authority_epoch) {
    return Status::failure(PortErrc::stale_epoch, "obsolete HFPX authority_epoch",
                           sc.authority_epoch);
  }
  if (impl_->retired_layouts.find(commit_root.layout_digest) != impl_->retired_layouts.end()) {
    return Status::failure(PortErrc::stale_epoch, "retired HFPX layout cannot be republished");
  }
  auto git = impl_->geometries.find(x.geometry_id);
  if (git == impl_->geometries.end()) {
    return Status::failure(PortErrc::not_found, "HFPX geometry_id not registered");
  }
  const auto& geom = git->second;
  if (const auto err = fw6::validate_hfpx_against_geometry(x, geom);
      err.code != format::FormatErrc::none) {
    return Status::failure(PortErrc::invalid_argument, "HFPX violates geometry constraints");
  }
  const auto ldig = fw6::compute_hfpx_layout_digest(x);
  if (!ldig || ldig.value() != commit_root.layout_digest) {
    return Status::failure(PortErrc::checksum_mismatch, "HFPX layout_digest mismatch");
  }

  const ProductLocatorKeyV22 key{x.object_or_container_id, x.object_generation, x.stripe_index};
  if (auto eit = impl_->active_roots.find(key); eit != impl_->active_roots.end()) {
    if (eit->second == commit_root) return Status::success();
    if (x.allocation_gen <= eit->second.layout.allocation_gen) {
      return Status::failure(PortErrc::stale_epoch, "non-advancing HFPX allocation_gen",
                             eit->second.layout.allocation_gen);
    }
  }

  const std::uint32_t nc = geom.total_positions;
  if (nc == 0U || nc > 65536U || commit_root.distinct_receipt_count != nc ||
      full_receipts.size() != nc) {
    return Status::failure(PortErrc::invalid_argument,
                           "V22-GRILL-R2-13: complete N_c HFWR v2.2 receipts required");
  }

  std::vector<const fw6::ProductWriteReceiptV22*> ordered(nc, nullptr);
  for (const auto& r : full_receipts) {
    if (r.flat_index >= nc || ordered[r.flat_index] != nullptr) {
      return Status::failure(PortErrc::invalid_argument, "duplicate or out-of-range flat_index");
    }
    if (const auto rerr = fw6::validate_hfwr_against_layout(r, geom, x);
        rerr.code != format::FormatErrc::none) {
      return Status::failure(
          rerr.code == format::FormatErrc::unsupported_feature ? PortErrc::unsupported_feature
                                                               : PortErrc::invalid_argument,
          "HFWR v2.2 failed layout/coordinate validation");
    }
    if (impl_->config.w6_auth != nullptr) {
      if (auto ast = impl_->config.w6_auth->verify_product_write_receipt_v22(r, x); !ast) {
        return ast;
      }
    } else {
      auto kit = impl_->config.trusted_node_receipt_keys.find({r.signer_node_id, r.signer_key_epoch});
      if (kit == impl_->config.trusted_node_receipt_keys.end() ||
          !fw6::verify_hfwr_v22_signature(r, kit->second)) {
        return Status::failure(PortErrc::unauthenticated, "HFWR v2.2 signature verification failed");
      }
    }
    ordered[r.flat_index] = &r;
  }

  std::vector<Digest256> shard_leaves(nc);
  std::vector<Bytes> encoded_receipts(nc);
  for (std::uint32_t i = 0U; i != nc; ++i) {
    shard_leaves[i] = ordered[i]->shard_leaf_digest;
    auto enc_r = fw6::encode_hfwr_v22(*ordered[i], impl_->config.supported_features,
                                      impl_->config.committed_features);
    if (!enc_r) return Status::failure(PortErrc::invalid_argument, "encode_hfwr_v22 failed");
    encoded_receipts[i] = std::move(enc_r).value();
  }
  const auto computed_shard_root = compute_binary_merkle_root_v22(shard_leaves);
  if (!computed_shard_root || computed_shard_root.value() != x.shard_merkle_root) {
    return Status::failure(PortErrc::checksum_mismatch,
                           "HFWR shard_leaf_digest set does not match HFPX.shard_merkle_root");
  }
  const auto computed_receipt_root = compute_receipt_merkle_root_v22(
      commit_root.layout_digest, nc, full_receipts, impl_->config.supported_features,
      impl_->config.committed_features);
  if (!computed_receipt_root || computed_receipt_root.value() != commit_root.receipt_merkle_root) {
    return Status::failure(PortErrc::checksum_mismatch,
                           "HFWR receipt set does not match commit_root.receipt_merkle_root");
  }

  // Write full N_c HFWR v2.2 receipts in bounded <= 64 KiB pages before root publication
  const std::size_t per_page =
      (impl_->config.max_receipt_page_bytes - 12U) / fw6::kHfwrV22FrameSize;
  const std::uint32_t page_cnt =
      static_cast<std::uint32_t>((nc + per_page - 1U) / per_page);
  for (std::uint32_t p = 0U; p != page_cnt; ++p) {
    const std::size_t start = static_cast<std::size_t>(p) * per_page;
    const std::size_t cnt = std::min<std::size_t>(per_page, nc - start);
    Bytes page_buf;
    page_buf.reserve(12U + cnt * fw6::kHfwrV22FrameSize);
    page_buf.insert(page_buf.end(), {'H', 'F', 'R', 'P'});
    put_u32(page_buf, p);
    put_u32(page_buf, static_cast<std::uint32_t>(cnt));
    for (std::size_t k = 0U; k != cnt; ++k) {
      const auto& er = encoded_receipts[start + k];
      page_buf.insert(page_buf.end(), er.begin(), er.end());
    }
    auto wst = wal::write_atomic_file(
        impl_->pages_dir_fd.get(), page_file_name(commit_root.layout_digest, p),
        std::as_bytes(std::span<const Byte>(page_buf)), "hfwrp");
    if (!wst) return Status::failure(PortErrc::io_error, wst.error().message);
  }
  if (auto dst = wal::sync_dir(impl_->pages_dir_fd.get()); !dst) {
    return Status::failure(PortErrc::io_error, dst.error().message);
  }

  // Root-only commitment (<= 1 KiB) in Raft (0x0301) and local hfs_wal
  auto root_payload = encode_root_wal_payload(
      commit_root, page_cnt, impl_->config.supported_features, impl_->config.committed_features);
  if (!root_payload) return Status::failure(root_payload.error());

  if (impl_->config.raft_log != nullptr) {
    ports::RaftProposeRequest req{
        sc, sc.cell_uuid, x.authority_epoch, x.allocation_gen,
        static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::product_locator_publish),
        x.required_features, root_payload.value()};
    if (auto pr = impl_->config.raft_log->propose(req); !pr) return Status::failure(pr.error());
  }

  auto app = impl_->wal_log->append(kWalRecordLocatorRoot,
                                    std::as_bytes(std::span<const Byte>(root_payload.value())));
  if (!app) return Status::failure(PortErrc::io_error, app.error().message);

  impl_->active_roots[key] = commit_root;
  impl_->layouts_by_id[commit_root.layout_digest] = commit_root;
  impl_->page_counts[commit_root.layout_digest] = page_cnt;
  return Status::success();
}

Result<ports_w6::ProductLocatorCommitRootV22> ProductLocatorJournal::lookup_root(
    const ProductLocatorKeyV22& key) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->active_roots.find(key);
  if (it == impl_->active_roots.end()) {
    return Result<ports_w6::ProductLocatorCommitRootV22>::failure(PortErrc::not_found,
                                                                  "product locator not found");
  }
  return Result<ports_w6::ProductLocatorCommitRootV22>::success(it->second);
}

Result<ports_w6::ProductLocatorCommitRootV22> ProductLocatorJournal::lookup_layout(
    const Digest256& layout_digest) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->layouts_by_id.find(layout_digest);
  if (it == impl_->layouts_by_id.end()) {
    return Result<ports_w6::ProductLocatorCommitRootV22>::failure(PortErrc::not_found,
                                                                  "HFPX layout not found");
  }
  return Result<ports_w6::ProductLocatorCommitRootV22>::success(it->second);
}

Result<std::vector<fw6::ProductWriteReceiptV22>> ProductLocatorJournal::load_paged_receipts(
    const Digest256& layout_digest) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto lit = impl_->layouts_by_id.find(layout_digest);
  auto pit = impl_->page_counts.find(layout_digest);
  if (lit == impl_->layouts_by_id.end() || pit == impl_->page_counts.end()) {
    return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::not_found,
                                                                     "paged receipts not found");
  }
  std::vector<fw6::ProductWriteReceiptV22> out;
  out.reserve(lit->second.distinct_receipt_count);
  for (std::uint32_t p = 0U; p != pit->second; ++p) {
    auto fd = wal::openat_readonly_nofollow(impl_->pages_dir_fd.get(),
                                            page_file_name(layout_digest, p));
    if (!fd) {
      return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::io_error,
                                                                       fd.error().message);
    }
    auto sz = wal::regular_file_size(fd.value().get());
    if (!sz || sz.value() < 12U || sz.value() > impl_->config.max_receipt_page_bytes) {
      return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::corrupt_data,
                                                                       "bad receipt page size");
    }
    std::vector<std::byte> raw(static_cast<std::size_t>(sz.value()));
    if (auto rst = wal::pread_all(fd.value().get(), raw, 0U); !rst) {
      return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::io_error,
                                                                       rst.error().message);
    }
    std::span<const Byte> sp(reinterpret_cast<const Byte*>(raw.data()), raw.size());
    if (sp[0] != 'H' || sp[1] != 'F' || sp[2] != 'R' || sp[3] != 'P') {
      return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::corrupt_data,
                                                                       "bad receipt page magic");
    }
    sp = sp.subspan(4U);
    std::uint32_t p_idx = 0U, cnt = 0U;
    if (!get_u32(sp, p_idx) || !get_u32(sp, cnt) || p_idx != p ||
        sp.size() != static_cast<std::size_t>(cnt) * fw6::kHfwrV22FrameSize) {
      return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::corrupt_data,
                                                                       "corrupt receipt page hdr");
    }
    for (std::uint32_t k = 0U; k != cnt; ++k) {
      auto r = fw6::decode_hfwr_v22(sp.first(fw6::kHfwrV22FrameSize),
                                    impl_->config.supported_features,
                                    impl_->config.committed_features);
      if (!r) {
        return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(PortErrc::corrupt_data,
                                                                         "corrupt paged HFWR");
      }
      out.push_back(r.value());
      sp = sp.subspan(fw6::kHfwrV22FrameSize);
    }
  }
  const auto rm = compute_receipt_merkle_root_v22(
      layout_digest, lit->second.distinct_receipt_count, out, impl_->config.supported_features,
      impl_->config.committed_features);
  if (!rm || rm.value() != lit->second.receipt_merkle_root) {
    return Result<std::vector<fw6::ProductWriteReceiptV22>>::failure(
        PortErrc::checksum_mismatch, "paged HFWR set failed receipt_merkle_root verification");
  }
  return Result<std::vector<fw6::ProductWriteReceiptV22>>::success(std::move(out));
}

std::size_t ProductLocatorJournal::receipt_page_count(const Digest256& layout_digest) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->page_counts.find(layout_digest);
  return it == impl_->page_counts.end() ? 0U : static_cast<std::size_t>(it->second);
}

bool ProductLocatorJournal::is_layout_retired(const Digest256& layout_digest) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  return impl_->retired_layouts.find(layout_digest) != impl_->retired_layouts.end();
}

Status ProductLocatorJournal::retire_physical_layout(
    const ports_w6::PhysicalLayoutEraseRequestV22& request, bool packed_container_has_live_refs) {
  if (packed_container_has_live_refs) {
    return Status::failure(PortErrc::conflict,
                           "V22-GRILL-R2-12: HFPC packed container still has live references");
  }
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (!impl_->config.old_voter_config.has_value()) {
    return Status::failure(PortErrc::unauthenticated, "missing voter configuration for HFGP v2.1");
  }
  const auto& gp = request.gc_proof_v21;
  if (gp.quorum_cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v21_physical_layout ||
      !gp.layout_retire_ext.has_value()) {
    return Status::failure(PortErrc::permission_denied,
                           "physical layout retirement requires HFGP v2.1 purpose_tag=6");
  }
  const auto& sc = impl_->config.authority_scope;
  if (request.address.cell_uuid != sc.cell_uuid || gp.cluster_uuid != sc.cluster_uuid ||
      gp.quorum_cert.cell_uuid != sc.cell_uuid || gp.authority_scope_id != sc.authority_scope_id ||
      gp.layout_retire_ext->layout_digest != request.address.layout_digest) {
    return Status::failure(PortErrc::permission_denied,
                           "HFGP v2.1 scope or layout_digest mismatch");
  }
  auto enc_gp = fw6::encode_gc_proof_v21(gp, impl_->config.supported_features,
                                         impl_->config.committed_features);
  if (!enc_gp) {
    return Status::failure(PortErrc::permission_denied, "invalid HFGP v2.1 structure");
  }
  auto ver_gp = fw6::decode_and_verify_gc_proof_v21(
      enc_gp.value(), *impl_->config.old_voter_config, impl_->config.new_voter_config,
      impl_->config.supported_features, impl_->config.committed_features);
  if (!ver_gp) {
    return Status::failure(PortErrc::permission_denied,
                           "HFGP v2.1 QuorumCertV21 verification failed");
  }

  const Digest256 ld = request.address.layout_digest;
  if (impl_->retired_layouts.find(ld) != impl_->retired_layouts.end()) return Status::success();

  auto app = impl_->wal_log->append(kWalRecordRetireLayout, std::as_bytes(std::span<const Byte>(ld)));
  if (!app) return Status::failure(PortErrc::io_error, app.error().message);

  if (auto pit = impl_->page_counts.find(ld); pit != impl_->page_counts.end()) {
    std::error_code ec;
    for (std::uint32_t p = 0U; p != pit->second; ++p) {
      std::filesystem::remove(impl_->pages_dir / page_file_name(ld, p), ec);
    }
    (void)wal::sync_dir(impl_->pages_dir_fd.get());
    impl_->page_counts.erase(pit);
  }
  impl_->retired_layouts.insert(ld);
  if (auto lit = impl_->layouts_by_id.find(ld); lit != impl_->layouts_by_id.end()) {
    const ProductLocatorKeyV22 key{lit->second.layout.object_or_container_id,
                                   lit->second.layout.object_generation,
                                   lit->second.layout.stripe_index};
    if (auto ait = impl_->active_roots.find(key);
        ait != impl_->active_roots.end() && ait->second.layout_digest == ld) {
      impl_->active_roots.erase(ait);
    }
    impl_->layouts_by_id.erase(lit);
  }
  return Status::success();
}

void ProductLocatorJournal::set_voter_configs(
    format::ResolvedVoterConfig old_cfg, std::optional<format::ResolvedVoterConfig> new_cfg) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->config.old_voter_config = std::move(old_cfg);
  impl_->config.new_voter_config = std::move(new_cfg);
}

void ProductLocatorJournal::set_authority_epoch(std::uint64_t authority_epoch) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (authority_epoch > impl_->config.authority_scope.authority_epoch) {
    impl_->config.authority_scope.authority_epoch = authority_epoch;
  }
}

}  // namespace harnessfs::locator::w6
