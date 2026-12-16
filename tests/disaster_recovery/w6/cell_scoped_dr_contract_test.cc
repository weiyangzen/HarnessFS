#include <harnessfs/restore/w6/cell_scoped_dr.hpp>
#include <harnessfs/store/w6/product_layout_store.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace fw6 = harnessfs::format::w6;
namespace ports = harnessfs::platform::ports;
namespace ports_w6 = harnessfs::platform::ports::w6;
namespace store_w6 = harnessfs::store::w6;
namespace restore_w6 = harnessfs::restore::w6;
namespace br = harnessfs::restore::backup_restore;

using Byte = harnessfs::format::Byte;
using Bytes = harnessfs::format::Bytes;
using Digest256 = harnessfs::format::Digest256;
using Uuid = harnessfs::format::Uuid;
using PortErrc = ports::PortErrc;
using InvStatus = ports_w6::DrPathInventoryStatus;

#define REQUIRE(expr)                                                                     \
  do {                                                                                    \
    if (!(expr)) {                                                                        \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #expr + " at line " +    \
                               std::to_string(__LINE__));                                 \
    }                                                                                     \
  } while (false)

Uuid make_uuid(std::uint8_t hi, std::uint8_t lo) noexcept {
  Uuid u{};
  u[0] = hi;
  u[1] = 0x66U;
  u[15] = lo;
  return u;
}

Digest256 make_digest(std::uint8_t tag) noexcept {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) d[i] = static_cast<Byte>((tag + i * 23U) & 0xFFU);
  return d;
}

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Bytes make_pattern_bytes(std::size_t len, std::uint8_t seed) {
  Bytes out(len);
  for (std::size_t i = 0U; i != len; ++i) {
    out[i] = static_cast<Byte>((seed * 29U + i * 13U + (i >> 6U)) & 0xFFU);
  }
  return out;
}

struct TempDir {
  std::filesystem::path dir;
  explicit TempDir(std::string_view tag) {
    static std::atomic<std::uint64_t> seq{1U};
    dir = std::filesystem::temp_directory_path() /
          (std::string(tag) + "_" + std::to_string(::getpid()) + "_" +
           std::to_string(seq.fetch_add(1U)));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

fw6::ProductRaidGeometryV22 make_geom(std::initializer_list<std::uint8_t> bits,
                                      std::initializer_list<std::uint8_t> parities,
                                      std::uint32_t shard_bytes = 4096U) {
  fw6::ProductRaidGeometryV22 g;
  g.dimensions = static_cast<std::uint8_t>(bits.size());
  g.shard_bytes = shard_bytes;
  std::size_t i = 0U;
  for (auto b : bits) g.axis_bits[i++] = b;
  i = 0U;
  for (auto p : parities) g.axis_parity[i++] = p;
  auto m = fw6::compute_product_geometry_metrics(g);
  REQUIRE(m.has_value());
  g.data_positions = m.value().data_positions;
  g.total_positions = m.value().total_positions;
  return g;
}

// Reference GF(2^8) (0x11D, alpha=0x02) ProductErasureCodecPort for T0 DR re-encoding & scrub
class DrProductCodec final : public ports_w6::ProductErasureCodecPort {
 public:
  DrProductCodec() noexcept {
    std::uint16_t x = 1U;
    for (int i = 0; i < 255; ++i) {
      exp_[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(x);
      exp_[static_cast<std::size_t>(i + 255)] = static_cast<std::uint8_t>(x);
      log_[x] = static_cast<std::uint8_t>(i);
      x <<= 1U;
      if ((x & 0x100U) != 0U) x ^= ports_w6::kGf256IrreduciblePoly;
    }
  }

  std::uint8_t mul(std::uint8_t a, std::uint8_t b) const noexcept {
    if (a == 0U || b == 0U) return 0U;
    return exp_[static_cast<std::size_t>(log_[a]) + static_cast<std::size_t>(log_[b])];
  }
  std::uint8_t inv(std::uint8_t a) const noexcept {
    return a == 0U ? 0U : exp_[255U - static_cast<std::size_t>(log_[a])];
  }
  std::uint8_t pow_alpha(std::size_t j) const noexcept { return exp_[j % 255U]; }
  std::uint8_t axis_coeff(std::uint16_t k_i, std::uint16_t y_i, std::uint16_t x_i) const noexcept {
    if (y_i < k_i) return y_i == x_i ? 1U : 0U;
    if (y_i == k_i) return 1U;
    return pow_alpha(x_i);
  }

  ports::Result<ports::EncodedShardSet> encode(const ports::CodecGeometry&,
                                               std::span<const Byte>) const override {
    return ports::Result<ports::EncodedShardSet>::failure(PortErrc::unsupported_feature, "w6");
  }
  ports::Result<Bytes> reconstruct(const ports::CodecGeometry&, std::size_t,
                                   std::span<const std::optional<Bytes>>) const override {
    return ports::Result<Bytes>::failure(PortErrc::unsupported_feature, "w6");
  }
  ports::Result<Bytes> decode(const ports::CodecGeometry&, std::size_t,
                              std::span<const std::optional<Bytes>>) const override {
    return ports::Result<Bytes>::failure(PortErrc::unsupported_feature, "w6");
  }
  ports::Result<ports::CodecVerifyResult> verify_stripe(
      const ports::CodecGeometry&, std::size_t,
      std::span<const std::optional<Bytes>>) const override {
    return ports::Result<ports::CodecVerifyResult>::failure(PortErrc::unsupported_feature, "w6");
  }

  ports::Result<ports_w6::ProductAxisMatrixV22> build_axis_matrix(
      std::uint8_t axis_index, std::uint8_t axis_bits, std::uint8_t axis_parity) const override {
    const auto s_i = static_cast<std::uint16_t>(1U << axis_bits);
    const auto p_i = static_cast<std::uint16_t>(axis_parity);
    const auto k_i = static_cast<std::uint16_t>(s_i - p_i);
    ports_w6::ProductAxisMatrixV22 m{
        axis_index, 1U, 1U, s_i, k_i, p_i, fw6::is_replication_axis(axis_bits, axis_parity), {}, {}};
    if (auto st = ports_w6::validate_product_axis_matrix_v22(m); !st) {
      return ports::Result<ports_w6::ProductAxisMatrixV22>::failure(st.error());
    }
    return ports::Result<ports_w6::ProductAxisMatrixV22>::success(std::move(m));
  }

  ports::Result<std::vector<Bytes>> encode_product_stripe(
      const fw6::ProductRaidGeometryV22& g, std::span<const Byte> logical_payload) const override {
    const std::uint64_t cap = static_cast<std::uint64_t>(g.data_positions) * g.shard_bytes;
    if (logical_payload.empty() || logical_payload.size() > cap) {
      return ports::Result<std::vector<Bytes>>::failure(PortErrc::invalid_argument, "bad size");
    }
    std::vector<Bytes> shards(g.total_positions, Bytes(g.shard_bytes, 0U));
    std::array<std::uint16_t, fw6::kMaxProductDimensions> k_arr{}, s_arr{};
    for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
      s_arr[a] = static_cast<std::uint16_t>(1U << g.axis_bits[a]);
      k_arr[a] = static_cast<std::uint16_t>(s_arr[a] - g.axis_parity[a]);
    }
    for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
      std::array<std::uint16_t, fw6::kMaxProductDimensions> x{};
      std::uint32_t rem = di;
      for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
        x[a] = static_cast<std::uint16_t>(rem % k_arr[a]);
        rem /= k_arr[a];
      }
      const std::uint32_t fi = fw6::product_flat_index(x, g).value();
      const std::size_t off = static_cast<std::size_t>(di) * g.shard_bytes;
      if (off < logical_payload.size()) {
        const std::size_t n = std::min<std::size_t>(g.shard_bytes, logical_payload.size() - off);
        std::copy_n(logical_payload.begin() + static_cast<std::ptrdiff_t>(off), n,
                    shards[fi].begin());
      }
    }
    for (std::uint8_t axis = 0U; axis != g.dimensions; ++axis) {
      std::uint32_t stride = 1U;
      for (std::uint8_t prev = 0U; prev != axis; ++prev) stride *= s_arr[prev];
      const std::uint32_t group_span = stride * s_arr[axis];
      for (std::uint32_t base = 0U; base < g.total_positions; base += group_span) {
        for (std::uint32_t inner = 0U; inner != stride; ++inner) {
          const std::uint32_t p_idx = base + inner + k_arr[axis] * stride;
          std::fill(shards[p_idx].begin(), shards[p_idx].end(), 0U);
          for (std::uint16_t j = 0U; j != k_arr[axis]; ++j) {
            const auto& src = shards[base + inner + j * stride];
            for (std::size_t b = 0U; b != g.shard_bytes; ++b) shards[p_idx][b] ^= src[b];
          }
          if (g.axis_parity[axis] == 2U) {
            const std::uint32_t q_idx = base + inner + (k_arr[axis] + 1U) * stride;
            std::fill(shards[q_idx].begin(), shards[q_idx].end(), 0U);
            for (std::uint16_t j = 0U; j != k_arr[axis]; ++j) {
              const std::uint8_t c = pow_alpha(j);
              const auto& src = shards[base + inner + j * stride];
              for (std::size_t b = 0U; b != g.shard_bytes; ++b) {
                shards[q_idx][b] ^= mul(c, src[b]);
              }
            }
          }
        }
      }
    }
    return ports::Result<std::vector<Bytes>>::success(std::move(shards));
  }

  std::optional<ports_w6::ProductReadCancelReason> evaluate_read_cancellation(
      const fw6::ProductRaidGeometryV22& g, std::span<const std::uint8_t> bitmap,
      bool) const override {
    if (bitmap.size() != g.total_positions) return std::nullopt;
    std::uint32_t cnt = 0U;
    for (auto v : bitmap) cnt += (v != 0U ? 1U : 0U);
    if (cnt == g.total_positions) return ports_w6::ProductReadCancelReason::systematic_verified;
    return std::nullopt;
  }

  ports::Result<ports_w6::ProductDecodeResultV22> decode_product_stripe(
      const fw6::ProductRaidGeometryV22& g, std::uint64_t logical_bytes,
      const Digest256& expected_logical_digest, std::span<const Digest256> expected_leaves,
      std::span<const std::optional<Bytes>> surviving_shards, bool,
      std::size_t) const override {
    std::array<std::uint16_t, fw6::kMaxProductDimensions> k_arr{}, s_arr{};
    for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
      s_arr[a] = static_cast<std::uint16_t>(1U << g.axis_bits[a]);
      k_arr[a] = static_cast<std::uint16_t>(s_arr[a] - g.axis_parity[a]);
    }
    std::vector<std::optional<Bytes>> work(surviving_shards.begin(), surviving_shards.end());
    bool progress = true;
    while (progress) {
      progress = false;
      for (std::uint8_t axis = 0U; axis != g.dimensions; ++axis) {
        std::uint32_t stride = 1U;
        for (std::uint8_t prev = 0U; prev != axis; ++prev) stride *= s_arr[prev];
        const std::uint32_t group_span = stride * s_arr[axis];
        for (std::uint32_t base = 0U; base < g.total_positions; base += group_span) {
          for (std::uint32_t inner = 0U; inner != stride; ++inner) {
            std::vector<std::uint16_t> avail, miss;
            for (std::uint16_t y = 0U; y != s_arr[axis]; ++y) {
              if (work[base + inner + y * stride].has_value()) avail.push_back(y);
              else miss.push_back(y);
            }
            if (!miss.empty() && miss.size() <= g.axis_parity[axis] && avail.size() >= k_arr[axis]) {
              if (recover_line(k_arr[axis], s_arr[axis], g.shard_bytes, base, inner, stride, avail,
                               work)) {
                progress = true;
              }
            }
          }
        }
      }
    }

    ports_w6::ProductDecodeResultV22 out;
    std::vector<Bytes> data_blocks(g.data_positions, Bytes(g.shard_bytes, 0U));
    for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
      std::array<std::uint16_t, fw6::kMaxProductDimensions> x{};
      std::uint32_t rem = di;
      for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
        x[a] = static_cast<std::uint16_t>(rem % k_arr[a]);
        rem /= k_arr[a];
      }
      const std::uint32_t fi = fw6::product_flat_index(x, g).value();
      if (!work[fi].has_value()) {
        out.outcome = ports_w6::ResidualDecodeOutcome::unrecoverable_rank_deficient;
        return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
      }
      data_blocks[di] = *work[fi];
    }

    Bytes full_logical;
    full_logical.reserve(static_cast<std::size_t>(g.data_positions) * g.shard_bytes);
    for (const auto& db : data_blocks) full_logical.insert(full_logical.end(), db.begin(), db.end());
    full_logical.resize(static_cast<std::size_t>(logical_bytes));
    if (fw6::compute_hfpx_logical_content_digest(full_logical) != expected_logical_digest) {
      out.outcome = ports_w6::ResidualDecodeOutcome::digest_mismatch;
      return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
    }
    auto reenc = encode_product_stripe(g, full_logical).value();
    if (!expected_leaves.empty()) {
      for (std::uint32_t fi = 0U; fi != g.total_positions; ++fi) {
        if (fw6::compute_hfpx_shard_leaf(fi, reenc[fi]) != expected_leaves[fi]) {
          out.outcome = ports_w6::ResidualDecodeOutcome::digest_mismatch;
          return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
        }
      }
    }
    out.outcome = ports_w6::ResidualDecodeOutcome::recovered;
    out.logical_payload = std::move(full_logical);
    out.all_shards = std::move(reenc);
    return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
  }

  ports::Result<ports_w6::ProductRepairReadReport> plan_single_symbol_repair(
      const fw6::ProductRaidGeometryV22& g, std::uint32_t, std::span<const std::uint8_t>,
      bool) const override {
    auto m = fw6::compute_product_geometry_metrics(g).value();
    return ports::Result<ports_w6::ProductRepairReadReport>::success(
        {m.r_repair, m.r_repair, m.r_repair, 0U, 0.0});
  }

 private:
  std::array<std::uint8_t, 512> exp_{};
  std::array<std::uint8_t, 256> log_{};

  bool recover_line(std::uint16_t k_i, std::uint16_t s_i, std::uint32_t shard_bytes,
                    std::uint32_t base, std::uint32_t inner, std::uint32_t stride,
                    const std::vector<std::uint16_t>& avail,
                    std::vector<std::optional<Bytes>>& work) const {
    std::vector<std::vector<std::uint8_t>> a(k_i, std::vector<std::uint8_t>(k_i));
    std::vector<Bytes> rhs(k_i);
    for (std::uint16_t r = 0U; r != k_i; ++r) {
      for (std::uint16_t x = 0U; x != k_i; ++x) a[r][x] = axis_coeff(k_i, avail[r], x);
      rhs[r] = *work[base + inner + avail[r] * stride];
    }
    for (std::size_t c = 0U; c != k_i; ++c) {
      std::size_t piv = c;
      while (piv < k_i && a[piv][c] == 0U) ++piv;
      if (piv == k_i) return false;
      std::swap(a[c], a[piv]);
      std::swap(rhs[c], rhs[piv]);
      const std::uint8_t ip = inv(a[c][c]);
      for (std::size_t j = c; j != k_i; ++j) a[c][j] = mul(a[c][j], ip);
      for (std::size_t b = 0U; b != shard_bytes; ++b) rhs[c][b] = mul(rhs[c][b], ip);
      for (std::size_t r = 0U; r != k_i; ++r) {
        if (r != c && a[r][c] != 0U) {
          const std::uint8_t f = a[r][c];
          for (std::size_t j = c; j != k_i; ++j) a[r][j] ^= mul(f, a[c][j]);
          for (std::size_t b = 0U; b != shard_bytes; ++b) rhs[r][b] ^= mul(f, rhs[c][b]);
        }
      }
    }
    for (std::uint16_t y = 0U; y != s_i; ++y) {
      if (work[base + inner + y * stride].has_value()) continue;
      Bytes rec(shard_bytes, 0U);
      for (std::uint16_t x = 0U; x != k_i; ++x) {
        const std::uint8_t c = axis_coeff(k_i, y, x);
        if (c == 0U) continue;
        for (std::size_t b = 0U; b != shard_bytes; ++b) rec[b] ^= mul(c, rhs[x][b]);
      }
      work[base + inner + y * stride] = std::move(rec);
    }
    return true;
  }
};

// Fault-injecting wrapper around a real Wave6ProductLayoutStore to simulate target shard loss/rot
class FaultInjectableStoreProxy final : public ports_w6::ProductLayoutStorePort {
 public:
  explicit FaultInjectableStoreProxy(store_w6::Wave6ProductLayoutStore* inner) : inner_(inner) {}

  void drop_shard(const Digest256& layout_digest, std::uint32_t flat_index) {
    dropped_.insert({layout_digest, flat_index});
  }
  void corrupt_shard(const Digest256& layout_digest, std::uint32_t flat_index) {
    corrupted_.insert({layout_digest, flat_index});
  }

  ports::Status stage_shard(const ports::StageShardRequest& r) override {
    return inner_->stage_shard(r);
  }
  ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& r) override {
    return inner_->seal_shard(r);
  }
  ports::Result<ports::ReadShardResult> read_shard(
      const ports::ReadShardRequest& r) const override {
    return inner_->read_shard(r);
  }
  ports::Status verify_receipt(const harnessfs::format::DurableReceiptV2& r) const override {
    return inner_->verify_receipt(r);
  }
  ports::Status publish_locator(const ports::LocatorRecord& r) override {
    return inner_->publish_locator(r);
  }
  ports::Result<ports::LocatorRecord> lookup_locator(
      const ports::StorageObjectKey& k) const override {
    return inner_->lookup_locator(k);
  }
  ports::Status erase(const ports::EraseProofRequest& r) override { return inner_->erase(r); }
  ports::Status forget_segment(std::uint64_t s) override { return inner_->forget_segment(s); }

  ports::Status stage_product_shard(const ports_w6::ProductShardAddressV22& a,
                                    const fw6::ProductRaidGeometryV22& g,
                                    std::span<const Byte> p) override {
    return inner_->stage_product_shard(a, g, p);
  }
  ports::Result<fw6::ProductWriteReceiptV22> seal_product_shard(
      const ports_w6::ProductShardAddressV22& a, const fw6::ProductRaidGeometryV22& g,
      std::span<const Byte> p) override {
    return inner_->seal_product_shard(a, g, p);
  }
  ports::Result<Bytes> read_product_shard(
      const ports_w6::ProductShardAddressV22& a) const override {
    if (dropped_.count({a.layout_digest, a.flat_index}) != 0U) {
      return ports::Result<Bytes>::failure(PortErrc::not_found, "simulated shard offline");
    }
    auto res = inner_->read_product_shard(a);
    if (res && corrupted_.count({a.layout_digest, a.flat_index}) != 0U) {
      res.value()[0] ^= 0xFFU;
    }
    return res;
  }
  ports::Status persist_packed_container(const fw6::PackedContainerV22& c) override {
    return inner_->persist_packed_container(c);
  }
  ports::Result<fw6::PackedContainerV22> read_packed_container(
      const Digest256& cid) const override {
    return inner_->read_packed_container(cid);
  }
  ports::Status publish_product_locator_root(
      const ports_w6::ProductLocatorCommitRootV22& r,
      std::span<const fw6::ProductWriteReceiptV22> f) override {
    return inner_->publish_product_locator_root(r, f);
  }
  ports::Result<ports_w6::ProductLocatorCommitRootV22> lookup_product_locator_root(
      const Digest256& id, std::uint64_t gen, std::uint64_t s) const override {
    return inner_->lookup_product_locator_root(id, gen, s);
  }
  ports::Status erase_physical_layout(const ports_w6::PhysicalLayoutEraseRequestV22& r) override {
    return inner_->erase_physical_layout(r);
  }

 private:
  store_w6::Wave6ProductLayoutStore* inner_;
  std::set<std::pair<Digest256, std::uint32_t>> dropped_;
  std::set<std::pair<Digest256, std::uint32_t>> corrupted_;
};

std::unique_ptr<store_w6::Wave6ProductLayoutStore> open_cell_store(
    const std::filesystem::path& cell_dir, const ports::AuthorityScope& scope,
    std::uint8_t key_seed_byte, const fw6::ProductRaidGeometryV22& geom) {
  std::array<Byte, 32> seed{};
  seed.fill(key_seed_byte);
  auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed).value();

  store_w6::Wave6ProductStoreConfig cfg;
  cfg.w6_segment_directory = cell_dir / "seg";
  cfg.w6_index_directory = cell_dir / "idx";
  cfg.w6_locator_directory = cell_dir / "loc";
  cfg.authority_scope = scope;
  cfg.signer_node_id = static_cast<std::uint64_t>(key_seed_byte);
  cfg.signer_key_epoch = 1U;
  cfg.device_incarnation = make_uuid(key_seed_byte, 0x09);
  cfg.local_receipt_seed = seed;
  cfg.local_receipt_public_key = kp.public_key;
  cfg.base_target.local_signing_seed = seed;
  cfg.base_target.local_public_key = kp.public_key;

  auto st = store_w6::Wave6ProductLayoutStore::open(std::move(cfg));
  REQUIRE(st.has_value());
  REQUIRE(st.value()->register_product_geometry(geom).has_value());
  return std::move(st).value();
}

harnessfs::format::VersionRecordV2 make_hfvr(const Uuid& origin_cluster_uuid, std::uint64_t ino,
                                             const Digest256& content_digest,
                                             std::uint64_t logical_bytes) {
  harnessfs::format::VersionRecordV2 vr{};
  vr.origin_cluster_uuid = origin_cluster_uuid;
  vr.ino = ino;
  vr.inode_gen = 1U;
  vr.data_gen = 1U;
  vr.manifest_root = make_digest(static_cast<Byte>(ino & 0xFFU));
  vr.logical_bytes = logical_bytes;
  vr.content_digest = content_digest;
  vr.created_seq = ino;
  vr.created_ns = 1700000000ULL + ino;
  vr.uid = 1000U;
  vr.gid = 1000U;
  vr.mode = 0100644U;
  return vr;
}

struct SampleDagFixture {
  Uuid origin_cluster{make_uuid(0x01, 0xAA)};
  Uuid repo_id{make_uuid(0x99, 0x01)};
  Bytes readme_bytes{make_pattern_bytes(3200U, 0x11)};
  Bytes engine_bytes{make_pattern_bytes(210000U, 0x22)};
  Bytes commit_msg_bytes{to_bytes("Wave-6 repository snapshot\n")};
  Digest256 readme_cid{}, engine_cid{}, msg_cid{};
  Digest256 src_dir_tree_id{}, root_tree_id{}, commit_id{};
  Digest256 ev0_id{}, ev1_id{};
  Digest256 readme_vid{}, engine_vid{};
  restore_w6::CellScopedBackupSourceV22 src{};

  SampleDagFixture(const Uuid& src_cluster, const Uuid& src_cell,
                   const fw6::ProductRaidGeometryV22& src_geom) {
    readme_cid = fw6::compute_blob_cid_v2(readme_bytes);
    engine_cid = fw6::compute_blob_cid_v2(engine_bytes);
    msg_cid = fw6::compute_blob_cid_v2(commit_msg_bytes);

    // Build nested HFDT v2.1 MSB-9-bit radix trie:
    // root -> branch(README.md, src/) ; src/ -> entry(engine.cc)
    fw6::HfdtNodeV21 engine_entry;
    engine_entry.kind = fw6::HfdtNodeKind::entry;
    engine_entry.subtree_entries = 1U;
    engine_entry.name = to_bytes("engine.cc");
    engine_entry.entry_kind = fw6::HfdtEntryKind::file;
    engine_entry.target_digest = engine_cid;
    src_dir_tree_id = fw6::compute_hfdt_tree_id_v21(engine_entry).value();

    fw6::HfdtNodeV21 readme_entry;
    readme_entry.kind = fw6::HfdtNodeKind::entry;
    readme_entry.subtree_entries = 1U;
    readme_entry.name = to_bytes("README.md");
    readme_entry.entry_kind = fw6::HfdtEntryKind::file;
    readme_entry.target_digest = readme_cid;
    const Digest256 readme_tid = fw6::compute_hfdt_tree_id_v21(readme_entry).value();

    fw6::HfdtNodeV21 src_dir_entry;
    src_dir_entry.kind = fw6::HfdtNodeKind::entry;
    src_dir_entry.subtree_entries = 2U;
    src_dir_entry.name = to_bytes("src");
    src_dir_entry.entry_kind = fw6::HfdtEntryKind::dir;
    src_dir_entry.target_digest = src_dir_tree_id;
    const Digest256 src_entry_tid = fw6::compute_hfdt_tree_id_v21(src_dir_entry).value();

    const auto k_readme = fw6::encode_hfdt_msb9_key(readme_entry.name).value();
    const auto k_src = fw6::encode_hfdt_msb9_key(src_dir_entry.name).value();
    const std::uint16_t split = fw6::hfdt_first_differing_bit(k_readme, k_src).value();

    fw6::HfdtNodeV21 root_branch;
    root_branch.kind = fw6::HfdtNodeKind::branch;
    root_branch.subtree_entries = 3U;
    root_branch.split_bit = split;
    if (k_readme.bit_at(split) == 0U) {
      root_branch.left_id = readme_tid;
      root_branch.right_id = src_entry_tid;
    } else {
      root_branch.left_id = src_entry_tid;
      root_branch.right_id = readme_tid;
    }
    root_tree_id = fw6::compute_hfdt_tree_id_v21(root_branch).value();

    fw6::CommitRecordV21 commit;
    commit.repository_id = repo_id;
    commit.tree_root = root_tree_id;
    commit.author_record = make_digest(0x31);
    commit.committer_record = make_digest(0x32);
    commit.authored_s = 1700000100;
    commit.committed_s = 1700000105;
    commit.message_object = msg_cid;
    commit_id = fw6::compute_hfcm_commit_id_v21(commit).value();

    // Signed HFEV v2.1 event chain (seq 0 -> seq 1) binding origin_cluster_uuid
    std::array<Byte, 32> actor_seed{};
    actor_seed.fill(0x7AU);
    const auto actor_kp = harnessfs::platform::crypto::ed25519_from_seed(actor_seed).value();
    const Digest256 actor_kid = make_digest(0x7B);

    const auto mr_payload = fw6::encode_hfev_payload(fw6::HfevMrCreatedPayload{
                                                         make_uuid(0x41, 1),
                                                         to_bytes("refs/heads/feat"),
                                                         to_bytes("refs/heads/main"),
                                                         commit_id,
                                                         make_digest(0x42)})
                                .value();
    fw6::CollabEventUnsignedV21 u0;
    u0.event_kind = fw6::HfevEventKind::mr_created;
    u0.origin_cluster_uuid = origin_cluster;
    u0.repository_id = repo_id;
    u0.authority_scope = make_digest(0x50);
    u0.authority_epoch = 2U;
    u0.stream_id = make_digest(0x51);
    u0.stream_sequence = 0U;
    u0.actor_key_id = actor_kid;
    u0.actor_key_epoch = 1U;
    u0.payload_digest = fw6::compute_hfev_payload_digest_v21(u0.event_kind, mr_payload);
    u0.policy_root = make_digest(0x52);
    u0.issued_ns = 1700000200ULL;
    const auto ev0 = fw6::sign_hfev_ed25519_v21(u0, actor_seed).value();
    ev0_id = fw6::compute_hfev_event_id_v21(ev0).value();

    const auto app_payload = fw6::encode_hfev_payload(fw6::HfevApprovalGrantedPayload{
                                                          make_uuid(0x41, 1), commit_id,
                                                          root_tree_id, 1U})
                                 .value();
    fw6::CollabEventUnsignedV21 u1 = u0;
    u1.event_kind = fw6::HfevEventKind::approval_granted;
    u1.stream_sequence = 1U;
    u1.previous_event = ev0_id;
    u1.payload_digest = fw6::compute_hfev_payload_digest_v21(u1.event_kind, app_payload);
    u1.issued_ns = 1700000210ULL;
    const auto ev1 = fw6::sign_hfev_ed25519_v21(u1, actor_seed).value();
    ev1_id = fw6::compute_hfev_event_id_v21(ev1).value();

    const auto vr_readme = make_hfvr(origin_cluster, 101U, readme_cid, readme_bytes.size());
    const auto vr_engine = make_hfvr(origin_cluster, 102U, engine_cid, engine_bytes.size());
    readme_vid = harnessfs::format::compute_version_id_v2(vr_readme).value();
    engine_vid = harnessfs::format::compute_version_id_v2(vr_engine).value();

    src.origin_cluster_uuid = origin_cluster;
    src.source_cluster_uuid = src_cluster;
    src.source_cell_uuid = src_cell;
    src.source_authority_scope_id = make_digest(0x50);
    src.source_authority_epoch = 2U;
    src.source_fault_domain_id = "az-prod-cell-a";
    src.exported_at_unix_s = 1700000300ULL;
    src.source_geometry = src_geom;

    fw6::PackedContainerV22 hfpc;
    hfpc.container_id = make_digest(0x88);
    hfpc.stripe_capacity_bytes = 16384U;
    hfpc.entries.push_back({readme_cid, 1U, 0U, readme_bytes.size(), 0U, readme_cid});
    src.packed_containers.push_back(hfpc);

    src.hfdt_nodes = {{engine_entry.target_digest == engine_cid ? src_dir_tree_id : src_dir_tree_id,
                       engine_entry},
                      {readme_tid, readme_entry},
                      {src_entry_tid, src_dir_entry},
                      {root_tree_id, root_branch}};
    src.hfcm_commits = {{commit_id, commit}};
    src.hfev_events = {{ev0_id, ev0}, {ev1_id, ev1}};
    src.hfev_actor_public_keys[actor_kid] = actor_kp.public_key;
    src.repository_refs = {{repo_id, "refs/heads/main", 1U, commit_id}};
    src.path_bindings = {
        {"/repo/README.md", vr_readme, readme_cid, 1U},
        {"/repo/src/engine.cc", vr_engine, engine_cid, 1U},
    };
    src.blobs = {
        {readme_cid, readme_bytes.size(), true, readme_bytes},
        {engine_cid, engine_bytes.size(), true, engine_bytes},
        {msg_cid, commit_msg_bytes.size(), true, commit_msg_bytes},
    };
  }
};

void test_cross_cell_dr_sink_isolation_and_signature_tamper_rejection() {
  TempDir tmp("hfs_w6_dr_isolation");
  const auto g8x8 = make_geom({3, 3}, {1, 1}, 4096U);
  const Uuid src_cluster = make_uuid(0x10, 1);
  const Uuid src_cell = make_uuid(0x20, 1);
  SampleDagFixture fx(src_cluster, src_cell, g8x8);

  std::array<Byte, 32> sseed{};
  sseed.fill(0x5AU);
  const auto signer = br::Ed25519BackupSigner::from_seed("dr-vault-signer", sseed, 1U).value();

  // 1. Same-cell sink MUST be rejected for whole-cell DR (intra-cell Product RAID != cell DR!)
  restore_w6::BackupSinkPlacementV22 same_cell_sink{
      src_cluster, src_cell, "az-dr-vault", tmp.dir / "bad_same_cell"};
  REQUIRE(restore_w6::CellScopedDrAdapter::export_cell_backup(
              fx.src, same_cell_sink, signer,
              restore_w6::DrProtectionClass::cross_cell_disaster_recovery)
              .error()
              .code == PortErrc::invalid_argument);

  // 2. Co-located fault-domain sink MUST also be rejected for whole-cell DR!
  restore_w6::BackupSinkPlacementV22 same_az_sink{
      make_uuid(0x90, 1), make_uuid(0x91, 1), fx.src.source_fault_domain_id,
      tmp.dir / "bad_same_az"};
  REQUIRE(restore_w6::CellScopedDrAdapter::export_cell_backup(
              fx.src, same_az_sink, signer,
              restore_w6::DrProtectionClass::cross_cell_disaster_recovery)
              .error()
              .code == PortErrc::invalid_argument);

  // 3. Cross-cell, cross-fault-domain DR vault succeeds; untrusted trust anchor MUST fail restore!
  restore_w6::BackupSinkPlacementV22 vault_sink{
      make_uuid(0x90, 1), make_uuid(0x91, 2), "az-remote-vault", tmp.dir / "vault"};
  auto exp_res = restore_w6::CellScopedDrAdapter::export_cell_backup(fx.src, vault_sink, signer);
  REQUIRE(exp_res.has_value());

  std::array<Byte, 32> wrong_seed{};
  wrong_seed.fill(0xEEU);
  const auto wrong_signer = br::Ed25519BackupSigner::from_seed("dr-vault-signer", wrong_seed, 1U).value();
  br::Ed25519TrustAnchor wrong_trust("dr-vault-signer", wrong_signer.public_key());

  const auto g16x4 = make_geom({4, 2}, {1, 1}, 4096U);
  const ports::AuthorityScope tgt_scope{make_uuid(0x30, 1), make_uuid(0x31, 1), make_digest(0x60),
                                        5U};
  auto tgt_store = open_cell_store(tmp.dir / "tgt_cell", tgt_scope, 0x33U, g16x4);
  DrProductCodec codec;

  restore_w6::CellWipeRestoreConfigV22 rcfg;
  rcfg.manifest_digest = exp_res.value().manifest_digest;
  rcfg.expected_origin_cluster_uuid = fx.origin_cluster;
  rcfg.target_cluster_uuid = tgt_scope.cluster_uuid;
  rcfg.target_cell_uuid = tgt_scope.cell_uuid;
  rcfg.target_authority_scope_id = tgt_scope.authority_scope_id;
  rcfg.target_authority_epoch = tgt_scope.authority_epoch;
  rcfg.target_geometry = g16x4;

  REQUIRE(restore_w6::CellScopedDrAdapter::restore_wiped_cell(vault_sink, wrong_trust, rcfg,
                                                              *tgt_store, codec)
              .error()
              .code == PortErrc::unauthenticated);
}

void test_cell_wipe_cross_geometry_8x8_to_16x4_and_4x4x4_to_8x8_identity_invariance() {
  TempDir tmp("hfs_w6_dr_wipe_restripe");
  DrProductCodec codec;

  std::array<Byte, 32> sseed{};
  sseed.fill(0x4BU);
  const auto signer = br::Ed25519BackupSigner::from_seed("dr-prod-signer", sseed, 1U).value();
  const br::Ed25519TrustAnchor trust("dr-prod-signer", signer.public_key());

  // Hop 1: Source Cell-A on 8x8 RAID-5/5 (D = 49, N_c = 64) -> wipe Cell-A -> Target Cell-B on 16x4 RAID-5/5 (D = 45, N_c = 64)
  const auto g8x8_55 = make_geom({3, 3}, {1, 1}, 4096U);
  const auto g16x4_55 = make_geom({4, 2}, {1, 1}, 4096U);
  REQUIRE(g8x8_55.data_positions == 49U && g8x8_55.total_positions == 64U);
  REQUIRE(g16x4_55.data_positions == 45U && g16x4_55.total_positions == 64U);

  const auto cell_a_dir = tmp.dir / "cell_a_8x8";
  const ports::AuthorityScope scope_a{make_uuid(0x11, 1), make_uuid(0x21, 1), make_digest(0x50), 2U};
  auto store_a = open_cell_store(cell_a_dir, scope_a, 0x11U, g8x8_55);
  SampleDagFixture fx(scope_a.cluster_uuid, scope_a.cell_uuid, g8x8_55);

  const restore_w6::BackupSinkPlacementV22 vault_1{
      make_uuid(0x90, 2), make_uuid(0x91, 3), "az-vault-west", tmp.dir / "vault_hop1"};
  const auto exp1 = restore_w6::CellScopedDrAdapter::export_cell_backup(fx.src, vault_1, signer);
  REQUIRE(exp1.has_value());

  // Simulate catastrophic whole-cell wipe of Cell-A!
  store_a.reset();
  std::filesystem::remove_all(cell_a_dir);
  REQUIRE(!std::filesystem::exists(cell_a_dir));

  // Restore onto brand-new Cell-B (rotated cluster_uuid, rotated cell_uuid, rotated authority_epoch, 16x4 geometry!)
  const ports::AuthorityScope scope_b{make_uuid(0x12, 2), make_uuid(0x22, 2), make_digest(0x61), 5U};
  auto store_b = open_cell_store(tmp.dir / "cell_b_16x4", scope_b, 0x22U, g16x4_55);

  restore_w6::CellWipeRestoreConfigV22 rcfg_b;
  rcfg_b.manifest_digest = exp1.value().manifest_digest;
  rcfg_b.expected_origin_cluster_uuid = fx.origin_cluster;
  rcfg_b.target_cluster_uuid = scope_b.cluster_uuid;
  rcfg_b.target_cell_uuid = scope_b.cell_uuid;
  rcfg_b.target_authority_scope_id = scope_b.authority_scope_id;
  rcfg_b.target_authority_epoch = scope_b.authority_epoch;
  rcfg_b.target_geometry = g16x4_55;

  auto restored_b = restore_w6::CellScopedDrAdapter::restore_wiped_cell(
      vault_1, trust, rcfg_b, *store_b, codec);
  REQUIRE(restored_b.has_value());
  auto& h_b = *restored_b.value();

  // Verify origin_cluster_uuid preserved separately from target cluster/cell & geometry changed!
  REQUIRE(h_b.origin_cluster_uuid() == fx.origin_cluster);
  REQUIRE(h_b.target_cluster_uuid() == scope_b.cluster_uuid);
  REQUIRE(h_b.target_cell_uuid() == scope_b.cell_uuid);
  REQUIRE(h_b.origin_cluster_uuid() != h_b.target_cluster_uuid());
  REQUIRE(h_b.source_geometry_id() != h_b.target_geometry_id());

  // Byte-for-byte identity invariance across 8x8 -> 16x4 restripe:
  // VersionID, BlobCID, TreeID, CommitID, and HFEV EventID + Ed25519 signatures!
  const auto st_readme = h_b.stat_restored_path("/repo/README.md").value();
  const auto st_engine = h_b.stat_restored_path("/repo/src/engine.cc").value();
  REQUIRE(st_readme.status == InvStatus::complete);
  REQUIRE(st_engine.status == InvStatus::complete);
  REQUIRE(st_readme.origin_cluster_uuid == fx.origin_cluster);
  REQUIRE(st_readme.version_id == fx.readme_vid);
  REQUIRE(st_engine.version_id == fx.engine_vid);
  REQUIRE(st_readme.blob_cid == fx.readme_cid);
  REQUIRE(st_engine.blob_cid == fx.engine_cid);
  // 210,000 B across 16x4 (45 * 4096 = 184,320 B/stripe) -> 2 stripes * 64 = 128 healthy shards!
  REQUIRE(st_engine.stripe_count == 2U && st_engine.healthy_shards == 128U);

  REQUIRE(h_b.lookup_ref_head(fx.repo_id, "refs/heads/main").value() == fx.commit_id);
  const auto restored_commit = h_b.lookup_commit(fx.commit_id).value();
  REQUIRE(fw6::compute_hfcm_commit_id_v21(restored_commit).value() == fx.commit_id);
  REQUIRE(restored_commit.tree_root == fx.root_tree_id);
  const auto restored_root_tree = h_b.lookup_tree_node(fx.root_tree_id).value();
  REQUIRE(fw6::compute_hfdt_tree_id_v21(restored_root_tree).value() == fx.root_tree_id);

  const auto ev0 = h_b.lookup_collab_event(fx.ev0_id).value();
  const auto ev1 = h_b.lookup_collab_event(fx.ev1_id).value();
  REQUIRE(ev0.body.origin_cluster_uuid == fx.origin_cluster);
  REQUIRE(ev1.body.origin_cluster_uuid == fx.origin_cluster);
  REQUIRE(fw6::compute_hfev_event_id_v21(ev0).value() == fx.ev0_id);
  REQUIRE(fw6::compute_hfev_event_id_v21(ev1).value() == fx.ev1_id);
  REQUIRE(fw6::verify_hfev_ed25519_v21(
      ev1, fx.src.hfev_actor_public_keys.begin()->second));

  // Verify both POSIX path read & HFDT commit-tree path read reconstruct exact 210 KiB bytes!
  const auto rd_engine = h_b.read_restored_path("/repo/src/engine.cc", codec);
  REQUIRE(rd_engine.ok() && rd_engine.payload == fx.engine_bytes);
  const auto rd_tree_engine =
      h_b.read_restored_tree_path(fx.commit_id, "src/engine.cc", codec);
  REQUIRE(rd_tree_engine.ok() && rd_tree_engine.payload == fx.engine_bytes);

  // Verify target Wave6ProductLayoutStore holds real target-cell HFPX & 64 paged HFWR v2.2 receipts!
  const auto loc_s0 = store_b->lookup_product_locator_root(fx.engine_cid, 1U, 0U).value();
  REQUIRE(loc_s0.layout.cluster_uuid == scope_b.cluster_uuid);
  REQUIRE(loc_s0.layout.cell_uuid == scope_b.cell_uuid);
  REQUIRE(loc_s0.layout.geometry_id == h_b.target_geometry_id());
  REQUIRE(store_b->load_paged_receipts(loc_s0.layout_digest).value().size() == 64U);

  // Hop 2: 3D 4x4x4 (D = 27, N_c = 64 -> 2 stripes of 110,592 B) -> wipe -> 2D 8x8 RAID-6/6 (D = 36, N_c = 64 -> 2 stripes of 147,456 B)!
  const auto g4x4x4 = make_geom({2, 2, 2}, {1, 1, 1}, 4096U);
  const auto g8x8_66 = make_geom({3, 3}, {2, 2}, 4096U);
  SampleDagFixture fx_3d(scope_b.cluster_uuid, scope_b.cell_uuid, g4x4x4);
  fx_3d.src.source_authority_epoch = 5U;

  const restore_w6::BackupSinkPlacementV22 vault_2{
      make_uuid(0x90, 3), make_uuid(0x91, 4), "az-vault-north", tmp.dir / "vault_hop2"};
  const auto exp2 = restore_w6::CellScopedDrAdapter::export_cell_backup(fx_3d.src, vault_2, signer);
  REQUIRE(exp2.has_value());

  const ports::AuthorityScope scope_c{make_uuid(0x13, 3), make_uuid(0x23, 3), make_digest(0x62), 9U};
  auto store_c = open_cell_store(tmp.dir / "cell_c_8x8_66", scope_c, 0x44U, g8x8_66);

  restore_w6::CellWipeRestoreConfigV22 rcfg_c;
  rcfg_c.manifest_digest = exp2.value().manifest_digest;
  rcfg_c.expected_origin_cluster_uuid = fx_3d.origin_cluster;
  rcfg_c.target_cluster_uuid = scope_c.cluster_uuid;
  rcfg_c.target_cell_uuid = scope_c.cell_uuid;
  rcfg_c.target_authority_scope_id = scope_c.authority_scope_id;
  rcfg_c.target_authority_epoch = scope_c.authority_epoch;
  rcfg_c.target_geometry = g8x8_66;

  auto restored_c = restore_w6::CellScopedDrAdapter::restore_wiped_cell(
      vault_2, trust, rcfg_c, *store_c, codec);
  REQUIRE(restored_c.has_value());
  REQUIRE(restored_c.value()->origin_cluster_uuid() == fx.origin_cluster);
  REQUIRE(restored_c.value()->stat_restored_path("/repo/src/engine.cc").value().version_id ==
          fx.engine_vid);
  REQUIRE(restored_c.value()->read_restored_path("/repo/src/engine.cc", codec).payload ==
          fx.engine_bytes);
}

void test_four_state_inventory_and_eio_data_unavailable_never_enoent_or_zeros() {
  TempDir tmp("hfs_w6_dr_4state");
  DrProductCodec codec;

  std::array<Byte, 32> sseed{};
  sseed.fill(0x6CU);
  const auto signer = br::Ed25519BackupSigner::from_seed("dr-4state-signer", sseed, 1U).value();
  const br::Ed25519TrustAnchor trust("dr-4state-signer", signer.public_key());

  const auto g_src = make_geom({3}, {1}, 4096U);       // 1D 8-wide
  const auto g_tgt = make_geom({2, 2}, {2, 2}, 4096U); // 2D 4x4 RAID-6/6 (D=4, N_c=16, F_any=8)

  SampleDagFixture fx(make_uuid(0x15, 1), make_uuid(0x25, 1), g_src);

  const Bytes complete_bytes = make_pattern_bytes(12000U, 0xA1);
  const Bytes degraded_bytes = make_pattern_bytes(14000U, 0xA2);
  const Bytes missing_ref_bytes = make_pattern_bytes(10000U, 0xA3);
  const Bytes wiped_bytes = make_pattern_bytes(11000U, 0xA4);

  const Digest256 cid_complete = fw6::compute_blob_cid_v2(complete_bytes);
  const Digest256 cid_degraded = fw6::compute_blob_cid_v2(degraded_bytes);
  const Digest256 cid_missing = fw6::compute_blob_cid_v2(missing_ref_bytes);
  const Digest256 cid_wiped = fw6::compute_blob_cid_v2(wiped_bytes);

  const auto vr_comp = make_hfvr(fx.origin_cluster, 201U, cid_complete, complete_bytes.size());
  const auto vr_deg = make_hfvr(fx.origin_cluster, 202U, cid_degraded, degraded_bytes.size());
  const auto vr_miss = make_hfvr(fx.origin_cluster, 203U, cid_missing, missing_ref_bytes.size());
  const auto vr_wipe = make_hfvr(fx.origin_cluster, 204U, cid_wiped, wiped_bytes.size());
  const Digest256 vid_miss = harnessfs::format::compute_version_id_v2(vr_miss).value();
  const Digest256 vid_wipe = harnessfs::format::compute_version_id_v2(vr_wipe).value();

  fx.src.path_bindings = {
      {"/repo/complete.bin", vr_comp, cid_complete, 1U},
      {"/repo/degraded.bin", vr_deg, cid_degraded, 1U},
      {"/repo/missing_in_backup.bin", vr_miss, cid_missing, 1U},
      {"/repo/wiped_beyond_dmin.bin", vr_wipe, cid_wiped, 1U},
  };
  // Keep fx's tree blobs in blobs list so HFCM/HFDT validation stays intact, plus our 4 test blobs!
  fx.src.blobs.push_back({cid_complete, complete_bytes.size(), true, complete_bytes});
  fx.src.blobs.push_back({cid_degraded, degraded_bytes.size(), true, degraded_bytes});
  fx.src.blobs.push_back({cid_missing, missing_ref_bytes.size(), false, {}});  // UNAVAILABLE!
  fx.src.blobs.push_back({cid_wiped, wiped_bytes.size(), true, wiped_bytes});

  const restore_w6::BackupSinkPlacementV22 vault{
      make_uuid(0x95, 1), make_uuid(0x96, 1), "az-dr-4state", tmp.dir / "vault"};
  const auto exp = restore_w6::CellScopedDrAdapter::export_cell_backup(fx.src, vault, signer);
  REQUIRE(exp.has_value() && exp.value().unavailable_blobs == 1U);

  const ports::AuthorityScope tgt_scope{make_uuid(0x35, 1), make_uuid(0x36, 1), make_digest(0x70),
                                        4U};
  auto real_tgt_store = open_cell_store(tmp.dir / "tgt_4x4", tgt_scope, 0x55U, g_tgt);
  FaultInjectableStoreProxy fault_store(real_tgt_store.get());

  restore_w6::CellWipeRestoreConfigV22 rcfg;
  rcfg.manifest_digest = exp.value().manifest_digest;
  rcfg.expected_origin_cluster_uuid = fx.origin_cluster;
  rcfg.target_cluster_uuid = tgt_scope.cluster_uuid;
  rcfg.target_cell_uuid = tgt_scope.cell_uuid;
  rcfg.target_authority_scope_id = tgt_scope.authority_scope_id;
  rcfg.target_authority_epoch = tgt_scope.authority_epoch;
  rcfg.target_geometry = g_tgt;
  rcfg.verify_stripes_on_restore = false;  // Exercise UNVERIFIED state first!

  auto restored = restore_w6::CellScopedDrAdapter::restore_wiped_cell(
      vault, trust, rcfg, fault_store, codec);
  REQUIRE(restored.has_value());
  auto& h = *restored.value();

  // 1. Before scrub_and_verify: 3 paths are UNVERIFIED, 1 path (missing_in_backup) is UNAVAILABLE!
  const auto pre_inv = h.snapshot_inventory();
  REQUIRE(pre_inv.unverified_count == 3U);
  REQUIRE(pre_inv.unavailable_count == 1U);
  REQUIRE(pre_inv.complete_count == 0U && pre_inv.degraded_count == 0U);

  const auto pre_rd = h.read_restored_path("/repo/complete.bin", codec);
  REQUIRE(!pre_rd.ok() && pre_rd.posix_errno == EIO &&
          pre_rd.diagnostic == restore_w6::DrDiagnosticCode::unverified_object_blocked);

  // 2. Inject real shard faults on target cell BEFORE scrub_and_verify:
  // - /repo/degraded.bin: drop 2 shards + corrupt 1 shard -> 13/16 healthy (recoverable -> DEGRADED!)
  const auto deg_loc = real_tgt_store->lookup_product_locator_root(cid_degraded, 1U, 0U).value();
  fault_store.drop_shard(deg_loc.layout_digest, 0U);
  fault_store.drop_shard(deg_loc.layout_digest, 5U);
  fault_store.corrupt_shard(deg_loc.layout_digest, 10U);

  // - /repo/wiped_beyond_dmin.bin: drop 14 of 16 shards -> 2/16 < D=4 healthy (unrecoverable -> UNAVAILABLE!)
  const auto wipe_loc = real_tgt_store->lookup_product_locator_root(cid_wiped, 1U, 0U).value();
  for (std::uint32_t fi = 0U; fi != 14U; ++fi) {
    fault_store.drop_shard(wipe_loc.layout_digest, fi);
  }

  REQUIRE(h.scrub_and_verify(codec).ok());

  // 3. Verify exact post-scrub inventory: COMPLETE=1, DEGRADED=1, UNAVAILABLE=2, UNVERIFIED=0!
  const auto post_inv = h.snapshot_inventory();
  REQUIRE(post_inv.complete_count == 1U);
  REQUIRE(post_inv.degraded_count == 1U);
  REQUIRE(post_inv.unavailable_count == 2U);
  REQUIRE(post_inv.unverified_count == 0U);

  const auto st_comp = h.stat_restored_path("/repo/complete.bin").value();
  REQUIRE(st_comp.status == InvStatus::complete && st_comp.healthy_shards == 16U);
  const auto rd_comp = h.read_restored_path("/repo/complete.bin", codec);
  REQUIRE(rd_comp.ok() && rd_comp.payload == complete_bytes);

  const auto st_deg = h.stat_restored_path("/repo/degraded.bin").value();
  REQUIRE(st_deg.status == InvStatus::degraded && st_deg.healthy_shards == 13U);
  const auto rd_deg = h.read_restored_path("/repo/degraded.bin", codec);
  REQUIRE(rd_deg.ok() && rd_deg.payload == degraded_bytes);

  // 4. CRITICAL CONTRACT: Missing / unrecoverable stripes MUST report UNAVAILABLE in stat/inventory
  //    with exact VersionID & size, and return EIO + DATA_UNAVAILABLE (NEVER ENOENT, NEVER zero bytes)!
  const auto st_miss = h.stat_restored_path("/repo/missing_in_backup.bin").value();
  REQUIRE(st_miss.status == InvStatus::unavailable);
  REQUIRE(st_miss.version_id == vid_miss && st_miss.logical_bytes == missing_ref_bytes.size());
  const auto rd_miss = h.read_restored_path("/repo/missing_in_backup.bin", codec);
  REQUIRE(!rd_miss.ok());
  REQUIRE(rd_miss.posix_errno == EIO && rd_miss.posix_errno != ENOENT);
  REQUIRE(rd_miss.diagnostic == restore_w6::DrDiagnosticCode::data_unavailable);
  REQUIRE(rd_miss.message.find("DATA_UNAVAILABLE") != std::string::npos);
  REQUIRE(rd_miss.payload.empty());

  const auto st_wipe = h.stat_restored_path("/repo/wiped_beyond_dmin.bin").value();
  REQUIRE(st_wipe.status == InvStatus::unavailable);
  REQUIRE(st_wipe.version_id == vid_wipe && st_wipe.logical_bytes == wiped_bytes.size());
  const auto rd_wipe = h.read_restored_path("/repo/wiped_beyond_dmin.bin", codec);
  REQUIRE(!rd_wipe.ok());
  REQUIRE(rd_wipe.posix_errno == EIO && rd_wipe.posix_errno != ENOENT);
  REQUIRE(rd_wipe.diagnostic == restore_w6::DrDiagnosticCode::data_unavailable);
  REQUIRE(rd_wipe.message.find("DATA_UNAVAILABLE") != std::string::npos);
  REQUIRE(rd_wipe.payload.empty());

  // 5. Contrast: genuinely nonexistent path returns ENOENT (PATH_NOT_IN_NAMESPACE)
  const auto rd_nonexistent = h.read_restored_path("/repo/no_such_file.bin", codec);
  REQUIRE(!rd_nonexistent.ok());
  REQUIRE(rd_nonexistent.posix_errno == ENOENT);
  REQUIRE(rd_nonexistent.diagnostic == restore_w6::DrDiagnosticCode::path_not_in_namespace);

  // 6. Multithreaded concurrent DR read/stat/inventory verification (TSan)
  std::atomic<bool> mt_failed{false};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&]() {
      for (int iter = 0; iter < 8; ++iter) {
        auto r1 = h.read_restored_path("/repo/degraded.bin", codec);
        if (!r1.ok() || r1.payload != degraded_bytes) mt_failed.store(true);
        auto r2 = h.read_restored_path("/repo/wiped_beyond_dmin.bin", codec);
        if (r2.ok() || r2.posix_errno != EIO || !r2.payload.empty()) mt_failed.store(true);
        auto inv = h.snapshot_inventory();
        if (inv.complete_count != 1U || inv.degraded_count != 1U || inv.unavailable_count != 2U) {
          mt_failed.store(true);
        }
      }
    });
  }
  for (auto& th : threads) th.join();
  REQUIRE(!mt_failed.load());
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--verbose") verbose = true;
  }
  auto run = [&](const char* name, void (*fn)()) {
    fn();
    if (verbose) std::cout << "[HA-012] " << name << ": OK\n";
  };

  run("cross_cell_dr_sink_isolation_and_signature_tamper_rejection",
      test_cross_cell_dr_sink_isolation_and_signature_tamper_rejection);
  run("cell_wipe_cross_geometry_8x8_to_16x4_and_4x4x4_to_8x8_identity_invariance",
      test_cell_wipe_cross_geometry_8x8_to_16x4_and_4x4x4_to_8x8_identity_invariance);
  run("four_state_inventory_and_eio_data_unavailable_never_enoent_or_zeros",
      test_four_state_inventory_and_eio_data_unavailable_never_enoent_or_zeros);
  return 0;
}
