#include <harnessfs/git/pack/streaming_pack_generator.hpp>

#include <harnessfs/git/oid/sha1dc.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <zlib.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <deque>
#include <limits>
#include <utility>

namespace harnessfs::git::pack {
namespace {

inline constexpr std::string_view kPackReqShapeDomain =
    format::w6::domain_tag("HFS-GIT-PACKREQ-v2.1");

[[nodiscard]] constexpr std::uint8_t git_kind_to_pack_wire_type(oid::GitObjectKind kind) noexcept {
  switch (kind) {
    case oid::GitObjectKind::commit: return 1U;
    case oid::GitObjectKind::tree: return 2U;
    case oid::GitObjectKind::blob: return 3U;
    case oid::GitObjectKind::tag: return 4U;
  }
  return 3U;
}

[[nodiscard]] constexpr std::uint8_t kind_order_rank(oid::GitObjectKind kind) noexcept {
  switch (kind) {
    case oid::GitObjectKind::commit: return 0U;
    case oid::GitObjectKind::tag: return 1U;
    case oid::GitObjectKind::tree: return 2U;
    case oid::GitObjectKind::blob: return 3U;
  }
  return 4U;
}

[[nodiscard]] constexpr std::uint32_t read_be32(const Byte* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24U) |
         (static_cast<std::uint32_t>(p[1]) << 16U) |
         (static_cast<std::uint32_t>(p[2]) << 8U) |
         static_cast<std::uint32_t>(p[3]);
}

inline void write_be32(Byte* dst, std::uint32_t v) noexcept {
  dst[0] = static_cast<Byte>((v >> 24U) & 0xFFU);
  dst[1] = static_cast<Byte>((v >> 16U) & 0xFFU);
  dst[2] = static_cast<Byte>((v >> 8U) & 0xFFU);
  dst[3] = static_cast<Byte>(v & 0xFFU);
}

std::size_t encode_pack_entry_header(std::uint8_t wire_type, std::uint64_t size,
                                     std::array<Byte, 16>& out) noexcept {
  std::size_t n = 0U;
  Byte first = static_cast<Byte>(((wire_type & 0x07U) << 4U) | (size & 0x0FU));
  size >>= 4U;
  if (size != 0ULL) first |= 0x80U;
  out[n++] = first;
  while (size != 0ULL) {
    Byte b = static_cast<Byte>(size & 0x7FU);
    size >>= 7U;
    if (size != 0ULL) b |= 0x80U;
    out[n++] = b;
  }
  return n;
}

std::size_t encode_ofs_delta_offset(std::uint64_t neg_off, std::array<Byte, 16>& out) noexcept {
  std::array<Byte, 16> rev{};
  std::size_t rn = 0U;
  rev[rn++] = static_cast<Byte>(neg_off & 0x7FU);
  while (neg_off >>= 7U) {
    --neg_off;
    rev[rn++] = static_cast<Byte>(0x80U | (neg_off & 0x7FU));
  }
  for (std::size_t i = 0; i != rn; ++i) {
    out[i] = rev[rn - 1U - i];
  }
  return rn;
}

inline void append_delta_varint(Bytes& out, std::uint64_t v) {
  do {
    Byte b = static_cast<Byte>(v & 0x7FU);
    v >>= 7U;
    if (v != 0ULL) b |= 0x80U;
    out.push_back(b);
  } while (v != 0ULL);
}

inline void emit_delta_insert(Bytes& delta, std::span<const Byte> lit) {
  std::size_t pos = 0U;
  while (pos < lit.size()) {
    const std::size_t step = std::min<std::size_t>(lit.size() - pos, 127U);
    delta.push_back(static_cast<Byte>(step));
    delta.insert(delta.end(), lit.begin() + static_cast<std::ptrdiff_t>(pos),
                 lit.begin() + static_cast<std::ptrdiff_t>(pos + step));
    pos += step;
  }
}

inline void emit_delta_copy(Bytes& delta, std::size_t off, std::size_t len) {
  std::size_t pos = 0U;
  while (pos < len) {
    const std::uint32_t cur_off = static_cast<std::uint32_t>(off + pos);
    const std::uint32_t step = static_cast<std::uint32_t>(std::min<std::size_t>(len - pos, 65535U));
    Byte cmd = 0x80U;
    std::array<Byte, 7> args{};
    std::size_t an = 0U;
    if ((cur_off & 0xFFU) != 0U) {
      cmd |= 0x01U;
      args[an++] = static_cast<Byte>(cur_off & 0xFFU);
    }
    if ((cur_off & 0xFF00U) != 0U) {
      cmd |= 0x02U;
      args[an++] = static_cast<Byte>((cur_off >> 8U) & 0xFFU);
    }
    if ((cur_off & 0xFF0000U) != 0U) {
      cmd |= 0x04U;
      args[an++] = static_cast<Byte>((cur_off >> 16U) & 0xFFU);
    }
    if ((cur_off & 0xFF000000U) != 0U) {
      cmd |= 0x08U;
      args[an++] = static_cast<Byte>((cur_off >> 24U) & 0xFFU);
    }
    if ((step & 0xFFU) != 0U) {
      cmd |= 0x10U;
      args[an++] = static_cast<Byte>(step & 0xFFU);
    }
    if ((step & 0xFF00U) != 0U) {
      cmd |= 0x20U;
      args[an++] = static_cast<Byte>((step >> 8U) & 0xFFU);
    }
    delta.push_back(cmd);
    delta.insert(delta.end(), args.begin(), args.begin() + static_cast<std::ptrdiff_t>(an));
    pos += step;
  }
}

[[nodiscard]] bool is_incompressible_high_entropy_binary(std::span<const Byte> raw) noexcept {
  if (raw.size() < 1024U) return false;
  const std::size_t sample_len = std::min<std::size_t>(raw.size(), 4096U);
  std::array<std::uint8_t, 256> seen{};
  std::size_t distinct = 0U;
  for (std::size_t i = 0; i != sample_len; ++i) {
    const Byte b = raw[i];
    if (seen[b] == 0U) {
      seen[b] = 1U;
      ++distinct;
    }
  }
  return distinct >= 224U;
}

[[nodiscard]] inline std::uint8_t block16_slot(const Byte* p) noexcept {
  std::uint32_t acc = 0U;
  for (std::size_t i = 0; i != 16U; i += 4U) {
    std::uint32_t w = 0U;
    std::memcpy(&w, p + i, sizeof(w));
    acc = (acc * 33U) ^ w;
  }
  return static_cast<std::uint8_t>((acc ^ (acc >> 16U) ^ (acc >> 8U)) & 0xFFU);
}

[[nodiscard]] std::optional<Bytes> try_build_compact_git_delta(std::span<const Byte> base,
    std::span<const Byte> target, std::size_t max_delta_size) {
  if (base.size() < 16U || target.size() < 16U || max_delta_size < 8U || base.size() > static_cast<std::size_t>(
                        std::numeric_limits<std::uint32_t>::max())) {
    return std::nullopt;
  }
  if (base.size() > target.size() * 4U + 64U || target.size() > base.size() * 4U + 64U) return std::nullopt;

  static constexpr std::uint32_t kEmptySlot = std::numeric_limits<std::uint32_t>::max();
  std::array<std::uint32_t, 256> table;
  table.fill(kEmptySlot);

  const std::size_t stride = std::max<std::size_t>(16U, (base.size() / 2048U) & ~std::size_t{15U});
  for (std::size_t off = 0; off + 16U <= base.size(); off += stride) {
    table[block16_slot(base.data() + off)] = static_cast<std::uint32_t>(off);
  }

  Bytes delta;
  delta.reserve(std::min<std::size_t>(max_delta_size + 32U, 4096U));
  append_delta_varint(delta, base.size());
  append_delta_varint(delta, target.size());

  std::size_t lit_start = 0U;
  std::size_t tpos = 0U;
  while (tpos + 16U <= target.size()) {
    const std::uint32_t cand = table[block16_slot(target.data() + tpos)];
    if (cand != kEmptySlot && std::memcmp(base.data() + cand, target.data() + tpos, 16U) == 0) {
      std::size_t b_start = cand;
      std::size_t t_start = tpos;
      while (b_start > 0U && t_start > lit_start && base[b_start - 1U] == target[t_start - 1U]) {
        --b_start;
        --t_start;
      }
      std::size_t mlen = (tpos - t_start) + 16U;
      while (b_start + mlen < base.size() && t_start + mlen < target.size() &&
             base[b_start + mlen] == target[t_start + mlen]) {
        ++mlen;
      }
      if (t_start > lit_start) emit_delta_insert(delta, target.subspan(lit_start, t_start - lit_start));
      emit_delta_copy(delta, b_start, mlen);
      if (delta.size() > max_delta_size) return std::nullopt;
      tpos = t_start + mlen;
      lit_start = tpos;
      continue;
    }
    ++tpos;
  }

  if (lit_start < target.size()) emit_delta_insert(delta, target.subspan(lit_start, target.size() - lit_start));
  if (delta.size() > max_delta_size) return std::nullopt;
  return delta;
}

[[nodiscard]] PackResult<Bytes> zlib_deflate_buffer(std::span<const Byte> input, int level) { z_stream zs{};
  if (::deflateInit(&zs, level) != Z_OK) return PackResult<Bytes>::failure(GitPackErrc::zlib_deflate_failed);
  struct ZEnd {
    z_stream* s;
    ~ZEnd() { ::deflateEnd(s); }
  } guard{&zs};

  Bytes out;
  out.reserve(input.size() / 2U + 32U);
  std::array<Byte, 32768> buf{};
  std::size_t in_off = 0U;

  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0U && in_off < input.size()) {
      const std::size_t step = std::min<std::size_t>(input.size() - in_off, 64U * 1024U * 1024U);
      zs.next_in = const_cast<Bytef*>(input.data() + in_off);
      zs.avail_in = static_cast<uInt>(step);
      in_off += step;
    }
    zs.next_out = buf.data();
    zs.avail_out = static_cast<uInt>(buf.size());
    const int flush = (in_off >= input.size()) ? Z_FINISH : Z_NO_FLUSH;
    rc = ::deflate(&zs, flush);
    if (rc != Z_OK && rc != Z_STREAM_END) return PackResult<Bytes>::failure(GitPackErrc::zlib_deflate_failed);
    const std::size_t have = buf.size() - zs.avail_out;
    if (have > 0U) out.insert(out.end(), buf.data(), buf.data() + have);
  }
  return PackResult<Bytes>::success(std::move(out));
}

class PackWireEmitter {
 public:
  static PackResult<PackWireEmitter> create(format::w6::GitOidAlg alg, std::size_t chunk_bytes,
                                            const PackChunkSink& sink) {
    PackWireEmitter e;
    e.alg_ = alg;
    e.chunk_cap_ = std::max<std::size_t>(chunk_bytes, 4096U);
    e.sink_ = &sink;
    e.buf_.reserve(e.chunk_cap_);
    if (alg == format::w6::GitOidAlg::sha256) {
      auto h = platform::crypto::Sha256Hasher::create();
      if (!h) return PackResult<PackWireEmitter>::failure(GitPackErrc::projection_failed);
      e.sha256_.emplace(std::move(h.value()));
    }
    return PackResult<PackWireEmitter>::success(std::move(e));
  }

  [[nodiscard]] std::uint64_t position() const noexcept { return emitted_; }

  [[nodiscard]] GitPackErrc write_hashed(std::span<const Byte> data) {
    if (data.empty()) return GitPackErrc::none;
    if (alg_ == format::w6::GitOidAlg::sha1) {
      sha1_.update(data);
    } else if (!sha256_->update(data)) {
      return GitPackErrc::projection_failed;
    }
    return write_raw(data);
  }

  [[nodiscard]] PackResult<format::w6::GitOidV21> finalize_with_trailer() {
    format::w6::GitOidV21 trailer_oid;
    if (alg_ == format::w6::GitOidAlg::sha1) {
      const auto fin = sha1_.finalize();
      trailer_oid = oid::make_sha1_git_oid(fin.standard_sha1);
    } else {
      auto fin = sha256_->finalize();
      if (!fin) return PackResult<format::w6::GitOidV21>::failure(GitPackErrc::projection_failed);
      trailer_oid = oid::make_sha256_git_oid(fin.value());
    }
    if (const auto err = write_raw(trailer_oid.raw); err != GitPackErrc::none) {
      return PackResult<format::w6::GitOidV21>::failure(err);
    }
    if (!buf_.empty()) {
      if (!(*sink_)(buf_)) return PackResult<format::w6::GitOidV21>::failure(GitPackErrc::sink_write_aborted);
      buf_.clear();
    }
    return PackResult<format::w6::GitOidV21>::success(std::move(trailer_oid));
  }

 private:
  [[nodiscard]] GitPackErrc write_raw(std::span<const Byte> data) {
    std::size_t pos = 0U;
    while (pos < data.size()) {
      const std::size_t space = chunk_cap_ - buf_.size();
      const std::size_t take = std::min<std::size_t>(space, data.size() - pos);
      buf_.insert(buf_.end(), data.begin() + static_cast<std::ptrdiff_t>(pos),
                  data.begin() + static_cast<std::ptrdiff_t>(pos + take));
      pos += take;
      emitted_ += take;
      if (buf_.size() == chunk_cap_) {
        if (!(*sink_)(buf_)) return GitPackErrc::sink_write_aborted;
        buf_.clear();
      }
    }
    return GitPackErrc::none;
  }

  format::w6::GitOidAlg alg_{format::w6::GitOidAlg::sha1};
  std::size_t chunk_cap_{65536};
  const PackChunkSink* sink_{nullptr};
  Bytes buf_{};
  std::uint64_t emitted_{0};
  oid::Sha1DcHasher sha1_{};
  std::optional<platform::crypto::Sha256Hasher> sha256_{};
};

// Stream large nondelta objects directly through deflate into PackWireEmitter
// in 32 KiB chunks with zero full-compressed-buffer copy.
[[nodiscard]] GitPackErrc deflate_stream_direct_to_emitter(
    std::span<const Byte> input, int level, PackWireEmitter& emitter) { z_stream zs{};
  if (::deflateInit(&zs, level) != Z_OK) return GitPackErrc::zlib_deflate_failed;
  struct ZEnd {
    z_stream* s;
    ~ZEnd() { ::deflateEnd(s); }
  } guard{&zs};

  std::array<Byte, 32768> out_buf{};
  std::size_t in_off = 0U;
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0U && in_off < input.size()) {
      const std::size_t step = std::min<std::size_t>(input.size() - in_off, 64U * 1024U * 1024U);
      zs.next_in = const_cast<Bytef*>(input.data() + in_off);
      zs.avail_in = static_cast<uInt>(step);
      in_off += step;
    }
    zs.next_out = out_buf.data();
    zs.avail_out = static_cast<uInt>(out_buf.size());
    const int flush = (in_off >= input.size()) ? Z_FINISH : Z_NO_FLUSH;
    rc = ::deflate(&zs, flush);
    if (rc != Z_OK && rc != Z_STREAM_END) return GitPackErrc::zlib_deflate_failed;
    const std::size_t have = out_buf.size() - zs.avail_out;
    if (have > 0U) {
      if (const auto err = emitter.write_hashed(std::span<const Byte>(out_buf.data(), have));
          err != GitPackErrc::none) {
        return err;
      }
    }
  }
  return GitPackErrc::none;
}

void write_sorted_oid_vec(platform::crypto::Blake3Hasher& h, std::vector<format::w6::GitOidV21> vec) {
  std::sort(vec.begin(), vec.end(), [](const auto& a, const auto& b) { if (a.alg != b.alg) return a.alg < b.alg;
    return a.raw < b.raw;
  });
  vec.erase(std::unique(vec.begin(), vec.end()), vec.end());
  h.update_le64(vec.size());
  for (const auto& o : vec) {
    const Byte alg_b = static_cast<Byte>(o.alg);
    h.update(std::span<const Byte>(&alg_b, 1U));
    h.update_le64(o.raw.size());
    h.update(o.raw);
  }
}

}  // namespace

// --- BoundedPackBudgetController ---

BoundedPackBudgetController::BoundedPackBudgetController(
    std::size_t memory_limit_bytes, std::uint64_t max_scheduler_ops) noexcept
    : memory_(memory_limit_bytes), scheduler_(max_scheduler_ops) {}

void BoundedPackBudgetController::set_scheduler_op_ceiling(std::uint64_t max_ops) noexcept {
  scheduler_.set_ceiling(max_ops);
}

std::uint64_t BoundedPackBudgetController::observed_read_workloads()
    const noexcept {
  return metrics_.read_calls.load(std::memory_order_relaxed);
}

std::uint64_t BoundedPackBudgetController::total_scheduler_grants()
    const noexcept {
  std::lock_guard<std::mutex> lock(scheduler_.mu_);
  return scheduler_.grants_total_;
}

std::uint64_t BoundedPackBudgetController::active_scheduler_leases()
    const noexcept {
  std::lock_guard<std::mutex> lock(scheduler_.mu_);
  return scheduler_.active_leases_;
}

bool BoundedPackBudgetController::LocalMetricsSink::observe_workload(platform::ports::WorkloadKind kind,
    std::uint64_t latency_ns, std::uint64_t, std::uint64_t) {
  if (kind == platform::ports::WorkloadKind::read) {
    read_calls.fetch_add(1ULL, std::memory_order_relaxed);
    last_latency_ns.store(latency_ns, std::memory_order_relaxed);
  }
  return true;
}

platform::ports::LatencyQuantiles
BoundedPackBudgetController::LocalMetricsSink::foreground_latency()
    const noexcept {
  const std::uint64_t n = read_calls.load(std::memory_order_relaxed);
  const std::uint64_t lat = last_latency_ns.load(std::memory_order_relaxed);
  return {n, lat, lat, lat};
}

std::size_t BoundedPackBudgetController::LocalMemoryBudget::reserved_bytes()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return reserved_;
}

std::size_t BoundedPackBudgetController::LocalMemoryBudget::peak_bytes()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return peak_;
}

platform::ports::Status
BoundedPackBudgetController::LocalMemoryBudget::try_reserve_bytes(std::size_t bytes) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (bytes > limit_ || reserved_ > limit_ - bytes) {
    return platform::ports::Status::failure(platform::ports::PortErrc::no_space, "pack memory budget exhausted");
  }
  reserved_ += bytes;
  peak_ = std::max(peak_, reserved_);
  return platform::ports::Status::success();
}

void BoundedPackBudgetController::LocalMemoryBudget::release_bytes(std::size_t bytes) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  reserved_ = (reserved_ >= bytes) ? (reserved_ - bytes) : 0U;
}

void BoundedPackBudgetController::LocalSchedulerBudget::set_ceiling(std::uint64_t c) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  op_ceiling_ = c;
  consumed_ops_ = 0ULL;
}

platform::ports::Result<platform::ports::BudgetGrant>
BoundedPackBudgetController::LocalSchedulerBudget::try_acquire_budget(
    const platform::ports::BudgetGrantRequest& request) {
  std::lock_guard<std::mutex> lock(mu_);
  const std::uint32_t ops = std::max<std::uint32_t>(1U, request.ops);
  if (consumed_ops_ + ops > op_ceiling_) {
    return platform::ports::Result<platform::ports::BudgetGrant>::failure(platform::ports::PortErrc::overloaded,
        "pack scheduler op ceiling exceeded");
  }
  consumed_ops_ += ops;
  ++grants_total_;
  ++active_leases_;
  return platform::ports::Result<platform::ports::BudgetGrant>::success(
      {next_lease_id_++, request.tier, request.bytes, ops});
}

platform::ports::Status
BoundedPackBudgetController::LocalSchedulerBudget::release_budget(std::uint64_t) {
  std::lock_guard<std::mutex> lock(mu_);
  if (active_leases_ > 0ULL) --active_leases_;
  return platform::ports::Status::success();
}

platform::ports::Result<platform::ports::RepairThrottleDecision>
BoundedPackBudgetController::LocalSchedulerBudget::evaluate_throttle(
    const platform::ports::RepairThrottleConfig& config, const platform::ports::LatencyQuantiles& foreground,
    const platform::ports::RepairResourceView&) {
  return platform::ports::evaluate_repair_throttle_guard(
      config, foreground, config.initial_repair_share_parts_per_million, 1ULL);
}

// --- SecurityPartitionedPackCache ---

std::size_t SecurityPartitionedPackCache::CacheKeyHash::operator()(const CacheKey& k) const noexcept {
  std::size_t hr = 0U;
  std::memcpy(&hr, k.request_digest.data(), sizeof(hr));
  return SecurityPartitionKeyHash{}(k.partition) ^ (hr << 1U);
}

SecurityPartitionedPackCache::SecurityPartitionedPackCache(std::size_t max_cache_bytes,
    std::size_t max_single_entry_bytes, platform::ports::MetricsAndBudgetPort* budget_port) noexcept
    : max_cache_bytes_(max_cache_bytes), max_single_entry_bytes_(
          std::min(max_single_entry_bytes, max_cache_bytes)), budget_port_(budget_port) {}

SecurityPartitionedPackCache::~SecurityPartitionedPackCache() noexcept {
  clear();
}

Digest256 SecurityPartitionedPackCache::compute_request_shape_digest(const BitmapSelectionRequest& selection,
    std::uint32_t max_delta_depth, std::uint64_t nondelta_threshold_bytes) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kPackReqShapeDomain);
  write_sorted_oid_vec(h, selection.wants);
  write_sorted_oid_vec(h, selection.haves);
  write_sorted_oid_vec(h, selection.shallow_boundary_commits);
  const std::string flt = selection.filter.to_canonical_string();
  h.update_le64(flt.size());
  h.update(flt);
  h.update_le64(max_delta_depth);
  h.update_le64(nondelta_threshold_bytes);
  return h.finalize();
}

std::optional<Bytes> SecurityPartitionedPackCache::lookup(const SecurityPartitionKey& partition_key,
    const Digest256& request_shape_digest) {
  std::lock_guard<std::mutex> lock(mu_);
  const CacheKey ck{partition_key, request_shape_digest};
  const auto it = map_.find(ck);
  if (it == map_.end()) {
    ++misses_;
    return std::nullopt;
  }
  ++hits_;
  lru_.splice(lru_.end(), lru_, it->second);
  return it->second->payload;
}

void SecurityPartitionedPackCache::evict_front_locked() noexcept {
  if (lru_.empty()) return;
  const std::size_t sz = lru_.front().payload.size();
  map_.erase(lru_.front().key);
  lru_.pop_front();
  resident_bytes_ = (resident_bytes_ >= sz) ? (resident_bytes_ - sz) : 0U;
  if (budget_port_ != nullptr && sz > 0U) budget_port_->memory_budget().release_bytes(sz);
  ++evictions_;
}

bool SecurityPartitionedPackCache::store(const SecurityPartitionKey& partition_key,
    const Digest256& request_shape_digest, Bytes pack_bytes) {
  const std::size_t sz = pack_bytes.size();
  if (sz == 0U || sz > max_single_entry_bytes_ || sz > max_cache_bytes_) return false;
  std::lock_guard<std::mutex> lock(mu_);
  const CacheKey ck{partition_key, request_shape_digest};
  if (const auto existing = map_.find(ck); existing != map_.end()) {
    lru_.splice(lru_.end(), lru_, existing->second);
    return true;
  }

  while (!lru_.empty() && resident_bytes_ + sz > max_cache_bytes_) {
    evict_front_locked();
  }

  if (budget_port_ != nullptr) {
    while (!budget_port_->memory_budget().try_reserve_bytes(sz).ok()) {
      if (lru_.empty()) return false;
      evict_front_locked();
    }
  }

  lru_.push_back({ck, std::move(pack_bytes)});
  map_[ck] = std::prev(lru_.end());
  resident_bytes_ += sz;
  return true;
}

void SecurityPartitionedPackCache::invalidate_repository(const Uuid& repository_id) {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto it = lru_.begin(); it != lru_.end();) {
    if (it->key.partition.repository_id == repository_id) {
      const std::size_t sz = it->payload.size();
      map_.erase(it->key);
      it = lru_.erase(it);
      resident_bytes_ = (resident_bytes_ >= sz) ? (resident_bytes_ - sz) : 0U;
      if (budget_port_ != nullptr && sz > 0U) budget_port_->memory_budget().release_bytes(sz);
    } else {
      ++it;
    }
  }
}

void SecurityPartitionedPackCache::clear() noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (budget_port_ != nullptr && resident_bytes_ > 0U) {
    budget_port_->memory_budget().release_bytes(resident_bytes_);
  }
  map_.clear();
  lru_.clear();
  resident_bytes_ = 0U;
}

std::size_t SecurityPartitionedPackCache::resident_bytes() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return resident_bytes_;
}

std::size_t SecurityPartitionedPackCache::entry_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return map_.size();
}

std::uint64_t SecurityPartitionedPackCache::cache_hits() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return hits_;
}

std::uint64_t SecurityPartitionedPackCache::cache_misses() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return misses_;
}

std::uint64_t SecurityPartitionedPackCache::evictions() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return evictions_;
}

// --- StreamingPackGenerator ---

PackResult<PackStreamStats> StreamingPackGenerator::stream_pack_for_selection(
    const SecurityPartitionKey& caller_partition_key, const CommitGenerationBitmapSnapshot& bitmap_snapshot,
    NativeRepositoryPackSource& source, const BitmapSelectionRequest& selection,
    const StreamingPackConfig& config, const PackChunkSink& sink) {
  if (!sink || caller_partition_key.oid_alg != config.oid_alg) {
    return PackResult<PackStreamStats>::failure(GitPackErrc::invalid_argument);
  }
  if (!(caller_partition_key == bitmap_snapshot.partition_key())) {
    return PackResult<PackStreamStats>::failure(GitPackErrc::security_context_mismatch);
  }

  const std::uint32_t clamped_depth = std::min<std::uint32_t>(config.max_delta_depth, 50U);
  Digest256 shape_digest{};
  if (pack_cache_ != nullptr) {
    shape_digest = SecurityPartitionedPackCache::compute_request_shape_digest(
        selection, clamped_depth, config.nondelta_binary_threshold_bytes);
    if (auto cached = pack_cache_->lookup(caller_partition_key, shape_digest); cached.has_value()) {
      const auto t0 = std::chrono::steady_clock::now();
      const std::size_t hash_len = (config.oid_alg == format::w6::GitOidAlg::sha1) ? 20U : 32U;
      if (cached->size() < 12U + hash_len) {
        return PackResult<PackStreamStats>::failure(GitPackErrc::projection_failed);
      }
      const std::size_t step_max = std::max<std::size_t>(config.stream_chunk_bytes, 4096U);
      std::size_t off = 0U;
      while (off < cached->size()) {
        const std::size_t step = std::min<std::size_t>(step_max, cached->size() - off);
        if (!sink(std::span<const Byte>(cached->data() + off, step))) {
          return PackResult<PackStreamStats>::failure(GitPackErrc::sink_write_aborted);
        }
        off += step;
      }
      PackStreamStats st;
      st.total_objects = read_be32(cached->data() + 8U);
      st.emitted_pack_bytes = cached->size();
      st.served_from_pack_cache = true;
      st.pack_checksum_oid.alg = config.oid_alg;
      st.pack_checksum_oid.raw.assign(cached->end() - static_cast<std::ptrdiff_t>(hash_len), cached->end());
      if (budget_port_ != nullptr) {
        const auto dt = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());
        (void)budget_port_->metrics().observe_workload(platform::ports::WorkloadKind::read, dt, cached->size(),
            cached->size());
      }
      return PackResult<PackStreamStats>::success(std::move(st));
    }
  }

  auto sel = bitmap_snapshot.select_objects(caller_partition_key, selection);
  if (!sel) return PackResult<PackStreamStats>::failure(sel.error());

  if (pack_cache_ == nullptr) return stream_selected_objects(sel.value().objects, source, config, sink);

  static constexpr std::size_t kMaxCacheCaptureCap = 16ULL * 1024ULL * 1024ULL;
  Bytes capture;
  bool capture_overflowed = false;
  const PackChunkSink tee_sink = [&](std::span<const Byte> chunk) -> bool {
    if (!sink(chunk)) return false;
    if (!capture_overflowed) {
      if (capture.size() + chunk.size() <= kMaxCacheCaptureCap) {
        capture.insert(capture.end(), chunk.begin(), chunk.end());
      } else {
        Bytes{}.swap(capture);
        capture_overflowed = true;
      }
    }
    return true;
  };

  auto res = stream_selected_objects(sel.value().objects, source, config, tee_sink);
  if (!res) return res;
  if (!capture_overflowed && !capture.empty()) {
    (void)pack_cache_->store(caller_partition_key, shape_digest, std::move(capture));
  }
  return res;
}

PackResult<PackStreamStats> StreamingPackGenerator::stream_selected_objects(
    std::span<const SelectedPackObject> selected_objects, NativeRepositoryPackSource& source,
    const StreamingPackConfig& config, const PackChunkSink& sink) {
  if (!sink || selected_objects.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
    return PackResult<PackStreamStats>::failure(GitPackErrc::invalid_argument);
  }

  const auto start_tp = std::chrono::steady_clock::now();
  const int zlevel = std::clamp(config.zlib_compression_level, 1, 9);
  const std::uint32_t max_depth = std::min<std::uint32_t>(config.max_delta_depth, 50U);

  std::vector<SelectedPackObject> ordered(selected_objects.begin(), selected_objects.end());
  std::sort(ordered.begin(), ordered.end(), [](const SelectedPackObject& a, const SelectedPackObject& b) {
              const std::uint8_t ra = kind_order_rank(a.kind);
              const std::uint8_t rb = kind_order_rank(b.kind);
              if (ra != rb) return ra < rb;
              if (a.kind == oid::GitObjectKind::commit && a.commit_generation != b.commit_generation) {
                return a.commit_generation > b.commit_generation;
              }
              if (a.path_grouping_hash != b.path_grouping_hash) {
                return a.path_grouping_hash < b.path_grouping_hash;
              }
              if (a.logical_bytes != b.logical_bytes) return a.logical_bytes > b.logical_bytes;
              return a.git_oid.raw < b.git_oid.raw;
            });

  auto emitter_res = PackWireEmitter::create(config.oid_alg, config.stream_chunk_bytes, sink);
  if (!emitter_res) return PackResult<PackStreamStats>::failure(emitter_res.error());
  auto& emitter = emitter_res.value();

  std::array<Byte, 12> pack_hdr{'P', 'A', 'C', 'K', 0, 0, 0, 2, 0, 0, 0, 0};
  write_be32(pack_hdr.data() + 8U, static_cast<std::uint32_t>(ordered.size()));
  if (const auto err = emitter.write_hashed(pack_hdr); err != GitPackErrc::none) {
    return PackResult<PackStreamStats>::failure(err);
  }

  struct WindowSlot { oid::GitObjectKind kind{oid::GitObjectKind::blob};
    std::uint64_t pack_offset{0};
    std::uint32_t delta_depth{0};
    Bytes raw_payload{};
  };

  struct WindowMemoryAccountant { platform::ports::MetricsAndBudgetPort* port{nullptr};
    std::size_t current_bytes{0};
    std::size_t peak_bytes{0};

    [[nodiscard]] bool reserve(std::size_t n) noexcept {
      if (n == 0U) return true;
      if (port != nullptr && !port->memory_budget().try_reserve_bytes(n).ok()) return false;
      current_bytes += n;
      peak_bytes = std::max(peak_bytes, current_bytes);
      return true;
    }

    void release(std::size_t n) noexcept {
      if (n == 0U) return;
      if (port != nullptr) port->memory_budget().release_bytes(n);
      current_bytes = (current_bytes >= n) ? (current_bytes - n) : 0U;
    }

    ~WindowMemoryAccountant() noexcept {
      if (current_bytes > 0U && port != nullptr) port->memory_budget().release_bytes(current_bytes);
      current_bytes = 0U;
    }
  } mem_guard{budget_port_, 0U, 0U};

  std::deque<WindowSlot> window;
  const auto clear_window = [&]() noexcept {
    for (const auto& s : window) mem_guard.release(s.raw_payload.size());
    window.clear();
  };

  PackStreamStats stats;
  stats.total_objects = static_cast<std::uint32_t>(ordered.size());

  std::optional<oid::GitObjectKind> prev_kind;
  for (std::size_t idx = 0; idx != ordered.size(); ++idx) {
    const auto& obj = ordered[idx];
    if (prev_kind.has_value() && *prev_kind != obj.kind) clear_window();
    prev_kind = obj.kind;

    // Scheduler CPU/IO pacing every 32 objects via MetricsAndBudgetPort.
    if (budget_port_ != nullptr && (idx % 32U) == 0U) {
      const std::uint32_t batch_ops = static_cast<std::uint32_t>(std::min<std::size_t>(32U, ordered.size() - idx));
      auto grant = budget_port_->scheduler_budget().try_acquire_budget(
          {platform::ports::BackgroundTier::foreground, obj.logical_bytes, batch_ops, 0ULL});
      if (!grant) return PackResult<PackStreamStats>::failure(GitPackErrc::scheduler_budget_exhausted);
      (void)budget_port_->scheduler_budget().release_budget(grant.value().lease_id);
      ++stats.scheduler_budget_grants;
    }

    switch (obj.kind) {
      case oid::GitObjectKind::commit: ++stats.commit_objects;
        break;
      case oid::GitObjectKind::tree: ++stats.tree_objects;
        break;
      case oid::GitObjectKind::blob: ++stats.blob_objects;
        break;
      case oid::GitObjectKind::tag: ++stats.tag_objects;
        break;
    }

    const auto bnd = source.bindings().find_by_git_oid(obj.git_oid);
    if (!bnd.has_value()) return PackResult<PackStreamStats>::failure(GitPackErrc::missing_native_object);
    auto body_res = source.materialize_git_object_body(
        *bnd, config.oid_alg, config.empty_dir_policy);
    if (!body_res) return PackResult<PackStreamStats>::failure(body_res.error());
    Bytes raw_body = std::move(body_res.value());
    stats.logical_uncompressed_bytes += raw_body.size();

    if (!mem_guard.reserve(raw_body.size())) {
      clear_window();
      if (!mem_guard.reserve(raw_body.size())) {
        return PackResult<PackStreamStats>::failure(GitPackErrc::memory_budget_exhausted);
      }
    }

    const std::uint64_t entry_pack_offset = emitter.position();
    const bool bypass_delta = (obj.kind == oid::GitObjectKind::blob) &&
        (raw_body.size() >= config.nondelta_binary_threshold_bytes ||
         is_incompressible_high_entropy_binary(raw_body));

    if (bypass_delta) {
      ++stats.nondelta_bypass_objects;
      std::array<Byte, 16> hdr{};
      const std::size_t hdr_len = encode_pack_entry_header(
          git_kind_to_pack_wire_type(obj.kind), raw_body.size(), hdr);
      if (const auto err = emitter.write_hashed(std::span<const Byte>(hdr.data(), hdr_len));
          err != GitPackErrc::none) {
        return PackResult<PackStreamStats>::failure(err);
      }
      if (const auto err = deflate_stream_direct_to_emitter(raw_body, 1, emitter); err != GitPackErrc::none) {
        return PackResult<PackStreamStats>::failure(err);
      }
      mem_guard.release(raw_body.size());
      continue;
    }

    std::optional<Bytes> best_delta;
    std::uint64_t best_base_offset = 0ULL;
    std::uint32_t best_next_depth = 0U;

    if (config.delta_window_size > 0U && max_depth > 0U && raw_body.size() >= 24U) {
      std::size_t max_delta_len = (raw_body.size() * 3U) / 4U;
      for (auto it = window.rbegin(); it != window.rend(); ++it) {
        if (it->delta_depth >= max_depth) continue;
        auto cand_delta = try_build_compact_git_delta(it->raw_payload, raw_body, max_delta_len);
        if (cand_delta.has_value() && cand_delta->size() < max_delta_len) {
          max_delta_len = cand_delta->size();
          best_delta = std::move(*cand_delta);
          best_base_offset = it->pack_offset;
          best_next_depth = it->delta_depth + 1U;
        }
      }
    }

    std::uint32_t emitted_depth = 0U;
    bool emitted_as_ofs_delta = false;

    if (best_delta.has_value() && best_base_offset < entry_pack_offset) {
      auto zdelta = zlib_deflate_buffer(*best_delta, zlevel);
      auto zraw = zlib_deflate_buffer(raw_body, zlevel);
      if (!zdelta || !zraw) return PackResult<PackStreamStats>::failure(GitPackErrc::zlib_deflate_failed);
      std::array<Byte, 16> ofs_buf{};
      const std::size_t ofs_len = encode_ofs_delta_offset(entry_pack_offset - best_base_offset, ofs_buf);
      if (zdelta.value().size() + ofs_len < zraw.value().size()) { std::array<Byte, 16> hdr{};
        const std::size_t hdr_len = encode_pack_entry_header(6U, best_delta->size(), hdr);
        if (const auto err = emitter.write_hashed(std::span<const Byte>(hdr.data(), hdr_len));
            err != GitPackErrc::none) {
          return PackResult<PackStreamStats>::failure(err);
        }
        if (const auto err = emitter.write_hashed(std::span<const Byte>(ofs_buf.data(), ofs_len));
            err != GitPackErrc::none) {
          return PackResult<PackStreamStats>::failure(err);
        }
        if (const auto err = emitter.write_hashed(zdelta.value()); err != GitPackErrc::none) {
          return PackResult<PackStreamStats>::failure(err);
        }
        emitted_depth = best_next_depth;
        emitted_as_ofs_delta = true;
        ++stats.ofs_delta_objects;
        stats.max_emitted_delta_depth = std::max(stats.max_emitted_delta_depth, emitted_depth);
      } else {
        std::array<Byte, 16> hdr{};
        const std::size_t hdr_len = encode_pack_entry_header(
            git_kind_to_pack_wire_type(obj.kind), raw_body.size(), hdr);
        if (const auto err = emitter.write_hashed(std::span<const Byte>(hdr.data(), hdr_len));
            err != GitPackErrc::none) {
          return PackResult<PackStreamStats>::failure(err);
        }
        if (const auto err = emitter.write_hashed(zraw.value()); err != GitPackErrc::none) {
          return PackResult<PackStreamStats>::failure(err);
        }
      }
    }

    if (!emitted_as_ofs_delta && !best_delta.has_value()) { std::array<Byte, 16> hdr{};
      const std::size_t hdr_len = encode_pack_entry_header(
          git_kind_to_pack_wire_type(obj.kind), raw_body.size(), hdr);
      if (const auto err = emitter.write_hashed(std::span<const Byte>(hdr.data(), hdr_len));
          err != GitPackErrc::none) {
        return PackResult<PackStreamStats>::failure(err);
      }
      if (const auto err = deflate_stream_direct_to_emitter(raw_body, zlevel, emitter); err != GitPackErrc::none) {
        return PackResult<PackStreamStats>::failure(err);
      }
    }

    if (config.delta_window_size == 0U) {
      mem_guard.release(raw_body.size());
    } else {
      while (window.size() >= config.delta_window_size) {
        mem_guard.release(window.front().raw_payload.size());
        window.pop_front();
      }
      window.push_back({obj.kind, entry_pack_offset, emitted_depth, std::move(raw_body)});
    }
  }

  clear_window();
  auto trailer_res = emitter.finalize_with_trailer();
  if (!trailer_res) return PackResult<PackStreamStats>::failure(trailer_res.error());

  stats.emitted_pack_bytes = emitter.position();
  stats.peak_window_ram_bytes = mem_guard.peak_bytes;
  stats.pack_checksum_oid = std::move(trailer_res.value());

  if (budget_port_ != nullptr) {
    const auto elapsed_ns = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - start_tp)
            .count());
    (void)budget_port_->metrics().observe_workload(platform::ports::WorkloadKind::read, elapsed_ns,
        stats.logical_uncompressed_bytes, stats.emitted_pack_bytes);
  }
  return PackResult<PackStreamStats>::success(std::move(stats));
}

}  // namespace harnessfs::git::pack
