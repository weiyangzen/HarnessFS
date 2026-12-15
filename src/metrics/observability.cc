#include <harnessfs/metrics/observability.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <locale>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::metrics {
namespace {

constexpr std::array<Workload, kWorkloadCount> kWorkloads{
    Workload::read, Workload::write, Workload::fsync, Workload::metadata};

constexpr std::size_t kSubBucketBits = 6;
constexpr std::size_t kSubBucketHalf = std::size_t{1} << kSubBucketBits;  // 64
constexpr std::size_t kLinearLimit = kSubBucketHalf * 2;                 // 128
constexpr int kMaxExponent = 33;
constexpr std::size_t kBucketCount =
    kLinearLimit + static_cast<std::size_t>(kMaxExponent) * kSubBucketHalf + 1;
constexpr std::size_t kBitmapWords = (kBucketCount + 63) / 64;
constexpr std::size_t kActiveSlices = 4;
constexpr std::size_t kSliceCount = 5;

bool add_overflows(std::uint64_t left, std::uint64_t right) noexcept {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

std::uint64_t sat_add(std::uint64_t left, std::uint64_t right) noexcept {
  return add_overflows(left, right)
             ? std::numeric_limits<std::uint64_t>::max()
             : left + right;
}

std::size_t bucket_for(std::uint64_t value) noexcept {
  if (value < kLinearLimit) {
    return static_cast<std::size_t>(value);
  }
  const int bit = 63 - std::countl_zero(value);
  const int exp = bit - static_cast<int>(kSubBucketBits);
  if (exp > kMaxExponent) {
    return kBucketCount - 1;
  }
  const std::size_t sub =
      static_cast<std::size_t>(value >> exp) - kSubBucketHalf;
  return kLinearLimit + static_cast<std::size_t>(exp - 1) * kSubBucketHalf +
         sub;
}

std::uint64_t value_for_bucket(std::size_t bucket) noexcept {
  if (bucket < kLinearLimit) {
    return static_cast<std::uint64_t>(bucket);
  }
  if (bucket >= kBucketCount - 1) {
    return std::uint64_t{1} << (kMaxExponent + static_cast<int>(kSubBucketBits) + 1);
  }
  const std::size_t rel = bucket - kLinearLimit;
  const int exp = static_cast<int>(rel / kSubBucketHalf) + 1;
  const std::size_t sub = rel % kSubBucketHalf;
  return (static_cast<std::uint64_t>(kSubBucketHalf + sub)) << exp;
}

std::uint64_t nearest_rank_target(std::uint64_t count,
                                  std::uint64_t numerator) noexcept {
  return (count / 100ULL) * numerator +
         ((count % 100ULL) * numerator + 99ULL) / 100ULL;
}

struct HdrSlice {
  std::atomic<std::uint64_t> epoch{0};
  std::atomic<std::uint64_t> count{0};
  std::array<std::atomic<std::uint64_t>, kBitmapWords> nonempty_bitmap{};
  std::array<std::atomic<std::uint32_t>, kBucketCount> buckets{};
};

struct WorkloadShard {
  std::atomic<std::uint64_t> operation_count{0};
  std::atomic<std::uint64_t> logical_bytes{0};
  std::atomic<std::uint64_t> physical_bytes{0};
  std::array<HdrSlice, kSliceCount> slices{};
};

struct alignas(64) ThreadShard {
  std::atomic<ThreadShard*> next{nullptr};
  std::atomic<std::uint64_t> local_sequence{0};
  std::array<WorkloadShard, kWorkloadCount> workloads{};
};

struct HistogramScratch {
  std::array<std::uint64_t, kBucketCount> totals{};
  std::array<std::uint64_t, kBitmapWords> merged_bitmap{};
  std::uint64_t total_count{0};
  std::vector<std::pair<std::size_t, std::uint32_t>> slice_entries;

  void reset() noexcept {
    total_count = 0;
    for (std::size_t w = 0; w != kBitmapWords; ++w) {
      std::uint64_t bits = merged_bitmap[w];
      if (bits == 0) continue;
      merged_bitmap[w] = 0;
      while (bits != 0) {
        const int bit = std::countr_zero(bits);
        bits &= bits - 1;
        const std::size_t b = w * 64 + static_cast<std::size_t>(bit);
        if (b < kBucketCount) {
          totals[b] = 0;
        }
      }
    }
  }

  void accumulate_slice(const HdrSlice& slice,
                        std::uint64_t now_epoch) noexcept {
    const std::uint64_t seen_epoch =
        slice.epoch.load(std::memory_order_acquire);
    if (seen_epoch < kSliceCount || now_epoch < seen_epoch ||
        (now_epoch - seen_epoch) >= kActiveSlices) {
      return;
    }
    slice_entries.clear();
    std::uint64_t slice_total = 0;
    for (std::size_t w = 0; w != kBitmapWords; ++w) {
      std::uint64_t bits =
          slice.nonempty_bitmap[w].load(std::memory_order_relaxed);
      while (bits != 0) {
        const int bit = std::countr_zero(bits);
        bits &= bits - 1;
        const std::size_t b = w * 64 + static_cast<std::size_t>(bit);
        if (b >= kBucketCount) continue;
        const std::uint32_t c =
            slice.buckets[b].load(std::memory_order_relaxed);
        if (c != 0) {
          slice_entries.emplace_back(b, c);
          slice_total += c;
        }
      }
    }
    std::atomic_thread_fence(std::memory_order_acq_rel);
    if (slice.epoch.load(std::memory_order_acquire) != seen_epoch) {
      return;
    }
    total_count = sat_add(total_count, slice_total);
    for (const auto& [b, c] : slice_entries) {
      totals[b] += c;
      merged_bitmap[b / 64] |= std::uint64_t{1} << (b % 64);
    }
  }

  [[nodiscard]] LatencyQuantiles quantiles() const noexcept {
    LatencyQuantiles q;
    q.sample_count = total_count;
    if (total_count == 0) {
      return q;
    }
    const std::uint64_t r50 = nearest_rank_target(total_count, 50);
    const std::uint64_t r95 = nearest_rank_target(total_count, 95);
    const std::uint64_t r99 = nearest_rank_target(total_count, 99);
    std::uint64_t cum = 0;
    bool got50 = false;
    bool got95 = false;
    for (std::size_t w = 0; w != kBitmapWords; ++w) {
      std::uint64_t bits = merged_bitmap[w];
      while (bits != 0) {
        const int bit = std::countr_zero(bits);
        bits &= bits - 1;
        const std::size_t b = w * 64 + static_cast<std::size_t>(bit);
        if (b >= kBucketCount) continue;
        cum += totals[b];
        const std::uint64_t val = value_for_bucket(b);
        if (!got50 && cum >= r50) {
          q.p50_nanoseconds = val;
          got50 = true;
        }
        if (!got95 && cum >= r95) {
          q.p95_nanoseconds = val;
          got95 = true;
        }
        if (cum >= r99) {
          q.p99_nanoseconds = val;
          return q;
        }
      }
    }
    return q;
  }
};

std::atomic<std::uint64_t> g_next_registry_id{1};

struct TlsShardCacheSlot {
  std::uint64_t registry_id{0};
  ThreadShard* shard{nullptr};
};
constexpr std::size_t kTlsCacheSlots = 8;
thread_local std::array<TlsShardCacheSlot, kTlsCacheSlots> t_shard_cache{};
thread_local std::size_t t_cache_cursor{0};

std::string prometheus_seconds(std::uint64_t nanoseconds) {
  std::ostringstream output;
  output.imbue(std::locale::classic());
  output << nanoseconds / 1'000'000'000ULL << '.' << std::setw(9)
         << std::setfill('0') << nanoseconds % 1'000'000'000ULL;
  return output.str();
}

void family(std::ostringstream& output, std::string_view name,
            std::string_view help, std::string_view type) {
  output << "# HELP " << name << ' ' << help << '\n'
         << "# TYPE " << name << ' ' << type << '\n';
}

void integer_metric(std::ostringstream& output, std::string_view name,
                    std::uint64_t value) {
  output << name << ' ' << value << '\n';
}

std::string status_reason_fmt(std::string_view input) {
  std::string result;
  result.reserve(std::min<std::size_t>(input.size(), 48));
  for (const unsigned char b : input) {
    if (result.size() == 48) break;
    result.push_back(b < 0x20U || b == 0x7fU ? ' ' : static_cast<char>(b));
  }
  while (!result.empty() && result.back() == ' ') result.pop_back();
  return result.empty() ? "not certified" : result;
}

std::string status_bytes_fmt(std::uint64_t value) {
  static constexpr const char* kSuf[]{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"};
  std::size_t s = 0;
  long double scaled = static_cast<long double>(value);
  while (scaled >= 1024.0L && s + 1 < std::size(kSuf)) { scaled /= 1024.0L; ++s; }
  std::ostringstream out;
  out.imbue(std::locale::classic());
  if (s == 0) out << value; else out << std::fixed << std::setprecision(1) << scaled;
  return out.str() + kSuf[s];
}

std::string status_latency_fmt(std::uint64_t ns) {
  std::ostringstream out;
  out.imbue(std::locale::classic());
  if (ns < 1'000) out << ns << "ns";
  else if (ns < 1'000'000) out << std::fixed << std::setprecision(1) << ns / 1'000.0L << "us";
  else if (ns < 1'000'000'000) out << std::fixed << std::setprecision(1) << ns / 1'000'000.0L << "ms";
  else out << std::fixed << std::setprecision(2) << ns / 1'000'000'000.0L << 's';
  return out.str();
}

std::string status_duration_fmt(std::uint64_t s) {
  if (s < 60) return std::to_string(s) + 's';
  if (s < 3600) return std::to_string(s / 60) + 'm';
  if (s < 86'400) return std::to_string(s / 3600) + 'h';
  return std::to_string(s / 86'400) + 'd';
}

std::string format_status_report(const Snapshot& snapshot) {
  std::ostringstream out;
  out.imbue(std::locale::classic());
  auto yn = [](bool v) { return v ? "yes" : "no"; };
  if (!snapshot.protection_observed) {
    out << "HEALTH UNKNOWN  DECODABLE ?  WRITE ?  SELF-HEAL ?  POLICY ?\n";
  } else {
    const auto health = !snapshot.protection.decodable ? "CRITICAL"
        : (snapshot.protection.writable && snapshot.protection.self_heals_in_place &&
           snapshot.protection.every_record_satisfies_policy) ? "OK" : "DEGRADED";
    out << "HEALTH " << health << "  DECODABLE " << yn(snapshot.protection.decodable)
        << "  WRITE " << yn(snapshot.protection.writable)
        << "  SELF-HEAL " << yn(snapshot.protection.self_heals_in_place);
    if (!snapshot.protection.self_heals_in_place) {
      out << ':' << status_reason_fmt(snapshot.protection.self_healing_reason);
    }
    out << "  POLICY " << yn(snapshot.protection.every_record_satisfies_policy) << '\n';
  }
  if (snapshot.capacity_observed) {
    out << "CAPACITY raw " << status_bytes_fmt(snapshot.capacity.raw_total_bytes)
        << " used " << status_bytes_fmt(snapshot.capacity.raw_used_bytes)
        << " eligible-free " << status_bytes_fmt(snapshot.capacity.eligible_free_bytes)
        << " writable " << status_bytes_fmt(snapshot.capacity.writable_headroom_bytes)
        << " reserve " << status_bytes_fmt(snapshot.capacity.repair_reserve_bytes)
        << " stranded " << status_bytes_fmt(snapshot.capacity.stranded_capacity_bytes) << '\n';
  } else {
    out << "CAPACITY unknown  reserve unknown  stranded unknown\n";
  }
  if (snapshot.repair_observed) {
    out << "REPAIR risk " << status_bytes_fmt(snapshot.repair.bytes_at_risk)
        << " remaining " << status_bytes_fmt(snapshot.repair.bytes_remaining)
        << " ETA " << (snapshot.repair.eta_seconds ? status_duration_fmt(*snapshot.repair.eta_seconds) : std::string("unknown"));
  } else {
    out << "REPAIR unknown";
  }
  out << "  AMPLIFICATION ";
  if (snapshot.logical_write_bytes == 0) out << "unknown\n";
  else out << std::fixed << std::setprecision(2)
           << static_cast<long double>(snapshot.physical_write_bytes) /
                  static_cast<long double>(snapshot.logical_write_bytes) << "x\n";
  std::size_t lines = 0;
  for (const auto& wl : snapshot.workloads) {
    if (wl.latency.sample_count == 0) continue;
    if (lines++ == kWorkloadCount) break;
    out << "P99 " << to_string(wl.workload) << ' ' << status_latency_fmt(wl.latency.p99_nanoseconds)
        << "  p50 " << status_latency_fmt(wl.latency.p50_nanoseconds)
        << "  p95 " << status_latency_fmt(wl.latency.p95_nanoseconds)
        << "  samples " << wl.latency.sample_count << '\n';
  }
  if (!snapshot.throttle_observed) {
    out << "REPAIR-THROTTLE unknown\n";
  } else {
    out << "REPAIR-THROTTLE " << to_string(snapshot.throttle.state)
        << " share " << snapshot.throttle.repair_share_parts_per_million / 10'000U
        << "%  foreground-p99 " << status_latency_fmt(snapshot.throttle.foreground_p99_nanoseconds)
        << " guard " << status_latency_fmt(snapshot.throttle.backoff_guard_nanoseconds)
        << " admission " << status_latency_fmt(snapshot.throttle.admission_threshold_nanoseconds) << '\n';
  }
  return out.str();
}

}  // namespace

class Registry::Impl {
 public:
  explicit Impl(RegistryOptions opts)
      : id_(g_next_registry_id.fetch_add(1, std::memory_order_relaxed)),
        options_(opts) {
    const auto ttl_ns = options_.window_ttl.count();
    if (ttl_ns <= 0) {
      window_enabled_ = false;
      slice_ns_ = 1;
    } else {
      window_enabled_ = true;
      slice_ns_ = std::max<std::uint64_t>(1, static_cast<std::uint64_t>(ttl_ns) /
                                                 kActiveSlices);
    }
  }

  [[nodiscard]] std::uint64_t now_ns() const noexcept {
    if (options_.now_ns_fn != nullptr) {
      return options_.now_ns_fn(options_.clock_ctx);
    }
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  [[nodiscard]] std::uint64_t epoch_for(std::uint64_t ts_ns) const noexcept {
    return (ts_ns / slice_ns_) + kSliceCount;
  }

  [[nodiscard]] ThreadShard* get_or_create_shard() {
    for (std::size_t i = 0; i != kTlsCacheSlots; ++i) {
      if (t_shard_cache[i].registry_id == id_) {
        return t_shard_cache[i].shard;
      }
    }
    ThreadShard* found = nullptr;
    {
      std::scoped_lock lock(shard_alloc_mutex_);
      const auto tid = std::this_thread::get_id();
      if (const auto it = shard_map_.find(tid); it != shard_map_.end()) {
        found = it->second;
      } else {
        auto created = std::make_unique<ThreadShard>();
        found = created.get();
        owned_shards_.push_back(std::move(created));
        shard_map_.emplace(tid, found);
        ThreadShard* old_head = head_.load(std::memory_order_relaxed);
        do {
          found->next.store(old_head, std::memory_order_relaxed);
        } while (!head_.compare_exchange_weak(old_head, found,
                                              std::memory_order_release,
                                              std::memory_order_relaxed));
      }
    }
    t_shard_cache[t_cache_cursor] = {id_, found};
    t_cache_cursor = (t_cache_cursor + 1) % kTlsCacheSlots;
    return found;
  }

  std::uint64_t id_;
  RegistryOptions options_;
  bool window_enabled_{true};
  std::uint64_t slice_ns_{1};

  std::atomic<ThreadShard*> head_{nullptr};
  std::mutex shard_alloc_mutex_;
  std::unordered_map<std::thread::id, ThreadShard*> shard_map_;
  std::vector<std::unique_ptr<ThreadShard>> owned_shards_;

  mutable std::mutex control_mutex_;
  std::uint64_t domain_sequence_{0};
  bool protection_observed_{false};
  bool capacity_observed_{false};
  bool repair_observed_{false};
  bool throttle_observed_{false};
  ProtectionObservation protection_;
  CapacityObservation capacity_;
  RepairObservation repair_;
  RepairThrottleObservation throttle_;
};

Registry::Registry() : Registry(RegistryOptions{}) {}
Registry::Registry(RegistryOptions options)
    : impl_(std::make_unique<Impl>(options)) {}
Registry::~Registry() = default;

bool Registry::observe_workload(Workload workload,
                                std::uint64_t latency_nanoseconds,
                                std::uint64_t logical_write_bytes,
                                std::uint64_t physical_write_bytes) {
  const auto index = static_cast<std::size_t>(workload);
  if (index >= kWorkloadCount) return false;
  ThreadShard* shard = impl_->get_or_create_shard();
  auto& ws = shard->workloads[index];

  const std::uint64_t op_cur =
      ws.operation_count.load(std::memory_order_relaxed);
  const std::uint64_t log_cur =
      ws.logical_bytes.load(std::memory_order_relaxed);
  const std::uint64_t phy_cur =
      ws.physical_bytes.load(std::memory_order_relaxed);
  const std::uint64_t seq_cur =
      shard->local_sequence.load(std::memory_order_relaxed);
  if (seq_cur == std::numeric_limits<std::uint64_t>::max() ||
      op_cur == std::numeric_limits<std::uint64_t>::max() ||
      add_overflows(log_cur, logical_write_bytes) ||
      add_overflows(phy_cur, physical_write_bytes)) {
    return false;
  }
  ws.operation_count.store(op_cur + 1, std::memory_order_relaxed);
  ws.logical_bytes.store(log_cur + logical_write_bytes,
                         std::memory_order_relaxed);
  ws.physical_bytes.store(phy_cur + physical_write_bytes,
                          std::memory_order_relaxed);

  if (impl_->window_enabled_) {
    const std::uint64_t now_epoch = impl_->epoch_for(impl_->now_ns());
    auto& slice = ws.slices[static_cast<std::size_t>(now_epoch % kSliceCount)];
    if (slice.epoch.load(std::memory_order_relaxed) != now_epoch) {
      slice.epoch.store(0, std::memory_order_release);
      std::atomic_thread_fence(std::memory_order_acq_rel);
      for (std::size_t w = 0; w != kBitmapWords; ++w) {
        std::uint64_t bits =
            slice.nonempty_bitmap[w].load(std::memory_order_relaxed);
        if (bits == 0) continue;
        slice.nonempty_bitmap[w].store(0, std::memory_order_relaxed);
        while (bits != 0) {
          const int bit = std::countr_zero(bits);
          bits &= bits - 1;
          const std::size_t b = w * 64 + static_cast<std::size_t>(bit);
          if (b < kBucketCount) {
            slice.buckets[b].store(0, std::memory_order_relaxed);
          }
        }
      }
      slice.count.store(0, std::memory_order_relaxed);
      slice.epoch.store(now_epoch, std::memory_order_release);
    }

    const std::size_t b = bucket_for(latency_nanoseconds);
    const std::size_t w = b / 64;
    const std::uint64_t bit = std::uint64_t{1} << (b % 64);
    const std::uint32_t b_cur =
        slice.buckets[b].load(std::memory_order_relaxed);
    if (b_cur < std::numeric_limits<std::uint32_t>::max()) {
      slice.buckets[b].store(b_cur + 1, std::memory_order_relaxed);
    }
    const std::uint64_t bm_cur =
        slice.nonempty_bitmap[w].load(std::memory_order_relaxed);
    if ((bm_cur & bit) == 0) {
      slice.nonempty_bitmap[w].store(bm_cur | bit, std::memory_order_relaxed);
    }
    slice.count.store(slice.count.load(std::memory_order_relaxed) + 1,
                      std::memory_order_relaxed);
  }
  shard->local_sequence.store(seq_cur + 1, std::memory_order_release);
  return true;
}

bool Registry::replace_protection(ProtectionObservation observation) {
  std::scoped_lock lock(impl_->control_mutex_);
  if (impl_->domain_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->protection_ = std::move(observation);
  impl_->protection_observed_ = true;
  ++impl_->domain_sequence_;
  return true;
}

bool Registry::replace_capacity(CapacityObservation observation) {
  if (observation.raw_used_bytes > observation.raw_total_bytes ||
      observation.eligible_free_bytes > observation.raw_total_bytes ||
      observation.writable_headroom_bytes >
          observation.eligible_free_bytes) {
    return false;
  }
  std::scoped_lock lock(impl_->control_mutex_);
  if (impl_->domain_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->capacity_ = observation;
  impl_->capacity_observed_ = true;
  ++impl_->domain_sequence_;
  return true;
}

bool Registry::replace_repair(RepairObservation observation) {
  if (!observation.eta_seconds) {
    if (observation.bytes_remaining == 0) {
      observation.eta_seconds = 0;
    } else if (observation.throughput_bytes_per_second != 0) {
      observation.eta_seconds =
          observation.bytes_remaining /
              observation.throughput_bytes_per_second +
          (observation.bytes_remaining %
                   observation.throughput_bytes_per_second !=
               0
           ? 1
           : 0);
    }
  }
  std::scoped_lock lock(impl_->control_mutex_);
  if (impl_->domain_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->repair_ = observation;
  impl_->repair_observed_ = true;
  ++impl_->domain_sequence_;
  return true;
}

bool Registry::replace_throttle(RepairThrottleObservation observation) {
  if (observation.repair_share_parts_per_million > 1'000'000 ||
      observation.backoff_guard_nanoseconds >=
          observation.admission_threshold_nanoseconds) {
    return false;
  }
  std::scoped_lock lock(impl_->control_mutex_);
  if (impl_->domain_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->throttle_ = observation;
  impl_->throttle_observed_ = true;
  ++impl_->domain_sequence_;
  return true;
}

LatencyQuantiles Registry::workload_latency(Workload workload) const noexcept {
  const auto index = static_cast<std::size_t>(workload);
  if (index >= kWorkloadCount || !impl_->window_enabled_) {
    return {};
  }
  try {
    HistogramScratch scratch;
    scratch.slice_entries.reserve(64);
    const std::uint64_t now_epoch = impl_->epoch_for(impl_->now_ns());
    for (const ThreadShard* shard = impl_->head_.load(std::memory_order_acquire);
         shard != nullptr;
         shard = shard->next.load(std::memory_order_acquire)) {
      const auto& ws = shard->workloads[index];
      for (std::size_t s = 0; s != kSliceCount; ++s) {
        scratch.accumulate_slice(ws.slices[s], now_epoch);
      }
    }
    return scratch.quantiles();
  } catch (...) {
    return {};
  }
}

LatencyQuantiles Registry::foreground_latency() const noexcept {
  LatencyQuantiles result;
  for (const auto wl : kWorkloads) {
    const auto q = workload_latency(wl);
    result.sample_count = sat_add(result.sample_count, q.sample_count);
    result.p50_nanoseconds = std::max(result.p50_nanoseconds, q.p50_nanoseconds);
    result.p95_nanoseconds = std::max(result.p95_nanoseconds, q.p95_nanoseconds);
    result.p99_nanoseconds = std::max(result.p99_nanoseconds, q.p99_nanoseconds);
  }
  return result;
}

Snapshot Registry::snapshot() const {
  Snapshot result;
  {
    std::scoped_lock lock(impl_->control_mutex_);
    result.sequence = impl_->domain_sequence_;
    result.protection_observed = impl_->protection_observed_;
    result.capacity_observed = impl_->capacity_observed_;
    result.repair_observed = impl_->repair_observed_;
    result.throttle_observed = impl_->throttle_observed_;
    result.protection = impl_->protection_;
    result.capacity = impl_->capacity_;
    result.repair = impl_->repair_;
    result.throttle = impl_->throttle_;
  }

  result.workloads.resize(kWorkloadCount);
  for (std::size_t i = 0; i != kWorkloadCount; ++i) {
    result.workloads[i].workload = kWorkloads[i];
  }

  HistogramScratch scratch;
  scratch.slice_entries.reserve(64);
  const std::uint64_t now_epoch = impl_->epoch_for(impl_->now_ns());
  const ThreadShard* head = impl_->head_.load(std::memory_order_acquire);
  for (std::size_t idx = 0; idx != kWorkloadCount; ++idx) {
    scratch.reset();
    std::uint64_t ops = 0;
    std::uint64_t log_b = 0;
    std::uint64_t phy_b = 0;
    for (const ThreadShard* shard = head; shard != nullptr;
         shard = shard->next.load(std::memory_order_acquire)) {
      if (idx == 0) {
        result.sequence = sat_add(
            result.sequence,
            shard->local_sequence.load(std::memory_order_acquire));
      }
      const auto& ws = shard->workloads[idx];
      ops = sat_add(ops, ws.operation_count.load(std::memory_order_relaxed));
      log_b = sat_add(log_b, ws.logical_bytes.load(std::memory_order_relaxed));
      phy_b = sat_add(phy_b, ws.physical_bytes.load(std::memory_order_relaxed));
      if (impl_->window_enabled_) {
        for (std::size_t s = 0; s != kSliceCount; ++s) {
          scratch.accumulate_slice(ws.slices[s], now_epoch);
        }
      }
    }
    result.workloads[idx].operation_count = ops;
    result.workloads[idx].logical_bytes = log_b;
    result.workloads[idx].physical_bytes = phy_b;
    result.workloads[idx].latency = scratch.quantiles();
    result.logical_write_bytes = sat_add(result.logical_write_bytes, log_b);
    result.physical_write_bytes = sat_add(result.physical_write_bytes, phy_b);
  }
  return result;
}

bool capacity_observation(const platform::cluster::CapacitySnapshot& source,
                          CapacityObservation& output,
                          std::uint64_t stranded_capacity_bytes) noexcept {
  const auto summary = platform::cluster::summarize_capacity(source);
  if (!summary) {
    return false;
  }
  const auto& s = summary.value();
  output = {s.discovered_total_bytes,
            s.discovered_used_bytes,
            s.eligible_free_bytes,
            s.writable_headroom_bytes,
            s.total_repair_reserved_bytes,
            stranded_capacity_bytes};
  return true;
}

bool repair_observation(
    const platform::ports::ProtectionObservation& protection_in,
    std::uint64_t bytes_at_risk, std::uint64_t repair_bytes,
    std::uint64_t bytes_remaining, std::uint64_t throughput_bytes_per_second,
    ProtectionObservation& protection_output,
    RepairObservation& repair_output) noexcept {
  if (repair_bytes < bytes_remaining) {
    return false;
  }
  protection_output.decodable = protection_in.decodable;
  protection_output.writable = protection_in.writable;
  protection_output.self_heals_in_place = protection_in.self_heals_in_place;
  protection_output.every_record_satisfies_policy =
      protection_in.every_record_satisfies_policy;
  protection_output.self_healing_reason = protection_in.self_healing_reason;

  repair_output.bytes_at_risk = bytes_at_risk;
  repair_output.bytes_remaining = bytes_remaining;
  repair_output.throughput_bytes_per_second = throughput_bytes_per_second;
  if (bytes_remaining == 0) {
    repair_output.eta_seconds = 0;
  } else if (throughput_bytes_per_second == 0) {
    repair_output.eta_seconds.reset();
  } else {
    repair_output.eta_seconds =
        bytes_remaining / throughput_bytes_per_second +
        (bytes_remaining % throughput_bytes_per_second != 0 ? 1 : 0);
  }
  return true;
}

LatencyQuantiles foreground_latency(const Snapshot& snapshot) noexcept {
  LatencyQuantiles result;
  for (const auto& workload : snapshot.workloads) {
    result.sample_count =
        sat_add(result.sample_count, workload.latency.sample_count);
    result.p50_nanoseconds =
        std::max(result.p50_nanoseconds, workload.latency.p50_nanoseconds);
    result.p95_nanoseconds =
        std::max(result.p95_nanoseconds, workload.latency.p95_nanoseconds);
    result.p99_nanoseconds =
        std::max(result.p99_nanoseconds, workload.latency.p99_nanoseconds);
  }
  return result;
}

LatencyQuantiles workload_latency(const Snapshot& snapshot,
                                  Workload workload) noexcept {
  for (const auto& entry : snapshot.workloads) {
    if (entry.workload == workload) {
      return entry.latency;
    }
  }
  return {};
}

std::string render_prometheus(const Snapshot& snapshot) {
  std::ostringstream output;
  output.imbue(std::locale::classic());

  family(output, "harnessfs_observability_sequence",
         "Monotonic sequence of the in-process observability snapshot.",
         "gauge");
  integer_metric(output, "harnessfs_observability_sequence",
                 snapshot.sequence);
  family(output, "harnessfs_observation_available",
         "Whether each fixed observability domain has an authoritative observation.",
         "gauge");
  output << "harnessfs_observation_available{domain=\"protection\"} "
         << (snapshot.protection_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"capacity\"} "
         << (snapshot.capacity_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"repair\"} "
         << (snapshot.repair_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"throttle\"} "
         << (snapshot.throttle_observed ? 1 : 0) << '\n';

  family(output, "harnessfs_cluster_decodable",
         "Whether committed records are currently decodable.", "gauge");
  integer_metric(output, "harnessfs_cluster_decodable",
                 snapshot.protection_observed &&
                         snapshot.protection.decodable
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_writable",
         "Whether user-data publication is currently writable.", "gauge");
  integer_metric(output, "harnessfs_cluster_writable",
                 snapshot.protection_observed && snapshot.protection.writable
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_self_heals_in_place",
         "Whether certified survivor capacity can repair every missing shard.",
         "gauge");
  integer_metric(output, "harnessfs_cluster_self_heals_in_place",
                 snapshot.protection_observed &&
                         snapshot.protection.self_heals_in_place
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_policy_satisfied",
         "Whether every committed record currently satisfies policy.",
         "gauge");
  integer_metric(output, "harnessfs_cluster_policy_satisfied",
                 snapshot.protection_observed &&
                         snapshot.protection.every_record_satisfies_policy
                     ? 1
                     : 0);

  family(output, "harnessfs_capacity_bytes",
         "Capacity by fixed admission-relevant kind.", "gauge");
  output << "harnessfs_capacity_bytes{kind=\"raw_total\"} "
         << snapshot.capacity.raw_total_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"raw_used\"} "
         << snapshot.capacity.raw_used_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"eligible_free\"} "
         << snapshot.capacity.eligible_free_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"writable_headroom\"} "
         << snapshot.capacity.writable_headroom_bytes << '\n';
  family(output, "harnessfs_repair_reserve_bytes",
         "Topology-derived bytes reserved for repair.", "gauge");
  integer_metric(output, "harnessfs_repair_reserve_bytes",
                 snapshot.capacity.repair_reserve_bytes);
  family(output, "harnessfs_stranded_capacity_bytes",
         "Free bytes stranded by placement constraints.", "gauge");
  integer_metric(output, "harnessfs_stranded_capacity_bytes",
                 snapshot.capacity.stranded_capacity_bytes);

  family(output, "harnessfs_repair_bytes_at_risk",
         "Estimated committed bytes exposed by the active failure.", "gauge");
  integer_metric(output, "harnessfs_repair_bytes_at_risk",
                 snapshot.repair.bytes_at_risk);
  family(output, "harnessfs_repair_bytes_remaining",
         "Bytes remaining in the active repair.", "gauge");
  integer_metric(output, "harnessfs_repair_bytes_remaining",
                 snapshot.repair.bytes_remaining);
  family(output, "harnessfs_repair_eta_seconds",
         "Estimated seconds until active repair completes; zero when unknown.",
         "gauge");
  integer_metric(output, "harnessfs_repair_eta_seconds",
                 snapshot.repair.eta_seconds.value_or(0));
  family(output, "harnessfs_repair_eta_known",
         "Whether the repair ETA gauge is currently known.", "gauge");
  integer_metric(output, "harnessfs_repair_eta_known",
                 snapshot.repair_observed && snapshot.repair.eta_seconds ? 1
                                                                         : 0);

  family(output, "harnessfs_write_bytes_total",
         "Cumulative logical and physical bytes used for write amplification.",
         "counter");
  output << "harnessfs_write_bytes_total{kind=\"logical\"} "
         << snapshot.logical_write_bytes << '\n'
         << "harnessfs_write_bytes_total{kind=\"physical\"} "
         << snapshot.physical_write_bytes << '\n';
  family(output, "harnessfs_write_amplification_ratio",
         "Physical bytes divided by logical write bytes; zero before input.",
         "gauge");
  output << "harnessfs_write_amplification_ratio " << std::fixed
         << std::setprecision(6)
         << (snapshot.logical_write_bytes == 0
                 ? 0.0L
                 : static_cast<long double>(snapshot.physical_write_bytes) /
                       static_cast<long double>(snapshot.logical_write_bytes))
         << '\n';

  family(output, "harnessfs_workload_operations_total",
         "Cumulative observed foreground operations by fixed workload.",
         "counter");
  for (const auto& workload : snapshot.workloads) {
    output << "harnessfs_workload_operations_total{workload=\""
           << to_string(workload.workload) << "\"} "
           << workload.operation_count << '\n';
  }
  family(output, "harnessfs_workload_latency_seconds",
         "Nearest-rank foreground latency over the bounded recent window.",
         "gauge");
  for (const auto& workload : snapshot.workloads) {
    const auto name = to_string(workload.workload);
    output << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.50\"} "
           << prometheus_seconds(workload.latency.p50_nanoseconds) << '\n'
           << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.95\"} "
           << prometheus_seconds(workload.latency.p95_nanoseconds) << '\n'
           << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.99\"} "
           << prometheus_seconds(workload.latency.p99_nanoseconds) << '\n';
  }

  family(output, "harnessfs_repair_throttle_share_ratio",
         "Current repair scheduler resource share from zero through one.",
         "gauge");
  output << "harnessfs_repair_throttle_share_ratio " << std::fixed
         << std::setprecision(6)
         << static_cast<long double>(
                snapshot.throttle.repair_share_parts_per_million) /
                1'000'000.0L
         << '\n';
  family(output, "harnessfs_foreground_p99_seconds",
         "Observed foreground p99, pre-admission guard, and frozen admission threshold.",
         "gauge");
  output << "harnessfs_foreground_p99_seconds{kind=\"observed\"} "
         << prometheus_seconds(snapshot.throttle.foreground_p99_nanoseconds)
         << '\n'
         << "harnessfs_foreground_p99_seconds{kind=\"backoff_guard\"} "
         << prometheus_seconds(snapshot.throttle.backoff_guard_nanoseconds)
         << '\n'
         << "harnessfs_foreground_p99_seconds{kind=\"admission_threshold\"} "
         << prometheus_seconds(snapshot.throttle.admission_threshold_nanoseconds)
         << '\n';
  family(output, "harnessfs_repair_backoff_events_total",
         "Repair backoff events by whether they preceded admission.",
         "counter");
  output << "harnessfs_repair_backoff_events_total{kind=\"all\"} "
         << snapshot.throttle.backoff_events_total << '\n'
         << "harnessfs_repair_backoff_events_total{kind=\"pre_admission\"} "
         << snapshot.throttle.pre_admission_backoff_events_total << '\n';
  family(output, "harnessfs_repair_admission_stops_total",
         "Repair stops after foreground p99 reached the admission threshold.",
         "counter");
  integer_metric(output, "harnessfs_repair_admission_stops_total",
                 snapshot.throttle.admission_stops_total);
  family(output, "harnessfs_repair_throttle_state",
         "Current repair throttle state as a fixed-cardinality label.",
         "gauge");
  output << "harnessfs_repair_throttle_state{state=\""
         << to_string(snapshot.throttle.state) << "\"} "
         << (snapshot.throttle_observed ? 1 : 0) << '\n';
  return output.str();
}

namespace {
namespace ports = platform::ports;

Workload to_workload(ports::WorkloadKind kind) noexcept {
  return static_cast<Workload>(static_cast<std::uint8_t>(kind));
}

ports::LatencyQuantiles to_port_q(const LatencyQuantiles& q) noexcept {
  return {q.sample_count, q.p50_nanoseconds, q.p95_nanoseconds, q.p99_nanoseconds};
}

std::size_t headroom_slots(const MetricsSchedulerBudget::Config& cfg,
                           ports::BackgroundTier tier) noexcept {
  const std::size_t idx = static_cast<std::size_t>(tier);
  if (idx <= 2 || cfg.total_slots <= 1) return 0;
  const std::size_t max_desired = cfg.total_slots - 1;
  const std::size_t offset = idx - 3;
  if (cfg.urgent_repair_reserve_slots >= max_desired ||
      offset >= max_desired - cfg.urgent_repair_reserve_slots) {
    return max_desired;
  }
  return cfg.urgent_repair_reserve_slots + offset;
}

std::uint64_t scale_ppm(std::uint64_t value, std::uint32_t ppm) noexcept {
  return (value / ports::kPartsPerMillion) * ppm +
         ((value % ports::kPartsPerMillion) * ppm) / ports::kPartsPerMillion;
}

template <class T>
ports::Result<T> quota_unwired() {
  return ports::Result<T>::failure(ports::PortErrc::unavailable,
                                   "quota reserve port not injected");
}
ports::Status quota_unwired_status() {
  return ports::Status::failure(ports::PortErrc::unavailable,
                                "quota reserve port not injected");
}

}  // namespace

PortMetricsSink::PortMetricsSink(Registry& registry) noexcept : registry_(registry) {}

bool PortMetricsSink::observe_workload(ports::WorkloadKind kind, std::uint64_t latency_ns,
                                       std::uint64_t logical_bytes, std::uint64_t physical_bytes) {
  return registry_.observe_workload(to_workload(kind), latency_ns, logical_bytes, physical_bytes);
}

ports::LatencyQuantiles PortMetricsSink::workload_latency(ports::WorkloadKind kind) const noexcept {
  return to_port_q(registry_.workload_latency(to_workload(kind)));
}

ports::LatencyQuantiles PortMetricsSink::foreground_latency() const noexcept {
  return to_port_q(registry_.foreground_latency());
}

bool PortMetricsSink::replace_protection(const ports::ProtectionObservation& obs) {
  return registry_.replace_protection({obs.decodable, obs.writable, obs.self_heals_in_place,
                                       obs.every_record_satisfies_policy, obs.self_healing_reason});
}

bool PortMetricsSink::replace_capacity(const ports::CapacityObservation& obs) {
  return registry_.replace_capacity({obs.raw_total_bytes, obs.raw_used_bytes, obs.eligible_free_bytes,
                                     obs.writable_headroom_bytes, obs.repair_reserve_bytes,
                                     obs.stranded_capacity_bytes});
}

bool PortMetricsSink::replace_repair(const ports::RepairObservation& obs) {
  return registry_.replace_repair({obs.bytes_at_risk, obs.bytes_remaining,
                                   obs.throughput_bytes_per_second, obs.eta_seconds});
}

bool PortMetricsSink::replace_throttle(const ports::RepairThrottleDecision& dec) {
  return registry_.replace_throttle(
      {static_cast<RepairThrottleState>(static_cast<std::uint8_t>(dec.state)),
       dec.repair_share_parts_per_million, dec.foreground_p99_nanoseconds,
       dec.backoff_guard_nanoseconds, dec.admission_threshold_nanoseconds,
       dec.backoff_events_total, dec.pre_admission_backoff_events_total,
       dec.admission_stops_total});
}

std::string PortMetricsSink::render_prometheus() const {
  return harnessfs::metrics::render_prometheus(registry_.snapshot());
}

std::string PortMetricsSink::render_status() const {
  return format_status_report(registry_.snapshot());
}

MetricsSchedulerBudget::MetricsSchedulerBudget() noexcept : MetricsSchedulerBudget(Config{}) {}
MetricsSchedulerBudget::MetricsSchedulerBudget(Config config) noexcept : config_(config) {}

ports::Result<ports::BudgetGrant> MetricsSchedulerBudget::try_acquire_budget(
    const ports::BudgetGrantRequest& request) {
  const std::size_t idx = static_cast<std::size_t>(request.tier);
  if (idx >= 7 || request.ops == 0) {
    return ports::Result<ports::BudgetGrant>::failure(
        ports::PortErrc::invalid_argument, "invalid background tier or zero ops");
  }
  if (request.bytes > std::numeric_limits<std::size_t>::max()) {
    return ports::Result<ports::BudgetGrant>::failure(
        ports::PortErrc::overloaded, "requested bytes exceed address space");
  }
  const std::size_t req_bytes = static_cast<std::size_t>(request.bytes);
  const std::size_t req_ops = static_cast<std::size_t>(request.ops);
  std::scoped_lock lock(mutex_);
  if ((idx >= 3 && request.foreground_p99_ns >= config_.foreground_p99_throttle_ns) ||
      (idx == 2 && request.foreground_p99_ns >= config_.foreground_p99_stop_ns) ||
      total_active_slots_ > config_.total_slots || req_ops > config_.total_slots - total_active_slots_ ||
      total_active_bytes_ > config_.total_bytes || req_bytes > config_.total_bytes - total_active_bytes_ ||
      (config_.total_slots - total_active_slots_ - req_ops) < headroom_slots(config_, request.tier)) {
    return ports::Result<ports::BudgetGrant>::failure(
        ports::PortErrc::overloaded, "scheduler budget denied", idx);
  }
  if (idx >= 3) {
    const std::size_t non_urgent_cap =
        config_.total_bytes - std::min(config_.urgent_repair_reserve_bytes, config_.total_bytes);
    if (total_active_bytes_ > non_urgent_cap || req_bytes > non_urgent_cap - total_active_bytes_) {
      return ports::Result<ports::BudgetGrant>::failure(
          ports::PortErrc::overloaded, "urgent repair byte reserve protected", idx);
    }
  }
  const std::uint64_t lease_id = next_lease_id_++;
  leases_.push_back({lease_id, {request.tier, req_bytes, request.ops}});
  total_active_slots_ += req_ops;
  total_active_bytes_ += req_bytes;
  active_slots_[idx] += req_ops;
  active_bytes_[idx] += req_bytes;
  return ports::Result<ports::BudgetGrant>::success({lease_id, request.tier, request.bytes, request.ops});
}

ports::Status MetricsSchedulerBudget::release_budget(std::uint64_t lease_id) {
  std::scoped_lock lock(mutex_);
  for (std::size_t i = 0; i != leases_.size(); ++i) {
    if (leases_[i].id == lease_id) {
      const auto lease = leases_[i].lease;
      const std::size_t idx = static_cast<std::size_t>(lease.tier);
      total_active_slots_ -= lease.ops;
      total_active_bytes_ -= lease.bytes;
      active_slots_[idx] -= lease.ops;
      active_bytes_[idx] -= lease.bytes;
      leases_[i] = leases_.back();
      leases_.pop_back();
      return ports::Status::success();
    }
  }
  return ports::Status::failure(ports::PortErrc::not_found, "unknown scheduler lease_id", lease_id);
}

ports::Result<ports::RepairThrottleDecision> MetricsSchedulerBudget::evaluate_throttle(
    const ports::RepairThrottleConfig& config, const ports::LatencyQuantiles& foreground,
    const ports::RepairResourceView& resources) {
  if (const auto status = ports::validate_repair_throttle_config(config); !status.ok()) {
    return ports::Result<ports::RepairThrottleDecision>::failure(status.error());
  }
  if (foreground.p50_nanoseconds > foreground.p95_nanoseconds ||
      foreground.p95_nanoseconds > foreground.p99_nanoseconds) {
    return ports::Result<ports::RepairThrottleDecision>::failure(
        ports::PortErrc::invalid_argument, "bad quantiles");
  }
  const std::uint64_t backoff_ns =
      scale_ppm(config.foreground_p99_admission_threshold_nanoseconds, config.backoff_guard_parts_per_million);
  const std::uint64_t recovery_ns =
      scale_ppm(config.foreground_p99_admission_threshold_nanoseconds, config.recovery_parts_per_million);

  std::scoped_lock lock(mutex_);
  ports::RepairThrottleDecision d{};
  d.sequence = ++eval_sequence_;
  d.previous_share_parts_per_million = current_share_ppm_;
  d.foreground_p99_nanoseconds = foreground.p99_nanoseconds;
  d.backoff_guard_nanoseconds = backoff_ns;
  d.recovery_watermark_nanoseconds = recovery_ns;
  d.admission_threshold_nanoseconds = config.foreground_p99_admission_threshold_nanoseconds;

  if (resources.max_concurrent_jobs == 0) {
    d.state = ports::RepairThrottleState::admission_stop;
    ++admission_stops_total_;
    current_share_ppm_ = 0;
    safe_windows_ = 0;
  } else if (foreground.sample_count == 0) {
    d.state = ports::RepairThrottleState::steady;
    d.repair_share_parts_per_million = ports::kPartsPerMillion;
    d.repair_allowed = true;
    current_share_ppm_ = 0;
    safe_windows_ = 0;
  } else if (foreground.sample_count < config.minimum_latency_samples) {
    d.state = ports::RepairThrottleState::no_signal;
    safe_windows_ = 0;
  } else if (foreground.p99_nanoseconds >= config.foreground_p99_admission_threshold_nanoseconds) {
    d.state = ports::RepairThrottleState::admission_stop;
    ++admission_stops_total_;
    current_share_ppm_ = 0;
    safe_windows_ = 0;
  } else {
    const std::uint32_t base = std::clamp(
        current_share_ppm_ == 0 ? config.initial_repair_share_parts_per_million : current_share_ppm_,
        config.minimum_repair_share_parts_per_million, config.maximum_repair_share_parts_per_million);
    if (foreground.p99_nanoseconds >= backoff_ns) {
      const std::uint64_t dec = (static_cast<std::uint64_t>(base) * config.multiplicative_decrease_parts_per_million) /
                                ports::kPartsPerMillion;
      current_share_ppm_ = static_cast<std::uint32_t>(std::max<std::uint64_t>(dec, config.minimum_repair_share_parts_per_million));
      d.state = ports::RepairThrottleState::backing_off;
      d.repair_share_parts_per_million = current_share_ppm_;
      d.pre_admission_backoff = true;
      d.repair_allowed = true;
      ++backoff_events_total_;
      ++pre_admission_backoff_events_total_;
      safe_windows_ = 0;
    } else if (foreground.p99_nanoseconds <= recovery_ns) {
      if (++safe_windows_ >= config.safe_windows_before_increase) {
        const std::uint64_t grown = static_cast<std::uint64_t>(base) + config.additive_increase_parts_per_million;
        current_share_ppm_ = static_cast<std::uint32_t>(std::min<std::uint64_t>(grown, config.maximum_repair_share_parts_per_million));
        d.state = base < config.maximum_repair_share_parts_per_million
                      ? ports::RepairThrottleState::recovering : ports::RepairThrottleState::steady;
      } else {
        current_share_ppm_ = base;
        d.state = ports::RepairThrottleState::holding;
      }
      d.repair_share_parts_per_million = current_share_ppm_;
      d.repair_allowed = true;
    } else {
      current_share_ppm_ = base;
      d.state = ports::RepairThrottleState::holding;
      d.repair_share_parts_per_million = base;
      d.repair_allowed = true;
      safe_windows_ = 0;
    }
  }
  d.backoff_events_total = backoff_events_total_;
  d.pre_admission_backoff_events_total = pre_admission_backoff_events_total_;
  d.admission_stops_total = admission_stops_total_;
  return ports::Result<ports::RepairThrottleDecision>::success(d);
}

MetricsMemoryBudget::MetricsMemoryBudget(std::size_t limit_bytes) noexcept : limit_bytes_(limit_bytes) {}
std::size_t MetricsMemoryBudget::limit_bytes() const noexcept { return limit_bytes_; }
std::size_t MetricsMemoryBudget::reserved_bytes() const noexcept { return reserved_bytes_.load(std::memory_order_acquire); }
std::size_t MetricsMemoryBudget::peak_bytes() const noexcept { return peak_bytes_.load(std::memory_order_acquire); }

ports::Status MetricsMemoryBudget::try_reserve_bytes(std::size_t bytes) noexcept {
  std::size_t cur = reserved_bytes_.load(std::memory_order_relaxed);
  while (true) {
    if (bytes > limit_bytes_ || cur > limit_bytes_ - bytes) {
      return ports::Status::failure(ports::PortErrc::overloaded, "metrics memory budget exceeded", bytes);
    }
    const std::size_t next = cur + bytes;
    if (reserved_bytes_.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_relaxed)) {
      std::size_t peak = peak_bytes_.load(std::memory_order_relaxed);
      while (next > peak && !peak_bytes_.compare_exchange_weak(peak, next, std::memory_order_release, std::memory_order_relaxed)) {}
      return ports::Status::success();
    }
  }
}

void MetricsMemoryBudget::release_bytes(std::size_t bytes) noexcept {
  std::size_t cur = reserved_bytes_.load(std::memory_order_relaxed);
  while (!reserved_bytes_.compare_exchange_weak(cur, cur >= bytes ? cur - bytes : 0, std::memory_order_acq_rel, std::memory_order_relaxed)) {}
}

ports::Status MetricsQuotaReserveStub::check_reserve(const ports::QuotaDeviceCharge&) const { return quota_unwired_status(); }
ports::Result<std::uint64_t> MetricsQuotaReserveStub::hold_reserve(const ports::QuotaDeviceCharge&) { return quota_unwired<std::uint64_t>(); }
ports::Status MetricsQuotaReserveStub::commit_hold(std::uint64_t) { return quota_unwired_status(); }
ports::Status MetricsQuotaReserveStub::release_hold(std::uint64_t) { return quota_unwired_status(); }
ports::Status MetricsQuotaReserveStub::reclaim_committed(const ports::QuotaDeviceCharge&) { return quota_unwired_status(); }
ports::Result<ports::QuotaStatus> MetricsQuotaReserveStub::device_status(const ports::Uuid&) const { return quota_unwired<ports::QuotaStatus>(); }

MetricsAndBudgetAdapter::MetricsAndBudgetAdapter(
    RegistryOptions registry_options, std::size_t memory_limit_bytes,
    MetricsSchedulerBudget::Config scheduler_config,
    ports::QuotaReservePort* quota_override, ports::MemoryBudgetPort* memory_override,
    ports::SchedulerBudgetPort* scheduler_override)
    : registry_(registry_options), sink_(registry_), default_memory_(memory_limit_bytes),
      default_scheduler_(scheduler_config),
      quota_(quota_override ? quota_override : &default_quota_),
      memory_(memory_override ? memory_override : &default_memory_),
      scheduler_(scheduler_override ? scheduler_override : &default_scheduler_) {}

ports::MetricsSink& MetricsAndBudgetAdapter::metrics() noexcept { return sink_; }
const ports::MetricsSink& MetricsAndBudgetAdapter::metrics() const noexcept { return sink_; }
ports::QuotaReservePort& MetricsAndBudgetAdapter::quota() noexcept { return *quota_; }
const ports::QuotaReservePort& MetricsAndBudgetAdapter::quota() const noexcept { return *quota_; }
ports::MemoryBudgetPort& MetricsAndBudgetAdapter::memory_budget() noexcept { return *memory_; }
const ports::MemoryBudgetPort& MetricsAndBudgetAdapter::memory_budget() const noexcept { return *memory_; }
ports::SchedulerBudgetPort& MetricsAndBudgetAdapter::scheduler_budget() noexcept { return *scheduler_; }
const ports::SchedulerBudgetPort& MetricsAndBudgetAdapter::scheduler_budget() const noexcept { return *scheduler_; }

}  // namespace harnessfs::metrics
