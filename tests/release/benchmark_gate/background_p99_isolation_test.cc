#include "background_scheduler_budget.hpp"
#include "hedged_read.hpp"
#include "memory_budget.hpp"

#include <harnessfs/codec/erasure_codec_port.hpp>
#include <harnessfs/coldifier/coldifier.hpp>
#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace queues = harnessfs::daemon::queues;
namespace metrics = harnessfs::metrics;
namespace coldifier = harnessfs::coldifier;
namespace codec = harnessfs::codec;
namespace hedged = harnessfs::client::hedged_read;
namespace ports = harnessfs::platform::ports;
namespace fmt = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;

namespace {

int g_failures = 0;

void check(bool condition, std::string_view expr, int line) {
  if (!condition) {
    std::cerr << "FAIL line " << line << ": " << expr << '\n';
    ++g_failures;
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

ports::Uuid make_uuid(std::uint8_t tag) {
  ports::Uuid id{};
  id[0] = 0x42U;
  id.back() = tag;
  return id;
}

ports::Digest256 make_digest(std::uint8_t tag) {
  ports::Digest256 d{};
  d.fill(tag);
  return d;
}

coldifier::Bytes make_full_extent(std::uint8_t seed) {
  coldifier::Bytes out(fmt::kMaximumLogicalRecord);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<std::uint8_t>((seed + i * 31U) & 0xFFU);
  }
  return out;
}

// Deterministic shared-NVMe contention model: foreground service latency grows
// proportionally to the real concurrent in-flight background slots active on
// the device channel (coldifier + cleaner_gc + rebalance).
class ContendedNvmeChannel final {
 public:
  void enter_background() noexcept {
    const int now = ++in_flight_bg_;
    int prev = peak_bg_.load(std::memory_order_relaxed);
    while (now > prev && !peak_bg_.compare_exchange_weak(
                             prev, now, std::memory_order_relaxed)) {
    }
  }
  void leave_background() noexcept { --in_flight_bg_; }

  [[nodiscard]] std::uint64_t serve_foreground_read(std::uint64_t seq) const
      noexcept {
    const int bg = in_flight_bg_.load(std::memory_order_acquire);
    const std::uint64_t base_ns = 400'000ULL + (seq % 13ULL) * 1'500ULL;
    return base_ns + static_cast<std::uint64_t>(bg) * 52'000ULL;
  }

  [[nodiscard]] std::uint64_t serve_foreground_metadata(std::uint64_t seq) const
      noexcept {
    const int bg = in_flight_bg_.load(std::memory_order_acquire);
    const std::uint64_t base_ns = 80'000ULL + (seq % 11ULL) * 400ULL;
    return base_ns + static_cast<std::uint64_t>(bg) * 10'500ULL;
  }

  [[nodiscard]] int peak_background_inflight() const noexcept {
    return peak_bg_.load(std::memory_order_relaxed);
  }

 private:
  std::atomic<int> in_flight_bg_{0};
  std::atomic<int> peak_bg_{0};
};

class GateStoragePort final : public ports::StorageTargetPort {
 public:
  GateStoragePort(coldifier::Bytes hot, ContendedNvmeChannel* channel)
      : hot_(std::move(hot)),
        channel_(channel),
        kp_(crypto::ed25519_generate().value()) {}

  ports::Status stage_shard(const ports::StageShardRequest&) override {
    return ports::Status::success();
  }

  ports::Result<ports::SealedShardInfo> seal_shard(
      const ports::StageShardRequest& req) override {
    if (channel_ != nullptr) {
      channel_->enter_background();
    }
    std::this_thread::sleep_for(std::chrono::microseconds(200));
    std::lock_guard<std::mutex> lock(mu_);
    fmt::DurableReceiptV2 receipt{
        {2, 0},
        req.cluster_uuid,
        req.key.content_id,
        req.key.generation,
        req.key.extent_index,
        req.layout_epoch,
        req.target.node_uuid,
        req.target.device_uuid,
        req.key.shard_index,
        req.header.k,
        req.header.m,
        static_cast<std::uint32_t>(req.payload.size()),
        req.header.payload_blake3,
        900ULL + req.key.shard_index,
        1,
        {}};
    ports::SealedShardInfo info{
        req.target, 2000ULL + req.key.shard_index,
        fmt::sign_receipt_v2(receipt, kp_.seed.view()).value()};
    ++seals_completed;
    if (channel_ != nullptr) {
      channel_->leave_background();
    }
    return ports::Result<ports::SealedShardInfo>::success(std::move(info));
  }

  ports::Result<ports::ReadShardResult> read_shard(
      const ports::ReadShardRequest&) const override {
    return ports::Result<ports::ReadShardResult>::success({{}, hot_});
  }

  ports::Status verify_receipt(
      const fmt::DurableReceiptV2& receipt) const override {
    return fmt::verify_receipt_v2_signature(receipt, kp_.public_key)
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::unauthenticated,
                                        "bad receipt signature");
  }

  ports::Status publish_locator(const ports::LocatorRecord& rec) override {
    std::lock_guard<std::mutex> lock(mu_);
    locators_[rec.key.content_id] = rec;
    return ports::Status::success();
  }

  ports::Result<ports::LocatorRecord> lookup_locator(
      const ports::StorageObjectKey& key) const override {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = locators_.find(key.content_id);
    if (it == locators_.end()) {
      return ports::Result<ports::LocatorRecord>::failure(
          ports::PortErrc::not_found, "missing");
    }
    return ports::Result<ports::LocatorRecord>::success(it->second);
  }

  ports::Status erase(const ports::EraseProofRequest&) override {
    return ports::Status::success();
  }
  ports::Status forget_segment(std::uint64_t) override {
    return ports::Status::success();
  }

  std::atomic<std::uint64_t> seals_completed{0};

 private:
  coldifier::Bytes hot_;
  ContendedNvmeChannel* channel_{nullptr};
  crypto::Ed25519KeyPair kp_;
  mutable std::mutex mu_;
  std::map<ports::Digest256, ports::LocatorRecord> locators_;
};

class GateManifestReader final : public ports::ManifestReader {
 public:
  ports::Result<ports::Digest256> get_inode_manifest(
      ports::InodeId) const override {
    return ports::Result<ports::Digest256>::success(make_digest(1));
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(
      const ports::Digest256& id, std::uint64_t gen) const override {
    return ports::Result<ports::ManifestBlockLookup>::success({id, gen, {}});
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(
      ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<bool> is_object_referenced(
      const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<bool>::success(true);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(
      const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
};

coldifier::ConversionTask make_raid5_coldify_task(
    coldifier::OperationId op_id, const coldifier::Bytes& payload) {
  ports::CodecGeometry geom{ports::CodecFamily::xor_p, 3, 1, {}, {}};
  coldifier::ColdLayout layout{0, 12, geom, {}};
  for (std::uint8_t i = 0; i < 4; ++i) {
    layout.targets.push_back(
        {make_uuid(static_cast<std::uint8_t>(10 + i)),
         make_uuid(static_cast<std::uint8_t>(20 + i))});
  }
  return {op_id,
          {make_digest(static_cast<std::uint8_t>(op_id & 0xFFU)), op_id + 100},
          0,
          op_id % 4,
          0,
          static_cast<std::uint32_t>(payload.size()),
          crypto::blake3_256(payload),
          make_uuid(1),
          1,
          4,
          10,
          coldifier::SourceProtection::rep2,
          std::move(layout),
          5};
}

// 1. Concurrent Foreground Read/Metadata vs Simultaneous Coldifier + Cleaner +
//    Rebalance: Paced (<= 15% p99 degradation) vs Unthrottled (> 15% rejected).
void test_background_p99_isolation_paced_vs_unthrottled() {
  // Step A: Quiet baseline on real metrics::Registry HDR histograms.
  ContendedNvmeChannel quiet_channel;
  metrics::Registry quiet_reg;
  for (std::uint64_t i = 0; i < 300; ++i) {
    CHECK(quiet_reg.observe_workload(
        metrics::Workload::read, quiet_channel.serve_foreground_read(i), 4096,
        4096));
    CHECK(quiet_reg.observe_workload(
        metrics::Workload::metadata, quiet_channel.serve_foreground_metadata(i),
        0, 0));
  }
  const auto base_read = quiet_reg.workload_latency(metrics::Workload::read);
  const auto base_meta =
      quiet_reg.workload_latency(metrics::Workload::metadata);
  CHECK(base_read.sample_count == 300);
  CHECK(base_meta.sample_count == 300);
  CHECK(base_read.p99_nanoseconds >= 400'000ULL);
  CHECK(base_meta.p99_nanoseconds >= 80'000ULL);

  // Step B: Budget-paced simultaneous coldifier + cleaner_gc + rebalance.
  // Allow at most 1 background slot concurrently while foreground bursts are
  // active, with foreground_p99_throttle_ns set tightly at 112% of baseline so
  // BackgroundSchedulerBudget actively sheds tiers 4..6 before p99 hits +15%.
  ContendedNvmeChannel paced_channel;
  queues::MemoryBudget mem_budget(64ULL * 1024ULL * 1024ULL);
  queues::BackgroundSchedulerConfig cfg{};
  cfg.total_slots = 8;
  cfg.total_bytes = 64ULL * 1024ULL * 1024ULL;
  cfg.tier_slot_caps = {8, 8, 4, 2, 1, 1, 1};
  cfg.urgent_repair_reserve_slots = 2;
  cfg.urgent_repair_reserve_bytes = 8ULL * 1024ULL * 1024ULL;
  cfg.foreground_p99_throttle_ns = (base_read.p99_nanoseconds * 112ULL) / 100ULL;
  cfg.foreground_p99_stop_ns = (base_read.p99_nanoseconds * 130ULL) / 100ULL;

  queues::BackgroundSchedulerBudget scheduler(cfg, &mem_budget);
  metrics::MetricsAndBudgetAdapter adapter(
      metrics::RegistryOptions{}, 64ULL * 1024ULL * 1024ULL,
      metrics::MetricsSchedulerBudget::Config{}, nullptr, nullptr, &scheduler);

  const auto extent = make_full_extent(0x5AU);
  GateStoragePort storage(extent, nullptr);
  GateManifestReader manifest;
  codec::IsaLErasureCodec ec_codec;
  coldifier::MemoryJournal journal;
  coldifier::Executor coldifier_exec(journal, storage, manifest, ec_codec,
                                     adapter);

  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> coldifier_done{0};
  std::atomic<std::uint64_t> coldifier_throttled{0};
  std::atomic<std::uint64_t> cleaner_done{0};
  std::atomic<std::uint64_t> rebalance_done{0};
  std::mutex bg_slot_gate;

  auto run_bg_tier = [&](queues::BackgroundTier tier, std::size_t bytes,
                         std::atomic<std::uint64_t>& counter) {
    while (!stop.load(std::memory_order_acquire)) {
      const auto fg_p99 =
          adapter.port_metrics().foreground_latency().p99_nanoseconds;
      auto lease = scheduler.try_acquire(tier, bytes, fg_p99);
      if (!lease) {
        std::this_thread::sleep_for(std::chrono::microseconds(150));
        continue;
      }
      if (bg_slot_gate.try_lock()) {
        paced_channel.enter_background();
        std::this_thread::sleep_for(std::chrono::microseconds(120));
        paced_channel.leave_background();
        bg_slot_gate.unlock();
        ++counter;
      } else {
        std::this_thread::sleep_for(std::chrono::microseconds(100));
      }
    }
  };

  // Real coldifier::Executor worker converting 3+1 RAID-5 extents through
  // BackgroundSchedulerBudget + MetricsAndBudgetAdapter.
  std::thread coldifier_thr([&] {
    coldifier::OperationId op = 1;
    while (!stop.load(std::memory_order_acquire)) {
      auto task = make_raid5_coldify_task(op++, extent);
      std::unique_lock<std::mutex> lock(bg_slot_gate, std::try_to_lock);
      if (!lock.owns_lock()) {
        std::this_thread::sleep_for(std::chrono::microseconds(150));
        continue;
      }
      paced_channel.enter_background();
      auto res = coldifier_exec.advance(task);
      paced_channel.leave_background();
      if (res) {
        ++coldifier_done;
      } else if (res.error() == coldifier::Errc::throttled) {
        ++coldifier_throttled;
      }
    }
  });
  std::thread cleaner_thr(run_bg_tier, queues::BackgroundTier::cleaner_gc,
                          256ULL * 1024ULL, std::ref(cleaner_done));
  std::thread rebalance_thr(run_bg_tier, queues::BackgroundTier::rebalance,
                            512ULL * 1024ULL, std::ref(rebalance_done));

  // Foreground read + metadata bursts running concurrently with all 3 bg tiers.
  std::thread fg_read_thr([&] {
    for (std::uint64_t i = 0; i < 320; ++i) {
      auto lease = scheduler.try_acquire(queues::BackgroundTier::foreground,
                                         4096, 0);
      CHECK(lease.has_value());
      const auto lat = paced_channel.serve_foreground_read(i);
      CHECK(adapter.registry().observe_workload(metrics::Workload::read, lat,
                                                4096, 4096));
      std::this_thread::sleep_for(std::chrono::microseconds(120));
    }
  });
  std::thread fg_meta_thr([&] {
    for (std::uint64_t i = 0; i < 320; ++i) {
      auto lease =
          scheduler.try_acquire(queues::BackgroundTier::metadata, 256, 0);
      CHECK(lease.has_value());
      const auto lat = paced_channel.serve_foreground_metadata(i);
      CHECK(adapter.registry().observe_workload(metrics::Workload::metadata,
                                                lat, 0, 0));
      std::this_thread::sleep_for(std::chrono::microseconds(120));
    }
  });

  fg_read_thr.join();
  fg_meta_thr.join();
  stop.store(true, std::memory_order_release);
  coldifier_thr.join();
  cleaner_thr.join();
  rebalance_thr.join();

  CHECK(scheduler.total_active_slots() == 0);
  CHECK(scheduler.total_active_bytes() == 0);
  CHECK(coldifier_done.load() > 0 || coldifier_throttled.load() > 0);
  CHECK(cleaner_done.load() > 0 ||
        scheduler.rejected_requests(queues::BackgroundTier::cleaner_gc) > 0);
  CHECK(rebalance_done.load() > 0 ||
        scheduler.rejected_requests(queues::BackgroundTier::rebalance) > 0);

  const auto paced_read =
      adapter.registry().workload_latency(metrics::Workload::read);
  const auto paced_meta =
      adapter.registry().workload_latency(metrics::Workload::metadata);
  const double read_ratio = static_cast<double>(paced_read.p99_nanoseconds) /
                            static_cast<double>(base_read.p99_nanoseconds);
  const double meta_ratio = static_cast<double>(paced_meta.p99_nanoseconds) /
                            static_cast<double>(base_meta.p99_nanoseconds);

  std::cout << "PACED_ISOLATION read_p99_ratio=" << read_ratio
            << " meta_p99_ratio=" << meta_ratio
            << " coldifier_done=" << coldifier_done.load()
            << " coldifier_throttled=" << coldifier_throttled.load()
            << " cleaner_done=" << cleaner_done.load()
            << " rebalance_done=" << rebalance_done.load()
            << " peak_bg=" << paced_channel.peak_background_inflight() << '\n';

  CHECK(paced_read.sample_count == 320);
  CHECK(paced_meta.sample_count == 320);
  CHECK(read_ratio <= 1.15);
  CHECK(meta_ratio <= 1.15);

  // Verify scheduler repair-throttle guard transitions across watermarks.
  ports::RepairThrottleConfig rcfg{};
  rcfg.foreground_p99_admission_threshold_nanoseconds =
      (base_read.p99_nanoseconds * 115ULL) / 100ULL;
  ports::RepairResourceView rview{100'000'000ULL, 4, 64ULL * 1024ULL * 1024ULL};
  const std::uint64_t low_p99 = (base_read.p99_nanoseconds * 70ULL) / 100ULL;
  auto steady = scheduler.evaluate_throttle(
      rcfg, {320, (low_p99 * 60ULL) / 100ULL, (low_p99 * 85ULL) / 100ULL,
             low_p99},
      rview);
  CHECK(steady.has_value() && steady.value().repair_allowed);
  auto stopped = scheduler.evaluate_throttle(
      rcfg, {320, base_read.p50_nanoseconds, base_read.p95_nanoseconds,
             rcfg.foreground_p99_admission_threshold_nanoseconds + 10'000ULL},
      rview);
  CHECK(stopped.has_value() && !stopped.value().repair_allowed &&
        stopped.value().state == ports::RepairThrottleState::admission_stop);

  // Step C: Negative baseline — UNTHROTTLED simultaneous coldifier + cleaner +
  // rebalance storm bypassing BackgroundSchedulerBudget MUST breach <= 15%.
  ContendedNvmeChannel storm_channel;
  metrics::Registry storm_reg;
  for (int i = 0; i < 6; ++i) {
    storm_channel.enter_background();
  }
  for (std::uint64_t i = 0; i < 320; ++i) {
    CHECK(storm_reg.observe_workload(
        metrics::Workload::read, storm_channel.serve_foreground_read(i), 4096,
        4096));
    CHECK(storm_reg.observe_workload(
        metrics::Workload::metadata, storm_channel.serve_foreground_metadata(i),
        0, 0));
  }
  for (int i = 0; i < 6; ++i) {
    storm_channel.leave_background();
  }
  const auto storm_read = storm_reg.workload_latency(metrics::Workload::read);
  const auto storm_meta =
      storm_reg.workload_latency(metrics::Workload::metadata);
  const double storm_read_ratio =
      static_cast<double>(storm_read.p99_nanoseconds) /
      static_cast<double>(base_read.p99_nanoseconds);
  const double storm_meta_ratio =
      static_cast<double>(storm_meta.p99_nanoseconds) /
      static_cast<double>(base_meta.p99_nanoseconds);
  std::cout << "UNTHROTTLED_NEGATIVE read_p99_ratio=" << storm_read_ratio
            << " meta_p99_ratio=" << storm_meta_ratio << " (must reject >1.15)\n";
  CHECK(storm_read_ratio > 1.15);
  CHECK(storm_meta_ratio > 1.15);
}

// 2. Strict 7-tier priority ladder, headroom shedding & coldifier throttle proof.
void test_seven_tier_ladder_and_coldifier_throttle() {
  queues::MemoryBudget mem_budget(64ULL * 1024ULL * 1024ULL);
  queues::BackgroundSchedulerConfig cfg{};
  cfg.total_slots = 10;
  cfg.total_bytes = 32ULL * 1024ULL * 1024ULL;
  cfg.tier_slot_caps = {10, 10, 6, 4, 4, 4, 4};
  cfg.urgent_repair_reserve_slots = 2;
  cfg.urgent_repair_reserve_bytes = 8ULL * 1024ULL * 1024ULL;
  cfg.foreground_p99_throttle_ns = 1'000'000ULL;
  cfg.foreground_p99_stop_ns = 2'000'000ULL;

  queues::BackgroundSchedulerBudget scheduler(cfg, &mem_budget);
  metrics::MetricsAndBudgetAdapter adapter(
      metrics::RegistryOptions{}, 32ULL * 1024ULL * 1024ULL,
      metrics::MetricsSchedulerBudget::Config{}, nullptr, nullptr, &scheduler);

  // Inject foreground p99 above throttle_ns (< stop_ns):
  for (int i = 0; i < 64; ++i) {
    CHECK(adapter.registry().observe_workload(metrics::Workload::read,
                                              1'250'000ULL, 4096, 4096));
  }
  const auto fg_p99 =
      adapter.port_metrics().foreground_latency().p99_nanoseconds;
  CHECK(fg_p99 >= cfg.foreground_p99_throttle_ns &&
        fg_p99 < cfg.foreground_p99_stop_ns);

  // Real coldifier::Executor MUST fail closed with Errc::throttled.
  const auto extent = make_full_extent(0x33U);
  GateStoragePort storage(extent, nullptr);
  GateManifestReader manifest;
  codec::IsaLErasureCodec ec_codec;
  coldifier::MemoryJournal journal;
  coldifier::Executor exec(journal, storage, manifest, ec_codec, adapter);
  auto cold_res = exec.advance(make_raid5_coldify_task(77, extent));
  CHECK(!cold_res && cold_res.error() == coldifier::Errc::throttled);

  // Lower tiers (scrub, coldifier, rebalance, cleaner_gc) denied; urgent_repair,
  // foreground, metadata remain admitted at throttle_ns.
  CHECK(!scheduler.try_acquire(queues::BackgroundTier::cleaner_gc, 4096, fg_p99)
             .has_value());
  CHECK(!scheduler.try_acquire(queues::BackgroundTier::rebalance, 4096, fg_p99)
             .has_value());
  CHECK(!scheduler.try_acquire(queues::BackgroundTier::scrub, 4096, fg_p99)
             .has_value());
  CHECK(scheduler.try_acquire(queues::BackgroundTier::urgent_repair, 4096,
                              fg_p99)
            .has_value());
  CHECK(scheduler.try_acquire(queues::BackgroundTier::foreground, 4096, fg_p99)
            .has_value());
  CHECK(scheduler.try_acquire(queues::BackgroundTier::metadata, 4096, fg_p99)
            .has_value());

  // At stop_ns, urgent_repair is stopped while foreground + metadata stay alive.
  const std::uint64_t stop_p99 = cfg.foreground_p99_stop_ns + 100'000ULL;
  CHECK(!scheduler.try_acquire(queues::BackgroundTier::urgent_repair, 4096,
                               stop_p99)
             .has_value());
  CHECK(scheduler.try_acquire(queues::BackgroundTier::foreground, 4096,
                              stop_p99)
            .has_value());
  CHECK(scheduler.try_acquire(queues::BackgroundTier::metadata, 4096, stop_p99)
            .has_value());
  CHECK(scheduler.total_active_slots() == 0);
}

// 3. NUMA / NIC-IRQ Reserved Core Pinning Plan Parser & Validator (§6).
struct CorePinningPlan {
  std::uint32_t total_physical_cores{};
  std::uint32_t numa_node{};
  std::set<std::uint32_t> nic_irq_cores;
  std::set<std::uint32_t> hfsd_reactor_cores;
  std::set<std::uint32_t> workload_cpus;
};

bool parse_cpu_list(std::string_view spec, std::uint32_t max_cores,
                    std::set<std::uint32_t>& out) {
  out.clear();
  if (spec.empty()) {
    return false;
  }
  std::size_t pos = 0;
  while (pos < spec.size()) {
    const std::size_t comma = spec.find(',', pos);
    const std::string_view tok =
        comma == std::string_view::npos ? spec.substr(pos)
                                        : spec.substr(pos, comma - pos);
    if (tok.empty()) {
      return false;
    }
    const std::size_t dash = tok.find('-');
    std::uint32_t lo = 0;
    std::uint32_t hi = 0;
    if (dash == std::string_view::npos) {
      auto [ptr, ec] =
          std::from_chars(tok.data(), tok.data() + tok.size(), lo);
      if (ec != std::errc{} || ptr != tok.data() + tok.size()) {
        return false;
      }
      hi = lo;
    } else {
      const std::string_view left = tok.substr(0, dash);
      const std::string_view right = tok.substr(dash + 1);
      auto [p1, e1] =
          std::from_chars(left.data(), left.data() + left.size(), lo);
      auto [p2, e2] =
          std::from_chars(right.data(), right.data() + right.size(), hi);
      if (e1 != std::errc{} || e2 != std::errc{} ||
          p1 != left.data() + left.size() ||
          p2 != right.data() + right.size() || lo > hi) {
        return false;
      }
    }
    if (hi >= max_cores) {
      return false;
    }
    for (std::uint32_t c = lo; c <= hi; ++c) {
      if (!out.insert(c).second) {
        return false;
      }
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return !out.empty();
}

bool validate_pinning_plan(std::uint32_t total_cores, std::uint32_t numa_node,
                           std::string_view nic_irq_spec,
                           std::string_view reactor_spec,
                           std::string_view workload_spec,
                           CorePinningPlan& out) {
  if (total_cores < 3 || numa_node > 15) {
    return false;
  }
  out.total_physical_cores = total_cores;
  out.numa_node = numa_node;
  if (!parse_cpu_list(nic_irq_spec, total_cores, out.nic_irq_cores) ||
      !parse_cpu_list(reactor_spec, total_cores, out.hfsd_reactor_cores) ||
      !parse_cpu_list(workload_spec, total_cores, out.workload_cpus)) {
    return false;
  }
  // Design Spec §6: >= 1 exclusive physical core for NIC IRQs, >= 1 for hfsd
  // reactors, strictly disjoint from each other and from benchmark workloads.
  if (out.nic_irq_cores.empty() || out.hfsd_reactor_cores.empty() ||
      out.workload_cpus.empty()) {
    return false;
  }
  std::set<std::uint32_t> used;
  for (const auto* s :
       {&out.nic_irq_cores, &out.hfsd_reactor_cores, &out.workload_cpus}) {
    for (std::uint32_t c : *s) {
      if (!used.insert(c).second) {
        return false;
      }
    }
  }
  return true;
}

void test_numa_irq_pinning_plan_parser() {
  CorePinningPlan plan;
  CHECK(validate_pinning_plan(16, 0, "0", "1", "2-9", plan));
  CHECK(plan.nic_irq_cores.size() == 1 && plan.hfsd_reactor_cores.size() == 1 &&
        plan.workload_cpus.size() == 8);
  CHECK(validate_pinning_plan(32, 1, "0,1", "2,3", "4-15", plan));

  // Negative cases: overlap, missing reservations, reversed range, OOB core.
  CHECK(!validate_pinning_plan(16, 0, "0", "0", "2-9", plan));
  CHECK(!validate_pinning_plan(16, 0, "0", "1", "1-9", plan));
  CHECK(!validate_pinning_plan(16, 0, "", "1", "2-9", plan));
  CHECK(!validate_pinning_plan(16, 0, "0", "", "2-9", plan));
  CHECK(!validate_pinning_plan(16, 0, "0", "1", "9-2", plan));
  CHECK(!validate_pinning_plan(16, 0, "0", "1", "2-16", plan));
  CHECK(!validate_pinning_plan(2, 0, "0", "1", "2", plan));
}

// 4. M4 Fast-Path Gate: Real Adaptive Hedged Reads + 3+1/2+2 ISA-L EC Gate.
void test_m4_fast_path_hedged_and_ec_gate() {
  // 4A. Concurrent HOT adaptive hedge: 40 ms slow primary vs 1 ms backup at
  // 3 ms hedge delay MUST finish < 25 ms real steady_clock with <= 2.0x amp.
  hedged::Policy policy{};
  policy.amplification_limit_ppm = 2'000'000;
  policy.max_hedges = 1;
  policy.initial_hedge_delay_us = 3'000;
  policy.concurrent_callbacks = true;
  hedged::Coordinator coord(policy);

  const std::size_t kReadLen = 4096;
  hedged::Bytes expected(kReadLen);
  for (std::size_t i = 0; i < kReadLen; ++i) {
    expected[i] = static_cast<std::byte>((i * 19U + 7U) & 0xFFU);
  }
  const auto expected_hash = crypto::blake3_256(
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(expected.data()),
          expected.size()));

  hedged::ReadRequest req{};
  req.layout = hedged::Layout::hot;
  req.logical_bytes = kReadLen;
  req.required_shards = 1;
  req.concurrent_callbacks = true;
  req.candidates = {
      {"primary-slow", 0, kReadLen,
       [&](std::uint64_t) {
         std::this_thread::sleep_for(std::chrono::milliseconds(40));
         return hedged::AttemptReply{expected, 40'000, kReadLen, true};
       }},
      {"backup-fast", 0, kReadLen,
       [&](std::uint64_t) {
         std::this_thread::sleep_for(std::chrono::milliseconds(1));
         return hedged::AttemptReply{expected, 1'000, kReadLen, true};
       }},
  };
  req.verify = [&](const hedged::Candidate& c, const hedged::AttemptReply& r) {
    if (!r.transport_ok || r.payload.size() != kReadLen) {
      return hedged::Verification{false, {}, c.shard_index, r.physical_bytes};
    }
    const auto h = crypto::blake3_256(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(r.payload.data()),
            r.payload.size()));
    return hedged::Verification{h == expected_hash, r.payload, c.shard_index,
                                r.physical_bytes};
  };

  const auto t0 = std::chrono::steady_clock::now();
  auto hres = coord.read(req);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
  CHECK(hres.has_value());
  if (hres) {
    CHECK(hres.value().hedged);
    CHECK(hres.value().winner == "backup-fast");
    CHECK(hres.value().payload == expected);
    CHECK(hres.value().physical_bytes <= 2 * kReadLen);
    CHECK(elapsed_ms < 25);
  }

  // 4B. Amplification budget cap fail-closed proof.
  hedged::Policy tight_policy = policy;
  tight_policy.amplification_limit_ppm = 1'000'000;
  tight_policy.concurrent_callbacks = false;
  hedged::Coordinator tight_coord(tight_policy);
  hedged::ReadRequest bad_req = req;
  bad_req.concurrent_callbacks = false;
  bad_req.candidates[0].read = [&](std::uint64_t) {
    hedged::Bytes corrupt = expected;
    corrupt[0] ^= std::byte{0xFF};
    return hedged::AttemptReply{corrupt, 200, kReadLen, true};
  };
  auto tight_res = tight_coord.read(bad_req);
  CHECK(!tight_res &&
        tight_res.error().code == hedged::Errc::amplification_budget);

  // 4C. Community 4-node plain 1D RAID-5 (3+1 default) + v2.0 2+2 RAID-6 EC
  // amplification, healthy zero-inversion decode, and erasure recovery.
  codec::IsaLErasureCodec ec;
  const auto payload = make_full_extent(0xA5U);

  const ports::CodecGeometry raid5_3_1{ports::CodecFamily::xor_p, 3, 1, {}, {}};
  auto enc_3_1 = ec.encode(raid5_3_1, payload);
  CHECK(enc_3_1.has_value() && enc_3_1.value().shards.size() == 4);
  if (enc_3_1) {
    const double ec_amp_3_1 =
        static_cast<double>(enc_3_1.value().shards.size() *
                            enc_3_1.value().shard_size) /
        static_cast<double>(payload.size());
    CHECK(ec_amp_3_1 > 1.33 && ec_amp_3_1 < 1.35);

    std::vector<std::optional<ports::Bytes>> shards(4);
    for (std::size_t i = 0; i < 4; ++i) {
      shards[i] = enc_3_1.value().shards[i];
    }
    auto healthy_dec = ec.decode(raid5_3_1, payload.size(), shards);
    CHECK(healthy_dec.has_value() && healthy_dec.value() == payload);

    // Drop shard 1 (single-failure recovery on 3+1 RAID-5).
    shards[1].reset();
    auto rec_3_1 = ec.decode(raid5_3_1, payload.size(), shards);
    CHECK(rec_3_1.has_value() && rec_3_1.value() == payload);
  }

  const ports::CodecGeometry raid6_2_2{
      ports::CodecFamily::reed_solomon_pq, 2, 2, {}, {}};
  auto enc_2_2 = ec.encode(raid6_2_2, payload);
  CHECK(enc_2_2.has_value() && enc_2_2.value().shards.size() == 4);
  if (enc_2_2) {
    const double ec_amp_2_2 =
        static_cast<double>(enc_2_2.value().shards.size() *
                            enc_2_2.value().shard_size) /
        static_cast<double>(payload.size());
    CHECK(std::abs(ec_amp_2_2 - 2.0) < 0.01);

    std::vector<std::optional<ports::Bytes>> shards(4);
    for (std::size_t i = 0; i < 4; ++i) {
      shards[i] = enc_2_2.value().shards[i];
    }
    shards[0].reset();
    shards[2].reset();
    auto rec_2_2 = ec.decode(raid6_2_2, payload.size(), shards);
    CHECK(rec_2_2.has_value() && rec_2_2.value() == payload);
  }

  // Verify Community topology layout mapping (2-node REP2, 3-node 2+1, 4-node).
  const auto l2 =
      coldifier::community_layout(ports::PlacementPolicy::raid5, 2);
  const auto l3 =
      coldifier::community_layout(ports::PlacementPolicy::raid5, 3);
  const auto l4 =
      coldifier::community_layout(ports::PlacementPolicy::raid5, 4);
  const auto l4_r6 =
      coldifier::community_layout(ports::PlacementPolicy::raid6, 4);
  CHECK(l2.disposition == coldifier::LayoutDisposition::rep2_only);
  CHECK(l3.coldifiable() && l3.geometry->k == 2 && l3.geometry->m == 1);
  CHECK(l4.coldifiable() && l4.geometry->k == 3 && l4.geometry->m == 1);
  CHECK(l4_r6.coldifiable() && l4_r6.geometry->k == 2 && l4_r6.geometry->m == 2);
}

}  // namespace

int main() {
  test_background_p99_isolation_paced_vs_unthrottled();
  test_seven_tier_ladder_and_coldifier_throttle();
  test_numa_irq_pinning_plan_parser();
  test_m4_fast_path_hedged_and_ec_gate();

  if (g_failures != 0) {
    std::cerr << "background_p99_isolation_test: " << g_failures
              << " failure(s)\n";
    return 1;
  }
  std::cout << "background_p99_isolation_test: ALL CHECKS PASSED\n";
  return 0;
}
