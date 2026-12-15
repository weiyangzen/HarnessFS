#include <harnessfs/coldifier/coldifier.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include "background_scheduler_budget.hpp"
#include "memory_budget.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#include <unistd.h>

namespace coldifier = harnessfs::coldifier;
namespace ports = harnessfs::platform::ports;
namespace fmt = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;
namespace wal = harnessfs::platform::wal;
namespace queues = harnessfs::daemon::queues;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

coldifier::Uuid uuid(std::uint8_t value) {
  coldifier::Uuid result{};
  result.back() = value;
  return result;
}

coldifier::Digest256 digest(std::uint8_t value) {
  coldifier::Digest256 result{};
  result.fill(value);
  return result;
}

coldifier::Bytes full_extent(std::uint8_t seed) {
  coldifier::Bytes result(fmt::kMaximumLogicalRecord);
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 17U);
  }
  return result;
}

std::filesystem::path temporary_directory(std::string_view suffix) {
  return std::filesystem::temp_directory_path() /
         ("hfs-coldifier-" + std::to_string(::getpid()) + "-" +
          std::string(suffix));
}

coldifier::ConversionTask task_for(const ports::CodecGeometry& g, coldifier::OperationId op,
                                   const coldifier::Bytes& payload, ports::InodeId inode = 0) {
  coldifier::ColdLayout layout{0, 12, g, {}};
  for (std::size_t i = 0; i != static_cast<std::size_t>(g.k) + g.m; ++i) {
    layout.targets.push_back({uuid(static_cast<std::uint8_t>(30 + i)), uuid(static_cast<std::uint8_t>(60 + i))});
  }
  return {op, {digest(static_cast<std::uint8_t>(op)), op + 20}, inode, op % 3, 0,
          static_cast<std::uint32_t>(payload.size()), crypto::blake3_256(payload), uuid(1),
          1, 4, 10, g.m == 2 ? coldifier::SourceProtection::rep3 : coldifier::SourceProtection::rep2,
          std::move(layout), 5};
}

class CountingStorage final : public ports::StorageTargetPort {
 public:
  explicit CountingStorage(coldifier::Bytes hot)
      : hot_(std::move(hot)), kp_(crypto::ed25519_generate().value()) {}
  ports::Status stage_shard(const ports::StageShardRequest&) override { return ports::Status::success(); }
  ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& req) override {
    ++seal_calls;
    const int cur = ++active_seals;
    int prev = max_concurrent_seals.load();
    while (cur > prev && !max_concurrent_seals.compare_exchange_weak(prev, cur)) {}
    std::this_thread::sleep_for(std::chrono::milliseconds(8));
    --active_seals;
    std::lock_guard lock(mu_);
    const auto id = std::pair{req.key.content_id, req.key.shard_index};
    auto it = seals_.find(id);
    if (it == seals_.end()) {
      fmt::DurableReceiptV2 r{{2, 0}, req.cluster_uuid, req.key.content_id, req.key.generation,
                              req.key.extent_index, req.layout_epoch, req.target.node_uuid,
                              req.target.device_uuid, req.key.shard_index, req.header.k, req.header.m,
                              static_cast<std::uint32_t>(req.payload.size()), req.header.payload_blake3,
                              700ULL + req.key.shard_index, 1, {}};
      ports::SealedShardInfo info{req.target, 1000ULL + req.key.shard_index,
                                  fmt::sign_receipt_v2(r, kp_.seed.view()).value()};
      it = seals_.emplace(id, std::move(info)).first;
      ++physical_mutations;
    }
    if (fail_once_on_shard && *fail_once_on_shard == req.key.shard_index) {
      fail_once_on_shard.reset();
      return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::unavailable, "lost");
    }
    auto out = it->second;
    if (bad_receipt) ++out.receipt_v2.m;
    return ports::Result<ports::SealedShardInfo>::success(std::move(out));
  }
  ports::Result<ports::ReadShardResult> read_shard(const ports::ReadShardRequest&) const override {
    ++read_calls;
    ports::ReadShardResult res{{}, hot_};
    if (corrupt_read && !res.payload.empty()) res.payload[0] ^= 0x55U;
    return ports::Result<ports::ReadShardResult>::success(std::move(res));
  }
  ports::Status verify_receipt(const fmt::DurableReceiptV2& r) const override {
    return fmt::verify_receipt_v2_signature(r, kp_.public_key)
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::unauthenticated, "bad sig");
  }
  ports::Status publish_locator(const ports::LocatorRecord& rec) override {
    ++publish_calls;
    std::lock_guard lock(mu_);
    if (locators_.count(rec.key.content_id) != 0) {
      return ports::Status::failure(ports::PortErrc::stale_epoch, "exists");
    }
    locators_.emplace(rec.key.content_id, rec);
    if (fail_once_after_publish) {
      fail_once_after_publish = false;
      return ports::Status::failure(ports::PortErrc::unavailable, "lost reply");
    }
    return ports::Status::success();
  }
  ports::Result<ports::LocatorRecord> lookup_locator(const ports::StorageObjectKey& k) const override {
    ++lookup_calls;
    std::lock_guard lock(mu_);
    auto it = locators_.find(k.content_id);
    return it == locators_.end()
               ? ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::not_found, "missing")
               : ports::Result<ports::LocatorRecord>::success(it->second);
  }
  ports::Status erase(const ports::EraseProofRequest&) override { return ports::Status::success(); }
  ports::Status forget_segment(std::uint64_t) override { return ports::Status::success(); }

  mutable std::atomic<std::size_t> read_calls{0}, lookup_calls{0};
  std::atomic<std::size_t> seal_calls{0}, physical_mutations{0}, publish_calls{0};
  std::atomic<int> active_seals{0}, max_concurrent_seals{0};
  bool corrupt_read{false}, bad_receipt{false}, fail_once_after_publish{false};
  std::optional<std::uint8_t> fail_once_on_shard;

 private:
  coldifier::Bytes hot_;
  crypto::Ed25519KeyPair kp_;
  mutable std::mutex mu_;
  std::map<std::pair<ports::Digest256, std::uint8_t>, ports::SealedShardInfo> seals_;
  std::map<ports::Digest256, ports::LocatorRecord> locators_;
};

class CountingCodec final : public ports::ErasureCodecPort {
 public:
  ports::Result<ports::EncodedShardSet> encode(const ports::CodecGeometry& g, std::span<const ports::Byte> p) const override {
    ++encode_calls;
    return inner_.encode(g, p);
  }
  ports::Result<ports::Bytes> reconstruct(const ports::CodecGeometry& g, std::size_t n, std::span<const std::optional<ports::Bytes>> s) const override { return inner_.reconstruct(g, n, s); }
  ports::Result<ports::Bytes> decode(const ports::CodecGeometry& g, std::size_t n, std::span<const std::optional<ports::Bytes>> s) const override { return inner_.decode(g, n, s); }
  ports::Result<ports::CodecVerifyResult> verify_stripe(const ports::CodecGeometry& g, std::size_t n, std::span<const std::optional<ports::Bytes>> s) const override { return inner_.verify_stripe(g, n, s); }
  mutable std::atomic<std::size_t> encode_calls{0};

 private:
  harnessfs::codec::IsaLErasureCodec inner_;
};

class MockManifest final : public ports::ManifestReader {
 public:
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return ports::Result<ports::Digest256>::success(digest(1)); }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256& id, std::uint64_t g) const override { return ports::Result<ports::ManifestBlockLookup>::success({id, g, {}}); }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { ++live_calls; return ports::Result<std::vector<ports::LiveObjectRef>>::success(live_extents); }
  ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { ++ref_calls; return ports::Result<bool>::success(referenced); }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
  bool referenced{true};
  std::vector<ports::LiveObjectRef> live_extents;
  mutable std::atomic<std::size_t> ref_calls{0}, live_calls{0};
};

class MockMetricsBudget final : public ports::MetricsSink, public ports::QuotaReservePort, public ports::MetricsAndBudgetPort {
 public:
  MockMetricsBudget() : mem_(64ULL * 1024ULL * 1024ULL), sched_(queues::BackgroundSchedulerConfig{}, &mem_) {}
  bool observe_workload(ports::WorkloadKind, std::uint64_t ns, std::uint64_t, std::uint64_t) override { ++fg_.sample_count; fg_.p99_nanoseconds = ns; return true; }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return fg_; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const ports::CapacityObservation&) override { return true; }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return ""; }
  std::string render_status() const override { return ""; }
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override { return ports::Status::success(); }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge&) override { return ports::Result<std::uint64_t>::success(1); }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override { return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid&) const override { return ports::Result<ports::QuotaStatus>::success({}); }
  ports::MetricsSink& metrics() noexcept override { return *this; }
  const ports::MetricsSink& metrics() const noexcept override { return *this; }
  ports::QuotaReservePort& quota() noexcept override { return *this; }
  const ports::QuotaReservePort& quota() const noexcept override { return *this; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem_; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override { return mem_; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return sched_; }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return sched_; }
  queues::MemoryBudget mem_;
  queues::BackgroundSchedulerBudget sched_;
  ports::LatencyQuantiles fg_{1, 1'000'000, 2'000'000, 3'000'000};
};

void test_layout_and_single_pass() {
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid5, 2).disposition == coldifier::LayoutDisposition::rep2_only);
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid5, 3).coldifiable());
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid5, 4).coldifiable());
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid6, 2).disposition == coldifier::LayoutDisposition::unavailable);
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid6, 3).disposition == coldifier::LayoutDisposition::rep3_only);
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid6, 4).coldifiable());
  CHECK(coldifier::community_layout(ports::PlacementPolicy::raid5, 1).disposition == coldifier::LayoutDisposition::unsupported_topology);

  const std::array<ports::CodecGeometry, 3> geoms{{
      {ports::CodecFamily::xor_p, 2, 1, {}, {}},
      {ports::CodecFamily::xor_p, 3, 1, {}, {}},
      {ports::CodecFamily::reed_solomon_pq, 2, 2, {}, {}},
  }};
  coldifier::OperationId op = 11;
  for (const auto& g : geoms) {
    auto payload = full_extent(static_cast<std::uint8_t>(op));
    auto task = task_for(g, op++, payload, 42);
    const auto dir = temporary_directory("sp-" + std::to_string(task.operation_id));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    auto j = coldifier::WalJournal::open(dir);
    CHECK(j);
    if (!j) continue;

    CountingStorage storage(payload);
    CountingCodec codec;
    MockManifest manifest;
    manifest.live_extents.push_back({task.object.content_id, task.object.object_generation, task.logical_length});
    MockMetricsBudget mb;
    coldifier::Executor exec(*j.value(), storage, manifest, codec, mb);

    auto res = exec.advance(task);
    CHECK(res && res.value().outcome == coldifier::Outcome::completed &&
          res.value().phase == coldifier::Phase::committed &&
          res.value().blake3_extent_hashes == 1 && res.value().locator_epoch == 12);
    CHECK(storage.read_calls.load() == 1 && codec.encode_calls.load() == 1 &&
          storage.seal_calls.load() == task.target_layout.width() &&
          storage.max_concurrent_seals.load() >= 2 && storage.publish_calls.load() == 1 &&
          j.value()->total_syncs() <= 2 && manifest.ref_calls.load() == 1 &&
          manifest.live_calls.load() == 1 && mb.mem_.reserved_bytes() == 0);

    const auto syncs_before = j.value()->total_syncs();
    auto replay = exec.advance(task);
    CHECK(replay && replay.value().outcome == coldifier::Outcome::already_complete &&
          replay.value().blake3_extent_hashes == 0 && j.value()->total_syncs() == syncs_before &&
          storage.read_calls.load() == 1);
    j.value().reset();
    std::filesystem::remove_all(dir, ec);
  }
}

void test_validation_crash_and_budget() {
  const ports::CodecGeometry g{ports::CodecFamily::xor_p, 3, 1, {}, {}};
  auto payload = full_extent(52);
  auto task = task_for(g, 52, payload, 77);

  auto run_err = [&](auto setup, coldifier::Errc err, std::size_t reads) {
    coldifier::MemoryJournal j;
    CountingStorage s(payload);
    CountingCodec c;
    MockManifest m;
    m.live_extents.push_back({task.object.content_id, task.object.object_generation, task.logical_length});
    MockMetricsBudget mb;
    setup(s, m);
    coldifier::Executor ex(j, s, m, c, mb);
    auto r = ex.advance(task);
    CHECK(!r && r.error() == err && s.read_calls.load() == reads &&
          s.publish_calls.load() == 0 && mb.mem_.reserved_bytes() == 0);
  };
  run_err([](auto& s, auto&) { s.corrupt_read = true; }, coldifier::Errc::source_mismatch, 1);
  run_err([](auto& s, auto&) { s.bad_receipt = true; }, coldifier::Errc::invalid_seal, 1);
  run_err([](auto&, auto& m) { m.referenced = false; }, coldifier::Errc::unreferenced, 0);
  run_err([](auto&, auto& m) { m.live_extents.clear(); }, coldifier::Errc::unreferenced, 0);

  const auto dir = temporary_directory("wal-crash");
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  CountingStorage storage(payload);
  CountingCodec codec;
  MockManifest manifest;
  manifest.live_extents.push_back({task.object.content_id, task.object.object_generation, task.logical_length});
  MockMetricsBudget mb;
  {
    auto j = coldifier::WalJournal::open(dir);
    CHECK(j);
    if (!j) return;
    storage.fail_once_on_shard = 2;
    coldifier::Executor ex(*j.value(), storage, manifest, codec, mb);
    auto r1 = ex.advance(task);
    CHECK(!r1 && r1.error() == coldifier::Errc::storage_unavailable);
    auto p1 = ex.progress(task.operation_id);
    CHECK(p1 && p1.value() && p1.value()->phase == coldifier::Phase::sealing &&
          p1.value()->seals[0].has_value() && !p1.value()->seals[2].has_value());

    storage.fail_once_after_publish = true;
    auto r2 = ex.advance(task);
    CHECK(!r2 && r2.error() == coldifier::Errc::locator_unavailable && storage.seal_calls.load() == 5);
  }
  {
    wal::WalOptions opts;
    opts.fault_hooks.on_before_sync = []() { return wal::Status::failure(wal::WalErrc::io_error, EIO, "crash"); };
    auto jc = coldifier::WalJournal::open(dir, opts);
    CHECK(jc);
    if (jc) {
      coldifier::Executor exc(*jc.value(), storage, manifest, codec, mb);
      auto cr = exc.advance(task);
      CHECK(!cr && cr.error() == coldifier::Errc::journal_failure);
    }
    std::ofstream(dir / "coldifier.wal", std::ios::binary | std::ios::app).write("TORN_TAIL_BYTES", 15);
  }
  {
    const auto r_before = storage.read_calls.load(), e_before = codec.encode_calls.load();
    auto j = coldifier::WalJournal::open(dir);
    CHECK(j && j.value()->recovery_info().torn_tail_truncated);
    if (j) {
      coldifier::Executor ex(*j.value(), storage, manifest, codec, mb);
      auto done = ex.advance(task);
      CHECK(done && done.value().outcome == coldifier::Outcome::completed &&
            storage.read_calls.load() == r_before && codec.encode_calls.load() == e_before &&
            storage.lookup_calls.load() >= 1 && j.value()->total_syncs() <= 1);
    }
  }
  std::filesystem::remove_all(dir, ec);

  coldifier::MemoryJournal mj;
  coldifier::Executor ex(mj, storage, manifest, codec, mb);
  mb.fg_.p99_nanoseconds = 16'000'000ULL;
  auto th = ex.advance(task);
  CHECK(!th && th.error() == coldifier::Errc::throttled && mb.sched_.total_active_slots() == 0);
  mb.fg_.p99_nanoseconds = 2'000'000ULL;
  auto urg = mb.sched_.try_acquire(ports::BackgroundTier::urgent_repair, 56ULL * 1024ULL * 1024ULL);
  CHECK(urg.has_value() && ex.advance(task).error() == coldifier::Errc::throttled);
  urg.reset();
  CHECK(mb.mem_.reserved_bytes() == 0);

  auto bad = task;
  --bad.logical_length;
  CHECK(ex.advance(bad).error() == coldifier::Errc::invalid_task);
  auto rep2 = task;
  rep2.target_layout.geometry = {ports::CodecFamily::rep2, 1, 1, {}, {}};
  rep2.target_layout.targets.resize(2);
  CHECK(ex.advance(rep2).error() == coldifier::Errc::not_coldifiable);
  CHECK(ex.advance(task));
  auto mut = task;
  ++mut.target_encoding_generation;
  CHECK(ex.advance(mut).error() == coldifier::Errc::operation_conflict);
}

}  // namespace

int main() {
  test_layout_and_single_pass();
  test_validation_crash_and_budget();
  if (failures != 0) {
    std::cerr << failures << " coldifier contract checks failed\n";
    return 1;
  }
  std::cout << "coldifier port/wal contract: ok\n";
  return 0;
}
