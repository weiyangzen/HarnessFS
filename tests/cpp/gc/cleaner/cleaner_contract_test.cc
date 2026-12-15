#include <harnessfs/format/v2.hpp>
#include <harnessfs/gc/cleaner/cleaner.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/store/recovery/recovery.hpp>
#include <harnessfs/store/segment/segment.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

namespace cleaner = harnessfs::gc::cleaner;
namespace format = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace store_index = harnessfs::store::index;
namespace recovery = harnessfs::store::recovery;
namespace segment = harnessfs::store::segment;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    std::array<char, 64> pattern{};
    constexpr std::string_view prefix = "/tmp/hfs-cleaner-contract-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), pattern.begin());
    const char* result = ::mkdtemp(pattern.data());
    if (result == nullptr) {
      std::cerr << "mkdtemp failed: " << errno << '\n';
      std::exit(2);
    }
    path_ = result;
    std::filesystem::create_directories(segments());
  }

  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }

  TemporaryDirectory(const TemporaryDirectory&) = delete;
  TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }
  [[nodiscard]] std::filesystem::path segments() const {
    return path_ / "segments";
  }
  [[nodiscard]] std::filesystem::path index_state() const {
    return path_ / "index";
  }
  [[nodiscard]] std::filesystem::path cleaner_state() const {
    return path_ / "cleaner";
  }

 private:
  std::filesystem::path path_;
};

segment::RecordId id(std::uint8_t seed) {
  segment::RecordId output{};
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 13U);
  }
  return output;
}

segment::Bytes payload(std::uint8_t seed, std::size_t size) {
  segment::Bytes output(size);
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 7U);
  }
  return output;
}

using Record = std::pair<segment::RecordId, segment::Bytes>;

std::vector<segment::RecordLocator> write_segment(
    const std::filesystem::path& directory, std::uint64_t segment_id,
    const std::vector<Record>& records) {
  auto writer = segment::SegmentWriter::create(directory, segment_id);
  if (!writer) {
    std::cerr << "cannot create fixture segment\n";
    std::exit(2);
  }
  for (const auto& [record_id, bytes] : records) {
    auto appended = writer.value().append(record_id, bytes);
    if (!appended) {
      std::cerr << "cannot append fixture record\n";
      std::exit(2);
    }
  }
  auto sealed = writer.value().seal();
  if (!sealed) {
    std::cerr << "cannot seal fixture segment\n";
    std::exit(2);
  }
  auto reader = segment::SegmentReader::open(sealed.value().path);
  if (!reader) {
    std::cerr << "cannot reopen fixture segment\n";
    std::exit(2);
  }
  return {reader.value().records().begin(), reader.value().records().end()};
}

std::filesystem::path segment_path(const std::filesystem::path& directory,
                                   std::uint64_t id) {
  constexpr char digits[] = "0123456789abcdef";
  std::array<char, 16> encoded{};
  for (std::size_t index = 0; index != encoded.size(); ++index) {
    const unsigned shift = static_cast<unsigned>((15 - index) * 4);
    encoded[index] = digits[(id >> shift) & 0xfU];
  }
  return directory / ("segment-" + std::string(encoded.begin(), encoded.end()) +
                      ".hfsseg");
}

segment::Bytes read_current(store_index::DurableIndex& durable_index,
                            const std::filesystem::path& directory,
                            const segment::RecordId& record_id) {
  auto location = durable_index.lookup(record_id);
  if (!location) return {};
  auto reader = segment::SegmentReader::open(
      segment_path(directory, location.value().segment_id));
  if (!reader) return {};
  auto bytes = reader.value().read(location.value().record);
  return bytes ? std::move(bytes).value() : segment::Bytes{};
}

class Gate final : public cleaner::ReclamationGate {
 public:
  bool allow{};
  std::size_t calls{};
  std::optional<cleaner::ReclamationProof> proof;

  bool grace_elapsed(const cleaner::ReclamationProof& candidate) noexcept override {
    ++calls;
    proof = candidate;
    return allow;
  }
};

void healthy_run_copies_only_live_records() {
  TemporaryDirectory temporary;
  const auto live_a = id(1);
  const auto live_b = id(2);
  const auto obsolete = id(3);
  const auto bytes_a = payload(11, 401);
  const auto bytes_b = payload(12, 997);
  const auto replacement = payload(99, 211);

  {
    auto opened = store_index::DurableIndex::open(temporary.index_state());
    expect(static_cast<bool>(opened), "the durable locator index opens");
    if (!opened) return;
    auto& durable_index = opened.value();
    const auto source = write_segment(
        temporary.segments(), 10,
        {{live_a, bytes_a}, {live_b, bytes_b}, {obsolete, payload(13, 123)}});
    expect(static_cast<bool>(durable_index.commit_segment(10, source)),
           "the source segment enters the locator index");
    const auto newer = write_segment(temporary.segments(), 12,
                                     {{obsolete, replacement}});
    expect(static_cast<bool>(durable_index.commit_segment(12, newer)),
           "a newer segment makes one source record dead");

    auto opened_cleaner = cleaner::SegmentCleaner::open(
        temporary.segments(), temporary.cleaner_state(), durable_index);
    expect(static_cast<bool>(opened_cleaner), "the cleaner opens");
    if (!opened_cleaner) return;
    Gate gate;
    gate.allow = true;
    auto result = opened_cleaner.value().clean({10, 20}, gate);
    expect(result && result.value().phase == cleaner::CleanPhase::complete &&
               result.value().reclaimed && result.value().copied_records == 2 &&
               result.value().skipped_records == 1 &&
               result.value().copied_bytes == bytes_a.size() + bytes_b.size(),
           "a healthy run copies live records and reclaims the source");
    expect(gate.calls == 1 && gate.proof &&
               gate.proof->request == cleaner::CleanRequest{10, 20} &&
               gate.proof->copied_records == 2,
           "reclamation is authorized by a locator-bound grace proof");
    expect(!std::filesystem::exists(segment_path(temporary.segments(), 10)) &&
               std::filesystem::exists(segment_path(temporary.segments(), 20)),
           "the eligible source is gone only after its target is sealed");
    expect(read_current(durable_index, temporary.segments(), live_a) == bytes_a &&
               read_current(durable_index, temporary.segments(), live_b) == bytes_b &&
               read_current(durable_index, temporary.segments(), obsolete) ==
                   replacement,
           "all live and independently replaced records remain reachable");
    const auto segments = durable_index.segments();
    expect(segments == std::vector<std::uint64_t>({12, 20}),
           "the durable catalog forgets exactly the reclaimed source");
    expect(!opened_cleaner.value().pending(),
           "a completed clean has no restart intent");
  }

  auto restarted = recovery::RestartStore::open(
      temporary.segments(), temporary.index_state());
  expect(restarted && restarted.value().read(live_a) &&
             restarted.value().read(live_a).value() == bytes_a &&
             restarted.value().read(live_b) &&
             restarted.value().read(live_b).value() == bytes_b &&
             restarted.value().read(obsolete) &&
             restarted.value().read(obsolete).value() == replacement,
         "ordinary store restart validates the post-clean catalog and bytes");
}

void grace_gate_pauses_without_reclaiming() {
  TemporaryDirectory temporary;
  const auto record_id = id(21);
  const auto bytes = payload(31, 512);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto source = write_segment(temporary.segments(), 30,
                                    {{record_id, bytes}});
  if (!durable_index.commit_segment(30, source)) std::exit(2);
  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  if (!opened_cleaner) std::exit(2);
  auto& segment_cleaner = opened_cleaner.value();

  Gate gate;
  auto paused = segment_cleaner.clean({30, 40}, gate);
  expect(paused && paused.value().phase == cleaner::CleanPhase::awaiting_grace &&
             !paused.value().reclaimed && segment_cleaner.pending() &&
             std::filesystem::exists(segment_path(temporary.segments(), 30)) &&
             read_current(durable_index, temporary.segments(), record_id) == bytes,
         "a denied grace proof leaves both the source and reachable target safe");
  auto different = segment_cleaner.clean({30, 41}, gate);
  expect(!different && different.error().code == cleaner::CleanerErrc::busy,
         "a durable pending operation excludes a different request");
  auto second = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  expect(!second && second.error().code == cleaner::CleanerErrc::busy,
         "the process lock excludes a second cleaner");

  gate.allow = true;
  auto resumed = segment_cleaner.resume(gate);
  expect(resumed && resumed.value().resumed && resumed.value().reclaimed &&
             !std::filesystem::exists(segment_path(temporary.segments(), 30)) &&
             read_current(durable_index, temporary.segments(), record_id) == bytes,
         "the same durable operation revalidates and reclaims after grace");
}

void an_all_dead_segment_needs_no_target() {
  TemporaryDirectory temporary;
  const auto record_id = id(41);
  const auto old_bytes = payload(51, 333);
  const auto new_bytes = payload(52, 444);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto old_segment = write_segment(temporary.segments(), 50,
                                         {{record_id, old_bytes}});
  const auto new_segment = write_segment(temporary.segments(), 51,
                                         {{record_id, new_bytes}});
  if (!durable_index.commit_segment(50, old_segment) ||
      !durable_index.commit_segment(51, new_segment)) {
    std::exit(2);
  }
  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = true;
  auto result = opened_cleaner.value().clean({50, 60}, gate);
  expect(result && result.value().copied_records == 0 &&
             result.value().skipped_records == 1 && result.value().reclaimed &&
             !std::filesystem::exists(segment_path(temporary.segments(), 50)) &&
             !std::filesystem::exists(segment_path(temporary.segments(), 60)) &&
             read_current(durable_index, temporary.segments(), record_id) ==
                 new_bytes,
         "an all-dead segment is reclaimed without creating an empty target");
}

void target_loss_blocks_source_reclamation() {
  TemporaryDirectory temporary;
  const auto record_id = id(55);
  const auto bytes = payload(65, 777);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto records = write_segment(temporary.segments(), 61,
                                     {{record_id, bytes}});
  if (!durable_index.commit_segment(61, records)) std::exit(2);
  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  auto paused = opened_cleaner.value().clean({61, 62}, gate);
  if (!paused) std::exit(2);
  std::error_code filesystem_error;
  std::filesystem::remove(segment_path(temporary.segments(), 62),
                          filesystem_error);
  gate.allow = true;
  auto unsafe = opened_cleaner.value().resume(gate);
  expect(!unsafe && unsafe.error().code == cleaner::CleanerErrc::io_error &&
             opened_cleaner.value().pending() &&
             std::filesystem::exists(segment_path(temporary.segments(), 61)),
         "a missing committed target blocks destructive source retirement");
}

void unsafe_requests_fail_before_writing_an_intent() {
  TemporaryDirectory temporary;
  const auto record_id = id(61);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto records = write_segment(temporary.segments(), 70,
                                     {{record_id, payload(71, 100)}});
  if (!durable_index.commit_segment(70, records)) std::exit(2);
  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = true;
  auto old_target = opened_cleaner.value().clean({70, 69}, gate);
  auto occupied_target = opened_cleaner.value().clean({70, 70}, gate);
  auto absent_source = opened_cleaner.value().clean({68, 80}, gate);
  expect(!old_target &&
             old_target.error().code == cleaner::CleanerErrc::invalid_argument &&
             !occupied_target &&
             occupied_target.error().code ==
                 cleaner::CleanerErrc::invalid_argument &&
             !absent_source &&
             absent_source.error().code == cleaner::CleanerErrc::not_eligible &&
             !opened_cleaner.value().pending(),
         "invalid ordering and an unindexed source fail without durable work");
}

void source_scans_obey_caller_limits() {
  TemporaryDirectory temporary;
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto records = write_segment(
      temporary.segments(), 90,
      {{id(81), payload(81, 100)}, {id(82), payload(82, 100)}});
  if (!durable_index.commit_segment(90, records)) std::exit(2);
  cleaner::CleanerLimits limits;
  limits.maximum_records = 1;
  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index, limits);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = true;
  auto result = opened_cleaner.value().clean({90, 91}, gate);
  expect(!result &&
             result.error().code == cleaner::CleanerErrc::resource_limit &&
             std::filesystem::exists(segment_path(temporary.segments(), 90)) &&
             !std::filesystem::exists(segment_path(temporary.segments(), 91)),
         "a bounded cleaner rejects an oversized source before copying");
}

class TestMetricsSink final : public ports::MetricsSink {
 public:
  ports::LatencyQuantiles latency{10, 100'000, 500'000, 1'000'000};
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t,
                        std::uint64_t) override {
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override {
    return latency;
  }
  bool replace_protection(const ports::ProtectionObservation&) override {
    return true;
  }
  bool replace_capacity(const ports::CapacityObservation&) override {
    return true;
  }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override {
    return true;
  }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
};

class TestSchedulerBudget final : public ports::SchedulerBudgetPort {
 public:
  std::uint64_t throttle_p99_ns{15'000'000};
  std::mutex mu;
  std::uint64_t next_id{1};
  std::size_t active_leases{0};
  std::size_t max_bytes_seen{0};
  std::size_t cleaner_grants{0};

  ports::Result<ports::BudgetGrant> try_acquire_budget(
      const ports::BudgetGrantRequest& req) override {
    std::lock_guard lock(mu);
    if (req.tier == ports::BackgroundTier::cleaner_gc &&
        req.foreground_p99_ns >= throttle_p99_ns) {
      return ports::Result<ports::BudgetGrant>::failure(
          ports::PortErrc::overloaded, "foreground p99 above threshold");
    }
    if (req.tier == ports::BackgroundTier::cleaner_gc) {
      ++cleaner_grants;
      max_bytes_seen = std::max<std::size_t>(max_bytes_seen, req.bytes);
    }
    ++active_leases;
    return ports::Result<ports::BudgetGrant>::success(
        {next_id++, req.tier, req.bytes, req.ops});
  }
  ports::Status release_budget(std::uint64_t) override {
    std::lock_guard lock(mu);
    if (active_leases > 0) --active_leases;
    return ports::Status::success();
  }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&,
      const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
};

class TestQuotaStub final : public ports::QuotaReservePort {
 public:
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override {
    return ports::Status::success();
  }
  ports::Result<std::uint64_t> hold_reserve(
      const ports::QuotaDeviceCharge&) override {
    return ports::Result<std::uint64_t>::success(1);
  }
  ports::Status commit_hold(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Status release_hold(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override {
    return ports::Status::success();
  }
  ports::Result<ports::QuotaStatus> device_status(
      const ports::Uuid&) const override {
    return ports::Result<ports::QuotaStatus>::success({});
  }
};

class TestMemoryStub final : public ports::MemoryBudgetPort {
 public:
  std::size_t limit_bytes() const noexcept override { return 64ULL << 20; }
  std::size_t reserved_bytes() const noexcept override { return 0; }
  std::size_t peak_bytes() const noexcept override { return 0; }
  ports::Status try_reserve_bytes(std::size_t) noexcept override {
    return ports::Status::success();
  }
  void release_bytes(std::size_t) noexcept override {}
};

class TestMetricsAndBudget final : public ports::MetricsAndBudgetPort {
 public:
  TestMetricsSink sink;
  TestQuotaStub quota_stub;
  TestMemoryStub mem_stub;
  TestSchedulerBudget scheduler;
  ports::MetricsSink& metrics() noexcept override { return sink; }
  const ports::MetricsSink& metrics() const noexcept override { return sink; }
  ports::QuotaReservePort& quota() noexcept override { return quota_stub; }
  const ports::QuotaReservePort& quota() const noexcept override {
    return quota_stub;
  }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem_stub; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override {
    return mem_stub;
  }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override {
    return scheduler;
  }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override {
    return scheduler;
  }
};

class TestManifestReader final : public ports::ManifestReader {
 public:
  ports::Digest256 referenced_object{};
  std::uint64_t referenced_gen{};
  std::size_t queries{0};

  ports::Result<ports::Digest256> get_inode_manifest(
      ports::InodeId) const override {
    return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found);
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(
      const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<ports::ManifestBlockLookup>::failure(
        ports::PortErrc::not_found);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(
      ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<bool> is_object_referenced(
      const ports::Digest256& object_id,
      std::uint64_t data_generation) const override {
    ++const_cast<TestManifestReader*>(this)->queries;
    return ports::Result<bool>::success(object_id == referenced_object &&
                                        data_generation == referenced_gen);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(
      const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
};

void digest_binds_payload_and_offsets_with_blake3() {
  TemporaryDirectory temporary;
  const auto live_id = id(101);
  const auto orig_bytes = payload(7, 256);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto source = write_segment(temporary.segments(), 110,
                                    {{live_id, orig_bytes}});
  if (!durable_index.commit_segment(110, source)) std::exit(2);

  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = false;
  auto paused = opened_cleaner.value().clean({110, 120}, gate);
  expect(paused && paused.value().phase == cleaner::CleanPhase::awaiting_grace,
         "cleaner pauses at awaiting_grace with sealed target");

  // Replace target segment 120 with a validly-checksummed segment carrying a
  // different payload of identical length -> BLAKE3 digest_records detects it.
  std::error_code ec;
  std::filesystem::permissions(
      segment_path(temporary.segments(), 120),
      std::filesystem::perms::owner_write | std::filesystem::perms::owner_read,
      std::filesystem::perm_options::replace, ec);
  std::filesystem::remove(segment_path(temporary.segments(), 120), ec);
  const auto tampered_records =
      write_segment(temporary.segments(), 120, {{live_id, payload(8, 256)}});
  expect(tampered_records.size() == 1, "tampered target written cleanly");

  gate.allow = true;
  auto resumed = opened_cleaner.value().resume(gate);
  expect(!resumed &&
             resumed.error().code == cleaner::CleanerErrc::target_conflict &&
             std::filesystem::exists(segment_path(temporary.segments(), 110)),
         "BLAKE3 digest_records rejects target payload/offset tampering");
}

void metrics_budget_throttles_and_resumes_cleanly() {
  TemporaryDirectory temporary;
  const auto live_id = id(111);
  const auto bytes = payload(21, 1024);
  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto source = write_segment(temporary.segments(), 130,
                                    {{live_id, bytes}});
  if (!durable_index.commit_segment(130, source)) std::exit(2);

  TestMetricsAndBudget mb;
  mb.sink.latency.p99_nanoseconds = 20'000'000;
  cleaner::CleanerDependencies deps;
  deps.metrics_budget = &mb;

  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index, {}, deps);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = true;

  auto throttled = opened_cleaner.value().clean({130, 140}, gate);
  expect(!throttled &&
             throttled.error().code == cleaner::CleanerErrc::throttled &&
             mb.scheduler.active_leases == 0 &&
             opened_cleaner.value().pending() &&
             std::filesystem::exists(segment_path(temporary.segments(), 130)),
         "cleaner_gc throttles cleanly under foreground p99 pressure");

  mb.sink.latency.p99_nanoseconds = 1'000'000;
  auto resumed = opened_cleaner.value().resume(gate);
  expect(resumed && resumed.value().reclaimed &&
             mb.scheduler.cleaner_grants == 1 &&
             mb.scheduler.active_leases == 0 &&
             mb.scheduler.max_bytes_seen <= 4ULL * 1024ULL * 1024ULL &&
             read_current(durable_index, temporary.segments(), live_id) == bytes,
         "cleaner_gc resumes and completes once foreground p99 recovers");
}

void manifest_reader_skips_unreferenced_hfsp_records() {
  TemporaryDirectory temporary;
  auto make_hfsp_record = [](std::uint8_t seed) {
    format::PersistentHeaderV2 hdr{};
    hdr.cluster_uuid.fill(1);
    hdr.object_id.fill(seed);
    hdr.data_generation = seed;
    hdr.extent_index = 0;
    hdr.layout_epoch = 1;
    hdr.k = 2;
    hdr.m = 1;
    hdr.shard_index = 0;
    hdr.codec = format::Codec::xor_p;
    hdr.logical_length = 128;
    hdr.payload_length = 64;
    auto body = payload(seed, 64);
    hdr.payload_blake3 = harnessfs::platform::crypto::blake3_256(body);
    auto encoded = format::encode_persistent_v2(hdr);
    if (!encoded) std::exit(2);
    segment::Bytes out = std::move(encoded).value();
    out.insert(out.end(), body.begin(), body.end());
    return std::make_pair(hdr, out);
  };

  const auto [hdr_a, rec_a] = make_hfsp_record(10);
  const auto [hdr_b, rec_b] = make_hfsp_record(20);
  const auto id_a = id(121);
  const auto id_b = id(122);

  auto opened = store_index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto& durable_index = opened.value();
  const auto source = write_segment(temporary.segments(), 150,
                                    {{id_a, rec_a}, {id_b, rec_b}});
  if (!durable_index.commit_segment(150, source)) std::exit(2);

  TestManifestReader manifest;
  manifest.referenced_object = hdr_a.object_id;
  manifest.referenced_gen = hdr_a.data_generation;
  cleaner::CleanerDependencies deps;
  deps.manifest_reader = &manifest;

  auto opened_cleaner = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), durable_index, {}, deps);
  if (!opened_cleaner) std::exit(2);
  Gate gate;
  gate.allow = true;
  auto res = opened_cleaner.value().clean({150, 160}, gate);
  expect(res && res.value().reclaimed && res.value().copied_records == 1 &&
             res.value().skipped_records == 1 && manifest.queries >= 2 &&
             read_current(durable_index, temporary.segments(), id_a) == rec_a,
         "ManifestReader skips unreferenced HFSP records and retains live ones");
}

}  // namespace

int main() {
  healthy_run_copies_only_live_records();
  grace_gate_pauses_without_reclaiming();
  an_all_dead_segment_needs_no_target();
  target_loss_blocks_source_reclamation();
  unsafe_requests_fail_before_writing_an_intent();
  source_scans_obey_caller_limits();
  digest_binds_payload_and_offsets_with_blake3();
  metrics_budget_throttles_and_resumes_cleanly();
  manifest_reader_skips_unreferenced_hfsp_records();
  if (failures != 0) {
    std::cerr << failures << " cleaner contract assertion(s) failed\n";
    return 1;
  }
  return 0;
}
