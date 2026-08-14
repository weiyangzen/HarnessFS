#include <harnessfs/gc/cleaner/cleaner.hpp>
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
#include <span>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

namespace cleaner = harnessfs::gc::cleaner;
namespace index = harnessfs::store::index;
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

segment::Bytes read_current(index::DurableIndex& durable_index,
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
    auto opened = index::DurableIndex::open(temporary.index_state());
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
  auto opened = index::DurableIndex::open(temporary.index_state());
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
  auto opened = index::DurableIndex::open(temporary.index_state());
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
  auto opened = index::DurableIndex::open(temporary.index_state());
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
  auto opened = index::DurableIndex::open(temporary.index_state());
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
  auto opened = index::DurableIndex::open(temporary.index_state());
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

}  // namespace

int main() {
  healthy_run_copies_only_live_records();
  grace_gate_pauses_without_reclaiming();
  an_all_dead_segment_needs_no_target();
  target_loss_blocks_source_reclamation();
  unsafe_requests_fail_before_writing_an_intent();
  source_scans_obey_caller_limits();
  if (failures != 0) {
    std::cerr << failures << " cleaner contract assertion(s) failed\n";
    return 1;
  }
  return 0;
}
