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
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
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
    constexpr std::string_view prefix = "/tmp/hfs-cleaner-fault-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), pattern.begin());
    const char* result = ::mkdtemp(pattern.data());
    if (result == nullptr) std::exit(2);
    root = result;
    std::filesystem::create_directories(segments());
  }
  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(root, error);
  }
  [[nodiscard]] std::filesystem::path segments() const {
    return root / "segments";
  }
  [[nodiscard]] std::filesystem::path index_state() const {
    return root / "index";
  }
  [[nodiscard]] std::filesystem::path cleaner_state() const {
    return root / "cleaner";
  }
  std::filesystem::path root;
};

segment::RecordId id(std::uint8_t seed) {
  segment::RecordId output{};
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 19U);
  }
  return output;
}

segment::Bytes payload(std::uint8_t seed, std::size_t size) {
  segment::Bytes output(size);
  for (std::size_t index = 0; index != output.size(); ++index) {
    output[index] = static_cast<segment::Byte>(seed + index * 11U);
  }
  return output;
}

using Record = std::pair<segment::RecordId, segment::Bytes>;

std::vector<segment::RecordLocator> write_segment(
    const std::filesystem::path& directory, std::uint64_t segment_id,
    const std::vector<Record>& records) {
  auto writer = segment::SegmentWriter::create(directory, segment_id);
  if (!writer) std::exit(2);
  for (const auto& [record_id, bytes] : records) {
    if (!writer.value().append(record_id, bytes)) std::exit(2);
  }
  auto sealed = writer.value().seal();
  if (!sealed) std::exit(2);
  auto reader = segment::SegmentReader::open(sealed.value().path);
  if (!reader) std::exit(2);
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

bool has_copy_temporary(const std::filesystem::path& directory,
                        std::uint64_t target) {
  const auto prefix = segment_path(directory, target).filename().string() +
                      ".tmp-";
  for (const auto& entry : std::filesystem::directory_iterator(directory)) {
    if (entry.path().filename().string().starts_with(prefix)) return true;
  }
  return false;
}

class AllowGate final : public cleaner::ReclamationGate {
 public:
  bool grace_elapsed(const cleaner::ReclamationProof&) noexcept override {
    return true;
  }
};

bool reachable(index::DurableIndex& durable_index,
               const std::filesystem::path& directory,
               const Record& expected) {
  auto location = durable_index.lookup(expected.first);
  if (!location) return false;
  const auto path = segment_path(directory, location.value().segment_id);
  if (!std::filesystem::exists(path)) return false;
  auto reader = segment::SegmentReader::open(path);
  if (!reader) return false;
  auto bytes = reader.value().read(location.value().record);
  return bytes && bytes.value() == expected.second;
}

void crash_at_every_durable_cut() {
  const std::array cuts{
      cleaner::CutPoint::intent_durable,
      cleaner::CutPoint::record_copied,
      cleaner::CutPoint::target_sealed,
      cleaner::CutPoint::locators_committed,
      cleaner::CutPoint::reclamation_authorized,
      cleaner::CutPoint::source_retired,
      cleaner::CutPoint::source_forgotten,
      cleaner::CutPoint::source_unlinked,
      cleaner::CutPoint::intent_cleared,
  };
  for (const auto cut : cuts) {
    TemporaryDirectory temporary;
    const Record live_a{id(1), payload(10, 700)};
    const Record live_b{id(2), payload(20, 1300)};
    const Record dead_old{id(3), payload(30, 500)};
    const Record dead_new{id(3), payload(40, 600)};
    {
      auto opened = index::DurableIndex::open(temporary.index_state());
      if (!opened) std::exit(2);
      auto& durable_index = opened.value();
      const auto source = write_segment(
          temporary.segments(), 100, {live_a, live_b, dead_old});
      const auto newer = write_segment(temporary.segments(), 101, {dead_new});
      if (!durable_index.commit_segment(100, source) ||
          !durable_index.commit_segment(101, newer)) {
        std::exit(2);
      }
    }

    const pid_t child = ::fork();
    if (child < 0) std::exit(2);
    if (child == 0) {
      auto opened = index::DurableIndex::open(temporary.index_state());
      if (!opened) ::_exit(3);
      auto& durable_index = opened.value();
      auto opened_cleaner = cleaner::SegmentCleaner::open(
          temporary.segments(), temporary.cleaner_state(), durable_index);
      if (!opened_cleaner) ::_exit(4);
      AllowGate gate;
      static_cast<void>(opened_cleaner.value().clean(
          {100, 200}, gate,
          [cut](cleaner::CutPoint observed) {
            if (observed == cut) {
              ::_exit(90);
            }
            return false;
          }));
      ::_exit(5);
    }
    int child_status = 0;
    if (::waitpid(child, &child_status, 0) != child) std::exit(2);
    expect(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 90,
           "the child process crashes at the selected cleaner boundary");

    {
      auto reopened = index::DurableIndex::open(temporary.index_state());
      expect(static_cast<bool>(reopened),
             "the locator index replays after an injected crash");
      if (!reopened) continue;
      auto& durable_index = reopened.value();
      expect(reachable(durable_index, temporary.segments(), live_a) &&
                 reachable(durable_index, temporary.segments(), live_b) &&
                 reachable(durable_index, temporary.segments(), dead_new),
             "every record reachable before the crash remains reachable");

      auto restarted = cleaner::SegmentCleaner::open(
          temporary.segments(), temporary.cleaner_state(), durable_index);
      expect(static_cast<bool>(restarted),
             "the cleaner reopens its checksummed intent after a crash");
      if (!restarted) continue;
      AllowGate gate;
      if (cut == cleaner::CutPoint::intent_cleared) {
        expect(!restarted.value().pending(),
               "the final cut observes an already cleared intent");
      } else {
        auto resumed = restarted.value().resume(gate);
        expect(resumed && resumed.value().resumed && resumed.value().reclaimed,
               "restart idempotently completes the pending clean");
      }
      expect(!restarted.value().pending() &&
                 !std::filesystem::exists(
                     segment_path(temporary.segments(), 100)) &&
                 std::filesystem::exists(
                     segment_path(temporary.segments(), 200)) &&
                 !has_copy_temporary(temporary.segments(), 200) &&
                 reachable(durable_index, temporary.segments(), live_a) &&
                 reachable(durable_index, temporary.segments(), live_b) &&
                 reachable(durable_index, temporary.segments(), dead_new),
             "completion reclaims only the old segment and preserves data");
    }

    auto store = recovery::RestartStore::open(
        temporary.segments(), temporary.index_state());
    expect(store && store.value().read(live_a.first) &&
               store.value().read(live_a.first).value() == live_a.second &&
               store.value().read(live_b.first) &&
               store.value().read(live_b.first).value() == live_b.second &&
               store.value().read(dead_new.first) &&
               store.value().read(dead_new.first).value() == dead_new.second,
           "the normal recovery path accepts every completed crash case");
  }
}

void a_corrupt_intent_fails_closed() {
  TemporaryDirectory temporary;
  std::filesystem::create_directories(temporary.cleaner_state());
  const auto intent = temporary.cleaner_state() / "segment-cleaner.intent";
  const int descriptor =
      ::open(intent.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) std::exit(2);
  std::array<std::uint8_t, 160> corrupt{};
  corrupt[0] = 'X';
  if (::write(descriptor, corrupt.data(), corrupt.size()) !=
          static_cast<ssize_t>(corrupt.size()) ||
      ::fsync(descriptor) != 0) {
    std::exit(2);
  }
  ::close(descriptor);
  auto opened = index::DurableIndex::open(temporary.index_state());
  if (!opened) std::exit(2);
  auto result = cleaner::SegmentCleaner::open(
      temporary.segments(), temporary.cleaner_state(), opened.value());
  expect(!result && result.error().code == cleaner::CleanerErrc::corrupt_intent,
         "a corrupt restart intent blocks reclamation rather than guessing");
}

}  // namespace

int main() {
  crash_at_every_durable_cut();
  a_corrupt_intent_fails_closed();
  if (failures != 0) {
    std::cerr << failures << " cleaner fault assertion(s) failed\n";
    return 1;
  }
  return 0;
}
