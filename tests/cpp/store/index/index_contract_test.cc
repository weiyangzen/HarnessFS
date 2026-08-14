#include <harnessfs/store/index/index.hpp>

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
#include <vector>

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

namespace index = harnessfs::store::index;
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
    constexpr std::string_view value = "/tmp/hfs-index-contract-XXXXXX";
    std::copy(value.begin(), value.end(), pattern.begin());
    const char* path = ::mkdtemp(pattern.data());
    if (path == nullptr) std::exit(2);
    path_ = path;
  }
  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  [[nodiscard]] const std::filesystem::path& path() const { return path_; }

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

segment::RecordLocator record(std::uint8_t seed, std::uint32_t sequence) {
  const std::uint64_t header = segment::kSegmentHeaderSize + sequence * 512ULL;
  return {id(seed), header, header + segment::kRecordHeaderSize,
          static_cast<std::uint32_t>(31 + seed), sequence};
}

bool append_bytes(const std::filesystem::path& path, std::span<const std::uint8_t> bytes) {
  const int descriptor = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
  if (descriptor < 0) return false;
  const bool result = ::write(descriptor, bytes.data(), bytes.size()) ==
                          static_cast<ssize_t>(bytes.size()) &&
                      ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result;
}

bool flip(const std::filesystem::path& path, std::uint64_t offset) {
  const int descriptor = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (descriptor < 0) return false;
  std::uint8_t byte{};
  const bool result = ::pread(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
                      (byte ^= 0x40U, true) &&
                      ::pwrite(descriptor, &byte, 1, static_cast<off_t>(offset)) == 1 &&
                      ::fsync(descriptor) == 0;
  ::close(descriptor);
  return result;
}

void wal_checkpoint_and_crash_tail() {
  TemporaryDirectory temporary;
  const auto state = temporary.path() / "state";
  const auto first = record(1, 0);
  const auto replacement = record(1, 0);
  const auto second = record(2, 1);
  {
    auto opened = index::DurableIndex::open(state);
    expect(static_cast<bool>(opened), "fresh durable index opens");
    if (!opened) return;
    expect(static_cast<bool>(opened.value().commit_segment(7, std::span(&first, 1))),
           "first WAL transaction is durable");
    const std::array records{replacement, second};
    expect(static_cast<bool>(opened.value().commit_segment(8, records)),
           "cleaner replacement WAL transaction is durable");
    auto found = opened.value().lookup(first.id);
    expect(found && found.value().segment_id == 8,
           "higher immutable segment wins duplicate identity");
  }
  {
    auto replayed = index::DurableIndex::open(state);
    expect(replayed && replayed.value().size() == 2 &&
               replayed.value().open_info().wal_transactions_replayed == 2,
           "WAL replay recreates the exact visible index");
    if (!replayed) return;
    expect(static_cast<bool>(replayed.value().checkpoint()),
           "checkpoint publishes durably");
  }
  const auto third = record(3, 0);
  {
    auto restored = index::DurableIndex::open(state);
    expect(restored && restored.value().open_info().checkpoint_loaded &&
               restored.value().open_info().wal_transactions_replayed == 0,
           "clean restart restores the checkpoint without WAL work");
    if (!restored) return;
    expect(static_cast<bool>(restored.value().commit_segment(9, std::span(&third, 1))),
           "post-checkpoint WAL transaction commits");
  }
  const std::array<std::uint8_t, 11> torn{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  expect(append_bytes(state / "segment-index.wal", torn),
         "crash leaves a partial WAL header");
  auto crash_restart = index::DurableIndex::open(state);
  expect(crash_restart && crash_restart.value().size() == 3 &&
             crash_restart.value().open_info().checkpoint_loaded &&
             crash_restart.value().open_info().wal_transactions_replayed == 1 &&
             crash_restart.value().open_info().torn_wal_tail_discarded,
         "restart replays complete WAL records and discards only torn tail");
}

void corruption_and_limits_fail_closed() {
  TemporaryDirectory temporary;
  const auto checkpoint_state = temporary.path() / "checkpoint";
  const auto one = record(10, 0);
  {
    auto opened = index::DurableIndex::open(checkpoint_state);
    expect(opened && opened.value().commit_segment(10, std::span(&one, 1)) &&
               opened.value().checkpoint(),
           "checkpoint corruption fixture is written");
  }
  expect(flip(checkpoint_state / "segment-index.checkpoint", 64),
         "checkpoint payload is fault-injected");
  auto corrupt_checkpoint = index::DurableIndex::open(checkpoint_state);
  expect(!corrupt_checkpoint &&
             corrupt_checkpoint.error().code == index::IndexErrc::corrupt_checkpoint,
         "corrupt checkpoint is rejected rather than silently rebuilt");

  const auto wal_state = temporary.path() / "wal";
  {
    auto opened = index::DurableIndex::open(wal_state);
    expect(opened && opened.value().commit_segment(11, std::span(&one, 1)),
           "WAL corruption fixture is written");
  }
  expect(flip(wal_state / "segment-index.wal", 64), "WAL payload is fault-injected");
  auto corrupt_wal = index::DurableIndex::open(wal_state);
  expect(!corrupt_wal && corrupt_wal.error().code == index::IndexErrc::corrupt_wal,
         "fully present corrupt WAL transaction is rejected");

  index::IndexLimits limits;
  limits.maximum_entries = 1;
  auto bounded = index::DurableIndex::open(temporary.path() / "bounded", limits);
  const std::array records{record(20, 0), record(21, 1)};
  expect(static_cast<bool>(bounded), "bounded index opens");
  auto status = bounded ? bounded.value().commit_segment(20, records)
                        : index::Status{{index::IndexErrc::io_error, 0, 0}};
  expect(!status && status.error.code == index::IndexErrc::resource_limit,
         "entry allocation is bounded before WAL encoding");
}

}  // namespace

int main() {
  wal_checkpoint_and_crash_tail();
  corruption_and_limits_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " index contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "durable segment index contract passed\n";
  return 0;
}
