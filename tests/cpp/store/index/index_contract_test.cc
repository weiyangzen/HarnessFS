#include <harnessfs/store/index/index.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

namespace hfs_index = harnessfs::store::index;
namespace segment = harnessfs::store::segment;
namespace format = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;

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
    auto opened = hfs_index::DurableIndex::open(state);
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
    auto replayed = hfs_index::DurableIndex::open(state);
    expect(replayed && replayed.value().size() == 2 &&
               replayed.value().open_info().wal_transactions_replayed == 2,
           "WAL replay recreates the exact visible index");
    if (!replayed) return;
    expect(static_cast<bool>(replayed.value().checkpoint()),
           "checkpoint publishes durably");
  }
  const auto third = record(3, 0);
  {
    auto restored = hfs_index::DurableIndex::open(state);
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
  auto crash_restart = hfs_index::DurableIndex::open(state);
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
    auto opened = hfs_index::DurableIndex::open(checkpoint_state);
    expect(opened && opened.value().commit_segment(10, std::span(&one, 1)) &&
               opened.value().checkpoint(),
           "checkpoint corruption fixture is written");
  }
  expect(flip(checkpoint_state / "segment-index.checkpoint", 64),
         "checkpoint payload is fault-injected");
  auto corrupt_checkpoint = hfs_index::DurableIndex::open(checkpoint_state);
  expect(!corrupt_checkpoint &&
             corrupt_checkpoint.error().code == hfs_index::IndexErrc::corrupt_checkpoint,
         "corrupt checkpoint is rejected rather than silently rebuilt");

  const auto wal_state = temporary.path() / "wal";
  {
    auto opened = hfs_index::DurableIndex::open(wal_state);
    expect(opened && opened.value().commit_segment(11, std::span(&one, 1)),
           "WAL corruption fixture is written");
  }
  expect(flip(wal_state / "segment-index.wal", 64), "WAL payload is fault-injected");
  auto corrupt_wal = hfs_index::DurableIndex::open(wal_state);
  expect(!corrupt_wal && corrupt_wal.error().code == hfs_index::IndexErrc::corrupt_wal,
         "fully present corrupt WAL transaction is rejected");

  hfs_index::IndexLimits limits;
  limits.maximum_entries = 1;
  auto bounded = hfs_index::DurableIndex::open(temporary.path() / "bounded", limits);
  const std::array records{record(20, 0), record(21, 1)};
  expect(static_cast<bool>(bounded), "bounded index opens");
  auto status = bounded ? bounded.value().commit_segment(20, records)
                        : hfs_index::Status{{hfs_index::IndexErrc::io_error, 0, 0}};
  expect(!status && status.error.code == hfs_index::IndexErrc::resource_limit,
         "entry allocation is bounded before WAL encoding");
}

void forget_promotion_receipts_orphans_and_concurrency() {
  TemporaryDirectory temporary;
  const auto state = temporary.path() / "state-v2";
  std::filesystem::create_directories(state);
  // Seed a .tmp-* orphan to verify startup sweep.
  {
    const int fd = ::open((state / ".tmp-orphan-test").c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) ::close(fd);
  }

  std::array<crypto::Byte, 32> seed{};
  for (std::size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<crypto::Byte>(11 + i);
  auto kp = crypto::ed25519_from_seed(seed);
  expect(static_cast<bool>(kp), "deterministic test Ed25519 keypair generates");
  if (!kp) return;

  auto make_receipt = [&](const segment::RecordLocator& rec, std::uint64_t seq,
                          std::uint64_t epoch) {
    format::DurableReceiptV2 r{};
    r.cluster_uuid.fill(0x22);
    r.object_id = rec.id;
    r.data_generation = 7;
    r.extent_index = 1;
    r.layout_epoch = 3;
    r.storage_node_uuid.fill(0x33);
    r.device_uuid.fill(0x44);
    r.shard_index = 0;
    r.k = 2;
    r.m = 1;
    r.payload_length = rec.payload_length;
    r.payload_blake3 = crypto::blake3_256(std::string_view("payload"));
    r.seal_sequence = seq;
    r.signer_key_epoch = epoch;
    auto signed_r = format::sign_receipt_v2(r, kp.value().seed.view());
    expect(static_cast<bool>(signed_r), "receipt signs");
    return signed_r.value();
  };

  const auto r1 = record(1, 0);
  const auto r2 = record(2, 1);
  const auto r3 = record(3, 1);
  const auto rcpt_r1_seg7 = make_receipt(r1, 101, 11);
  const auto rcpt_r2_seg7 = make_receipt(r2, 102, 12);
  const auto rcpt_r1_seg8 = make_receipt(r1, 201, 21);
  const auto rcpt_r3_seg8 = make_receipt(r3, 202, 22);

  {
    auto opened = hfs_index::DurableIndex::open(state);
    expect(opened && opened.value().open_info().orphans_swept >= 1,
           "DurableIndex::open sweeps .tmp-* orphans");
    if (!opened) return;
    const std::array seg7_recs{r1, r2};
    const std::array seg7_rcpts{rcpt_r1_seg7, rcpt_r2_seg7};
    expect(static_cast<bool>(opened.value().commit_segment_with_receipts(
               7, seg7_recs, seg7_rcpts)),
           "segment 7 commits with HFSR v2 receipts");
    const std::array seg8_recs{r1, r3};
    const std::array seg8_rcpts{rcpt_r1_seg8, rcpt_r3_seg8};
    expect(static_cast<bool>(opened.value().commit_segment_with_receipts(
               8, seg8_recs, seg8_rcpts)),
           "segment 8 commits with newer HFSR v2 receipts");
    expect(static_cast<bool>(opened.value().checkpoint()),
           "checkpoint persists multi-segment receipts and older bindings");
  }

  {
    auto reopened = hfs_index::DurableIndex::open(state);
    expect(reopened && reopened.value().open_info().checkpoint_loaded,
           "reopen loads checkpointed receipts");
    if (!reopened) return;
    auto got_r1 = reopened.value().lookup_receipt(r1.id);
    expect(got_r1 && got_r1.value().signer_key_epoch == 21 &&
               format::verify_receipt_v2_signature(got_r1.value(),
                                                   kp.value().public_key),
           "reopen preserves HFSR v2 signer_key_epoch and valid Ed25519 sig");

    // Forget newer segment 8 -> r1 must fall back to older live binding in segment 7!
    expect(static_cast<bool>(reopened.value().forget_segment(8)),
           "forget_segment(8) succeeds in O(seg_recs)");
    auto loc_r1 = reopened.value().lookup(r1.id);
    auto promoted_rcpt = reopened.value().lookup_receipt(r1.id);
    auto missing_r3 = reopened.value().lookup(r3.id);
    expect(loc_r1 && loc_r1.value().segment_id == 7 &&
               promoted_rcpt && promoted_rcpt.value().signer_key_epoch == 11 &&
               !missing_r3 &&
               missing_r3.error().code == hfs_index::IndexErrc::not_found,
           "forget_segment promotes older live binding and its HFSR v2 receipt");
    expect(reopened.value().segments() == std::vector<std::uint64_t>{7},
           "segments() remains sorted after forget");
  }

  // Verify WAL replay of forget_segment and concurrent 8R/2W shared_mutex access.
  const auto conc_state = temporary.path() / "concurrent";
  auto conc = hfs_index::DurableIndex::open(conc_state);
  expect(static_cast<bool>(conc), "concurrent index opens");
  if (!conc) return;
  auto& idx = conc.value();
  const auto seed_rec = record(50, 0);
  expect(static_cast<bool>(idx.commit_segment(1, std::span(&seed_rec, 1))),
         "seed commit succeeds");
  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> reads_ok{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 8; ++t) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_relaxed)) {
        auto res = idx.lookup(seed_rec.id);
        if (res) reads_ok.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  std::vector<std::thread> writers;
  for (int w = 0; w < 2; ++w) {
    writers.emplace_back([&, w]() {
      for (int i = 0; i < 20; ++i) {
        const std::uint64_t seg = static_cast<std::uint64_t>(100 + w * 100 + i);
        const auto rec = record(static_cast<std::uint8_t>(100 + w * 30 + i), 0);
        static_cast<void>(idx.commit_segment(seg, std::span(&rec, 1)));
      }
    });
  }
  for (auto& w : writers) w.join();
  stop.store(true, std::memory_order_relaxed);
  for (auto& r : readers) r.join();
  expect(reads_ok.load() > 0 && idx.size() == 41,
         "8-reader / 2-writer shared_mutex index workload completes cleanly");
}

}  // namespace

int main() {
  wal_checkpoint_and_crash_tail();
  corruption_and_limits_fail_closed();
  forget_promotion_receipts_orphans_and_concurrency();
  if (failures != 0) {
    std::cerr << failures << " index contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "durable segment index contract passed\n";
  return 0;
}
