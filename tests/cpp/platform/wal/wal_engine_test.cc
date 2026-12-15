#include "harnessfs/platform/wal/wal.hpp"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
namespace wal = harnessfs::platform::wal;

namespace {

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": "   \
                << #cond << "\n";                                              \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

struct TempDir {
  fs::path path;
  explicit TempDir(std::string_view prefix) {
    auto rnd = wal::csprng_temp_name("test");
    CHECK(rnd.has_value());
    path = fs::temp_directory_path() /
           (std::string(prefix) + "_" + rnd.value().substr(10, 16));
    std::error_code ec;
    fs::remove_all(path, ec);
    CHECK(fs::create_directories(path, ec));
  }
  ~TempDir() {
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(path, ec);
         it != fs::recursive_directory_iterator(); ++it) {
      std::error_code pec;
      fs::permissions(it->path(), fs::perms::owner_all, pec);
    }
    fs::remove_all(path, ec);
  }
};

std::vector<std::byte> to_bytes(std::string_view sv) {
  std::vector<std::byte> out(sv.size());
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<std::byte>(sv[i]);
  }
  return out;
}

std::string to_string_bytes(std::span<const std::byte> data) {
  std::string out(data.size(), '\0');
  for (std::size_t i = 0; i < data.size(); ++i) {
    out[i] = static_cast<char>(data[i]);
  }
  return out;
}

void write_raw_file(const fs::path& p, std::span<const std::byte> data) {
  const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  CHECK(fd >= 0);
  CHECK(wal::write_all(fd, data).ok());
  CHECK(::close(fd) == 0);
}

std::vector<std::byte> read_raw_file(const fs::path& p) {
  const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  CHECK(fd >= 0);
  auto sz = wal::regular_file_size(fd);
  CHECK(sz.has_value());
  std::vector<std::byte> out(static_cast<std::size_t>(sz.value()));
  CHECK(wal::pread_all(fd, out, 0).ok());
  CHECK(::close(fd) == 0);
  return out;
}

void flip_byte_at(const fs::path& p, std::uint64_t offset) {
  const int fd = ::open(p.c_str(), O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0);
  std::byte b{0};
  CHECK(wal::pread_all(fd, std::span<std::byte>(&b, 1), offset).ok());
  b ^= std::byte{0x5a};
  CHECK(wal::pwrite_all(fd, std::span<const std::byte>(&b, 1), offset).ok());
  CHECK(::close(fd) == 0);
}

void test_endian_helpers() {
  std::array<std::byte, 16> buf{};
  wal::encode_le16(buf, 0, 0x1234u);
  wal::encode_le32(buf, 2, 0x89abcdefu);
  wal::encode_le64(buf, 6, 0x0123456789abcdefull);
  CHECK(wal::decode_le16(buf, 0) == 0x1234u);
  CHECK(wal::decode_le32(buf, 2) == 0x89abcdefu);
  CHECK(wal::decode_le64(buf, 6) == 0x0123456789abcdefull);
}

void test_symlink_and_special_files() {
  TempDir tmp("hfs_wal_sym");
  const fs::path real_dir = tmp.path / "real_dir";
  CHECK(fs::create_directory(real_dir));
  const fs::path sym_dir = tmp.path / "sym_dir";
  fs::create_symlink(real_dir, sym_dir);

  // Reject symlinked directory, including trailing-slash variant.
  auto d1 = wal::open_directory_nofollow(sym_dir, false);
  CHECK(!d1 && d1.error().code == wal::WalErrc::symlink_rejected);
  auto d2 = wal::open_directory_nofollow(sym_dir.string() + "/", true);
  CHECK(!d2 && d2.error().code == wal::WalErrc::symlink_rejected);
  auto d2b = wal::open_directory_nofollow(sym_dir.string() + "/.", true);
  CHECK(!d2b && d2b.error().code == wal::WalErrc::symlink_rejected);
  auto w_sym = wal::WalLog::open(sym_dir.string() + "/./");
  CHECK(!w_sym && w_sym.error().code == wal::WalErrc::symlink_rejected);
  CHECK(wal::normalize_dir_path("./.") == ".");
  CHECK(wal::normalize_dir_path("/./") == "/");

  // Regular file in place of directory -> not_a_directory.
  const fs::path reg_as_dir = tmp.path / "not_a_dir";
  write_raw_file(reg_as_dir, to_bytes("abc"));
  auto d3 = wal::open_directory_nofollow(reg_as_dir, true);
  CHECK(!d3 && d3.error().code == wal::WalErrc::not_a_directory);

  // Symlinked wal.lock / wal.log / checkpoint.bin -> symlink_rejected.
  const fs::path target_file = tmp.path / "outside.dat";
  write_raw_file(target_file, to_bytes("outside"));

  const fs::path lock_sym_dir = tmp.path / "lock_sym";
  CHECK(fs::create_directory(lock_sym_dir));
  fs::create_symlink(target_file, lock_sym_dir / "wal.lock");
  auto w_lock_sym = wal::WalLog::open(lock_sym_dir);
  CHECK(!w_lock_sym && w_lock_sym.error().code == wal::WalErrc::symlink_rejected);

  const fs::path log_sym_dir = tmp.path / "log_sym";
  CHECK(fs::create_directory(log_sym_dir));
  fs::create_symlink(target_file, log_sym_dir / "wal.log");
  auto w_log_sym = wal::WalLog::open(log_sym_dir);
  CHECK(!w_log_sym && w_log_sym.error().code == wal::WalErrc::symlink_rejected);

  const fs::path ckpt_sym_dir = tmp.path / "ckpt_sym";
  CHECK(fs::create_directory(ckpt_sym_dir));
  fs::create_symlink(target_file, ckpt_sym_dir / "checkpoint.bin");
  auto ck_res = wal::CheckpointStore::open(ckpt_sym_dir);
  CHECK(ck_res.has_value());
  auto ck_load = ck_res.value()->load();
  CHECK(!ck_load && ck_load.error().code == wal::WalErrc::symlink_rejected);

  // FIFO at wal.log and checkpoint.bin must fail fast without blocking.
  const fs::path fifo_dir = tmp.path / "fifo_dir";
  CHECK(fs::create_directory(fifo_dir));
  CHECK(::mkfifo((fifo_dir / "wal.log").c_str(), 0600) == 0);
  auto w_fifo = wal::WalLog::open(fifo_dir);
  CHECK(!w_fifo && w_fifo.error().code == wal::WalErrc::not_a_regular_file);

  CHECK(::mkfifo((fifo_dir / "checkpoint.bin").c_str(), 0600) == 0);
  auto ck_fifo = wal::CheckpointStore::open(fifo_dir);
  CHECK(ck_fifo.has_value());
  auto ck_fifo_load = ck_fifo.value()->load();
  CHECK(!ck_fifo_load &&
        ck_fifo_load.error().code == wal::WalErrc::not_a_regular_file);
}

void test_flock_and_lock_stability() {
  TempDir tmp("hfs_wal_lock");
  const fs::path dir = tmp.path / "store";

  auto w1 = wal::WalLog::open(dir);
  CHECK(w1.has_value());

  // Non-blocking exclusive open on same dir in same process must return lock_busy.
  wal::WalOptions nb_opts;
  nb_opts.lock_mode = wal::LockMode::exclusive_nonblocking;
  auto w2 = wal::WalLog::open(dir, nb_opts);
  CHECK(!w2 && w2.error().code == wal::WalErrc::lock_busy);

  // Resetting for checkpoint keeps wal.lock pinned and exclusive.
  CHECK(w1.value()->append(1, "before_reset").has_value());
  CHECK(w1.value()->reset_for_checkpoint(1).ok());
  auto w2_after_reset = wal::WalLog::open(dir, nb_opts);
  CHECK(!w2_after_reset &&
        w2_after_reset.error().code == wal::WalErrc::lock_busy);

  // Blocking lock waits until w1 releases.
  std::atomic<bool> acquired{false};
  std::thread waiter([&]() {
    wal::WalOptions b_opts;
    b_opts.lock_mode = wal::LockMode::exclusive_blocking;
    auto w3 = wal::WalLog::open(dir, b_opts);
    CHECK(w3.has_value());
    acquired.store(true);
    CHECK(w3.value()->close().ok());
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  CHECK(!acquired.load());
  CHECK(w1.value()->close().ok());
  waiter.join();
  CHECK(acquired.load());

  // Shared locks allow multiple readers, block exclusive non-blocking.
  auto dir_fd = wal::open_directory_nofollow(dir, false);
  CHECK(dir_fd.has_value());
  auto sh1 = wal::FileLock::acquire(dir_fd.value().get(), "shared.lock",
                                    wal::LockMode::shared_nonblocking);
  auto sh2 = wal::FileLock::acquire(dir_fd.value().get(), "shared.lock",
                                    wal::LockMode::shared_blocking);
  CHECK(sh1.has_value() && sh2.has_value());
  auto ex_nb = wal::FileLock::acquire(dir_fd.value().get(), "shared.lock",
                                      wal::LockMode::exclusive_nonblocking);
  CHECK(!ex_nb && ex_nb.error().code == wal::WalErrc::lock_busy);
}

void test_csprng_and_orphan_sweep() {
  std::set<std::string> seen;
  for (int i = 0; i < 1000; ++i) {
    auto name = wal::csprng_temp_name("ckpt");
    CHECK(name.has_value());
    const std::string& s = name.value();
    CHECK(s.size() == 5 + 4 + 1 + 32);
    CHECK(s.rfind(".tmp-ckpt-", 0) == 0);
    for (std::size_t j = 10; j < s.size(); ++j) {
      const char c = s[j];
      CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }
    CHECK(seen.insert(s).second);
  }

  TempDir tmp("hfs_wal_orphan");
  const fs::path dir = tmp.path / "wal";
  CHECK(fs::create_directory(dir));
  const fs::path sentinel = tmp.path / "sentinel.txt";
  write_raw_file(sentinel, to_bytes("keep_me_intact"));
  const fs::path keep_file = dir / "keep.dat";
  write_raw_file(keep_file, to_bytes("keep_in_dir"));

  const fs::path orphan_ro = dir / ".tmp-ckpt-deadbeef";
  write_raw_file(orphan_ro, to_bytes("orphan1"));
  CHECK(::chmod(orphan_ro.c_str(), 0444) == 0);

  const fs::path orphan_zero = dir / ".tmp-sb-cafebabe";
  write_raw_file(orphan_zero, to_bytes("orphan2"));
  CHECK(::chmod(orphan_zero.c_str(), 0000) == 0);

  const fs::path orphan_sym = dir / ".tmp-sym-1234";
  fs::create_symlink(sentinel, orphan_sym);

  auto w = wal::WalLog::open(dir);
  CHECK(w.has_value());
  CHECK(w.value()->recovery_info().orphans_swept == 3);
  CHECK(!fs::exists(orphan_ro));
  CHECK(!fs::exists(orphan_zero));
  CHECK(fs::symlink_status(orphan_sym).type() == fs::file_type::not_found);
  CHECK(fs::exists(keep_file));
  CHECK(to_string_bytes(read_raw_file(sentinel)) == "keep_me_intact");
  CHECK(w.value()->close().ok());

  // Unexpected .tmp-* directory must fail closed.
  CHECK(fs::create_directory(dir / ".tmp-unexpected-dir"));
  auto w_bad = wal::WalLog::open(dir);
  CHECK(!w_bad && w_bad.error().code == wal::WalErrc::io_error);
}

void test_torn_tail_and_corruption_matrix() {
  // 1. Short file header (< 64B) fails closed.
  {
    TempDir tmp("hfs_wal_shorthdr");
    const fs::path dir = tmp.path / "wal";
    auto w = wal::WalLog::open(dir);
    CHECK(w.has_value());
    CHECK(w.value()->close().ok());
    CHECK(::truncate((dir / "wal.log").c_str(), 40) == 0);
    auto w2 = wal::WalLog::open(dir);
    CHECK(!w2 && w2.error().code == wal::WalErrc::corrupt_wal);
  }

  // 2. Partial frame header at EOF (1B, 16B, 31B), partial payload, partial
  //    trailer, and preallocated zero tail all truncate cleanly.
  auto make_three_records = [](const fs::path& dir) -> std::vector<std::uint64_t> {
    auto w = wal::WalLog::open(dir);
    CHECK(w.has_value());
    std::vector<std::uint64_t> offsets;
    for (int i = 0; i < 3; ++i) {
      auto r = w.value()->append(10 + static_cast<std::uint32_t>(i),
                                 "payload_" + std::to_string(i));
      CHECK(r.has_value());
      offsets.push_back(r.value().file_offset);
    }
    offsets.push_back(w.value()->file_size());
    CHECK(w.value()->close().ok());
    return offsets;
  };

  for (std::uint64_t extra : {1ull, 16ull, 31ull,
                              wal::kWalFrameHeaderBytes + 3ull,
                              wal::kWalFrameHeaderBytes + 9ull + 20ull}) {
    TempDir tmp("hfs_wal_torn");
    const fs::path dir = tmp.path / "wal";
    auto offs = make_three_records(dir);
    // Truncate inside record 3 (starting at offs[2]).
    const std::uint64_t rec3_size = offs[3] - offs[2];
    if (extra >= rec3_size) {
      continue;
    }
    CHECK(::truncate((dir / "wal.log").c_str(),
                     static_cast<off_t>(offs[2] + extra)) == 0);

    std::vector<std::string> replayed;
    auto w2 = wal::WalLog::open(
        dir, wal::WalOptions{},
        [&](const wal::WalRecordView& rec) {
          replayed.push_back(to_string_bytes(rec.payload));
          return wal::Status::success();
        });
    CHECK(w2.has_value());
    CHECK(w2.value()->recovery_info().torn_tail_truncated);
    CHECK(w2.value()->recovery_info().valid_records == 2);
    CHECK(w2.value()->file_size() == offs[2]);
    CHECK(replayed.size() == 2);
    CHECK(replayed[0] == "payload_0" && replayed[1] == "payload_1");
    // Can continue appending at LSN 3.
    auto r3 = w2.value()->append(99, "new_3");
    CHECK(r3.has_value() && r3.value().lsn == 3);
    CHECK(w2.value()->close().ok());
  }

  // 3. Preallocated all-zero tail at EOF truncates cleanly.
  {
    TempDir tmp("hfs_wal_zeros");
    const fs::path dir = tmp.path / "wal";
    auto offs = make_three_records(dir);
    CHECK(::truncate((dir / "wal.log").c_str(),
                     static_cast<off_t>(offs[3] + 4096)) == 0);
    auto w2 = wal::WalLog::open(dir);
    CHECK(w2.has_value());
    CHECK(w2.value()->recovery_info().torn_tail_truncated);
    CHECK(w2.value()->recovery_info().valid_records == 3);
    CHECK(w2.value()->file_size() == offs[3]);
    CHECK(w2.value()->close().ok());
  }

  // 4. Mid-log corruption (frame 1 header, frame 1 payload, frame 1 trailer) fails closed.
  for (std::uint64_t delta : {2ull, wal::kWalFrameHeaderBytes + 2ull,
                              wal::kWalFrameHeaderBytes + 9ull + 10ull}) {
    TempDir tmp("hfs_wal_midcorrupt");
    const fs::path dir = tmp.path / "wal";
    auto offs = make_three_records(dir);
    flip_byte_at(dir / "wal.log", offs[0] + delta);
    auto w2 = wal::WalLog::open(dir);
    CHECK(!w2 && w2.error().code == wal::WalErrc::corrupt_wal);
  }

  // 5. Complete-frame tail bit-rot fails closed under strict_structural_tail,
  //    truncates under salvage_corrupt_tail.
  {
    TempDir tmp("hfs_wal_tailrot");
    const fs::path dir = tmp.path / "wal";
    auto offs = make_three_records(dir);
    flip_byte_at(dir / "wal.log", offs[2] + wal::kWalFrameHeaderBytes + 1);

    auto w_strict = wal::WalLog::open(dir);
    CHECK(!w_strict && w_strict.error().code == wal::WalErrc::corrupt_wal);

    wal::WalOptions salvage_opts;
    salvage_opts.recovery_policy = wal::RecoveryPolicy::salvage_corrupt_tail;
    auto w_salvage = wal::WalLog::open(dir, salvage_opts);
    CHECK(w_salvage.has_value());
    CHECK(w_salvage.value()->recovery_info().torn_tail_truncated);
    CHECK(w_salvage.value()->recovery_info().valid_records == 2);
    CHECK(w_salvage.value()->close().ok());
  }

  // 6. Write-fault injection triggers wal_poisoned and cleans partial tail.
  {
    TempDir tmp("hfs_wal_poison");
    const fs::path dir = tmp.path / "wal";
    wal::WalOptions opts;
    bool fail_sync = false;
    opts.fault_hooks.on_before_sync = [&]() {
      if (fail_sync) {
        return wal::Status::failure(wal::WalErrc::io_error, EIO,
                                    "injected sync failure");
      }
      return wal::Status::success();
    };
    auto w = wal::WalLog::open(dir, opts);
    CHECK(w.has_value());
    CHECK(w.value()->append(1, "ok_entry").has_value());
    const std::uint64_t good_size = w.value()->file_size();

    fail_sync = true;
    auto bad = w.value()->append(2, "should_fail");
    CHECK(!bad && bad.error().code == wal::WalErrc::io_error);
    CHECK(!w.value()->is_healthy());
    CHECK(w.value()->file_size() == good_size);

    fail_sync = false;
    auto poisoned = w.value()->append(3, "after_poison");
    CHECK(!poisoned && poisoned.error().code == wal::WalErrc::wal_poisoned);
    CHECK(w.value()->close().ok());

    auto w2 = wal::WalLog::open(dir);
    CHECK(w2.has_value());
    CHECK(w2.value()->last_lsn() == 1);
    CHECK(w2.value()->close().ok());
  }

  // 6b. Write-fault on_before_pwrite also triggers wal_poisoned cleanly.
  {
    TempDir tmp("hfs_wal_pwrite_poison");
    const fs::path dir = tmp.path / "wal";
    wal::WalOptions opts;
    bool fail_pw = false;
    opts.fault_hooks.on_before_pwrite = [&]() {
      if (fail_pw) {
        return wal::Status::failure(wal::WalErrc::io_error, EIO,
                                    "injected pwrite failure");
      }
      return wal::Status::success();
    };
    auto w = wal::WalLog::open(dir, opts);
    CHECK(w.has_value());
    CHECK(w.value()->append(1, "live_1").has_value());
    std::size_t live_count = 0;
    CHECK(w.value()
              ->replay([&](const wal::WalRecordView& rec) {
                ++live_count;
                CHECK(rec.lsn == 1);
                return wal::Status::success();
              })
              .ok());
    CHECK(live_count == 1);
    fail_pw = true;
    auto bad = w.value()->append(2, "pw_fail");
    CHECK(!bad && bad.error().code == wal::WalErrc::io_error);
    auto poisoned = w.value()->append(3, "pw_poisoned");
    CHECK(!poisoned && poisoned.error().code == wal::WalErrc::wal_poisoned);
    CHECK(w.value()->close().ok());
  }

  // 7. truncate_suffix and reset_for_checkpoint.
  {
    TempDir tmp("hfs_wal_trunc_reset");
    const fs::path dir = tmp.path / "wal";
    auto w = wal::WalLog::open(dir);
    CHECK(w.has_value());
    for (int i = 1; i <= 5; ++i) {
      CHECK(w.value()->append(1, "r" + std::to_string(i)).has_value());
    }
    CHECK(w.value()->truncate_suffix(2).ok());
    CHECK(w.value()->last_lsn() == 2);
    auto r3 = w.value()->append(1, "r3_new");
    CHECK(r3.has_value() && r3.value().lsn == 3);

    CHECK(w.value()->reset_for_checkpoint(100).ok());
    CHECK(w.value()->wal_generation() == 2);
    CHECK(w.value()->last_lsn() == 100);
    auto r101 = w.value()->append(2, "post_ckpt");
    CHECK(r101.has_value() && r101.value().lsn == 101);
    CHECK(w.value()->close().ok());

    std::vector<std::uint64_t> lsns;
    auto w2 = wal::WalLog::open(
        dir, wal::WalOptions{}, [&](const wal::WalRecordView& rec) {
          lsns.push_back(rec.lsn);
          return wal::Status::success();
        });
    CHECK(w2.has_value());
    CHECK(lsns == std::vector<std::uint64_t>({101}));
    CHECK(w2.value()->close().ok());
  }
}

void test_group_commit_and_full_barrier() {
  TempDir tmp("hfs_wal_gc");
  const fs::path dir = tmp.path / "wal";
  wal::WalOptions opts;
  opts.group_commit.mode = wal::CoalesceMode::adaptive;
  opts.group_commit.min_window_us = 50;
  opts.group_commit.max_window_us = 200;
  auto w = wal::WalLog::open(dir, opts);
  CHECK(w.has_value());

  constexpr int kThreads = 12;
  constexpr int kPerThread = 60;
  std::vector<std::thread> threads;
  std::vector<std::vector<std::uint64_t>> thread_lsns(kThreads);

  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < kPerThread; ++i) {
        const std::string payload =
            "t=" + std::to_string(t) + ",i=" + std::to_string(i);
        auto res = w.value()->append(static_cast<std::uint32_t>(t + 1), payload);
        CHECK(res.has_value());
        thread_lsns[t].push_back(res.value().lsn);
      }
    });
  }
  for (auto& th : threads) {
    th.join();
  }

  const auto st = w.value()->stats();
  CHECK(st.total_entries == kThreads * kPerThread);
  CHECK(st.total_batches < st.total_entries);
  CHECK(st.max_batch_entries_seen >= 2);
  CHECK(st.current_window_us >= 50 && st.current_window_us <= 200);
  CHECK(w.value()->last_lsn() == kThreads * kPerThread);

  // Also test append_batch atomicity.
  const auto p1 = to_bytes("batch_a");
  const auto p2 = to_bytes("batch_b");
  const std::array<wal::WalWriteRequest, 2> batch_reqs{
      wal::WalWriteRequest{77, p1},
      wal::WalWriteRequest{78, p2},
  };
  auto bret = w.value()->append_batch(batch_reqs);
  CHECK(bret.has_value() && bret.value().size() == 2);
  CHECK(bret.value()[0].lsn + 1 == bret.value()[1].lsn);
  CHECK(w.value()->close().ok());

  // Reopen and verify contiguous LSNs and chain integrity.
  std::uint64_t count = 0;
  auto w2 = wal::WalLog::open(
      dir, wal::WalOptions{}, [&](const wal::WalRecordView& rec) {
        ++count;
        CHECK(rec.lsn == count);
        return wal::Status::success();
      });
  CHECK(w2.has_value());
  CHECK(count == kThreads * kPerThread + 2);
  CHECK(w2.value()->close().ok());

  // Full barrier smoke test (F_FULLFSYNC on Apple).
  const fs::path fb_dir = tmp.path / "full_barrier";
  wal::WalOptions fb_opts;
  fb_opts.sync_mode = wal::SyncMode::full_barrier;
  auto w_fb = wal::WalLog::open(fb_dir, fb_opts);
  CHECK(w_fb.has_value());
  CHECK(w_fb.value()->append(1, "full_barrier_ok").has_value());
  CHECK(w_fb.value()->close().ok());
}

void test_dual_slot_superblock() {
  TempDir tmp("hfs_wal_sb");
  const fs::path dir = tmp.path / "sb";

  {
    auto sb = wal::DualSlotSuperblock::open(dir);
    CHECK(sb.has_value());
    auto initial = sb.value()->load();
    CHECK(initial.has_value() && !initial.value().has_value());

    for (std::uint64_t gen = 1; gen <= 5; ++gen) {
      auto committed =
          sb.value()->commit(gen, "sb_payload_gen_" + std::to_string(gen));
      CHECK(committed.has_value());
      CHECK(committed.value().generation == gen);
      CHECK(committed.value().active_slot == ((gen - 1) % 2));
    }

    auto stale = sb.value()->commit(5, "stale");
    CHECK(!stale && stale.error().code == wal::WalErrc::stale_generation);
    CHECK(sb.value()->close().ok());
  }

  // Both valid -> selects gen=5 (slot 0).
  {
    auto sb = wal::DualSlotSuperblock::open(dir);
    CHECK(sb.has_value());
    auto loaded = sb.value()->load();
    CHECK(loaded.has_value() && loaded.value().has_value());
    CHECK(loaded.value()->generation == 5);
    CHECK(loaded.value()->active_slot == 0);
    CHECK(!loaded.value()->fallback_used);
    CHECK(to_string_bytes(loaded.value()->payload) == "sb_payload_gen_5");
    CHECK(sb.value()->close().ok());
  }

  // Corrupt active slot A -> falls back to slot B (gen=4), and commit(6) repairs A!
  flip_byte_at(dir / "superblock.a", wal::kSuperblockHeaderBytes + 2);
  {
    auto sb = wal::DualSlotSuperblock::open(dir);
    CHECK(sb.has_value());
    auto loaded = sb.value()->load();
    CHECK(loaded.has_value() && loaded.value().has_value());
    CHECK(loaded.value()->generation == 4);
    CHECK(loaded.value()->active_slot == 1);
    CHECK(loaded.value()->fallback_used);
    CHECK(loaded.value()->corrupt_slot == std::optional<std::uint32_t>(0));
    CHECK(to_string_bytes(loaded.value()->payload) == "sb_payload_gen_4");

    auto repaired = sb.value()->commit(6, "sb_payload_gen_6");
    CHECK(repaired.has_value());
    CHECK(repaired.value().active_slot == 0);
    CHECK(sb.value()->close().ok());
  }

  // Corrupt slot B while slot A is valid -> falls back to slot A.
  flip_byte_at(dir / "superblock.b", wal::kSuperblockHeaderBytes + 2);
  {
    auto sb = wal::DualSlotSuperblock::open(dir);
    CHECK(sb.has_value());
    auto loaded = sb.value()->load();
    CHECK(loaded.has_value() && loaded.value().has_value());
    CHECK(loaded.value()->generation == 6);
    CHECK(loaded.value()->active_slot == 0);
    CHECK(loaded.value()->fallback_used);
    CHECK(loaded.value()->corrupt_slot == std::optional<std::uint32_t>(1));
    CHECK(sb.value()->close().ok());
  }

  // Symlinked slot B -> falls back to slot A (gen=6).
  CHECK(fs::remove(dir / "superblock.b"));
  fs::create_symlink(dir / "superblock.a", dir / "superblock.b");
  {
    auto sb = wal::DualSlotSuperblock::open(dir);
    CHECK(sb.has_value());
    auto loaded = sb.value()->load();
    CHECK(loaded.has_value() && loaded.value().has_value());
    CHECK(loaded.value()->generation == 6);
    CHECK(loaded.value()->active_slot == 0);
    CHECK(loaded.value()->fallback_used);
    CHECK(loaded.value()->corrupt_slot == std::optional<std::uint32_t>(1));
    CHECK(sb.value()->close().ok());
  }

  // Corrupt BOTH slots -> fails closed with corrupt_superblock.
  flip_byte_at(dir / "superblock.a", 10);
  auto sb_fail = wal::DualSlotSuperblock::open(dir);
  CHECK(!sb_fail && sb_fail.error().code == wal::WalErrc::corrupt_superblock);

  // Single slot corrupt + other missing -> fails closed.
  const fs::path dir2 = tmp.path / "sb_one_corrupt_one_missing";
  {
    auto sb = wal::DualSlotSuperblock::open(dir2);
    CHECK(sb.has_value());
    CHECK(sb.value()->commit(1, "only_a").has_value());
    CHECK(sb.value()->close().ok());
  }
  flip_byte_at(dir2 / "superblock.a", 10);
  auto sb_fail2 = wal::DualSlotSuperblock::open(dir2);
  CHECK(!sb_fail2 && sb_fail2.error().code == wal::WalErrc::corrupt_superblock);

  // Equal generation across A and B with conflicting payloads -> fails closed.
  const fs::path dir3a = tmp.path / "sb_conflict_a";
  const fs::path dir3b = tmp.path / "sb_conflict_b";
  {
    auto sba = wal::DualSlotSuperblock::open(dir3a);
    auto sbb = wal::DualSlotSuperblock::open(dir3b);
    CHECK(sba.has_value() && sbb.has_value());
    CHECK(sba.value()->commit(1, "alpha1").has_value());
    CHECK(sba.value()->commit(2, "alpha2").has_value());
    CHECK(sba.value()->commit(3, "alpha3").has_value());  // gen 3 in slot A
    CHECK(sbb.value()->commit(1, "beta1").has_value());
    CHECK(sbb.value()->commit(3, "beta3").has_value());   // gen 3 in slot B
    CHECK(sba.value()->close().ok());
    CHECK(sbb.value()->close().ok());
  }
  fs::copy_file(dir3b / "superblock.b", dir3a / "superblock.b",
                fs::copy_options::overwrite_existing);
  auto sb_conflict = wal::DualSlotSuperblock::open(dir3a);
  CHECK(!sb_conflict &&
        sb_conflict.error().code == wal::WalErrc::corrupt_superblock);
}

void test_checkpoint_store() {
  TempDir tmp("hfs_wal_ckpt");
  const fs::path dir = tmp.path / "ckpt";

  auto ck = wal::CheckpointStore::open(dir);
  CHECK(ck.has_value());
  auto ex0 = ck.value()->exists();
  CHECK(ex0.has_value() && !ex0.value());
  auto ld0 = ck.value()->load();
  CHECK(ld0.has_value() && !ld0.value().has_value());

  std::vector<std::byte> big_payload(64 * 1024);
  for (std::size_t i = 0; i < big_payload.size(); ++i) {
    big_payload[i] = static_cast<std::byte>((i * 31u + 7u) & 0xffu);
  }
  CHECK(ck.value()->store(4200, 7, big_payload).ok());

  auto ex1 = ck.value()->exists();
  CHECK(ex1.has_value() && ex1.value());
  auto ld1 = ck.value()->load();
  CHECK(ld1.has_value() && ld1.value().has_value());
  CHECK(ld1.value()->lsn == 4200);
  CHECK(ld1.value()->epoch == 7);
  CHECK(ld1.value()->payload == big_payload);

  // Corrupt payload -> fails closed.
  flip_byte_at(dir / "checkpoint.bin", wal::kCheckpointHeaderBytes + 123);
  auto ld_bad = ck.value()->load();
  CHECK(!ld_bad && ld_bad.error().code == wal::WalErrc::corrupt_checkpoint);

  // OOM-bomb forged payload_len (1 GiB on tiny file) rejected without OOM.
  std::array<std::byte, wal::kCheckpointHeaderBytes + 16> bomb{};
  bomb[0] = std::byte{'H'};
  bomb[1] = std::byte{'F'};
  bomb[2] = std::byte{'C'};
  bomb[3] = std::byte{'P'};
  wal::encode_le16(bomb, 4, wal::kCheckpointFormatVersion);
  wal::encode_le64(bomb, 8, 1);
  wal::encode_le64(bomb, 16, 1);
  wal::encode_le64(bomb, 24, 1ull << 30);
  write_raw_file(dir / "checkpoint.bin", bomb);
  auto ld_bomb = ck.value()->load();
  CHECK(!ld_bomb && ld_bomb.error().code == wal::WalErrc::corrupt_checkpoint);

  CHECK(ck.value()->remove().ok());
  auto ex2 = ck.value()->exists();
  CHECK(ex2.has_value() && !ex2.value());
  CHECK(ck.value()->close().ok());
}

void test_edge_and_concurrent_replay() {
  TempDir tmp("hfs_wal_edge");
  wal::WalOptions max_opts;
  max_opts.initial_base_lsn = UINT64_MAX;
  auto w_max = wal::WalLog::open(tmp.path / "max_lsn", max_opts);
  CHECK(!w_max && w_max.error().code == wal::WalErrc::invalid_argument);

  const fs::path ro_dir = tmp.path / "unlocked";
  CHECK(fs::create_directory(ro_dir));
  const fs::path tmp_keep = ro_dir / ".tmp-sb-keep";
  write_raw_file(tmp_keep, to_bytes("staging"));
  wal::SuperblockOptions sb_ro; sb_ro.acquire_lock = false;
  wal::CheckpointOptions ck_ro; ck_ro.acquire_lock = false;
  CHECK(wal::DualSlotSuperblock::open(ro_dir, sb_ro).has_value() && fs::exists(tmp_keep));
  CHECK(wal::CheckpointStore::open(ro_dir, ck_ro).has_value() && fs::exists(tmp_keep));

  {
    wal::WalOptions opts;
    opts.group_commit = {wal::CoalesceMode::always_wait_window, 2000, 2000, 25, 256, 4096};
    std::atomic<bool> boom{false};
    opts.fault_hooks.on_before_pwrite = [&]() -> wal::Status {
      if (boom.load()) throw std::runtime_error("injected");
      return wal::Status::success();
    };
    auto w = wal::WalLog::open(tmp.path / "exc", opts);
    CHECK(w.has_value());
    auto rmax = w.value()->reset_for_checkpoint(UINT64_MAX);
    CHECK(!rmax && rmax.error().code == wal::WalErrc::invalid_argument && w.value()->is_healthy());
    boom.store(true);
    bool threw = false;
    std::thread t1([&]() {
      try { (void)w.value()->append(1, "a"); CHECK(false); }
      catch (const std::runtime_error&) { threw = true; }
    });
    std::thread t2([&]() {
      auto r = w.value()->append(2, "b");
      CHECK(!r && (r.error().code == wal::WalErrc::io_error || r.error().code == wal::WalErrc::wal_poisoned));
    });
    t1.join(); t2.join();
    CHECK(threw && !w.value()->is_healthy() && w.value()->close().ok());
  }

  {
    auto w = wal::WalLog::open(tmp.path / "race_mut");
    CHECK(w.has_value());
    for (int i = 0; i < 4; ++i) CHECK(w.value()->append(1, "init").has_value());
    std::atomic<bool> stop{false};
    std::thread reader([&]() {
      while (!stop.load()) {
        std::uint64_t prev = 0; bool first = true;
        CHECK(w.value()->replay([&](const wal::WalRecordView& rec) {
          CHECK(first || rec.lsn == prev + 1);
          first = false; prev = rec.lsn;
          return wal::Status::success();
        }).ok());
      }
    });
    for (std::uint64_t r = 1; r <= 6; ++r) {
      CHECK(w.value()->reset_for_checkpoint(r * 10).ok());
      for (int i = 0; i < 4; ++i) CHECK(w.value()->append(2, "msg").has_value());
      CHECK(w.value()->truncate_suffix(r * 10 + 2).ok());
    }
    stop.store(true); reader.join();
    CHECK(w.value()->close().ok());
  }

  {
    auto w = wal::WalLog::open(tmp.path / "race_close");
    CHECK(w.has_value());
    for (int i = 0; i < 4; ++i) CHECK(w.value()->append(1, "item").has_value());
    std::atomic<int> replays{0};
    auto reader_fn = [&]() {
      for (;;) {
        std::size_t n = 0;
        auto st = w.value()->replay([&](const wal::WalRecordView&) { ++n; return wal::Status::success(); });
        if (!st) { CHECK(st.error().code == wal::WalErrc::closed); break; }
        CHECK(n == 4); replays.fetch_add(1);
      }
    };
    std::thread r1(reader_fn), r2(reader_fn);
    while (replays.load() < 5) std::this_thread::yield();
    CHECK(w.value()->close().ok());
    r1.join(); r2.join();
  }
}

}  // namespace

int main() {
  test_endian_helpers();
  test_symlink_and_special_files();
  test_flock_and_lock_stability();
  test_csprng_and_orphan_sweep();
  test_torn_tail_and_corruption_matrix();
  test_group_commit_and_full_barrier();
  test_dual_slot_superblock();
  test_checkpoint_store();
  test_edge_and_concurrent_replay();
  std::cout << "platform_wal_test: ALL TESTS PASSED\n";
  return 0;
}
