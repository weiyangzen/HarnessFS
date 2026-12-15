#include <harnessfs/plan/operation_plan.hpp>

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs::plan;
int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}
#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

constexpr std::string_view kDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
constexpr std::string_view kDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

OperationPlan make_plan(std::uint64_t config_epoch = 71) {
  PlanSpec spec;
  spec.operation = "disk.replace";
  spec.cluster = {"cluster-3c6c", config_epoch};
  spec.devices = {{"node-b", "wwn-target", 4'000'000, 9}, {"node-a", "wwn-source", 3'000'000, 4}};
  spec.baseline = {55, std::string(kDigestA)};
  spec.expected_movement = {{std::string(kDigestB), "wwn-source", "wwn-target", 1'048'576}};
  spec.issued_at_unix_seconds = 1'000;
  spec.expires_at_unix_seconds = 1'100;
  auto created = OperationPlan::create(std::move(spec));
  CHECK(created);
  return *created.plan;
}

std::filesystem::path make_temp_dir(std::string_view suffix) {
  const auto dir = std::filesystem::temp_directory_path() / ("hfs-plan-sec-" + std::to_string(::getpid()) + "-" + std::string(suffix));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir, ec);
  return dir;
}

std::string read_raw(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

bool write_raw(const std::filesystem::path& path, std::string_view content) {
  const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  for (std::size_t off = 0; off < content.size();) {
    const auto n = ::write(fd, content.data() + off, content.size() - off);
    if (n <= 0) { ::close(fd); return false; }
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  return true;
}

void check_no_tmp(const std::filesystem::path& dir) {
  for (const auto& e : std::filesystem::directory_iterator(dir)) CHECK(!e.path().filename().string().starts_with(".tmp-"));
}

void symlink_fifo_dir_and_invalid_paths_rejected() {
  const auto root = make_temp_dir("symlink");
  const auto plan = make_plan();
  std::error_code ec;

  const auto pdir = root / "tlink" / "plans";
  std::filesystem::create_directories(pdir, ec);
  const auto victim = root / "tlink" / "victim.txt";
  CHECK(write_raw(victim, "untouched\n"));
  std::filesystem::create_symlink(victim, pdir / "staged.v1", ec);
  std::filesystem::create_symlink(victim, pdir / "consumed.v1", ec);
  CHECK(!ec);
  DurablePlanCatalog cat_link(pdir / "staged.v1");
  CHECK(cat_link.stage(plan).code == Errc::ledger_error && cat_link.stage(plan).system_error == ELOOP);
  CHECK(cat_link.check_staged(plan).code == Errc::ledger_error && cat_link.check_staged(plan).system_error == ELOOP);
  const auto lr = FileReplayLedger(pdir / "consumed.v1").claim(plan.id());
  CHECK(lr.disposition == ClaimDisposition::failed && lr.system_error == ELOOP);
  CHECK(read_raw(victim) == "untouched\n");

  const auto real_dir = root / "real_dir", sym_dir = root / "plans_sym";
  std::filesystem::create_directories(real_dir, ec);
  std::filesystem::create_directory_symlink(real_dir, sym_dir, ec);
  CHECK(DurablePlanCatalog(sym_dir / "staged.v1").stage(plan).system_error == ELOOP);
  CHECK(FileReplayLedger(sym_dir / "consumed.v1").claim(plan.id()).system_error == ELOOP);

  const auto ldir = root / "lock_sym";
  std::filesystem::create_directories(ldir, ec);
  std::filesystem::create_symlink(victim, ldir / "staged.v1.lock", ec);
  std::filesystem::create_symlink(victim, ldir / "consumed.v1.lock", ec);
  CHECK(DurablePlanCatalog(ldir / "staged.v1").stage(plan).system_error == ELOOP);
  CHECK(FileReplayLedger(ldir / "consumed.v1").claim(plan.id()).system_error == ELOOP);

  const auto nr = root / "nonreg";
  std::filesystem::create_directories(nr, ec);
  CHECK(::mkfifo((nr / "staged.v1").c_str(), 0600) == 0);
  std::filesystem::create_directory(nr / "consumed.v1", ec);
  CHECK(DurablePlanCatalog(nr / "staged.v1").stage(plan).code == Errc::ledger_error);
  CHECK(DurablePlanCatalog(nr / "staged.v1").check_staged(plan).code == Errc::ledger_error);
  CHECK(FileReplayLedger(nr / "consumed.v1").claim(plan.id()).disposition == ClaimDisposition::failed);

  for (const std::filesystem::path& bad :
       {std::filesystem::path(""), std::filesystem::path("dir/"), std::filesystem::path("."), std::filesystem::path("..")}) {
    const auto st = DurablePlanCatalog(bad).stage(plan);
    CHECK(st.code == Errc::ledger_error && st.system_error == EINVAL);
    const auto cl = FileReplayLedger(bad).claim(plan.id());
    CHECK(cl.disposition == ClaimDisposition::failed && cl.system_error == EINVAL);
  }
  std::filesystem::remove_all(root, ec);
}

void oversized_plan_files_rejected_before_allocation() {
  const auto root = make_temp_dir("oversize");
  const auto plan = make_plan();
  std::error_code ec;
  auto make_sparse = [&](const std::filesystem::path& p, std::size_t sz) {
    std::filesystem::create_directories(p.parent_path(), ec);
    const int fd = ::open(p.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    if (fd >= 0) { CHECK(::ftruncate(fd, static_cast<off_t>(sz)) == 0); ::close(fd); }
  };

  const auto cat_p = root / "plans" / "staged.v1";
  make_sparse(cat_p, kMaxPlanCatalogBytes + 1);
  DurablePlanCatalog cat(cat_p);
  CHECK(cat.check_staged(plan).code == Errc::ledger_error && cat.check_staged(plan).system_error == EFBIG);
  CHECK(cat.stage(plan).code == Errc::ledger_error && cat.stage(plan).system_error == EFBIG);

  const auto led_p = root / "execution" / "consumed.v1";
  make_sparse(led_p, kMaxReplayLedgerBytes + 1);
  const auto r = FileReplayLedger(led_p).claim(plan.id());
  CHECK(r.disposition == ClaimDisposition::failed && r.system_error == EFBIG);

  FileReplayLedger tight(root / "tight" / "consumed.v1", 100);
  CHECK(tight.claim(plan.id()).disposition == ClaimDisposition::claimed);
  const auto r2 = tight.claim(make_plan(72).id());
  CHECK(r2.disposition == ClaimDisposition::failed && r2.system_error == EFBIG);
  std::filesystem::remove_all(root, ec);
}

void permissions_orphan_sweep_and_digest_tamper_detection() {
  const auto root = make_temp_dir("perms");
  const auto plan = make_plan();
  CHECK(plan.id() == "sha256:2a2d00c8489c53210b73e0e7d0e32543e56a9f693a542542fce5925d33d4561a");
  std::error_code ec;
  const auto pdir = root / "plans", edir = root / "execution";
  std::filesystem::create_directories(pdir, ec);
  std::filesystem::create_directories(edir, ec);
  CHECK(write_raw(pdir / ".tmp-plan-orphan1234", "stale"));
  CHECK(write_raw(edir / ".tmp-plan-orphan5678", "stale"));

  CHECK(DurablePlanCatalog(pdir / "staged.v1").stage(plan).code == Errc::none);
  CHECK(FileReplayLedger(edir / "consumed.v1").claim(plan.id()).disposition == ClaimDisposition::claimed);
  for (const auto& p : {pdir / "staged.v1", pdir / "staged.v1.lock", edir / "consumed.v1", edir / "consumed.v1.lock"}) {
    struct stat st{};
    CHECK(::stat(p.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
  }
  for (const auto& d : {pdir, edir}) check_no_tmp(d);

  const auto fresh = root / "fresh_0700";
  CHECK(DurablePlanCatalog(fresh / "staged.v1").stage(plan).code == Errc::none);
  struct stat dst{};
  CHECK(::stat(fresh.c_str(), &dst) == 0 && (dst.st_mode & 0777) == 0700);

  const auto tcat = root / "tamper" / "staged.v1";
  DurablePlanCatalog tc(tcat);
  const auto p2 = make_plan(99);
  CHECK(tc.stage(plan).code == Errc::none && tc.stage(p2).code == Errc::none);
  auto raw = read_raw(tcat);
  const auto pos = raw.find("\"config_epoch\":71");
  CHECK(pos != std::string::npos);
  if (pos != std::string::npos) raw.replace(pos, 17, "\"config_epoch\":79");
  CHECK(write_raw(tcat, raw));
  CHECK(tc.check_staged(p2).code == Errc::ledger_error);
  CHECK(tc.stage(make_plan(100)).code == Errc::ledger_error);

  const auto cled = root / "corrupt" / "consumed.v1";
  std::filesystem::create_directories(cled.parent_path(), ec);
  FileReplayLedger cl(cled);
  CHECK(write_raw(cled, std::string(plan.id())));
  CHECK(cl.claim(make_plan(80).id()).disposition == ClaimDisposition::failed);
  std::string nul = std::string(plan.id()) + "\n";
  nul[10] = '\0';
  CHECK(write_raw(cled, nul));
  CHECK(cl.claim(make_plan(80).id()).disposition == ClaimDisposition::failed);
  CHECK(write_raw(cled, std::string(plan.id()) + "\n\n"));
  CHECK(cl.claim(make_plan(80).id()).disposition == ClaimDisposition::failed);
  std::filesystem::remove_all(root, ec);
}

void concurrent_roundtrip_stress() {
  const auto root = make_temp_dir("concurrent");
  const auto plan = make_plan();
  const auto led_p = root / "execution" / "consumed.v1";
  CHECK(DurablePlanCatalog(root / "plans" / "staged.v1").stage(plan).code == Errc::none);

  FileReplayLedger ledger(led_p);
  std::atomic<int> claimed{0}, replayed{0}, failed{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([&] {
      const auto r = ledger.claim(plan.id());
      if (r.disposition == ClaimDisposition::claimed) ++claimed;
      else if (r.disposition == ClaimDisposition::replayed) ++replayed;
      else ++failed;
    });
  }
  for (auto& t : threads) t.join();
  CHECK(claimed == 1 && replayed == 7 && failed == 0);
  check_no_tmp(led_p.parent_path());
  std::error_code ec;
  std::filesystem::remove_all(root, ec);
}

void multi_instance_cold_start_race() {
  const auto root = make_temp_dir("multi-cold");
  const auto plan = make_plan();
  std::error_code ec;
  constexpr int kThreads = 16;
  for (int iter = 0; iter < 5; ++iter) {
    const auto idir = root / ("iter-" + std::to_string(iter));
    const auto cat_p = idir / "plans" / "staged.v1", led_p = idir / "exec" / "consumed.v1";
    std::atomic<int> ready1{0}, ready2{0}, stage_err{0}, chk_err{0}, claimed{0}, replayed{0}, failed{0};
    std::atomic<bool> go1{false}, go2{false};
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
      threads.emplace_back([&] {
        ready1.fetch_add(1, std::memory_order_acq_rel);
        while (!go1.load(std::memory_order_acquire)) std::this_thread::yield();
        if (DurablePlanCatalog(cat_p).stage(plan).code != Errc::none) ++stage_err;
        ready2.fetch_add(1, std::memory_order_acq_rel);
        while (!go2.load(std::memory_order_acquire)) std::this_thread::yield();
        if (DurablePlanCatalog(cat_p).check_staged(plan).code != Errc::none) ++chk_err;
        const auto r = FileReplayLedger(led_p).claim(plan.id());
        if (r.disposition == ClaimDisposition::claimed) ++claimed;
        else if (r.disposition == ClaimDisposition::replayed) ++replayed;
        else ++failed;
      });
    }
    while (ready1.load(std::memory_order_acquire) < kThreads) std::this_thread::yield();
    go1.store(true, std::memory_order_release);
    while (ready2.load(std::memory_order_acquire) < kThreads) std::this_thread::yield();
    go2.store(true, std::memory_order_release);
    for (auto& t : threads) t.join();
    CHECK(stage_err == 0 && chk_err == 0 && claimed == 1 && replayed == kThreads - 1 && failed == 0);
    check_no_tmp(cat_p.parent_path());
    check_no_tmp(led_p.parent_path());
  }
  std::filesystem::remove_all(root, ec);
}

void fork_barrier_cold_start_race() {
  const auto root = make_temp_dir("fork-cold");
  const auto plan = make_plan();
  const std::string plan_id(plan.id());
  std::error_code ec;
  for (int iter = 0; iter < 3; ++iter) {
    const auto led_p = root / ("iter-" + std::to_string(iter)) / "exec" / "consumed.v1";
    int bpipe[2]{-1, -1}, rpipe[2]{-1, -1};
    CHECK(::pipe(bpipe) == 0 && ::pipe(rpipe) == 0);
    constexpr int kProcs = 12;
    std::vector<pid_t> pids;
    pids.reserve(kProcs);
    for (int i = 0; i < kProcs; ++i) {
      const pid_t pid = ::fork();
      if (pid == 0) {
        ::close(bpipe[1]); ::close(rpipe[0]);
        for (char ch = 0; ::read(bpipe[0], &ch, 1) < 0 && errno == EINTR;) {}
        ::close(bpipe[0]);
        const auto r = FileReplayLedger(led_p).claim(plan_id);
        const std::uint8_t code = r.disposition == ClaimDisposition::claimed ? 0 : (r.disposition == ClaimDisposition::replayed ? 1 : 2);
        const ssize_t wn = ::write(rpipe[1], &code, 1);
        ::close(rpipe[1]);
        ::_exit(wn == 1 ? 0 : 2);
      }
      CHECK(pid > 0);
      if (pid > 0) pids.push_back(pid);
    }
    ::close(bpipe[0]); ::close(rpipe[1]); ::close(bpipe[1]);
    int claimed = 0, replayed = 0, failed = 0;
    for (std::size_t i = 0; i < pids.size(); ++i) {
      std::uint8_t code = 2; ssize_t n = 0;
      while ((n = ::read(rpipe[0], &code, 1)) < 0 && errno == EINTR) {}
      if (n == 1 && code == 0) ++claimed; else if (n == 1 && code == 1) ++replayed; else ++failed;
    }
    ::close(rpipe[0]);
    for (const pid_t pid : pids) { int st = 0; CHECK(::waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0); }
    CHECK(claimed == 1 && replayed == kProcs - 1 && failed == 0);
    check_no_tmp(led_p.parent_path());
  }
  std::filesystem::remove_all(root, ec);
}

}  // namespace

int main() {
  fork_barrier_cold_start_race();
  symlink_fifo_dir_and_invalid_paths_rejected();
  oversized_plan_files_rejected_before_allocation();
  permissions_orphan_sweep_and_digest_tamper_detection();
  concurrent_roundtrip_stress();
  multi_instance_cold_start_race();
  if (failures != 0) {
    std::cerr << failures << " operation_plan security checks failed\n";
    return 1;
  }
  return 0;
}
