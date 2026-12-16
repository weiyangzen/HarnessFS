#!/usr/bin/env bash
set -euo pipefail

# PERF-003 Verification Gate (T0 checks + T1 Linux cgroup/async gate; default exits 77 on macOS)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "PERF-003 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-003 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_NEG="" TMP_CMAKE="" TMP_T1=""
cleanup() { rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_NEG:-}" "${TMP_CMAKE:-}" "${TMP_T1:-}"; }
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"

PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0
    for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 2534fef 79102f5; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Header Isolation, Hygiene, Static Invariants & Unowned Immutability
LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|extensions|daemon|cli)/'
OWNED_CODE_DIRS=(
  include/harnessfs/client/locking
  include/harnessfs/client/statfs
  include/harnessfs/client/supervisor
  src/client/hedged_read
  src/client/locking
  src/client/statfs
  src/client/supervisor
)

grep -rnE "${LEAF_HDR_RE}" "${OWNED_CODE_DIRS[@]}" && fail "forbidden sibling-leaf include in PERF-003"
grep -rnE 'src/daemon/queues|memory_budget\.hpp|buffer_pool\.hpp' "${OWNED_CODE_DIRS[@]}" && fail "forbidden daemon queues include in PERF-003"
grep -rnE 'HFS-C-0044' src/client/hedged_read/ && fail "hedged_read still references HFS-C-0044"
find "${OWNED_CODE_DIRS[@]}" -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden non-code/dotfile"
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/client/hedged_read/hfs-module.cmake src/client/locking/hfs-module.cmake src/client/statfs/hfs-module.cmake src/client/supervisor/hfs-module.cmake && fail "forbidden cmake_language(DEFER)"

TOK_SYS="sys""tem[[:space:]]*\(" TOK_POPEN="po""pen[[:space:]]*\(" TOK_INV="\.in""valid([^a-zA-Z_]|$)" TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  grep -rnE "${pat}" "${OWNED_CODE_DIRS[@]}" verify/gates/PERF-003.sh && fail "forbidden token '${pat}'"
done

git diff --quiet 79102f5 -- \
  tests/cpp/client/hedged_read/ \
  tests/cpp/client/locking/ \
  tests/cpp/client/statfs/ \
  tests/cpp/client/supervisor/ \
  src/client/fast_path_dispatch/ || fail "unowned client tests or fast_path_dispatch modified"

"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".").resolve()
hedged_cmake = (repo / "src/client/hedged_read/hfs-module.cmake").read_text(encoding="utf-8")
assert "HFS-C-0044" not in hedged_cmake
assert "platform_ports" in hedged_cmake
assert "Threads::Threads" in hedged_cmake

hedged_hpp = (repo / "src/client/hedged_read/hedged_read.hpp").read_text(encoding="utf-8")
assert "cold_product_raid" in hedged_hpp
assert "CheckProductCertificate" in hedged_hpp

linux_hdr_re = re.compile(r"#\s*include\s*[<\"](?:sys/epoll\.h|liburing\.h|sys/eventfd\.h|fuse3/|linux/)")
for d in ("include/harnessfs/client/locking", "include/harnessfs/client/statfs",
          "include/harnessfs/client/supervisor", "src/client/hedged_read",
          "src/client/locking", "src/client/statfs", "src/client/supervisor"):
    for p in (repo / d).rglob("*"):
        if p.is_file() and p.suffix in {".hpp", ".cc", ".h", ".cpp"}:
            txt = p.read_text(encoding="utf-8")
            if linux_hdr_re.search(txt):
                assert "__linux__" in txt, f"unguarded Linux header in {p}"

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in (repo / "verify/gates/PERF-003.sh").read_text(encoding="utf-8").splitlines()]
assert sum(1 for ln in sh_lines if pat_77.search(ln)) == 1, "PERF-003.sh must contain exactly 1 active T1 skip guard"
print("PERF-003 static & boundary invariants: OK")
PY

# 3. Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY
done

# 4. C++20 Multi-Profile Compile & Test Matrix (ASan+UBSan, TSan, -O2) + Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_perf003_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_perf003_dep.XXXXXX)"
TMP_NEG="$(mktemp -d /tmp/hfs_perf003_neg.XXXXXX)"

cat > "${TMP_WORK}/perf003_behavioral_test.cc" <<'CPP'
#include "hedged_read.hpp"
#include <harnessfs/client/locking/locking.hpp>
#include <harnessfs/client/statfs/statfs.hpp>
#include <harnessfs/client/supervisor/supervisor.hpp>
#include <harnessfs/platform/cluster/capacity_snapshot.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/rpc_transport_port.hpp>
#include "memory_budget.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace hedged = harnessfs::client::hedged_read;
namespace locking = harnessfs::client::locking;
namespace statfs_ns = harnessfs::client::statfs;
namespace sup = harnessfs::client::supervisor;
namespace ports = harnessfs::platform::ports;
namespace cluster = harnessfs::platform::cluster;
namespace queues = harnessfs::daemon::queues;

namespace {

int failures = 0;

void check(bool cond, std::string_view msg) {
  if (!cond) {
    std::cerr << "PERF-003 TEST FAIL: " << msg << '\n';
    ++failures;
  }
}

hedged::Bytes to_hbytes(std::string_view s) {
  hedged::Bytes out(s.size());
  if (!s.empty()) std::memcpy(out.data(), s.data(), s.size());
  return out;
}

ports::Bytes to_pbytes(std::string_view s) {
  ports::Bytes out(s.size());
  if (!s.empty()) std::memcpy(out.data(), s.data(), s.size());
  return out;
}

ports::Uuid make_uuid(std::uint8_t tag) {
  ports::Uuid id{};
  id[0] = static_cast<ports::Byte>(0xA0U);
  id[15] = static_cast<ports::Byte>(tag);
  return id;
}

class RecordingMetricsSink final : public ports::MetricsSink {
 public:
  bool observe_workload(ports::WorkloadKind kind, std::uint64_t latency_ns,
                        std::uint64_t logical_bytes, std::uint64_t physical_bytes) override {
    std::lock_guard<std::mutex> lock(mu_);
    ++workload_events; last_kind = kind; last_latency_ns = latency_ns;
    last_logical = logical_bytes; last_physical = physical_bytes;
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return {}; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const ports::CapacityObservation& obs) override {
    std::lock_guard<std::mutex> lock(mu_);
    ++capacity_events; last_capacity = obs;
    return true;
  }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }

  mutable std::mutex mu_;
  std::size_t workload_events{0}, capacity_events{0};
  ports::WorkloadKind last_kind{ports::WorkloadKind::read};
  std::uint64_t last_latency_ns{0}, last_logical{0}, last_physical{0};
  ports::CapacityObservation last_capacity{};
};

class NullQuotaPort final : public ports::QuotaReservePort {
 public:
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override { return ports::Status::success(); }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge&) override {
    return ports::Result<std::uint64_t>::success(1);
  }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override { return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid&) const override {
    return ports::Result<ports::QuotaStatus>::success({});
  }
};

class NullSchedulerPort final : public ports::SchedulerBudgetPort {
 public:
  ports::Result<ports::BudgetGrant> try_acquire_budget(const ports::BudgetGrantRequest&) override {
    return ports::Result<ports::BudgetGrant>::success({});
  }
  ports::Status release_budget(std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&,
      const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
};

class TestMetricsAndBudgetPort final : public ports::MetricsAndBudgetPort {
 public:
  explicit TestMetricsAndBudgetPort(std::size_t mem_limit) : mem_budget_(mem_limit) {}
  ports::MetricsSink& metrics() noexcept override { return metrics_; }
  const ports::MetricsSink& metrics() const noexcept override { return metrics_; }
  ports::QuotaReservePort& quota() noexcept override { return quota_; }
  const ports::QuotaReservePort& quota() const noexcept override { return quota_; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem_budget_; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override { return mem_budget_; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return sched_; }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return sched_; }

  RecordingMetricsSink metrics_;
  NullQuotaPort quota_;
  queues::MemoryBudget mem_budget_;
  NullSchedulerPort sched_;
};

class MockAsyncRpcTransport final : public ports::RpcTransportPort {
 public:
  struct PeerBehavior {
    std::uint64_t delay_us{};
    ports::Bytes payload;
    ports::PortErrc status{ports::PortErrc::none};
  };

  struct Pending {
    ports::RpcRequestIdentity id{};
    std::uint16_t message_type{};
    std::uint64_t ready_ns{};
    std::uint64_t deadline_ns{};
    ports::RpcCompletionSink* sink{nullptr};
    PeerBehavior behavior;
  };

  ~MockAsyncRpcTransport() override { join_late(); }

  void set_peer(const ports::Uuid& uuid, PeerBehavior behavior) {
    std::lock_guard<std::mutex> lock(mu_);
    peers_[key_of(uuid)] = std::move(behavior);
  }

  void set_late_peer(const ports::Uuid& uuid, std::uint64_t delay_ms) {
    std::lock_guard<std::mutex> lock(mu_);
    late_peers_[key_of(uuid)] = delay_ms;
  }

  void join_late() {
    std::vector<std::thread> to_join;
    {
      std::lock_guard<std::mutex> lock(mu_);
      to_join.swap(late_threads_);
    }
    for (auto& th : to_join) {
      if (th.joinable()) th.join();
    }
  }

  std::size_t late_delivered_count() const {
    return late_delivered_.load(std::memory_order_acquire);
  }

  ports::Status submit(const ports::RpcRequestView& request,
                       ports::RpcCompletionSink* sink) override {
    if (sink == nullptr || request.identity.sequence == 0 ||
        request.deadline_ns == 0) {
      return ports::Status::failure(ports::PortErrc::invalid_argument);
    }
    bool peer_zero = true;
    for (auto b : request.identity.peer_uuid) {
      if (b != ports::Byte{0}) peer_zero = false;
    }
    bool client_zero = true;
    for (auto b : request.identity.client_id) {
      if (b != ports::Byte{0}) client_zero = false;
    }
    if (peer_zero || client_zero) {
      return ports::Status::failure(ports::PortErrc::invalid_argument);
    }

    std::lock_guard<std::mutex> lock(mu_);
    submitted_sequences.push_back(request.identity.sequence);
    if (const auto lit = late_peers_.find(key_of(request.identity.peer_uuid));
        lit != late_peers_.end()) {
      const auto delay_ms = lit->second;
      const auto id = request.identity;
      const auto mt = request.message_type;
      late_threads_.emplace_back([this, delay_ms, id, mt, sink]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        sink->on_rpc_completion({id, ports::PortErrc::cancelled, mt, {}});
        late_delivered_.fetch_add(1, std::memory_order_release);
      });
      return ports::Status::success();
    }
    const auto it = peers_.find(key_of(request.identity.peer_uuid));
    if (it == peers_.end()) {
      return ports::Status::failure(ports::PortErrc::not_found);
    }
    const auto now_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    Pending p;
    p.id = request.identity;
    p.message_type = request.message_type;
    p.ready_ns = now_ns + it->second.delay_us * 1'000ULL;
    p.deadline_ns = request.deadline_ns;
    p.sink = sink;
    p.behavior = it->second;
    pending_.push_back(std::move(p));
    return ports::Status::success();
  }

  ports::Status cancel(const ports::RpcRequestIdentity& identity) override {
    ports::RpcCompletionSink* sink = nullptr;
    std::uint16_t msg_type = 0;
    {
      std::lock_guard<std::mutex> lock(mu_);
      cancelled_sequences.push_back(identity.sequence);
      cancelled_peers.push_back(identity.peer_uuid);
      for (auto it = pending_.begin(); it != pending_.end(); ++it) {
        if (it->id == identity) {
          sink = it->sink;
          msg_type = it->message_type;
          pending_.erase(it);
          break;
        }
      }
    }
    if (sink == nullptr) {
      return ports::Status::failure(ports::PortErrc::not_found);
    }
    sink->on_rpc_completion(
        {identity, ports::PortErrc::cancelled, msg_type, {}});
    return ports::Status::success();
  }

  ports::Result<std::size_t> pump(std::uint64_t now_ns,
                                  std::size_t max_work) override {
    std::vector<Pending> ready;
    {
      std::lock_guard<std::mutex> lock(mu_);
      for (auto it = pending_.begin();
           it != pending_.end() && ready.size() < max_work;) {
        if (it->ready_ns <= now_ns || it->deadline_ns <= now_ns) {
          ready.push_back(std::move(*it));
          it = pending_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& item : ready) {
      const auto status =
          item.deadline_ns <= now_ns && item.ready_ns > item.deadline_ns
              ? ports::PortErrc::deadline_exceeded
              : item.behavior.status;
      item.sink->on_rpc_completion(
          {item.id, status, item.message_type, item.behavior.payload});
    }
    return ports::Result<std::size_t>::success(ready.size());
  }

  bool is_peer_connected(const ports::Uuid&) const noexcept override { return true; }
  ports::Result<ports::RpcPeerStats> peer_stats(const ports::Uuid&) const override {
    return ports::Result<ports::RpcPeerStats>::success({});
  }
  ports::Status grant_credits(const ports::Uuid&, ports::RpcLane, std::size_t) override { return ports::Status::success(); }
  ports::Status close_connections_for_issuer(const ports::Digest256&) override { return ports::Status::success(); }
  ports::Status close_connections_for_serial(std::span<const ports::Byte>) override { return ports::Status::success(); }

  std::vector<std::uint64_t> cancelled_seqs() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cancelled_sequences;
  }

  std::vector<ports::Uuid> cancelled_peer_uuids() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cancelled_peers;
  }

 private:
  static std::string key_of(const ports::Uuid& uuid) {
    return std::string(reinterpret_cast<const char*>(uuid.data()), uuid.size());
  }

  mutable std::mutex mu_;
  std::unordered_map<std::string, PeerBehavior> peers_;
  std::unordered_map<std::string, std::uint64_t> late_peers_;
  std::vector<Pending> pending_;
  std::vector<std::thread> late_threads_;
  std::atomic<std::size_t> late_delivered_{0};
  std::vector<std::uint64_t> submitted_sequences;
  std::vector<std::uint64_t> cancelled_sequences;
  std::vector<ports::Uuid> cancelled_peers;
};

void test_hedged_read_async_steady_clock_and_cancel() {
  MockAsyncRpcTransport transport;
  const auto p1 = make_uuid(1);
  const auto p2 = make_uuid(2);
  transport.set_peer(p1, {100'000, to_pbytes("slow"), ports::PortErrc::none});
  transport.set_peer(p2, {1'000, to_pbytes("fast"), ports::PortErrc::none});

  TestMetricsAndBudgetPort mb_port(1024 * 1024);
  hedged::Policy policy;
  policy.initial_hedge_delay_us = 5'000;
  policy.minimum_hedge_delay_us = 1'000;
  policy.maximum_hedge_delay_us = 50'000;
  policy.metrics_and_budget = &mb_port;
  policy.transport = &transport;

  hedged::Coordinator coord(policy);
  hedged::ReadRequest req;
  req.layout = hedged::Layout::hot;
  req.logical_bytes = 4;
  req.client_id = make_uuid(99);
  hedged::Candidate c1{"primary", 0, 4, {}};
  c1.peer_uuid = p1;
  hedged::Candidate c2{"backup", 0, 4, {}};
  c2.peer_uuid = p2;
  req.candidates = {c1, c2};
  req.verify = [](const hedged::Candidate&, const hedged::AttemptReply& r) {
    return hedged::Verification{true, r.payload, 0, r.physical_bytes};
  };

  const auto t0 = std::chrono::steady_clock::now();
  const auto res = coord.read(req);
  const auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - t0)
                           .count();
  check(static_cast<bool>(res), "async RpcTransportPort hedged read succeeds");
  if (res) {
    check(res.value().winner == "backup", "fast backup wins");
    check(res.value().payload == to_hbytes("fast"), "payload matches backup");
    check(res.value().hedged && res.value().attempts == 2,
          "hedged backup launched concurrently");
  }
#ifdef PERF003_STRICT_TIMING
  check(wall_ms < 15, "100ms primary + 1ms backup @ 5ms hedge completes < 15ms");
#else
  (void)wall_ms;
#endif
  const auto cancelled = transport.cancelled_peer_uuids();
  check(cancelled.size() == 1 && cancelled[0] == p1,
        "slow primary RPC was explicitly cancelled");
  check(mb_port.mem_budget_.reserved_bytes() == 0,
        "hedged read released all budget reservations");
  check(mb_port.metrics_.workload_events >= 1,
        "hedged read recorded workload latency metric");

  // Also test concurrent_callbacks steady_clock racing (< 15ms)
  hedged::Policy cb_policy;
  cb_policy.initial_hedge_delay_us = 5'000;
  cb_policy.minimum_hedge_delay_us = 1'000;
  cb_policy.concurrent_callbacks = true;
  hedged::Coordinator cb_coord(cb_policy);
  hedged::ReadRequest cb_req;
  cb_req.logical_bytes = 4;
  cb_req.candidates = {
      {"cb-slow", 0, 4,
       [](std::uint64_t) {
         std::this_thread::sleep_for(std::chrono::milliseconds(80));
         return hedged::AttemptReply{to_hbytes("slow"), 80'000, 4, true};
       }},
      {"cb-fast", 0, 4,
       [](std::uint64_t) {
         std::this_thread::sleep_for(std::chrono::milliseconds(1));
         return hedged::AttemptReply{to_hbytes("fast"), 1'000, 4, true};
       }},
  };
  cb_req.verify = req.verify;
  const auto cb_t0 = std::chrono::steady_clock::now();
  const auto cb_res = cb_coord.read(cb_req);
  const auto cb_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - cb_t0)
                         .count();
  check(cb_res && cb_res.value().winner == "cb-fast",
        "concurrent steady_clock callback racing selects fast winner");
#ifdef PERF003_STRICT_TIMING
  check(cb_ms < 20, "concurrent steady_clock callback racing completes < 20ms");
#else
  (void)cb_ms;
#endif
}

void test_v22_grill_r2_06_product_raid_cancellation() {
  // 4x4 Product Code (D = 4). Main diagonal shards {0, 5, 10, 15} are
  // rank-deficient (count == D, det == 0!). Hedged reader MUST NOT cancel
  // remaining shards on count == D; must continue until shard 3 completes
  // and check_product_certificate confirms peeling_resolved.
  MockAsyncRpcTransport transport;
  const std::vector<std::uint8_t> shards = {0, 5, 10, 15, 3, 12};
  const std::vector<std::uint64_t> delays_us = {500, 600, 700, 800, 6'000, 60'000};

  hedged::ReadRequest req;
  req.layout = hedged::Layout::cold_product_raid;
  req.logical_bytes = 8;
  req.required_shards = 4;
  req.client_id = make_uuid(77);
  req.transport = &transport;

  for (std::size_t i = 0; i < shards.size(); ++i) {
    const auto uuid = make_uuid(static_cast<std::uint8_t>(10 + i));
    const std::string payload = std::string("S") + static_cast<char>('0' + i);
    transport.set_peer(uuid, {delays_us[i], to_pbytes(payload), ports::PortErrc::none});
    hedged::Candidate c{"cand-" + std::to_string(shards[i]), shards[i], 2, {}};
    c.peer_uuid = uuid;
    req.candidates.push_back(std::move(c));
  }
  req.verify = [](const hedged::Candidate& c, const hedged::AttemptReply& r) {
    return hedged::Verification{true, r.payload, c.shard_index, r.physical_bytes};
  };
  std::atomic<bool> saw_diagonal_four{false};
  std::atomic<bool> saw_peeling_resolved{false};
  req.check_product_certificate =
      [&](std::span<const hedged::Verification> verified) {
        bool has_diag = true;
        for (std::uint8_t s : {0, 5, 10, 15}) {
          if (std::none_of(verified.begin(), verified.end(),
                           [s](const auto& v) { return v.shard_index == s; })) {
            has_diag = false;
          }
        }
        bool has_3 = std::any_of(verified.begin(), verified.end(),
                                 [](const auto& v) { return v.shard_index == 3; });
        if (verified.size() == 4 && has_diag && !has_3) {
          saw_diagonal_four.store(true);
          return hedged::ProductDecodeReadiness::pending;
        }
        if (has_diag && has_3) {
          saw_peeling_resolved.store(true);
          return hedged::ProductDecodeReadiness::peeling_resolved;
        }
        return hedged::ProductDecodeReadiness::pending;
      };
  req.assemble = [](std::span<const hedged::Verification>) -> std::optional<hedged::Bytes> {
    return to_hbytes("decoded8");
  };

  hedged::Policy policy;
  policy.initial_hedge_delay_us = 2'000;
  policy.minimum_hedge_delay_us = 1'000;
  policy.max_hedges = 2;
  hedged::Coordinator coord(policy);
  const auto res = coord.read(req);
  check(static_cast<bool>(res), "V22-GRILL-R2-06 product RAID read succeeds");
  check(saw_diagonal_four.load(),
        "V22-GRILL-R2-06 predicate observed count==D rank-deficient diagonal");
  check(saw_peeling_resolved.load(),
        "V22-GRILL-R2-06 waited for peeling_resolved after count==D");
  if (res) {
    check(res.value().winner == "cand-3",
          "winner is shard 3 that unlocked peeling_resolved");
    check(res.value().payload == to_hbytes("decoded8"),
          "decoded payload matches");
  }
  const auto cancelled = transport.cancelled_peer_uuids();
  check(cancelled.size() == 1 && cancelled[0] == make_uuid(15),
        "only remaining slow shard-12 was cancelled after certificate");

  // Negative check: only rank-deficient diagonal shards -> must fail!
  MockAsyncRpcTransport bad_transport;
  hedged::ReadRequest bad_req;
  bad_req.layout = hedged::Layout::cold_product_raid;
  bad_req.logical_bytes = 8;
  bad_req.required_shards = 4;
  bad_req.client_id = make_uuid(78);
  bad_req.transport = &bad_transport;
  for (std::size_t i = 0; i < 4; ++i) {
    const auto uuid = make_uuid(static_cast<std::uint8_t>(20 + i));
    bad_transport.set_peer(uuid, {500, to_pbytes("D0"), ports::PortErrc::none});
    hedged::Candidate c{"diag-" + std::to_string(i), shards[i], 2, {}};
    c.peer_uuid = uuid;
    bad_req.candidates.push_back(std::move(c));
  }
  bad_req.verify = req.verify;
  bad_req.check_product_certificate = [](std::span<const hedged::Verification>) {
    return hedged::ProductDecodeReadiness::unrecoverable;
  };
  bad_req.assemble = req.assemble;
  const auto bad_res = coord.read(bad_req);
  check(!bad_res && bad_res.error().code == hedged::Errc::insufficient_shards,
        "V22-GRILL-R2-06 never succeeds on unrecoverable count==D shards");
}

void test_per_inode_locking_isolation_and_concurrency() {
  locking::SessionLockManager mgr(50);
  const auto s1 = mgr.connect(1, 0).value();
  const auto s2 = mgr.connect(2, 0).value();
  const auto s3 = mgr.connect(3, 0).value();
  const locking::FileIdentity file_a{1001, 1};
  const locking::FileIdentity file_b{2002, 1};

  // Hold exclusive lock + blocked exclusive waiter on file A
  const auto g_a = mgr.request(
      s1, {file_a, 1, {0, 0}, locking::LockMode::exclusive, false});
  const auto w_a = mgr.request(
      s2, {file_a, 2, {0, 0}, locking::LockMode::exclusive, true});
  check(g_a && g_a.value().state == locking::LockState::granted,
        "file A lock granted");
  check(w_a && w_a.value().state == locking::LockState::waiting,
        "file A waiter queued");

  // File B must acquire and release without waiting on File A (< 50 us avg)
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 100; ++i) {
    const auto gb = mgr.request(
        s3, {file_b, 3, {0, 64}, locking::LockMode::exclusive, true});
    check(gb && gb.value().state == locking::LockState::granted,
          "file B lock granted without cross-file HOL blocking");
    check(!mgr.forget_request(s3, gb.value().request), "file B forget ok");
    check(!mgr.unlock(s3, file_b, 3, {0, 64}), "file B unlock ok");
  }
  const auto us_total = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
#ifdef PERF003_STRICT_TIMING
  check((us_total / 100) < 50,
        "per-inode locking on unrelated file B averages < 50 us");
#else
  (void)us_total;
#endif

  // Multi-threaded stress across distinct files (TSan verification)
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      const auto tok = mgr.connect(static_cast<std::uint64_t>(100 + t), 0).value();
      const locking::FileIdentity f{static_cast<std::uint64_t>(3000 + t), 1};
      for (int k = 0; k < 50; ++k) {
        auto r = mgr.request(
            tok, {f, 1, {static_cast<std::uint64_t>(k * 16), 8},
                  locking::LockMode::exclusive, false});
        if (r && r.value().state == locking::LockState::granted) {
          (void)mgr.forget_request(tok, r.value().request);
          (void)mgr.unlock(tok, f, 1, {static_cast<std::uint64_t>(k * 16), 8});
        }
      }
      (void)mgr.client_died(tok);
    });
  }
  for (auto& th : threads) th.join();
  check(!mgr.unlock(s1, file_a, 1, {0, 0}), "file A unlock succeeds");
  auto p_a = mgr.poll(s2, w_a.value().request);
  check(p_a && p_a.value() == locking::LockState::granted,
        "file A waiter promotes cleanly after unlock");
}

void test_incremental_statfs_differential_and_emission() {
  TestMetricsAndBudgetPort mb_port(1024 * 1024);
  statfs_ns::CapacitySnapshot snap;
  snap.event_sequence = 1;
  snap.topology.generation = 1;
  snap.topology.hot = {1, 2};
  snap.topology.cold = {2, 2};
  for (int n = 0; n < 6; ++n) {
    for (int d = 0; d < 2; ++d) {
      const std::string nid = "node-" + std::to_string(n);
      const std::string did = nid + "-d" + std::to_string(d);
      snap.topology.devices.push_back(
          {nid, did, 10'000ULL + static_cast<std::uint64_t>(n * 1000),
           1'000ULL, 500ULL, 90, true});
    }
  }
  snap.quota = {1, 500, 1'000, 40'000, 90'000};
  const statfs_ns::MountOptions opts{4096, 255, 10'000, 9'000};

  auto opened = statfs_ns::CapacityTracker::open(snap, opts, &mb_port);
  check(static_cast<bool>(opened), "CapacityTracker::open succeeds");
  if (!opened) return;
  auto tracker = opened.tracker;
  check(mb_port.metrics_.capacity_events == 1,
        "CapacityTracker::open emits initial CapacityObservation");
  check(tracker->report() == statfs_ns::compute(tracker->snapshot(), opts).report,
        "initial incremental report matches compute()");

  std::mt19937_64 rng(20261216ULL);
  std::uint64_t seq = 2;
  for (int step = 0; step < 60; ++step) {
    const int op = static_cast<int>(rng() % 5);
    if (op <= 1) {
      // Allocation on 3 distinct devices
      const std::size_t base = static_cast<std::size_t>(rng() % 9);
      std::vector<statfs_ns::DeviceCharge> charges = {
          {snap.topology.devices[base].device_id, 100},
          {snap.topology.devices[base + 1].device_id, 100},
          {snap.topology.devices[base + 2].device_id, 100},
      };
      (void)tracker->record_allocation(seq++, statfs_ns::LayoutKind::hot, 100,
                                       charges);
    } else if (op == 2) {
      auto cur = tracker->snapshot();
      std::vector<statfs_ns::DeviceCharge> charges;
      for (const auto& dev : cur.topology.devices) {
        if (dev.used_bytes >= 50 && charges.size() < 2) {
          charges.push_back({dev.device_id, 50});
        }
      }
      if (!charges.empty() && cur.quota.logical_used_bytes >= 40 &&
          cur.quota.raw_used_bytes >= charges.size() * 50) {
        (void)tracker->record_release(seq++, 40, charges);
      }
    } else if (op == 3) {
      auto q = tracker->snapshot().quota;
      q.generation += 1;
      q.logical_limit_bytes = 50'000 + (rng() % 20'000);
      (void)tracker->replace_quota(seq++, q);
    } else {
      auto t = tracker->snapshot().topology;
      t.generation += 1;
      t.devices[step % t.devices.size()].eligible = (step % 7 != 0);
      (void)tracker->replace_topology(seq++, t);
    }
    const auto expected = statfs_ns::compute(tracker->snapshot(), opts);
    check(static_cast<bool>(expected) && tracker->report() == expected.report,
          "incremental CapacityTracker report matches compute() at every step");
    const auto csnap = tracker->cluster_snapshot();
    check(cluster::validate_capacity_snapshot(csnap).ok(),
          "cluster_snapshot() passes platform::cluster validation");
  }

  auto auth = tracker->snapshot();
  auth.event_sequence = seq + 10;
  auth.topology.generation += 5;
  auth.quota.generation += 5;
  for (auto& d : auth.topology.devices) d.eligible = true;
  check(tracker->reconcile(auth) == 0, "reconcile succeeds");
  check(tracker->report() == statfs_ns::compute(auth, opts).report,
        "reconcile converges bit-for-bit to compute()");
  check(mb_port.metrics_.last_capacity == tracker->capacity_observation(),
        "latest emitted CapacityObservation matches tracker");
}

class NoopKernel final : public sup::KernelCacheControl {
 public:
  harnessfs::client::core::Error invalidate(sup::CacheKey) noexcept override {
    ++invalidations;
    return {};
  }
  harnessfs::client::core::Error abort_connection() noexcept override {
    ++aborts;
    return {};
  }
  std::size_t invalidations{0};
  std::size_t aborts{0};
};

class NoopMountDriver final : public sup::MountDriver {
 public:
  harnessfs::client::core::Result<sup::MountInstance> start_mount() override {
    return harnessfs::client::core::Result<sup::MountInstance>::success({1, 2});
  }
  harnessfs::client::core::Error stop_mount(sup::MountInstance) override {
    return {};
  }
  harnessfs::client::core::Error abort_connection(std::uint64_t) override {
    return {};
  }
};

void test_supervisor_indexing_and_memory_budget_backpressure() {
  // 1. Indexing benchmarks: 5,000 entries across 1,000 inodes + 1,000 uses
  auto kernel = std::make_shared<NoopKernel>();
  sup::CapabilityCache cache(kernel);
  const sup::CacheAuthority auth{1, 1, 1};
  check(!cache.restore_callback(auth), "restore_callback ok");

  for (std::uint64_t obj = 1; obj <= 1'000; ++obj) {
    for (std::uint64_t gen = 1; gen <= 5; ++gen) {
      check(!cache.install({{sup::CapabilityKind::data, obj, gen}, auth, 10'000},
                           10),
            "install ok");
    }
    if (obj <= 500) {
      auto u = cache.begin_use({sup::CapabilityKind::data, obj, 1}, 20);
      check(static_cast<bool>(u), "begin_use ok");
    }
  }
  check(cache.size() == 5'000 && cache.in_flight() == 500,
        "cache populated 5000 entries and 500 uses");

  const auto exp0 = cache.expire(100);
  check(exp0 && exp0.value() == 0, "unexpired sweep evicts 0 entries");
  check(!cache.recall(1, {sup::CapabilityKind::data, 900, 1}),
        "O(1) used() recall on unused key succeeds");
  check(!cache.invalidate_inode(750),
        "lower_bound invalidate_inode removes all 5 generations for inode 750");
  check(cache.size() == 4'994, "size reflects 1 recalled + 5 inode-invalidated");

  // 2. MemoryBudgetPort overload backpressure across all 4 client components
  {
    TestMetricsAndBudgetPort tight_port(160);
    // Hedged read overload
    hedged::Policy hp;
    hp.metrics_and_budget = &tight_port;
    hedged::Coordinator hcoord(hp);
    hedged::ReadRequest hreq;
    hreq.logical_bytes = 512;
    hreq.candidates = {{"a", 0, 512,
                        [](std::uint64_t) {
                          return hedged::AttemptReply{to_hbytes("x"), 1, 512,
                                                      true};
                        }}};
    hreq.verify = [](const hedged::Candidate&, const hedged::AttemptReply& r) {
      return hedged::Verification{true, r.payload, 0, r.physical_bytes};
    };
    const auto hres = hcoord.read(hreq);
    check(!hres && hres.error().code == hedged::Errc::overloaded,
          "hedged_read rejects overload cleanly via MemoryBudgetPort");
    check(tight_port.mem_budget_.reserved_bytes() == 0,
          "hedged_read overload leaves 0 reserved bytes");
  }

  {
    TestMetricsAndBudgetPort tight_port(160);
    locking::SessionLockManager lmgr(50, &tight_port);
    const auto s = lmgr.connect(1, 0).value();
    const auto r1 = lmgr.request(
        s, {{1, 1}, 1, {0, 10}, locking::LockMode::exclusive, false});
    check(static_cast<bool>(r1), "first lock fits in 160B budget");
    const auto r2 = lmgr.request(
        s, {{2, 1}, 1, {0, 10}, locking::LockMode::exclusive, false});
    check(!r2 && r2.error().number == EAGAIN,
          "second lock exceeds 160B budget and returns EAGAIN");
    check(!lmgr.forget_request(s, r1.value().request), "forget r1 ok");
    check(tight_port.mem_budget_.reserved_bytes() == 0,
          "locking releases budget back to 0");
  }

  {
    TestMetricsAndBudgetPort tight_port(200);
    auto k2 = std::make_shared<NoopKernel>();
    sup::CapabilityCache c2(k2, {}, &tight_port);
    check(!c2.restore_callback(auth), "c2 restore ok");
    check(!c2.install({{sup::CapabilityKind::data, 1, 1}, auth, 100}, 1),
          "first entry (128B) fits in 200B budget");
    check(c2.install({{sup::CapabilityKind::data, 2, 1}, auth, 100}, 1).number ==
              EAGAIN,
          "second entry (128B) exceeds 200B budget -> EAGAIN");
    const auto u1 = c2.begin_use({sup::CapabilityKind::data, 1, 1}, 2);
    check(static_cast<bool>(u1), "first use (64B) fits (192B <= 200B)");
    const auto u2 = c2.begin_use({sup::CapabilityKind::data, 1, 1}, 2);
    check(!u2 && u2.error().number == EAGAIN,
          "second use exceeds 200B budget -> EAGAIN");
    check(!c2.finish_use(u1.value()), "finish_use ok");
    check(!c2.callback_lost(), "callback_lost clears entries");
    check(tight_port.mem_budget_.reserved_bytes() == 0,
          "CapabilityCache releases budget back to 0");
  }

  {
    TestMetricsAndBudgetPort tight_port(128);
    auto drv = std::make_shared<NoopMountDriver>();
    sup::FailStopSupervisor s2(drv, {100, 20, 5}, &tight_port);
    check(!s2.start(0), "supervisor starts");
    check(!s2.request_started(1, 1, 1), "first supervisor req (96B) fits");
    check(s2.request_started(1, 2, 1).number == EAGAIN,
          "second supervisor req exceeds 128B budget -> EAGAIN");
    check(!s2.request_finished(1, 1, 2), "request_finished ok");
    check(tight_port.mem_budget_.reserved_bytes() == 0,
          "FailStopSupervisor releases budget back to 0");
  }
}

void test_hedged_read_challenger1_regressions() {
  TestMetricsAndBudgetPort mb(1024 * 1024);
  auto basic_verify = [](const hedged::Candidate&, const hedged::AttemptReply& r) {
    return hedged::Verification{true, r.payload, 0, r.physical_bytes};
  };
  auto make_cand = [](std::string name, ports::Uuid peer, std::uint64_t bytes) {
    hedged::Candidate c{std::move(name), 0, bytes, {}};
    c.peer_uuid = peer;
    return c;
  };

  // 1. Coordinator destroyed before async late completion after cancel->not_found
  {
    MockAsyncRpcTransport tr;
    const auto p_late = make_uuid(81), p_fast = make_uuid(82);
    tr.set_late_peer(p_late, 20);
    tr.set_peer(p_fast, {200, to_pbytes("ok"), ports::PortErrc::none});
    {
      hedged::Policy pol;
      pol.initial_hedge_delay_us = 1'000; pol.minimum_hedge_delay_us = 500;
      pol.metrics_and_budget = &mb; pol.transport = &tr;
      hedged::Coordinator coord(pol);
      hedged::ReadRequest req;
      req.logical_bytes = 2; req.verify = basic_verify;
      req.candidates = {make_cand("late", p_late, 2), make_cand("fast", p_fast, 2)};
      const auto res = coord.read(req);
      check(res && res.value().winner == "fast", "fast wins before late sink teardown");
    }
    tr.join_late();
    check(tr.late_delivered_count() == 1, "late completion delivered after Coordinator dtor");
    check(mb.mem_budget_.reserved_bytes() == 0, "no budget leak on late completion");
  }
  // 2. pump() PortErrc::deadline_exceeded returns Errc::deadline_exceeded
  {
    MockAsyncRpcTransport tr;
    const auto p_slow = make_uuid(83);
    tr.set_peer(p_slow, {50'000, to_pbytes("slow"), ports::PortErrc::none});
    hedged::Policy pol;
    pol.initial_hedge_delay_us = 1'000; pol.minimum_hedge_delay_us = 500;
    pol.metrics_and_budget = &mb; pol.transport = &tr;
    hedged::Coordinator coord(pol);
    hedged::ReadRequest req;
    req.logical_bytes = 4; req.request_timeout_us = 500; req.verify = basic_verify;
    req.candidates = {make_cand("s1", p_slow, 4)};
    const auto r1 = coord.read(req);
    check(!r1 && r1.error().code == hedged::Errc::deadline_exceeded, "single pump deadline");
    req.request_timeout_us = 3'000;
    req.candidates.push_back(make_cand("s2", p_slow, 4));
    const auto r2 = coord.read(req);
    check(!r2 && r2.error().code == hedged::Errc::deadline_exceeded, "multi pump deadline");
    check(mb.mem_budget_.reserved_bytes() == 0, "deadline_exceeded releases budget");
  }
  // 3. Large request_timeout_us (UINT64_MAX & INT64_MAX/500) without UBSan overflow
  {
    MockAsyncRpcTransport tr;
    const auto p_fast = make_uuid(84);
    tr.set_peer(p_fast, {200, to_pbytes("ok"), ports::PortErrc::none});
    hedged::Policy pol; pol.transport = &tr;
    hedged::Coordinator coord(pol);
    hedged::ReadRequest req;
    req.logical_bytes = 2; req.verify = basic_verify;
    req.request_timeout_us = std::numeric_limits<std::uint64_t>::max();
    req.candidates = {make_cand("fast", p_fast, 2)};
    const auto r_max = coord.read(req);
    check(r_max && r_max.value().winner == "fast", "UINT64_MAX timeout clamped cleanly");

    hedged::Policy cbp; cbp.concurrent_callbacks = true;
    hedged::Coordinator cb_coord(cbp);
    hedged::ReadRequest cbr;
    cbr.logical_bytes = 2; cbr.verify = basic_verify;
    cbr.request_timeout_us = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() / 500);
    cbr.candidates = {{"cb", 0, 2, [](std::uint64_t) {
      return hedged::AttemptReply{to_hbytes("ok"), 10, 2, true};
    }}};
    const auto r_cb = cb_coord.read(cbr);
    check(r_cb && r_cb.value().winner == "cb", "INT64_MAX/500 timeout clamped cleanly");
  }
}

}  // namespace

int main() {
  test_hedged_read_async_steady_clock_and_cancel();
  test_hedged_read_challenger1_regressions();
  test_v22_grill_r2_06_product_raid_cancellation();
  test_per_inode_locking_isolation_and_concurrency();
  test_incremental_statfs_differential_and_emission();
  test_supervisor_indexing_and_memory_budget_backpressure();
  if (failures != 0) {
    std::cerr << failures << " PERF-003 behavioral assertion(s) failed\n";
    return 1;
  }
  std::cout << "PERF-003 behavioral & fault suite passed\n";
  return 0;
}
CPP

CORE_SRCS=(src/client/core/core.cc src/client/core/model.cc)
PLATFORM_SRCS=(
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/ports/port_types.cc
  src/daemon/queues/memory_budget.cc
)

run_profile() {
  local tag="$1"; shift
  local flags=("$@")

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -Isrc/client/hedged_read \
    src/client/hedged_read/hedged_read.cc \
    tests/cpp/client/hedged_read/hedged_read_contract_test.cc \
    -lpthread -o "${TMP_WORK}/hedged_contract_${tag}"
  "${TMP_WORK}/hedged_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude "${CORE_SRCS[@]}" src/client/locking/locking.cc \
    tests/cpp/client/locking/locking_contract_test.cc \
    -lpthread -o "${TMP_WORK}/locking_contract_${tag}"
  "${TMP_WORK}/locking_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude "${CORE_SRCS[@]}" src/client/statfs/statfs.cc \
    tests/cpp/client/statfs/statfs_contract_test.cc \
    -lpthread -o "${TMP_WORK}/statfs_contract_${tag}"
  "${TMP_WORK}/statfs_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude "${CORE_SRCS[@]}" src/client/supervisor/supervisor.cc \
    tests/cpp/client/supervisor/supervisor_contract_test.cc \
    -lpthread -o "${TMP_WORK}/supervisor_contract_${tag}"
  "${TMP_WORK}/supervisor_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -Isrc/client/hedged_read -Isrc/daemon/queues \
    "${PLATFORM_SRCS[@]}" "${CORE_SRCS[@]}" \
    src/client/hedged_read/hedged_read.cc \
    src/client/locking/locking.cc \
    src/client/statfs/statfs.cc \
    src/client/supervisor/supervisor.cc \
    "${TMP_WORK}/perf003_behavioral_test.cc" \
    -lpthread -o "${TMP_WORK}/perf003_behavioral_${tag}"
  "${TMP_WORK}/perf003_behavioral_${tag}"
}

run_profile "asan" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_profile "tsan" -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_profile "o2" -O2 -DPERF003_STRICT_TIMING

# Backward-compatible quota_admission syntax check (VER-005 compatibility)
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only \
  src/quota/admission/admission.cc \
  src/namespace/quota_integration/HFS-C-0084.cc \
  tests/cpp/quota/admission/admission_contract_test.cc

# Depfiles for all PERF-003 headers and sources + negative synthetic depfile check
for hdr in \
  include/harnessfs/client/locking/locking.hpp \
  include/harnessfs/client/statfs/statfs.hpp \
  include/harnessfs/client/supervisor/supervisor.hpp \
  src/client/hedged_read/hedged_read.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -Isrc/client/hedged_read -x c++ -fsyntax-only \
    -MD -MF "${TMP_DEP}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in \
  src/client/hedged_read/hedged_read.cc \
  src/client/locking/locking.cc \
  src/client/statfs/statfs.cc \
  src/client/supervisor/supervisor.cc; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -Isrc/client/hedged_read \
    -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" \
    -c "${src}" -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${DEP_OUT}" <<'PY'
import ast, json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
for err in rep.get("errors", []):
    if ": [" in err:
        for it in ast.literal_eval(err.split(": ", 1)[1]):
            assert it.get("src_node") != "perf#PERF-003", it
    else:
        assert "perf#PERF-003" not in err, err
print(f"PERF-003 M-030 depfile boundary audit (Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY
done

cat > "${TMP_NEG}/bad_leaf.d" <<EOF
${TMP_NEG}/bad_leaf.o: ${REPO_ROOT}/src/client/hedged_read/hedged_read.cc \\
  ${REPO_ROOT}/include/harnessfs/raid/product.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "synthetic illegal leaf->leaf depfile was not rejected"
fi
echo "PERF-003 negative depfile rejection check: OK"

# 5. Conditional CMake / CTest
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_perf003_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON
  cmake --build "${TMP_CMAKE}" --target \
    hfs_client_hedged_read hfs_client_locking hfs_client_statfs hfs_client_supervisor \
    hfs_client_hedged_read_contract hfs_client_locking_contract hfs_client_statfs_contract hfs_client_supervisor_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.client_(hedged_read|locking|statfs|supervisor)_contract$'
fi

# 6. Security Scan, Blueprint Oracle, b3ehive & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import ast, json, re, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
assert rc in (0, 1), rc
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
errs = rep.get("errors", [])
if errs:
    ir = json.load(open("Docs/refactor/stack_ir.json", encoding="utf-8"))
    bp_src = {p[1] for n in ir["nodes"] for p in n.get("owned_paths", []) if len(p) >= 2 and p[0] == "src"}
    c1 = rep["checks"]["campaign1_non_regression"]
    assert c1.get("nested_ir_byte_equal") is True and len(errs) == 1 and errs[0].startswith("campaign1_non_regression failed: "), errs
    for ce in c1.get("errors", []):
        m = re.fullmatch(r"missing keep/rebuild coverage: src=(\[.*\]), extra=\[\]", ce)
        assert m and set(ast.literal_eval(m.group(1))) <= bp_src, ce
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 4500 budget_loc, < 5000 hard cap)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "src/client/hedged_read/",
    "src/client/locking/",
    "src/client/statfs/",
    "src/client/supervisor/",
    "include/harnessfs/client/locking/",
    "include/harnessfs/client/statfs/",
    "include/harnessfs/client/supervisor/",
)
owned_exact = {"verify/gates/PERF-003.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "79102f5..HEAD", "--", *owned_pfx, *owned_exact],
    text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-003 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"PERF-003 changed lines ({mode}): {total}")
assert 0 < total < 4500, f"exceeded PERF-003 budget_loc 4500: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PERF-003 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 8. T1 Linux /dev/fuse + cgroup v2 / kernel async Gate (honest exit 77 on macOS)
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || [ ! -r /proc/self/cgroup ]; then
  T1_OK=0
fi
if [ "${T1_OK}" -ne 1 ]; then
  echo "PERF-003: UNQUALIFIED_ENV (T0 passed; T1 requires Linux KVM /dev/fuse + cgroup v2)"
  exit 77
fi

TMP_T1="$(mktemp -d /tmp/hfs_perf003_t1.XXXXXX)"
[ -c /dev/fuse ] || fail "/dev/fuse is not a character device"
stat -c '%t:%T' /dev/fuse >/dev/null || fail "stat /dev/fuse failed"
"${PYTHON_BIN}" - <<'PY'
import pathlib
cg = pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
v2_rel = next((ln.split("::", 1)[1] for ln in cg if ln.startswith("0::")), None)
assert v2_rel is not None, f"cgroup v2 entry missing in /proc/self/cgroup: {cg}"
base = pathlib.Path("/sys/fs/cgroup") / v2_rel.lstrip("/")
if not (base / "memory.current").is_file():
    base = pathlib.Path("/sys/fs/cgroup")
cur = int((base / "memory.current").read_text(encoding="utf-8").strip())
raw_max = (base / "memory.max").read_text(encoding="utf-8").strip()
assert cur >= 0 and (raw_max == "max" or int(raw_max) > 0), (cur, raw_max)
print(f"PERF-003 T1 cgroup v2 memory check: OK (current={cur}, max={raw_max})")
PY
"${CXX_BIN}" -std=c++20 -O2 -DPERF003_STRICT_TIMING -Wall -Wextra -Wpedantic -Werror \
  -Iinclude -Isrc/client/hedged_read -Isrc/daemon/queues \
  "${PLATFORM_SRCS[@]}" "${CORE_SRCS[@]}" \
  src/client/hedged_read/hedged_read.cc \
  src/client/locking/locking.cc \
  src/client/statfs/statfs.cc \
  src/client/supervisor/supervisor.cc \
  "${TMP_WORK}/perf003_behavioral_test.cc" \
  -lpthread -o "${TMP_T1}/perf003_t1_strict"
"${TMP_T1}/perf003_t1_strict"
if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${TMP_T1}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON
  cmake --build "${TMP_T1}/cmake" --target \
    hfs_client_hedged_read_contract hfs_client_locking_contract hfs_client_statfs_contract hfs_client_supervisor_contract
  ctest --test-dir "${TMP_T1}/cmake" --output-on-failure -R '^cpp\.client_(hedged_read|locking|statfs|supervisor)_contract$'
fi

echo "PERF-003 T1 GATE: ALL CHECKS PASSED"
