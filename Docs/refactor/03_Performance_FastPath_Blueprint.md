# HarnessFS v2 Performance, FUSE Fast Paths & Executable Benchmarks Blueprint

```yaml
blueprint_id: perf
role: leaf
same_name_gantt: 03_Performance_FastPath_Gantt.md
stable_id_pattern: "^PERF-\\d{3}$"
```

> Leaf blueprint owning Wave-0 FUSE backdoor removal, 3-tier multi-threaded FUSE3 low-level client, real kernel local-NVMe passthrough (`FUSE_DEV_IOC_BACKING_OPEN`), real FUSE-over-`io_uring`, real async concurrent hedged reads, cached zero-waste ISA-L codec, single-pass coldifier paced by `BackgroundSchedulerBudget`, `O(N log N)` placement/locking/metrics, and real executable A/B competitor benchmarks.
> Strictly disjoint from sibling leaves (`ha`, `sec`, `ver`, `git`, `raid`); consumes cross-domain capabilities exclusively via `plt#PLT-011` dependency-inversion ports (`0` sibling leaf links).

## Goal

Eliminate every simulated/disconnected fast path and severe amplification bottleneck in `HarnessFS v0.1.0`, delivering verified 3-tier Linux `6.8`/`6.9+`/`6.14+` FUSE3 acceleration, bounded-memory backpressure, hardware-accelerated EC/coldification, lock-free observability, and an honest executable A/B benchmark suite (`T2`) against local NVMe, NFSv4.2, BeeGFS, and CephFS.

## Checklist

- [ ] [PERF-000] Wave 0 Stop-Bleeding: Excise `mount.cc:898` Shell Backdoor, Fix Null-Ctx Root Fail-Open, Capture `fuse_req_getgroups()`, Remove `access()` Bypass & Replace Hand-Typed `libfuse3` ABI
  - layer: L0
  - depends_on: [plt#PLT-000]
  - owned_paths: src/client/mount/, include/harnessfs/client/core/mount.hpp, tests/cpp/client/mount/, verify/gates/PERF-000.sh
  - oracle: verify/gates/PERF-000.sh
  - tier: T0
  - budget: loc<2500
  - est_loc: 1450
  - estimate_basis: src/client/mount/ (864 nloc) + mount.hpp + Wave-0 stop-bleeding security/ABI replacement, fuse_req_getgroups() capture & canary tests (~1450 non-blank LOC)
  - canon: [HFS-V01, EXT-FUSE, EXT-POSIX]
  - capability: [locked-cpp-rust-build]
  - resolves: [AUD-SEC-01, AUD-SEC-04, AUD-SEC-12]
  - deliverables: Strictly Wave-0 stop-bleeding (zero L1 dependencies so Wave 0 executes immediately): delete `src/client/mount/mount.cc:898` (`::system(...)` xfstests log-forging shell backdoor + unquoted `$RESULT_BASE` command injection); replace hand-declared `FuseFileInfo`/`FuseLowLevelOperations` structs with official pinned `<fuse3/fuse_lowlevel.h>`; fail closed (`EIO`/`EACCES`) when `fuse_req_ctx()` is null instead of defaulting to `uid=0, gid=0`; capture full supplementary groups via **`fuse_req_getgroups()`** into the local request context (ready for `PosixAuthEnforcer` hookup in `PERF-001` at L3); remove the always-allow `access_callback` (returning `ENOSYS` so kernel enforces mode/ACL checks until `PERF-001` wires full `PosixAuthEnforcer`); make `allow_other` opt-in with `--allowed-uid-range` & `--root-squash` guards; fix signed 64-bit overflow UB in `tv_sec * 1e9 + tv_nsec` (`mount.cc:550-553`).
  - verification: CI grep gate asserts `0` `::system(`/``std::system(`/``popen(` in `src/`; runtime canary with `RESULT_BASE` + poisoned `PATH` spawns `0` child processes; null `fuse_req_ctx()` returns `EIO`/`EACCES`; `fuse_req_getgroups()` capture unit test passes cleanly.

- [ ] [PERF-001] 3-Tier Multi-Threaded FUSE3 Low-Level Client (`max_pages=256`/Splice, Live `PosixAuthEnforcer`, Capability-Bounded TTLs, Active `InodeCache`, `write_buf`, `readdirplus`, `O_DIRECT` & Bounded Backpressure)
  - layer: L3
  - depends_on: [PERF-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/mount/, src/client/core/, src/client/namespace_ops/, include/harnessfs/client/core/, include/harnessfs/client/namespace_ops/, tests/cpp/client/core/, verify/gates/PERF-001.sh
  - oracle: verify/gates/PERF-001.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3850
  - estimate_basis: src/client/mount (864 nloc) + src/client/core (909 nloc) + namespace_ops (566 nloc) + include/core & namespace_ops + MT/max_pages/splice/PosixAuthEnforcer/cache/backpressure tests (~3850 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-PERF-02, AUD-SEC-04]
  - deliverables: Switch `LibfuseSession` from single-threaded `fuse_session_loop` to bounded multi-threaded `fuse_session_loop_mt` (`max_threads`, `max_idle_threads`, `max_background`, `congestion_threshold` bound to `MetricsAndBudgetPort` `MemoryBudget`/`BufferPool` in `PLT-011`); wire `CallerIdentity{uid, gid, supplementary_groups}` captured via `fuse_req_getgroups()` into live `access`, `setattr`, `create`, `unlink`, `rmdir`, `rename`, `link`, `open`, `*xattr` callbacks through `PosixAuthEnforcer` (`PLT-006`); store session pointer directly in `fuse_req_userdata(req)` eliminating the global `callback_mutex_` scan; implement `init` negotiating Tier-A Ubuntu 24.04 (`Linux 6.8`/statically linked `libfuse 3.18.2`) baseline (`FUSE_CAP_ASYNC_READ`, `FUSE_CAP_PARALLEL_DIROPS`, `FUSE_CAP_POSIX_ACL`, `FUSE_CAP_SPLICE_WRITE`, `FUSE_CAP_SPLICE_MOVE`, `max_pages = 256` [1 MiB], `max_write = 1 MiB`, `max_readahead = 4 MiB`, writeback cache OFF for EC), `forget`, zero-copy `write_buf`, and `readdirplus`; set positive entry/attribute TTLs strictly bounded by metadata capability lease expiry + callback invalidation; activate read-through `InodeCache::find()` on `lookup`/`getattr`; implement `O(1)` paginated cursor `readdir` with pre-reserved buffer; support `O_DIRECT` instead of returning `EOPNOTSUPP`; replace `std::unique_ptr<T>` inside `client::core::Result<T>` with inline `std::optional<T>` (`0` heap allocs) and switch per-handle read lock to `std::shared_mutex`; wire `VersionShadowHook` (`PLT-006`) for `.hfs/`, `ioctl`/`FICLONE`, and `copy_file_range`.
  - verification: Using non-shipped standalone FUSE harness binary (`tests/cpp/client/core/`, pre-`PLT-009` over `PLT-006`/`PLT-011` DI adapters; live `hfsd --mount` + `SEC-005` `PosixAuthEnforcer` certified in `PLT-009`/`PERF-006`/`SEC-007` per `V21-GRILL-R3-02`): 8-thread `fio` 4 KiB random read scales `>= 4x` over 1 thread; `find` over 10k files issues `<= O(N)` FUSE requests; warm kernel `stat` p99 `<= 10 us`; secondary-group `access()`/`open()` enforcement passes against DI `PosixAuthEnforcer` mock; `Result<Inode>` allocator test asserts `0` `operator new` calls; `O_DIRECT` open/read/write succeeds; Tier-A Ubuntu 24.04 Linux 6.8 cleanly mounts & runs.

- [ ] [PERF-002] Tier-B Real Kernel Local-NVMe Passthrough (`FUSE_DEV_IOC_BACKING_OPEN`) & Tier-C Real FUSE-over-`io_uring` Transport (With Honest Fallback Status)
  - layer: L3
  - depends_on: [PERF-001, plt#PLT-003, plt#PLT-004, plt#PLT-011]
  - owned_paths: src/client/passthrough/, src/client/io_uring/, src/client/fast_path_dispatch/, tests/cpp/client/passthrough/, tests/cpp/client/io_uring/, verify/gates/PERF-002.sh
  - oracle: verify/gates/PERF-002.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3300
  - estimate_basis: src/client/passthrough (210 nloc) + src/client/io_uring (471 nloc) + fast_path_dispatch (628 nloc) rewritten with 3-tier runtime probe, real backing-file ioctl & io_uring ring + TSan/ASan tests (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE]
  - capability: [format-schema-v2, ffi-abi-v2, platform-di-ports]
  - resolves: [AUD-PERF-03, AUD-PERF-04, AUD-SEC-12, AUD-ARCH-06]
  - deliverables: Replace `passthrough.cc`'s in-memory `std::map<GenerationKey, Bytes>` copy cache with real local-NVMe immutable cache files opened via `FUSE_DEV_IOC_BACKING_OPEN` / `fuse_passthrough_open` (`FOPEN_PASSTHROUGH`, `backing_id`), strictly gated on **Tier-B** (`Linux >= 6.9`, `libfuse >= 3.17`, `CONFIG_FUSE_PASSTHROUGH`, `CAP_SYS_ADMIN`, verified immutable generation, `O(log N)` lease revocation via `lower_bound`) with transparent fallback & status reason (`passthrough=off:kernel<6.9|no_cap_sys_admin`) on Tier-A Ubuntu 24.04; fix `io_uring.cc` half-zeroed 128-byte SQE (`std::memset(sqe, 0, sqe_stride)`), strict-aliasing UB (`std::memcpy`), `noexcept` heap alloc abort (pre-allocated fixed ring slots, zero `std::list`), remove thread-unsafe runtime `::setenv("FUSE_URING_ENABLE", ...)`, and wire **Tier-C** `FUSE_CAP_IO_URING` (`Linux >= 6.14`, pinned `libfuse 3.18.2+`, `CONFIG_FUSE_IO_URING`) with transparent Tier-B/A fallback on `ENOSYS`/`EPERM`; consolidate `HFS-C-0042`/`HFS-C-0043`/`HFS-C-0044` files out of `fast_path_dispatch/`.
  - verification: Using non-shipped standalone FUSE harness binary (`tests/cpp/client/{passthrough,io_uring}/`, pre-`PLT-009` `V21-GRILL-R2-05`; live shipped `hfsd --mount` certified in `PLT-009`/`PERF-006`/`PERF-007`): on Linux >= 6.9 KVM (`T1`), `strace`/`bpftrace` on `/dev/fuse` proves `0` userspace `FUSE_READ` calls after `FOPEN_PASSTHROUGH`; on Linux >= 6.14 KVM (`T1`), opens `anon_inode:[io_uring]` and serves >99% ops via `io_uring_enter`; on Linux 6.8, cleanly falls back to Tier-A with explicit status reason; poison-byte test verifies bytes `[64..127]` of 128B SQE are `0x00`; TSan clean under concurrent `getenv()`.

- [ ] [PERF-003] Real Async Concurrent Adaptive Hedged Reads, Per-File `SessionLockManager`, Incremental `statfs` & Cgroup Overload Backpressure
  - layer: L3
  - depends_on: [PERF-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/hedged_read/, src/client/locking/, src/client/statfs/, src/client/supervisor/, include/harnessfs/client/locking/, include/harnessfs/client/statfs/, include/harnessfs/client/supervisor/, verify/gates/PERF-003.sh
  - oracle: verify/gates/PERF-003.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3400
  - estimate_basis: src/client/{hedged_read,locking,statfs,supervisor} (2121 nloc) + headers + real async epoll/io_uring hedge racer, cgroup memory-cap backpressure & lock/statfs benchmarks (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE]
  - capability: [format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-PERF-05, AUD-PERF-12]
  - deliverables: Replace `hedged_read.cc`'s synchronous serial logical-time simulator with true concurrent non-blocking RPC racing via `RpcTransportPort` (`PLT-011`, `steady_clock` hedge timer + in-flight cancellation on first verified HOT replica or fastest `k` verified 1D-MDS COLD shards — explicitly NEVER cancelling Product-RAID stripes on raw shard count `== D`, cancelling only on verified systematic reads, peeling resolution, or full-rank certificate per `V22-GRILL-R2-06`!); partition `SessionLockManager` lock/pending queues per inode eliminating cross-file head-of-line blocking and `O(L log L)` global re-sorts; make `statfs::CapacityTracker` maintain incremental cached waterfill endpoints outside hot allocation mutex and emit `CapacitySnapshot` (`PLT-006`); index `CapabilityCache` active uses by capability ID (`O(1)` expiry) and use `lower_bound` per inode (`O(log N + k_inode)`); verify `MetricsAndBudgetPort` (`MemoryBudget`/`BufferPool` in `PLT-011`) rejects overload cleanly before unbounded allocation.
  - verification: Wall-clock fault test with 100 ms slow primary and 1 ms backup at 5 ms hedge delay completes `< 15 ms` (`steady_clock`); blocked exclusive waiter on file A delays unrelated file B lock `< 50 us`; cgroup memory-cap saturation test shows `0` OOM kills and clean `EAGAIN`/`overloaded` backpressure.

- [ ] [PERF-004] Zero-Waste Cached ISA-L Codec & Single-Pass `BackgroundSchedulerBudget`-Paced Coldifier (`1x` Read/BLAKE3/EC)
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/codec/, include/harnessfs/codec/, src/coldifier/, include/harnessfs/coldifier/, tests/cpp/codec/, tests/cpp/coldifier/, tests/property/codec/, verify/gates/PERF-004.sh
  - oracle: verify/gates/PERF-004.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2400
  - estimate_basis: src/codec+inc (657 nloc) + src/coldifier+inc (1051 nloc) decoupled via PLT-011 ports + precomputed ISA-L table cache, SIMD XOR, single-pass paced coldifier & perf/property tests (~2400 non-blank LOC)
  - canon: [EXT-ISAL, EXT-BLAKE3, HFS-SPEC]
  - capability: [locked-cpp-rust-build, crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-PERF-08, AUD-PERF-09]
  - deliverables: Implement `ErasureCodecPort` (`PLT-011`, `specs/wire_and_ports_v2.md` §5, promoted to L2 so `PLT-008` links real accelerated codec in Wave 2); link `libisal` via locked dependency policy (`PLT-000`); precompute & cache ISA-L `ec_init_tables` once per fixed `MatrixId` (zero per-stripe allocations); compute ONLY the `m` parity rows during `encode()`; add word-wide/SIMD XOR fast path for `m=1`; skip matrix inversion & parity re-encoding in `decode()` when all `k` data shards are healthy (`0` GF ops); decouple `coldifier::Executor` onto `StorageTargetPort`/`MetadataStateMachinePort` (`ManifestReader` view)/`MetricsAndBudgetPort` (`BackgroundSchedulerBudget`) (`PLT-011`) so it reads each 4 MiB HOT extent ONCE (`RA = 1.0x`), hashes via SIMD BLAKE3 ONCE, EC-encodes ONCE, seals all `k+m` shards in parallel within foreground-p99-aware token buckets, and persists progress in `<= 2` `hfs_wal` syncs.
  - verification: Single-core `pq_4_2_v1` 4 MiB `encode()` `>= 8 GB/s`, healthy `decode()` `>= 15 GB/s` (`0` GF ops); coldifying 4 MiB extent calls `read_hot` exactly `1` time, `codec::encode` `1` time, and `<= 2` syncs; all `tests/property/codec/` tests pass.

- [ ] [PERF-005] `O(D log D + Rows*W)` Placement Compiler & Lock-Free Time-Windowed HDR `metrics::Registry` (Zero `metrics -> repair`/`client_statfs` Cycles)
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/placement/, include/harnessfs/placement/, src/metrics/, include/harnessfs/metrics/, tools/placement_reference/, tests/cpp/placement/, tests/cpp/metrics/, verify/gates/PERF-005.sh
  - oracle: verify/gates/PERF-005.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3550
  - estimate_basis: src/placement+inc (915 nloc, incl. Community plain 1D RAID-5 3+1/2+1 omitted-policy default) + src/metrics+inc (669 nloc) + explicit 2x move-line accounting on tools/placement_reference/HFS-C-0097 cleanup (461 physical lines = 922 move lines, V22-GRILL-R2-69) + lock-free HDR histogram & 1024-device scale bench (~3550 cumulative changed LOC, strictly < 4600 < 5000)
  - canon: [HFS-SPEC, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-PERF-12, AUD-ARCH-06]
  - deliverables: Implement `PlacementResolverPort` & `MetricsAndBudgetPort` (`MetricsSink` + `BackgroundSchedulerBudget`, `PLT-011` `specs/wire_and_ports_v2.md` §5, promoted to L2 so `PLT-008` links live placement/metrics in Wave 2), breaking the `metrics -> repair_flow` cycle, breaking `metrics -> client_statfs` via `PLT-006` `CapacitySnapshot`, and removing direct `PLT-004 -> placement` reverse linkage; optimize `placement::compile()`/`validate()` to `O(D log D + Rows * W)` using native `__uint128_t` division, dense integer node/device indices, zero per-row `std::set<std::string>` allocations, single-pass validation, and advancing device cursors; rename `tools/placement_reference/HFS-C-0097/` cleanly; replace `metrics::Registry`'s single global mutex + 16,384-sample sort with sharded per-thread lock-free time-windowed HDR histograms (with explicit TTL decay so idle clusters recover to 100% repair share), per-workload p99 isolation (slow `fsync` cannot trip `read` throttle), and Prometheus export.
  - verification: 64-node x 16-device (1,024 devices) `compile()+validate()` `< 20 ms`; 8-thread `observe_workload` while scraping `snapshot()` at 100 Hz keeps `observe_workload` p99 `< 1 us`; idle recovery test confirms `repair_share` returns to 100% after `window_ttl`; `0` link edge from `metrics` to `repair` or `client_statfs`.

- [ ] [PERF-006] Real Executable A/B Benchmark Runner & `O(R)` Batched Rust Runner/Scheduler Journals
  - layer: L4
  - depends_on: [PERF-001, PERF-004, PERF-005, plt#PLT-000, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: benchmarks/, tools/benchmark_audit/, tests/benchmark/, verify/gates/PERF-006.sh
  - oracle: verify/gates/PERF-006.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3800
  - estimate_basis: targeted surgical refactor of benchmarks/ (4996 nloc existing, preserving clean Rust crates & audit modules, never wholesale rewrite) for real subprocess execution, live hfs CLI alignment & O(R) batched journals (~3800 changed LOC)
  - canon: [HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build, cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-VERIF-02]
  - deliverables: Perform a targeted surgical refactor of `benchmarks/runner/` (preserving existing clean Rust analysis/audit crates) to implement real subprocess execution driving actual `git clone/fetch/status/checkout`, `cmake` build loop, `tar` extract, tree walk, `fio` sequential & 4 KiB random (`O_DIRECT` + buffered), and fault-injected repair workloads across HarnessFS (`PLT-009` + `PLT-012`), local NVMe, NFSv4.2, BeeGFS, and CephFS; resolve all `{adapter}`/`{io-tool}`/`{metadata-tool}` placeholders and align every adapter command verbatim with live `hfs` CLI (`PLT-012`); refactor `benchmarks/runner/core/src/lib.rs` and `benchmarks/scheduler/src/ledger.rs` to eliminate `O(R^2)` state-map clones and `R` individual `fsync`s during plan creation (`<= 2 fsync`s, `< 500 ms` for 10,000+ runs).
  - verification: End-to-end `T1` CI run executes `hfs_benchmark_adapter_runner` against mounted `hfsd` (`PLT-009`) + `hfs` (`PLT-012`) for >=1 micro + >=1 real workload with `0` placeholder/nonexistent CLI errors; `Runner::create()` for 10,000 runs completes `< 500 ms` with `<= 2 fsync`s; all Rust benchmark crates pass offline (`T0`).

- [ ] [PERF-007] Representative Harness A/B Competitor Matrix (`T2` 4-Node 25GbE Lab), Background-P99 Isolation & Measured M4 Fast-Path Gate
  - layer: L5
  - depends_on: [PERF-002, PERF-003, PERF-006, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: Docs/benchmarks/v2_ab_matrix.md, tests/release/benchmark_gate/, verify/gates/PERF-007.sh
  - oracle: verify/gates/PERF-007.sh
  - tier: T2
  - budget: loc<3000
  - est_loc: 1850
  - estimate_basis: preregistered A/B matrix execution harness, paired 95% bootstrap CI report generator, NUMA/IRQ+background-p99 gate & independent benchmark_audit check (~1850 non-blank LOC)
  - canon: [HFS-SPEC, HFS-CBP, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-VERIF-02, AUD-VERIF-03]
  - deliverables: Execute complete Design Spec §6.1 preregistered A/B matrix on the frozen 4-node 25GbE + enterprise NVMe lab (cold & warm, healthy & degraded/repair, >=7 microblocks, >=10 real reps, >=5 failure identities x 5 reps, NUMA/NIC-IRQ reserved cores) on disclosed equivalent durability against local NVMe, NFSv4.2, BeeGFS, and CephFS using live `PLT-009`/`PLT-012` binaries; verify foreground read/metadata p99 degrades `<= 15%` during simultaneous active coldifier + cleaner + rebalance (`BackgroundSchedulerBudget`); publish raw samples, failed/tie/inconclusive cells, CPU cycles/byte, network/EC amplification, rebuild time, and p99 under repair; pass `tools/benchmark_audit`; honestly close open Community gates `HFS-C-0044`, `0045`, `0046`, `0054`, `0055`, `0062` (exits `77` outside frozen `T2` lab, never `0`).
  - verification: `tools/benchmark_audit` verifies zero omitted/cherry-picked cells and valid 95% bootstrap CIs; all applicable §6 SLOs pass on frozen `T2` hardware.

## Decisions

- DECIDE fuse_backdoor_owner=perf#PERF-000_L0 because `perf` exclusively owns `src/client/mount/` under `dag_ordered`, preventing sibling leaf path conflicts with `sec` while still landing backdoor removal, null-ctx fail-closed, and `fuse_req_getgroups()` capture immediately in Wave 0 (`M-000`, depending only on `PLT-000`), then wiring live `PosixAuthEnforcer` in `PERF-001` (`L3`).
- DECIDE passthrough_and_iouring_matrix=3_tier_runtime_degradation because Ubuntu 24.04 baseline is Linux 6.8; statically linking pinned `libfuse 3.18.2` (`PLT-000`) lets Tier-A MT `/dev/fuse` + `max_pages=256`/splice run everywhere, Tier-B `FUSE_DEV_IOC_BACKING_OPEN` activate on Linux `>=6.9`, and Tier-C `FUSE_CAP_IO_URING` activate on Linux `>=6.14` with honest status telemetry on downgrade.
