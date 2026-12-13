# HarnessFS v2 Performance, FUSE Fast Paths & Executable Benchmarks Blueprint

```yaml
blueprint_id: perf
role: leaf
same_name_gantt: 03_Performance_FastPath_Gantt.md
stable_id_pattern: "^PERF-\\d{3}$"
```

> Leaf blueprint owning Wave-0 FUSE backdoor removal, multi-threaded FUSE3 low-level client, real kernel local-NVMe passthrough (`FUSE_DEV_IOC_BACKING_OPEN`), real FUSE-over-`io_uring`, real async concurrent hedged reads, cached zero-waste ISA-L codec, single-pass coldifier, `O(N log N)` placement/locking/metrics, and real executable A/B competitor benchmarks.
> Strictly disjoint from sibling leaves (`ha`, `sec`, `ver`); depends only on `plt#*`.

## Goal

Eliminate every simulated/disconnected fast path and severe amplification bottleneck in `HarnessFS v0.1.0`, delivering verified low-latency multi-threaded FUSE3 reads/writes, zero-copy local-NVMe passthrough, hardware-accelerated EC/coldification, lock-free observability, and an honest, executable A/B benchmark suite against local NVMe, NFSv4.2, BeeGFS, and CephFS.

## Checklist

- [ ] [PERF-000] Wave 0 Stop-Bleeding: Excise `mount.cc:898` Shell Backdoor, Fix Null-Ctx Root Fail-Open, Remove `access()` Bypass & Replace Hand-Typed `libfuse3` ABI
  - layer: L0
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/client/mount/, include/harnessfs/client/core/mount.hpp, tests/cpp/client/mount/, verify/gates/PERF-000.sh
  - oracle: verify/gates/PERF-000.sh
  - tier: T1
  - budget: loc<2500
  - est_loc: 1400
  - estimate_basis: src/client/mount/ (864 nloc) + mount.hpp + targeted security/ABI replacement & canary tests (~1400 non-blank LOC)
  - canon: [HFS-V01, EXT-FUSE, EXT-POSIX]
  - capability: [locked-cpp-rust-build, cluster-core-types]
  - resolves: [AUD-SEC-01, AUD-SEC-04, AUD-SEC-12]
  - deliverables: Delete `src/client/mount/mount.cc:898` (`::system(...)` xfstests log-forging shell backdoor + unquoted `$RESULT_BASE` command injection); replace hand-declared `FuseFileInfo`/`FuseLowLevelOperations` structs with official locked `<fuse3/fuse_lowlevel.h>`; fail closed (`EIO`/`EACCES`) when `fuse_req_ctx()` is null instead of defaulting to `uid=0, gid=0`; pass caller `uid`/`gid`/groups into `access`, `setattr`, `unlink`, `rmdir`, `rename`, `link`, `open`, `*xattr` via `PosixAuthEnforcer` (`PLT-006`) removing the always-allow `access_callback`; fix signed 64-bit overflow UB in `tv_sec * 1e9 + tv_nsec` (`mount.cc:550-553`).
  - verification: CI grep gate asserts `0` occurrences of `::system(`, `std::system(`, or `popen(` in `src/`; runtime canary with `RESULT_BASE` and poisoned `PATH` spawns `0` child processes; unit test with null `fuse_req_ctx()` returns `EIO`/`EACCES`; unprivileged `access()` on `0600` file returns `EACCES`.

- [ ] [PERF-001] Multi-Threaded FUSE3 Low-Level Client, Positive Capability-Bounded TTLs, Active `InodeCache`, `write_buf`, `readdirplus` & `O_DIRECT`
  - layer: L3
  - depends_on: [PERF-000, plt#PLT-001, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/client/mount/, src/client/core/, src/client/namespace_ops/, src/client/namespace_backend/, include/harnessfs/client/core/, include/harnessfs/client/namespace_ops/, tests/cpp/client/core/, verify/gates/PERF-001.sh
  - oracle: verify/gates/PERF-001.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3800
  - estimate_basis: src/client/mount (864 nloc) + src/client/core (909 nloc) + namespace_ops (566 nloc) + namespace_backend (131 nloc) + include/core & namespace_ops + MT/cache/readdirplus tests (~3800 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types]
  - resolves: [AUD-PERF-02, AUD-ARCH-06]
  - deliverables: Switch `LibfuseSession` from single-threaded `fuse_session_loop` to multi-threaded `fuse_session_loop_mt`; store session pointer directly in `fuse_req_userdata(req)` eliminating the global `callback_mutex_` scan; implement `init` capability negotiation (`FUSE_CAP_ASYNC_READ`, `FUSE_CAP_PARALLEL_DIROPS`, `FUSE_CAP_POSIX_ACL`, bounded `max_write`, writeback cache disabled for EC), `forget`, zero-copy `write_buf`, and `readdirplus`; set positive entry/attribute TTLs strictly bounded by granted metadata capability lease expiry + callback invalidation; activate read-through `InodeCache::find()` on `lookup`/`getattr`; implement `O(1)` paginated cursor `readdir` with pre-reserved buffer; support `O_DIRECT` instead of returning `EOPNOTSUPP`; replace `std::unique_ptr<T>` inside `client::core::Result<T>` with inline `std::optional<T>` (0 heap allocs) and switch per-handle read lock to `std::shared_mutex`; eliminate `src/client/namespace_backend/HFS-C-0016.cc` task-ID file; expose `VersionShadowHook` (`PLT-006`) dispatch for `.hfs/`, `ioctl`/`FICLONE`, and `copy_file_range`.
  - verification: 8-thread `fio` 4 KiB random read scales `>= 4x` over 1 thread; `find` over 10k files issues `<= O(N)` FUSE requests; warm kernel `stat` p99 `<= 10 us`; `Result<Inode>` allocator test asserts `0` `operator new` calls; `O_DIRECT` open/read/write succeeds.

- [ ] [PERF-002] Real Kernel Local-NVMe Passthrough (`FUSE_DEV_IOC_BACKING_OPEN`) & Real FUSE-over-`io_uring` Transport (Wired into `hfsd`)
  - layer: L3
  - depends_on: [PERF-001, plt#PLT-003, plt#PLT-004]
  - owned_paths: src/client/passthrough/, src/client/io_uring/, src/client/fast_path_dispatch/, tests/cpp/client/passthrough/, tests/cpp/client/io_uring/, verify/gates/PERF-002.sh
  - oracle: verify/gates/PERF-002.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3300
  - estimate_basis: src/client/passthrough (210 nloc) + src/client/io_uring (471 nloc) + fast_path_dispatch (628 nloc) rewritten with real kernel backing-file ioctl & io_uring ring wiring + TSan/ASan tests (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE]
  - capability: [format-schema-v2, ffi-abi-v2]
  - resolves: [AUD-PERF-03, AUD-PERF-04, AUD-SEC-12, AUD-ARCH-06]
  - deliverables: Replace `passthrough.cc`'s in-memory `std::map<GenerationKey, Bytes>` copy cache with real local-NVMe immutable cache files opened with `FUSE_DEV_IOC_BACKING_OPEN` / `fuse_passthrough_open` (`FOPEN_PASSTHROUGH`, `backing_id`) gated on Linux >= 6.9 + libfuse >= 3.17 + verified immutable generation + `O(log N)` lease revocation (`lower_bound`); fix `io_uring.cc` half-zeroed 128-byte SQE (`std::memset(sqe, 0, sqe_stride)`), strict-aliasing UB (`std::memcpy`), `noexcept` heap allocation abort (pre-allocated fixed ring slots, zero `std::list`), remove thread-unsafe runtime `::setenv("FUSE_URING_ENABLE", ...)` data race, and wire real `FUSE_CAP_IO_URING` negotiation (Linux >= 6.14 + libfuse >= 3.18.2) cleanly into `LowLevelMount`; consolidate `HFS-C-0042`/`HFS-C-0043` files out of `fast_path_dispatch/`.
  - verification: On Linux >= 6.9, `strace`/`bpftrace` on `/dev/fuse` proves `0` userspace `FUSE_READ` calls after `FOPEN_PASSTHROUGH` on local cached immutable file; on Linux >= 6.14, `hfsd --mount` opens `anon_inode:[io_uring]` and serves >99% ops via `io_uring_enter`; poison-byte test verifies bytes `[64..127]` of 128B SQE are zeroed; TSan clean under concurrent `getenv()` stress.

- [ ] [PERF-003] Real Async Concurrent Adaptive Hedged Reads, Per-File `SessionLockManager`, Incremental `statfs` & `O(log N)` Capability Cache
  - layer: L3
  - depends_on: [PERF-001, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/client/hedged_read/, src/client/locking/, src/client/statfs/, src/client/supervisor/, include/harnessfs/client/locking/, include/harnessfs/client/statfs/, include/harnessfs/client/supervisor/, verify/gates/PERF-003.sh
  - oracle: verify/gates/PERF-003.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3400
  - estimate_basis: src/client/{hedged_read,locking,statfs,supervisor} (550+476+574+521=2121 nloc) + headers + real async epoll/io_uring hedge racer & lock/statfs benchmarks (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE]
  - capability: [format-schema-v2, cluster-core-types]
  - resolves: [AUD-PERF-05, AUD-PERF-12]
  - deliverables: Replace `hedged_read.cc`'s synchronous serial logical-time simulator with true concurrent non-blocking RPC racing (`steady_clock` hedge timer + in-flight cancellation on first verified HOT replica or fastest `k` verified COLD shards) and wire into live client read path; partition `SessionLockManager` lock/pending queues per inode eliminating cross-file head-of-line blocking and `O(L log L)` global re-sorts; make `statfs::CapacityTracker` maintain incremental cached waterfill endpoints outside hot allocation mutex; index `CapabilityCache` active uses by capability ID (`O(1)` expiry) and use `lower_bound` per inode (`O(log N + k_inode)`).
  - verification: Wall-clock fault test with 100 ms slow primary and 1 ms backup at 5 ms hedge delay completes in `< 15 ms` (`steady_clock`); blocked exclusive waiter on file A delays non-conflicting lock on file B by `< 50 us`; 100k capability expiries finish in `< 10 ms`.

- [ ] [PERF-004] Zero-Waste Cached ISA-L Codec & Single-Pass Batched Coldifier (`1x` Read/BLAKE3/EC)
  - layer: L3
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003]
  - owned_paths: src/codec/, include/harnessfs/codec/, src/coldifier/, include/harnessfs/coldifier/, tests/cpp/codec/, tests/cpp/coldifier/, tests/property/codec/, verify/gates/PERF-004.sh
  - oracle: verify/gates/PERF-004.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: src/codec+inc (657 nloc) + src/coldifier+inc (1051 nloc) + precomputed ISA-L table cache, SIMD XOR, single-pass coldifier & perf/property tests (~2300 non-blank LOC)
  - canon: [EXT-ISAL, EXT-BLAKE3, HFS-SPEC]
  - capability: [locked-cpp-rust-build, crypto-primitives, format-schema-v2]
  - resolves: [AUD-PERF-08, AUD-PERF-09]
  - deliverables: Link `libisal` via locked dependency policy (`PLT-000`); precompute and cache ISA-L `ec_init_tables` once per fixed `MatrixId` (zero per-stripe allocations); compute ONLY the `m` parity rows during `encode()` (never GF-multiplying `k` identity data rows); add word-wide/SIMD XOR fast path for `m=1`; skip matrix inversion and parity re-encoding in `decode()` when all `k` data shards are healthy (`0` GF ops); refactor `coldifier::Executor` to read each 4 MiB HOT extent ONCE (`RA = 1.0x`), hash via SIMD BLAKE3 ONCE, EC-encode ONCE, seal all `k+m` shards in parallel, and persist progress in `<= 2` `hfs_wal` syncs (eliminating `7x` amplification & 16 syncs on `4+2`).
  - verification: Single-core `pq_4_2_v1` 4 MiB `encode()` `>= 8 GB/s`, healthy `decode()` `>= 15 GB/s` with `0` GF ops; coldifying 4 MiB extent calls `read_hot` exactly `1` time, `codec::encode` `1` time, and `<= 2` journal syncs; all `tests/property/codec/` tests pass.

- [ ] [PERF-005] `O(D log D + Rows*W)` Placement Compiler & Lock-Free Time-Windowed HDR `metrics::Registry`
  - layer: L3
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/placement/, include/harnessfs/placement/, src/metrics/, include/harnessfs/metrics/, tools/placement_reference/, tests/cpp/placement/, tests/cpp/metrics/, verify/gates/PERF-005.sh
  - oracle: verify/gates/PERF-005.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/placement+inc (915 nloc) + src/metrics+inc (669 nloc) + placement_reference cleanup + lock-free HDR histogram & 1024-device scale bench (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, cluster-core-types]
  - resolves: [AUD-PERF-12, AUD-ARCH-06]
  - deliverables: Optimize `placement::compile()`/`validate()` to `O(D log D + Rows * W)` using native `__uint128_t` division, dense integer node/device indices, zero per-row `std::set<std::string>` allocations, single-pass validation, and advancing device cursors; rename `tools/placement_reference/HFS-C-0097/` cleanly; replace `metrics::Registry`'s single global mutex + 16,384-sample sort with sharded per-thread lock-free time-windowed HDR histograms (with explicit TTL decay so idle clusters never keep stale spikes forever), per-workload p99 isolation (a single slow `fsync` cannot trip `read` throttle), and wire live into `hfsd` Prometheus endpoint + `metrics::render_status`.
  - verification: 64-node x 16-device (1,024 devices) `compile()+validate()` finishes `< 20 ms`; 8-thread `observe_workload` while scraping `snapshot()` at 100 Hz keeps `observe_workload` p99 `< 1 us`; idle recovery test confirms `repair_share` returns to 100% after `window_ttl`.

- [ ] [PERF-006] Real Executable A/B Benchmark Runner & `O(R)` Batched Rust Runner/Scheduler Journals
  - layer: L4
  - depends_on: [PERF-001, PERF-004, PERF-005, plt#PLT-000, plt#PLT-005]
  - owned_paths: benchmarks/, tools/benchmark_audit/, tests/benchmark/, verify/gates/PERF-006.sh
  - oracle: verify/gates/PERF-006.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3800
  - estimate_basis: benchmarks/ (4996 nloc across Rust/C++) refactored for real subprocess execution, CLI alignment & O(R) batched journals (~3800 changed LOC)
  - canon: [HFS-SPEC, B3-V33]
  - capability: [locked-cpp-rust-build, cluster-test-harness]
  - resolves: [AUD-VERIF-02]
  - deliverables: Implement real subprocess execution in `benchmarks/runner/` driving actual `git clone/fetch/status/checkout`, `cmake` build loop, `tar` extract, tree walk, `fio` sequential & 4 KiB random (`O_DIRECT` + buffered) workloads, and fault-injected repair workloads across HarnessFS, local NVMe, NFSv4.2, BeeGFS, and CephFS; resolve all `{adapter}`/`{io-tool}`/`{metadata-tool}` placeholders and align every adapter command verbatim with live `hfs` CLI (`PLT-007` contract); refactor `benchmarks/runner/core/src/lib.rs` and `benchmarks/scheduler/src/ledger.rs` to eliminate `O(R^2)` state-map clones and `R` individual `fsync`s during plan creation (`<= 2 fsync`s, `< 500 ms` for 10,000+ runs).
  - verification: End-to-end CI run executes `hfs_benchmark_adapter_runner` against mounted `hfsd` for >=1 micro + >=1 real workload with 0 placeholder/nonexistent CLI errors; `Runner::create()` for 10,000 runs completes `< 500 ms` with `<= 2 fsync`s; all Rust benchmark crate tests pass offline.

- [ ] [PERF-007] Representative Harness A/B Competitor Matrix, Anti-Cherry-Picking Audit & Measured M4 Fast-Path Gate
  - layer: L5
  - depends_on: [PERF-002, PERF-003, PERF-006, plt#PLT-005]
  - owned_paths: Docs/benchmarks/v2_ab_matrix.md, tests/release/benchmark_gate/, verify/gates/PERF-007.sh
  - oracle: verify/gates/PERF-007.sh
  - tier: T1
  - budget: loc<3000
  - est_loc: 1800
  - estimate_basis: preregistered A/B matrix execution harness, paired 95% bootstrap CI report generator & independent benchmark_audit gate (~1800 non-blank LOC)
  - canon: [HFS-SPEC, HFS-CBP, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-02, AUD-VERIF-03]
  - deliverables: Execute complete Design Spec §6.1 preregistered A/B matrix (cold & warm, healthy & degraded/repair, >=7 microblocks, >=10 real reps, >=5 failure identities x 5 reps) on disclosed equivalent durability against local NVMe, NFSv4.2, BeeGFS, and CephFS; publish raw samples, failed/tie/inconclusive cells, CPU cycles/byte, network/EC amplification, rebuild time, and foreground p99 during repair; pass `tools/benchmark_audit` anti-cherry-picking verification; honestly close open Community gates `HFS-C-0044`, `0045`, `0046`, `0054`, `0055`, `0062`.
  - verification: `tools/benchmark_audit` verifies zero omitted/cherry-picked cells and valid 95% bootstrap CIs; all applicable §6 SLOs pass on frozen Linux benchmark hardware.

## Decisions

- DECIDE fuse_backdoor_owner=perf#PERF-000_L0 because `perf` exclusively owns `src/client/mount/` under `dag_ordered`, preventing sibling leaf path conflicts with `sec` while still landing backdoor removal in Wave 0 (`M-000`).
- DECIDE passthrough_mechanism=linux_fuse_dev_ioc_backing_open because in-memory `std::map<GenerationKey, Bytes>` copies violate Design Spec §6 and fail to bypass FUSE data copies; fall back cleanly to standard cached reads on kernels `< 6.9` without claiming passthrough acceleration.
