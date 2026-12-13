# 03_Performance_FastPath — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/03_Performance_FastPath_Blueprint.md` (`blueprint_id: perf`, `sha256: fceeae5849d5f1b3`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **8** | Total Est LOC: **22,650**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `PERF-000` | Wave 0 Stop-Bleeding: Excise `mount.cc:898` Shell Backdoor, Fix Null-Ctx Root Fail-Open, Capture `fuse_req_getgroups()`, Remove `access()` Bypass & Replace Hand-Typed `libfuse3` ABI | `1,450 / loc<2500` | `[plt#PLT-000]` | `verify/gates/PERF-000.sh` |
| `L2` | `[ ]` | `PERF-004` | Zero-Waste Cached ISA-L Codec & Single-Pass `BackgroundSchedulerBudget`-Paced Coldifier (`1x` Read/BLAKE3/EC) | `2,400 / loc<3600` | `[plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-011]` | `verify/gates/PERF-004.sh` |
| `L2` | `[ ]` | `PERF-005` | `O(D log D + Rows*W)` Placement Compiler & Lock-Free Time-Windowed HDR `metrics::Registry` (Zero `metrics -> repair`/`client_statfs` Cycles) | `2,600 / loc<3800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]` | `verify/gates/PERF-005.sh` |
| `L3` | `[ ]` | `PERF-001` | 3-Tier Multi-Threaded FUSE3 Low-Level Client (`max_pages=256`/Splice, Live `PosixAuthEnforcer`, Capability-Bounded TTLs, Active `InodeCache`, `write_buf`, `readdirplus`, `O_DIRECT` & Bounded Backpressure) | `3,850 / loc<4800` | `[PERF-000, plt#PLT-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]` | `verify/gates/PERF-001.sh` |
| `L3` | `[ ]` | `PERF-002` | Tier-B Real Kernel Local-NVMe Passthrough (`FUSE_DEV_IOC_BACKING_OPEN`) & Tier-C Real FUSE-over-`io_uring` Transport (With Honest Fallback Status) | `3,300 / loc<4500` | `[PERF-001, plt#PLT-003, plt#PLT-004, plt#PLT-011]` | `verify/gates/PERF-002.sh` |
| `L3` | `[ ]` | `PERF-003` | Real Async Concurrent Adaptive Hedged Reads, Per-File `SessionLockManager`, Incremental `statfs` & Cgroup Overload Backpressure | `3,400 / loc<4500` | `[PERF-001, plt#PLT-003, plt#PLT-006, plt#PLT-011]` | `verify/gates/PERF-003.sh` |
| `L4` | `[ ]` | `PERF-006` | Real Executable A/B Benchmark Runner & `O(R)` Batched Rust Runner/Scheduler Journals | `3,800 / loc<4800` | `[PERF-001, PERF-004, PERF-005, plt#PLT-000, plt#PLT-005, plt#PLT-009, plt#PLT-012]` | `verify/gates/PERF-006.sh` |
| `L5` | `[ ]` | `PERF-007` | Representative Harness A/B Competitor Matrix (`T2` 4-Node 25GbE Lab), Background-P99 Isolation & Measured M4 Fast-Path Gate | `1,850 / loc<3000` | `[PERF-002, PERF-003, PERF-006, plt#PLT-005, plt#PLT-009, plt#PLT-012]` | `verify/gates/PERF-007.sh` |

```mermaid
flowchart LR
    PERF_000["PERF-000 [ ]"]
    PERF_001["PERF-001 [ ]"]
    PERF_002["PERF-002 [ ]"]
    PERF_003["PERF-003 [ ]"]
    PERF_004["PERF-004 [ ]"]
    PERF_005["PERF-005 [ ]"]
    PERF_006["PERF-006 [ ]"]
    PERF_007["PERF-007 [ ]"]
    PERF_000 --> PERF_001
    PERF_001 --> PERF_002
    PERF_001 --> PERF_003
    PERF_001 --> PERF_006
    PERF_004 --> PERF_006
    PERF_005 --> PERF_006
    PERF_002 --> PERF_007
    PERF_003 --> PERF_007
    PERF_006 --> PERF_007
```
