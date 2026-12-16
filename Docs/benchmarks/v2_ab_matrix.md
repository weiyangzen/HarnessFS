# HarnessFS v2 Preregistered A/B Competitor Matrix & Frozen `T2` Lab Qualification Protocol (`PERF-007`)

> Governs `perf#PERF-007` (Layer `L5`, Tier `T2`), Design Specification §6 / §6.1, and honest Community gate qualification for `HFS-C-0044`, `HFS-C-0045`, `HFS-C-0046`, `HFS-C-0054`, `HFS-C-0055`, and `HFS-C-0062`.

---

## 1. Frozen Preregistration Seal & Scope

Performance claims for HarnessFS Community v2.0 are derived **strictly** from immutable benchmark evidence bound to the sealed Community preregistration protocol:

| Artifact | Canonical Path | Immutable Binding |
|---|---|---|
| Protocol manifest | `benchmarks/protocol/community-preregistration.v1.json` | SHA-256 `16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7` |
| Protocol seal | `benchmarks/protocol/community-preregistration.v1.seal.json` | `protocol_id = hfs-community-competitive-2026q3`, `protocol_version = 1` |
| Reference T2 lab inventory | `benchmarks/environment/community-reference.v1.json` | `community-reference-9955hx-25gbe-v1` (4 storage + 1 client, 25GbE, enterprise NVMe) |
| Candidate binaries | Wave-4 `PLT-009` (`hfsd`) + `PLT-012` (`hfs`) | Version-pinned live `hfsd` + `hfs` binaries; zero synthetic/mock mount shims |
| Independent auditor | `tools/benchmark_audit/` (`harnessfs-community-benchmark-audit`) | Dependency-free offline Rust auditor (`cargo --locked --offline`) |

### Community Protection Policy & Topologies

Community v2.0 certifies physical storage topologies `N ∈ {2, 3, 4}` (`validated_storage_node_range: [2, 4]`):

| Topology ID | Storage Nodes | Default Protection Policy | Tolerated Storage Failures | Notes |
|---|---:|---|---:|---|
| `community-2-storage` | 2 | `REP2` (`k=1`, 2 replicas) | 1 | Two-node minimum HA floor |
| `community-3-storage` | 3 | `1D EC 2+1` (`REP2` hot / `2+1` cold) | 1 | Three-node capacity-efficient profile |
| `community-4-storage` | 4 | **Plain 1D RAID-5 (`3+1`)** (default; preserves v2.0 `2+2` RAID-6 compatibility) | 1 (`3+1`) / 2 (`2+2`) | Default 4-node Community policy (`1.333x` EC amp); `2+2` (`2.00x` EC amp) retained for v2.0 compatibility & §6 2+2 fsync SLO |

---

## 2. Competitors & Disclosed Equivalent Durability

A missing competitor is an explicit `incomplete_release_gate`, never permission to omit an unfavorable cell. Only runs with **disclosed equivalent acknowledged-write durability** and **declared protection** may enter distributed competitive rankings, composites, or superiority claims.

| System ID | Role | Version Pin | Protection Layout | Durability Profile | Ranking Eligibility |
|---|---|---|---|---|---|
| `harnessfs-community` | `candidate` | `2.0.0-community` (`PLT-009` `hfsd` + `PLT-012` `hfs`) | `REP2` (`N=2`), `2+1` (`N=3`), plain 1D RAID-5 `3+1` default / `2+2` compat (`N=4`); degraded writes blocked until protection restored | `stable-all-required-members-v1` (client writeback disabled for remote EC; NVMe write cache disabled / PLP) | Ranked distributed candidate |
| `local-nvme` | `hardware-ceiling` | `linux-md-6.8.0/e2fsprogs-1.47.0` | Single-host `md-raid1` (`active_members=2`) + `ext4` (`data=ordered,barrier=1,nodelalloc`) | `local-single-host-fsync-v1` | **Hardware ceiling ONLY; strictly excluded from distributed competitive wins & composites** |
| `nfsv4.2` | `distributed-competitor` | `nfs-utils-2.6.4/ubuntu-24.04` | Server-backed `md-raid1` ext4, export `rw,sync,no_wdelay,no_subtree_check`, mount `vers=4.2,proto=tcp,sync,noac` (`FILE_SYNC4` verified via capture) | `stable-all-required-members-v1` | Ranked distributed competitor |
| `beegfs` | `distributed-competitor` | `beegfs-7.4.4` | Storage & metadata buddy mirroring (`2` online targets, `resyncNeeded=false`), `tuneUseGlobalFileLocks=true`, `tuneFileCacheType=none` | `stable-all-required-members-v1` | Ranked distributed competitor |
| `cephfs` | `distributed-competitor` | `ceph-19.2.3` | Data & metadata pools `size=2, min_size=2` across distinct OSD failure domains, `write_congestion_kb=0`, enterprise NVMe PLP | `stable-all-required-members-v1` | Ranked distributed competitor |

Any run violating durability equivalence or resource-scope enforcement is retained with disposition `diagnostic_non_equivalent` and **excluded** from every rank, composite, confidence-bound win, and release gate.

---

## 3. Complete Cartesian Matrix Dimensions & Repetition Rules

The sealed Community protocol enumerates the exact full Cartesian product (`construction: full-cartesian-v1`, zero filters, zero optional cells):

- **Topologies (`3`)**: `community-2-storage`, `community-3-storage`, `community-4-storage`
- **Systems (`5`)**: `harnessfs-community`, `local-nvme`, `nfsv4.2`, `beegfs`, `cephfs`
- **Workloads (`16`)**:
  - **12 Real Workloads** (`10` independently reset repetitions in `healthy` state):
    - Lower-is-better (`elapsed_ms`): `git-clone`, `git-fetch`, `git-status`, `git-checkout`, `checkout-build-loop`, `archive-extract`, `tree-walk`, `artifact-publication`
    - Higher-is-better (`throughput`): `sequential-read`, `sequential-write`, `random-4k-read`, `random-4k-write`
  - **4 Metadata Microbenchmarks** (`7` independently reset randomized blocks in `healthy` state):
    - Lower-is-better (`latency_p99_ns` / `latency_p50_ns`): `metadata-lookup`, `metadata-getattr`
    - Higher-is-better (`throughput`): `metadata-create-unlink`, `metadata-rename`
- **Cache States (`2`)**: `cold` (full unmount/remount or `vmtouch -e` + `blockdev --flushbufs` + server cache drop verified by residency=0 and monotonic cache generation), `warm` (post-warmup active cache)
- **Conditions (`4`)**: `healthy`, `one-storage-failure`, `repair`, `scrub`

### Exact Cell, Run & Fault Identity Inventory

| Metric | Exact Sealed Count | Formula / Policy |
|---|---:|---|
| Matrix cells (`matrix-manifest.json`) | `1,920` | `3 × 5 × 16 × 2 × 4` |
| Paired comparison cells (`bundle`) | `384` | `3 × 16 × 2 × 4` (5 systems compared per cell) |
| Distributed paired 95% bootstrap CIs | `1,152` | `384 × 3` (`harnessfs-community` vs `nfsv4.2`, `beegfs`, `cephfs`) |
| Healthy runs | `4,440` | `3 × 5 × 2 × (4 × 7 + 12 × 10)` (`>= 7` microblocks, `>= 10` real reps) |
| Fault/repair/scrub runs | `21,600` | `(2 + 3 + 4) × 5 × 5 × 16 × 2 × 3` (`storage_count × 5` reps per fault cell) |
| **Total planned & scored runs** | **`26,040`** | `4,440 + 21,600` (`replacement: forbidden`) |
| Distinct fault identities | `9` (`>= 5` floor) | `c2-storage-{0,1}`, `c3-storage-{0,1,2}`, `c4-storage-{0,1,2,3}` × `5` reps each |
| Warm-up iterations per cell | `1` | Unscored, retained in ledger; identical argv/environment; failure blocks gate |
| Automatic outlier exclusion | `forbidden` | `outlier_rule: none`; non-finite or failed runs block release admission |

---

## 4. Frozen `T2` Bare-Metal Lab Qualification & NUMA/NIC-IRQ Pinning

`PERF-007` is a **Tier `T2`** gate. Running outside the frozen 4-node 25GbE + enterprise NVMe bare-metal Linux lab **MUST** run all `T0` deterministic verification checks first and then print `UNQUALIFIED_ENV` and exit **`77`** (never `0` on macOS or single-host VMs).

### Mandatory `T2` Hardware & Isolation Requirements (`HFS_T2_LAB_MANIFEST`)

1. **OS & Bare-Metal Execution**: Linux bare-metal (`execution_mode == "bare-metal"`, Ubuntu 24.04.2 LTS baseline `6.8.0-65-generic`, optional `>= 6.9` / `>= 6.14` for passthrough / `FUSE_CAP_IO_URING` cells; VMs, containers, and single-host loopback topologies rejected with exit `77`).
2. **Cluster Topology**: `>= 4` distinct physical storage hosts + dedicated client host (`9955HX`-class, `>= 96 GiB` RAM, non-loopback unique IPv4/IPv6 peer addresses).
3. **25GbE Network Fabric**: Quiet nonblocking 25GbE leaf switch, `link_speed_bps >= 25,000,000,000`, `mtu_bytes = 9000` (e.g. NVIDIA ConnectX-6 Lx, pinned firmware).
4. **Enterprise NVMe Media**: `>= 4` dedicated enterprise NVMe/U.2 devices (e.g. Samsung PM9A3 1.92 TB, pinned firmware, `write_cache == "disabled"` or verified power-loss protection, filesystem fill pinned at `50%`).
5. **NUMA & Exclusive Core Pinning (Design Spec §6)**:
   - Reserve **at least 1 exclusive physical core** for NIC IRQs (`nic_irq_cores`, e.g. core `0`).
   - Reserve **at least 1 exclusive physical core** for `hfsd` reactors (`hfsd_reactor_cores`, e.g. core `1`).
   - Pin workload execution (`AllowedCPUs`, e.g. `2-9`) strictly disjoint from NIC-IRQ and `hfsd`-reactor cores on the NIC-local NUMA node (`AllowedMemoryNodes=0`, `MemorySwapMax=0`, `DevicePolicy=closed`) via `systemd-run --scope`, verified before and after every run.
6. **Live Shipped Binaries & Competitors**: Verified SHA-256 digests of compiled `PLT-009` `hfsd` and `PLT-012` `hfs`, Community 4-node policy set to `raid5-3+1`, and all four comparison mounts (`local-nvme`, `nfsv4.2`, `beegfs`, `cephfs`) active and version-pinned.

---

## 5. Statistical Oracle, Required Metrics, Background-P99 Isolation & M4 Fast-Path Gates

### 5.1 Paired 95% Bootstrap Confidence Intervals & Full Outcome Publication

- **Pairing**: Same host, same independently reset randomized block (`splitmix64-fisher-yates-v1`, `seed = 75239429`).
- **Bootstrap Algorithm**: `10,000` paired resamples using SplitMix64 (`seed = 75239429`); signed relative effect $e = \frac{\sum c_i}{\sum h_i} - 1$ (lower-is-better) or $e = \frac{\sum h_i}{\sum c_i} - 1$ (higher-is-better), sorted with 95% bounds `[effects[250], effects[9749]]`.
- **Practical Equivalence Band (`margin = 0.05`, `margin_ppm = 50000`)**:
  - `win` (superiority): `ci_lower > +0.05`
  - `loss` (regression): `ci_upper < -0.05`
  - `tie`: `ci_lower >= -0.05` and `ci_upper <= +0.05`
  - `inconclusive`: interval intersects a band boundary without clearing `±0.05`
  - `failed`: any non-`completed` status or `correctness=false` sample; retained explicitly and blocks release admission.
- **Zero Cherry-Picking**: Every raw sample, parser input, SHA-256 digest, randomized schedule, fault schedule, tie, inconclusive cell, regression, and failed run is publicly retained and verified by `tools/benchmark_audit`.
- **Competitive Admission Floors**:
  - Real-workload geometric composite 95% CI lower bound: `>= 1.10` vs `nfsv4.2`, `>= 1.00` vs `beegfs`, `>= 1.00` vs `cephfs`.
  - Per distributed competitor, `>= 1` real workload clears 95% CI lower bound `>= 1.15`.
  - No real workload ratio drops below `0.80` of the fastest durability-equivalent distributed competitor.

### 5.2 Required Published Metrics (All 12 Mandatory per Sample)

Every sample record MUST publish all 12 metrics: `elapsed_ms`, `throughput`, `latency_p50_ns`, `latency_p95_ns`, `latency_p99_ns`, `cpu_time_ms`, `cpu_cycles_per_byte`, `peak_rss_bytes`, `network_bytes_per_logical_byte`, `ec_amplification`, `rebuild_time_ms`, and `foreground_latency_p99_under_repair_ns`, plus `correctness`, `status`, `raw_sha256`, and `parser_input_sha256`.

### 5.3 Design Spec §6 SLO Gates & Background-P99 Isolation (`<= 15%`)

| Gate | Target / SLO | Qualification Tier |
|---|---|---|
| Kernel cache `lookup`/`getattr` | `p50 <= 2 us`, `p99 <= 10 us` (warm) | `T2` |
| Daemon metadata hit | `p50 <= 30 us`, `p99 <= 120 us` (traditional FUSE) | `T2` |
| Local immutable-cache read | Local NVMe class (via `FOPEN_PASSTHROUGH` on Linux `>= 6.9`) | `T2` |
| Remote 4 KiB NVMe read | `p50 <= 500 us`, `p99 <= 2 ms` under stated load | `T2` |
| Namespace mutation (with Raft WAL) | `p99 <= 1 ms` | `T2` |
| Healthy 4-node `2+2` `fsync` | `p50 <= 3 ms`, `p99 <= 15 ms` | `T2` |
| Sequential read throughput | `>= 85%` of `min(media_bw, usable_25GbE_bw)` | `T2` |
| Aligned full-extent write throughput | `>= 75%` of `min(media_bw, usable_25GbE_bw)` | `T2` |
| Warm metadata throughput per mount | `>= 200k ops/s` before metadata-leader CPU saturation | `T2` |
| **Background-p99 isolation (`BackgroundSchedulerBudget`)** | **Foreground read & metadata `p99` degrades `<= 15%` (`<= 1.15x`) during simultaneous active `coldifier + cleaner_gc + rebalance`** | **`T0` deterministic proof + `T2` live lab** |
| **M4 Fast-Path Gate** | `io_uring` (Tier-C), immutable local-NVMe passthrough (Tier-B), and adaptive hedged reads (`amplification <= 2.0x`, corrupt-shard rejection, `3+1` EC `1.333x`) show measurable tail/throughput win with zero release-threshold regression; RDMA, SPDK & kernel front-end remain deferred to Enterprise until measured bottlenecks justify admission | **`T0` deterministic proof + `T1`/`T2` live lab** |

---

## 6. Honest Mapping to Open Community Gates

> **Honesty Rule**: `T0` execution of `tests/release/benchmark_gate/` proves deterministic scheduler p99 isolation, M4 fast-path invariants, full-matrix bundle schema/CI correctness, fail-closed `tools/benchmark_audit` rejection, and `T2` environment qualification guards. **It does NOT certify physical bare-metal hardware SLOs.** Flipping Community Blueprint items from `[ ]` to `[x]` requires a signed `T2` 4-node 25GbE + enterprise NVMe lab run passing `verify/gates/PERF-007.sh` without `--t0-only`.

| Community Gate | Scope | `T0` Harness Qualification (Verified by `PERF-007 --t0-only`) | `T2` Bare-Metal Sign-Off Required Before `[x]` Closure |
|---|---|---|---|
| `HFS-C-0044` | Adaptive hedged reads | Real `client::hedged_read::Coordinator` concurrent racing, slow-primary `< 20 ms` tail cut, corrupt-shard rejection, amplification cap enforcement (`background_p99_isolation_test.cc`) | Measured 4-node 25GbE remote read tail-latency reduction & physical-byte amplification telemetry |
| `HFS-C-0045` | Enterprise fast-path handoff dossier (RDMA, SPDK, kernel front-end) | Protocol & deferral contract documented; zero premature Community admission | Public bare-metal CPU/TCP/NVMe/FUSE bottleneck profiles on 9955HX + 25GbE confirming deferral ceiling |
| `HFS-C-0046` | M4 measured fast-path acceptance gate | Deterministic hedged-read + `3+1`/`2+2` ISA-L codec fast-path & zero-amplification-violation gate (`background_p99_isolation_test.cc`) | Statistical improvement of `io_uring`, passthrough, and adaptive hedging on live Linux `T2` lab with zero regressions |
| `HFS-C-0054` | Representative harness A/B competitor matrix | Full 1,920-cell / 26,040-run synthetic bundle + paired 95% SplitMix64 bootstrap CIs + wins/ties/inconclusives/failures + real `tools/benchmark_audit` pass & cherry-pick/tamper fail-closed (`ab_matrix_gate.py`, `test_benchmark_gate.py`) | Live 26,040-run execution against mounted `hfsd`+`hfs`, `local-nvme`, `nfsv4.2`, `beegfs`, and `cephfs` on frozen `T2` lab passing composite/floor/CI gates |
| `HFS-C-0055` | Full 2–4 node performance, resource & repair matrix | Real `BackgroundSchedulerBudget` + `metrics::Registry` HDR histogram + `coldifier::Executor` `<= 15%` foreground p99 isolation (plus unthrottled failure proof) & all 12 metrics (`cpu_cycles_per_byte`, `network_bytes_per_logical_byte`, `ec_amplification`, `rebuild_time_ms`, `foreground_latency_p99_under_repair_ns`) | Complete 192-cell candidate healthy/repair & cold/warm bare-metal dataset with signed §6 SLO receipts |
| `HFS-C-0062` | Independent benchmark audit | Offline Rust `tools/benchmark_audit` verified positive on full 1,920-cell/26,040-run bundle (`1,152` CIs, `audit_pass=true`) and negative fail-closed on omitted cells, tampered checksums, durability mismatches, pre-seal timestamps, and incomplete `HFS-C-0054` fixture | Independent signed audit execution over real physical `T2` raw bundles & parser inputs |
