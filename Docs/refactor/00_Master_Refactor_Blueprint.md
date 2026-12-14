# HarnessFS v2 Master Refactor Blueprint (Rev2)

```yaml
blueprint_id: top
role: master
same_name_gantt: 00_Master_Refactor_Gantt.md
stable_id_pattern: "^M-\\d{3}$"
```

> Single Master authority for the HarnessFS Major Revision (`v0.1.0 -> v2.0 -> v2.1 Wave-6`) refactor, Monorepo Forge (`06`), and Decentralized `K`-of-`2^K` Recovery (`07`) stack.
> States: `[ ]` open, `[_]` submitted with receipt, `[x]` Master-accepted after fresh oracle re-run.
> Companion read-only schedule: `Docs/refactor/00_Master_Refactor_Gantt.md`.
> Audit baseline: `121acedafe7e9ba12a1429b96cac19245306708d` (tree `dd615a8d8fa084692b495fe4593b10abfce5b02b`, **54 findings: 32 blockers, 22 majors**, 208 verified `path:line` citations).

## 1. Goal & Architectural Philosophy

Transform HarnessFS from `v0.1.0`—where 59 of 85 C++ modules are unlinked, `hfsd` server mode is an in-memory echo queue, `hfsd --mount` runs a 128 MiB in-RAM local snapshot prototype, TLS/CA verification is boolean-only, and zero per-file version control exists—into a **real, cryptographically authenticated, crash-consistent, high-performance, version-controlled distributed filesystem** preserving the small-architecture contract (`hfsd` + `hfs`, single metadata Raft group backed by pinned RocksDB CFs, PG-sharded locators, immutable EC/replica extents, C++20 data/control paths, zero external database fleet, strict `<5000` `hand_written_changed_lines` per item).

### Occam / Kolmogorov Factoring Heuristic (`k + M + N < M * N`)

- Shared platform capabilities promoted to `plt` (`M = 12`: `locked-cpp-rust-build`, `crypto-primitives`, `durable-wal-engine`, `format-schema-v2`, `ffi-abi-v2`, `cluster-test-harness`, `cluster-core-types`, `platform-di-ports`, `hfsd-binary-composition`, `unified-operator-cli`, plus Wave-6 `certified-root-txn` and `authority-scopes`) consumed across `N = 6` independent domain leaves (`ha`, `perf`, `sec`, `ver`, `git`, `mesh`).
- Architectural factoring heuristic (reporting actual IR usage separately: 55+ leaf-capability pairs, eliminating 12 bit-by-bit `crc32c` loops, 10+ SHA-256 copies, 9 FNV-1a copies, 4 WAL engines, 4 FFI ABIs, 4 namespace state machines, and 32 baseline cross-leaf includes, plus avoiding duplicate transaction/authority stacks across Forge and Mesh): coordination `k = 2` + `M = 12` + `N = 6` = **`20 < 72`** (v2.0 core: `16 < 40`), preserving zero sibling `leaf -> leaf` coupling (enforced by the multilingual longest-prefix CMake/depfile/Cargo/AST boundary checker in `PLT-000`/`PLT-014`) and clean `harvest: true` binary composition (`PLT-007`, `PLT-008`, `PLT-009`, `PLT-012`, `PLT-016`, optional `PLT-017`) across the **two shipped executables (`hfsd` + `hfs`, zero external DB/daemon fleet)**.

### Honest CI Hardware Tiering & Anti-Skip Contract (`T0` / `T1` / `T2` / `T2+`)

| Tier | Execution Environment | Mandatory Coverage | Unqualified Host Rule |
|---|---|---|---|
| `T0` | macOS / Linux Docker (unprivileged, offline) | C++20 unit/property/ASan/UBSan/TSan tests, all 10+ Rust crates & `model/w6` (13 formal invariants incl. exhaustive `N=4, K=2` dual-island check), static anti-backdoor/anti-bypass lints, dynamic CMake+`#include` boundary audit, `GF(2^8)`/`GF(2^16)` exhaustive small-K MDS rank & Git golden vectors, `b3ehive validate --strict-budget` | Hard fail if any `T0` tool missing |
| `T1` | Privileged Ubuntu 24.04 KVM (`Linux 6.8` baseline + HWE `6.14` kernel) | Multi-process `hfsd` TCP/netns Raft+mTLS+Jepsen linearizability, `dm-flakey` sector-tear power cuts, live `FUSE3` MT / passthrough / `io_uring`, `.deb` + `systemd-analyze security`, live `model/*` trace conformance, `v0.1 -> v2.0` migration, Git Smart HTTP/SSH & `K`-survivor recovery ceremonies | **MUST exit `77` (`UNQUALIFIED_ENV`), NEVER `0`**, on non-Linux/unprivileged hosts |
| `T2` | 4-node 25GbE + enterprise NVMe bare-metal lab | Complete Design Spec §6.1 preregistered A/B competitor matrix vs local NVMe, NFSv4.2, BeeGFS, CephFS; foreground p99 during repair/coldifier/cleaner; throughput & rebuild SLOs; `tools/benchmark_audit`; stock Git + 10M-file FUSE monorepo benchmarks (`GIT-015`) | **MUST exit `77` (`UNQUALIFIED_ENV`), NEVER `0`**, outside frozen lab; `M-050` requires signed `T0+T1+T2` receipts |
| `T2+` | Separately qualified scale lab (`8`, `16`, `32`, `64+` physical nodes) | Physical multi-node `(K, 2^K)` sovereign sealing, catastrophic `K`-survivor recovery, `REHYDRATE` `R0..R8`, and scale qualification (`MESH-015`). Simulation proves algorithmic trends only, NEVER physical production readiness | **MUST exit `77` (`UNQUALIFIED_ENV`), NEVER `0`**, outside qualified scale lab |

## 2. Canon

| id | locator | version | level | governs |
|---|---|---|---|---|
| HFS-V01 | `git:121acedafe7e9ba12a1429b96cac19245306708d` | v0.1.0 | V | All baseline path:line citations and LOC budgets |
| HFS-SPEC | `Docs/HarnessFS_Design_Specification.md` | v0.1.0 | V | Small architecture, <5000 LOC rule, SLOs, Community/Enterprise superset |
| HFS-CBP | `Docs/HarnessFS_Community_Blueprint.md` | v0.1.0 | V | 103 Community items (94 [x], 9 [ ]), IDs HFS-C-0106+ |
| HFS-EBP | `Docs/HarnessFS_Enterprise_Blueprint.md` | v0.1.0 | V | Sealed 67 Enterprise items & extension compatibility |
| HFS-COMPAT | `compatibility/community-upgrade-v1.json` | v1.1 | V | Feature-bit gating & rolling minor compatibility |
| B3-V33 | `/Users/mac/Github/b3ehive/VERSION` | 3.3.0 | V | Seven laws, empirical budgets, Mode 1/1.X/2(well-v1)/3 |
| EXT-RAFT | `https://raft.github.io/raft.pdf` | 2014 | V | Networked Raft, PreVote, C_old,new joint consensus, InstallSnapshot, ReadIndex |
| EXT-TLS13 | `https://datatracker.ietf.org/doc/html/rfc8446` | RFC8446 | V | Mutual TLS 1.3 transport, no 0-RTT/tickets, X.509 certificate authentication |
| EXT-ED25519 | `https://datatracker.ietf.org/doc/html/rfc8032` | RFC8032 | V | Asymmetric capability tokens, receipts, backup/upgrade/FFI signatures |
| EXT-BLAKE3 | `https://c2sp.org/BLAKE3@v1.0.0` | 1.0.0 | V | SIMD BLAKE3-256 content addressing, Merkle trees, GC proofs |
| EXT-ISAL | `https://github.com/intel/isa-l` | v2.x | V | Hardware-accelerated XOR/PQ Reed-Solomon & CRC32C |
| EXT-FUSE | `https://docs.kernel.org/6.16/filesystems/fuse-passthrough.html` | Linux-6.8/6.9/6.14+libfuse3 | V | 3-tier MT FUSE3, FUSE_DEV_IOC_BACKING_OPEN, FUSE-over-io_uring, FICLONE |
| EXT-POSIX | `https://pubs.opengroup.org/onlinepubs/969919799/` | POSIX.1-2017 | V | POSIX mode/ACL/supplementary groups/SUID/SGID, renameat2, O_NOFOLLOW, fsync+dir-fsync |
| EXT-GIT | `https://git-scm.com/docs/gitprotocol-v2` | Git-v2/pack | V | Git object format, protocol v0/v1/v2 fetch/partial-clone, receive-pack quarantine, Merge Trains |
| EXT-FROST | `https://www.rfc-editor.org/rfc/rfc9591.html` | RFC9591 | V | Two-round threshold Schnorr signing, single-use nonce safety, identifiable abort |
| EXT-MDS | `https://www.rfc-editor.org/info/rfc5510` | GF8/GF16 | V | Systematic Vandermonde/Cauchy RS over GF(2^8) (all 256 points) & GF(2^16), cut-set A_min=2^K/K |
| EXT-BFT | `https://arxiv.org/abs/1803.05069` | HotStuff/Simplex | V | Optional partially synchronous Byzantine quorum n>=3f+1, q=n-f, certified view change |

## 3. Major Revision Keep vs. Rebuild Matrix (100% Module Coverage)

Every `src/*` module (32/32) and top-level non-src root in `HarnessFS v0.1.0` is classified below. `keep` modules inherit existing unit/contract tests as mandatory non-regression gates; `rebuild` / `retire` modules delete legacy code only after new wave gates pass.

| Module / Root | Baseline Non-Blank LOC (src+inc) | Disposition | Owner Blueprint & Item | Rationale & Non-Regression Anchor |
|---|---:|---|---|---|
| `src/backup/` | 2,673 | **refactor** | `ha#HA-005`, `ha#HA-012` | Keep DAG/chain invariants (`tests/cpp/backup/`); add Ed25519 `RootSigner`, fix 384 MB OOM bomb, stage outside `objects/`, decode payloads on verify, retire final 2 cross-leaf backup edges at L4 (`M-040`), add Wave-6 scoped backup (`HA-012`) |
| `src/capability/` | 1,287 | **rebuild** | `sec#SEC-004`, `sec#SEC-010` | Replace symmetric shared verifier key with Ed25519 asymmetric verification, bounded replay/issuer revocation, live session & Raft `CommitProof`, plus Wave-6 5-way key isolation & `HFRC` verifier (`SEC-010`) |
| `src/cli/` | 1,199 | **refactor** | `plt#PLT-012`, `plt#PLT-016`, `sec#SEC-008` | Consolidate 6 `HFS-C-00XX` DEFER folders; wire real RPCs for all commands; freeze `hfs.cli.v2` (`PLT-012`) + additive `hfs.cli.v2.1` (`PLT-016`: `workspace`/`repo`/`mr`/`recovery`/`git serve --stdio`) |
| `src/client/` | 7,793 | **rebuild** | `perf#PERF-000..003`, `sec#SEC-005`, `ver#VER-006`, `ver#VER-008`, `ver#VER-011` | Excise `mount.cc:898` shell backdoor; rebuild 3-tier MT FUSE3 + `max_pages=256`/splice + real `FUSE_DEV_IOC_BACKING_OPEN` passthrough + real `io_uring` + async hedged reads + live POSIX/ACL (`fuse_req_getgroups`) + `.hfs/` & `.hfs/repository/` shadow tree |
| `src/codec/` | 657 | **refactor** | `perf#PERF-004` | Keep matrix math & property tests (`tests/property/codec/`); parity-only `m` rows, cached ISA-L tables, zero-GF healthy `decode()`, SIMD `m=1` XOR; implement `ErasureCodecPort` (`PLT-011`) |
| `src/coldifier/` | 1,051 | **refactor** | `perf#PERF-004` | Keep resumable state-machine semantics; single-pass encode + batched sync (`1x` read/hash/EC); consume `StorageTarget`/`LocatorPort`/`BackgroundSchedulerBudget` (`PLT-011`) |
| `src/control/` | 3,745 | **rebuild** | `sec#SEC-008`, `ha#HA-005`, `plt#PLT-007` | Eliminate `HFS-C-00XX` DEFER sprawl, pre-`main()` listener, fake `EndpointMutations`, hardcoded status policy, `HFS_HFSD`/`execlp` hijack, device TOCTOU |
| `src/daemon/` | 391 | **rebuild** | `plt#PLT-011`, `plt#PLT-008`, `plt#PLT-009`, `plt#PLT-016`, `plt#PLT-017` | Move `src/daemon/queues/` to `PLT-011`; compose minimal live server `hfsd` in `PLT-008` (L2), full FUSE3+versioning `hfsd` in `PLT-009` (L4), Wave-6 CFT `hfsd --git-gateway` in `PLT-016` (L6), optional BFT hook in `PLT-017` (L6) |
| `src/distributed/` | 1,633 | **rebuild** | `ha#HA-003` | Wire `HotRecordStore`/`ColdRecordStore` via `PLT-011` ports (`RpcTransport`, `ErasureCodecPort`, `PlacementResolver`, `QuotaReservePort`) + disk segments + Ed25519 receipts + multi-replica failover |
| `src/edition/` | 558 | **refactor** | `plt#PLT-004`, `plt#PLT-018` | Keep 2-4 Community boundary (`tests/cpp/edition/`); fix dropped `topology_epoch=0`, exact `struct_size ==`, remove UB `catch(...)`, verify signed extension; lift 256/1024 representability ceilings with strict continuity-vs-expansion admission (`PLT-018`) |
| `src/extensions/` | 2,028 | **refactor** | `plt#PLT-004` | Consolidate `HFS-C-0094..0096` into unified C11 ABI v2; invert `extension_control_spi` onto `PlacementResolver` (`PLT-011`); replace bit-equality check with invariant verifier + watchdog + Ed25519 `.so` loader |
| `src/file/` | 2,658 | **rebuild** | `ver#VER-002` | Retire flat `'HFSM'` in-memory maps; wire COW `MutationCoordinator` & `DurabilityCoordinator` directly onto disk-backed `'HFMB'` v2 Merkle manifests via `StorageTarget` (`PLT-011`) |
| `src/gc/` | 2,128 | **refactor** | `ha#HA-004`, `ver#VER-004`, `ver#VER-010` | Fix cleaner forget-before-retire crash brick + LRU FD eviction (`ha#HA-004`); upgrade `gc::proof` to BLAKE3 `'HFGP'` v2 (`ver#VER-004`) + `'HFGP'` v2.1 (`320 B` + `QuorumCertV21` + recursive dirty-root barrier, `ver#VER-010`) |
| `src/locator/` | 1,223 | **refactor** | `ha#HA-002`, `ha#HA-011` | Migrate onto `hfs_wal` (`PLT-002`), `shared_mutex` + group-commit, `O(R)` `collect_retired`, persist retired shards, add proof-gated `erase()`; implement `StorageTargetPort` (`PLT-011`) + Wave-6 wide `HFMX`/`HFWR` (`HA-011`) |
| `src/manifest/` | 1,067 | **refactor** | `ver#VER-002` | Keep BLAKE3 Merkle model; switch to `hfs_crypto` SIMD BLAKE3; `HFMB` v2 strict height (`child.height < block.height <= 16`) cross-inode COW sharing, `O(log B)` receipts, `O(changed*log N)` diff |
| `src/metrics/` | 669 | **rebuild** | `perf#PERF-005` | Replace global-mutex 16k-sample sort with lock-free per-thread time-windowed HDR histogram; break `metrics -> repair_flow` cycle via `PLT-011` `MetricsSink` |
| `src/namespace/` | 5,578 | **rebuild** | `ver#VER-001`, `ver#VER-008`, `ver#VER-005`, `ver#VER-009` | Merge 4 split state machines onto Raft+RocksDB MVCC (`VER-001`) + lazy `01:20:42` `OverlayDirInode`, epoch-rotatable `EncodedHandle` & virtual xattrs (`VER-008`), quota (`VER-005`), Wave-6 `CertifiedRootTxnV2` + `0x40..0x48` (`VER-009`) |
| `src/one_host/` | 1,571 | **retire** | `ha#HA-003` | Fix A/B tear/over-read/durability bypasses as bounded read-only shim, add `HFS1HOSTSNAP0001` 1 MiB/129 MiB detection + `migrate-v01-to-v2` importer, then retire 128 MiB inline-RAM store |
| `src/placement/` | 915 | **refactor** | `perf#PERF-005` | Keep deterministic weighted-rendezvous outputs (`tests/cpp/placement/`); optimize to `O(D log D + Rows*W)` with `__uint128_t` + integer indices; implement `PlacementResolver` (`PLT-011`) |
| `src/plan/` | 873 | **refactor** | `sec#SEC-006` | Keep content-addressed plan-first UX (`tests/cpp/plan/`); switch to `hfs_crypto`, add `O_NOFOLLOW`, bounded reads, CSPRNG temp names |
| `src/quota/` | 962 | **refactor** | `ver#VER-005`, `ver#VER-010` | Keep repair-reserve 90% invariant (`tests/cpp/quota/`); persist via `hfs_wal`, prune completed maps, reconcile `replace_quota`, charge live + retained version delta bytes; implement `MetricsAndBudgetPort` (`PLT-011`) + Wave-6 repo/artifact quotas (`VER-010`) |
| `src/raft/` | 2,102 | **rebuild** | `ha#HA-001`, `ha#HA-013` | Networked multi-voter Raft (`PreVote`, `CheckQuorum`, suspend-aware `CLOCK_BOOTTIME` lease bounds + `ReadIndex` fallback, durable `C_old,new`, RocksDB checkpoint compaction + throttled bulk-lane `InstallSnapshot`), plus Wave-6 scoped `CertifiedAuthorityPort` (`HA-013`) |
| `src/rebalance/` | 1,095 | **refactor** | `ha#HA-004` | Bind capacity reservations to `QuotaReservePort` (`PLT-011`) + `BackgroundSchedulerBudget`, reject `parity_shards==0` upfront, sweep orphan target shards, clean `.state` files |
| `src/repair/` | 4,937 | **refactor** | `ha#HA-009` | Fix all-surviving-shard domain check (`reconstruction`), 0-parity-first priority scheduler, resumable replacement across epoch bumps, persistent scrub cursor, idle-safe `BackgroundSchedulerBudget` throttle |
| `src/restore/` | 791 | **rebuild** | `ha#HA-006`, `ha#HA-010`, `ha#HA-012` | Persist verified bytes/manifests/Raft checkpoints to replacement disk (`HA-006`), remove live-source requirement, telemetry-only RPO breach + explicit in-place `force-new-cluster`/`recover-quorum` (`HA-010`) + Wave-6 scoped restore (`HA-012`) |
| `src/rpc/` | 1,921 | **rebuild** | `sec#SEC-002`, `sec#SEC-008` | Real OpenSSL 3 mTLS 1.3 TCP sockets (`TLS_AES_256_GCM_SHA384:CHACHA20`, `max_early_data=0`, `SSL_CTX_set_num_tickets(0)`, `SSL_SESS_CACHE_OFF`), passkey-gated `Server::dispatch` (`SEC-002`), hardened concurrent join bootstrap (`SEC-008`) |
| `src/security/` | 865 | **rebuild** | `sec#SEC-003` | Real OpenSSL `X509_STORE_CTX` chain/fingerprint/EKU/CRL verification, Raft-replicated CA trust store, and emergency `rotate-ca --emergency` closing active compromised sockets |
| `src/session/` | 804 | **refactor** | `sec#SEC-004`, `sec#SEC-010` | CSPRNG fencing epochs, session liveness & term monotonicity enforced BEFORE idempotency cache replay, wired into Raft metadata state machine; Wave-6 authority-scoped session leases (`SEC-010`) |
| `src/snapshot/` | 1,194 | **rebuild** | `ver#VER-003` | Unify into Raft+RocksDB MVCC + `VersionCatalog` with two-tier cold `VersionHistoryBlock` spill; fix tombstone leak, 128 MiB wedge, `O(K*V*B)` scan, `UINT64_MAX` wrap, hardcoded 2..4 cap |
| `src/store/` | 2,235 | **refactor** | `ha#HA-002`, `ha#HA-011` | Bounded `SegmentReader` FD LRU cache (`<=2 pread`/read, synchronous eviction on `forget_segment`), eliminate `seal()` read-back, `DurableIndex` lock + `O(seg_recs)` `forget_segment` + `hfs_wal`; Wave-6 `HFMX`/`HFWR` storage (`HA-011`) |
| `src/topology/` | 448 | **refactor** | `sec#SEC-006` | Keep stable serial/WWN checks (`tests/cpp/topology/`); open-once `O_NOFOLLOW` `fd` validation + `HFS1HOSTSNAP0001` 1 MiB/129 MiB legacy signature probe |
| `src/upgrade/` | 634 | **refactor** | `ha#HA-007` | Real Ed25519 bundle signature check, archive `Phase::complete` for sequential minor upgrades, target capability feature gates & write-continuity policy |
| `src/git/` | 0 (new) | **new leaf** | `git#GIT-001..014` | Wave-6 Monorepo Forge (`HFDT` v2.1, `HFCM` v2.1, `BlobCID`, `GitObjectBindingV2`, quarantine ingest, pack/fetch/receive, `--git-gateway`/SSH, `HFEV` v2.1, `CODEOWNERS`, 3-way merge, CI/outbox, Merge Train, views) |
| `src/mesh/` | 0 (new) | **new leaf** | `mesh#MESH-001..014` | Wave-6 Decentralized `K`-of-`2^K` Recovery (`Q_K` overlay+roster, `GF(2^8)`/`GF(2^16)` MDS, `HFMX`/`HFWR`/`EncodingCert`, tiering, committees, DKG/FROST/reshare, optional BFT `009/010`, `HFSL`, `HFRC`, reconcile, `HFRE` `REHYDRATE`/`RESIZE`) |
| `model/` | 7,601 | **keep + extend** | `plt#PLT-005`, `ver#VER-007`, `plt#PLT-015` | Keep all 5 passing Rust model crates (72/72 tests); add File Version Control + lazy overlay transitions & live trace replay (`PLT-005`/`VER-007`), plus bounded `model/w6/` 13-invariant model (`PLT-015`) |
| `benchmarks/` | 4,996 | **rebuild** | `perf#PERF-006`, `perf#PERF-007` | Remove stray `.lib.rs.gdtp68cb`, fix `O(R^2)` journal & `R` fsyncs, align recipes with live `hfs` CLI + `O_DIRECT`, real workload execution (`git`/`cmake`/`tar`/`fio`) |
| `packaging/` | 175 | **rebuild** | `sec#SEC-009`, `plt#PLT-016`, `plt#PLT-017` | Split `harnessfs.service` vs `harnessfs-mount@.service`, valid `.deb` `Depends` + build-generated binary SPDX SBOM (`SEC-009`), Wave-6 CFT (`PLT-016`) & optional BFT (`PLT-017`) packaging |
| `tools/build/` | 813 | **refactor** | `plt#PLT-000`, `plt#PLT-010`, `plt#PLT-014` | Root `CMakeLists.txt`, locked deps, `PUBLIC` linkage, 9-path `DEFER` ratchet (`PLT-000`); inert-archive `<600`-LOC deactivation (`PLT-010`); Wave-6 deps & multilingual depfile/Cargo/AST verifier (`PLT-014`) |
| `tools/release/` | 3,034 | **refactor** | `sec#SEC-007` | Fix seccomp `AUDIT_ARCH` + `__X32_SYSCALL_BIT` + pre-fork BPF alloc, ELF normalizer `PT_LOAD`/`SHF_ALLOC` overlap check, `.deb` pre-extract path inspection, native OpenSSL verification |
| `schemas/` | 581 | **keep + extend** | `plt#PLT-003`, `plt#PLT-013` | Preserve v1.0 wire compatibility; add uniform little-endian v2 (`PLT-003`, `0x0F`) & Wave-6 v2.1 schemas (`PLT-013`, `0x00FF`/`0x01FF`; see `specs/wire_and_ports_v2.md`) |

## 4. Quantitative Baseline -> Target SLO Table

| Axis | Metric | v0.1.0 Baseline (Measured / Audited) | v2.0 / v2.1 Wave-6 Target Gate | Verification Oracle (Tier) |
|---|---|---|---|---|
| Architecture | Wired production C++ modules & boundary hygiene | 17/85 active (59 unlinked, 9 dead-linked), 32 cross-leaf includes, `ha<->perf` cycle, 9 `DEFER`s | `M-020`: `0` L2 `ha/perf/sec` cross-leaf; `M-030`: `<=2` legacy `src/backup/*` only; `M-040`: `0` cross-leaf repo-wide, `>=95%` wired, `0` `src/` `DEFER`s; `M-050`/`M-060`/`M-061`: `0` `DEFER`s & `0` cross-leaf repo-wide | `verify/gates/M-020.sh`, `M-030.sh`, `M-040.sh` (`T1`), `M-050.sh`/`M-060.sh` (`T2`) |
| Performance | Max FS size & 4 KiB write amplification (64 MiB prefill) | 128 MiB hard cap; `O(TotalFS)` (~16,000x WA, 3 `fdatasync`s) | Device-capacity bound (>= 1 TiB, 10 GiB single file); `<= 4.0x` WA, `<= 2` `fdatasync`s, `<= 64 KiB` RA | `verify/gates/HA-002.sh`, `HA-003.sh` (`T1`) |
| Performance | Single-core `crc32c` / `blake3_256` & ISA-L `pq_4_2_v1` | ~0.1 GB/s CRC32C / ~0.3 GB/s BLAKE3 / 3x EC waste | `>= 10 GB/s` CRC32C, `>= 3 GB/s` BLAKE3, `>= 8 GB/s` encode, `>= 15 GB/s` healthy decode (`0` GF ops) | `verify/gates/PLT-001.sh`, `PERF-004.sh` (`T0`) |
| Performance | FUSE warm `stat` p99 / 8-thread `fio` / background p99 impact | Single-thread, 0 TTL, unthrottled background | Warm `stat` `p99 <= 10 us`; 8-thread read `>= 4x` 1-thread; `0` FUSE READs on Tier-B passthrough; `<= 15%` p99 impact under coldifier+cleaner | `verify/gates/PERF-001.sh`, `PERF-002.sh` (`T1`), `PERF-007.sh` (`T2`) |
| Performance | Coldifier `4+2` 4 MiB amplification & RSS backpressure | 7x read + 7x EC + 16 syncs; unbounded heap alloc | `1.0x` read, `1` EC call, `<= 2` syncs; zero OOM kills under cgroup memory cap (`ServiceErrc::overloaded`) | `verify/gates/PERF-004.sh` (`T0`), `PERF-003.sh` (`T1`) |
| Security | Backdoors, env bypasses, transport & POSIX/ACL enforcement | `mount.cc:898` `::system()`, `fdatasync` skip, boolean TLS/CA, FUSE `uid=0` fail-open, no `fuse_req_getgroups` | `0` `system()`/`popen()`; `0` `fdatasync` skips; real OpenSSL 3 mTLS 1.3 (no 0-RTT/tickets/cache); X.509+CRL; Ed25519 tokens; full POSIX+supplementary-group+ACL | `verify/gates/M-000.sh` (`T0`), `SEC-002..005` (`T0`/`T1`) |
| HA | Multi-node Raft failover, crash tears & migration safety | 0 networked Raft; torn WAL/cleaner/A-B brick; silent `v0.1` 1 MiB wipe hazard | 3-node TCP `SIGKILL` failover `< 2s`; `PreVote` + `CLOCK_BOOTTIME` leases; 100% WAL tear & `dm-flakey` pass; `v0.1` 1 MiB disk detected & migrated safely | `verify/gates/HA-001.sh`, `HA-003.sh`, `HA-008.sh` (`T1`) |
| HA | Off-cluster DR restore, in-place quorum salvage & upgrade | `restore` discards bytes & blocks RPO>24h; no `recover-quorum`; 1-shot upgrade | Byte-exact offline restore after site wipe & RPO>24h; `recover-quorum` `MOUNT_RO_RECOVERY` + UUID/CA rotation; sequential `2.0->2.1->2.2` upgrades | `verify/gates/HA-006.sh`, `HA-010.sh`, `HA-007.sh` (`T1`) |
| Versioning | History, rollback, 100k-file COW fork, Merkle diff & GC v2 | 0 per-file versioning; `HFMB` rejects cross-inode forks; GC deletes versions | O(1) monotonic rollback (`FILEWRITE` recall+CAS); 100k-file `cow_fork_tree` `< 5 ms` (`<= 512 B` command body / `<= 1 KiB` framed Raft log entry); cross-inode `HFMB` v2 pass; `O(changed*log N)` diff; `0` extent loss under `'HFGP'` v2 | `verify/gates/VER-002.sh`..`VER-007.sh` (`T0`/`T1`) |
| Monorepo Forge | 10M-file workspace, Git interop & collaboration (`v2.1`) | None | 10M-file workspace create `p99 <= 20 ms`, `<= 512 B` cmd body, `0` cold-lookup Raft writes, `0` `st_ino` collisions; stock `git clone/push/fsck` clean; `G-01..G-16` pass (`0` external DB/daemon) | `verify/gates/GIT-015.sh` (`T2`), `M-060.sh` (`T2`) |
| Decentralized `K`-of-`2^K` | Any-`K` recovery, dual-island forks & `REHYDRATE` (`v2.1`) | None | Exact `K`-survivor reconstruction (`K=2..5` physical, `K=6..10` signed `T2+` profile); `0` canonical double-writes; `D-01..D-18` (`D-03-CFT` at `M-060`, `D-03-BFT` at `M-061`) + 13 `model/w6/` invariants | `verify/gates/MESH-015.sh`, `MESH-016.sh` (`T2`/`T2+`), `M-060.sh`/`M-061.sh` |
| Verification | Fault/linearizability, A/B benchmarks & Enterprise handoff | Zero-header/Rust-toy fault tests; 0 real benchmark runs; uncertified `v0.1` base | Real multi-process Jepsen + 100% live model trace conformance; full §6.1 A/B matrix (`T2`); two-stage `M-050 -> HFS-C-0060 -> HFS-E-0001` handoff | `verify/gates/M-050.sh` (`T0+T1+T2`) |

## 5. Checklist (Master Wave Closure Gates)

- [ ] [M-000] Wave 0 Stop-Bleeding Gate: Backdoor Removal, Durability Honesty, Leak Scrub, Legacy Harness Teardown & Frozen Rev2 Oracle
  - layer: L0
  - depends_on: [plt#PLT-000, plt#PLT-010, perf#PERF-000, sec#SEC-001]
  - owned_paths: Docs/refactor/waves/W0_gate.md, verify/gates/M-000.sh
  - oracle: verify/gates/M-000.sh
  - tier: T0
  - budget: loc<1200
  - est_loc: 850
  - estimate_basis: wave gate script + static anti-backdoor/anti-bypass/anti-PII/DEFER-ratchet checks (~850 non-blank LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - resolves: [AUD-SEC-01, AUD-BUILD-03]

- [ ] [M-010] Wave 1 Platform Foundation Closure Gate (Crypto, WAL, Schema v2, FFI v2, Test Harness, Core Types & 32-Module DI Ports)
  - layer: L1
  - depends_on: [M-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-004, plt#PLT-005, plt#PLT-006, plt#PLT-011]
  - owned_paths: Docs/refactor/waves/W1_gate.md, verify/gates/M-010.sh
  - oracle: verify/gates/M-010.sh
  - tier: T0
  - budget: loc<1600
  - est_loc: 1100
  - estimate_basis: cross-platform ABI/schema/crypto/WAL smoke + full 32-module CMake/#include DAG boundary verifier (~1100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-ED25519, B3-V33]
  - resolves: [AUD-ARCH-05, AUD-ARCH-07, AUD-BUILD-02]

- [ ] [M-020] Wave 2 Live Distributed Core, Networked Raft, Disk Storage, Accelerated Codec/Metrics, mTLS Security & Minimal `hfsd` Server Closure Gate
  - layer: L2
  - depends_on: [M-010, plt#PLT-008, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, ha#HA-009, perf#PERF-004, perf#PERF-005, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-005, sec#SEC-006, sec#SEC-008]
  - owned_paths: Docs/refactor/waves/W2_gate.md, verify/gates/M-020.sh
  - oracle: verify/gates/M-020.sh
  - tier: T1
  - budget: loc<1800
  - est_loc: 1250
  - estimate_basis: 3-node mTLS+Raft+disk-store live hfsd cluster integration & 32-module zero-leaf-cycle gate per specs/verification_and_handoff_v2.md (~1250 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13, EXT-POSIX]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-HA-01, AUD-SEC-02]

- [ ] [M-030] Wave 3 High-Performance Fast Paths & First-Class File Version Control Closure Gate
  - layer: L3
  - depends_on: [M-020, perf#PERF-001, perf#PERF-002, perf#PERF-003, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005, ver#VER-008]
  - owned_paths: Docs/refactor/waves/W3_gate.md, verify/gates/M-030.sh
  - oracle: verify/gates/M-030.sh
  - tier: T1
  - budget: loc<2000
  - est_loc: 1450
  - estimate_basis: 3-tier FUSE MT/passthrough/io_uring + 100k-file lazy COW fork/HFMB v2/HFGP v2/quota combined gate (~1450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-ISAL, EXT-BLAKE3]
  - resolves: [AUD-PERF-02, AUD-PERF-03, AUD-VER-01, AUD-VER-04]

- [ ] [M-040] Wave 4 Full `hfsd`+`hfs` Integration, DR/Quorum-Salvage, Zero-Outage Upgrade, Agent Workflows & Hardened Packaging Gate
  - layer: L4
  - depends_on: [M-030, plt#PLT-007, plt#PLT-009, plt#PLT-012, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-006, sec#SEC-009, ver#VER-006]
  - owned_paths: Docs/refactor/waves/W4_gate.md, verify/gates/M-040.sh
  - oracle: verify/gates/M-040.sh
  - tier: T1
  - budget: loc<2200
  - est_loc: 1550
  - estimate_basis: full hfsd/hfs E2E operator workflow, clean Ubuntu 24.04 .deb install, DR/recover-quorum, upgrade, src/ 0-DEFER & SWE-bench gate (~1550 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP]
  - resolves: [AUD-ARCH-04, AUD-HA-07, AUD-BUILD-01, AUD-AGENT-01, AUD-AGENT-02]

- [ ] [M-050] Wave 5 Refactor Qualification Gate (Real Multi-Process Fault/Jepsen, Executable A/B Matrix & Two-Stage `HFS-C-0060` -> `HFS-E-0001` Promotion Inputs)
  - layer: L5
  - depends_on: [M-040, ha#HA-008, perf#PERF-007, sec#SEC-007, ver#VER-007]
  - owned_paths: Docs/refactor/waves/W5_release_gate.md, Docs/releases/community/v2.0-release.md, Artifacts/evidence/refactor_v20/, verify/gates/M-050.sh
  - oracle: verify/gates/M-050.sh
  - tier: T2
  - budget: loc<2600
  - est_loc: 1900
  - estimate_basis: T0+T1+T2 signed receipt aggregator (zero exit-77), 0-DEFER & 0-cross-leaf repo-wide check, immutable Stage-1 refactor qualification manifest feeding authoritative HFS-C-0060 two-stage promotion to HFS-E-0001 per specs/verification_and_handoff_v2.md §4 (~1900 non-blank LOC)
  - canon: [HFS-SPEC, HFS-CBP, HFS-EBP, B3-V33]
  - resolves: [AUD-VERIF-01, AUD-VERIF-02, AUD-VERIF-03]

- [ ] [M-055] Wave 6 Public Successor Generation Admission Gate (Verified Terminal `HFS-C-0060` Predecessor Lock & Frozen Signed `qualification_profiles.json`)
  - layer: L6
  - depends_on: [M-050]
  - owned_paths: Docs/refactor/waves/W6_admission.md, Docs/refactor/specs/w6_profiles.md, compatibility/w6/qualification_profiles.json, Docs/refactor/canon/w6.tsv, verify/gates/M-055.sh
  - oracle: verify/gates/M-055.sh
  - tier: T0
  - budget: loc<2300
  - est_loc: 1550
  - estimate_basis: verifies terminal HFS-C-0060 post_state_commit.yaml + community.yaml predecessor digest, admits independent Wave-6 successor run selector, freezes signed compatibility/w6/qualification_profiles.json & Wave-6 canon (~1550 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-GIT, EXT-FROST, EXT-MDS, B3-V33]

- [ ] [M-060] Wave 6 Signed CFT-First Monorepo-Forge & Decentralized `K`-of-`2^K` Recovery Release Gate (Zero Optional-BFT Ancestry)
  - layer: L6
  - depends_on: [M-055, plt#PLT-016, plt#PLT-018, git#GIT-015, mesh#MESH-015]
  - owned_paths: Docs/refactor/waves/W6_gate.md, Docs/releases/w6/, tests/release/w6/, verify/gates/M-060.sh
  - oracle: verify/gates/M-060.sh
  - tier: T2
  - budget: loc<3600
  - est_loc: 2300
  - estimate_basis: CFT-first Wave-6 release gate (0 optional BFT ancestors), signed M-055 qualification_profiles.json receipt verification (T0+T1+T2+declared T2+), multilingual zero-leaf-cycle check, G-01..16 + CFT D-01..18 (D-03-CFT) + 13 formal invariants (~2300 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-GIT, EXT-FROST, EXT-MDS, B3-V33]

- [ ] [M-061] [Optional BFT Profile] Signed Byzantine Authority (`kByzantineAuthorityFeature`) End-to-End Qualification Gate
  - layer: L6
  - depends_on: [M-060, plt#PLT-017, mesh#MESH-016]
  - owned_paths: Docs/refactor/waves/W6_bft_gate.md, Docs/releases/w6_bft/, tests/release/w6_bft/, verify/gates/M-061.sh
  - oracle: verify/gates/M-061.sh
  - tier: T2
  - budget: loc<2600
  - est_loc: 1600
  - estimate_basis: optional BFT release qualification gate (post-M-060) aggregating live PLT-017 BFT binary & MESH-016 D-03-BFT + T2 (4-node) / T2+ (10-voter/16-node) Byzantine fault receipts (~1600 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-BFT, EXT-FROST, EXT-MDS, B3-V33]

## 6. Decisions

- DECIDE architecture_topology=three_tier_stack_with_8_di_ports_and_harvest_binaries because 12 shared platform capabilities across 6 domain leaves yield factoring heuristic k+M+N=20 < M*N=72 (v2.0 core: 16 < 40), keep two shipped executables (`hfsd` + `hfs`, zero external DB/daemon fleet), extend the 8 cohesive `PLT-011` ports cleanly in `PLT-013` (incl. neutral Forge-Mesh reconciliation DTOs), and compose binaries legally via `harvest: true` (`PLT-007/008/009/012/016` CFT + optional `PLT-017` BFT).
- DECIDE metadata_state_machine=pinned_rocksdb_9_cfs_under_networked_raft because Design Spec §2 names RocksDB for materialized MVCC metadata, giving one unified persistence law (`hfs_wal` for consensus/replicated PG locator commitments + RocksDB 9 CFs with binary typed prefixes `0x40..0x48` for Wave-6 repository/collaboration/recovery projections, zero SQL/Redis fleet).
- DECIDE legacy_harness_quarantine=PLT-010_inert_archive_deactivation_under_5000_loc because deleting 41,783 lines of `v0.1` execution-harness scripts (`tools/harnessfs_*`) violates Design Spec's immutable `<5000` cumulative changed-line law (which counts deletions and forbids waivers, `V21-GRILL-R2-86`); deactivating entry points and quarantining them as inert historical artifacts excluded from product builds, `.deb`, and active `SEC-001` scans costs `<600` changed lines.
- DECIDE file_versioning_and_overlay_identity=injective_01_20_42_packing_plus_hfmb_v2_height_plus_hfgp_v21 because truncated hashing collides at 99.998% across 10M files x 1,000 overlays and first-lookup Raft persistence destroys lazy checkout (`C2-D01..D04`); injective `01:20:42` packing with immutable per-overlay `resolver_kind` and persisted checked monotonic non-zero `exposed_generation` yields 0% collision and 0 Raft writes on read-only traversal, `HFMB` v2 (`child.height < block.height <= 16`) proves cross-inode acyclicity, and `HFGP` v2.1 (+128 B + canonical `QuorumCertV21` + full root-union recursive barrier) prevents resurrection (`C2-D11..D12`).
- DECIDE monorepo_forge_storage=native_hfcm_hfdt_blobcid_over_hfmb_with_git_projection because a second bare Git object store duplicates blobs and breaks extent sharing; separating `BlobCID` from `VersionID`, using canonical MSB-9-bit `HFDT` v2.1 (`executable==0` for non-`FILE`), Raft-embedded `ApplyBundle` (`<=512 KiB`) under `CertifiedRootTxnV2`, algorithm-bound signed `HFEV` v2.1, and `hfsd --git-gateway` (separate external HTTP/restricted OpenSSH ingress auth + hardened SHA-1 + authorized promisor hydration) delivers CitC/EdenFS workspaces + GitLab workflows with zero extra database fleet.
- DECIDE decentralized_k_of_2k_honesty=fork_only_recovery_plus_explicit_durability_profiles because `2^K >= 2K` proves arbitrary `K`-of-`2^K` canonical write consensus is impossible under partitions (`C2-D16`), cut-set lower bound `A_min = 2^K/K` forbids fountain/hierarchical shortcuts, and `|W| = N` requires 4-state `HFSL` (`SEAL_PREPARED -> BOOTSTRAP_DURABLE -> SEAL_COMMITTED -> SEALED` + all-`N` `SovereignSealCert`, `C2-D15`); any `K` survivors reconstruct certified state via systematic `GF(2^8)`/`GF(2^16)` MDS (`HFMX` 236 B + membership-bound `HFWR` 264 B) + dealerless DKG/RFC 9591 FROST (durable-before-use nonces, 1-based signer IDs) into `RECOVERY_FORK_ONLY` `HFRC` (`338 + sig_len` B = `402 B` payload, signing `body || fork_id || participant_evidence_root`) `refs/recovery/<fork_id>/...` (`C2-D08`), converging cleanly via DAG set-union + 3-way Merkle merge, with exact denominator-cleared `2*(1<<K)*S + 3*K*E <= 4*K*(S+E)` planning + padded-allocation admission (`C2-D13..D14`), predicate-complete `REHYDRATE` (`C2-D09..D10`), and pure CFT-first `M-060` decoupled from post-`M-060` optional BFT `PLT-017`/`MESH-016`/`M-061` (`C2-D06`).
- DECIDE preserve_m050_community_boundary=m050_feeds_hfs_c_0060_then_public_successor_generation because Enterprise `HFS-E-0001` strictly mandates `final_master_gate_id = HFS-C-0060` and two-stage non-self-referential LOC reconciliation (`Artifacts/execution/final_loc/community.yaml` + `Artifacts/evidence/HFS-C-0060/post_state_commit.yaml`); `M-050` certifies the refactor base for `HFS-C-0060`, `M-055` requires verified terminal `HFS-C-0060` evidence to open an independent successor run and freeze `compatibility/w6/qualification_profiles.json`, and `PLT-018` enforces continuity-preserving signed edition & wide-committee admission (zero 5th-node bypass, never bricking existing writes/replacement/recovery on expiry!).
- DECIDE formal_verifier=B3_FORMAL_VERIFIER_off_on_host because `lean`/`lake` are absent on this macOS host (`instruments.tsv`); else run `bin/b3ehive verify-lean stack --cert` in Linux CI where Lean `v4.34.0` is installed.
