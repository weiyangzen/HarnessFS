# HarnessFS v2 Master Refactor Blueprint (Rev2)

```yaml
blueprint_id: top
role: master
same_name_gantt: 00_Master_Refactor_Gantt.md
stable_id_pattern: "^M-\\d{3}$"
```

> Single Master authority for the HarnessFS Major Revision (`v0.1.0 -> v2.0`) refactor stack.
> States: `[ ]` open, `[_]` submitted with receipt, `[x]` Master-accepted after fresh oracle re-run.
> Companion read-only schedule: `Docs/refactor/00_Master_Refactor_Gantt.md`.
> Audit baseline: `121acedafe7e9ba12a1429b96cac19245306708d` (tree `dd615a8d8fa084692b495fe4593b10abfce5b02b`).

## 1. Goal & Architectural Philosophy

Transform HarnessFS from `v0.1.0`—where 59 of 85 C++ modules are unlinked, `hfsd` server mode is an in-memory echo queue, `hfsd --mount` runs a 128 MiB in-RAM local snapshot prototype, TLS/CA verification is boolean-only, and zero per-file version control exists—into a **real, cryptographically authenticated, crash-consistent, high-performance, version-controlled distributed filesystem** preserving the small-architecture contract (`hfsd` + `hfs`, single metadata Raft group, PG-sharded locators, immutable EC/replica extents, C++20 data/control paths, zero external database fleet, strict `<5000` LOC per item).

### Occam / Kolmogorov Factoring Proof (`k + M + N < M * N`)

- Shared platform capabilities promoted to `plt` (`M = 7` core capabilities: `locked-cpp-rust-build`, `crypto-primitives`, `durable-wal-engine`, `format-schema-v2`, `ffi-abi-v2`, `cluster-test-harness`, `cluster-core-types`) consumed across `N = 4` independent domain leaves (`ha`, `perf`, `sec`, `ver`).
- Unfactored duplication cost in `v0.1.0`: `M * N = 28` cross-cutting re-implementations (empirically observed as 12 copy-pasted bit-by-bit `crc32c` loops, 10+ SHA-256 copies, 9 FNV-1a copies, 4 incompatible WAL engines, 4 inconsistent C FFI ABIs, and 4 split namespace state machines).
- Factored three-tier stack cost: coordination overhead `k = 2` (`blueprint_stack.json` + wave gates) + `M = 7` + `N = 4` = **`13 < 28`**, yielding strict net Kolmogorov compression and zero sibling leaf-to-leaf coupling.

## 2. Canon

| id | locator | version | level | governs |
|---|---|---|---|---|
| HFS-V01 | `git:121acedafe7e9ba12a1429b96cac19245306708d` | v0.1.0 | V | All baseline path:line citations and LOC budgets |
| HFS-SPEC | `Docs/HarnessFS_Design_Specification.md` | v0.1.0 | V | Small architecture, <5000 LOC rule, SLOs, Community/Enterprise superset |
| HFS-CBP | `Docs/HarnessFS_Community_Blueprint.md` | v0.1.0 | V | 103 Community items (94 [x], 9 [ ]), IDs HFS-C-0106+ |
| HFS-EBP | `Docs/HarnessFS_Enterprise_Blueprint.md` | v0.1.0 | V | Sealed 67 Enterprise items & extension compatibility |
| HFS-COMPAT | `compatibility/community-upgrade-v1.json` | v1.1 | V | Feature-bit gating & rolling minor compatibility |
| B3-V33 | `/Users/mac/Github/b3ehive/VERSION` | 3.3.0 | V | Seven laws, empirical budgets, Mode 1/1.X/2(well-v1)/3 |
| EXT-RAFT | `https://raft.github.io/raft.pdf` | 2014 | V | Networked Raft, C_old,new joint consensus, InstallSnapshot, ReadIndex |
| EXT-TLS13 | `https://datatracker.ietf.org/doc/html/rfc8446` | RFC8446 | V | Mutual TLS 1.3 transport & X.509 certificate authentication |
| EXT-ED25519 | `https://datatracker.ietf.org/doc/html/rfc8032` | RFC8032 | V | Asymmetric capability tokens, receipts, backup/upgrade/FFI signatures |
| EXT-BLAKE3 | `https://c2sp.org/BLAKE3@v1.0.0` | 1.0.0 | V | SIMD BLAKE3-256 content addressing, Merkle trees, GC proofs |
| EXT-ISAL | `https://github.com/intel/isa-l` | v2.x | V | Hardware-accelerated XOR/PQ Reed-Solomon & CRC32C |
| EXT-FUSE | `https://docs.kernel.org/6.16/filesystems/fuse-passthrough.html` | Linux-6.14+/libfuse-3.18.2 | V | MT FUSE3, FUSE_DEV_IOC_BACKING_OPEN, FUSE-over-io_uring, FICLONE |
| EXT-POSIX | `https://pubs.opengroup.org/onlinepubs/969919799/` | POSIX.1-2017 | V | POSIX mode/ACL/SUID/SGID, renameat2, O_NOFOLLOW, fsync+dir-fsync |

## 3. Major Revision Keep vs. Rebuild Matrix (100% Module Coverage)

Every `src/*` module (32/32) and top-level non-src root in `HarnessFS v0.1.0` is classified below. `keep` modules inherit existing unit/contract tests as mandatory non-regression gates; `rebuild` / `retire` modules delete legacy code only after new wave gates pass.

| Module / Root | Baseline Non-Blank LOC (src+inc) | Disposition | Owner Blueprint & Item | Rationale & Non-Regression Anchor |
|---|---:|---|---|---|
| `src/backup/` | 2,673 | **refactor** | `ha#HA-005` | Keep DAG/chain invariants (`tests/cpp/backup/`); add Ed25519 `RootSigner`, fix 384 MB OOM bomb, stage outside `objects/`, decode payloads on verify |
| `src/capability/` | 1,287 | **rebuild** | `sec#SEC-004` | Replace symmetric shared verifier key with Ed25519 asymmetric verification, add replay/issuer revocation, bind live session & Raft `CommitProof` |
| `src/cli/` | 1,199 | **refactor** | `plt#PLT-007`, `sec#SEC-002` | Consolidate 6 `HFS-C-00XX` DEFER folders; wire real RPCs for all commands; add `hfs version`/`snapshot`/`explain`/`disk`/`policy`; `--token-file` |
| `src/client/` | 7,793 | **rebuild** | `perf#PERF-000..003`, `sec#SEC-005`, `ver#VER-006` | Excise `mount.cc:898` shell backdoor; rebuild MT FUSE3 + positive TTL + `readdirplus` + real `FUSE_DEV_IOC_BACKING_OPEN` passthrough + real `io_uring` + async hedged reads + live POSIX/ACL + `.hfs/` shadow tree |
| `src/codec/` | 657 | **refactor** | `perf#PERF-004` | Keep matrix math & property tests (`tests/property/codec/`); compute parity-only `m` rows, cache ISA-L tables, zero-GF healthy `decode()`, SIMD `m=1` XOR |
| `src/coldifier/` | 1,051 | **refactor** | `perf#PERF-004` | Keep resumable state-machine semantics; eliminate `(k+m+1)x` read/hash/EC amplification via single-pass encode + batched sync |
| `src/control/` | 3,745 | **rebuild** | `sec#SEC-002`, `ha#HA-005`, `plt#PLT-007` | Eliminate `HFS-C-00XX` DEFER sprawl, pre-`main()` listener, fake `EndpointMutations`, hardcoded status policy, `HFS_HFSD`/`execlp` hijack, device TOCTOU |
| `src/daemon/` | 391 | **rebuild** | `ha#HA-003` | Replace `echo_dispatcher()` and local `one_host` mount with real networked Raft + mTLS RPC + segmented storage server + distributed FUSE mount + `sd_notify` |
| `src/distributed/` | 1,633 | **rebuild** | `ha#HA-003` | Wire `HotRecordStore` / `ColdRecordStore` over real mTLS RPC + disk segment store + authenticated receipts + `quota::reserve::Ledger` + multi-replica failover |
| `src/edition/` | 558 | **refactor** | `plt#PLT-004` | Keep 2-4 Community boundary (`tests/cpp/edition/`); fix dropped `topology_epoch=0`, exact `struct_size ==`, remove UB `catch(...)`, verify signed extension |
| `src/extensions/` | 2,028 | **refactor** | `plt#PLT-004` | Consolidate `HFS-C-0094..0096` into unified C11 ABI v2; replace bit-equality control check with invariant verifier + watchdog budget + Ed25519 `.so` loader |
| `src/file/` | 2,658 | **rebuild** | `ver#VER-001`, `ver#VER-002` | Retire flat `'HFSM'` in-memory maps; wire COW `MutationCoordinator` & `DurabilityCoordinator` directly onto unified `'HFMB'` v2 Merkle manifests + disk store |
| `src/gc/` | 2,128 | **refactor** | `ha#HA-004`, `ver#VER-004` | Fix cleaner forget-before-retire crash brick (`ha#HA-004`); upgrade `gc::proof` to BLAKE3 `'HFSGCP'` v2 with `file_versions` fence + anti-resurrection (`ver#VER-004`) |
| `src/locator/` | 1,223 | **refactor** | `ha#HA-002` | Migrate onto `hfs_wal` (`PLT-002`), switch to `shared_mutex` + group-commit, `O(R)` `collect_retired`, persist retired shards, add proof-gated `erase()` |
| `src/manifest/` | 1,067 | **refactor** | `ver#VER-002` | Keep BLAKE3 Merkle model; switch to `hfs_crypto` SIMD BLAKE3, persist blocks to disk store, allow `child.generation <= block.generation`, `O(log B)` receipts, `O(changed*log N)` diff |
| `src/metrics/` | 669 | **rebuild** | `perf#PERF-005` | Replace global-mutex 16k-sample sort with lock-free per-thread HDR histogram + time-windowed expiry; wire live into `hfsd` + `hfs status` |
| `src/namespace/` | 5,578 | **rebuild** | `ver#VER-001`, `ver#VER-005` | Merge 4 split state machines (`core`/`topology`/`directory`/`quota`) into one Raft-backed MVCC engine with `FileHandle` HMAC, `manifest_root`, `head_version_id`, and inode/version-aware quota |
| `src/one_host/` | 1,571 | **retire** | `ha#HA-003` | Fix A/B tear/over-read/durability bypasses only as temporary shim, then retire 128 MiB inline-RAM prototype once single-node mode runs unified `store`+`raft`+`manifest` |
| `src/placement/` | 915 | **refactor** | `perf#PERF-005` | Keep deterministic weighted-rendezvous outputs (`tests/cpp/placement/`); optimize to `O(D log D + Rows*W)` with `__uint128_t` and integer indices |
| `src/plan/` | 873 | **refactor** | `sec#SEC-006` | Keep content-addressed plan-first UX (`tests/cpp/plan/`); switch to `hfs_crypto`, add `O_NOFOLLOW`, bounded reads, CSPRNG temp names |
| `src/quota/` | 962 | **refactor** | `ver#VER-005` | Keep repair-reserve 90% invariant (`tests/cpp/quota/`); persist reservations, prune completed maps, reconcile `replace_quota`, charge live + retained version bytes |
| `src/raft/` | 2,102 | **rebuild** | `ha#HA-001` | Replace unwired 2-voter file SM with networked multi-voter Raft (2/2 CP, 3-voter/witness 2/3, 5-voter ready), durable `C_old,new` joint consensus, compaction + `InstallSnapshot`, ReadIndex/lease |
| `src/rebalance/` | 1,095 | **refactor** | `ha#HA-004` | Bind capacity reservations to `quota::reserve::Ledger`, reject `parity_shards==0` upfront, sweep orphan target shards, clean `.state` files |
| `src/repair/` | 4,937 | **refactor** | `ha#HA-004` | Fix all-surviving-shard domain check (`reconstruction`), fix idle-cluster throttle starvation, add 0-parity-first priority, resumable replacement across epoch changes, persistent scrub cursor, remove `HFS-C-0096` dir |
| `src/restore/` | 791 | **rebuild** | `ha#HA-006` | Persist verified object bytes/manifests/Raft checkpoints to replacement disk, remove live-source requirement via UUID/credential rotation, make RPO breach telemetry/ack not hard failure |
| `src/rpc/` | 1,921 | **rebuild** | `sec#SEC-002` | Replace boolean `HandshakeEvidence` and in-memory transport with real OpenSSL 3 mTLS 1.3 TCP sockets, passkey-gated `Server::dispatch`, `hfs_crypto` framing |
| `src/security/` | 865 | **rebuild** | `sec#SEC-003` | Replace boolean `chain_verified` with real OpenSSL X.509 chain/fingerprint/EKU/CRL verification and Raft-replicated CA trust store |
| `src/session/` | 804 | **refactor** | `sec#SEC-004` | Use CSPRNG fencing epochs, enforce session liveness & term monotonicity BEFORE idempotency cache replay, wire into Raft metadata state machine |
| `src/snapshot/` | 1,194 | **rebuild** | `ver#VER-003` | Unify into Raft MVCC + `VersionCatalog`; fix tombstone leak, 128 MiB journal wedge, `O(K*V*B)` scan, `UINT64_MAX` wrap, hardcoded 2..4 cap; add `list`/`diff`/extent tracking |
| `src/store/` | 2,235 | **refactor** | `ha#HA-002` | Add open `SegmentReader` FD cache (`<=2 pread`/read), eliminate `seal()` read-back, add `DurableIndex` lock + `O(seg_recs)` `forget_segment` + `hfs_wal` + orphan sweep |
| `src/topology/` | 448 | **refactor** | `sec#SEC-006` | Keep stable serial/WWN device checks (`tests/cpp/topology/`); switch to open-once `O_NOFOLLOW` `fd` validation eliminating path TOCTOU |
| `src/upgrade/` | 634 | **refactor** | `ha#HA-007` | Verify real Ed25519 bundle signatures, archive `Phase::complete` to allow sequential minor upgrades, enforce target capability feature gates & write-continuity policy |
| `model/` | 7,601 | **keep + extend** | `plt#PLT-005`, `ver#VER-007` | Keep all 5 passing Rust model crates (72/72 tests); add File Version Control transitions & live C++ `hfsd` trace-conformance replay harness |
| `benchmarks/` | 4,996 | **rebuild** | `perf#PERF-006`, `perf#PERF-007` | Remove stray `.lib.rs.gdtp68cb`, fix `O(R^2)` journal & `R` fsyncs, align recipes with live `hfs` CLI + `O_DIRECT`, implement real workload runner (`git`/`cmake`/`tar`/`fio`) |
| `packaging/` | 175 | **rebuild** | `sec#SEC-006` | Add `fuse3`, `libfuse3-3`, `libisal2`, maintainer scripts, hardened `Type=notify` non-root `harnessfs.service`, build-generated binary SPDX SBOM |
| `tools/build/` | 813 | **refactor** | `plt#PLT-000` | Add root `CMakeLists.txt`, register pinned C++ deps in `dependencies.v1.json`, fix `PUBLIC` transitive linkage, add `community-production` validation profile |
| `tools/release/` | 3,034 | **refactor** | `sec#SEC-007` | Fix seccomp `AUDIT_ARCH` + async-signal-safe `pre_exec`, ELF normalizer `PT_LOAD` overlap check, `.deb` pre-extract path inspection, real OpenSSL API |
| `schemas/` | 581 | **keep + extend** | `plt#PLT-003` | Preserve v1.0 wire compatibility; add feature-gated v2 schemas (`HFSP` features, `HFSC` v2 commands, `HFMB` v2, `HFSGCP` v2, `VersionRecord`, authenticated `DurableReceipt`) |

## 4. Quantitative Baseline -> Target SLO Table

| Axis | Metric | v0.1.0 Baseline (Measured / Audited) | v2.0 Target Gate | Verification Oracle |
|---|---|---|---|---|
| Architecture | Wired production C++ modules | 17/85 actively called (59 unlinked, 9 dead-linked) | >=95% production modules wired; 0 `HFS-C-00XX` dirs; 0 `DEFER` hacks | `verify/gates/M-020.sh` + link-graph audit |
| Performance | Max single-host/cluster FS size | 128 MiB hard cap (`EFBIG` on 64 MiB `fio`) | Device-capacity bound (verified >= 1 TiB sparse/NVMe, 10 GiB single file) | `verify/gates/HA-003.sh` |
| Performance | 4 KiB write+fsync write amplification (64 MiB prefill) | `O(TotalFS)` (~16,000x WA, 3 `fdatasync`s) | `<= 4.0x` WA, `<= 2` `fdatasync`s, `<= 64 KiB` read amplification | `verify/gates/HA-002.sh` |
| Performance | Single-core `crc32c` / `blake3_256` throughput | ~0.1 GB/s (bit-by-bit) / ~0.3 GB/s (scalar) | `>= 10 GB/s` CRC32C / `>= 3 GB/s` BLAKE3 on 4 MiB buffers | `verify/gates/PLT-001.sh` |
| Performance | FUSE warm `stat` p99 / 8-thread `fio` scaling | Single-thread, 0 TTL, global mutex | Warm `stat` `p99 <= 10 us`; 8-thread read `>= 4x` 1-thread; `0` FUSE READs on passthrough | `verify/gates/PERF-001.sh`, `PERF-002.sh` |
| Performance | Coldifier `4+2` 4 MiB amplification | 7x read + 7x EC + 16 syncs | `1.0x` read, `1` EC call, `<= 2` syncs | `verify/gates/PERF-004.sh` |
| Security | Shell backdoors / env durability bypasses | Active `mount.cc:898` `::system()` + `HFS_ALLOW_FILE_DEVICE` skip | `0` `system()`/`popen()` in `src/`; `0` `fdatasync` bypass flags | `verify/gates/M-000.sh` |
| Security | Transport & AuthN/AuthZ cryptography | Boolean-only TLS/CA; client-clock PSK; FUSE `uid=0` fail-open | Real OpenSSL 3 mTLS 1.3; X.509 verification; Ed25519 tokens; full POSIX/ACL enforcement | `verify/gates/SEC-002.sh`..`SEC-005.sh` |
| HA | Multi-node Raft failover & crash recovery | 0 networked Raft; torn WAL/cleaner/A-B slot brick node | 3-node TCP `SIGKILL` failover `< 2s`; 100% pass across byte-offset WAL tear & `dm-flakey` matrix | `verify/gates/HA-001.sh`, `HA-008.sh` |
| HA | Disaster recovery & rolling upgrade | `restore` discards bytes & blocks on RPO>24h; 1-shot upgrade | Byte-exact offline restore after source wipe + RPO>24h; sequential `1.0->1.1->2.0` upgrades | `verify/gates/HA-006.sh`, `HA-007.sh` |
| Versioning | File version history, rollback & COW fork | 0 per-file versioning; in-place overwrite; GC deletes versions | O(1) monotonic rollback & COW file/workspace fork; `O(changed*log N)` Merkle diff; 0 extent loss under `HFSGCP` v2 GC | `verify/gates/VER-001.sh`..`VER-007.sh` |
| Verification | Fault/linearizability & A/B benchmarks | Synthetic zero-header/Rust-toy tests; 0 real benchmark runs | Real multi-process Jepsen linearizability + 100% live model trace conformance + real A/B matrix | `verify/gates/M-050.sh` |

## 5. Checklist (Master Wave Closure Gates)

- [ ] [M-000] Wave 0 Stop-Bleeding Gate: Backdoor Removal, Durability Honesty, Leak Scrub & Frozen Rev2 Oracle
  - layer: L0
  - depends_on: [plt#PLT-000, perf#PERF-000, sec#SEC-001]
  - owned_paths: Docs/refactor/waves/W0_gate.md, verify/gates/M-000.sh
  - oracle: verify/gates/M-000.sh
  - tier: T1
  - budget: loc<1200
  - est_loc: 800
  - estimate_basis: wave gate script + static anti-backdoor/anti-bypass audit checks (~800 non-blank LOC)
  - canon: [HFS-V01, HFS-SPEC, B3-V33]
  - resolves: [AUD-SEC-01, AUD-BUILD-03]

- [ ] [M-010] Wave 1 Platform Foundation Closure Gate (Crypto, WAL, Schema v2, FFI v2, Test Harness, Core Types)
  - layer: L1
  - depends_on: [M-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-004, plt#PLT-005, plt#PLT-006]
  - owned_paths: Docs/refactor/waves/W1_gate.md, verify/gates/M-010.sh
  - oracle: verify/gates/M-010.sh
  - tier: T1
  - budget: loc<1500
  - est_loc: 950
  - estimate_basis: cross-platform ABI/schema/crypto/WAL integration smoke gate (~950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-ED25519, B3-V33]
  - resolves: [AUD-ARCH-05, AUD-ARCH-07, AUD-BUILD-02]

- [ ] [M-020] Wave 2 Distributed Core, Networked Raft, Disk Storage & mTLS Security Closure Gate
  - layer: L2
  - depends_on: [M-010, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-005]
  - owned_paths: Docs/refactor/waves/W2_gate.md, verify/gates/M-020.sh
  - oracle: verify/gates/M-020.sh
  - tier: T1
  - budget: loc<1800
  - est_loc: 1200
  - estimate_basis: 3-node mTLS+Raft+disk-store live cluster integration & link-graph gate (~1200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13, EXT-POSIX]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-HA-01, AUD-SEC-02]

- [ ] [M-030] Wave 3 High-Performance Fast Paths & First-Class File Version Control Closure Gate
  - layer: L3
  - depends_on: [M-020, perf#PERF-001, perf#PERF-002, perf#PERF-003, perf#PERF-004, perf#PERF-005, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005]
  - owned_paths: Docs/refactor/waves/W3_gate.md, verify/gates/M-030.sh
  - oracle: verify/gates/M-030.sh
  - tier: T1
  - budget: loc<2000
  - est_loc: 1400
  - estimate_basis: FUSE MT/passthrough/io_uring + versioning DAG/GC/quota combined integration gate (~1400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-ISAL, EXT-BLAKE3]
  - resolves: [AUD-PERF-02, AUD-PERF-03, AUD-VER-01, AUD-VER-04]

- [ ] [M-040] Wave 4 DR, Zero-Outage Upgrade, Unified CLI, Agent-Harness Workflows & Packaging Closure Gate
  - layer: L4
  - depends_on: [M-030, plt#PLT-007, ha#HA-005, ha#HA-006, ha#HA-007, perf#PERF-006, sec#SEC-006, ver#VER-006]
  - owned_paths: Docs/refactor/waves/W4_gate.md, verify/gates/M-040.sh
  - oracle: verify/gates/M-040.sh
  - tier: T1
  - budget: loc<2200
  - est_loc: 1500
  - estimate_basis: end-to-end operator workflow, clean .deb install, DR restore, upgrade & agent-fork gate (~1500 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP]
  - resolves: [AUD-ARCH-04, AUD-HA-07, AUD-BUILD-01, AUD-AGENT-01, AUD-AGENT-02]

- [ ] [M-050] Wave 5 Real Multi-Process Fault/Jepsen, Executable A/B Matrix & Community v2.0 Release Certification Gate
  - layer: L5
  - depends_on: [M-040, ha#HA-008, perf#PERF-007, sec#SEC-007, ver#VER-007]
  - owned_paths: Docs/refactor/waves/W5_release_gate.md, Docs/releases/community/v2.0-release.md, verify/gates/M-050.sh
  - oracle: verify/gates/M-050.sh
  - tier: T1
  - budget: loc<2500
  - est_loc: 1800
  - estimate_basis: full release certification harness, signed manifest, Enterprise base handoff check (~1800 non-blank LOC)
  - canon: [HFS-SPEC, HFS-CBP, HFS-EBP, B3-V33]
  - resolves: [AUD-VERIF-01, AUD-VERIF-02, AUD-VERIF-03]

## 6. Decisions

- DECIDE architecture_topology=three_tier_stack(top,plt,ha,perf,sec,ver) because 7 shared capabilities across 4 domain leaves yield k+M+N=13 < M*N=28 and eliminate 12x CRC32C / 10x SHA-256 / 4x WAL duplication; else fall back to a flat sequential blueprint if team size is 1.
- DECIDE metadata_consensus=networked_cpp20_raft_on_hfs_wal because HarnessFS Design Spec §2 forbids external etcd/ZooKeeper and requires single-binary `hfsd` with joint consensus and `InstallSnapshot`; else embed pinned NuRaft behind the exact `src/raft/` interface if custom Raft fails Jepsen linearizability in Wave 2.
- DECIDE metadata_storage=unified_raft_mvcc_plus_rocksdb_or_segmented_lsm because merging 4 split namespace state machines (`core`/`topology`/`directory`/`quota`) + `VersionCatalog` + `SnapshotCatalog` into one Raft-replicated MVCC KV eliminates cross-machine divergence and supports O(1) snapshots/forks; else pin RocksDB in `dependencies.v1.json` as the materialized state machine per Design Spec §2.
- DECIDE file_versioning_lineage=monotonic_data_generation_plus_blake3_version_dag because rollback creating a new monotonic `data_generation` preserves FUSE `InodeCache` monotonicity (`ESTALE` fence) while `HFMB` v2 `child.generation <= block.generation` enables `O(log N)` COW sharing and `O(changed*log N)` Merkle diff; else restrict versioning to explicit checkpoints only if write-heavy workloads exceed retention budget.
- DECIDE formal_verifier=B3_FORMAL_VERIFIER_off_on_host because `lean`/`lake` are absent on this macOS host (`instruments.tsv`); else run `bin/b3ehive verify-lean stack --cert` in Linux CI where Lean `v4.34.0` is installed.
