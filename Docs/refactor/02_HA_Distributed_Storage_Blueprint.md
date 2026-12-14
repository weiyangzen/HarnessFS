# HarnessFS v2 High Availability, Consensus & Distributed Storage Blueprint

```yaml
blueprint_id: ha
role: leaf
same_name_gantt: 02_HA_Distributed_Storage_Gantt.md
stable_id_pattern: "^HA-\\d{3}$"
```

> Leaf blueprint owning networked multi-voter Raft consensus, disk-backed segmented storage & PG locators, distributed HOT/COLD storage engines & `v0.1 -> v2.0` migration shim, crash-safe cleaner/rebalance, failure-domain-safe repair/replacement/scrub, hardened backup, off-cluster DR restore, in-place quorum salvage (`force-new-cluster` / `recover-quorum`), zero-outage sequential rolling upgrade, and real multi-process HA fault certification.
> Strictly disjoint from sibling leaves (`perf`, `sec`, `ver`, `git`, `mesh`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` dependency-inversion ports (`0` sibling leaf links).

## Goal

Deliver a real, crash-consistent, failure-domain-safe distributed storage and Raft consensus engine with bounded recovery, zero silent `v0.1` wipe hazards, byte-persisting offline DR restore, in-place quorum salvage, and sequential rolling upgrades certified by real multi-process `SIGKILL`/`dm-flakey`/partition Jepsen tests.

## Checklist

- [ ] [HA-001] Networked Multi-Voter Raft Consensus (`PreVote`, `CheckQuorum`, `CLOCK_BOOTTIME` Lease Bounds, Durable `C_old,new`, RocksDB Compaction & Throttled `InstallSnapshot`)
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-005, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/raft/, include/harnessfs/raft/, tests/cpp/raft/, verify/gates/HA-001.sh
  - oracle: verify/gates/HA-001.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 4100
  - estimate_basis: src/raft + include/harnessfs/raft (2102 nloc) + RpcTransportPort wiring, PreVote/CheckQuorum, CLOCK_BOOTTIME lease/ReadIndex, C_old,new WAL entries & throttled InstallSnapshot (~4100 non-blank LOC)
  - canon: [EXT-RAFT, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-HA-01, AUD-HA-02]
  - deliverables: Migrate `DurableLog` onto `hfs_wal` (`PLT-002`) fixing torn EOF headers, failed-write truncation, monotonic term check, and parent-dir `fsync`; generalize `JournalIdentity` from 2 peers to 2/2 CP, 3-voter/witness (2/3), and edition-gated 5-voter (3/5) sets (`V21-GRILL-R2-84`); wire Raft RPCs via `RpcTransportPort` (`PLT-011`); implement **`PreVote` + `CheckQuorum`** preventing minority-partition term inflation disruption; enforce **suspend-aware `CLOCK_BOOTTIME` leader lease** (`heartbeat = 100 ms`, `election = 500..1000 ms`, `lease <= 350 ms`, invalidated immediately on suspend/resume or pause `> 100 ms` with quorum **`ReadIndex`** fallback, `V21-GRILL-R2-90`); persist `C_old,new` and `C_new` joint-consensus configs in Raft log; integrate pinned RocksDB checkpointing + log prefix compaction + **rate-limited bulk-lane `InstallSnapshot`** streaming; remove `src/raft/membership/extensions/HFS-C-0036/`.
  - verification: Standalone multi-process contract test binary (`tests/cpp/raft/`, pre-`PLT-008` `V21-GRILL-R2-05`; live `hfsd` cluster certified in `PLT-008`/`HA-008`): `SIGKILL` leader -> election `< 2s` with zero committed loss; partitioned minority follower reconnects with `PreVote` causing `0` leader step-downs; suspend/resume or pause `> 100 ms` invalidates leader lease; 50k entries compacted -> wiped follower recovers via bulk-lane `InstallSnapshot`; crash at every `C_old,new` cutpoint.

- [ ] [HA-002] High-Throughput Disk Segment Store, Bounded-LRU `SegmentReader` (Cleaner FD Eviction), Single-Sync `SegmentWriter` & Concurrent `PgLocatorJournal`
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/store/, include/harnessfs/store/, src/locator/, include/harnessfs/locator/, tests/cpp/store/, tests/cpp/locator/, verify/gates/HA-002.sh
  - oracle: verify/gates/HA-002.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3800
  - estimate_basis: src/store + include (2235 nloc) + src/locator + include (1223 nloc) + bounded reader FD LRU with sync unlink eviction, reverse segment index, shared_mutex group-commit & locator erase (~3800 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-PERF-06, AUD-PERF-10, AUD-HA-02, AUD-VER-04]
  - deliverables: Implement `StorageTargetPort` (`PLT-011`, `specs/wire_and_ports_v2.md` §5: segment store + replicated PG locator commitment via Raft/micro-Raft machinery with node-local `hfs_wal` cache, `V21-GRILL-R2-92`); add bounded ref-counted LRU open-FD `SegmentReader` cache (`cap = min(configured, RLIMIT_NOFILE / 4)`) in `RestartStore` eliminating per-read `open()` and `2*records` scans (`<= 2 pread`s/read) with **synchronous FD eviction & `close()`** on `forget_segment()` preventing phantom-`ENOSPC` deleted-inode pins; remove `SegmentWriter::seal()` full payload read-back and use `pwritev` + single `fdatasync` + dir `fsync`; migrate `DurableIndex` & `PgLocatorJournal` onto `hfs_wal` (`PLT-002`) persisting **complete Ed25519-signed `HFSR` receipts + `signer_key_epoch`** across restarts (`V21-GRILL-R2-24`), with `std::shared_mutex`, reverse `segment -> keys` map (`O(seg_recs)` `apply_forget` preserving older live bindings), startup `.tmp-*` orphan sweep, bounded checkpoint-delta recovery, `O(R)` `collect_retired()`, and proof-gated `PgLocatorJournal::erase(ObjectKey, ProofDigest)`.
  - verification: `strace -c` on 1,000 `RestartStore::read()` calls over 10k-record segment (`<= 2 pread`/read, `0 open` post-warmup); `seal()` reads `0` bytes back; overwrite record in seg 2 + `forget_segment(2)` + restart succeeds and `/proc/<pid>/fd` holds `0` deleted segment FDs; 8-reader/2-writer concurrent `pin()` p99 `< 50 us`.

- [ ] [HA-003] Authenticated Distributed HOT/COLD Stores, Retirement of 128 MiB `one_host` Store & `v0.1 -> v2.0` Disk Migration/Safety Guard
  - layer: L2
  - depends_on: [HA-001, HA-002, plt#PLT-003, plt#PLT-004, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/distributed/, include/harnessfs/distributed/, src/one_host/, include/harnessfs/one_host/, tests/cpp/distributed/, tests/cpp/one_host/, verify/gates/HA-003.sh
  - oracle: verify/gates/HA-003.sh
  - tier: T1
  - budget: loc<4600
  - est_loc: 3500
  - estimate_basis: src/distributed+inc (1633 nloc) + src/one_host read-only v0.1 migration shim & safety fixes (1571 nloc reduced) wired via PLT-011 ports (~3500 changed LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3, EXT-POSIX]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-01, AUD-HA-03, AUD-HA-06, AUD-SEC-05, AUD-SEC-12]
  - deliverables: Wire `HotRecordStore` and `ColdRecordStore` exclusively via the 8 `PLT-011` ports (`RpcTransportPort`, `StorageTargetPort`, `ErasureCodecPort`, `PlacementResolverPort`, `CapabilityAuthPort`, `MetricsAndBudgetPort` + `ManifestReaderPort`) — breaking ALL 6 `distributed`/`one_host` cross-leaf edges to `codec`/`placement`/`manifest`/`client_core`/`namespace_core`/`file_core`; adopt Community plain 1D RAID-5 (`3+1` on 4 nodes, `2+1` on 3 nodes, `REP2` on 2 nodes) as omitted-policy default while preserving explicit RAID-6 reads/tests (`V22-GRILL-R2-63`); enforce Ed25519-signed `HFSR` v2 `DurableReceipt`s, verified `PlacementMap` signatures + `required_format_features`, multi-replica read failover, valid geometry transitions (4-node `3+1` -> 3-node `2+1`), and atomic repair-reserve charging; keep the read-only `one_host` v0.1 importer parsing raw `HFS1HOSTSNAP0001`/`HFSNS002` disk frames directly using ONLY `hfs_crypto` + `format` + `PLT-011` ports (fixing its heap over-read, A/B slot fallback, removing `HFS_ALLOW_FILE_DEVICE`/`HFS_DEFER_FILE_DURABILITY` `fdatasync` bypasses, atomic `setattr` rollback, `statfs` underflow, 64-bit lock wraparound); detect `HFS1HOSTSNAP0001` at offsets **`1 MiB` and `129 MiB`** failing closed with `legacy_v01_one_host_format_detected` and ship one-shot `migrate-v01-to-v2` importer; retire `one_host` write path.
  - verification: Standalone `one_host` library/importer harness (`tests/cpp/one_host/`, pre-`PLT-008/012`; live `hfs` CLI certified post-`PLT-012`): golden `v0.1.0` disk image with `HFS1HOSTSNAP0001` at 1 MiB and zeroed offset 0..4095 is rejected by standalone `one_host::open_model/init` shim and imported losslessly by standalone `migrate-v01-to-v2` library tests; 1 GiB file write succeeds without `EFBIG`; `strace` proves `fdatasync > 0` per durable boundary; ASan/UBSan passes crafted snapshot & lock-overflow inputs.

- [ ] [HA-004] Crash-Safe `SegmentCleaner` (Forget-Before-Retire + FD Eviction) & Reserve-Bound `Rebalance`
  - layer: L2
  - depends_on: [HA-002, plt#PLT-002, plt#PLT-011]
  - owned_paths: src/gc/cleaner/, include/harnessfs/gc/cleaner/, src/rebalance/, include/harnessfs/rebalance/, tests/cpp/gc/cleaner/, tests/cpp/rebalance/, verify/gates/HA-004.sh
  - oracle: verify/gates/HA-004.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/gc/cleaner+inc (1038 nloc) + src/rebalance+inc (1095 nloc) refactored for forget-before-retire, BLAKE3 record digest, BackgroundSchedulerBudget & QuotaReservePort (~2600 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, platform-di-ports]
  - resolves: [AUD-HA-04, AUD-HA-08]
  - deliverables: Reorder `SegmentCleaner` to call `DurableIndex::forget_segment()` + synchronous `SegmentReader` LRU FD eviction strictly BEFORE renaming/unlinking `segment-<src>.hfsseg` (eliminating `CutPoint::source_retired` restart brick AND phantom-`ENOSPC` deleted-inode FD leaks); switch `digest_records()` to BLAKE3 over payloads + offsets; pace cleaner and rebalance I/O through `MetricsAndBudgetPort` (`PLT-011`) and read manifests exclusively via `ManifestReaderPort` (breaking `rebalance -> manifest` cross-leaf link); bind `rebalance::Executor` capacity to `MetricsAndBudgetPort::QuotaReserve`, reject `parity_shards == 0` upfront, sweep orphan target shards on mid-copy crash, and delete completed `.state`/`.tmp-*` files.
  - verification: `SIGKILL` at `CutPoint::source_retired` boots cleanly via `RestartStore::open()` with `0` deleted open FDs in `/proc/<pid>/fd`; concurrent foreground writes + rebalance never breach repair reserve; mid-rebalance `SIGKILL` sweeps target orphans cleanly.

- [ ] [HA-009] Failure-Domain-Safe Repair Reconstruction, 0-Parity Priority Scheduler, Resumable Replacement, Persistent Scrub & Idle-Safe Throttle
  - layer: L2
  - depends_on: [HA-002, plt#PLT-002, plt#PLT-004, plt#PLT-011]
  - owned_paths: src/repair/, include/harnessfs/repair/, tests/cpp/repair/, verify/gates/HA-009.sh
  - oracle: verify/gates/HA-009.sh
  - tier: T1
  - budget: loc<4600
  - est_loc: 3400
  - estimate_basis: targeted surgical refactor of src/repair+inc (4937 nloc existing, never wholesale rewrite) for reconstruction/scheduler/replacement/scrub/throttle + HFS-C-0096 removal via PLT-011 ports (~3400 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, ffi-abi-v2, platform-di-ports]
  - resolves: [AUD-HA-05, AUD-HA-08, AUD-ARCH-06]
  - deliverables: Perform targeted surgical refactors decoupling all `repair/*` modules onto `PLT-011` `ErasureCodecPort`, `ManifestReaderPort`, and `MetricsAndBudgetPort` (breaking all 8 `repair -> manifest/codec` cross-leaf links and the `repair_throttle -> metrics` cycle); fix `repair::reconstruction` (`reconstruction.cc:706-714`) to verify `target_node` domain isolation against ALL surviving shards in `task.expected.shards`, delete completed 4 MiB `.state` files, and migrate journals to `hfs_wal`; fix `repair::throttle` so idle clusters (`sample_count < min`) run at full repair budget; add redundancy-risk priority (`0`-remaining-parity stripes first) in `repair::scheduler` and remove `scheduler_extensions/HFS-C-0096/`; make disk replacement resumable across live post-step topology epoch & byte changes; persist scrub cursor + epoch across restarts.
  - verification: `REP3`/`2+2` repair targeting a node holding any surviving non-source shard is rejected with `domain_conflict`; 0-sample idle cluster heals at 100% repair share; 0-parity task preempts 1-parity task; mid-replacement crash resumes after topology epoch bump; scrub restart continues from persisted cursor.

- [ ] [HA-005] Hardened Streaming Backup Engine (Ed25519 Signed Roots, OOM-Safe Inventory Decoder, Atomic Sink & Structural Payload Verification)
  - layer: L4
  - depends_on: [HA-002, HA-003, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/backup/, include/harnessfs/backup/, src/control/extensions/HFS-C-0035/, tests/cpp/backup/, verify/gates/HA-005.sh
  - oracle: verify/gates/HA-005.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: src/backup + include (2673 nloc) + repository.cc consolidation from HFS-C-0035 (442 nloc) decoupled via PLT-011 ports (~3100 changed LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-SEC-06, AUD-SEC-07, AUD-HA-09]
  - deliverables: Ship concrete OpenSSL Ed25519 `RootSigner` & `RootVerifier`; fix `decode_inventory()` 384 MB pre-allocation OOM bomb (`inventory.cc:166,357`) by validating `count <= reader.remaining() / kMinEncodedBytes` before `reserve()`; move `DirectoryObjectSink` out of `HFS-C-0035` into `src/backup/sink/`, stage `.tmp-*` in sibling `.staging/` outside `objects/` under `RepositoryLock` with parent-dir `fsync` + startup sweep; structurally decode and cross-check `metadata_checkpoint`, `raft_tail`, `namespace_metadata`, `version_catalog`, and `manifest_block` DAG completeness during export (`--history=all|pinned|head`) and `verify()`.
  - verification: 200B crafted inventory claiming 4M entries fails with peak alloc `< 64 KiB`; `SIGKILL` mid-`DirectoryObjectSink::put()` leaves `list()`/`verify()` clean; truncated Raft tail inside backup caught by `verify()`; tampered root signature rejected.

- [ ] [HA-006] Production Off-Cluster Disaster Recovery Restore Engine (Durable Disk Materialization, Offline Fencing & Telemetry-Only RPO)
  - layer: L4
  - depends_on: [HA-001, HA-003, HA-005, plt#PLT-005, plt#PLT-008, plt#PLT-011]
  - owned_paths: src/restore/backup_restore/, include/harnessfs/restore/backup_restore.hpp, tools/disaster_recovery/, tests/disaster_recovery/restore/, verify/gates/HA-006.sh
  - oracle: verify/gates/HA-006.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2200
  - estimate_basis: src/restore core (791 nloc) split cleanly into off-cluster backup_restore + real disk/Raft/manifest materialization & tools/disaster_recovery RPO/RTO runner (~2200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-HA-07, AUD-SEC-06]
  - deliverables: Rewrite `restore::Cluster::import_object()` to persist verified data extents, `HFMB` v2 manifests, and RocksDB Raft checkpoints durably to replacement storage nodes instead of discarding bytes; remove live in-memory `Cluster& source` parameter (`restore.cc:452-527`) and fence destroyed/partitioned old clusters via fresh `ClusterId`, rotated CA/Ed25519/handle-HMAC keys, and incremented cluster epoch; convert RPO > 24h (`rpo_exceeded`) into telemetry + explicit `--acknowledge-rpo-breach` operator flag rather than blocking recovery; replace `tools/disaster_recovery/runner.cc` timestamp arithmetic with real DR RPO/RTO measurement.
  - verification: Back up 3-node live `PLT-008` cluster with committed extents/manifests, advance clock > 24h, wipe all source node directories completely, restore onto 3 fresh nodes -> byte-exact SHA-256/BLAKE3 parity (full multi-version DR restore certified in `VER-007` at L5); revived copy of old cluster rejected by new UUID/CA/epoch.

- [ ] [HA-010] In-Place Quorum Salvage Engine (`force-new-cluster` & `recover-quorum` with `MOUNT_RO_RECOVERY` & Epoch Fencing)
  - layer: L4
  - depends_on: [HA-001, HA-002, HA-003, HA-006, plt#PLT-005, plt#PLT-008, plt#PLT-011]
  - owned_paths: src/restore/quorum_salvage/, include/harnessfs/restore/quorum_salvage.hpp, src/restore/restore.cc, src/restore/hfs-module.cmake, include/harnessfs/restore/restore.hpp, tests/disaster_recovery/quorum_salvage/, verify/gates/HA-010.sh
  - oracle: verify/gates/HA-010.sh
  - tier: T1
  - budget: loc<3600
  - est_loc: 2400
  - estimate_basis: Design Spec §10 force-new-cluster & recover-quorum engine + src/restore/hfs-module.cmake (attestation fence, UUID/epoch/CA rotation, MOUNT_RO_RECOVERY, manifest/shard reconciliation & explicit commit) (~2400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-HA-07, AUD-ARCH-04]
  - deliverables: Implement Design Spec §10 in-place quorum recovery (`force-new-cluster` and `recover-quorum`) and unify `src/restore/hfs-module.cmake`: require explicit signed operator attestation proving lost voters are powered off/fenced; rotate `ClusterId`/config epoch/CA/Ed25519 write credentials; restore newest verified Raft checkpoint into **read-only default mount (`MOUNT_RO_RECOVERY`)**; inventory all manifests vs surviving shards reporting exact healthy/degraded/unreadable paths; reject every lease, reservation, capability token, and GC delete intent from older epochs; enable read-write only after explicit operator `recovery-commit` plan approval.
  - verification: 3-node live `PLT-008` core cluster suffers permanent 2-voter destruction -> surviving node executes `recover-quorum` via standalone RPC/state-machine recovery mode (`MOUNT_RO_RECOVERY` state + inventory API; live FUSE mount certified post-`PLT-009` in `HA-008`), lists exact readable vs missing paths, rotates UUID/epoch/CA, and rejects reconnecting old-partition voters/clients with `ESTALE`/`untrusted_ca`.

- [ ] [HA-007] Zero-Write-Outage Sequential Rolling Upgrade & Signed Feature-Gate Coordinator
  - layer: L4
  - depends_on: [HA-001, HA-003, plt#PLT-003, plt#PLT-005, plt#PLT-008, plt#PLT-011]
  - owned_paths: src/upgrade/, include/harnessfs/upgrade/, tests/upgrade/, verify/gates/HA-007.sh
  - oracle: verify/gates/HA-007.sh
  - tier: T1
  - budget: loc<3200
  - est_loc: 2100
  - estimate_basis: src/upgrade (634 nloc) + concrete ClusterPort/RecordStore over PLT-011 ports + signed bundle check & sequential upgrade tests (~2100 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-HA-09, AUD-SEC-06]
  - deliverables: Implement real `upgrade::ClusterPort` and Raft-persisted `upgrade::RecordStore` replacing hardcoded boolean `signed_package` with actual Ed25519 package-manifest verification; archive `Phase::complete` records so sequential minor upgrades never wedge; check `commit_format_features()` against negotiated target-version capabilities; explicitly enforce write-continuity policy (spare-domain placement or explicit operator-acknowledged read-only drain window on zero-spare 2/3/4-node layouts).
  - verification: Standalone upgrade-coordinator contract harness (`tests/upgrade/`, pre-`PLT-009` over mocked `PLT-011` `ClusterPort`/`RecordStore`; live `v0.1 -> v2.0` + synthetic minor capability negotiation certified in `M-040`/`HA-008`; live `v2.0 -> v2.2` rolling upgrades certified strictly post-`PLT-016` per `V22-GRILL-R2-64`): sequential upgrade state-machine archives `Phase::complete` cleanly; unsigned/tampered package rejected; un-upgraded node refuses records tagged with an uncommitted `required_format_features` bit.

- [ ] [HA-008] Real Multi-Process HA Fault, Power-Cut (`dm-flakey`), Partition & Jepsen Linearizability Certification Suite
  - layer: L5
  - depends_on: [HA-001, HA-002, HA-003, HA-004, HA-009, HA-006, HA-010, HA-007, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: tests/fault/, tests/acceptance/, verify/gates/HA-008.sh
  - oracle: verify/gates/HA-008.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: replaces synthetic zero-header failover_history_matrix_test.cc, standalone Rust publication toy, no-Node raft fault test & M3 fdatasync-skipping script with real multi-process hfsd Jepsen/dm-flakey suites (~3900 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-01, AUD-VERIF-03]
  - deliverables: Replace synthetic zero-header `failover_history_matrix_test.cc`, standalone Rust `tests/fault/publication/` simulator, and no-`Node` `raft_fault_matrix_test.cc` with real 3-node & 4-node `hfsd` binaries over TCP/netns + real FUSE/RPC clients under random `SIGKILL`, asymmetric network partitions, clock skew, and `dm-flakey` sector-tear power cuts; verify every recorded history with `tests/linearizability/` and live trace replay against `model/*`; certify real 4-host HarnessFS RAID5/RAID6 with zero NFSv4.2/`losetup`/`mdadm` substitution and `fdatasync` strictly enabled (exits `77` on unqualified non-KVM hosts, never `0`).
  - verification: 100% pass across 5 distinct failure identities x 5 repetitions each; zero linearizability violations, zero lost acknowledged writes, zero split-brain publications, zero `mdadm`/`NFS` substitution.

- [ ] [HA-011] Wave-6 Immutable Staging Closures, Product Stripe (`HFPX` 368 B / `HFPC`) & Axis-Indexed Receipt (`HFWR` v2.2 260 B) Storage/Locator Engine
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-002, HA-003]
  - owned_paths: src/store/w6/, include/harnessfs/store/w6/, src/locator/w6/, tests/cpp/store/w6/, verify/gates/HA-011.sh
  - oracle: verify/gates/HA-011.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3350
  - estimate_basis: Wave-6 StorageTargetPort subinterface + public factory header for immutable staged closures, HFPX (368 B) + HFPC packed containers / paged HFWR v2.2 (260 B) receipt persistence & non-count-based product reads (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-PRODUCT, EXT-BLAKE3]
  - capability: [durable-wal-engine, format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Implement the Wave-6 `StorageTargetPort` subinterface (`PLT-013`, exposing narrow public factory header under `include/harnessfs/store/w6/` and self-registering `hfs-module.cmake`) supporting immutable staged data/tree/commit closures (while bounded `ApplyBundle` `<= 512 KiB` is embedded directly inside Raft log entries for zero-IO follower apply!) and Product-RAID `HFPX` (`368 B`, binding `authority_epoch`, `allocation_gen`, `container_kind`, `packed_index_root`, `membership_root`) + authenticated `HFPC` packed containers (`V22-GRILL-R2-12`) + **`HFWR` v2.2 (`260 B` strictly `major=2, minor=2`)** physical storage & root-only PG locator commitments (`<= 1 KiB` in Raft + paged durable receipts, `V22-GRILL-R2-35`) without altering v2.0 `HFSP`/`HFSR` headers; enforce complete `N_c`-receipt publication (no degraded publication, `V22-GRILL-R2-13`), non-count-based product read cancellation (`V22-GRILL-R2-06`), and mixed-geometry reads by locator `geometry_id`.
  - verification: Standalone contract suite (`T0`; live binary E2E in `PLT-016`/`HRAID-012`) verifies `HFWR` v2.2 receipt put/get/restart integrity across `1..6`D geometries (`flat_index` up to `65,535`), `HFPC` packed extent resolution, mixed-geometry reads during live restripe, and rejection of invalid Merkle proofs, stale `allocation_gen`, or coordinate mismatches.

- [ ] [HA-012] Wave-6 Repository-Aware & Cell-Scoped Backup/Restore (`COMPLETE`/`DEGRADED`/`UNAVAILABLE`/`UNVERIFIED`) Adapter
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-005, HA-006, HA-010, HA-011]
  - owned_paths: src/backup/w6/, src/restore/w6/, include/harnessfs/restore/w6/, tests/disaster_recovery/w6/, verify/gates/HA-012.sh
  - oracle: verify/gates/HA-012.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3050
  - estimate_basis: repository-aware & cell-scoped backup/restore + public factory header + exact COMPLETE/DEGRADED/UNAVAILABLE/UNVERIFIED inventory, cross-cell DR & immutable origin_cluster_uuid preservation (~3050 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Extend backup & disaster recovery (`include/harnessfs/restore/w6/` factory header) for repository DAGs (`HFDT`/`HFCM`/`HFEV`) and multi-cell Product-RAID layouts (`HFPR`/`HFPX`/`HFPT`), providing explicit cross-cell disaster recovery (never conflating intra-cell Product RAID with whole-cell loss protection!), preserving immutable `origin_cluster_uuid` separately from target cell/cluster UUID for byte-exact DR `VersionID`s, emitting exact path inventories (`COMPLETE | DEGRADED | UNAVAILABLE | UNVERIFIED`), and guaranteeing missing stripes return `EIO` with typed `DATA_UNAVAILABLE` diagnostic (NEVER `ENOENT` or fabricated zeros!).
  - verification: Standalone DR contract suite (`T0`; live E2E in `HRAID-012`) proves full cell-wipe restore onto a different Product-RAID geometry (`e.g. 8x8 -> 16x4`) preserves original `VersionID`s, `BlobCID`s, and `CommitID`s byte-for-byte.

- [ ] [HA-013] Wave-6 Small-Group Cell & Federation Raft `CertifiedAuthorityPort` Adapter & Certified Barriers
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-001]
  - owned_paths: src/raft/w6/, include/harnessfs/raft/w6/, tests/cpp/raft/w6/, verify/gates/HA-013.sh
  - oracle: verify/gates/HA-013.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2550
  - estimate_basis: versioned CertifiedAuthorityPort small 3/5-voter Raft adapter for Federation Directory, Sharded Namespace Authorities & Per-Cell Placement Authorities + CLOCK_BOOTTIME barriers (~2550 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT]
  - capability: [platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement the concrete CFT Raft adapter (`include/harnessfs/raft/w6/`) for `CertifiedAuthorityPort` (`PLT-013`), strictly keeping consensus in small 3-voter or 5-voter Raft groups (Federation Directory, Sharded Namespace Authorities, and Per-Cell Placement Authorities—never placing hundreds/thousands of storage targets in one Raft quorum!); bind every log entry, `HFPT` cutover CAS, and `ReadIndex`/suspend-aware `CLOCK_BOOTTIME` lease barrier to `(cluster_id, cell_uuid, authority_scope, authority_epoch)`, rejecting obsolete epochs, stale leases, and dual-owner namespace mutations deterministically.
  - verification: Standalone multi-group loopback contract suite (`T0`; live binary E2E in `HRAID-012`) verifies obsolete authority epoch, stale lease, cross-cell split-owner writes, and uncertain `HFPT` CAS resolution fail/resolve deterministically.

## Decisions

- DECIDE raft_liveness_and_lease=prevote_plus_checkquorum_plus_boottime_lease because minority-partition term inflation disrupts healthy leaders without `PreVote`, wall-clock and suspend-pausing monotonic leases break on NTP jumps or VM/host suspend, and unthrottled `InstallSnapshot` triggers election storms unless isolated to the bulk lane.
- DECIDE v01_disk_protection=probe_1mib_129mib_and_explicit_migrator because `v0.1.0` `one_host` leaves offset `0..4095` all zeros and writes `HFS1HOSTSNAP0001` at 1 MiB/129 MiB; failing closed prevents silent user data destruction.
- DECIDE cleaner_crash_order=forget_and_evict_fd_before_retire because renaming `segment-<src>.hfsseg` before `DurableIndex::forget_segment()` bricks `RestartStore::open()`, and leaving an unlinked segment open in `SegmentReader` LRU causes phantom `ENOSPC`.
