# HarnessFS v2 High Availability, Consensus & Distributed Storage Blueprint

```yaml
blueprint_id: ha
role: leaf
same_name_gantt: 02_HA_Distributed_Storage_Gantt.md
stable_id_pattern: "^HA-\\d{3}$"
```

> Leaf blueprint owning networked Raft consensus, disk-backed segmented storage & PG locators, real `hfsd` server wiring, crash-safe cleaner/repair/rebalance, hardened backup/restore, zero-outage rolling upgrade, and real multi-process HA fault certification.
> Strictly disjoint from sibling leaves (`perf`, `sec`, `ver`); depends only on `plt#*`.

## Goal

Replace the unwired in-memory Raft/storage/distributed/DR simulations and 128 MiB `one_host` prototype with a real networked multi-voter Raft cluster, crash-safe disk storage engine, failure-domain-safe repair/cleaner pipeline, byte-persisting offline DR restore, and sequential rolling upgrade certified by real multi-process `SIGKILL`/`dm-flakey`/partition Jepsen tests.

## Checklist

- [ ] [HA-001] Networked Multi-Voter Raft Consensus, Durable Joint Consensus (`C_old,new`), Compaction & `InstallSnapshot`
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/raft/, include/harnessfs/raft/, tests/cpp/raft/, verify/gates/HA-001.sh
  - oracle: verify/gates/HA-001.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: src/raft + include/harnessfs/raft (2102 nloc) + TCP/mTLS RPC wiring, multi-voter C_old,new durable log entries, snapshot compaction, InstallSnapshot chunk streaming & ReadIndex/lease (~3900 non-blank LOC)
  - canon: [EXT-RAFT, HFS-SPEC, EXT-POSIX]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-HA-01, AUD-HA-02]
  - deliverables: Migrate `DurableLog` onto `hfs_wal` (`PLT-002`) fixing torn EOF headers, failed-write truncation, monotonic term check, and parent-dir `fsync`; generalize `JournalIdentity` from 2 peers to arbitrary 2/2 CP, 3-voter/witness (2/3), and 5-voter (3/5) sets; persist `C_old,new` and `C_new` joint-consensus configs in the Raft log; implement bounded-memory log prefix compaction + `DurableCheckpoint` integration + chunked `InstallSnapshot` RPC; enforce heartbeat quorum lease / ReadIndex leader step-down on partition; remove `src/raft/membership/extensions/HFS-C-0036/`.
  - verification: 3-process TCP cluster test: write on leader, `SIGKILL` leader -> election `<2s` with zero committed loss; partition leader -> ReadIndex rejects stale reads; commit 50k entries -> compact -> wipe follower -> `InstallSnapshot` catches up under mid-stream `SIGKILL`; crash at every `C_old,new` cutpoint.

- [ ] [HA-002] High-Throughput Disk Segment Store, Cached `SegmentReader`, Single-Sync `SegmentWriter` & Concurrent `PgLocatorJournal`
  - layer: L2
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003]
  - owned_paths: src/store/, include/harnessfs/store/, src/locator/, include/harnessfs/locator/, tests/cpp/store/, tests/cpp/locator/, verify/gates/HA-002.sh
  - oracle: verify/gates/HA-002.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3800
  - estimate_basis: src/store + include (2235 nloc) + src/locator + include (1223 nloc) + reader FD cache, reverse segment index, shared_mutex group-commit & locator erase (~3800 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-PERF-06, AUD-PERF-10, AUD-HA-02, AUD-VER-04]
  - deliverables: Add bounded LRU open-FD `SegmentReader` cache in `RestartStore` eliminating per-read `open()` and `2*records` scans (`<= 2 pread`s/read); remove `SegmentWriter::seal()` full payload disk read-back and use `pwritev` + single `fdatasync` + dir `fsync`; migrate `DurableIndex` & `PgLocatorJournal` onto `hfs_wal` (`PLT-002`) with `std::shared_mutex`, reverse `segment -> keys` map (`O(seg_recs)` `apply_forget` preserving older live bindings), startup `.tmp-*` orphan sweep, bounded checkpoint-delta recovery (no full historical segment re-scan limit brick); fix `collect_retired()` to `O(R)` via `std::erase_if`, persist retired-shard queue, and add proof-gated `PgLocatorJournal::erase(ObjectKey, ProofDigest)` for GC reclamation.
  - verification: `strace -c` on 1,000 `RestartStore::read()` calls over 10k-record segment (`<= 2 pread`/read, `0 open` post-warmup); `seal()` reads `0` bytes back; overwrite record in seg 2 + `forget_segment(2)` + restart succeeds; 8-reader/2-writer concurrent `pin()` p99 `< 50 us`.

- [ ] [HA-003] Real `hfsd` Server Wiring, Retirement of `echo_dispatcher` & 128 MiB `one_host` Store, Authenticated Distributed HOT/COLD Stores
  - layer: L2
  - depends_on: [HA-001, HA-002, plt#PLT-003, plt#PLT-004, plt#PLT-006]
  - owned_paths: src/daemon/, src/distributed/, include/harnessfs/distributed/, src/one_host/, include/harnessfs/one_host/, tests/cpp/distributed/, tests/cpp/one_host/, verify/gates/HA-003.sh
  - oracle: verify/gates/HA-003.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 4100
  - estimate_basis: src/daemon (391 nloc) + src/distributed (1633 nloc) + src/one_host retirement/migration shim (1571 nloc) + live RPC/store/Raft wiring & sd_notify (~4100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-TLS13, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, cluster-core-types]
  - resolves: [AUD-ARCH-01, AUD-ARCH-02, AUD-PERF-01, AUD-HA-03, AUD-HA-06, AUD-SEC-05, AUD-SEC-12]
  - deliverables: Replace `echo_dispatcher()` in `src/daemon/core/main.cc` with real networked `hfsd` server wiring mTLS RPC, Raft metadata/voter service, disk-backed HOT/COLD shard storage server, and `sd_notify(READY=1)`; wire `hfsd --mount` to distributed cluster client (and single-node dev mode onto real segmented `store`+`raft`, retiring the 128 MiB RAM `one_host` prototype after fixing its heap over-read, A/B slot fallback, `HFS_ALLOW_FILE_DEVICE` `fdatasync` bypass, partial `setattr` rollback, `statfs` underflow, and 64-bit lock wraparound); wire `HotRecordStore` and `ColdRecordStore` to real disk segments, Ed25519-signed `DurableReceipt`s, verified `PlacementMap` signatures + `required_format_features`, multi-replica read failover, valid geometry transitions (e.g., 4-node 3+1 -> 3-node 2+1), and atomic repair-reserve charging.
  - verification: 4-node `hfsd` cluster serves shared cross-host namespace (write on node 1, read on nodes 2..4); 1 GiB file write succeeds without `EFBIG`; `strace` proves `fdatasync` > 0 per durable boundary with zero env bypasses; ASan/UBSan test passes crafted snapshot/lock-overflow inputs.

- [ ] [HA-004] Crash-Safe `SegmentCleaner`, Failure-Domain-Safe Repair Reconstruction, Priority Scheduler, Resumable Replacement, Persistent Scrub & Reserve-Bound Rebalance
  - layer: L2
  - depends_on: [HA-002, plt#PLT-002, plt#PLT-004]
  - owned_paths: src/gc/cleaner/, include/harnessfs/gc/cleaner/, src/repair/, include/harnessfs/repair/, src/rebalance/, include/harnessfs/rebalance/, tests/cpp/repair/, tests/cpp/rebalance/, verify/gates/HA-004.sh
  - oracle: verify/gates/HA-004.sh
  - tier: T1
  - budget: loc<4900
  - est_loc: 4300
  - estimate_basis: src/gc/cleaner (1038 nloc) + src/repair non-extension core (3705 nloc refactored incrementally) + src/rebalance (1095 nloc) — focused crash/domain/priority fixes (~4300 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, ffi-abi-v2]
  - resolves: [AUD-HA-04, AUD-HA-05, AUD-HA-08, AUD-ARCH-06]
  - deliverables: Reorder `SegmentCleaner` to invoke `DurableIndex::forget_segment()` strictly BEFORE retiring/unlinking source segment (or replay cleaner intents in `RestartStore::open()`) and switch `digest_records()` to BLAKE3 over payloads+offsets; fix `repair::reconstruction` (`reconstruction.cc:706-714`) to verify `target_node` domain isolation against ALL surviving shards in `task.expected.shards`, delete completed 4 MiB `.state` files, and migrate journals to `hfs_wal`; fix `repair::throttle` so idle clusters (`sample_count < min`) run at full repair budget; add redundancy-risk priority (0-parity stripes first) in `repair::scheduler` and remove `scheduler_extensions/HFS-C-0096/`; make disk replacement resumable across live post-step topology epoch updates; persist scrub cursor across restarts; bind `rebalance::Executor` to `quota::reserve::Ledger`, reject `parity_shards==0` upfront, and sweep failed-copy target orphans.
  - verification: `SIGKILL` at `CutPoint::source_retired` boots cleanly via `RestartStore::open()`; `REP3`/`2+2` repair targeting node holding surviving non-source shard rejected with `domain_conflict`; 0-sample idle cluster runs repair at full budget; 0-parity task preempts 1-parity task; mid-replacement crash resumes after epoch bump.

- [ ] [HA-005] Hardened Streaming Backup Engine (Ed25519 Signed Roots, OOM-Safe Inventory Decoder, Atomic Sink & Structural Payload Verification)
  - layer: L4
  - depends_on: [HA-002, HA-003, plt#PLT-001, plt#PLT-003]
  - owned_paths: src/backup/, include/harnessfs/backup/, src/control/extensions/HFS-C-0035/, tests/cpp/backup/, verify/gates/HA-005.sh
  - oracle: verify/gates/HA-005.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: src/backup + include (2673 nloc) + repository.cc consolidation from HFS-C-0035 (442 nloc) (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3, EXT-POSIX]
  - capability: [crypto-primitives, format-schema-v2]
  - resolves: [AUD-SEC-06, AUD-SEC-07, AUD-HA-09]
  - deliverables: Ship concrete OpenSSL Ed25519 `RootSigner` & `RootVerifier`; fix `decode_inventory()` pre-allocation OOM bomb (`inventory.cc:166,357`) by validating `count <= reader.remaining() / kMinEncodedBytes` before `reserve()`; move `DirectoryObjectSink` out of `HFS-C-0035` into `src/backup/sink/`, stage `.tmp-*` in a sibling `.staging/` directory outside `objects/` under `RepositoryLock` with parent-dir `fsync` + startup sweep; structurally decode and cross-check `metadata_checkpoint`, `raft_tail`, `namespace_metadata`, `version_catalog`, and `manifest_block` DAG completeness during export and `verify()`; support S3/SSH/directory sinks.
  - verification: 200B crafted inventory claiming 4M entries fails with peak alloc `< 64 KiB`; `SIGKILL` mid-`DirectoryObjectSink::put()` leaves `list()`/`verify()` passing cleanly; truncated Raft tail inside backup is caught by `verify()`; tampered root signature rejected.

- [ ] [HA-006] Production Disaster Recovery Restore Engine (Durable Disk Materialization, Offline Source-Destroyed Fencing & Telemetry-Only RPO)
  - layer: L4
  - depends_on: [HA-001, HA-003, HA-005]
  - owned_paths: src/restore/, include/harnessfs/restore/, tools/disaster_recovery/, tests/disaster_recovery/, verify/gates/HA-006.sh
  - oracle: verify/gates/HA-006.sh
  - tier: T1
  - budget: loc<3500
  - est_loc: 2300
  - estimate_basis: src/restore + include (791 nloc) + tools/disaster_recovery + real disk/Raft/manifest materialization & DR tests (~2300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ED25519, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-HA-07, AUD-SEC-06]
  - deliverables: Rewrite `restore::Cluster::import_object()` to persist verified data extents, Merkle manifests, `VersionCatalog`, and Raft checkpoints durably to replacement storage nodes instead of discarding bytes; remove the live in-memory `Cluster& source` requirement (`restore.cc:452-527`) and fence destroyed/partitioned old clusters cryptographically via fresh `ClusterId`, rotated CA/Ed25519 fencing keys, and incremented cluster epoch; convert RPO > 24h (`rpo_exceeded`) into telemetry + explicit `--acknowledge-rpo-breach` operator flag rather than permanently refusing disaster recovery; replace `tools/disaster_recovery/runner.cc` timestamp subtraction with real end-to-end DR RPO/RTO measurement.
  - verification: Back up 3-node cluster with versioned files, advance clock > 24h, wipe all source node directories completely, restore onto 3 fresh nodes -> byte-exact SHA-256/BLAKE3 parity on all files & versions; revive copy of old cluster -> rejected by new cluster UUID/CA/epoch.

- [ ] [HA-007] Zero-Write-Outage Sequential Rolling Upgrade & Signed Feature-Gate Coordinator
  - layer: L4
  - depends_on: [HA-001, HA-003, plt#PLT-003]
  - owned_paths: src/upgrade/, include/harnessfs/upgrade/, tests/upgrade/, verify/gates/HA-007.sh
  - oracle: verify/gates/HA-007.sh
  - tier: T1
  - budget: loc<3200
  - est_loc: 2100
  - estimate_basis: src/upgrade (634 nloc) + concrete ClusterPort/RecordStore over mTLS RPC + signed bundle check & sequential upgrade tests (~2100 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2]
  - resolves: [AUD-HA-09, AUD-SEC-06]
  - deliverables: Implement real `upgrade::ClusterPort` and Raft-persisted `upgrade::RecordStore` replacing hardcoded boolean `signed_package` with actual Ed25519 package-manifest verification; archive `Phase::complete` records so sequential minor upgrades (`1.0 -> 1.1 -> 2.0 -> 2.1`) never wedge; check `commit_format_features()` against negotiated target-version capabilities; explicitly enforce write-continuity policy (either spare-domain degraded-write placement or explicit operator-acknowledged read-only drain window on zero-spare 2/3/4-node layouts).
  - verification: 3-node live cluster performs sequential rolling upgrades `v2.0 -> v2.1 -> v2.2` with continuous read/write load; unsigned/tampered package rejected regardless of flags; un-upgraded node refuses records tagged with an uncommitted `required_format_features` bit.

- [ ] [HA-008] Real Multi-Process HA Fault, Power-Cut (`dm-flakey`), Partition & Jepsen Linearizability Certification Suite
  - layer: L5
  - depends_on: [HA-001, HA-002, HA-003, HA-004, HA-006, HA-007, plt#PLT-005]
  - owned_paths: tests/fault/, tests/acceptance/, verify/gates/HA-008.sh
  - oracle: verify/gates/HA-008.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: replaces synthetic zero-header failover_history_matrix_test.cc, standalone Rust publication toy, no-Node raft fault test & M3 fdatasync-skipping script with real multi-process hfsd Jepsen/dm-flakey suites (~3900 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-01, AUD-VERIF-03]
  - deliverables: Delete/replace synthetic zero-header `failover_history_matrix_test.cc`, standalone Rust `tests/fault/publication/` simulator, and no-`Node` `raft_fault_matrix_test.cc`; run real 3-node & 4-node `hfsd` binaries over TCP/netns with real FUSE/RPC clients under random `SIGKILL`, asymmetric network partitions, clock skew, and `dm-flakey` sector-tear power cuts; verify every recorded history with `tests/linearizability/` and live trace replay against `model/*`; certify real 4-host HarnessFS RAID5/RAID6 without NFSv4.2/`losetup`/`mdadm` and with `fdatasync` strictly enabled.
  - verification: 100% pass across 5 distinct failure identities x 5 repetitions each; zero linearizability violations, zero lost acknowledged writes, zero split-brain publications, zero `mdadm`/`NFS` substitution.

## Decisions

- DECIDE cleaner_crash_order=forget_before_retire because renaming `segment-<src>.hfsseg` before `DurableIndex::forget_segment()` bricks `RestartStore::open()` with `missing_segment` on crash; reversing the order ensures any crash before unlink leaves only a safe orphan file swept on restart.
- DECIDE restore_rpo_policy=telemetry_plus_explicit_ack because refusing DR restore when the newest backup exceeds 24h RPO converts an operational SLA breach into irreversible 100% data loss.
