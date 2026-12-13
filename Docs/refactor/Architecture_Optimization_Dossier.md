# HarnessFS v2 Architecture & Open-Ended Optimization Dossier

This dossier records the open-ended optimization trade-offs (`b3ehive v3.3.0`: Mode 1 `open` + Mode 1.X `ngp-boost` + Mode 2 `well-v1` + Mode 3 `blind-review`) across all 8 optimization dimensions of HarnessFS.

---

## 1. Why Four Extra Dimensions Were Discovered Beyond the Initial Four

The user requested open-ended optimization across **Performance**, **Security**, **High Availability**, **File Version Control**, and **any other critical directions**. Forensic code inspection of `HarnessFS v0.1.0` (`121aced`) uncovered **four indispensable companion dimensions** without which improvements in the original four would remain dead library code:

1. **Core Architecture & Real Distributed Wiring (`ARCH`)**: 59/85 C++ modules are unlinked; `hfsd` runs an echo loop and 128 MiB local RAM snapshot (`one_host`), while 35+ cross-leaf C++ links (and a `ha <-> perf` cycle) tangle the module graph.
2. **Verification Honesty, Multi-Process Fault Oracles & Executable Benchmarks (`VERIF`)**: Synthetic zero-header failover tests, a self-contained Rust publication simulator, NFSv4.2+`mdadm` diagnostic substitution, and a zero-execution benchmark suite created a false green baseline (`94/103 [x]` on paper while `hfsd` had no networking).
3. **Build Dependency Lock, Packaging & Repo Hygiene (`BUILD`)**: `dependencies.v1.json` had `"cpp": []` while code `dlopen`ed `libfuse3`/`libisal` and hand-typed OpenSSL 3 ABI constants; `.deb` omitted `fuse3`/`libisal2` and shipped a `NOASSERTION` stub SBOM; 37.8 kLOC of `/home/sansha/` scripts and leaked LAN dumps polluted the repo.
4. **Agent-Harness Native Ergonomics & Edition Governance (`AGENT`)**: HarnessFS targets CPU-heavy AI-agent/evaluation harness clusters (`Docs/HarnessFS_Design_Specification.md:1-15`), yet lacked O(1) lazy 100k-file COW workspace forks, instant rollback with preserved failed lineage, structured JSON Merkle diffing, and a verified Community `v2.0 -> HFS-E-0001` Enterprise promotion capsule.

---

## 2. NGP-Boost Exploration Portfolio (`3 Good / 1 Bad / 1 Weird`, Zoo `Z = 5`)

### Round 1 -> Round 2 Evolution (Including Genuine `subprime_overtake`!)

| Round / Slot | Role | Mechanism / Architectural Lineage | Treatment & Measured Outcome |
|---|---|---|---|
| `r1_slot_1` | `good` (3x accel) | Three-Tier Occam Platform Stack (`top`/`plt`/`ha`/`perf`/`sec`/`ver`, shared `hfs_crypto` + `hfs_wal` + `format v2`) | Passed Round 1 mechanical oracle (82.0), but Round-2 hostile grill exposed hidden 35+ cross-leaf links & `hfsd` L2 leaf composition impossibility -> accelerated in Round 2 with `PLT-011` DI ports + `PLT-008/009` `harvest: true` binary roots! |
| `r1_slot_2` | `good` (3x accel) | Vertical-Slice Wave Ordering (`W0 -> W5`) | Passed Round 1 (79.5); sharpened in Round 2 with explicit `T0`/`T1`/`T2` hardware tiering, exit-`77` anti-skip rule, `v0.1` 1 MiB signature protection, and `force-new-cluster`/`recover-quorum` (`HA-010`). |
| `r1_slot_3` | `good` (3x accel) | Dual-Key Versioning (`data_generation` + BLAKE3 `VersionId`) + `HFMB` v2 + `HFSGCP` v2 | Passed Round 1 (80.5), but Round-2 hostile grill caught `HFMB` v2 cross-inode `child.generation <= block.generation` rejection bug (`GRILL-R2-09`) & eager 100k-file Raft 1 MiB overflow (`GRILL-R2-08`). |
| `r1_slot_4` | `bad` (inhibit `<=0.35`) | Incremental Patch-On-Top of `one_host` + `HFS-C-00XX` DEFER Shims + Relaxed `>5000` LOC Monoliths | **INHIBITED (Negative Repulsion Anchor)**: Catastrophe (`21.0`). Logged in `ngp_inhibited.tsv` so later rounds never drift back toward wrapper shims. |
| `r1_slot_5` → **`r2_slot_5` PROMOTED!** | `weird` (grace = 2) → **`promoted_from_weird_3x` (`subprime_overtake = true`!)** | **Agent-Native Lazy-Overlay Branching + Pinned RocksDB MVCC + Two-Tier Cold `VersionHistoryBlock` Spill + Live Rust Model Trace Oracle** | Initially subprime (`76.0`) in Round 1 due to extra RocksDB + overlay complexity. In Round 2 hostile self-grill, greedy eager-clone/in-memory metadata designs FAILED on 100k-file repos (`>1 MiB` Raft cap, `GRILL-R2-08`), 50M auto-versions (leader OOM, `GRILL-R2-16`), and cross-inode COW forks (`GRILL-R2-09`). The `weird` lineage solved ALL THREE simultaneously while unifying `HA-001`/`VER-001` checkpoints (`GRILL-R2-15`), achieving **91.5** (`subprime_overtake = true`) and promoting to `good` (3x accel) for Round 3! |
| `r2_slot_4` | `bad` (inhibit `<=0.35`) | Single Root Systemd Unit + Eager 100k-File Raft Clone + Immediate L0 `DEFER` Ban | **INHIBITED (Negative Repulsion Anchor #2)**: Breaks setuid `fusermount3`/udev `/dev/nvme*` least-privilege (`GRILL-R2-05`), blows 1 MiB Raft body (`GRILL-R2-08`), and breaks L0 CMake build (`GRILL-R2-03`). |

---

## 3. Deep Design Trade-Offs Hardened in Round 2 (`GRILL-R2-01..19`)

### 3.1 Clean Dependency-Inversion & `harvest: true` Binary Composition (`PLT-011`, `PLT-008`, `PLT-009`, `PLT-007`, `PLT-012`)
- **Problem Uncovered in Round 2**: Placing `src/daemon/` (`hfsd`) inside leaf `ha#HA-003` at `L2` violated `leaf ↛ leaf` and `L2 < L3/L4` ordering; meanwhile 35+ existing `MODULE_DEPENDENCIES` linked across leaves (`ha <-> perf` cycle, `PLT-004 -> placement`).
- **Hardened Solution**: Promote pure-virtual C++20 ports (`include/harnessfs/platform/ports/`) + `BoundedQueueBudget` + `BufferPool` + `BackgroundSchedulerBudget` into `plt#PLT-011` (`L1`). Compose executables strictly via `harvest: true` platform roots: `PLT-008` (L2 minimal live mTLS+Raft+store `hfsd`), `PLT-009` (L4 full FUSE3+fast-path+versioning `hfsd`), `PLT-007` (L4 control-plane), and `PLT-012` (L4 operator CLI). Enforce zero cross-leaf/reverse edges across all 32 `src/*` modules mechanically in `M-010`/`M-020`.

### 3.2 Performance: 3-Tier Linux Matrix (`6.8` / `6.9+` / `6.14+`), Backpressure & Background Isolation
- **Ubuntu 24.04 Compatibility (`GRILL-R2-11`)**: Ubuntu 24.04 ships Linux 6.8 + `libfuse3 3.14`. Tier-A (`MT /dev/fuse`, `max_pages=256`, `max_write=1 MiB`, `splice`, `write_buf`, `readdirplus`, positive capability-bounded TTLs) works out-of-the-box; Tier-B (`Linux >= 6.9`, `FUSE_DEV_IOC_BACKING_OPEN`, `CAP_SYS_ADMIN`) and Tier-C (`Linux >= 6.14`, pinned `libfuse 3.18.2+`, `FUSE_CAP_IO_URING`) activate via clean runtime probes with explicit status telemetry on fallback.
- **Bounded Memory & Background Pacing (`GRILL-R2-12`, `GRILL-R2-13`)**: Pre-allocated slab `BufferPool` + global `MemoryBudget` (`--memory-limit-bytes`, returning `overloaded` before allocation) prevents OOM under saturation; `BackgroundSchedulerBudget` enforces Design Spec §7 strict priority (`metadata > foreground > urgent_repair > scrub > coldifier > rebalance > cleaner/gc`) with NUMA/NIC-IRQ core pinning (`--reactor-cores`) so background compaction/coldification keeps foreground p99 degradation `<= 15%`.

### 3.3 Security: Least-Privilege Unit Split, Supplementary Groups & Emergency Compromise Runbook
- **Privilege Split (`GRILL-R2-05`)**: `harnessfs.service` runs non-root `User=harnessfs` + `NoNewPrivileges=yes` + `LimitNOFILE=65536` + UUID-scoped udev ACLs (`99-harnessfs-disks.rules`, never blanket `disk` group); `harnessfs-mount@.service` handles FUSE mounting with minimal `CAP_SYS_ADMIN` dropped post-mount (or retained only for explicit `--enable-passthrough`), explicit `--allow-other`/`--allowed-uid-range`/`--root-squash`, and mandatory `fuse_req_getgroups()` so secondary-group POSIX/SGID checks are airtight.
- **Real Crypto & Emergency Rotation (`GRILL-R2-14`)**: OpenSSL 3 mTLS 1.3 pins `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`, disables replayable 0-RTT (`max_early_data=0`) and stateless tickets (`SSL_OP_NO_TICKET`); emergency `hfs security rotate-ca --emergency` overrides in-progress overlap and kills compromised active TLS sockets; `revoke-issuer` fences Ed25519 tokens cluster-wide; `FileHandle` & `DirectoryCookie` HMAC carry `key_epoch` for online rotation (`rotate-handle-key`); `spent_token_id` replay ledger is time-bucketed (`expires_at + 5s skew`) and fails closed at memory cap.

### 3.4 High Availability: Raft `PreVote` + `CLOCK_MONOTONIC` Leases, `v0.1` Disk Safety & In-Place Quorum Salvage
- **Raft Liveness (`GRILL-R2-15`)**: `PreVote` + `CheckQuorum` stops minority-partition term-inflation disruption; `CLOCK_MONOTONIC` leases (`heartbeat=100ms`, `election=500..1000ms`, `lease<=350ms`) fall back to quorum `ReadIndex` on local pauses `>100ms`; `InstallSnapshot` streams over rate-limited bulk lane isolated from heartbeats; RocksDB is pinned in `PLT-000` so `HA-001` and `VER-001` share one checkpoint format.
- **`v0.1` Silent-Wipe Guard & In-Place Quorum Salvage (`GRILL-R2-06`, `GRILL-R2-07`, `GRILL-R2-19`)**: Probing offsets `0`, `1 MiB`, and `129 MiB` detects `HFS1HOSTSNAP0001` and rejects auto-format (`migrate-v01-to-v2` imports safely); `HA-010` implements Design Spec §10 `force-new-cluster` & `recover-quorum` (`MOUNT_RO_RECOVERY` + UUID/epoch/CA rotation + shard reconciliation); `SegmentReader` LRU synchronously evicts/closes FDs on `forget_segment()` (`0` phantom-`ENOSPC` deleted-inode pins).

### 3.5 First-Class File Version Control: Cross-Inode `HFMB` v2, O(1) Lazy `100k`-File Overlays & Two-Tier History
- **Cross-Inode `HFMB` v2 (`GRILL-R2-09`)**: Validating `child.object_id != self_object_id`, strict height (`child.height < block.height <= 16`), and cluster-wide `child.created_raft_sequence <= block.created_raft_sequence` eliminates cross-inode `data_generation`/`block_index` rejection when a forked inode (`gen=2`) references a mature parent's (`gen=100`) Merkle subtrees.
- **O(1) Lazy `OverlayDirInode` (`GRILL-R2-08`)**: Commits `<= 512 B` Raft entry pinning `base_mvcc_seq` (`depth <= 16` auto-collapse), enabling `< 5 ms` COW forks of 100,000-file repos for 32+ parallel AI-agent rollouts without hitting `kMaximumRaftCommandBody = 1 MiB`.
- **Canonical `'HFVR'` v2 + Two-Tier History Spill (`GRILL-R2-16`)**: Excludes mutable `label_count`/`pin_count` from `version_id = BLAKE3(...)`; retains hot `K=16` versions + refs/pins in RocksDB CFs and spills cold history to immutable REP2/REP3 `'HFVH'` `VersionHistoryBlock`s anchored by 32B `history_chain_root`.
- **Linearizable Rollback, Branch CAS & `OpenVersionPin` (`GRILL-R2-10`)**: `restore_version`/`checkout` enforces break-before-make `FILEWRITE` recall + `expected_head_version_id` CAS; `branch_move` mandates `expected_old_version_id` CAS; `archive_on_unlink` triggers strictly on `nlink: 1 -> 0`; Raft `OpenVersionPin` protects open historical-version fds across crashes and `HFSGCP` v2 GC cycles.

---

## 4. Optimization Round Log

- **Round 0 (Baseline Freeze)**: Verified 54 forensic findings (208 `path:line` anchors against `121aced`); baseline Rust 72/72 & Python `test_hfs_plan` 23/23 green; `well-v1` score = `0.0000` (`veto_rejected`).
- **Round 1 (Initial Three-Tier Stack Synthesis)**: 6 blueprints, 44 items, 193 edges, 54/54 findings mapped, 32/32 modules classified, all 11 mechanical checks green; honest `well-v1` score = `55.5590` (`2 good / 6 mid`, `0` vetoes failed).
- **Round 2 (Hostile Self-Grill #1 + NGP `subprime_overtake`)**: Independent read-only hostile reviewer uncovered **19 concrete findings (`GRILL-R2-01..19`: 10 blockers, 8 majors, 1 minor)** including impossible `hfsd` leaf composition, 35+ hidden cross-leaf C++ links, `ha <-> perf` cycle, `PLT-000` 37.8 kLOC teardown bomb, cross-inode `HFMB` v2 fork rejection, `v0.1` 1 MiB silent-wipe trap, missing `recover-quorum`, eager 100k-file Raft 1 MiB overflow, and `fuse_req_getgroups()` gap. All 19 findings resolved via clean minor-append & splits (`6 blueprints, 54 items`), promoting the `weird` lazy-overlay + RocksDB + two-tier history lineage (`subprime_overtake = true`).
