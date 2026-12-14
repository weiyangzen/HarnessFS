# 01_Platform_Foundation — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/01_Platform_Foundation_Blueprint.md` (`blueprint_id: plt`, `sha256: fc7d2cae9f943880`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **19** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **19** | Total Est LOC: **49,490**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `PLT-000` | Root `CMakeLists.txt`, Locked C++/Rust Dependencies (`OpenSSL3`/`RocksDB`/`libfuse3`/`libisal2`/`libblake3`/`liburing`), `DEFER` Ratchet & Dotfile Removal | `1,800 / loc<3200` | `—` | `verify/gates/PLT-000.sh` |
| `L0` | `[ ]` | `PLT-010` | Legacy `v0.1` Execution-Harness Entry-Point Deactivation & Inert-Archive Quarantine (`< 600` Changed Lines, Zero 41k-Line Deletion Waiver) | `540 / loc<1200` | `[PLT-000]` | `verify/gates/PLT-010.sh` |
| `L1` | `[ ]` | `PLT-001` | Unified Hardware-Accelerated Cryptography & Checksum Platform (`hfs_crypto` + Rust `hfs-hash`) | `2,900 / loc<4200` | `[PLT-000]` | `verify/gates/PLT-001.sh` |
| `L1` | `[ ]` | `PLT-002` | Unified Crash-Safe WAL, Atomic Checkpoint & Dual-Slot Superblock Engine (`hfs_wal`) | `3,200 / loc<4500` | `[PLT-000, PLT-001]` | `verify/gates/PLT-002.sh` |
| `L1` | `[ ]` | `PLT-003` | Frozen Format, Wire & Schema Contract v2 (Feature-Gated, Cross-Inode `HFMB` v2, Canonical `'HFVR'` v2, Authenticated Receipts) | `3,100 / loc<4400` | `[PLT-001]` | `verify/gates/PLT-003.sh` |
| `L1` | `[ ]` | `PLT-004` | Unified C11 Extension ABI v2 & Signed Dynamic Loader (`edition` + `control`/`io`/`repair` Hooks) | `3,400 / loc<4500` | `[PLT-001, PLT-003, PLT-011]` | `verify/gates/PLT-004.sh` |
| `L1` | `[ ]` | `PLT-005` | Real Multi-Process Cluster, `dm-flakey`/Power-Cut Tear, NetNS Partition & Live Model Trace Harness | `3,500 / loc<4800` | `[PLT-000, PLT-001, PLT-002, PLT-003]` | `verify/gates/PLT-005.sh` |
| `L1` | `[ ]` | `PLT-006` | Unified Cluster Core Types, 72-Byte Epoch-Rotatable `FileHandle` HMAC, `PosixAuthEnforcer` & `VersionShadowHook` | `2,300 / loc<3500` | `[PLT-001, PLT-002, PLT-003]` | `verify/gates/PLT-006.sh` |
| `L1` | `[ ]` | `PLT-011` | Eight Cohesive Dependency-Inversion Platform Ports, `BoundedQueueBudget`, Pre-Allocated `BufferPool` & `BackgroundSchedulerBudget` | `2,700 / loc<4200` | `[PLT-001, PLT-002, PLT-003, PLT-006]` | `verify/gates/PLT-011.sh` |
| `L2` | `[ ]` | `PLT-008` | Harvested Minimal Live `hfsd` Server Binary Composition (Wave 2: mTLS + Raft + Disk Store + Codec/Placement/Metrics + Repair) | `2,350 / loc<3600` | `[PLT-006, PLT-011, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, ha#HA-009, perf#PERF-004, perf#PERF-005, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-006, sec#SEC-008]` | `verify/gates/PLT-008.sh` |
| `L4` | `[ ]` | `PLT-009` | Harvested Complete `hfsd` Daemon & Distributed FUSE3 + Versioning Mount Composition (Wave 4) | `2,500 / loc<3800` | `[PLT-008, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-001, perf#PERF-002, perf#PERF-003, sec#SEC-005, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005, ver#VER-006, ver#VER-008]` | `verify/gates/PLT-009.sh` |
| `L4` | `[ ]` | `PLT-007` | Harvested Control-Plane Consolidation & Safe Subprocess/Device Orchestration | `2,600 / loc<3800` | `[PLT-006, PLT-009, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-009, ha#HA-010, perf#PERF-005, sec#SEC-006, sec#SEC-008, ver#VER-006]` | `verify/gates/PLT-007.sh` |
| `L4` | `[ ]` | `PLT-012` | Harvested Unified Operator CLI (`hfs`), Machine-Readable `hfs --json` Agent Interface & README/Quickstart Truthfulness | `2,700 / loc<3800` | `[PLT-007, sec#SEC-008, ver#VER-006]` | `verify/gates/PLT-012.sh` |
| `L6` | `[ ]` | `PLT-013` | Wave-6 Feature Registry (`bits 4..8`), Canonical v2.1 Wire Schemas (`HFGP` v2.1 / `HFWR` / `HFMX` / `HFRC` / `HFRE` / `HFSL` / `HFDT` / `HFCM` / `HFEV`) & Scoped Authority/Reconciliation Ports | `3,150 / loc<4400` | `[top#M-055, PLT-003, PLT-011]` | `verify/gates/PLT-013.sh` |
| `L6` | `[ ]` | `PLT-014` | Wave-6 Locked Build Dependencies, Multilingual Depfile/Cargo/AST Boundary Verifier & Qualification-Profile Validator | `2,550 / loc<3900` | `[top#M-055, PLT-000, PLT-003]` | `verify/gates/PLT-014.sh` |
| `L6` | `[ ]` | `PLT-015` | Wave-6 Extended Rust Formal Model (13 Invariants + Finite Bounded `N=4, K=2` Dual-Island Model Check) & Multi-Island Fault Harness | `2,700 / loc<4100` | `[PLT-013, PLT-014, PLT-005]` | `verify/gates/PLT-015.sh` |
| `L6` | `[ ]` | `PLT-018` | Wave-6 Neutral Scale-Admission (`kMaximumNodes` Lift), Wide-Committee Entitlement & Continuity-Preserving Paged Roster Adapter | `2,350 / loc<3600` | `[top#M-055, PLT-004, PLT-013, PLT-014]` | `verify/gates/PLT-018.sh` |
| `L6` | `[ ]` | `PLT-016` | Harvested Wave-6 CFT-First Daemon (`hfsd --git-gateway`), Unified Forge/Mesh CLI (`hfs.cli.v2.1`) & Opt-In BFT Factory Hook | `3,300 / loc<4650` | `[PLT-014, PLT-015, PLT-018, PLT-008, PLT-009, PLT-012, ver#VER-010, ver#VER-011, ha#HA-012, ha#HA-013, sec#SEC-009, sec#SEC-010, git#GIT-014, mesh#MESH-013, mesh#MESH-014]` | `verify/gates/PLT-016.sh` |
| `L6` | `[ ]` | `PLT-017` | [Optional BFT Profile] Post-`M-060` Harvested BFT Authority Binary Composition (`hfsd` + `kByzantineAuthorityFeature`) | `1,850 / loc<2900` | `[top#M-060, PLT-016, mesh#MESH-010]` | `verify/gates/PLT-017.sh` |

```mermaid
flowchart LR
    PLT_000["PLT-000 [ ]"]
    PLT_010["PLT-010 [ ]"]
    PLT_001["PLT-001 [ ]"]
    PLT_002["PLT-002 [ ]"]
    PLT_003["PLT-003 [ ]"]
    PLT_004["PLT-004 [ ]"]
    PLT_005["PLT-005 [ ]"]
    PLT_006["PLT-006 [ ]"]
    PLT_011["PLT-011 [ ]"]
    PLT_008["PLT-008 [ ]"]
    PLT_009["PLT-009 [ ]"]
    PLT_007["PLT-007 [ ]"]
    PLT_012["PLT-012 [ ]"]
    PLT_013["PLT-013 [ ]"]
    PLT_014["PLT-014 [ ]"]
    PLT_015["PLT-015 [ ]"]
    PLT_018["PLT-018 [ ]"]
    PLT_016["PLT-016 [ ]"]
    PLT_017["PLT-017 [ ]"]
    PLT_000 --> PLT_010
    PLT_000 --> PLT_001
    PLT_000 --> PLT_002
    PLT_001 --> PLT_002
    PLT_001 --> PLT_003
    PLT_001 --> PLT_004
    PLT_003 --> PLT_004
    PLT_011 --> PLT_004
    PLT_000 --> PLT_005
    PLT_001 --> PLT_005
    PLT_002 --> PLT_005
    PLT_003 --> PLT_005
    PLT_001 --> PLT_006
    PLT_002 --> PLT_006
    PLT_003 --> PLT_006
    PLT_001 --> PLT_011
    PLT_002 --> PLT_011
    PLT_003 --> PLT_011
    PLT_006 --> PLT_011
    PLT_006 --> PLT_008
    PLT_011 --> PLT_008
    PLT_008 --> PLT_009
    PLT_006 --> PLT_007
    PLT_009 --> PLT_007
    PLT_007 --> PLT_012
    PLT_003 --> PLT_013
    PLT_011 --> PLT_013
    PLT_000 --> PLT_014
    PLT_003 --> PLT_014
    PLT_013 --> PLT_015
    PLT_014 --> PLT_015
    PLT_005 --> PLT_015
    PLT_004 --> PLT_018
    PLT_013 --> PLT_018
    PLT_014 --> PLT_018
    PLT_014 --> PLT_016
    PLT_015 --> PLT_016
    PLT_018 --> PLT_016
    PLT_008 --> PLT_016
    PLT_009 --> PLT_016
    PLT_012 --> PLT_016
    PLT_016 --> PLT_017
```
