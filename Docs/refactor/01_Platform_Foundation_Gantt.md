# 01_Platform_Foundation — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/01_Platform_Foundation_Blueprint.md` (`blueprint_id: plt`, `sha256: a35d1d085bda18c7`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **8** | Total Est LOC: **25,000**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `PLT-000` | Repo Hygiene, Root CMakeLists, Locked C++/Rust Dependencies & Legacy Execution-Harness Archival | `2,800 / loc<4500` | `—` | `verify/gates/PLT-000.sh` |
| `L1` | `[ ]` | `PLT-001` | Unified Hardware-Accelerated Cryptography & Checksum Platform (`hfs_crypto` + Rust `hfs-hash`) | `2,900 / loc<4200` | `[PLT-000]` | `verify/gates/PLT-001.sh` |
| `L1` | `[ ]` | `PLT-002` | Unified Crash-Safe WAL, Atomic Checkpoint & Dual-Slot Superblock Engine (`hfs_wal`) | `3,200 / loc<4500` | `[PLT-000, PLT-001]` | `verify/gates/PLT-002.sh` |
| `L1` | `[ ]` | `PLT-003` | Frozen Format, Wire & Schema Contract v2 (Feature-Gated, Authenticated Receipts, Zero Magic Collisions) | `2,800 / loc<4200` | `[PLT-001]` | `verify/gates/PLT-003.sh` |
| `L1` | `[ ]` | `PLT-004` | Unified C11 Extension ABI v2 & Signed Dynamic Loader (`edition` + `control`/`io`/`repair` Hooks) | `3,400 / loc<4500` | `[PLT-001, PLT-003]` | `verify/gates/PLT-004.sh` |
| `L1` | `[ ]` | `PLT-005` | Real Multi-Process Cluster, `dm-flakey`/Power-Cut Tear, NetNS Partition & Live Model Trace Harness | `3,500 / loc<4800` | `[PLT-000, PLT-001, PLT-002, PLT-003]` | `verify/gates/PLT-005.sh` |
| `L1` | `[ ]` | `PLT-006` | Unified Cluster Core Types, Authenticated `FileHandle`, PosixAuth Interface & Live Telemetry Contract | `2,200 / loc<3500` | `[PLT-001, PLT-002, PLT-003]` | `verify/gates/PLT-006.sh` |
| `L4` | `[ ]` | `PLT-007` | Harvested Unified Operator CLI, Control-Plane Consolidation & Documentation Truthfulness | `4,200 / loc<4900` | `[PLT-006, ha#HA-003, ha#HA-004, ha#HA-005, ha#HA-006, ha#HA-007, perf#PERF-001, perf#PERF-005, sec#SEC-002, sec#SEC-006, ver#VER-006]` | `verify/gates/PLT-007.sh` |

```mermaid
flowchart LR
    PLT_000["PLT-000 [ ]"]
    PLT_001["PLT-001 [ ]"]
    PLT_002["PLT-002 [ ]"]
    PLT_003["PLT-003 [ ]"]
    PLT_004["PLT-004 [ ]"]
    PLT_005["PLT-005 [ ]"]
    PLT_006["PLT-006 [ ]"]
    PLT_007["PLT-007 [ ]"]
    PLT_000 --> PLT_001
    PLT_000 --> PLT_002
    PLT_001 --> PLT_002
    PLT_001 --> PLT_003
    PLT_001 --> PLT_004
    PLT_003 --> PLT_004
    PLT_000 --> PLT_005
    PLT_001 --> PLT_005
    PLT_002 --> PLT_005
    PLT_003 --> PLT_005
    PLT_001 --> PLT_006
    PLT_002 --> PLT_006
    PLT_003 --> PLT_006
    PLT_006 --> PLT_007
```
