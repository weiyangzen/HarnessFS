# 02_HA_Distributed_Storage — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/02_HA_Distributed_Storage_Blueprint.md` (`blueprint_id: ha`, `sha256: 67e7af2fb443377e`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **13** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **13** | Total Est LOC: **40,050**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L2` | `[ ]` | `HA-001` | Networked Multi-Voter Raft Consensus (`PreVote`, `CheckQuorum`, `CLOCK_BOOTTIME` Lease Bounds, Durable `C_old,new`, RocksDB Compaction & Throttled `InstallSnapshot`) | `4,100 / loc<4800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-005, plt#PLT-006, plt#PLT-011]` | `verify/gates/HA-001.sh` |
| `L2` | `[ ]` | `HA-002` | High-Throughput Disk Segment Store, Bounded-LRU `SegmentReader` (Cleaner FD Eviction), Single-Sync `SegmentWriter` & Concurrent `PgLocatorJournal` | `3,800 / loc<4800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]` | `verify/gates/HA-002.sh` |
| `L2` | `[ ]` | `HA-003` | Authenticated Distributed HOT/COLD Stores, Retirement of 128 MiB `one_host` Store & `v0.1 -> v2.0` Disk Migration/Safety Guard | `3,500 / loc<4600` | `[HA-001, HA-002, plt#PLT-003, plt#PLT-004, plt#PLT-006, plt#PLT-011]` | `verify/gates/HA-003.sh` |
| `L2` | `[ ]` | `HA-004` | Crash-Safe `SegmentCleaner` (Forget-Before-Retire + FD Eviction) & Reserve-Bound `Rebalance` | `2,600 / loc<3800` | `[HA-002, plt#PLT-002, plt#PLT-011]` | `verify/gates/HA-004.sh` |
| `L2` | `[ ]` | `HA-009` | Failure-Domain-Safe Repair Reconstruction, 0-Parity Priority Scheduler, Resumable Replacement, Persistent Scrub & Idle-Safe Throttle | `3,400 / loc<4600` | `[HA-002, plt#PLT-002, plt#PLT-004, plt#PLT-011]` | `verify/gates/HA-009.sh` |
| `L4` | `[ ]` | `HA-005` | Hardened Streaming Backup Engine (Ed25519 Signed Roots, OOM-Safe Inventory Decoder, Atomic Sink & Structural Payload Verification) | `3,100 / loc<4200` | `[HA-002, HA-003, plt#PLT-001, plt#PLT-003, plt#PLT-011]` | `verify/gates/HA-005.sh` |
| `L4` | `[ ]` | `HA-006` | Production Off-Cluster Disaster Recovery Restore Engine (Durable Disk Materialization, Offline Fencing & Telemetry-Only RPO) | `2,200 / loc<3500` | `[HA-001, HA-003, HA-005, plt#PLT-005, plt#PLT-008, plt#PLT-011]` | `verify/gates/HA-006.sh` |
| `L4` | `[ ]` | `HA-010` | In-Place Quorum Salvage Engine (`force-new-cluster` & `recover-quorum` with `MOUNT_RO_RECOVERY` & Epoch Fencing) | `2,400 / loc<3600` | `[HA-001, HA-002, HA-003, HA-006, plt#PLT-005, plt#PLT-008, plt#PLT-011]` | `verify/gates/HA-010.sh` |
| `L4` | `[ ]` | `HA-007` | Zero-Write-Outage Sequential Rolling Upgrade & Signed Feature-Gate Coordinator | `2,100 / loc<3200` | `[HA-001, HA-003, plt#PLT-003, plt#PLT-005, plt#PLT-008, plt#PLT-011]` | `verify/gates/HA-007.sh` |
| `L5` | `[ ]` | `HA-008` | Real Multi-Process HA Fault, Power-Cut (`dm-flakey`), Partition & Jepsen Linearizability Certification Suite | `3,900 / loc<4800` | `[HA-001, HA-002, HA-003, HA-004, HA-009, HA-006, HA-010, HA-007, plt#PLT-005, plt#PLT-009, plt#PLT-012]` | `verify/gates/HA-008.sh` |
| `L6` | `[ ]` | `HA-011` | Wave-6 Immutable Staging Closures, Product Stripe (`HFPX` 368 B / `HFPC`) & Axis-Indexed Receipt (`HFWR` v2.2 260 B) Storage/Locator Engine | `3,350 / loc<4600` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-002, HA-003]` | `verify/gates/HA-011.sh` |
| `L6` | `[ ]` | `HA-012` | Wave-6 Repository-Aware & Cell-Scoped Backup/Restore (`COMPLETE`/`DEGRADED`/`UNAVAILABLE`/`UNVERIFIED`) Adapter | `3,050 / loc<4500` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-005, HA-006, HA-010, HA-011]` | `verify/gates/HA-012.sh` |
| `L6` | `[ ]` | `HA-013` | Wave-6 Small-Group Cell & Federation Raft `CertifiedAuthorityPort` Adapter & Certified Barriers | `2,550 / loc<3800` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HA-001]` | `verify/gates/HA-013.sh` |

```mermaid
flowchart LR
    HA_001["HA-001 [ ]"]
    HA_002["HA-002 [ ]"]
    HA_003["HA-003 [ ]"]
    HA_004["HA-004 [ ]"]
    HA_009["HA-009 [ ]"]
    HA_005["HA-005 [ ]"]
    HA_006["HA-006 [ ]"]
    HA_010["HA-010 [ ]"]
    HA_007["HA-007 [ ]"]
    HA_008["HA-008 [ ]"]
    HA_011["HA-011 [ ]"]
    HA_012["HA-012 [ ]"]
    HA_013["HA-013 [ ]"]
    HA_001 --> HA_003
    HA_002 --> HA_003
    HA_002 --> HA_004
    HA_002 --> HA_009
    HA_002 --> HA_005
    HA_003 --> HA_005
    HA_001 --> HA_006
    HA_003 --> HA_006
    HA_005 --> HA_006
    HA_001 --> HA_010
    HA_002 --> HA_010
    HA_003 --> HA_010
    HA_006 --> HA_010
    HA_001 --> HA_007
    HA_003 --> HA_007
    HA_001 --> HA_008
    HA_002 --> HA_008
    HA_003 --> HA_008
    HA_004 --> HA_008
    HA_009 --> HA_008
    HA_006 --> HA_008
    HA_010 --> HA_008
    HA_007 --> HA_008
    HA_002 --> HA_011
    HA_003 --> HA_011
    HA_005 --> HA_012
    HA_006 --> HA_012
    HA_010 --> HA_012
    HA_011 --> HA_012
    HA_001 --> HA_013
```
