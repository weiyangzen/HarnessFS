# 02_HA_Distributed_Storage — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/02_HA_Distributed_Storage_Blueprint.md` (`blueprint_id: ha`, `sha256: 9034dd147be1efd0`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **8** | Total Est LOC: **27,500**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L2` | `[ ]` | `HA-001` | Networked Multi-Voter Raft Consensus, Durable Joint Consensus (`C_old,new`), Compaction & `InstallSnapshot` | `3,900 / loc<4800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006]` | `verify/gates/HA-001.sh` |
| `L2` | `[ ]` | `HA-002` | High-Throughput Disk Segment Store, Cached `SegmentReader`, Single-Sync `SegmentWriter` & Concurrent `PgLocatorJournal` | `3,800 / loc<4800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003]` | `verify/gates/HA-002.sh` |
| `L2` | `[ ]` | `HA-003` | Real `hfsd` Server Wiring, Retirement of `echo_dispatcher` & 128 MiB `one_host` Store, Authenticated Distributed HOT/COLD Stores | `4,100 / loc<4800` | `[HA-001, HA-002, plt#PLT-003, plt#PLT-004, plt#PLT-006]` | `verify/gates/HA-003.sh` |
| `L2` | `[ ]` | `HA-004` | Crash-Safe `SegmentCleaner`, Failure-Domain-Safe Repair Reconstruction, Priority Scheduler, Resumable Replacement, Persistent Scrub & Reserve-Bound Rebalance | `4,300 / loc<4900` | `[HA-002, plt#PLT-002, plt#PLT-004]` | `verify/gates/HA-004.sh` |
| `L4` | `[ ]` | `HA-005` | Hardened Streaming Backup Engine (Ed25519 Signed Roots, OOM-Safe Inventory Decoder, Atomic Sink & Structural Payload Verification) | `3,100 / loc<4200` | `[HA-002, HA-003, plt#PLT-001, plt#PLT-003]` | `verify/gates/HA-005.sh` |
| `L4` | `[ ]` | `HA-006` | Production Disaster Recovery Restore Engine (Durable Disk Materialization, Offline Source-Destroyed Fencing & Telemetry-Only RPO) | `2,300 / loc<3500` | `[HA-001, HA-003, HA-005]` | `verify/gates/HA-006.sh` |
| `L4` | `[ ]` | `HA-007` | Zero-Write-Outage Sequential Rolling Upgrade & Signed Feature-Gate Coordinator | `2,100 / loc<3200` | `[HA-001, HA-003, plt#PLT-003]` | `verify/gates/HA-007.sh` |
| `L5` | `[ ]` | `HA-008` | Real Multi-Process HA Fault, Power-Cut (`dm-flakey`), Partition & Jepsen Linearizability Certification Suite | `3,900 / loc<4800` | `[HA-001, HA-002, HA-003, HA-004, HA-006, HA-007, plt#PLT-005]` | `verify/gates/HA-008.sh` |

```mermaid
flowchart LR
    HA_001["HA-001 [ ]"]
    HA_002["HA-002 [ ]"]
    HA_003["HA-003 [ ]"]
    HA_004["HA-004 [ ]"]
    HA_005["HA-005 [ ]"]
    HA_006["HA-006 [ ]"]
    HA_007["HA-007 [ ]"]
    HA_008["HA-008 [ ]"]
    HA_001 --> HA_003
    HA_002 --> HA_003
    HA_002 --> HA_004
    HA_002 --> HA_005
    HA_003 --> HA_005
    HA_001 --> HA_006
    HA_003 --> HA_006
    HA_005 --> HA_006
    HA_001 --> HA_007
    HA_003 --> HA_007
    HA_001 --> HA_008
    HA_002 --> HA_008
    HA_003 --> HA_008
    HA_004 --> HA_008
    HA_006 --> HA_008
    HA_007 --> HA_008
```
