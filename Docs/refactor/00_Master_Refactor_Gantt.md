# 00_Master_Refactor — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/00_Master_Refactor_Blueprint.md` (`blueprint_id: top`, `sha256: 584933a4e8741548`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **6** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **6** | Total Est LOC: **7,650**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `M-000` | Wave 0 Stop-Bleeding Gate: Backdoor Removal, Durability Honesty, Leak Scrub & Frozen Rev2 Oracle | `800 / loc<1200` | `[plt#PLT-000, perf#PERF-000, sec#SEC-001]` | `verify/gates/M-000.sh` |
| `L1` | `[ ]` | `M-010` | Wave 1 Platform Foundation Closure Gate (Crypto, WAL, Schema v2, FFI v2, Test Harness, Core Types) | `950 / loc<1500` | `[M-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-004, plt#PLT-005, plt#PLT-006]` | `verify/gates/M-010.sh` |
| `L2` | `[ ]` | `M-020` | Wave 2 Distributed Core, Networked Raft, Disk Storage & mTLS Security Closure Gate | `1,200 / loc<1800` | `[M-010, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-005]` | `verify/gates/M-020.sh` |
| `L3` | `[ ]` | `M-030` | Wave 3 High-Performance Fast Paths & First-Class File Version Control Closure Gate | `1,400 / loc<2000` | `[M-020, perf#PERF-001, perf#PERF-002, perf#PERF-003, perf#PERF-004, perf#PERF-005, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005]` | `verify/gates/M-030.sh` |
| `L4` | `[ ]` | `M-040` | Wave 4 DR, Zero-Outage Upgrade, Unified CLI, Agent-Harness Workflows & Packaging Closure Gate | `1,500 / loc<2200` | `[M-030, plt#PLT-007, ha#HA-005, ha#HA-006, ha#HA-007, perf#PERF-006, sec#SEC-006, ver#VER-006]` | `verify/gates/M-040.sh` |
| `L5` | `[ ]` | `M-050` | Wave 5 Real Multi-Process Fault/Jepsen, Executable A/B Matrix & Community v2.0 Release Certification Gate | `1,800 / loc<2500` | `[M-040, ha#HA-008, perf#PERF-007, sec#SEC-007, ver#VER-007]` | `verify/gates/M-050.sh` |

```mermaid
flowchart LR
    M_000["M-000 [ ]"]
    M_010["M-010 [ ]"]
    M_020["M-020 [ ]"]
    M_030["M-030 [ ]"]
    M_040["M-040 [ ]"]
    M_050["M-050 [ ]"]
    M_000 --> M_010
    M_010 --> M_020
    M_020 --> M_030
    M_030 --> M_040
    M_040 --> M_050
```
