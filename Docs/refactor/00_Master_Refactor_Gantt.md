# 00_Master_Refactor — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/00_Master_Refactor_Blueprint.md` (`blueprint_id: top`, `sha256: b9c18894bd8e0b29`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **9** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **9** | Total Est LOC: **13,550**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `M-000` | Wave 0 Stop-Bleeding Gate: Backdoor Removal, Durability Honesty, Leak Scrub, Legacy Harness Teardown & Frozen Rev2 Oracle | `850 / loc<1200` | `[plt#PLT-000, plt#PLT-010, perf#PERF-000, sec#SEC-001]` | `verify/gates/M-000.sh` |
| `L1` | `[ ]` | `M-010` | Wave 1 Platform Foundation Closure Gate (Crypto, WAL, Schema v2, FFI v2, Test Harness, Core Types & 32-Module DI Ports) | `1,100 / loc<1600` | `[M-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-004, plt#PLT-005, plt#PLT-006, plt#PLT-011]` | `verify/gates/M-010.sh` |
| `L2` | `[ ]` | `M-020` | Wave 2 Live Distributed Core, Networked Raft, Disk Storage, Accelerated Codec/Metrics, mTLS Security & Minimal `hfsd` Server Closure Gate | `1,250 / loc<1800` | `[M-010, plt#PLT-008, ha#HA-001, ha#HA-002, ha#HA-003, ha#HA-004, ha#HA-009, perf#PERF-004, perf#PERF-005, sec#SEC-002, sec#SEC-003, sec#SEC-004, sec#SEC-005, sec#SEC-006, sec#SEC-008]` | `verify/gates/M-020.sh` |
| `L3` | `[ ]` | `M-030` | Wave 3 High-Performance Fast Paths & First-Class File Version Control Closure Gate | `1,450 / loc<2000` | `[M-020, perf#PERF-001, perf#PERF-002, perf#PERF-003, ver#VER-001, ver#VER-002, ver#VER-003, ver#VER-004, ver#VER-005, ver#VER-008]` | `verify/gates/M-030.sh` |
| `L4` | `[ ]` | `M-040` | Wave 4 Full `hfsd`+`hfs` Integration, DR/Quorum-Salvage, Zero-Outage Upgrade, Agent Workflows & Hardened Packaging Gate | `1,550 / loc<2200` | `[M-030, plt#PLT-007, plt#PLT-009, plt#PLT-012, ha#HA-005, ha#HA-006, ha#HA-007, ha#HA-010, perf#PERF-006, sec#SEC-009, ver#VER-006]` | `verify/gates/M-040.sh` |
| `L5` | `[ ]` | `M-050` | Wave 5 Refactor Qualification Gate (Real Multi-Process Fault/Jepsen, Executable A/B Matrix & Two-Stage `HFS-C-0060` -> `HFS-E-0001` Promotion Inputs) | `1,900 / loc<2600` | `[M-040, ha#HA-008, perf#PERF-007, sec#SEC-007, ver#VER-007]` | `verify/gates/M-050.sh` |
| `L6` | `[ ]` | `M-055` | Wave 6 Public Successor Generation Admission Gate (Verified Terminal `HFS-C-0060` Predecessor Lock & Frozen Signed `qualification_profiles.json`) | `1,550 / loc<2300` | `[M-050]` | `verify/gates/M-055.sh` |
| `L6` | `[ ]` | `M-060` | Wave 6 Signed CFT-First Monorepo-Forge & Decentralized `K`-of-`2^K` Recovery Release Gate (Zero Optional-BFT Ancestry) | `2,300 / loc<3600` | `[M-055, plt#PLT-016, plt#PLT-018, git#GIT-015, mesh#MESH-015]` | `verify/gates/M-060.sh` |
| `L6` | `[ ]` | `M-061` | [Optional BFT Profile] Signed Byzantine Authority (`kByzantineAuthorityFeature`) End-to-End Qualification Gate | `1,600 / loc<2600` | `[M-060, plt#PLT-017, mesh#MESH-016]` | `verify/gates/M-061.sh` |

```mermaid
flowchart LR
    M_000["M-000 [ ]"]
    M_010["M-010 [ ]"]
    M_020["M-020 [ ]"]
    M_030["M-030 [ ]"]
    M_040["M-040 [ ]"]
    M_050["M-050 [ ]"]
    M_055["M-055 [ ]"]
    M_060["M-060 [ ]"]
    M_061["M-061 [ ]"]
    M_000 --> M_010
    M_010 --> M_020
    M_020 --> M_030
    M_030 --> M_040
    M_040 --> M_050
    M_050 --> M_055
    M_055 --> M_060
    M_060 --> M_061
```
