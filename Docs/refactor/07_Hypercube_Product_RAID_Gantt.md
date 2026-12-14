# 07_Hypercube_Product_RAID — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md` (`blueprint_id: raid`, `sha256: e3c62de119a9434e`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **12** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **12** | Total Est LOC: **31,500**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L6` | `[ ]` | `HRAID-001` | Product Geometry Descriptor (`HFPR` 36 B), Disjoint Logical/Physical Indexing & Edition Policy | `2,200 / loc<3300` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/HRAID-001.sh` |
| `L6` | `[ ]` | `HRAID-002` | Dedicated `uint16_t` `ProductAxisMatrixV22` Commutative `GF(2^8)` (`0x11D`, `alpha=0x02`) Tensor Encoder & ISA-L SIMD Backend | `2,700 / loc<3900` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001]` | `verify/gates/HRAID-002.sh` |
| `L6` | `[ ]` | `HRAID-003` | Deployed-Decoder Peeling Engine, Full-Contract Residual-Rank Solver & Scoped Minimum-Read Repair Scheduler | `2,700 / loc<3900` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]` | `verify/gates/HRAID-003.sh` |
| `L6` | `[ ]` | `HRAID-004` | Immutable Product Stripe Layout (`HFPX` 368 B / `HFPC`), Merkle Trees & Freshness-Bound Receipts (`HFWR` v2.2 260 B) | `2,600 / loc<3800` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]` | `verify/gates/HRAID-004.sh` |
| `L6` | `[ ]` | `HRAID-005` | Orthogonal Fault-Domain Axis Mapper & Actual-Occupancy Survival Verifier (`|A_i| <= p_i`, `sum c_j <= p_i`) | `2,450 / loc<3600` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-003, HRAID-004]` | `verify/gates/HRAID-005.sh` |
| `L6` | `[ ]` | `HRAID-006` | Hot-Log to Cold-Hypercube Batching, `HFPC` Packed Container Liveness & 3-Layer Durability Honesty | `2,600 / loc<3800` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-004, HRAID-005]` | `verify/gates/HRAID-006.sh` |
| `L6` | `[ ]` | `HRAID-007` | Unlimited `2^K` Multi-Cell Federation Coordinator (`N = M * N_cell`), Honest Paged Roster & Ownership-Scoped GC Barrier | `2,800 / loc<4000` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-005]` | `verify/gates/HRAID-007.sh` |
| `L6` | `[ ]` | `HRAID-008` | Crash-Safe Online Transition Engine (`HFPT` 400 B 9-Phase Transition Table, Range Reservations & Federation-Linearized `CELL_MOVE`) | `3,150 / loc<4400` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-006, HRAID-007]` | `verify/gates/HRAID-008.sh` |
| `L6` | `[ ]` | `HRAID-009` | Compact-Stride & Relocation-Safe 6-Condition `APPEND_Q` / `DROP_Q` Validator & Multi-Axis `P`/`Q`/`Q-Q` Mapper | `2,350 / loc<3500` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-008]` | `verify/gates/HRAID-009.sh` |
| `L6` | `[ ]` | `HRAID-010` | Deterministic Topology Advisor Engine (`hfs topology --request-json`) & Mechanically Derived Blueprint Truth Source Maintenance | `3,000 / loc<4300` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009]` | `verify/gates/HRAID-010.sh` |
| `L6` | `[ ]` | `HRAID-011` | Pre-Harvest Product-RAID Mathematical, Wire, Crash & Advisor-Parity Verification Gate (`R-01..R-15`) | `2,250 / loc<3400` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, HRAID-003, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009, HRAID-010]` | `verify/gates/HRAID-011.sh` |
| `L6` | `[ ]` | `HRAID-012` | Post-Harvest Live Bare-Metal Product-RAID Scale, Online Switching, Multi-Cell & `T2`/`T2+` Qualification Suite (`R-16`) | `2,700 / loc<3900` | `[plt#PLT-000, plt#PLT-015, plt#PLT-016, plt#PLT-018, HRAID-011]` | `verify/gates/HRAID-012.sh` |

```mermaid
flowchart LR
    HRAID_001["HRAID-001 [ ]"]
    HRAID_002["HRAID-002 [ ]"]
    HRAID_003["HRAID-003 [ ]"]
    HRAID_004["HRAID-004 [ ]"]
    HRAID_005["HRAID-005 [ ]"]
    HRAID_006["HRAID-006 [ ]"]
    HRAID_007["HRAID-007 [ ]"]
    HRAID_008["HRAID-008 [ ]"]
    HRAID_009["HRAID-009 [ ]"]
    HRAID_010["HRAID-010 [ ]"]
    HRAID_011["HRAID-011 [ ]"]
    HRAID_012["HRAID-012 [ ]"]
    HRAID_001 --> HRAID_002
    HRAID_001 --> HRAID_003
    HRAID_002 --> HRAID_003
    HRAID_001 --> HRAID_004
    HRAID_002 --> HRAID_004
    HRAID_001 --> HRAID_005
    HRAID_003 --> HRAID_005
    HRAID_004 --> HRAID_005
    HRAID_002 --> HRAID_006
    HRAID_004 --> HRAID_006
    HRAID_005 --> HRAID_006
    HRAID_004 --> HRAID_007
    HRAID_005 --> HRAID_007
    HRAID_004 --> HRAID_008
    HRAID_006 --> HRAID_008
    HRAID_007 --> HRAID_008
    HRAID_002 --> HRAID_009
    HRAID_008 --> HRAID_009
    HRAID_001 --> HRAID_010
    HRAID_005 --> HRAID_010
    HRAID_006 --> HRAID_010
    HRAID_007 --> HRAID_010
    HRAID_008 --> HRAID_010
    HRAID_009 --> HRAID_010
    HRAID_003 --> HRAID_011
    HRAID_005 --> HRAID_011
    HRAID_006 --> HRAID_011
    HRAID_007 --> HRAID_011
    HRAID_008 --> HRAID_011
    HRAID_009 --> HRAID_011
    HRAID_010 --> HRAID_011
    HRAID_011 --> HRAID_012
```
