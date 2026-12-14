# HarnessFS v2.2 Blueprint Derived Truth Source: Agentic Topology Advisor

> **Mechanically Derived Truth Document (Byte-Exact Zero-Drift Guarantee)**
> - Schema Version: `harnessfs.v2.2.topology_advisor.v3`
> - Machine-Readable Catalog: `Docs/refactor/Blueprint_Topology_Advisor_Truth.json`
> - **Pinned Catalog SHA-256**: `ac06db1bb1737ce80a9ae8afaf3d6186fd2c1a4b9ee8a434bc17601b965b550a`
> - Deterministic Query CLI (Python 3.8+ stdlib, sharing versioned `--request-json` schema with C++ `HRAID-010`): `python3 Docs/refactor/verify/advisor_query.py`
> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` regenerates BOTH `.json` and `.md` in memory and fails closed on ANY 1-byte mismatch against disk or the 13 pinned normative sources.

---

## 1. Mandatory Agentic Query Protocol

1. **Strict Input Gate (`NEEDS_INPUT`)**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts, NEVER total drives), and `workload` (plus actual domain count/occupancy whenever domain failure tolerance is requested, and exact `logical_bytes` when planning a switch). Missing inputs MUST return `NEEDS_INPUT`.
2. **Deterministic Solver Execution**: Run `python3 Docs/refactor/verify/advisor_query.py --query --request-json <file> --json` (or `hfs topology recommend --request-json <file> --json`). The solver validates its pinned catalog digests before answering (fail closed on missing/stale catalog!).
3. **3-Layer Durability & Cryptographic Qualification Honesty**: Always report `cold_shard_f_any`, `hot_tier_f_any`, `metadata_manifest_f_any`, and `end_to_end_object_f_any = min(...)` separately, quote `R_repair` + `T_repair_min`, report exact `required_feature_mask` (`0x000F`, `0x020F`, `0x023F`, `0x060F`, `0x0A0F`, `0x0E3F`), and NEVER award `QUALIFIED_SIGNED` without cryptographically verifying a signed `M-055` manifest!

---

## 2. Normative Mathematical Laws (Derived from `specs/hypercube_product_raid_v22.md`)

- **`finite_field`**: `GF(2^8) polynomial 0x11D, primitive alpha=0x02 (k_i <= 255 for RAID-5 pure XOR; k_i <= 254 for RAID-6 P/Q; zero GF(2^16) needed)`
- **`disjoint_indexing`**: `data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j vs flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j; shard size = B_shard`
- **`efficiency_eta`**: `D / N_c = prod_{i=1}^d (1 - p_i / s_i); fleet_eta = usable_logical_tb / total_inventory_raw_tb (waterline on unequal drives)`
- **`wa_cold_full_stripe`**: `N_c / D = 1 / eta`
- **`d_min_and_stopping_set`**: `d_min = S_min = prod_{i=1}^d (p_i + 1)`
- **`f_any_guaranteed`**: `prod_{i=1}^d (p_i + 1) - 1 (NEVER advertise P = N_c - D!)`
- **`end_to_end_durability`**: `F_e2e = min(F_cold, F_manifest_and_history, F_locator_metadata, F_hot_if_unflushed)`
- **`r_repair_min_reads`**: `min_{i=1..d} (s_i - p_i) (worst-case uninformed whole-symbol lower bound; report theoretical/selected/actual separately)`
- **`repair_time_lower_bound`**: `T_repair_min = max(R_sel*S/BW_read, S/BW_write, Bytes_cut/BW_cut, S/BW_decode) / bg_share`
- **`w_inplace_eliminated_by_hot_log`**: `prod_{i=1}^d (p_i + 1) = d_min`
- **`wa_lifecycle_disjoint`**: `h*r + (b/u_b + c/u_c)*(N_c/D) + WA_GC + WA_meta (h+b=1, c<=h)`
- **`orthogonal_and_actual_domain_bound`**: `Recoverable iff |A_i| <= p_i and capacity-bounded bin-packing + sum_{j=1}^f c_j <= p_i holds on ACTUAL domain occupancy`
- **`multi_cell_federation`**: `N = M * N_cell (cold roster hops = 4 + ceil(log_256 M), warm cached <= 2; horizontal scale only, not cross-cell redundancy)`
- **`migration_min_target_bytes`**: `C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard (exact integer ceil, enforced per device + reserves)`

---

## 3. Quick-Reference Verified Catalog (`2` to `1,048,576+` Storage Nodes)

| Storage Nodes | Edition | Feature Mask | Balanced Candidate | RAID Axes | Fleet `eta` | `WA_cold` | `F_cold` (`d_min`) | `F_e2e` (HOT/Meta/Cold) | `R_repair` | Qual Status | Multi-Cell Role |
|---:|---|---|---|---|---:|---:|---:|---:|---:|---|---|
| 2 | community | `0x000F` | `2` | `REP2` | `50.00%` | `2.000x` | `1` (`2`) | `1` (`1/1/1`) | `1` | `UNVERIFIED_INITIAL_CANDIDATE` | Community 2..4-node plain 1D default |
| 3 | community | `0x000F` | `3` | `5 (2+1 plain RAID-5)` | `66.67%` | `1.500x` | `1` (`2`) | `1` (`1/2/1`) | `2` | `UNVERIFIED_INITIAL_CANDIDATE` | Community 2..4-node plain 1D default |
| 4 | community | `0x000F` | `4` | `5 (3+1 plain RAID-5)` | `75.00%` | `1.333x` | `1` (`2`) | `1` (`1/2/1`) | `3` | `UNVERIFIED_INITIAL_CANDIDATE` | Community 2..4-node plain 1D default |
| 8 | enterprise | `0x020F` | `8` | `6` | `75.00%` | `1.333x` | `2` (`3`) | `2` (`2/2/2`) | `6` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 16 | enterprise | `0x020F` | `4x4` | `6/6` | `25.00%` | `4.000x` | `8` (`9`) | `2` (`2/2/8`) | `2` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 32 | enterprise | `0x020F` | `8x4` | `6/5` | `56.25%` | `1.778x` | `5` (`6`) | `2` (`2/2/5`) | `3` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 64 | enterprise | `0x020F` | `8x8` | `6/6` | `56.25%` | `1.778x` | `8` (`9`) | `2` (`2/2/8`) | `6` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 128 | enterprise | `0x020F` | `16x8` | `6/5` | `76.56%` | `1.306x` | `5` (`6`) | `2` (`2/2/5`) | `7` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 256 | enterprise | `0x020F` | `16x16` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Single cell |
| 512 | enterprise | `0x0A0F` | `2x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Strict 2^K multi-cell federation: 2 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 1,024 | enterprise | `0x0A0F` | `4x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Strict 2^K multi-cell federation: 4 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 4,096 | enterprise | `0x0A0F` | `16x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Strict 2^K multi-cell federation: 16 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 65,536 | enterprise | `0x0A0F` | `256x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Strict 2^K multi-cell federation: 256 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 1,048,576 | enterprise | `0x0A0F` | `4096x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`9`) | `2` (`2/2/8`) | `14` | `UNVERIFIED_INITIAL_CANDIDATE` | Strict 2^K multi-cell federation: 4096 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |

### 3.1 Single-Cell 4,096-Node Mathematical Landmarks (Why Multi-Cell `64x(8x8)` Beats Monolithic `4^6` for Most Workloads)

| Single-Cell Geometry (4,096 nodes) | RAID Axes | Data (`D`) | Efficiency | Full-Stripe `WA_cold` | `F_cold` (`d_min`) | `R_repair` | Status |
|---|---|---:|---:|---:|---:|---:|---|
| `16x16x16` | `6/6/6` | 2,744 | `66.99%` | `1.493x` | `26` (`d_min=27`) | `14` | `MATHEMATICAL_ONLY` |
| `8x8x8x8` | `5/5/5/5` | 2,401 | `58.62%` | `1.706x` | `15` (`d_min=16`) | `7` | `MATHEMATICAL_ONLY` |
| `8x8x8x8` | `6/6/6/6` | 1,296 | `31.64%` | `3.160x` | `80` (`d_min=81`) | `6` | `MATHEMATICAL_ONLY` |
| `4x4x4x4x4x4` | `5/5/5/5/5/5` | 729 | `17.80%` | `5.619x` | `63` (`d_min=64`) | `3` | `MATHEMATICAL_ONLY` |

---

## 4. Non-Power-of-Two, Legacy `5..7` Enterprise & Multi-Drive-Per-Host Playbook

| Physical Inventory | Honest Advisor Recommendation |
|---|---|
| `3 nodes` | Community plain 1D RAID-5 (2+1), 66.67% efficiency, F_any=1, R_repair=2 |
| `4 nodes` | Community plain 1D RAID-5 (3+1), 75.00% efficiency, F_any=1, R_repair=3 |
| `5..7 nodes` | Below Product-RAID 8-node minimum; supported via legacy Enterprise 1D EC (`allow_legacy_1d=true`, HFSP v2.0 4+1/4+2) with online RESTRIPE migration to >=8-node Product RAID |
| `10 nodes` | 1 Enterprise 8-node cell (RAID-6 75% cell / 60% fleet or RAID-5 87.5% cell / 70% fleet) + 2 hot-spare nodes |
| `12 nodes` | 1 Enterprise 8-node cell + 4 spare/staging nodes |
| `24 nodes` | Generalized federation: 3 independent 8-node cells (3x8, 0 spares, 75% fleet efficiency @ RAID-6); strict 2^K: 16-node 4x4 cell + 8 spares |
| `25 / 1,025 nodes` | Complete quotient+remainder federation: 25 = 3x8 + 1 spare (72% fleet @ RAID-6); 1,025 = 128x8 + 1 spare or 16x64 + 1 spare |
| `96 nodes` | Generalized federation: 3x32-node cells (0 spares) or heterogeneous 64+32 cells; strict 2^K: 64-node 8x8 cell + 32 spares |
| `4 nodes x 24 SSDs` | 4 independent host failure domains (NOT 96 hosts!); Community 4-node plain RAID-5 (3+1) with <=1 shard/host |

---

## 5. Workload & Characteristic Decision Matrix

| Workload | Default Objective | HOT Tier (`h`/`b` split) | Prefer | Avoid |
|---|---|---|---|---|
| `archive` | `capacity` | `REP2` (`h=0.90, b=0.10`) | Wide 1D RAID-6 or efficient 2D (e.g. 8x8 5/5 or 16x16 5/5) maximizing effective fleet eta | High-dimensional low-efficiency cubes (4^6) unless extreme durability is explicitly mandated |
| `random_vm` | `repair_locality` | `REP3` (`h=1.00, b=0.00`) | Strong replicated HOT log (REP3) + bounded coldification + short local repair axis (min k_i <= 7) | In-place product parity updates or wide cross-rack repair axes |
| `monorepo_forge` | `balanced` | `REP3` (`h=0.95, b=0.05`) | HOT metadata & small objects + immutable packed HFPC COLD extents in balanced 2D/3D cells (e.g. 8x8 5/5 or 5/6, 8x4 5/5) | Per-file enormous EC stripes or unbatched random small-object parity updates |
| `sequential_media` | `capacity` | `REP2` (`h=0.05, b=0.95`) | Direct full-stripe COLD bypass (b=0.95) with REP2/REP3 tail protection avoiding double HOT+COLD staging | Mandatory double staging through HOT log or unprotected r=0 tails under unified SLA |
| `nvme_rebuild_sensitive` | `repair_locality` | `REP3` (`h=0.90, b=0.10`) | Short intra-rack local repair axis (s_i=4 or s_i=8 -> R_repair <= 6 or 7) to meet NVMe repair windows | Wide WAN or 16/32-wide 1D repair lines |
| `extreme_durability` | `durability` | `REP3` (`h=0.85, b=0.15`) | Multi-D mixed RAID-5/6 paired with matching metadata/HOT durability or explicit 3-layer durability disclosure | Equating total parity P to arbitrary tolerance or hiding REP2/REP3 metadata/HOT under high-D COLD SLA |
| `mixed` | `balanced` | `REP3` (`h=0.90, b=0.10`) | Balanced 2D/3D cells (e.g. 4x4 5/5, 8x4 5/5, 8x8 5/5, 8x8 5/6) with Hot-Log->Cold-Hypercube batching | Single giant cell beyond 256-512 nodes when multi-cell federation isolates blast radius better |

---

## 6. Online Geometry Switching (`HFPT` v2.2 400 B: `RESTRIPE` vs. Compact-Stride `APPEND_Q` / `DROP_Q`)

- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, Community/Legacy->Enterprise upgrades, axis width changes, interior-axis RAID-5<->6, and `CELL_MOVE` (linearized by Federation Directory `0x0323`). Uses exact integer `C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard` per affected device (`E_MIGRATION_ENOSPC`), 9-phase explicit transition table (`0:PLANNED..7:DONE | 8:ABORTED`), replay-before-verify, physical-layout `HFGP` v2.1 retirement (`purpose_tag=6`), and keeps Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.
- **Strict 6-Condition `APPEND_Q` / `DROP_Q`**: Requires compact-stride logical-index equivalence (`L <= min(D_s, D_t) * B_shard`; interior-axis parity changes and multi-stripe `DROP_Q` are rejected!), explicit injective shard relocation budgeting ALL shifted `P`/`PP` + new `Q`/`Q-Q` or certified zero records (`DROP_Q` is NEVER zero-allocation!), and returns `CONDITIONAL_NEEDS_STRIPE_PROOF` until all 6 per-stripe proofs are certified; otherwise rejects with **`E_APPEND_Q_INELIGIBLE`** -> `RESTRIPE`.

---

## 7. All 14 Mandatory Rejection Codes (+ 3 Schema/Repair-Window/SLA Codes)

| Rejection Code | Mandatory Trigger Condition |
|---|---|
| `E_EDITION_LIMIT` | Community edition exceeds 4 storage nodes (2..4 storage nodes only; use Enterprise for legacy 5..7 1D EC or 8..unlimited 2^K Product RAID). |
| `E_NOT_POWER_OF_TWO` | Requested Enterprise Product-RAID cell node count does not factor into valid 2^{b_i} power-of-two axes (minimum 8 = 2^3; use allow_legacy_1d=true for 5..7 legacy Enterprise 1D EC continuity). |
| `E_EMPTY_AXIS` | Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2). |
| `E_GF_WIDTH` | Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8; valid k_i <= 255 for RAID-5, k_i <= 254 for RAID-6). |
| `E_DIMENSION_LIMIT` | Requested hypercube dimensions exceed v2.2 maximum (d > 6). |
| `E_DOMAIN_ALIAS` | Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch). |
| `E_DOMAIN_OVERLOAD` | Required domain failure removes > p_i slices under capacity-bounded bin-packing & actual domain occupancy (e.g., 3/3/2 AZs, 5/1/1/1 racks, or [3,3,3,3,2,2] packing contention). |
| `E_NODE_COLOCATION` | Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA. |
| `E_HOT_WEAKER_THAN_SLA` | Acknowledged HOT tier (including unaligned tails when r=0 without synchronous coded staging) cannot satisfy the claimed unified arbitrary-failure SLA. |
| `E_QUORUM_UNAVAILABLE` | Required node or occupied-domain outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1) or uses an unsupported voter group size. |
| `E_STRIPE_TOO_LARGE` | Single-cell stripe width exceeds maximum mathematical/buffering limits; federate across multiple cells (N = M * N_cell). |
| `E_MIGRATION_ENOSPC` | Per-device/per-domain free capacity is below exact integer C_target = ceil_div(L, D_t*B_shard)*N_t*B_shard plus HOT/repair/delta reserves. |
| `E_APPEND_Q_INELIGIBLE` | Requested APPEND_Q or DROP_Q violates compact-stride logical-index equivalence (L <= min(D_s,D_t)*B_shard), nonzero removed-plane checks, or one of the 6 compatibility conditions; use immutable RESTRIPE. |
| `E_UNQUALIFIED_PROFILE` | Geometry is mathematically valid over GF(2^8) but lacks a cryptographically verified signed M-055 qualification manifest matching the exact deployment tuple. |
| `E_INVALID_INPUT` | Request violates strict schema validation (unknown enum, non-int/boolean/NaN/non-positive numeric field, malformed JSON, conflicting domain count/occupancy, or invalid shard_bytes). |
| `E_REPAIR_WINDOW_EXCEEDED` | Physical repair-time lower bound T_repair_min exceeds requested repair_window_sec. |
| `SLA_UNSATISFIABLE` | No valid geometry at the requested scale can satisfy the requested arbitrary failure tolerance F_any. |

---

## 8. All 11 Agent Anti-Patterns (Hard Prohibitions)

1. Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.
2. Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).
3. Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).
4. Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).
5. Never infer physical fault-domain independence or uniform occupancy from coordinate names without actual topology incidence & bin-packing proof.
6. Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).
7. Never claim fixed-width RAID-5 -> RAID-6 or DROP_Q is always metadata-only, zero-allocation, or Append-Q eligible (interior-axis stride shifts, multi-stripe DROP_Q & P relocation must be proven!).
8. Never promise zero migration headroom or zero lifecycle write amplification (always quote disjoint WA_lifecycle and exact integer per-device C_target).
9. Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.
10. Never equate COLD shard tolerance with end-to-end object durability when metadata/manifests/HOT use lower replication (always report F_cold, F_hot, F_metadata, and F_e2e separately!).
11. Never present an unsigned or unverified-signature manifest as production-qualified without cryptographically verifying M-055 compatibility/w6/qualification_profiles.json.

---

## 9. Deterministic Agentic Query CLI Examples (`--request-json` & Flags)

```bash
# 1. Community 4-node plain RAID-5 (3+1) with unequal drives (waterline math):
echo '{"edition":"community","storage_nodes":4,"drives_per_node":6,"node_capacities_tb":[1,10,10,10],"workload":"monorepo_forge"}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json

# 2. Enterprise 64-node Monorepo Forge across 8 racks (survive 1 full rack failure):
python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 64 --workload monorepo_forge --rack-count 8 --required-rack-failures 1 --json

# 3. Enterprise 1,025-node non-power-of-two fleet (128x8 + 1 spare or 16x64 + 1 spare):
python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 1025 --workload archive --objective capacity --json

# 4. Single-cell bin-packing contention trap (16 nodes, 4x4, racks [3,3,3,3,2,2] -> E_DOMAIN_OVERLOAD):
echo '{"edition":"enterprise","storage_nodes":16,"workload":"mixed","rack_occupancy":[3,3,3,3,2,2],"required_rack_failures":2,"requested_dimensions":2}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json

# 5. Verify multi-stripe DROP_Q rejection (8 RAID-6 -> 8 RAID-5 with 7*4 MiB > 6*4 MiB -> E_APPEND_Q_INELIGIBLE):
python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 8 --from-parities 2 --to-sides 8 --to-parities 1 --requested-fast-path DROP_Q --logical-bytes 29360128 --json
```

---

## 10. Pinned Normative Truth-Source SHA-256 Digests (`13` Governed Files)

| Normative Source File | SHA-256 Digest |
|---|---|
| `Docs/refactor/blueprint_stack.json` | `e5c05240f44b9abce2207905822fce7fb68ff7db665ad0107fe223727290d80f` |
| `Docs/refactor/00_Master_Refactor_Blueprint.md` | `0d4379741256dfcaf11f6de51d811897197713ca42b14a349df33b733fc0b495` |
| `Docs/refactor/01_Platform_Foundation_Blueprint.md` | `778ee1203b889c5f42dcc564f6a2783796195f26d7412f69db8ac2920c1a5c06` |
| `Docs/refactor/02_HA_Distributed_Storage_Blueprint.md` | `29c4ba5da9b9d975fc18225d47c4b521f0090bb1356d5aa7f0da7cb130841719` |
| `Docs/refactor/03_Performance_FastPath_Blueprint.md` | `ba885f1ef154e675d43dde951b935b64963d8e0e10508f56434974919436fc0c` |
| `Docs/refactor/04_Security_Hardening_Blueprint.md` | `80e46af71fa6f042fbce3597f591b7416a5123392a56977db06c3ebe7403a668` |
| `Docs/refactor/05_File_Version_Control_Blueprint.md` | `68188a7c31fd1d50c55b11cadfee970466e155339e78d9ac91e4a6a6616b150a` |
| `Docs/refactor/06_Monorepo_GitLab_Blueprint.md` | `b948ba4f5f8ed36c1c76b3acd3cec547bf7289e13cc32d34ce262c58d9ebe620` |
| `Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md` | `e3c62de119a9434e9f4ba53eb0f310f332e029287c01d450cf98f01c800fc217` |
| `Docs/refactor/specs/wire_and_ports_v2.md` | `ef8d85d228a847b7f847a4f7494bf74e0a15775a6960a1dc81fe0c957e614c04` |
| `Docs/refactor/specs/monorepo_gitlab_v21.md` | `bf41fbbc94ff4035740597910001452b8b67fe1e1007c8a66dcb77d38a6d0d6e` |
| `Docs/refactor/specs/verification_and_handoff_v2.md` | `fc665389d56459b8d7f300e180511275e74e0bb7f108d377cea626fec4e58d23` |
| `Docs/refactor/specs/hypercube_product_raid_v22.md` | `929d3c1004307d83bf68c8c035da307914ee27138c3b6a5aa9da2b838332e3db` |
