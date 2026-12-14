# HarnessFS v2.2 Blueprint Derived Truth Source: Agentic Topology Advisor

> **Mechanically Derived Truth Document (Zero-Drift Guarantee)**
> - Schema Version: `harnessfs.v2.2.topology_advisor.v1`
> - Machine-Readable Catalog: `Docs/refactor/Blueprint_Topology_Advisor_Truth.json`
> - **Pinned Catalog SHA-256**: `b811892f77e905b2a9c6e76fe94a99b8c669ef70960ab741a25352e868776ec6`
> - Deterministic Query CLI (matching C++ `HRAID-010` / `hfs topology recommend --json`): `python3 Docs/refactor/verify/advisor_query.py`
> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` fails closed on any 1-byte drift against the 13 pinned normative blueprint & spec sources.

---

## 1. How an AI Agent MUST Answer Topology Questions

When a user or automated planner asks *"With N nodes / D drives and workload/SLA characteristics X, what HarnessFS configuration is optimal?"*, an agent MUST follow this exact deterministic protocol:

1. **Check Mandatory Inputs First**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts — NEVER confuse total drives with independent hosts!), and `workload` (`archive | random_vm | monorepo_forge | sequential_media | nvme_rebuild_sensitive | extreme_durability | mixed`). If any mandatory input is missing, return **`NEEDS_INPUT`** — NEVER guess or fabricate an optimum.
2. **Invoke the Deterministic Enumerator**: Run `python3 Docs/refactor/verify/advisor_query.py --query ... --json` (or `hfs topology recommend --json` in shipped `hfs.cli.v2.1`) to enumerate the exact Pareto frontier (`binom(B-1, d-1) * 2^d` per cell exponent `B`), evaluate exact domain survival masks, and enforce all 14 mandatory rejection codes.
3. **Report Exact Guarantees & Residual Risks Honestly**: Always cite `F_any = prod(p_i+1) - 1` (NEVER total parity `P`), `R_repair = min_i(s_i - p_i)`, `WA_cold` vs `WA_lifecycle`, HOT-vs-COLD durability separation, Raft voter quorum independence, `qualification_status` (`QUALIFIED_CANDIDATE` vs `MATHEMATICAL_ONLY`), and the `input_digest` + `truth_json_sha256`.

---

## 2. Normative Mathematical Laws (Derived from `specs/hypercube_product_raid_v22.md`)

- **`finite_field`**: `GF(2^8) polynomial 0x11D, primitive alpha=0x02 (zero GF(2^16) needed whenever per-axis s_i <= 256)`
- **`efficiency_eta`**: `D / N_c = prod_{i=1}^d (1 - p_i / s_i)`
- **`wa_cold_full_stripe`**: `N_c / D = 1 / eta`
- **`d_min_and_stopping_set`**: `d_min = S_min = prod_{i=1}^d (p_i + 1)`
- **`f_any_guaranteed`**: `prod_{i=1}^d (p_i + 1) - 1 (NEVER advertise P = N_c - D!)`
- **`r_repair_min_reads`**: `min_{i=1..d} (s_i - p_i)`
- **`w_inplace_eliminated_by_hot_log`**: `prod_{i=1}^d (p_i + 1) = d_min`
- **`wa_lifecycle`**: `r + c * (N_c / (u * D)) + WA_GC + WA_meta`
- **`orthogonal_domain_survival`**: `Recoverable iff |A_i| <= p_i for all i`
- **`uneven_domain_bound`**: `sum_{j=1}^f c_j <= p_i (sorted descending slice counts across q domains)`
- **`multi_cell_federation`**: `N = M * N_cell (strict 2^K: M = 2^{K-B}, N_cell = 2^B; O(log_256 N) paged roster)`
- **`migration_min_target_bytes`**: `C_target >= ceil(L / (D_t * B_t)) * N_t * B_t (+ HOT/delta/repair reserves per device)`

---

## 3. Quick-Reference Verified Pareto Catalog (`2` to `1,048,576+` Storage Nodes)

| Storage Nodes | Edition | Balanced Recommendation | RAID Axes | Efficiency (`eta`) | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min-1`) | Min Repair Reads (`R_repair`) | Status | Multi-Cell / Federation Role |
|---:|---|---|---|---:|---:|---:|---:|---|---|
| 2 | community | `2` | `REP2` | `50.00%` | `2.000x` | `1` (`d_min=2`) | `1` | `QUALIFIED_CANDIDATE` | Community plain 1D |
| 3 | community | `3` | `5 (2+1 plain RAID-5)` | `66.67%` | `1.500x` | `1` (`d_min=2`) | `2` | `QUALIFIED_CANDIDATE` | Community plain 1D |
| 4 | community | `4` | `5 (3+1 plain RAID-5)` | `75.00%` | `1.333x` | `1` (`d_min=2`) | `3` | `QUALIFIED_CANDIDATE` | Community plain 1D |
| 8 | enterprise | `8` | `6` | `75.00%` | `1.333x` | `2` (`d_min=3`) | `6` | `QUALIFIED_CANDIDATE` | Single cell |
| 16 | enterprise | `4x4` | `6/6` | `25.00%` | `4.000x` | `8` (`d_min=9`) | `2` | `QUALIFIED_CANDIDATE` | Single cell |
| 32 | enterprise | `8x4` | `6/5` | `56.25%` | `1.778x` | `5` (`d_min=6`) | `3` | `QUALIFIED_CANDIDATE` | Single cell |
| 64 | enterprise | `8x8` | `6/6` | `56.25%` | `1.778x` | `8` (`d_min=9`) | `6` | `QUALIFIED_CANDIDATE` | Single cell |
| 128 | enterprise | `16x8` | `6/5` | `76.56%` | `1.306x` | `5` (`d_min=6`) | `7` | `QUALIFIED_CANDIDATE` | Single cell |
| 256 | enterprise | `16x16` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Single cell |
| 512 | enterprise | `2x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Strict 2^K multi-cell federation: 2 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 1,024 | enterprise | `4x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Strict 2^K multi-cell federation: 4 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 4,096 | enterprise | `16x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Strict 2^K multi-cell federation: 16 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 65,536 | enterprise | `256x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Strict 2^K multi-cell federation: 256 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |
| 1,048,576 | enterprise | `4096x(16x16)` | `6/6` | `76.56%` | `1.306x` | `8` (`d_min=9`) | `14` | `QUALIFIED_CANDIDATE` | Strict 2^K multi-cell federation: 4096 cells x 256 nodes (horizontal scale only; not cross-cell redundancy) |

### 3.1 Single-Cell 4,096-Node Mathematical Landmarks (Why Multi-Cell `64x(8x8)` Beats Monolithic `4^6` for Most Workloads)

| Single-Cell Geometry (4,096 nodes) | RAID Axes | Data (`D`) | Efficiency | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min`) | Min Repair Reads | Qualification |
|---|---|---:|---:|---:|---:|---:|---|
| `16x16x16` | `6/6/6` | 2,744 | `66.99%` | `1.493x` | `26` (`d_min=27`) | `14` | `MATHEMATICAL_ONLY` |
| `8x8x8x8` | `5/5/5/5` | 2,401 | `58.62%` | `1.706x` | `15` (`d_min=16`) | `7` | `MATHEMATICAL_ONLY` |
| `8x8x8x8` | `6/6/6/6` | 1,296 | `31.64%` | `3.160x` | `80` (`d_min=81`) | `6` | `MATHEMATICAL_ONLY` |
| `4x4x4x4x4x4` | `5/5/5/5/5/5` | 729 | `17.80%` | `5.619x` | `63` (`d_min=64`) | `3` | `MATHEMATICAL_ONLY` |

---

## 4. Non-Power-of-Two & Multi-Drive-Per-Host Inventory Playbook

| Physical Inventory | Honest Advisor Recommendation |
|---|---|
| `3 nodes` | Community plain 1D RAID-5 (2+1), 66.67% efficiency, F_any=1, R_repair=2 |
| `4 nodes` | Community plain 1D RAID-5 (3+1), 75.00% efficiency, F_any=1, R_repair=3 |
| `5..7 nodes` | No eligible 2^3 Enterprise cell; run Community 4-node RAID-5 + spares or expand to 8 nodes |
| `10 nodes` | 1 Enterprise 8-node cell (RAID-6 75% or RAID-5 87.5%) + 2 hot-spare nodes |
| `12 nodes` | 1 Enterprise 8-node cell + 4 spare/staging nodes |
| `24 nodes` | Generalized federation: 3 independent 8-node cells (3x8); strict 2^K: 16-node 4x4 cell + 8 spares |
| `96 nodes` | Generalized federation: 3x32-node cells (or heterogeneous 64+32 cells); strict 2^K: 64-node 8x8 cell + 32 spares |
| `4 nodes x 24 SSDs` | 4 independent host failure domains (NOT 96 hosts!); Community 4-node plain RAID-5 (3+1) with <=1 shard/host |

---

## 5. Workload & Characteristic Decision Matrix

| Workload | Default Objective | HOT Tier | Prefer | Avoid |
|---|---|---|---|---|
| `archive` | `capacity` | `REP2` | Wide 1D RAID-6 or efficient 2D (e.g. 8x8 5/5 or 16x16 5/5) maximizing eta | High-dimensional low-efficiency cubes (4^6) unless extreme durability is explicitly mandated |
| `random_vm` | `repair_locality` | `REP3` | Strong replicated HOT log (REP3) + bounded coldification + short local repair axis (min k_i <= 7) | In-place product parity updates or wide cross-rack repair axes |
| `monorepo_forge` | `balanced` | `REP3` | HOT metadata & small objects + immutable packed COLD extents in balanced 2D/3D cells (e.g. 8x8 5/5 or 5/6, 8x4 5/5) | Per-file enormous EC stripes or unbatched random small-object parity updates |
| `sequential_media` | `capacity` | Direct COLD bypass (`r=0`) | Direct full-stripe COLD bypass avoiding double HOT+COLD staging | Mandatory double staging through HOT log for aligned sequential writes |
| `nvme_rebuild_sensitive` | `repair_locality` | `REP3` | Short intra-rack local repair axis (s_i=4 or s_i=8 -> R_repair <= 6 or 7) to cap NVMe rebuild blast radius | Wide WAN or 16/32-wide 1D repair lines |
| `extreme_durability` | `durability` | `REP3` | Multi-D mixed RAID-5/6 (e.g. 8x8 6/6, 4x4x4 5/5/5, 8x8x8 5/5/5, or 8^4 5/5/5/5) paired with matching HOT SLA or explicit HOT/COLD durability split | Equating total parity count P to arbitrary failure tolerance or hiding REP2 HOT under high-D COLD SLA |
| `mixed` | `balanced` | `REP3` | Balanced 2D/3D cells (e.g. 4x4 5/5, 8x4 5/5, 8x8 5/5, 8x8 5/6) with Hot-Log->Cold-Hypercube batching | Single giant cell beyond 256-512 nodes when multi-cell federation isolates blast radius better |

---

## 6. Online Geometry Switching (`HFPT` v2.2: `RESTRIPE` vs. 6-Condition `APPEND_Q` / `DROP_Q`)

- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, axis width changes, domain remappings, and general fixed-width `RAID-5 <-> RAID-6`. Requires per-device target headroom `C_target >= ceil(L/(D_t*B_t))*N_t*B_t + reserves` (`E_MIGRATION_ENOSPC` otherwise), pins source/target/staging/delta roots in `HFGP` v2.1, and keeps Monorepo Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.
- **Strict 6-Condition `APPEND_Q`**: Legal ONLY when fixed-width RAID-5->6 retains the exact information tensor (removed planes provably canonical zero-padding/reserved), existing `P` is coefficient-compatible, retained shards are verified, ALL new `Q` and `Q-Q` intersections are generated, placement passes domain checks, and fresh target-bound `HFWR` v2.2 receipts are minted. Otherwise MUST reject with **`E_APPEND_Q_INELIGIBLE`** and fall back to `RESTRIPE`.

---

## 7. All 14 Mandatory Rejection Codes

| Rejection Code | Mandatory Trigger Condition |
|---|---|
| `E_EDITION_LIMIT` | Community edition exceeds 4 storage nodes (2..4 storage nodes only; use Enterprise for 8..unlimited 2^K). |
| `E_NOT_POWER_OF_TWO` | Requested Enterprise cell node count does not factor into valid 2^{b_i} power-of-two axes. |
| `E_EMPTY_AXIS` | Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2). |
| `E_GF_WIDTH` | Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8). |
| `E_DIMENSION_LIMIT` | Requested hypercube dimensions exceed v2.2 maximum (d > 6). |
| `E_DOMAIN_ALIAS` | Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch). |
| `E_DOMAIN_OVERLOAD` | Required domain failure removes sum_{j=1}^f c_j > p_i coordinate slices (e.g., 8 slices across 3 AZs = 3/3/2). |
| `E_NODE_COLOCATION` | Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA. |
| `E_HOT_WEAKER_THAN_SLA` | Acknowledged HOT replication (REP2/REP3) cannot satisfy the claimed unified arbitrary-failure SLA. |
| `E_QUORUM_UNAVAILABLE` | Required outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1). |
| `E_STRIPE_TOO_LARGE` | Single-cell stripe width exceeds qualified buffering/fanout profile; federate across multiple cells (N = M * N_cell). |
| `E_MIGRATION_ENOSPC` | Per-device/per-domain free capacity is below C_target = ceil(L/(D_t*B_t))*N_t*B_t plus HOT/repair/delta reserves. |
| `E_APPEND_Q_INELIGIBLE` | Fixed-width RAID-5->RAID-6 APPEND_Q changes nonzero systematic data planes or violates one of the 6 compatibility conditions; use immutable RESTRIPE. |
| `E_UNQUALIFIED_PROFILE` | Geometry is mathematically valid over GF(2^8) but exceeds the signed production qualification profile (requires T2+ qualification). |

---

## 8. All 11 Agent Anti-Patterns (Hard Prohibitions)

1. Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.
2. Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).
3. Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).
4. Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).
5. Never infer physical fault-domain independence from logical coordinate names without topology proof.
6. Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).
7. Never claim fixed-width RAID-5 -> RAID-6 is always metadata-only or always Append-Q eligible.
8. Never promise zero migration headroom or zero lifecycle write amplification (always quote WA_lifecycle and per-device C_target).
9. Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.
10. Never recommend a geometry from unmeasured theoretical IOPS/latency alone without workload & repair-window inputs.
11. Never present a mathematical-only geometry as production-qualified without matching signed compatibility/w6/qualification_profiles.json.

---

## 9. Deterministic Agentic Query CLI Examples

```bash
# 1. Community 4-node plain RAID-5 (3+1):
python3 Docs/refactor/verify/advisor_query.py --query --edition community --nodes 4 --drives-per-node 6 --workload monorepo_forge --json

# 2. Enterprise 64-node Monorepo Forge across 8 racks (survive 1 full rack failure):
python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 64 --workload monorepo_forge --rack-count 8 --required-rack-failures 1 --json

# 3. Enterprise 4,096-node hyperscale fleet (multi-cell federation vs capacity/durability):
python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 4096 --workload archive --objective capacity --required-any-failures 3 --json

# 4. Uneven 3-AZ trap detection (8 slices across 3 AZs = 3/3/2 -> E_DOMAIN_OVERLOAD):
python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 8 --workload mixed --az-count 3 --required-az-failures 1 --json

# 5. Verify online switch eligibility (8 RAID-5 -> 8 RAID-6 APPEND_Q with nonzero removed planes -> E_APPEND_Q_INELIGIBLE):
python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 8 --from-parities 1 --to-sides 8 --to-parities 2 --requested-fast-path APPEND_Q --logical-bytes 10737418240 --json
```

---

## 10. Pinned Normative Truth-Source SHA-256 Digests (`13` Governed Files)

| Normative Source File | SHA-256 Digest |
|---|---|
| `Docs/refactor/blueprint_stack.json` | `e5c05240f44b9abce2207905822fce7fb68ff7db665ad0107fe223727290d80f` |
| `Docs/refactor/00_Master_Refactor_Blueprint.md` | `2c32fdfaf25e4ef89130d0dcf49b59bbec47a78a32a9f4d6ebb92aab2704a0a6` |
| `Docs/refactor/01_Platform_Foundation_Blueprint.md` | `12685b60eb3dabaf45c85edd357729e3bbf9e9070758a66f0d75340ba9fa1d39` |
| `Docs/refactor/02_HA_Distributed_Storage_Blueprint.md` | `03eb31b4e78e28389f0f5a1efb54992b24a296fffa283db5fb247d8e27765fc2` |
| `Docs/refactor/03_Performance_FastPath_Blueprint.md` | `2f71012a18460a5e671ac838e610538d5b8a21a333ee38c5ea48a48e842a9013` |
| `Docs/refactor/04_Security_Hardening_Blueprint.md` | `258f1798c13c93f729932940b3af355cb761fee908668746e2267e8b89aa3d17` |
| `Docs/refactor/05_File_Version_Control_Blueprint.md` | `ee20993a5b17e0c75a1c68f693b7f7de2d46a4a861abc0af047880e48f153780` |
| `Docs/refactor/06_Monorepo_GitLab_Blueprint.md` | `732b389d398708cd5021cf1891939c96578e6af8743fe6442e3b9284cb11e180` |
| `Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md` | `76b3884739347c03243006caae139e115ce477edfc9fda8aeb09398f1d3df30b` |
| `Docs/refactor/specs/wire_and_ports_v2.md` | `d9c24735b27b18e31383147a52bd93b940ff0688ad892e9af2b13d8667939089` |
| `Docs/refactor/specs/monorepo_gitlab_v21.md` | `86c6e7e3bf2fd6e161c6eadb890ae13041da1e7904a092ae5ebd25c08b80d194` |
| `Docs/refactor/specs/verification_and_handoff_v2.md` | `81723c025ac2d76670858456c361b8268f5c887285670bb683376d4cf027bc2c` |
| `Docs/refactor/specs/hypercube_product_raid_v22.md` | `0d51ee71773b0ad9a3aaf94f4e975588180138fe1d31f1dd5ad7aeafee813b94` |
