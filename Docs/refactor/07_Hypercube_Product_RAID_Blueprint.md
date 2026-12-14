# HarnessFS v2.2 Hypercube Product RAID & Agentic Topology Advisor Leaf Blueprint

```yaml
blueprint_id: raid
role: leaf
same_name_gantt: 07_Hypercube_Product_RAID_Gantt.md
stable_id_pattern: "^HRAID-\\d{3}$"
```

> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `git`); consumes cross-domain capabilities exclusively via `plt#PLT-011` / `plt#PLT-013` DI ports (`0` sibling leaf links). Pre-harvest items (`HRAID-001..011`, `T0`) execute standalone non-shipped contract/property harnesses; live `T1` KVM crash-cutpoint/upgrade acceptance runs in `PLT-016`; live `T2`/`T2+` bare-metal Product-RAID scale & fault qualification executes post-harvest in `HRAID-012`.
> Normative mathematical, wire, switching, federation, and verification specification: `Docs/refactor/specs/hypercube_product_raid_v22.md` & `Docs/refactor/specs/wire_and_ports_v2.md`.
> Mechanically derived Agentic Topology Advisor Truth Source: `Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}` & `Docs/refactor/verify/advisor_query.py`.

## Checklist

- [ ] [HRAID-001] Product Geometry Descriptor (`HFPR` 36 B), Disjoint Logical/Physical Indexing & Edition Policy
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: include/harnessfs/raid/geometry/, src/raid/geometry/, tests/cpp/raid/geometry/, verify/gates/HRAID-001.sh
  - oracle: verify/gates/HRAID-001.sh
  - tier: T0
  - budget: loc<3300
  - est_loc: 2200
  - estimate_basis: HFPR 36 B codec/validator, disjoint data_index vs flat_index + B_shard naming, checked wide arithmetic for D/N_c/d_min/R_repair & edition boundary checks (~2200 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-ISAL]
  - capability: [format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Implement `HFPR` v2.2 (`36 B` payload / `52 B` framed, `geometry_id = BLAKE3("HFPR-v2.2\0" || payload)`, admissible `B_shard in {4KiB..16MiB}`) and **strictly separate** logical systematic indexing `data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j` (`0 <= x_i < k_i`) from physical tensor indexing `flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j` (`0 <= y_i < s_i`, resolving `V22-GRILL-R2-03`!); enforce `1 <= d <= 6`, `s_i = 2^{b_i} <= 256`, `p_i in {1, 2}`, **`k_i <= 255` for RAID-5 (`p=1`)** and **`k_i <= 254` for RAID-6 (`p=2`)** (`V22-GRILL-R2-01`), reject `s_i = 2, p_i = 2` (`E_EMPTY_AXIS`), label `s_i = 2, p_i = 1` as replication axis, and preserve Community `2..4`-node plain RAID-5 (`3+1`/`2+1`, default assigned pre-`M-050` in `PLT-004`/`PERF-005`/`HA-003`) + legacy `5..7`-node Enterprise 1D EC continuity; compute exact `eta = D/N_c`, `WA_cold = N_c/D`, `d_min = S_min = prod(p_i+1)`, `F_any = d_min - 1`, and `R_repair = min_i(s_i - p_i)`.
  - verification: Standalone `T0` suite (`R-08`, `R-09`) validates golden positive/negative `HFPR` vectors, `(0,1) -> data_index=3, flat_index=4` on `4x4` RAID-5, `(256,1)` (`k=255`) & `(256,2)` (`k=254`), checked overflow rejection, and exact metrics for `4^6` (`5.619x`), `8^4` RAID-5 (`1.706x`), `8^4` RAID-6 (`3.160x`), and `16^3` RAID-6 (`1.493x`).

- [ ] [HRAID-002] Dedicated `uint16_t` `ProductAxisMatrixV22` Commutative `GF(2^8)` (`0x11D`, `alpha=0x02`) Tensor Encoder & ISA-L SIMD Backend
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001]
  - owned_paths: include/harnessfs/raid/codec/, src/raid/codec/, tests/cpp/raid/codec/, verify/gates/HRAID-002.sh
  - oracle: verify/gates/HRAID-002.sh
  - tier: T0
  - budget: loc<3900
  - est_loc: 2700
  - estimate_basis: dedicated uint16_t ProductAxisMatrixV22 (prohibiting legacy uint8_t/36B codec ABI narrowing), pure SIMD XOR k<=255, cached ISA-L GF(2^8) k<=254, portable-vs-SIMD differential & 720-order 6D commutativity tests (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the `ErasureCodecPort` (`PLT-013`) multi-dimensional systematic product-code encoder strictly over `GF(2^8)` (`0x11D`, `alpha = 0x02`, zero `GF(2^16)` required!) using a dedicated Wave-6 `ProductAxisMatrixV22` with checked **`uint16_t`** dimensions (`<= 256`), dynamically sized aligned coefficient tables, and bounded decoding scratch space—explicitly prohibiting narrowing through legacy `include/harnessfs/codec/codec.hpp:68` (`uint8_t rows` wraps `256` to `0`, `V22-GRILL-R2-02`!); use pure SIMD XOR for RAID-5 (`1 <= k_i <= 255`) and Intel ISA-L `ec_init_tables`/`ec_encode_data` cached by `(field_id=1, k_i, p_i)` for RAID-6 (`2 <= k_i <= 254`); encode axes `0..d-1` sequentially including mandatory parity-of-parity intersections (`PP/QP/PQ/QQ` and higher-order intersections) with deterministic zero-padding of tail `D*B_shard - L`.
  - verification: Standalone `T0` suite (`R-01`, `R-02`, `R-03`) proves `0x02` generates all 255 nonzero `GF(2^8)` elements, 100% byte-exact portable vs ISA-L equivalence across `(256,1)` (`k=255`) and `(256,2)` (`k=254`), and identical outputs across all `6! = 720` axis encoding permutations on mixed 6D tensors.

- [ ] [HRAID-003] Deployed-Decoder Peeling Engine, Full-Contract Residual-Rank Solver & Scoped Minimum-Read Repair Scheduler
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]
  - owned_paths: include/harnessfs/raid/repair/, src/raid/repair/, tests/cpp/raid/repair/, verify/gates/HRAID-003.sh
  - oracle: verify/gates/HRAID-003.sh
  - tier: T0
  - budget: loc<3900
  - est_loc: 2700
  - estimate_basis: iterative axis peeling decoder, full-contract GF(2^8) residual rank solver (<=64 unknowns, consistency + digest verify), non-count read-cancellation certificate, scoped R_repair & T_repair_min scheduler (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement iterative multi-axis line peeling plus the full-contract bounded residual `GF(2^8)` linear solver (`max_unknowns <= 64`, constructing reduced parity-check system `H_res * u = s_res`, deterministic pivoted elimination, full-column-rank check, overdetermined consistency check, post-decode `shard_leaf` + `logical_content_digest` verification, and typed `RECOVERED | UNRECOVERABLE_RANK_DEFICIENT | SOLVER_LIMIT_EXCEEDED | DIGEST_MISMATCH` outcomes, `V22-GRILL-R2-04/05`); enforce non-count-based read cancellation (cancelling hedged reads ONLY on verified systematic reads, peeling completion, or full-rank decoding certificate — NEVER on shard count `== D`, `V22-GRILL-R2-06`); implement locality-aware single-symbol repair reporting `(R_theoretical_min, R_selected_axis, actual_io_reads)` separately (`V22-GRILL-R2-08`) and repair-time lower-bound telemetry `T_repair_min` (`V22-GRILL-R2-09`).
  - verification: Standalone `T0` suite (`R-04`, `R-05`) exhaustively evaluates all `196,860` nonempty erasure masks on `4x4` (5/5, 5/6, 6/6) & `2x2x2`, proves `4x4` RAID-6/6 surviving `(0,0),(1,1),(2,3),(3,2)` (`det=0x05`) recovers ONLY when residual solver is enabled while diagonal `(0,0),(1,1),(2,2),(3,3)` (`det=0`) returns `UNRECOVERABLE_RANK_DEFICIENT`, and verifies exact `R_repair` & `T_repair_min`.

- [ ] [HRAID-004] Immutable Product Stripe Layout (`HFPX` 368 B / `HFPC`), Merkle Trees & Freshness-Bound Receipts (`HFWR` v2.2 260 B)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]
  - owned_paths: include/harnessfs/raid/layout/, src/raid/layout/, tests/cpp/raid/layout/, verify/gates/HRAID-004.sh
  - oracle: verify/gates/HRAID-004.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: HFPX 368 B (authority_epoch + allocation_gen + HFPC packed container index), canonical BLAKE3 Merkle/placement trees, complete N_c HFWR v2.2 260 B verification & root-only Raft publication (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Implement `HFPX` v2.2 (`368 B` payload / `384 B` framed) binding `container_kind` (`1=SINGLE_OBJECT | 2=PACKED_CONTAINER_HFPC`), `authority_epoch`, `allocation_gen` (`V22-GRILL-R2-29`), `packed_index_root` (`V22-GRILL-R2-12`), `logical_content_digest`, `shard_merkle_root`, `placement_root`, and certified `membership_root`; implement `HFWR` v2.2 (`260 B`, dispatched strictly on `major=2, minor=2, len=260`, rejecting legacy v2.1 `264 B` fail closed!) enforcing exact `axis_coordinates <-> flat_index` match, live `allocation_gen`/`authority_epoch` freshness via `layout_digest`, certified placement/incarnation/nonrevoked signer match, Merkle inclusion, and **mandatory complete `N_c` distinct receipts before publication** (`0` degraded publication, `V22-GRILL-R2-13`, committed via bounded `<= 1 KiB` `receipt_merkle_root` in Raft while full receipts persist in paged storage, `V22-GRILL-R2-35`).
  - verification: Standalone `T0` suite (`R-09`) validates ordered-schema golden vectors, rejects duplicate-coordinate inflation, interrupted-staging stale `allocation_gen` replays, legacy v2.1 `HFWR` frames, and under-protected publication attempts.

- [ ] [HRAID-005] Orthogonal Fault-Domain Axis Mapper & Actual-Occupancy Survival Verifier (`|A_i| <= p_i`, `sum c_j <= p_i`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-003, HRAID-004]
  - owned_paths: include/harnessfs/raid/placement/, src/raid/placement/, tests/cpp/raid/placement/, verify/gates/HRAID-005.sh
  - oracle: verify/gates/HRAID-005.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2450
  - estimate_basis: Cartesian axis-to-domain placement resolver, actual-occupancy uneven slice bound sum_{j=1}^f c_j <= p_i verifier (Community + Enterprise), deployed-decoder mask evaluator & voter-domain quorum check (~2450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the `PlacementResolverPort` (`PLT-013`) orthogonal fault-domain axis mapper binding logical coordinates `(y_0..y_{d-1})` to authenticated physical `(node_id, device_uuid, domain_path_digest)` targets across BOTH Community and Enterprise (`V22-GRILL-R2-41`); enforce whole-domain survival (`|A_i| <= p_i`) and exact **actual-occupancy** uneven domain bound `sum_{j=1}^f c_j <= p_i` (`0 <= f <= q`, catching BOTH `8` across `3` AZs = `3/3/2` AND uneven `8` across `4` racks = `5/1/1/1`, never fabricating uniform distribution!, `V22-GRILL-R2-42`); evaluate nonseparable scenario masks strictly against the **deployed decoder profile** (`V22-GRILL-R2-04`); enforce same-host anti-colocation (`E_NODE_COLOCATION`), correlated rack/ToR alias rejection (`E_DOMAIN_ALIAS`), and actual Raft voter-group survival under every required domain outage (`E_QUORUM_UNAVAILABLE`, `V22-GRILL-R2-44`).
  - verification: Standalone `T0` suite (`R-07`) proves `4x4x4` (`5/6/5`) survives simultaneous 1 rack + 2 power + 1 AZ slice losses, rejects `3/3/2` AZ overload, rejects uneven `5/1/1/1` rack overload, rejects Community `2`-AZ `1`-AZ-loss, rejects same-host multi-SSD colocation, and revalidates after disk replacement.

- [ ] [HRAID-006] Hot-Log to Cold-Hypercube Batching, `HFPC` Packed Container Liveness & 3-Layer Durability Honesty
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-004, HRAID-005]
  - owned_paths: include/harnessfs/raid/coldify/, src/raid/coldify/, tests/cpp/raid/coldify/, verify/gates/HRAID-006.sh
  - oracle: verify/gates/HRAID-006.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: Hot-Log coalescer to single-object HFPX & authenticated HFPC packed containers, direct sequential bypass (w/ tail protection), disjoint-fraction WA_lifecycle telemetry & 3-layer durability enforcement (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Wire immutable HOT-Log coalescing into single-object `HFPX` (`container_kind=1`) and authenticated **`HFPC` packed containers** (`container_kind=2`, binding `packed_index_root` with independent extent resolution, verification, and shared-stripe reference counting, `V22-GRILL-R2-12`) with complete `N_c`-receipt publication—eliminating `d_min = prod(p_i+1)` foreground product RMW; support direct full-stripe COLD bypass for aligned sequential writes while explicitly protecting unaligned tails (`V22-GRILL-R2-43`); emit exact disjoint-fraction `WA_lifecycle = h*r + (b/u_b + c/u_c)*(N_c/D) + WA_GC + WA_meta` telemetry (`V22-GRILL-R2-11`); enforce **3-layer durability honesty** separating `F_cold`, `F_e2e = min(F_cold, F_manifest_history, F_locator_metadata, F_hot_unflushed)`, and online availability (`V22-GRILL-R2-10`), rejecting `E_HOT_WEAKER_THAN_SLA` whenever HOT (including `r=0` without explicit synchronous coded staging!) is weaker than a claimed unified SLA.
  - verification: Standalone `T0` suite (`R-06`) proves 4 KiB random writes incur `0` foreground product RMWs, `HFPC` packed extents resolve/retire cleanly without cross-object corruption, `WA_lifecycle` never double-counts bypassed bytes, and `F_e2e` accurately caps object durability at metadata/HOT tolerance.

- [ ] [HRAID-007] Unlimited `2^K` Multi-Cell Federation Coordinator (`N = M * N_cell`), Honest Paged Roster & Ownership-Scoped GC Barrier
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-005]
  - owned_paths: include/harnessfs/raid/federation/, src/raid/federation/, tests/cpp/raid/federation/, verify/gates/HRAID-007.sh
  - oracle: verify/gates/HRAID-007.sh
  - tier: T0
  - budget: loc<4000
  - est_loc: 2800
  - estimate_basis: <=64 KiB fanout-256 paged hierarchical roster (explicit cold vs warm hop bounds & u64 cell-scoped IDs), 3/5-voter Federation Directory + per-cell Placement Authorities & ownership-scoped / cross-cell vector GC barriers (~2800 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-BLAKE3]
  - capability: [platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement the copy-on-write paged hierarchical roster (`Federation Root -> Cell Directory [depth ceil(log_256 M)] -> Cell Roster Root -> Domain Page -> Node Page -> Device Record`, immutable `<= 64 KiB` pages, fanout `<= 256`, `uint64_t` cell-scoped IDs) with honest cold (`4 + ceil(log_256 M)` hops) vs warm digest-cached (`<= 2` hops) lookup telemetry (`V22-GRILL-R2-25`); implement Multi-Cell Federation (`N = M * N_cell`, strict `2^K` and generalized sums of qualified `2^B` cells) coordinating small 3/5-voter Federation Directory, Sharded Namespace Authorities, and per-cell Placement Authorities with strict single-canonical-owner fencing and **ownership-scoped GC barriers** (plus certified cross-cell vector-watermark barriers for `CELL_MOVE`, never comparing Raft indices across independent groups!, `V22-GRILL-R2-22`); prevent federation from claiming cross-cell failure durability without separate cross-cell DR.
  - verification: Standalone `T0` suite (`R-13`) benchmarks both cold (`5..6` hops) and warm (`<= 2` hops) paged roster lookups across `1,024` to `1,048,576` simulated devices, verifies single-owner fencing & cross-cell vector GC barriers, and rejects dual-owner namespace ranges.

- [ ] [HRAID-008] Crash-Safe Online Transition Engine (`HFPT` 400 B 9-Phase Transition Table, Range Reservations & Federation-Linearized `CELL_MOVE`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-006, HRAID-007]
  - owned_paths: include/harnessfs/raid/transition/, src/raid/transition/, tests/cpp/raid/transition/, verify/gates/HRAID-008.sh
  - oracle: verify/gates/HRAID-008.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3150
  - estimate_basis: HFPT 400 B 9-phase (0..8) explicit transition-graph engine, atomic S0+delta fence, replay-before-verify, range reservation_token, Federation-Directory 0x0323 CELL_MOVE linearization & physical-layout HFGP v2.1 retirement (~3150 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement `HFPT` v2.2 (`400 B` payload / `416 B` framed, binding `target_cell_uuid`, `reservation_token`, `directory_epoch`) and the 9-phase (`0:PLANNED -> 1:PINNED_AND_FENCED -> 2:COPYING -> 3:DRAIN_AND_REPLAY -> 4:VERIFIED_FINAL -> 5:COMMITTED -> 6:RETIRING -> 7:DONE | 8:ABORTED`) **explicit transition-table** engine (zero numeric `phase >= k` checks!, `V22-GRILL-R2-17..21`): serialize competing plans via non-overlapping Raft range reservations (`reservation_token`), atomically install `S0` pin + delta capture fence in one Raft commit (prohibiting log compaction past `S0`), stage unreferenced target stripes while live writes remain on authoritative source (so pre-commit `ABORTED` is 100% lossless!), fence writers & replay through `S1` **BEFORE** `VERIFIED_FINAL`, commit intra-cell cutover via `0x0304` and cross-cell `CELL_MOVE` strictly via **Federation Directory `0x0323 cell_move_commit`** (requiring `{9,10,11}` + `DestinationReadyCert`), enforce checked-integer per-device headroom `stripes_t = (L + D_t*B_shard - 1) // (D_t*B_shard)` (`V22-GRILL-R2-52`), and retire source physical layouts strictly via `HFGP` v2.1 `purpose_tag=6` (`GC_ERASE_V21_PHYSICAL_LAYOUT`, `V22-GRILL-R2-23`) preserving Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID`.
  - verification: Standalone `T0` crash-matrix suite (`R-10`, `R-12`) injects crashes at every phase `0..7` including competing-plan races, uncertain Raft CAS, mid-copy disk replacement, and `CELL_MOVE` directory cutover, proving `0` silent corruption, `0` write-loss windows, `0` premature source deletions, and byte-identical Forge/snapshot reads.

- [ ] [HRAID-009] Compact-Stride & Relocation-Safe 6-Condition `APPEND_Q` / `DROP_Q` Validator & Multi-Axis `P`/`Q`/`Q-Q` Mapper
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-008]
  - owned_paths: include/harnessfs/raid/append_q/, src/raid/append_q/, tests/cpp/raid/append_q/, verify/gates/HRAID-009.sh
  - oracle: verify/gates/HRAID-009.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2350
  - estimate_basis: compact-stride logical-index equivalence checker (outermost axis vs interior shift), injective source->target shard relocation mapper (counting shifted P/PP + new Q/Q-Q + DROP_Q zero-shard synthesis), fresh HFWR receipts & differential tests (~2350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the strict compact-stride & relocation-safe 6-condition `APPEND_Q` / `DROP_Q` validator (`V22-GRILL-R2-14/15/16`): prove every live logical byte `[0..L)` maps to the identical `(x_0..x_{d-1})` systematic coordinate and byte offset (rejecting interior-axis stride shifts like `4x4` axis-0 `5/5 -> 6/5` and distinguishing unused padding from genuine zero user data!); derive the exact injective `source_flat -> target_flat` shard-relocation map budgeting physical allocation for ALL relocated `P`/`PP` shards AND newly generated `Q`/`Q-Q` planes (and for `DROP_Q`, budgeting `P` coordinate relocation + certified canonical zero-record representation rather than assuming zero allocation!); mint fresh index-bound `shard_leaf` Merkle trees, bumped `allocation_gen`, and all `N_c` target-bound `HFWR` v2.2 receipts; reject explicitly requested ineligible `APPEND_Q` or `DROP_Q` with `E_APPEND_Q_INELIGIBLE` (fallback `RESTRIPE`).
  - verification: Standalone `T0` suite (`R-11`) verifies outermost-axis zero-padded `APPEND_Q` produces byte-identical outputs to fresh full-stripe RAID-6, rejects interior-axis compact-stride shifts and nonzero removed planes with `E_APPEND_Q_INELIGIBLE`, and verifies exact relocation shard budgets on `4x4` `5/5 -> 6/6` and `8` `6 -> 5` `DROP_Q`.

- [ ] [HRAID-010] Deterministic Topology Advisor Engine (`hfs topology --request-json`) & Mechanically Derived Blueprint Truth Source Maintenance
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009]
  - owned_paths: include/harnessfs/raid/advisor/, src/raid/advisor/, tests/cpp/raid/advisor/, Docs/refactor/verify/advisor_query.py, Docs/refactor/Blueprint_Topology_Advisor_Truth.md, Docs/refactor/Blueprint_Topology_Advisor_Truth.json, verify/gates/HRAID-010.sh
  - oracle: verify/gates/HRAID-010.sh
  - tier: T0
  - budget: loc<4300
  - est_loc: 3000
  - estimate_basis: C++ Pareto-frontier topology enumerator sharing versioned --request-json schema with owned Docs/refactor/verify/advisor_query.py & derived Blueprint_Topology_Advisor_Truth.{md,json} (V22-GRILL-R2-68), signed qualification verification, waterline unequal-capacity math, bounded DP non-2^K partitions & repair-time checks (~3000 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, B3-V33]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the deterministic C++20 topology advisor engine sharing the exact versioned `--request-json` schema and outputs with `Docs/refactor/verify/advisor_query.py` and derived `Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}` (`V22-GRILL-R2-37..55, 68`): strict pre-coercion input validation & `NEEDS_INPUT`; symmetry-reduced bounded enumeration for `B <= 16` + full quotient/remainder & bounded-DP heterogeneous non-`2^K` partitions (`1,025 = 128x8+1`, `96 = 64+32`, legacy `5..7` Enterprise path); waterline unequal-capacity fleet efficiency `usable_logical_tb / total_raw_tb`; actual-occupancy domain & voter-quorum verification across BOTH Community and Enterprise; repair-time lower bound `T_repair_min`; exact integer ceiling division for migration headroom; 6-condition `CONDITIONAL_NEEDS_STRIPE_PROOF` switch planner propagating rejections to top-level status; all 14+ mandatory rejection codes & 11 anti-pattern guards; fail-closed verification of signed `M-055` `compatibility/w6/qualification_profiles.json` (never fabricating `QUALIFIED_CANDIDATE` without a verified signed manifest!).
  - verification: Standalone `T0` parity suite (`R-15`) proves byte-identical recommendations, full unpruned rankings, rejection codes, and derived Truth JSON/MD regeneration between C++ `src/raid/advisor/` and `Docs/refactor/verify/advisor_query.py` across 80+ adversarial queries.

- [ ] [HRAID-011] Pre-Harvest Product-RAID Mathematical, Wire, Crash & Advisor-Parity Verification Gate (`R-01..R-15`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, HRAID-003, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009, HRAID-010]
  - owned_paths: tests/w6/raid/unit/, verify/gates/HRAID-011.sh
  - oracle: verify/gates/HRAID-011.sh
  - tier: T0
  - budget: loc<3400
  - est_loc: 2250
  - estimate_basis: consolidated T0 pre-harvest verification harness executing actual R-01..R-15 oracles (196,860 masks, 720 6D orders, residual rank witnesses, compact-stride APPEND_Q/DROP_Q, sparse 65,536 opcodes, model_w6_certificate.json & advisor truth regeneration) under ASan/UBSan/TSan (~2250 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL, B3-V33]
  - capability: [cluster-test-harness, product-raid-topology]
  - deliverables: Consolidate standalone `T0` verification executing real mathematical, wire, crash, and advisor oracles covering `R-01..R-15` (GF(2^8) 255-element cycle, portable-vs-ISA-L `(256,1)` & `(256,2)`, all 720 6D encoding orders, all 196,860 exhaustive `4x4`/`2x2x2` masks + residual-rank `det=0x05`/`det=0` witnesses, `R_repair`/`T_repair_min`, `HFPC` packed liveness, `3/3/2` & `5/1/1/1` domain overload, 9-phase `HFPT` crash matrix + `CELL_MOVE`, compact-stride `APPEND_Q`/`DROP_Q`, cold/warm `1M`-device paged roster, sparse 65,536 opcode table, C++/Python advisor byte-exact regeneration, and `model_w6_certificate.json`) under ASan+UBSan+TSan before `PLT-016` harvest composition.
  - verification: `verify/gates/HRAID-011.sh` passes 100% (`T0`, offline, deterministic, `0` sanitizer errors) with zero sibling `leaf -> leaf` include/link edges.

- [ ] [HRAID-012] Post-Harvest Live Bare-Metal Product-RAID Scale, Online Switching, Multi-Cell & `T2`/`T2+` Qualification Suite (`R-16`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-015, plt#PLT-016, plt#PLT-018, HRAID-011]
  - owned_paths: tests/w6/raid/live/, verify/gates/HRAID-012.sh
  - oracle: verify/gates/HRAID-012.sh
  - tier: T2
  - budget: loc<3900
  - est_loc: 2700
  - estimate_basis: live bare-metal hfsd+hfs Community 4-node plain RAID-5 + Enterprise T2/T2+ 8/16/64/multi-cell online d-D & RAID-5<->6 switching, v2.0->v2.2 upgrade & correlated domain faults (~2700 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-RAFT, EXT-ISAL, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli, product-raid-topology]
  - deliverables: Execute live shipped `hfsd`+`hfs` (`PLT-016`) bare-metal qualification across: (1) Community 4-node plain 1D RAID-5 (`3+1`) single-node failure & rebuild non-regression; (2) live `v2.0 -> v2.2` rolling upgrade + monotonic `0x0083` feature activation; (3) Enterprise `T2`/`T2+` physical multi-node cells (`8` RAID-5 <-> RAID-6, `16` `4x4` 5/5 <-> 5/6 <-> 6/6, `64` `8x8` <-> `4x4x4`, and multi-cell federation + `CELL_MOVE`) exercising live `hfs topology recommend --request-json --json` -> `hfs topology switch` (`RESTRIPE` + proven `APPEND_Q` + `DROP_Q`) under `dm-flakey` power cuts, correlated rack/AZ slice outages, and concurrent Monorepo Forge commits & FUSE workspace reads; (4) Entitlement Continuity Law test proving expired licenses never disrupt existing writes, 1-for-1 disk replacement, or shrink; strictly exit `77` (`UNQUALIFIED_ENV`, never `0`) outside qualified `T2`/`T2+` hardware labs.
  - verification: Signed `T2`/`T2+` receipts confirm `0` data loss, `0` silent corruption, `0` premature source deletions, byte-identical Forge `BlobCID`/`VersionID`/`CommitID` across live restripes, measured single-disk repair reads `(R_theoretical_min, R_selected_axis, actual_io_reads)`, and `0` exit-`0` skips outside qualified labs.

## Decisions

- DECIDE product_raid_over_k_of_2k_bft=gf256_product_raid_plus_small_raft_plus_multi_cell_federation because separating data durability (commutative `GF(2^8)` `d`-D `{RAID-5, RAID-6}` product codes with dedicated `uint16_t` `ProductAxisMatrixV22`), metadata consensus (3/5-voter Raft groups), and unbounded `2^K` scale (Multi-Cell Federation `N = M * N_cell` with paged rosters & ownership-scoped GC) eliminates `O(2^K/K)` write amplification, `GF(2^16)` complexity, and FROST/BFT consensus overhead while delivering customer-configurable `1..6`D RAID-5/6 switching and mathematically exact `d_min = S_min = prod(p_i+1)` & `R_repair = min_i(s_i - p_i)` guarantees.
- DECIDE online_switching_default=immutable_hfpt_restripe_with_compact_stride_6cond_append_q because fixed-width RAID-5 (`s-1`) to RAID-6 (`s-2`) shifts compact strides on interior axes and moves P/PP coordinates on all upgraded axes; immutable 9-phase `HFPT` (`400 B`, range-reserved, replay-before-verify, Federation-Directory `CELL_MOVE`, physical-layout `HFGP` v2.1 retirement `purpose_tag=6`) guarantees zero corruption across all crash cutpoints, while `APPEND_Q`/`DROP_Q` are admitted strictly when compact-stride logical invariance, injective relocation budgets, and all 6 certified conditions are proven.
- DECIDE derived_advisor_truth_source=byte_exact_mechanical_derivation_with_signed_manifest_gate because hand-maintained recommendation tables drift and fabricated qualification badges mislead operators; owning `advisor_query.py` and `Blueprint_Topology_Advisor_Truth.{md,json}` in `HRAID-010`, verifying byte-exact regeneration in `verify_v22_blueprint.py`, and failing closed without signed `M-055` qualification provenance guarantees zero-drift, reproducible agentic recommendations.
