# HarnessFS v2.2 Hypercube Product RAID & Agentic Topology Advisor Leaf Blueprint

```yaml
blueprint_id: raid
role: leaf
same_name_gantt: 07_Hypercube_Product_RAID_Gantt.md
stable_id_pattern: "^HRAID-\\d{3}$"
```

> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `git`); consumes cross-domain capabilities exclusively via `plt#PLT-011` / `plt#PLT-013` DI ports (`0` sibling leaf links). Pre-harvest items (`HRAID-001..011`, `T0`) execute standalone non-shipped contract/property harnesses; live multi-node `hfsd`+`hfs` Product-RAID switching & fault qualification executes post-harvest in `PLT-016` and `HRAID-012` (`T2`/`T2+`).
> Normative mathematical, wire, switching, federation, and verification specification: `Docs/refactor/specs/hypercube_product_raid_v22.md` & `Docs/refactor/specs/wire_and_ports_v2.md`.
> Mechanically derived Agentic Topology Advisor Truth Source: `Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}` & `Docs/refactor/verify/advisor_query.py`.

## Checklist

- [ ] [HRAID-001] Product Geometry Descriptor (`HFPR` 36 B), Canonical Tensor Indexing & Community 4-Node Plain RAID-5 vs Enterprise `2^K` Policy
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: include/harnessfs/raid/geometry/, src/raid/geometry/, tests/cpp/raid/geometry/, verify/gates/HRAID-001.sh
  - oracle: verify/gates/HRAID-001.sh
  - tier: T0
  - budget: loc<3200
  - est_loc: 2150
  - estimate_basis: HFPR 36 B codec/validator, checked wide arithmetic for D/N_c/d_min/R_repair, canonical axis-0-fastest v(x) indexing & Community 4-node plain RAID-5 (3+1) vs Enterprise 2^K policy tests (~2150 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-ISAL]
  - capability: [format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Implement `HFPR` v2.2 (`36 B` payload / `52 B` framed, `geometry_id = BLAKE3("HFPR-v2.2\0" || payload)`) encoding/validation and canonical flattened tensor index `v(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} s_j` (`1 <= d <= 6`, `s_i = 2^{b_i} <= 256`, `p_i in {1, 2}`, `k_i = s_i - p_i >= 1`); reject `s_i = 2, p_i = 2` (`E_EMPTY_AXIS`) and label `s_i = 2, p_i = 1` explicitly as a replication axis; enforce Community `2..4`-node plain 1D RAID-5 default policy (`3+1` on 4 nodes, `2+1` on 3 nodes, `REP2` on 2 nodes) over `HFSP` v2.0 without invalidating existing v2.0 RAID-6 records; compute exact checked `eta = D/N_c`, `WA_cold = N_c/D`, `d_min = S_min = prod(p_i+1)`, `F_any = d_min - 1`, and `R_repair = min_i(s_i - p_i)`.
  - verification: Standalone `T0` suite (`R-08`, `R-09`) validates golden positive/negative `HFPR` vectors, checked overflow rejection, Community `2..4`-node plain RAID-5 policy, and exact metrics for `4^6` (`5.619x`), `8^4` RAID-5 (`1.706x`), `8^4` RAID-6 (`3.160x`), and `16^3` RAID-6 (`1.493x`).

- [ ] [HRAID-002] Commutative `GF(2^8)` (`0x11D`, `alpha=0x02`) Multi-D Systematic Tensor Encoder & Intel ISA-L SIMD Backend (Zero `GF(2^16)`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001]
  - owned_paths: include/harnessfs/raid/codec/, src/raid/codec/, tests/cpp/raid/codec/, verify/gates/HRAID-002.sh
  - oracle: verify/gates/HRAID-002.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: GF(2^8) 0x11D systematic P/Q tensor encoder, pure SIMD XOR for p_i=1, cached ISA-L ec_init_tables/ec_encode_data for p_i=2, portable-vs-SIMD differential & 720-order 6D commutativity tests (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the `ErasureCodecPort` (`PLT-013`) multi-dimensional systematic product-code encoder strictly over `GF(2^8)` (`0x11D`, `alpha = 0x02`, zero `GF(2^16)` required since `s_i <= 256` per axis!); use pure SIMD XOR for RAID-5 (`p_i = 1`) and Intel ISA-L `ec_init_tables`/`ec_encode_data` cached by `(field_id=1, k_i, p_i)` for RAID-6 (`p_i = 2`) without constructing a dense `N_c x D` matrix; encode axes `0..d-1` sequentially including mandatory parity-of-parity intersections (`PP/QP/PQ/QQ` and higher-order intersections) with deterministic zero-padding of tail `D*B - L`.
  - verification: Standalone `T0` suite (`R-01`, `R-02`, `R-03`) proves `0x02` generates all 255 nonzero `GF(2^8)` elements, 100% byte-exact portable vs ISA-L equivalence across `k_i in [1..254]`, and identical outputs across all `6! = 720` axis encoding permutations on mixed 6D `4^6`.

- [ ] [HRAID-003] Iterative Line-Peeling Decoder, Bounded Residual-Rank Solver & Minimum-Read Local Repair Scheduler (`min_i(s_i - p_i)`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]
  - owned_paths: include/harnessfs/raid/repair/, src/raid/repair/, tests/cpp/raid/repair/, verify/gates/HRAID-003.sh
  - oracle: verify/gates/HRAID-003.sh
  - tier: T0
  - budget: loc<3700
  - est_loc: 2550
  - estimate_basis: iterative axis peeling decoder, bounded residual GF(2^8) rank solver (<=64 unknowns), locality-weighted min(s_i-p_i) single-disk repair planner & exhaustive stopping-set tests (~2550 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement iterative multi-axis line peeling (decoding any axis line with `1 <= missing <= p_i` until convergence) plus an optional bounded residual Gaussian-elimination solver (`<= 64` stalled unknowns over `GF(2^8)`) for non-rank-deficient stalled patterns; implement minimum-read single-disk repair achieving `R_repair = min_i(s_i - p_i)` with locality-, bandwidth-, and queue-depth-aware axis selection; expose deterministic erasure-mask recoverability API used by placement and advisor verification.
  - verification: Standalone `T0` suite (`R-04`, `R-05`) exhaustively checks all 196,860 nonempty erasure masks on `4x4` (5/5, 5/6, 6/6) & `2x2x2` verifying `S_min = d_min = prod(p_i+1)`, verifies randomized peeling on `4^6`/`8^4`/`16^3`, and confirms exact `min_i(s_i - p_i)` read counts.

- [ ] [HRAID-004] Immutable Product Stripe Layout (`HFPX` 312 B), Shard/Placement Merkle Proofs & Axis-Indexed Receipt Verifier (`HFWR` v2.2 260 B)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-002]
  - owned_paths: include/harnessfs/raid/layout/, src/raid/layout/, tests/cpp/raid/layout/, verify/gates/HRAID-004.sh
  - oracle: verify/gates/HRAID-004.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2450
  - estimate_basis: HFPX 312 B layout builder/verifier, BLAKE3 shard & placement Merkle trees, HFWR v2.2 260 B axis-coordinate Ed25519 receipt verification & replay/degraded-mask tests (~2450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports, product-raid-topology]
  - deliverables: Implement `HFPX` v2.2 (`312 B` payload / `328 B` framed) with domain-separated BLAKE3-256 `layout_digest`, `logical_content_digest`, `shard_merkle_root`, `placement_root`, and certified `membership_root`; implement `HFWR` v2.2 (`260 B` payload / `276 B` framed) axis-indexed Ed25519 receipt validation enforcing exact `axis_coordinates <-> flat_index` agreement, zero unused coordinates, certified placement/incarnation/key-epoch match, distinct coordinate coverage, and explicit residual-mask failure-tolerance proof for policy-authorized degraded writes (normal publication requires all `N_c` durable receipts).
  - verification: Standalone `T0` suite (`R-09`) validates all positive & single-field-mutation negative vectors, rejects duplicate-coordinate receipt inflation, cross-epoch/cross-layout receipt transplants, and unverified degraded writes.

- [ ] [HRAID-005] Orthogonal Fault-Domain Axis Mapper & Exact Uneven Domain-Survival Verifier (`|A_i| <= p_i`, `sum c_j <= p_i`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-003, HRAID-004]
  - owned_paths: include/harnessfs/raid/placement/, src/raid/placement/, tests/cpp/raid/placement/, verify/gates/HRAID-005.sh
  - oracle: verify/gates/HRAID-005.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2350
  - estimate_basis: Cartesian axis-to-domain placement resolver, exact uneven slice bound sum_{j=1}^f c_j <= p_i verifier, nonseparable scenario mask evaluator, anti-colocation & Raft quorum check (~2350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the `PlacementResolverPort` (`PLT-013`) orthogonal fault-domain axis mapper binding logical coordinates `(x_0..x_{d-1})` to authenticated physical `(node_id, device_uuid, domain_path)` targets; enforce whole-domain survival (`|A_i| <= p_i` across all axes), exact uneven domain bound `sum_{j=1}^f c_j <= p_i` (rejecting `8` slices across `3` AZs = `3/3/2` with `E_DOMAIN_OVERLOAD` for both RAID-5 and RAID-6!), nonseparable layout scenario-mask rank/peeling evaluation, strict same-host anti-colocation (`E_NODE_COLOCATION`), correlated rack/ToR/PDU alias rejection (`E_DOMAIN_ALIAS`), and independent Raft metadata quorum survival checks (`E_QUORUM_UNAVAILABLE`).
  - verification: Standalone `T0` suite (`R-07`) proves `4x4x4` (`5/6/5`) survives simultaneous 1 rack + 2 power + 1 AZ slice losses, rejects `3/3/2` AZ overload, rejects same-host multi-SSD colocation, and revalidates guarantees after simulated disk replacement.

- [ ] [HRAID-006] Hot-Log to Cold-Hypercube Full-Stripe Batching Pipeline & Honest HOT-vs-COLD Durability-Class Admission
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-004, HRAID-005]
  - owned_paths: include/harnessfs/raid/coldify/, src/raid/coldify/, tests/cpp/raid/coldify/, verify/gates/HRAID-006.sh
  - oracle: verify/gates/HRAID-006.sh
  - tier: T0
  - budget: loc<3600
  - est_loc: 2450
  - estimate_basis: Hot-Log coalescer to immutable COLD product stripes, full-stripe sequential direct-COLD bypass, lifecycle WA telemetry & HOT-vs-COLD durability SLA enforcement (~2450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Wire immutable HOT-Log coalescing and packing into full COLD `HFPX` product stripes (`D * B` logical bytes) with single-pass commutative encoding, parallel shard dispersal, full `HFWR` v2.2 receipt verification, atomic locator publication, and `HFGP` v2.1-gated HOT retirement—completely eliminating `d_min = prod(p_i+1)` in-place small-write amplification from the foreground write path; support direct full-stripe COLD bypass for aligned large sequential streams; emit exact `WA_lifecycle = r + c*(N_c/(u*D)) + WA_GC + WA_meta` telemetry; enforce honest HOT-vs-COLD durability classes (`E_HOT_WEAKER_THAN_SLA` whenever acknowledged HOT replication is weaker than a claimed unified SLA).
  - verification: Standalone `T0` suite (`R-06`) proves 4 KiB random writes incur `0` product-code parity RMWs on foreground path, direct sequential full stripes bypass double staging, and `REP2`/`REP3` HOT cannot masquerade as `F_any >= 3` without separate classes or synchronous coded staging.

- [ ] [HRAID-007] Unlimited `2^K` Multi-Cell Federation Coordinator (`N = M * N_cell`) & `O(log_256 N)` Paged Hierarchical Roster
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-005]
  - owned_paths: include/harnessfs/raid/federation/, src/raid/federation/, tests/cpp/raid/federation/, verify/gates/HRAID-007.sh
  - oracle: verify/gates/HRAID-007.sh
  - tier: T0
  - budget: loc<3900
  - est_loc: 2700
  - estimate_basis: <=64 KiB fanout-256 paged hierarchical roster, cell-scoped storage IDs, 3/5-voter Federation Directory + per-cell Placement Authority routing & single-owner range fencing (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-BLAKE3]
  - capability: [platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement the copy-on-write paged hierarchical roster (`Federation Root -> Cell Directory Pages -> Cell Roster Root -> Domain Pages -> Node Pages -> Device Records`, immutable `<= 64 KiB` pages, fanout `<= 256`, `O(log_256 N)` digest-cached lookup, cell-scoped storage IDs eliminating global flat ceilings); implement Multi-Cell Federation (`N = M * N_cell`, supporting strict `2^K = 2^{K-B} * 2^B` and generalized sums of qualified `2^B` cells) coordinating small 3/5-voter Federation Directory, Sharded Namespace Authorities, and per-cell Placement Authorities with strict single-canonical-owner fencing per mutable namespace range; explicitly prevent federation from claiming cross-cell failure durability without separate cross-cell replication/DR.
  - verification: Standalone `T0` suite (`R-13`) benchmarks paged roster lookup & incremental COW updates across `1,024`, `4,096`, `65,536`, and `1,048,576` simulated devices (`<= 3` page hops at `1M` devices), verifies epoch-fenced cross-cell moves, and rejects dual-owner namespace ranges.

- [ ] [HRAID-008] Crash-Safe Online Geometry Transition Engine (`HFPT` 368 B 10-Phase CAS State Machine & Default Immutable `RESTRIPE`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-004, HRAID-006, HRAID-007]
  - owned_paths: include/harnessfs/raid/transition/, src/raid/transition/, tests/cpp/raid/transition/, verify/gates/HRAID-008.sh
  - oracle: verify/gates/HRAID-008.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2950
  - estimate_basis: HFPT 368 B 10-phase (0..9) CAS state machine, bounded PG/range immutable RESTRIPE (d<->d' & RAID-5<->6), per-device headroom check, mixed-geometry reader & 9-cutpoint crash recovery (~2950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement `HFPT` v2.2 (`368 B` payload / `384 B` framed) and the 10-phase (`0=PLANNED .. 8=DONE, 9=ABORTED`) idempotent `(plan_uuid, revision, expected_phase)` CAS transition coordinator executing bounded PG/object-range immutable `RESTRIPE` (`d <-> d'`, axis width changes, `RAID-5 <-> RAID-6`, `CELL_MOVE`); enforce per-device/per-domain headroom `C_target >= ceil(L/(D_t*B_t))*N_t*B_t + reserves` (`E_MIGRATION_ENOSPC`), register source/target/staging/delta roots in `HFGP` v2.1 so zero source extents delete prior to commit, guarantee mixed-geometry reads decode via locator `HFPX -> HFPR` without breaking Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID`, and handle all 9 crash cutpoints (post-commit rollback = new forward transition only!).
  - verification: Standalone `T0` crash-matrix suite (`R-10`, `R-12`) injects crashes at all 9 cutpoints including uncertain Raft CAS and target disk replacement mid-copy, proving `0` silent corruption, `0` premature last-source deletion, and byte-identical Forge/snapshot reads throughout switching.

- [ ] [HRAID-009] Strict 6-Condition `APPEND_Q` & `DROP_Q` Fast-Path Validator & Multi-Axis `Q`/`Q-Q` Intersection Builder
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-002, HRAID-008]
  - owned_paths: include/harnessfs/raid/append_q/, src/raid/append_q/, tests/cpp/raid/append_q/, verify/gates/HRAID-009.sh
  - oracle: verify/gates/HRAID-009.sh
  - tier: T0
  - budget: loc<3200
  - est_loc: 2100
  - estimate_basis: 6-condition APPEND_Q/DROP_Q eligibility gate, prod_{j!=i} s_j & multi-axis Q-Q parity-intersection generator, fresh target-bound HFWR receipt issuance & 2000-case fuzz tests (~2100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the strict 6-condition `APPEND_Q` eligibility validator (rejecting fixed-width RAID-5->6 with nonzero data in removed planes via `E_APPEND_Q_INELIGIBLE` and routing automatically to `RESTRIPE`, and rejecting silent non-power-of-two `s -> s+1` expansion); when all 6 conditions hold (zero-padded/reserved removed planes, coefficient-compatible `P`, verified retained shards, valid placement), compute all new `Q` planes (`prod_{j!=i} s_j` per upgraded axis) plus multi-axis `Q-Q` intersections and issue fresh target-bound `HFPX`/`HFWR` v2.2 receipts (never transplanting source signatures!); enforce symmetric zero-padding/certification guards for `DROP_Q`.
  - verification: Standalone `T0` suite (`R-11`) passes `1,000/1,000` zero-padded/reserved `APPEND_Q` stripes producing byte-identical encodings to fresh full-stripe RAID-6 and rejects `1,000/1,000` nonzero-removed-plane stripes with `E_APPEND_Q_INELIGIBLE`.

- [ ] [HRAID-010] Deterministic Topology Advisor Engine (`hfs topology recommend/plan-switch --json`) & Mechanical Truth-Source Binding
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, HRAID-001, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009]
  - owned_paths: include/harnessfs/raid/advisor/, src/raid/advisor/, tests/cpp/raid/advisor/, verify/gates/HRAID-010.sh
  - oracle: verify/gates/HRAID-010.sh
  - tier: T0
  - budget: loc<3900
  - est_loc: 2650
  - estimate_basis: C++ Pareto-frontier topology enumerator (binom(B-1,d-1)*2^d), non-2^K inventory planner, 14 rejection codes, NEEDS_INPUT handler, qualification profile binding & Python advisor_query.py parity tests (~2650 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, B3-V33]
  - capability: [platform-di-ports, product-raid-topology]
  - deliverables: Implement the deterministic C++20 topology advisor engine backing `hfs topology recommend --json`, `hfs topology explain --json`, and `hfs topology plan-switch --json` (`hfs.cli.v2.1`): exact enumeration of all `binom(B-1, d-1) * 2^d` ordered compositions & parity vectors per allowed cell exponent `B`, nondominated Pareto frontier construction preserving distinct axis-to-domain permutations, honest non-power-of-two inventory recommendations (`3`, `4`, `5..7`, `10`, `12`, `24`, `96`, `4 nodes x 24 SSDs`), exact enforcement of all 14 mandatory rejection codes (`E_EDITION_LIMIT`..`E_UNQUALIFIED_PROFILE`), `NEEDS_INPUT` return on missing mandatory constraints, all 11 agent anti-pattern guards, and binding to `M-055`'s signed `compatibility/w6/qualification_profiles.json`.
  - verification: Standalone `T0` parity suite (`R-15`) proves byte-identical Pareto frontiers, rankings, rejection codes, and `NEEDS_INPUT` outputs between C++ `src/raid/advisor/` and the derived Python reference oracle `Docs/refactor/verify/advisor_query.py` across 50+ drive/node/domain/workload queries.

- [ ] [HRAID-011] Pre-Harvest Product-RAID Mathematical, Wire, Crash & Advisor-Parity Verification Gate (`R-01..R-15`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, HRAID-003, HRAID-005, HRAID-006, HRAID-007, HRAID-008, HRAID-009, HRAID-010]
  - owned_paths: tests/w6/raid/unit/, verify/gates/HRAID-011.sh
  - oracle: verify/gates/HRAID-011.sh
  - tier: T0
  - budget: loc<3200
  - est_loc: 2100
  - estimate_basis: consolidated T0 pre-harvest verification harness aggregating R-01..R-15 + model/w6 trace conformance + ASan/UBSan/TSan + derived advisor truth parity (~2100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-ISAL, B3-V33]
  - capability: [cluster-test-harness, product-raid-topology]
  - deliverables: Consolidate standalone `T0` verification covering `R-01..R-15` (GF(2^8) 255-element check, portable-vs-ISA-L differential, 720-order 6D commutativity, 196,860 exhaustive small-geometry masks + randomized `4^6`/`8^4`/`16^3`, `R_repair`, Hot-Log bypass & `E_HOT_WEAKER_THAN_SLA`, orthogonal & `3/3/2` uneven domain bounds, 9-cutpoint `HFPT` crash matrix, `2,000` `APPEND_Q` positive/negative vectors, `1M`-device paged roster benchmark, C++/Python advisor parity, and `model/w6/` trace conformance) under ASan+UBSan+TSan before `PLT-016` harvest composition.
  - verification: `verify/gates/HRAID-011.sh` passes 100% (`T0`, offline, deterministic, `0` sanitizer errors) with zero sibling `leaf -> leaf` include/link edges.

- [ ] [HRAID-012] Post-Harvest Live Multi-Node Product-RAID Cluster, Online Switching, Multi-Cell & `T2`/`T2+` Qualification Suite (`R-16`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-015, plt#PLT-016, plt#PLT-018, HRAID-011]
  - owned_paths: tests/w6/raid/live/, verify/gates/HRAID-012.sh
  - oracle: verify/gates/HRAID-012.sh
  - tier: T2
  - budget: loc<3800
  - est_loc: 2650
  - estimate_basis: live multi-node hfsd+hfs Community 4-node plain RAID-5 + Enterprise T2/T2+ 8/16/64/multi-cell online d-D & RAID-5<->6 switching under dm-flakey, correlated faults & Forge invariance (~2650 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-RAFT, EXT-ISAL, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli, product-raid-topology]
  - deliverables: Execute live shipped `hfsd`+`hfs` (`PLT-016`) qualification across: (1) Community 4-node plain 1D RAID-5 (`3+1`) single-node failure & rebuild non-regression; (2) Enterprise `T2`/`T2+` physical multi-node cells (`8` RAID-5 <-> RAID-6, `16` `4x4` 5/5 <-> 5/6 <-> 6/6, `64` `8x8` <-> `4x4x4`, and multi-cell federation) exercising live `hfs topology recommend --json` -> `hfs topology switch` (`RESTRIPE` + eligible `APPEND_Q` + `DROP_Q`) under `dm-flakey` power cuts, correlated rack/AZ slice outages, and concurrent Monorepo Forge commits & FUSE workspace reads; (3) Entitlement Continuity Law test proving expired licenses never disrupt existing writes, 1-for-1 disk replacement, or shrink; strictly exit `77` (`UNQUALIFIED_ENV`, never `0`) outside qualified `T2`/`T2+` hardware labs.
  - verification: Signed `T2`/`T2+` receipts confirm `0` data loss, `0` silent corruption, `0` premature source deletions, byte-identical Forge `BlobCID`/`VersionID`/`CommitID` across live restripes, measured single-disk repair reads matching `min_i(s_i - p_i)`, and `0` exit-`0` skips outside qualified labs.

## Decisions

- DECIDE product_raid_over_k_of_2k_bft=gf256_product_raid_plus_small_raft_plus_multi_cell_federation because separating data durability (commutative `GF(2^8)` `d`-D `{RAID-5, RAID-6}` product codes), metadata consensus (3/5-voter Raft groups), and unbounded `2^K` scale (Multi-Cell Federation `N = M * N_cell` with `O(log_256 N)` paged rosters) eliminates `O(2^K/K)` write amplification, `GF(2^16)` complexity, and FROST/BFT consensus overhead while delivering customer-configurable `1..6`D RAID-5/6 switching and mathematically exact `d_min = S_min = prod(p_i+1)` & `R_repair = min_i(s_i - p_i)` guarantees.
- DECIDE online_switching_default=immutable_hfpt_restripe_with_strict_6cond_append_q because fixed-width RAID-5 (`s-1` data) to RAID-6 (`s-2` data) removes a systematic plane and is mathematically incompatible with blind Q-append whenever removed planes hold nonzero data; immutable 10-phase `HFPT` `RESTRIPE` with `HFGP` v2.1 root pinning guarantees zero in-place corruption across all 9 crash cutpoints, while `APPEND_Q` is admitted strictly when all 6 compatibility conditions are proven.
- DECIDE derived_advisor_truth_source=mechanical_enumeration_with_pinned_source_sha256 because hand-maintained recommendation tables drift from normative specs and encourage agent hallucination; deriving `Blueprint_Topology_Advisor_Truth.{md,json}` deterministically via `verify/advisor_query.py` with pinned `derived_from_sha256` digests and matching C++ `HRAID-010` guarantees zero-drift, reproducible agentic recommendations for any drive count and workload.
