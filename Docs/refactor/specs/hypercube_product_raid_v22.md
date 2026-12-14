# HarnessFS v2.2 Normative Specification: Community 4-Node Plain RAID-5, Unlimited `2^K` Multi-D Hypercube Product RAID-5/6 Switching & Multi-Cell Federation

> Governs `HRAID-001..012`, `PLT-013..016`, `PLT-018`, `HA-011..013`, `SEC-010`, `VER-009..011`, `M-055`, `M-060`, and the mechanically derived Agentic Topology Advisor Truth Source (`Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}` + `Docs/refactor/verify/advisor_query.py`).
>
> **Core Architectural Separation**:
> `HarnessFS v2.2 = Immutable HOT/COLD + GF(2^8) Product RAID + Small Raft Groups (3/5 voters) + Multi-Cell Federation (N = M * N_cell) + Monorepo GitLab Forge (06)`
>
> A storage erasure topology is NOT a consensus protocol. A storage target is NOT automatically a Raft voter. A recoverable data stripe is NOT authority to mutate namespace state.

---

## 1. Edition Boundary, Legacy `5..7`-Node Enterprise & Release Lineage Continuity (`V22-GRILL-R2-63/65`)

| Edition | Storage Nodes (`N`) | Default / Admitted COLD Protection | HOT Protection | Control Plane | Feature Mask |
|---|---:|---|---|---|---|
| **Community** | `2` | `REP2` (fallback) | `REP2` | 2-node + witness Raft (3 voters) | `0x000F` (`HFSP` v2.0) |
| **Community** | `3` | Plain 1D **RAID-5 `2+1`** (`66.67%`, `1.500x` WA, `F_any=1`, `R_repair=2`) | `REP2` | 3-voter Raft | `0x000F` (`HFSP` v2.0) |
| **Community** | `4` | Plain 1D **RAID-5 `3+1`** (`75.00%`, `1.333x` WA, `F_any=1`, `R_repair=3`) | `REP2` | 3-voter Raft (+1 non-voting storage node) | `0x000F` (`HFSP` v2.0) |
| **Enterprise (Legacy 1D EC)** | `5 .. 7` | Legacy Enterprise 1D EC (`HFSP` v2.0 `4+2` / `4+1` + spares) for upgrade continuity (`V22-GRILL-R2-65`); Product RAID minimum cell is `8` (`2^3`) | Policy-bound `REP2`/`REP3` | 3-voter or 5-voter Raft | `0x000F`..`0x003F` |
| **Enterprise (Single Cell)** | `8 (2^3) .. 2^{16}` | Customer-configurable `d`-D (`1 <= d <= 6`) × `{RAID-5, RAID-6}` Product RAID (`HFPR`/`HFPX`) up to signed `M-055` release ceiling `N_validated` | Policy-bound `REP2`/`REP3` or sync coded staging | Small 3-voter or 5-voter Cell Raft Authority | `0x020F`..`0x0E3F` |
| **Enterprise (Federated)** | `2^K` (`8 .. ∞`, `N = M * N_cell`) | Federated independent Product-RAID cells (`M = 2^{K-B}` cells of `N_cell = 2^B`, or generalized sums of qualified `2^B` cells) | Per-cell policy-bound HOT | 3/5-voter Federation Directory + per-cell 3/5-voter Placement Authorities | `0x0A0F`..`0x0E3F` |

- **Community 4-Node Plain RAID-5 Policy (`V22-GRILL-R2-63`)**: Community remains strictly limited to `2..4` **storage nodes** (not 4 drives cluster-wide; witnesses and FUSE clients do not contribute storage capacity). Pre-`M-050` defaults in `PLT-004` / `PERF-005` / `HA-003` select plain 1D RAID-5 (`3+1` on 4 nodes, `2+1` on 3 nodes, `REP2` on 2 nodes) over `HFSP` v2.0 whenever no explicit legacy RAID-6 policy is supplied, without invalidating pre-existing v2.0 RAID-6 records, compatibility tests, or frozen `M-050 -> HFS-C-0060 -> HFS-E-0001` evidence!
- **Separation of Scale Concepts (`V22-GRILL-R2-65`)**: Distinctly separate (a) mathematical unlimited `2^K` federation scale (`N = M * N_cell`), (b) Product RAID minimum cell size (`8 = 2^3`), (c) legacy Enterprise 1D EC continuity for `5..7` nodes (so existing `5..7`-node deployments remain supported and cleanly migratable to `>= 8`-node Product RAID!), and (d) the signed `M-055` physical qualification ceiling `N_validated` (`compatibility/w6/qualification_profiles.json`).

---

## 2. Exact Product-Code Mathematics (Verified over `GF(2^8)`)

### 2.1 Cell Geometry, Disjoint Logical vs. Physical Indexing & Capacity Laws (`V22-GRILL-R2-01/03`)

For an Enterprise storage cell:

- Dimensions: `1 <= d <= 6`
- Per-axis physical width: `s_i = 2^{b_i}` with `1 <= b_i <= 8` (`2 <= s_i <= 256`), cell exponent `B = sum_{i=1}^d b_i`, mathematical single-cell profile `3 <= B <= 16` (`8 <= N_c <= 65,536`; larger deployments federate).
- Shard size: **`B_shard`** in admissible set `{4 KiB, 16 KiB, 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB}` (distinct from cell exponent `B`!).
- Per-axis parity symbols: `p_i in {1 (RAID-5), 2 (RAID-6)}`.
- Per-axis systematic data symbols: `k_i = s_i - p_i >= 1`:
  - **RAID-5 (`p_i = 1`, pure XOR)**: **`1 <= k_i <= 255`** (including `s_i = 256, k_i = 255`, `V22-GRILL-R2-01`!).
  - **RAID-6 (`p_i = 2`, `GF(2^8)` P+Q)**: **`2 <= k_i <= 254`** (all `254` data columns use distinct nonzero `alpha^0 .. alpha^{253}` in `GF(2^8)`).
  - **Reject `s_i = 2, p_i = 2`** (`k_i = 0`, `E_EMPTY_AXIS`).
  - **Honesty Label**: An axis with `s_i = 2, p_i = 1` (`k_i = 1`) is mathematically valid (1 data + 1 mirror parity = 2-way replication along that axis), and MUST be explicitly labeled a **replication axis (`1+1`)**, NEVER misrepresented as ordinary multi-data RAID-5.
- **Disjoint Logical vs. Physical Indexing (`V22-GRILL-R2-03`)**:
  - Systematic input tensor coordinates `x = (x_0, ..., x_{d-1})` with `0 <= x_i < k_i` map densely via:
    **`data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j`** (`0 <= data_index < D = prod k_i`).
  - Physical encoded tensor coordinates `y = (y_0, ..., y_{d-1})` with `0 <= y_i < s_i` map via:
    **`flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j`** (`0 <= flat_index < N_c = prod s_i`).
  - Concrete check (`4x4` RAID-5, `k_0 = k_1 = 3`, `s_0 = s_1 = 4`): logical symbol `data_index = 3` sits at coordinate `(0, 1)`, which maps to physical **`flat_index = 0 + 1*4 = 4`** (NOT `flat_index = 3`, which is parity `(3, 0)`!).
- Storage efficiency & full-stripe COLD write amplification:
  - `eta = D / N_c = prod_{i=1}^d (1 - p_i / s_i)`
  - `WA_cold = 1 / eta = N_c / D`

### 2.2 Canonical `GF(2^8)` Codec & Dedicated `uint16_t` Wave-6 Matrix ABI (`V22-GRILL-R2-01/02`)

Every axis component code operates exclusively in HarnessFS's existing finite field **`GF(2^8)`** with irreducible polynomial **`0x11D`** (`x^8 + x^4 + x^3 + x^2 + 1`) and primitive generator **`alpha = 0x02`** (verified to generate all `255` nonzero field elements).

- **Dedicated Wave-6 Matrix ABI (`V22-GRILL-R2-02`)**: Legacy `include/harnessfs/codec/codec.hpp:68` uses `uint8_t rows` (which wraps `256` to `0`!) and a fixed 36-byte coefficient array. Wave-6 `HRAID-002` defines separate `ProductAxisMatrixV22` with checked **`uint16_t`** dimensions (`<= 256`), aligned table storage up to `2 * 255 * 32 B`, and bounded decoding scratch space — **strictly prohibiting narrowing through legacy v1/v2 codec structs!**
- Row `0..k_i-1`: Identity `I_{k_i}`
- Parity row `P` (`y_i = k_i`): `[1, 1, ..., 1]` -> `P = XOR_{j=0}^{k_i-1} x_j` (pure SIMD XOR; valid up to `k_i = 255`!)
- Parity row `Q` (`y_i = k_i + 1`, iff `p_i == 2`): `[1, alpha, alpha^2, ..., alpha^{k_i-1}]` -> `Q = XOR_{j=0}^{k_i-1} (alpha^j * x_j)` via Intel ISA-L `ec_init_tables` + `ec_encode_data` cached per `(field_id=1, k_i, p_i)` (valid up to `k_i = 254`!).

**Theorem (Zero `GF(2^16)` Needed for Unlimited `2^K`)**: On any RAID-6 axis, any two-erasure determinant at distinct information indices `a != b` is `det([[1, 1], [alpha^a, alpha^b]]) = alpha^a + alpha^b != 0` iff `alpha^a != alpha^b`. Because `GF(2^8)` has `255` distinct nonzero elements and every RAID-6 axis satisfies `k_i <= 254` (and RAID-5 uses pure XOR up to `k_i <= 255`), every component code is strictly MDS over `GF(2^8)` regardless of total stripe or cluster scale.

### 2.3 Commutative Parity-of-Parities (`PP / QP / PQ / QQ`)

For input data tensor `X` of shape `(k_0, ..., k_{d-1})`, `Y = X x_0 G_0 x_1 G_1 ... x_{d-1} G_{d-1}` (`vec(Y) = (G_{d-1} kron ... kron G_0) vec(X)`). Because multiplication in `GF(2^8)` is commutative and finite sums distribute, all `d!` axis encoding orders produce **byte-identical** parity-of-parity intersections (`720/720` permutations executed and verified on 6D mixed tensors!).

**Canonical Encoding Law**:
1. Fill systematic data tensor `0 <= data_index < D` via `data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j`, zero-padding the final unused tail `D * B_shard - L`.
2. Embed systematic coordinates into physical positions `flat_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} s_j` (`0 <= x_i < k_i`).
3. Encode axes sequentially `i = 0..d-1`, where each subsequent axis encodes both systematic data AND all parity planes produced by earlier axes (**parity-of-parity intersections are mandatory**).
4. Apply epoch-bound physical placement mapping strictly AFTER logical tensor encoding.

---

## 3. Exact Durability, Decoder Contract, Stopping Sets & Repair Bounds (`V22-GRILL-R2-04..10`)

### 3.1 Exact Minimum Distance, Stopping Set & Deployed Decoder Contract (`V22-GRILL-R2-04/05/06`)

- **Exact Minimum Distance**: `d_min = prod_{i=1}^d (p_i + 1)`
- **Guaranteed Arbitrary Failure Tolerance**: `F_any = d_min - 1 = prod_{i=1}^d (p_i + 1) - 1`
- **Minimum Iterative-Peeling Stopping Set**: `S_min = d_min = prod_{i=1}^d (p_i + 1)` (exhaustively verified across all **196,860** nonempty erasure masks on `4x4` 5/5, 5/6, 6/6 and `2x2x2`!).
- **Deployed-Decoder Admission Rule (`V22-GRILL-R2-04/05`)**: Topology admission certifies ONLY failure patterns recoverable by the **deployed, qualified decoder profile**:
  - *Peeling-only profile*: iteratively decodes any axis line with `1 <= missing <= p_i`.
  - *Peeling + Bounded Residual `GF(2^8)` Rank Solver (`max_unknowns <= 64`)*: constructs the exact reduced parity-check linear system `H_res * u = s_res` over `GF(2^8)` from all surviving equations touching stalled unknowns `U`, runs deterministic pivoted Gaussian elimination, requires **full column rank (`rank == |U|`)**, verifies **overdetermined consistency** across all remaining parity equations, and re-verifies every reconstructed shard against `shard_leaf` + `logical_content_digest`, returning exact typed outcomes `RECOVERED | UNRECOVERABLE_RANK_DEFICIENT | SOLVER_LIMIT_EXCEEDED | DIGEST_MISMATCH`.
  - Concrete witnesses (`4x4` RAID-6/6, `D=4`): retaining `(0,0),(1,1),(2,3),(3,2)` stalls peeling yet has surviving determinant `0x05 != 0` (recoverable iff residual solver enabled); retaining the main diagonal `(0,0),(1,1),(2,2),(3,3)` has determinant `0` (`UNRECOVERABLE_RANK_DEFICIENT` despite `D=4` survivors!).
- **Product-Code Read-Cancellation Rule (`V22-GRILL-R2-06`)**: Unlike 1D MDS codes, the fastest `D` shards of a Product Code can be rank-deficient! Therefore hedged readers MUST NEVER cancel outstanding shard reads on a raw shard-count `>= D` threshold; cancel ONLY after (a) requested systematic shards verify, (b) peeling resolves all requested data coordinates, OR (c) the residual solver confirms a full-rank decoding certificate!
- **NEVER advertise total parity count `P = N_c - D` as arbitrary failure tolerance!**

### 3.2 Scoped Repair-Read Bound & Exact Repair-Time Feasibility (`V22-GRILL-R2-08/09`)

- **Worst-Case Uninformed Single-Symbol Repair Bound (`V22-GRILL-R2-08`)**: Reconstructing one erased whole symbol without side information requires at least **`R_repair = min_{i=1..d} (s_i - p_i) = min_i k_i`** surviving helper symbols. Known padded-zero coordinates require `0` reads; locality-preferred intact axes read `k_{sel} >= min_i k_i`. Telemetry and advisor MUST report **`(R_theoretical_min, R_selected_axis, actual_io_reads)`** separately.
- **Repair-Time Feasibility Lower Bound (`V22-GRILL-R2-09`)**: For a failed drive holding `S_live` live bytes, aggregate helper read bandwidth `BW_read`, destination write bandwidth `BW_write`, bottleneck network-cut traffic `Bytes_cut` over cut bandwidth `BW_cut`, single-node decode throughput `BW_decode`, and reserved background I/O share `bg_share in (0, 1]`:
  `T_repair_min = max(R_sel * S_live / BW_read, S_live / BW_write, Bytes_cut / BW_cut, S_live / BW_decode) / bg_share`
  Advisor MUST reject any target `repair_window_sec < T_repair_min`!

### 3.3 Reference Geometry Table (Exact Weight-Enumerator Small-Cube Survival & Labeled Monte Carlo, `V22-GRILL-R2-07`)

| Cell Nodes (`N_c`) | Geometry (`s_i`) | Axis RAID (`p_i`) | Data (`D`) | Efficiency (`eta`) | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min-1`) | Min Stopping `d_min` | Min Repair Reads (`R_repair`) | Exact / Seeded-MC Peeling Survival (Informational Only¹) |
|---:|---|---|---:|---:|---:|---:|---:|---:|---|
| 3 | `3` (Community) | `5` | 2 | `66.67%` | `1.500x` | `1` | `2` | `2` | Exact: `100%` at 1 err, `0%` at 2 |
| 4 | `4` (Community) | `5` | 3 | `75.00%` | `1.333x` | `1` | `2` | `3` | Exact: `100%` at 1 err, `0%` at 2 |
| 8 | `8` | `5` | 7 | `87.50%` | `1.143x` | `1` | `2` | `7` | Exact: `100%` at 1 err, `0%` at 2 |
| 8 | `8` | `6` | 6 | `75.00%` | `1.333x` | `2` | `3` | `6` | Exact: `100%` at <=2 err, `0%` at 3 |
| 8 | `4x2` (axis 1 = repl) | `5/5(repl)` | 3 | `37.50%` | `2.667x` | `3` | `4` | `1` | Exact enum: `64/70` @ 4 err, `32/56` @ 5 err (`81.53%` @ `p=0.45`, exact `p_50=0.562`) |
| 16 | `4x4` | `5/5` | 9 | `56.25%` | `1.778x` | `3` | `4` | `3` | Exact enum (`65,535` masks): exact `p_50=0.415` |
| 16 | `4x4` | `5/6` | 6 | `37.50%` | `2.667x` | `5` | `6` | `2` | Exact enum (`65,535` masks): exact `p_50=0.579` |
| 16 | `4x4` | `6/6` | 4 | `25.00%` | `4.000x` | `8` | `9` | `2` | Exact enum (`65,535` masks): `72.83%` @ `p=0.68`, exact `p_50=0.728` |
| 32 | `8x4` | `5/5` | 21 | `65.63%` | `1.524x` | `3` | `4` | `3` | Seeded i.i.d. MC (seed=20261215, n=2000): `p_50 ~ 0.27` |
| 64 | `8x8` | `5/5` | 49 | `76.56%` | `1.306x` | `3` | `4` | `7` | Seeded i.i.d. MC (seed=20261215, n=2000): `p_50 ~ 0.19` |
| 64 | `8x8` | `5/6` | 42 | `65.63%` | `1.524x` | `5` | `6` | `6` | Seeded i.i.d. MC (seed=20261215, n=2000): `p_50 ~ 0.29` |
| 64 | `8x8` | `6/6` | 36 | `56.25%` | `1.778x` | `8` | `9` | `6` | Seeded i.i.d. MC (seed=20261215, n=2000): `p_50 ~ 0.39` |
| 64 | `4x4x4` | `5/5/5` | 27 | `42.19%` | `2.370x` | `7` | `8` | `3` | Seeded i.i.d. MC (seed=20261215, n=2000): `p_50 ~ 0.54` |
| 256 | `16x16` | `5/5` | 225 | `87.89%` | `1.138x` | `3` | `4` | `15` | Seeded i.i.d. MC (seed=20261215, n=1000): `p_50 ~ 0.10` |
| 512 | `8x8x8` | `5/5/5` | 343 | `66.99%` | `1.493x` | `7` | `8` | `7` | Seeded i.i.d. MC (seed=20261215, n=1000): `p_50 ~ 0.30` |
| 4,096 | `16x16x16` (`16^3`) | `6/6/6` | 2,744 | `66.99%` | **`1.493x`** | `26` | `27` | `14` | Seeded i.i.d. MC (seed=20261215, n=200, 95% CI ±1.0%): `p_50 ~ 0.278` |
| 4,096 | `8x8x8x8` (`8^4`) | `5/5/5/5` | 2,401 | `58.62%` | **`1.706x`** | `15` | `16` | `7` | Seeded i.i.d. MC (seed=20261215, n=200, 95% CI ±1.0%): `p_50 ~ 0.368` |
| 4,096 | `8x8x8x8` (`8^4`) | `6/6/6/6` | 1,296 | `31.64%` | **`3.160x`** | `80` | `81` | `6` | Seeded i.i.d. MC (seed=20261215, n=200, 95% CI ±1.0%): `p_50 ~ 0.598` |
| 4,096 | `4^6` | `5/5/5/5/5/5` | 729 | `17.80%` | **`5.619x`** | `63` | `64` | `3` | Seeded i.i.d. MC (seed=20261215, n=200, 95% CI ±1.0%): `p_50 ~ 0.785` |

¹ Exact weight-enumerator values on small cubes and seeded i.i.d. Monte Carlo estimates on large cubes are **non-SLA informational metrics only**; SLA claims MUST quote exact `F_any = d_min - 1`, exact domain bounds, and end-to-end object durability!

---

## 4. Hot-Log to Cold-Hypercube Batching, Packed Containers & 3-Layer Durability Honesty (`V22-GRILL-R2-10..13`)

1. **Foreground Write Path (`0` In-Place Product RMW)**: Traditional in-place product RAID suffers `W_inplace = prod(p_i + 1) = d_min` (`64x` on `4^6`, `81x` on `8^4` RAID-6). HarnessFS eliminates foreground product RMW via immutable replicated HOT logs (`REP2`/`REP3`) + Coldifier full-stripe batching (+ direct full-stripe COLD bypass for aligned sequential streams).
2. **Complete-Receipt Publication Law (`V22-GRILL-R2-13`)**: **Degraded publication is NOT admitted in v2.2.** Every published `HFPX` stripe unconditionally requires all **`N_c` distinct authenticated `HFWR` v2.2 receipts** (committed via bounded root-only `receipt_merkle_root <= 1 KiB` in Raft) before locator publication!
3. **Authenticated Packed Containers (`HFPC`, `V22-GRILL-R2-12`)**: When Coldifier packs multiple small HOT extents from distinct objects into one COLD product stripe, `HFPX.container_kind = 2 (PACKED_CONTAINER_HFPC)` and `HFPX.packed_index_root` authenticates the sorted non-overlapping extent table `(object_id, object_generation, logical_offset, logical_bytes, stripe_offset, extent_digest)`. Each packed extent is independently resolvable, verifiable, and reference-counted; the physical stripe retires ONLY via physical-layout retirement (`HFGP` v2.1 `purpose_tag=6`) once zero packed extents remain live!
4. **Disjoint-Fraction Lifecycle Write Amplification (`V22-GRILL-R2-11`)**: Let `h in [0, 1]` be the fraction of logical bytes ingested via HOT, `b = 1 - h` be the fraction written via direct full-stripe COLD bypass (`u_b` fill), and `c <= h` be the fraction of HOT bytes eventually coldified (`u_c` fill):
   `WA_lifecycle = h * r + (b / u_b + c / u_c) * (N_c / D) + WA_GC + WA_meta`
   where `WA_GC` and `WA_meta` are workload-dependent and reported separately (never silently zeroed or double-counted!).
5. **Three-Layer End-to-End Durability Honesty (`V22-GRILL-R2-10`)**:
   - **Cold Shard Tolerance**: `F_cold = d_min - 1`.
   - **End-to-End Recoverable Object Durability**: `F_e2e = min(F_cold, F_manifest_and_history, F_locator_metadata, F_hot_if_unflushed)` — a `F_cold=80` stripe CANNOT advertise `80`-failure object durability if `HFMB`/`HFVH`/Raft metadata is only `REP3` (`F=2`)!
   - **Online Write Availability**: bounded by Raft voter quorum tolerance `floor(|V|/2)` and placement spares.
   - **HOT-vs-COLD SLA Check (`E_HOT_WEAKER_THAN_SLA`)**: Newly ACKed HOT writes (including unaligned tails of sequential streams!) MUST either expose separate HOT vs COLD durability classes OR use `REP(F+1)` / synchronous coded staging proving `F_hot >= F_required`!

---

## 5. Orthogonal Fault-Domain Placement & Actual-Occupancy Verification (`V22-GRILL-R2-41/42`)

1. **Orthogonal Whole-Domain Survival Theorem**: If correlated failures remove complete coordinate slices `A_i subset {0..s_i-1}` along each axis `i` (`E = union_i {x : x_i in A_i}`), the stripe is recoverable **if and only if** `|A_i| <= p_i` for ALL `i`.
2. **Actual-Occupancy Uneven Domain Bound**: When `s_i` slices on axis `i` map across `q` physical domains with **actual supplied** descending slice counts `c_1 >= c_2 >= ... >= c_q` (`sum c_j = s_i`, NEVER fabricated as uniform when uneven occupancy like `5/1/1/1` exists!), surviving **any** `f` (`0 <= f <= q`) failed domains holds **if and only if**:
   `sum_{j=1}^f c_j <= p_i`.
   - Counterexamples: `8` slices across `3` AZs (`3/3/2`) fails `c_1 = 3 > p_i` for BOTH RAID-5 and RAID-6 (`E_DOMAIN_OVERLOAD`); `8` nodes across `4` racks with actual occupancy `5/1/1/1` has `c_1 = 5 > 2`, failing RAID-6 even though balanced `2/2/2/2` would have passed!
3. **Mandatory Universal Rules (Community AND Enterprise)**:
   - Never map two coordinates of the same stripe onto the same storage node in a node-failure profile (`E_NODE_COLOCATION`).
   - Multiple NVMe drives inside one host do NOT create independent host domains (`4 hosts x 24 SSDs` = 4 host domains).
   - Correlated rack + exclusive ToR/PDU/UPS failures are rejected (`E_DOMAIN_ALIAS`).
   - Evaluate every required domain outage against **actual Raft voter group placement** (both old and new joint configs) independently of data stripes (`E_QUORUM_UNAVAILABLE`).

---

## 6. Crash-Safe Online `d`-D & `RAID-5 <-> RAID-6` Switching (`HFPT` v2.2 400 B, `V22-GRILL-R2-14..24`)

**Core Invariant**: *An object owns logical bytes (`HFMB`/`BlobCID`/`VersionID`); a locator generation (`HFPX` -> `HFPR`) owns physical encoding.* Geometries are immutable once published. Pre-commit phases (`0..4`) NEVER expose target writes as authoritative, so abort is 100% lossless!

### 6.1 9-Phase `HFPT` Transition State Machine & Explicit Legal Transition Graph (`V22-GRILL-R2-17..21`)

| Phase | Name | Durable Action & Invariants | Legal Next Phases |
|---:|---|---|---|
| `0` | `PLANNED` | Validate source/target `HFPR`, features (`{9,10}` or `{9,10,11}` for `CELL_MOVE`), range reservation lock (`reservation_token`), domain proofs & per-device headroom | `1`, `8` |
| `1` | `PINNED_AND_FENCED` | **Atomically in one Raft commit**: pin source root at `base_seq_S0`, install delta capture fence at `S0 + 1` (preventing Raft log compaction past `S0`, closing write-loss window `V22-GRILL-R2-17`), and register source/staging/delta roots in `HFGP` v2.1 | `2`, `8` |
| `2` | `COPYING` | Decode/verify source -> encode/stage immutable unreferenced target stripes in bounded PG/object ranges (existing live writes continue strictly on authoritative source!) | `3`, `8` |
| `3` | `DRAIN_AND_REPLAY` | Fence range writers, replay all committed mutations `(S0 .. S1]` into target staging stripes through closed watermark `fenced_seq_S1` (`V22-GRILL-R2-18`) | `4`, `8` |
| `4` | `VERIFIED_FINAL` | **After** final replay at `S1`: verify final `logical_content_digest`, complete target placement, current membership, and all `N_c` fresh target-bound `HFWR` v2.2 receipts (for `CELL_MOVE`, emit signed `DestinationReadyCert`) | `5`, `8` |
| `5` | `COMMITTED` | Single atomic Raft CAS checking `(reservation_token, expected_source_root, fenced_seq_S1, authority_epoch, placement_epoch)` publishes exact verified target root (for `CELL_MOVE`: **Federation Directory `0x0323 cell_move_commit` CAS** binding both cells' epochs + `DestinationReadyCert` is the sole linearization point, `V22-GRILL-R2-21`!) | `6` |
| `6` | `RETIRING` | Drain in-flight historical readers & snapshots referencing source-only `HFPX` layouts | `7` |
| `7` | `DONE` | Retire unreferenced source physical layouts strictly via `HFGP` v2.1 `purpose_tag=6` (`GC_ERASE_V21_PHYSICAL_LAYOUT`, `V22-GRILL-R2-23`) | Terminal |
| `8` | `ABORTED` | Pre-commit cancellation (reachable strictly from `0..4` via explicit transition table — NEVER numeric `phase >= k`!); retire unreferenced staging layouts via `HFGP` v2.1 `purpose_tag=6` | Terminal |

- Competing plans on overlapping ranges are serialized by Raft-persisted non-overlapping range reservations (`reservation_token`, `V22-GRILL-R2-20`); mid-flight repair/replacement invalidating a plan triggers clean re-verification or abort. Post-commit (`phase == 5..7`), rollback is strictly a **new forward transition**.

### 6.2 Default Path (`RESTRIPE`) vs. Exact Compact-Stride & Relocation-Safe `APPEND_Q` / `DROP_Q` (`V22-GRILL-R2-14/15/16/52`)

- **`RESTRIPE` (Default for `d <-> d'`, width changes, domain changes, interior-axis RAID-5<->6, and full-stripe fixed-width RAID-5<->6)**:
  Exact checked-integer target headroom per affected device/domain:
  `stripes_t = (L + D_t * B_shard - 1) // (D_t * B_shard)` (exact integer ceiling division — NEVER floating-point `ceil`!, `V22-GRILL-R2-52`)
  `C_target >= stripes_t * N_t * B_shard` (+ HOT backlog, delta journal, repair reserve, and operational headroom enforced per target device; reject with `E_MIGRATION_ENOSPC` otherwise).
- **Strict 6-Condition `APPEND_Q` (`RAID-5 -> RAID-6`) Compatibility Proof (`V22-GRILL-R2-14/15`)**:
  1. **Compact-Stride Logical Equivalence (`V22-GRILL-R2-14`)**: Every live logical byte `[0..L)` MUST map to the **identical** `(x_0..x_{d-1})` systematic coordinate and byte offset in both source and target! Shrinking an interior axis (`i < d - 1`, e.g., axis 0 on `4x4`) shifts strides of subsequent axes and is **FORBIDDEN** unless only a single slice along higher axes is occupied; normally `APPEND_Q` is eligible ONLY on the **outermost axis `i = d - 1`** where removed planes `x_{d-1} = k_5 - 1` lie strictly inside the unused zero-padding tail `L <= (k_5 - 1) * prod_{j < d-1} k_j * B_shard` (distinguishing unused padding from genuine zero user data!).
  2. Existing `P` and retained parity intersections remain coefficient-compatible under `GF(2^8)` `0x11D`.
  3. Every retained physical shard is independently read-verified against `shard_merkle_root`.
  4. **Explicit Injective Relocation & Allocation Map (`V22-GRILL-R2-15`)**: Compute exact `source_flat -> target_flat` relocation for every shifted `P`/`PP` shard (e.g., on `4x4` `5/5 -> 6/6`, existing `P` moves from coord `3` to `2`!) PLUS every newly generated `Q` and `Q-Q` intersection, budgeting capacity for ALL newly written/relocated physical shards, NOT just `Q` planes!
  5. Target placement passes orthogonal/actual-occupancy domain validation.
  6. Fresh index-bound `shard_leaf` Merkle tree, `HFPX` v2.2 (`allocation_gen` bumped!), and all `N_c` fresh target-bound `HFWR` v2.2 receipts are minted (zero transplanted signatures!).
  Otherwise reject with **`E_APPEND_Q_INELIGIBLE`** and fall back to immutable `RESTRIPE`!
- **`DROP_Q` (`RAID-6 -> RAID-5`, `V22-GRILL-R2-16`)**: NEVER zero-allocation! Requires relocating `P` from `k_6` to `k_5`, certifying canonical zero shards (or keeping `logical_bytes <= D_old * B_shard`) at newly exposed `D_{k_5-1}` slots, validating compact-stride equivalence, budgeting relocated/synthesized shard space, and minting fresh `HFPX`/`HFWR` v2.2 receipts; explicitly requested ineligible `DROP_Q` MUST be rejected with `E_APPEND_Q_INELIGIBLE` (fallback `RESTRIPE`).

---

## 7. Unlimited `2^K` Multi-Cell Federation (`N = M * N_cell`), Honest Roster Depth & Scoped GC (`V22-GRILL-R2-22/25`)

- **Scale Factorization**: `N = M * N_cell` (strict `2^K`: `M = 2^{K-B}, N_cell = 2^B`; generalized federation supports arbitrary sums of qualified `2^B` cells including heterogeneous partitions like `96 = 64 + 32` or `1,025 = 128 x 8 + 1` spare).
- **Decoupled Small 3/5-Voter Raft Control Plane**: Federation Directory (3/5 voters) + Sharded Namespace Authorities (3/5 voters each, single canonical owner per range) + Per-Cell Placement Authorities (3/5 voters each).
- **Honest Paged Hierarchical Roster Hop Bounds (`V22-GRILL-R2-25`)**:
  Hierarchy: `Federation Root -> Cell Directory (depth ceil(log_256(M))) -> Cell Roster Root -> Domain Page -> Node Page -> Device Record` (`<= 64 KiB` immutable digest-addressed pages, fanout `<= 256`, `uint64_t` cell-scoped storage IDs):
  - **Cold uncached lookup**: `4 + ceil(log_256(max(1, M)))` page hops (`5` hops up to 256 cells / ~65k nodes; `6` hops at 4,096 cells / 1M nodes).
  - **Warm steady-state lookup** (Federation/Cell directory pages resident in digest cache): `<= 2` hops (`Domain -> Node -> Device`). Benchmarks report cold and warm hops separately!
- **Ownership-Scoped GC Barrier (`V22-GRILL-R2-22`)**: Because independent Raft groups have incomparable log indices, every object's logical references and tombstone decisions belong to ONE authoritative Namespace/Cell Authority (single comparable sequence space!), while cross-cell `CELL_MOVE` synchronizes retirement strictly through a certified `(directory_epoch, source_watermark, target_watermark)` vector barrier!
- **Federation Honesty**: Multi-cell federation provides horizontal scale & blast-radius isolation, NEVER cross-cell failure durability without separate cross-cell replication/DR.

---

## 8. Product-RAID Verification Matrix (`R-01..R-16`)

| ID | Verification Obligation | Tier | Owner |
|---|---|---|---|
| `R-01` | `GF(2^8)` (`0x11D`, `alpha=0x02`) 255-element primitive generator & MDS check across **`k_i <= 255` (RAID-5 `(256,1)`)** and **`k_i <= 254` (RAID-6 `(256,2)`)** | `T0` | `HRAID-002`, `HRAID-011` |
| `R-02` | Portable vs Intel ISA-L SIMD byte-exact differential equivalence using dedicated `uint16_t` `ProductAxisMatrixV22` across `k_i in [1..255]` (`p=1`) & `[2..254]` (`p=2`) | `T0` | `HRAID-002`, `HRAID-011` |
| `R-03` | Commutative parity-of-parity invariance actually executed across all `6! = 720` axis encoding orders on mixed 6D tensors | `T0` | `HRAID-002`, `HRAID-011` |
| `R-04` | Exhaustive `196,860`-mask stopping-set verification on `4x4` (5/5, 5/6, 6/6) & `2x2x2`, residual-rank solver witnesses (`det=0x05` recoverable vs diagonal `det=0` `UNRECOVERABLE`), and non-count-based read cancellation (`V22-GRILL-R2-04..06`) | `T0` | `HRAID-003`, `HRAID-011` |
| `R-05` | Scoped single-symbol repair bound `R_repair = min_i(s_i - p_i)` (reporting theoretical/selected/actual reads) & exact repair-time lower bound `T_repair_min` | `T0` | `HRAID-003`, `HRAID-011` |
| `R-06` | Hot-Log->Cold-Hypercube batching, `HFPC` packed container liveness, complete `N_c`-receipt publication (no degraded publish!), disjoint `WA_lifecycle`, and 3-layer durability / `E_HOT_WEAKER_THAN_SLA` | `T0`/`T1` | `HRAID-006`, `PLT-016` |
| `R-07` | Orthogonal whole-domain survival (`|A_i| <= p_i`), actual-occupancy uneven bound (`sum_{j=1}^f c_j <= p_i`, catching `3/3/2` AZ & `5/1/1/1` rack), anti-colocation & Raft voter-domain quorum checks (Community + Enterprise) | `T0`/`T2` | `HRAID-005`, `HRAID-012` |
| `R-08` | Community `2..4`-node plain 1D RAID-5 (`3+1`/`2+1`) pre-`M-050` default + legacy `5..7`-node Enterprise 1D continuity + `HFS-C-0060` non-regression | `T0`/`T1` | `PLT-004`, `HRAID-001`, `PLT-018` |
| `R-09` | Ordered-schema golden vectors + single-field-mutation rejection for `HFPR` (36 B), `HFPX` (368 B), `HFWR` v2.2 (260 B), `HFPT` (400 B), `QuorumCertV21` zero-trust recomputation, and sparse 65,536-opcode dispatch (`0x0080..0x0323`, retiring `0x0200..0x023F`) | `T0` | `PLT-013`, `HRAID-004` |
| `R-10` | `HFPT` 9-phase (`0..8`) online `RESTRIPE` & `CELL_MOVE` (Federation Directory `0x0323` linearization point, range `reservation_token`, atomic `S0`+delta fence, replay-before-verify, clean pre-commit abort) across all crash cutpoints | `T0`/`T1` | `HRAID-008`, `PLT-016` |
| `R-11` | Compact-stride & relocation-safe 6-condition `APPEND_Q` & `DROP_Q` (outermost-axis zero-padding PASS vs interior-axis shift / nonzero-plane REJECT `E_APPEND_Q_INELIGIBLE` + full P/Q relocation budget) | `T0` | `HRAID-009`, `HRAID-011` |
| `R-12` | Mixed-geometry reads during live restripe + Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` invariance + `HFGP` v2.1 physical-layout (`purpose_tag=6`) vs logical (`purpose_tag=2`) anti-resurrection | `T0`/`T1` | `VER-010`, `HRAID-008`, `PLT-016` |
| `R-13` | Unlimited `2^K` Multi-Cell Federation (`N = M * N_cell`), honest cold (`4+ceil(log_256 M)`) vs warm (`<=2`) paged roster (`u64` counters tested at `2^32`), and ownership-scoped GC barrier | `T0`/`T2+` | `PLT-018`, `HRAID-007`, `HRAID-012` |
| `R-14` | Entitlement Continuity Law: expired license NEVER blocks existing-membership writes, 1-for-1 replacement, repair, or shrink | `T0`/`T1` | `PLT-018`, `PLT-016`, `HRAID-012` |
| `R-15` | Derived Agentic Topology Advisor determinism: live byte-exact regeneration of `Blueprint_Topology_Advisor_Truth.{json,md}`, exact integer ceil, waterline unequal-capacity math, non-`2^K` DP enumeration, all 14+ rejection codes, `NEEDS_INPUT` & signed qualification provenance | `T0` | `HRAID-010`, `HRAID-011` |
| `R-16` | Live `T2`/`T2+` physical multi-node Product-RAID qualification + `v2.0 -> v2.2` rolling upgrade (4-node Community RAID-5 + `8`/`16`/`64`/multi-cell switching under `dm-flakey` & correlated domain faults; exit `77` outside lab) | `T2`/`T2+` | `HRAID-012`, `M-060` |
