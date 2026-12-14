# HarnessFS v2.2 Normative Specification: Community 4-Node Plain RAID-5, Unlimited `2^K` Multi-D Hypercube Product RAID-5/6 Switching & Multi-Cell Federation

> Governs `HRAID-001..012`, `PLT-013..016`, `PLT-018`, `HA-011..013`, `SEC-010`, `VER-009..011`, `M-055`, `M-060`, and the mechanically derived Agentic Topology Advisor Truth Source (`Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}` + `Docs/refactor/verify/advisor_query.py`).
>
> **Core Architectural Separation**:
> `HarnessFS v2.2 = Immutable HOT/COLD + GF(2^8) Product RAID + Small Raft Groups (3/5 voters) + Multi-Cell Federation (N = M * N_cell) + Monorepo GitLab Forge (06)`
>
> A storage erasure topology is NOT a consensus protocol. A storage target is NOT automatically a Raft voter. A recoverable data stripe is NOT authority to mutate namespace state.

---

## 1. Edition Boundary & Release Lineage Continuity

| Edition | Storage Nodes (`N`) | Default / Admitted COLD Protection | HOT Protection | Control Plane | Feature Mask |
|---|---:|---|---|---|---|
| **Community** | `2` | `REP2` (fallback) | `REP2` | 2-node + witness Raft | `0x000F` (`HFSP` v2.0) |
| **Community** | `3` | Plain 1D **RAID-5 `2+1`** (`66.67%`, `1.500x` WA, `F_any=1`, `R_repair=2`) | `REP2` | 3-voter Raft | `0x000F` (`HFSP` v2.0) |
| **Community** | `4` | Plain 1D **RAID-5 `3+1`** (`75.00%`, `1.333x` WA, `F_any=1`, `R_repair=3`) | `REP2` | 3-voter Raft (+1 non-voting storage node) | `0x000F` (`HFSP` v2.0) |
| **Enterprise (Single Cell)** | `8 (2^3) .. 2^{16}` | Customer-configurable `d`-D (`1 <= d <= 6`) × `{RAID-5, RAID-6}` Product RAID (`HFPR`/`HFPX`) | Policy-bound `REP2`/`REP3` or sync coded staging | Small 3-voter or 5-voter Cell Raft Authority | `0x020F`..`0x0E3F` |
| **Enterprise (Federated)** | `2^K` (`8 .. ∞`, `N = M * N_cell`) | Federated independent Product-RAID cells (`M = 2^{K-B}` cells of `N_cell = 2^B`, or arbitrary sum of qualified `2^B` cells) | Per-cell policy-bound HOT | 3/5-voter Federation Directory + per-cell 3/5-voter Placement Authorities | `0x0A0F`..`0x0E3F` |

- **Community 4-Node Plain RAID-5 Policy**: Community remains strictly limited to `2..4` **storage nodes** (not 4 drives cluster-wide; witnesses and FUSE clients do not contribute storage capacity). Community's default 4-node plain 1D RAID-5 (`3+1`) and 3-node plain 1D RAID-5 (`2+1`) is an admission/default policy over `HFSP` v2.0 that NEVER invalidates pre-existing v2.0 RAID-6 records, compatibility tests, or frozen `M-050 -> HFS-C-0060 -> HFS-E-0001` qualification evidence.
- **Enterprise Unlimited `2^K` Scaling**: Starting from `8` (`2^3`) nodes to unlimited `2^K` nodes, customers freely configure dimension count `d` (`1 <= d <= 6`) and per-axis RAID-5 (`p_i = 1`) / RAID-6 (`p_i = 2`) profiles (uniform or heterogeneous across axes) and switch geometries online without downtime.

---

## 2. Exact Product-Code Mathematics (Verified over `GF(2^8)`)

### 2.1 Cell Geometry & Capacity Laws

For an Enterprise storage cell:

- Dimensions: `1 <= d <= 6`
- Per-axis physical width: `s_i = 2^{b_i}` with `1 <= b_i <= 8` (`2 <= s_i <= 256`), cell exponent `B = sum_{i=1}^d b_i`, production single-cell profile `3 <= B <= 16` (`8 <= N_c <= 65,536`, subject to hardware qualification profile; larger deployments federate).
- Per-axis parity symbols: `p_i in {1 (RAID-5), 2 (RAID-6)}`.
- Per-axis systematic data symbols: `k_i = s_i - p_i >= 1`.
  - **Reject `s_i = 2, p_i = 2`** (`k_i = 0`, `E_EMPTY_AXIS`).
  - **Honesty Label**: An axis with `s_i = 2, p_i = 1` (`k_i = 1`) is mathematically valid (1 data + 1 mirror parity = 2-way replication along that axis), and MUST be explicitly labeled a **replication axis (`1+1`)**, NEVER misrepresented as ordinary multi-data RAID-5.
- Cell physical stripe positions: `N_c = prod_{i=1}^d s_i = 2^B`.
- Data positions per stripe: `D = prod_{i=1}^d k_i`; total parity positions: `P = N_c - D`.
- Storage efficiency and full-stripe COLD write amplification:
  - `eta = D / N_c = prod_{i=1}^d (1 - p_i / s_i)`
  - `WA_cold = 1 / eta = N_c / D`

### 2.2 Canonical `GF(2^8)` Codec & Why `GF(2^16)` Is Unnecessary

Every axis component code operates exclusively in HarnessFS's existing finite field **`GF(2^8)`** with irreducible polynomial **`0x11D`** (`x^8 + x^4 + x^3 + x^2 + 1`) and primitive generator **`alpha = 0x02`** (matching `src/codec/codec.cc:51` and `src/codec/portable.cc:17`, verified to generate all 255 nonzero field elements).

For axis `i` with `k_i` systematic data positions and `p_i in {1, 2}` parity rows, the systematic generator matrix is:

- Row `0..k_i-1`: Identity `I_{k_i}`
- Parity row `P` (`x_i = k_i`): `[1, 1, ..., 1]` -> `P = XOR_{j=0}^{k_i-1} x_j` (pure SIMD XOR; zero finite-field multiplication!)
- Parity row `Q` (`x_i = k_i + 1`, present iff `p_i == 2`): `[1, alpha, alpha^2, ..., alpha^{k_i-1}]` -> `Q = XOR_{j=0}^{k_i-1} (alpha^j * x_j)` via Intel ISA-L `ec_init_tables` + `ec_encode_data` cached per `(field_id=1, k_i, p_i)` (never building a giant `N_c x D` dense matrix!).

**Theorem (Zero `GF(2^16)` Needed for Unlimited `2^K`)**: On any RAID-6 axis, any two-erasure determinant at distinct information indices `a != b` is `det([[1, 1], [alpha^a, alpha^b]]) = alpha^a + alpha^b != 0` iff `alpha^a != alpha^b`. Because `GF(2^8)` has `255` distinct nonzero elements and every axis satisfies `s_i <= 256` (`k_i <= 254`), every component code is strictly MDS over `GF(2^8)` regardless of how large `N_c = prod(s_i)` or federated `N = M * N_c` becomes. **Field cardinality constrains per-axis width `s_i`, NEVER total cluster or stripe size.**

### 2.3 Commutative Parity-of-Parities (`PP / QP / PQ / QQ`)

For input data tensor `X` of shape `(k_0, ..., k_{d-1})`, the encoded tensor is the mode-`i` tensor product:

`Y = X x_0 G_0 x_1 G_1 ... x_{d-1} G_{d-1}`, equivalently `vec(Y) = (G_{d-1} kron ... kron G_0) vec(X)` (axis 0 fastest).

Because multiplication in `GF(2^8)` is commutative and finite sums distribute, `(X x_i G_i) x_j G_j == (X x_j G_j) x_i G_i` for all distinct axes `i != j`. All `d!` axis encoding orders produce **byte-identical** parity-of-parity intersections (exhaustively verified across all `6! = 720` encoding orders on 6D mixed `4^6`):

- `PP = XOR_{a,b} X_{a,b}`
- `QP = XOR_{a,b} alpha^a * X_{a,b}`
- `PQ = XOR_{a,b} alpha^b * X_{a,b}`
- `QQ = XOR_{a,b} alpha^{(a+b) mod 255} * X_{a,b}`

**Canonical Encoding Law**:
1. Fill systematic data tensor in axis-0-fastest flattened order `v(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} s_j`.
2. Deterministically zero-pad the unused tail `D * B - L` of the final systematic region.
3. Encode axes sequentially `i = 0, 1, ..., d-1`, where each subsequent axis encodes both systematic data AND all parity planes produced by earlier axes (**parity-of-parity intersections are mandatory**; skipping intersections breaks product distance!).
4. Apply epoch-bound physical placement mapping strictly AFTER logical tensor encoding.

---

## 3. Exact Durability, Stopping-Set & Repair Bounds

### 3.1 Exact Minimum Distance & Stopping Set (`d_min = S_min`)

Each axis component MDS code has minimum distance `delta_i = p_i + 1` (`2` for RAID-5, `3` for RAID-6). By tensor-product slice induction:

- **Exact Minimum Distance**: `d_min = prod_{i=1}^d (p_i + 1)`
- **Guaranteed Arbitrary Failure Tolerance**: `F_any = d_min - 1 = prod_{i=1}^d (p_i + 1) - 1`
- **Minimum Iterative-Peeling Stopping Set**: `S_min = d_min = prod_{i=1}^d (p_i + 1)` (attained by an erased Cartesian sub-box of side lengths `(p_0+1) x ... x (p_{d-1}+1)`, exhaustively verified across all `196,860` nonempty erasure masks on `4x4` RAID-5/5, `4x4` RAID-5/6, `4x4` RAID-6/6, and `2x2x2`).

**Mandatory Honesty Law**:
- Every erasure pattern of size `<= F_any` is 100% recoverable by iterative line peeling (decoding any axis line with `1 <= missing <= p_i`).
- Patterns of exact size `d_min` can be **information-theoretically unrecoverable** (worst-case adversarial box), even though random peeling survives much higher failure fractions.
- Stalled patterns larger than `d_min` that are NOT rank-deficient may be recovered via an optional bounded residual Gaussian-elimination solver (`max_unknowns <= 64`) over `GF(2^8)`.
- **NEVER advertise total parity count `P = N_c - D` as arbitrary failure tolerance!**

### 3.2 Exact Single-Disk Repair Read Bound

Reconstructing one missing symbol along the cheapest intact axis `i` requires reading `k_i = s_i - p_i` surviving helper symbols on that line:

- **Exact Minimum Single-Disk Repair Reads**: `R_repair = min_{i=1..d} (s_i - p_i) = min_i k_i`
- **Lower-Bound Proof**: Given `< min_i k_i` helper positions, assign each helper to an axis where its coordinate differs from the missing target; each axis component code admits a nonzero codeword vanishing on its assigned helpers and nonzero at the target; their tensor product vanishes on every helper while remaining nonzero at the target, proving reconstruction is information-theoretically impossible with fewer than `min_i k_i` reads.
- **Production Axis Selector**: Choose the minimum-cost *available* axis incorporating network locality (intra-rack before cross-rack/WAN), link bandwidth, and device queue depth.

### 3.3 Reference Geometry Comparison Table (Exact Math + Monte Carlo Random-Peeling Survival)

| Cell Nodes (`N_c`) | Geometry (`s_i`) | Axis RAID (`p_i`) | Data (`D`) | Efficiency (`eta`) | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min - 1`) | Min Stopping `d_min` | Min Repair Reads (`R_repair`) | Approx. 50%-Threshold Random Peeling Survival¹ |
|---:|---|---|---:|---:|---:|---:|---:|---:|---|
| 3 | `3` (Community) | `5` | 2 | `66.67%` | `1.500x` | `1` | `2` | `2` | 1 disk (exact) |
| 4 | `4` (Community) | `5` | 3 | `75.00%` | `1.333x` | `1` | `2` | `3` | 1 disk (exact) |
| 8 | `8` | `5` | 7 | `87.50%` | `1.143x` | `1` | `2` | `7` | 1 disk (exact) |
| 8 | `8` | `6` | 6 | `75.00%` | `1.333x` | `2` | `3` | `6` | 2 disks (exact) |
| 8 | `4x2` (axis 1 = repl) | `5/5` | 3 | `37.50%` | `2.667x` | `3` | `4` | `1` | ~45% |
| 16 | `4x4` | `5/5` | 9 | `56.25%` | `1.778x` | `3` | `4` | `3` | ~37% |
| 16 | `4x4` | `5/6` | 6 | `37.50%` | `2.667x` | `5` | `6` | `2` | ~55% |
| 16 | `4x4` | `6/6` | 4 | `25.00%` | `4.000x` | `8` | `9` | `2` | ~68% |
| 32 | `8x4` | `5/5` | 21 | `65.63%` | `1.524x` | `3` | `4` | `3` | ~27% |
| 64 | `8x8` | `5/5` | 49 | `76.56%` | `1.306x` | `3` | `4` | `7` | ~19% |
| 64 | `8x8` | `5/6` | 42 | `65.63%` | `1.524x` | `5` | `6` | `6` | ~29% |
| 64 | `8x8` | `6/6` | 36 | `56.25%` | `1.778x` | `8` | `9` | `6` | ~39% |
| 64 | `4x4x4` | `5/5/5` | 27 | `42.19%` | `2.370x` | `7` | `8` | `3` | ~54% |
| 256 | `16x16` | `5/5` | 225 | `87.89%` | `1.138x` | `3` | `4` | `15` | ~10% |
| 512 | `8x8x8` | `5/5/5` | 343 | `66.99%` | `1.493x` | `7` | `8` | `7` | ~30% |
| 4,096 | `16x16x16` (`16^3`) | `6/6/6` | 2,744 | `66.99%` | **`1.493x`** | `26` | `27` | `14` | ~27.8% (~1,140 random disks) |
| 4,096 | `8x8x8x8` (`8^4`) | `5/5/5/5` | 2,401 | `58.62%` | **`1.706x`** | `15` | `16` | `7` | ~36.8% (~1,507 random disks) |
| 4,096 | `8x8x8x8` (`8^4`) | `6/6/6/6` | 1,296 | `31.64%` | **`3.160x`** | `80` | `81` | `6` | ~59.8% (~2,450 random disks) |
| 4,096 | `4^6` | `5/5/5/5/5/5` | 729 | `17.80%` | **`5.619x`** | `63` | `64` | `3` | ~78.5% (~3,215 random disks) |

¹ Empirical Monte Carlo uniform-random-failure peeling threshold is **informational only** — SLA guarantees MUST quote exact `F_any = d_min - 1` and exact orthogonal domain bounds! Notice how `4^6` (`5.619x` WA, `d_min=64`, `R_repair=3`) vs `8^4` RAID-5 (`1.706x` WA, `d_min=16`, `R_repair=7`) vs `16^3` RAID-6 (`1.493x` WA, `d_min=27`, `R_repair=14`) represent concrete Pareto trade-offs for 4,096 nodes, and federating 64 cells of `8x8` RAID-5/6 (`1.524x` WA, `6` repair reads) avoids 4,096-node stripe blast radius entirely!

---

## 4. Hot-Log to Cold-Hypercube Full-Stripe Batching (Solving In-Place Small-Write Amplification)

In traditional in-place product RAID, modifying a single systematic symbol dirties itself and every parity intersection containing it, yielding **exact in-place write amplification**:

`W_inplace = prod_{i=1}^d (1 + p_i) = d_min` (`4x` for `8x8` RAID-5, `9x` for `8x8` RAID-6, `64x` for `4^6` RAID-5, `81x` for `8^4` RAID-6; uncached RMW = `2 * d_min` I/Os!).

HarnessFS v2.2 **eliminates foreground product-code RMW entirely** via its existing immutable two-tier architecture:

1. **Foreground Random / Small Writes / Tails -> Immutable HOT Log (`REP2`/`REP3`)**: Writes append sequentially to replicated HOT segments, collect Ed25519 receipts, commit via small-group Raft CAS, and ACK the client with **zero** product-code parity reads or updates.
2. **Sequential Full-Stripe Bypass**: Complete aligned sequential writes of size `>= D * B` may bypass HOT staging and encode directly into immutable COLD product stripes.
3. **Background Coldifier -> Immutable COLD Product Stripes**: Coalesces/packs cold HOT extents into full stripes (`D * B` logical bytes), executes single-pass commutative `GF(2^8)` encoding, writes all `N_c` shards in parallel, verifies `N_c` signed `HFWR` v2.2 receipts, atomically publishes the `HFPX` locator generation, and retires old HOT extents strictly via `HFGP` v2.1.
4. **Honest Lifecycle Write Amplification**:
   `WA_lifecycle = r + c * (N_c / (u * D)) + WA_GC + WA_meta`
   where `r` is HOT replication factor, `c` is fraction of ingested bytes coldified (after overwrites/deletes), and `u in (0, 1]` is stripe fill fraction.
5. **Honest HOT-vs-COLD Durability Classes (`E_HOT_WEAKER_THAN_SLA`)**: A `REP2` (`F_any=1`) or `REP3` (`F_any=2`) HOT tier CANNOT claim a high-dimensional COLD arbitrary-failure SLA (`F_any >= 3`) for newly acknowledged writes! Deployments requiring strict immediate durability at `F_any > r - 1` MUST either explicitly expose separate HOT vs COLD durability classes OR require synchronous coded staging / higher HOT replication matching the SLA before acknowledging.

---

## 5. Orthogonal Fault-Domain Placement & Uneven Domain Bound

Each logical coordinate `x = (x_0, ..., x_{d-1})` (`0 <= x_i < s_i`) maps via an epoch-bound, Merkle-authenticated placement tree (`placement_root`) to a physical `(node_id, device_uuid, device_incarnation, domain_path)`.

1. **Orthogonal Whole-Domain Survival Theorem**: If correlated failures remove complete coordinate slices `A_i subset {0..s_i-1}` along each axis `i` (`E = union_i {x : x_i in A_i}`), the stripe is recoverable **if and only if**:
   `|A_i| <= p_i` for ALL `i in {0..d-1}`.
   (Example: a `4x4x4` cell mapping Axis 0 -> Rack [RAID-5], Axis 1 -> Power Group [RAID-6], Axis 2 -> AZ [RAID-5] survives simultaneously 1 full rack slice + 2 full power slices + 1 full AZ slice, leaving `3*2*3 = 18` of 64 shards — while its arbitrary failure tolerance remains strictly `F_any = 2*3*2 - 1 = 11`!)
2. **Exact Uneven Domain-Mapping Bound**: When `s_i` slices on axis `i` map across `q` physical domains with descending slice counts `c_1 >= c_2 >= ... >= c_q` (`sum c_j = s_i`), surviving **any** `f` failed domains along axis `i` holds **if and only if**:
   `sum_{j=1}^f c_j <= p_i`.
   - **Concrete Counterexample**: Mapping `s_i = 8` slices across `q = 3` AZs yields counts **`3/3/2`**. Since `c_1 = 3 > p_i` for BOTH RAID-5 (`1`) and RAID-6 (`2`), **neither RAID-5 nor RAID-6 survives a full AZ outage**! The advisor MUST reject this claim with `E_DOMAIN_OVERLOAD`.
3. **Nonseparable Layout Rule**: When physical infrastructure does not factor into clean Cartesian axes, materialize the exact erasure mask for every required failure scenario and run exact iterative peeling / surviving-generator rank verification before admitting the topology.
4. **Mandatory Anti-Colocation & Metadata Independence Rules**:
   - Never map two coordinates of the same stripe onto the same storage node in a node-failure profile (`E_NODE_COLOCATION`).
   - Multiple NVMe drives inside one host do NOT create independent host failure domains (`4 nodes x 24 SSDs` = 4 host domains, not 96 independent hosts!).
   - A rack and its single ToR switch are correlated (`E_DOMAIN_ALIAS`), not orthogonal axes.
   - Validate Raft metadata quorum survival (`floor(|V|/2) + 1` voters surviving) **independently** of data-stripe survival (`E_QUORUM_UNAVAILABLE`).

---

## 6. Crash-Safe Online `d`-D & `RAID-5 <-> RAID-6` Switching (`HFPT` v2.2)

**Core Invariant**: *An object owns logical bytes (`HFMB`/`BlobCID`/`VersionID`); a locator generation (`HFPX` -> `HFPR`) owns physical encoding.* Geometries are immutable once published. Changing the cell default NEVER reinterprets existing bytes in place.

### 6.1 10-Phase `HFPT` Transition State Machine (`operation: 1=RESTRIPE | 2=APPEND_Q | 3=DROP_Q | 4=CELL_MOVE`)

| Phase | Name | Durable State & Invariants |
|---:|---|---|
| `0` | `PLANNED` | Validate source/target `HFPR`, features, placement domains, per-device headroom & policy |
| `1` | `PINNED` | Pin source root at `base_seq_S0`; register source/target/staging/delta roots in `HFGP` v2.1 |
| `2` | `ROUTING` | Route new allocations to target geometry; start bounded delta journal |
| `3` | `COPYING` | Decode/verify source -> encode/stage immutable target stripes in bounded PG/object ranges |
| `4` | `VERIFIED` | Verify logical content digests, full target placement proofs & fresh target-bound `HFWR` receipts |
| `5` | `CAUGHT_UP` | Replay mutations cleanly through fenced sequence `fenced_seq_S1` |
| `6` | `COMMITTED` | Single atomic Raft CAS publishes target locator/root generation binding `plan_digest` |
| `7` | `RETIRING` | Drain in-flight readers and snapshots pinned exclusively to source-only extents |
| `8` | `DONE` | Complete `HFGP` v2.1 + `QuorumCertV21` authorized retirement of unreferenced source extents |
| `9` | `ABORTED` | Pre-commit cancellation (`phase < 6`); safely retire unreferenced staging extents |

Every phase transition advances via idempotent `(plan_uuid, revision, expected_phase)` CAS with strict predecessor-digest chaining (`previous_plan_digest`). Pre-commit (`phase < 6`), abort is safe; post-commit (`phase >= 6`), rolling back is a **new forward transition**, NEVER an unlogged pointer reversal.

### 6.2 Default Path (`RESTRIPE`) vs. Strict 6-Condition `APPEND_Q` / `DROP_Q` Fast Path

- **`RESTRIPE` (Default for `d <-> d'`, width changes, domain changes, and general fixed-width `RAID-5 <-> RAID-6`)**:
  Reconstruct verified logical bytes -> encode target `HFPR` -> write target shards -> collect fresh `HFWR` v2.2 receipts -> verify `logical_content_digest` -> atomic Raft CAS. Minimum additional target capacity before source retirement:
  `C_target >= ceil(L / (D_t * B_t)) * N_t * B_t` (+ HOT backlog, delta journal, repair reserve, and operational headroom enforced **per affected device/domain**, rejecting insufficient headroom with `E_MIGRATION_ENOSPC`).
- **Mathematical Restriction on `APPEND_Q` (`RAID-5 -> RAID-6` Fast Path)**:
  Changing fixed-width `s` RAID-5 (`k_5 = s - 1`, e.g., `D0..D6, P`) to fixed-width `s` RAID-6 (`k_6 = s - 2`, e.g., `D0..D5, P, Q`) removes one data position (`D6`), so full stripes CANNOT simply append `Q` (`1,000/1,000` incompatible when removed planes contain nonzero data; `1,000/1,000` compatible when removed planes are zero-padded!).
  `APPEND_Q` is permitted **ONLY when ALL 6 conditions hold** (otherwise reject with `E_APPEND_Q_INELIGIBLE` and fall back to `RESTRIPE`):
  1. Target information tensor equals the retained source information tensor byte-for-byte.
  2. Existing `P` and retained parity intersections remain coefficient-compatible under `GF(2^8)` `0x11D`.
  3. Removed information planes are provably canonical zero padding (or explicitly reserved empty slots in the source profile).
  4. Every retained physical shard is independently read-verified against `shard_merkle_root`.
  5. Newly generated `Q` planes include ALL required parity-of-parity intersections (`prod_{j != i} s_j` for single-axis upgrade, plus `Q-Q` and higher-order intersections for multi-axis upgrades).
  6. Target placement passes orthogonal domain validation and issues **fresh target-bound `HFPX`/`HFWR` receipts** (never transplanting source receipts!).
  Silent width expansion `s -> s + 1` violates power-of-two geometry and MUST NEVER be silently admitted.
- **`DROP_Q` (`RAID-6 -> RAID-5`)**: Metadata-only ONLY when newly exposed data positions are canonical zero padding and target receipts/placement proofs are freshly certified; otherwise `RESTRIPE`.
- **Mixed-Geometry Reads & Forge Invariance**: Reads ALWAYS decode using the locator's recorded `HFPX -> HFPR` geometry (never the cluster default). A single file or snapshot may mix old and new geometries seamlessly. Monorepo Forge `BlobCID`, `VersionID`, `TreeID`, and `CommitID` are 100% invariant across physical restripes!
- **All 9 Crash Cutpoints & `HFGP` v2.1**: Pre-pin (no-op), post-pin/pre-copy (resume/abort), mid-staging (resume verified coverage, discard invalid), post-receipt/pre-progress (re-discover receipts), post-verify/pre-CAS (source authoritative), uncertain CAS (resolve strictly via committed Raft state), post-CAS/pre-retire (target authoritative, source pinned), mid-GC (resume matching certified `HFGP` v2.1 intents), post-target-disk-replacement (invalidate affected proofs & rebuild). **Zero timeout-based deletion; zero last-source deletion before target commit.**

---

## 7. Unlimited `2^K` Scaling via Multi-Cell Federation (`N = M * N_cell`)

To support unlimited `2^K` machines (`8`, `16`, `64`, `256`, `1,024`, `4,096`, `65,536`, `1,048,576+`) without bloated consensus quorums or million-node stripes:

- **Scale Factorization**: `N = M * N_cell` (`N = 2^K`, `N_cell = 2^B`, `M = 2^{K-B}` for strict power-of-two deployments; generalized federation also permits arbitrary sums of independently qualified `2^B` cells for non-power-of-two fleets like `24 = 3 x 8` or `96 = 64 + 32`).
- **Decoupled Small Raft Control Plane**:
  - Federation Directory: 3 or 5 Raft voters (maps namespace ranges & cells).
  - Sharded Namespace Authorities: 3 or 5 Raft voters each (strictly one canonical owner per mutable namespace range).
  - Per-Cell Placement Authorities: 3 or 5 Raft voters each (manages `HFPX`/`HFPT` & cell PG locator groups).
  - Uses existing CFT joint-consensus (`C_old,new`) reconfiguration; storage targets are NOT voters.
- **Paged Hierarchical Roster**: `Federation Roster Root -> Cell Directory Pages -> Cell Roster Root -> Domain Pages -> Node Pages -> Device Records` (`<= 64 KiB` immutable pages, fanout `<= 256`, BLAKE3 parent-child digests, `O(log_256 N)` lookup, cell-scoped storage IDs eliminating global flat index ceilings, copy-on-write roots committed in Raft).
- **Federation Honesty**: Multi-cell federation provides **horizontal scale & blast-radius isolation**, NOT cross-cell data redundancy! Surviving complete loss of an entire cell requires explicit cross-cell replication or disaster recovery, never attributed to intra-cell Product RAID.

---

## 8. Product-RAID Verification Matrix (`R-01..R-16`)

| ID | Verification Obligation | Tier | Owner |
|---|---|---|---|
| `R-01` | `GF(2^8)` (`0x11D`, `alpha=0x02`) 255-element primitive generator & MDS 2-erasure non-singularity across `s_i <= 256` | `T0` | `HRAID-002`, `HRAID-011` |
| `R-02` | Portable vs Intel ISA-L SIMD byte-exact differential equivalence for `p_i in {1, 2}` across all `k_i in [1..254]` | `T0` | `HRAID-002`, `HRAID-011` |
| `R-03` | Commutative parity-of-parity invariance across all `d!` encoding orders (incl. all `720` orders on 6D mixed `4^6`) | `T0` | `HRAID-002`, `HRAID-011` |
| `R-04` | Exhaustive minimum distance & stopping set `d_min = S_min = prod(p_i+1)` on `4x4` (5/5, 5/6, 6/6) & `2x2x2` (196,860 masks) + randomized `4^6`/`8^4`/`16^3` | `T0` | `HRAID-003`, `HRAID-011` |
| `R-05` | Single-disk minimum repair read lower bound `R_repair = min_i(s_i - p_i)` & locality-aware axis selection | `T0` | `HRAID-003`, `HRAID-011` |
| `R-06` | Hot-Log to Cold-Hypercube full-stripe batching eliminates `d_min` foreground RMW & enforces `E_HOT_WEAKER_THAN_SLA` | `T0`/`T1` | `HRAID-006`, `HRAID-012` |
| `R-07` | Orthogonal whole-domain survival (`|A_i| <= p_i`) & uneven domain bound (`sum_{j=1}^f c_j <= p_i`, catching `3/3/2` AZ overload) | `T0`/`T2` | `HRAID-005`, `HRAID-012` |
| `R-08` | Community `2..4`-node plain 1D RAID-5 (`3+1` / `2+1`) admission & v2.0 `HFSP` / `HFS-C-0060` non-regression | `T0`/`T1` | `HRAID-001`, `PLT-018` |
| `R-09` | Typed golden vectors + single-field-mutation rejection for `HFPR` (36 B), `HFPX` (312 B), `HFWR` v2.2 (260 B), `HFPT` (368 B) | `T0` | `PLT-013`, `HRAID-004` |
| `R-10` | `HFPT` 10-phase online `RESTRIPE` (`d <-> d'`, `RAID-5 <-> RAID-6`) across all 9 crash cutpoints & uncertain Raft CAS | `T0`/`T1` | `HRAID-008`, `HRAID-012` |
| `R-11` | Strict 6-condition `APPEND_Q` (1,000/1,000 zero-padded PASS, 1,000/1,000 nonzero-plane REJECT `E_APPEND_Q_INELIGIBLE`) & `DROP_Q` | `T0` | `HRAID-009`, `HRAID-011` |
| `R-12` | Mixed-geometry reads during live restripe + Monorepo Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` invariance + `HFGP` v2.1 anti-resurrection | `T0`/`T1` | `VER-010`, `HRAID-008`, `HRAID-012` |
| `R-13` | Unlimited `2^K` Multi-Cell Federation (`N = M * N_cell`), `O(log_256 N)` paged roster (`> 1,024` devices) & single-owner fencing | `T0`/`T2+` | `PLT-018`, `HRAID-007`, `HRAID-012` |
| `R-14` | Entitlement Continuity Law: expired license NEVER blocks existing-membership writes, 1-for-1 replacement, repair, or shrink | `T0`/`T1` | `PLT-018`, `HRAID-012` |
| `R-15` | Derived Agentic Topology Advisor determinism: live `derived_from_sha256` parity, Pareto optimality, non-`2^K` honesty, all 14 rejection codes & `NEEDS_INPUT` | `T0` | `HRAID-010`, `HRAID-011` |
| `R-16` | Live `T2`/`T2+` physical multi-node Product-RAID qualification (4-node Community RAID-5 + `8`/`16`/`64`/multi-cell switching under `dm-flakey` & correlated domain faults; exit `77` outside lab) | `T2`/`T2+` | `HRAID-012`, `M-060` |
