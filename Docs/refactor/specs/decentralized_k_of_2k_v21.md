# HarnessFS v2.1 Normative Specification: Decentralized `N = 2^K` Hypercube Cluster with Any-`K` Consensus & Sovereign Recovery

> Governs `PLT-013..016`, `HA-011..013`, `SEC-010`, `VER-009..011`, `MESH-001..015`, `M-055`, `M-060`.
> Feature bits: `kWideRecoveryLayoutFeature` (`1ULL << 6`), `kScopedRecoveryEpochFeature` (`1ULL << 7`), optional `kByzantineAuthorityFeature` (`1ULL << 8`).
> Command ranges: `0x0200..0x021F` (Recovery/Seal), `0x0220..0x023F` (Authority).

---

## 1. Exact Mathematical Truth & Impossibility Bounds (Zero Hand-Waving)

The goal *"support `2^K` decentralized machines online, and with any `K` machines form consensus and recover"* comprises **three distinct mathematical problems**: (1) **information recovery** (threshold), (2) **recovery cryptographic authority** (threshold), and (3) **globally unique canonical write consensus** (quorum intersection).

### 1.1 Pigeonhole Quorum Intersection & CAP Indistinguishability Theorem
For universe `|U| = N = 2^K` and any permitted write quorums `A, B` of size `K`:
- `min |A ∩ B| = max(0, 2K - 2^K)`. Since **`2^K >= 2K` for ALL integers `K >= 2`**, **`min |A ∩ B| = 0`** and up to **`floor(2^K / K)` mutually disjoint size-`K` islands** exist simultaneously (`K=2->2`, `K=4->4`, `K=5->6`, `K=8->32`, `K=10->102` disjoint islands!).
- **Indistinguishability Proof**: If disjoint `K`-node islands `A` and `B` must both be live when the rest crash (`CAS(main, C0 -> C_A)` in `E_A`; `CAS(main, C0 -> C_B)` in `E_B`), then under a network partition `E_{AB}` separating `A` and `B`, both succeed concurrently — violating single-history linearizability. Hypercubes, VRFs, FROST, BLS, timeouts, or post-hoc longest-chain rules **cannot** defeat this theorem.
- **Byzantine Bound (`n >= 3f + 1`)**: Among `n` consensus members with `<= f` Byzantine faults, honest intersection (`2q - n > f`) + liveness (`q <= n - f`) forces `n >= 3f + 1` and conservative quorum `q = n - f` (`2f+1` at `n=3f+1`).

### 1.2 Information-Theoretic Cut-Set Lower Bound (`A_min = 2^K / K`)
If `H(X) = B` bits must be recoverable from ANY `K`-subset `S` (`H(X | Y_S) = 0`), summing `B <= sum_{i in S} H(Y_i)` over all `C(N, K)` subsets yields **`sum_{i=1}^N H(Y_i) >= (N / K) * B = (2^K / K) * B`**.
- **Hard Law**: Neither fountain codes (RaptorQ RFC 6330), LRC, nor hierarchical coding can beat `2^K / K` for universal arbitrary-`K` recovery of incompressible data!

### 1.3 Hidden Dissemination Bound (`|W| = N`)
If only `w` of `N` nodes hold durable shards before acknowledging a strict stripe (`1` shard/node, dimension `r = K`), universal recovery across all `|S| = K` requires `w >= N - K + r = N` (**all `N` durable shard receipts**!). Therefore, HarnessFS MUST separate **`COMMITTED`** (normal consensus + ordinary placement) from **`SOVEREIGN_SEALED`** (certified checkpoint + complete declared strict closure durably acknowledged across all `N` enrolled nodes).

### 1.4 The Defensible Product Promise (Synergy with Monorepo-GitLab!)
> **HarnessFS maintains one linearizable canonical repository history during normal operation. Subject to its declared durability profile (`sovereign-strict` vs `sovereign-control`), ANY `K` cooperating machines out of `2^K` holding valid shares can reconstruct 100% of certified protected metadata/commits/data, threshold-sign a `RECOVERY_FORK_ONLY` genesis, and form locally linearizable consensus on epoch-scoped `refs/recovery/<fork_id>/...`. Concurrent recovery islands write to disjoint registers (`R_{F_A}` vs `R_{F_B}`), never corrupting canonical `main`, and converge deterministically via set-union DAG exchange + 3-way Merkle merge + Conflict MR on reconnection.**

---

## 2. Five-Layer Constructive Architecture

### Layer I — `Q_K` Boolean Hypercube Normal Overlay + Independent Discovery (`MESH-001`)
- Vertices `V = {0, 1}^K` (`N = 2^K`), edges `popcount(x XOR y) == 1`: degree `K`, diameter `K`, `K` internally vertex-disjoint paths (verified through `K=10`), `O(K)` per-node table & routing hops, `K` synchronous broadcast rounds (`Θ(N)` total messages).
- **Critical Disconnected-Survivor Fix**: Up to `2^{K-1}` even-parity vertices are mutually non-adjacent (`0` surviving cube edges!). `Q_K` is the normal routing overlay ONLY — recovery ALWAYS uses the durable signed membership roster, endpoint catalog, direct authenticated peer dialing, and offline discovery bundles.

### Layer II — Systematic MDS Coding (`GF(2^8)`/`GF(2^16)`) & Verifiable Dispersal (`MESH-002`, `MESH-003`, `MESH-004`)
- **Reject `catid/leopard`**: Upstream `leopard.h` requires `recovery_count <= original_count`, which is illegal for `K=10, N=1024` (`1014` parity vs `10` data)!
- **Systematic Vandermonde/Cauchy RS**: `G = V * V_0^{-1}` over **`GF(2^8)`** (`x^8+x^4+x^3+x^2+1`) for `K = 2..7` (`N <= 128`) and extended `K = 8` using ALL 256 field elements including `0` (NOT RFC 5510's 255-element limit!), and **`GF(2^16)`** (`x^16+x^12+x^3+x+1`) for `K = 9..16`. All `203,258` subsets for `K = 2..5` verified invertible.
- **Wide Layout `HFMXLayoutV2`** (never widens v2.0 `HFSP` `uint8_t k,m,shard_index`): `uint32_t data_shards, total_shards, shard_bytes; uint16_t field_id, matrix_id; Digest32 logical_content_root, shard_merkle_root, placement_root`. Binary Merkle proof depth = `K` (`32K` bytes/shard: `96 B` at `K=3`, `320 B` at `K=10`).
- **Verifiable Erasure Coding (Defeating Malicious Encoder)**: Merkle inclusion alone proves membership in a vector, NOT that the vector is a valid RS codeword! Require deterministic encoding certification (`EncodingCert`: CFT trusted encoder + shard receipts; BFT requires `>= 1` honest committee validator recomputation or audited polynomial commitment) AND post-decode verification against `logical_content_root`.
- **Exact-`K` Corruption Bound (`s - b >= r`)**: At `s = r = K`, `1` corrupt/withholding survivor breaks reconstruction (`b = 0` required; corruption is 100% detected and fails closed, never fabricating zero-filled bytes!). Tolerating `b` withholding survivors requires `s >= K + b` or code dimension `r = K - b` (`A = 2^K / (K - b)`).

### Layer III — Independent Threshold Cryptography (`MESH-006`, `MESH-007`, `MESH-008`)
- **Strict Key Domain Separation**: Normal consensus key != `K`-of-`N` Recovery Signing Key != `K`-of-`N` Recovery Encryption Key != storage/developer/CI keys. **NEVER reuse the `K`-of-`N` recovery key as canonical consensus authority!**
- **Dealerless DKG + RFC 9591 FROST + Proactive Resharing**: Reviewed dealerless DKG with Feldman/Pedersen VSS commitments & complaint/exclusion transcript; two-round FROST signing with **durable single-use nonce accounting** (nonce reuse = key compromise; never restore nonce state from stale backups; identifiable abort); dynamic proactive resharing (`p'(x) = p(x) + z(x)` with `z(0)=0`, or weighted Lagrange redistribution `q_i(0) = lambda_i * s_i` across `K -> K'`, zeroizing old shares).
- **Security Reality at `K=10`**: `10/1024 = 0.98%` threshold is too low for exclusive canonical trust; confining recovery certificates strictly to `RECOVERY_FORK_ONLY` (plus hardware-isolated custodians / operator threshold for Path B canonical promotion) preserves security cleanly.

### Layer IV — Normal Online Consensus & CFT-First vs. Optional BFT Decoupling (`MESH-005`, `MESH-009`, `MESH-010`)
- **Permissioned Certified Roster**: Deterministic `Θ(K)` committee sizing under declared fault bound `F <= K - 1`: **`C_CFT = 2K - 1`** (Raft default, `O(K)` direct control messages per round, `C_old,new` joint reconfiguration) or **`C_BFT = 3K - 2`** (optional qualified HotStuff/Simplex BFT profile in `MESH-009/010`). (Hypergeometric analysis shows naive 64-node random VRF committees at `N=1024, 10%` Byzantine suffer `~2.7%` capture bound over `10^6` elections — deterministic certified committees are the safe default!)
- **Clean Decoupling**: `MESH-012..015` consume the generic `CertifiedAuthorityPort` (`PLT-013`) and have **ZERO unconditional dependency on `MESH-009/010`**, letting CFT-first (`41` new items) ship independently of optional BFT qualification (`+2` items = `43` full reference).

### Layer V — Catastrophic Recovery Forks (`MESH-011..013`) & 9-Stage `REHYDRATE` (`MESH-014`)
- **Recovery Ceremony (`R0..R5`)**: (R0) Direct peer discovery via signed roster -> (R1) Select highest verifiable `SOVEREIGN_SEALED` checkpoint -> (R2) Decode `K` verified shards per strict stripe, emit exact inventory (`COMPLETE | DEGRADED | UNAVAILABLE | UNVERIFIED`; missing economical blobs return `EIO` + `DATA_UNAVAILABLE`, NEVER `ENOENT` or zeros!) -> (R3) Threshold-sign `RecoveryEpochCertV2{authority_class = RECOVERY_FORK_ONLY, fork_id = BLAKE3("HFS-RECOVERY-FORK-v2\0" || body)}` -> (R4) Bootstrap local `K`-node consensus (`floor(K/2)+1` Raft or `K>=3f+1` BFT) with recovery-local durability (`REP2`/`REP3`/`2+2`/`3+2`/`4+2`) -> (R5) Mount read-only inherited `refs/heads/main` + writable `refs/recovery/<fork_id>/...`.
- **Reconnection & Promotion**:
  - **Path A (Original Authority Survives)**: Import & pin all recovery forks via set-union anti-entropy (`O_merged = U O_i`) -> deterministic 3-way Merkle merge + Conflict MR -> canonical approval & CI -> `CertifiedRootTxnV2`.
  - **Path B (Original Authority Permanently Lost)**: Requires **independently enforceable external fencing** of old credentials + signed recovery plan + fresh cluster UUID/CA/keys + explicit `recovery-commit` (no self-promotion!).
- **Nine-Stage `REHYDRATE` (`K -> 2^K`, Separated from Dimensional `RESIZE` `K <-> K±1`)**: CAS-guarded `HFReExpansionV21`: `R0 RECOVERY_LOCAL` -> `R1 AUTHORITY_RESOLVED` (Path A/B) -> `R2 TARGET_ENROLLED` (`2^K - K` blank non-voter staging machines) -> `R3 KEYS_READY` (fresh dealerless `K`-of-`N` DKG + all `N` share acks) -> `R4 BASE_PINNED` (`S_0` MVCC reachability pin) -> `R5 REENCODING` (strict RS `(K,N)` + `N` receipts, min new write `((N-K)/K)*B`) -> `R6 CAUGHT_UP` (durable delta journal replay through `S_1`) -> `R7 AUTHORITY_ACTIVATED` (verified quorum cutover) -> `R8 SOVEREIGN_SEALED` (`HFSovereignSealV21` distributed to all `N` nodes). Crash invariant: never delete last verified source before replacement satisfies its durability contract.

---

## 3. Deployment Sweet-Spot Matrix (`K=2..5` Strict vs. `K=6..10` Sovereign-Control)

| K | N = 2^K | Strict Layout | Strict Amp (`2^K/K`) | Crash Losses Tolerated | Post-Recovery Raft / BFT (`f/q`) | Default Profile & Mixed Amp (`p=1%` strict / `p_max` for `<=2x`) |
|---:|---:|---|---:|---:|---|---|
| **2** | 4 | `2+2` (`GF(2^8)`) | **2.000x** | 2 | `2/2` / `0/2` | `sovereign-strict` (Community-size 4-node qualification entry) |
| **3** | 8 | `3+5` (`GF(2^8)`) | **2.667x** (11.1% < REP3!) | 5 | `2/3` / `0/3` | `sovereign-strict` (**Commercial sweet spot #1**: cheaper than REP3, 2/3 Raft after 5-node loss!) |
| **4** | 16 | `4+12` (`GF(2^8)`) | **4.000x** | 12 | `3/4` / **`1/3`** | `sovereign-strict` (**Flagship high-assurance**: supports post-recovery BFT `f=1`!) |
| **5** | 32 | `5+27` (`GF(2^8)`) | **6.400x** | 27 | `3/5` / `1/4` | `sovereign-strict` (Critical source/metadata upper strict tier) |
| **6** | 64 | `6+58` (`GF(2^8)`) | 10.667x | 58 | `4/6` / `1/5` | `sovereign-control` (Tier-0+source strict, bulk `4+2`: **1.592x** at 1%, `p_max=5.46%`) |
| **8** | 256 | `8+248` (`GF(2^8)` all 256) | 32.000x | 248 | `5/8` / `2/6` | `sovereign-control` (**1.805x** at 1%, `p_max=1.64%`; async continuous sealing) |
| **10** | 1,024 | `10+1014` (`GF(2^16)`) | 102.400x | 1,014 | `6/10` / `3/7` | `sovereign-control` (**2.509x** at 1%, `p_max=0.50%`; strict metadata/source budget mandatory) |

Telemetry (`hfs recovery inspect --json`) MUST report independent `authority.mode`, `durability.{committed_index, sovereign_sealed_index, strict_receipt_domains}`, `coverage.{metadata, commit_dag, source, bulk_artifacts, any_k_full_repository}`, and `recovery.{unavailable_objects, unavailable_logical_bytes, canonical_promotion_allowed}` axes.

---

## 4. Adversarial Verification Matrix (`D-01..D-18`)

| ID | Adversarial Condition | Required Oracle Outcome |
|---|---|---|
| `D-01`/`D-02` | Exhaustive all `K`-subsets (`K<=5`, 203,258 sets) + random/boundary `K=6..10` | 100% exact strict reconstruction & differential match |
| `D-03`/`D-04`/`D-05` | Valid Merkle root over malformed codeword / 1 bad share at exact `K` / duplicate index | Rejected by `EncodingCert` / detected fail-closed / rejected |
| `D-06`/`D-07` | Missing Nth receipt before disaster / `K` disconnected even-parity vertices | No false `SOVEREIGN_SEALED` / direct signed-roster discovery succeeds |
| `D-08`/`D-09`/`D-10` | Two disjoint `K`-islands sign `epoch+1` / island tries canonical GC / original cluster resumes | Distinct `fork_id`s, zero canonical `main` mutation, zero cross-scope GC, authorities isolated |
| `D-11`/`D-12`/`D-13` | FROST abort post-nonce / mixed refresh-epoch shares / obsolete committee votes | Zero nonce reuse / rejected / rejected |
| `D-14`/`D-15` | Crash at every `REHYDRATE`/`RESIZE` cutpoint / canonical + 2 recovery forks diverge | Prior certified gen recoverable / all lineages retained + Conflict MR |
| `D-16`/`D-17`/`D-18` | Missing economical blob / compromised recovery key / reserve exhausted in disaster | Explicit `EIO`+`DATA_UNAVAILABLE` inventory / no canonical promotion / fail closed |
