# HarnessFS v2.1 Normative Specification: Decentralized `N = 2^K` Hypercube Cluster with Any-`K` Consensus & Sovereign Recovery

> Governs `PLT-013..018`, `HA-011..013`, `SEC-010`, `VER-009..011`, `MESH-001..016`, `M-055`, `M-060` (CFT-First), `M-061` (Optional BFT).
> Feature bits: `kWideRecoveryLayoutFeature` (`1ULL << 6`), `kScopedRecoveryEpochFeature` (`1ULL << 7`), optional `kByzantineAuthorityFeature` (`1ULL << 8`).
> Command ranges: `0x0200..0x0205` (Recovery/Seal), `0x0220..0x0223` (Authority).
> Exact binary layouts for `HFMX` (`236 B`), `HFWR` (`264 B`), `HFRC` (`338 + sig_len` B = `402 B` payload / `418 B` framed; `272 B` unsigned body), `HFRE` (`344 B`), `HFSL` (`312 B`), and `QuorumCertV21` (`<= 8 KiB`) are frozen in `Docs/refactor/specs/wire_and_ports_v2.md` §2.

---

## 1. Exact Mathematical Truth & Impossibility Bounds (Zero Hand-Waving)

1. **Pigeonhole Quorum Intersection & CAP Indistinguishability**: For `|U| = N = 2^K` and permitted size-`K` write quorums `A, B`, `min |A ∩ B| = max(0, 2K - 2^K) = 0` for all `K >= 2` (`2^K >= 2K`), yielding up to **`floor(2^K / K)` disjoint islands** (`K=2->2`, `K=4->4`, `K=5->6`, `K=8->32`, `K=10->102`). Under partition `E_{AB}`, two disjoint `K`-node islands cannot both execute linearizable `CAS(main, C0 -> C_A/C_B)`. No hypercube, VRF, FROST, timeout, or post-hoc longest-chain rule changes this theorem.
2. **Byzantine Bound (`n >= 3f + 1`)**: Honest quorum intersection (`2q - n > f`) + liveness (`q <= n - f`) forces `n >= 3f + 1` and conservative `q = n - f` (`2f+1` at `n=3f+1`).
3. **Information-Theoretic Cut-Set Lower Bound (`A_min = 2^K / K`)**: Any scheme reconstructing `H(X) = B` from every `K`-subset obeys `sum_{i=1}^N H(Y_i) >= (N/K)*B = (2^K/K)*B`. Neither RaptorQ (RFC 6330), LRC, nor hierarchical EC can beat `2^K / K`.
4. **Hidden Dissemination Bound (`|W| = N`) & Recoverable Seal Proof (`V21-GRILL-R3-C30`)**: For 1 shard/node at dimension `r = K`, universal `K`-subset recovery requires `w >= N - K + r = N` (all `N` durable shard receipts). Therefore HarnessFS enforces **four explicit seal states**: `1=SEAL_PREPARED` (all `N` `HFWR` shard receipts collected) -> `2=BOOTSTRAP_DURABLE` (all `N` nodes durably ack bootstrap envelope) -> `3=SEAL_COMMITTED` (canonical authority commits `HFSL` and mints `SovereignSealCert` [`QuorumCertV21`]) -> **`4=SEALED` (`SOVEREIGN_SEALED`)** ONLY after all `N` nodes durably persist `SovereignSealCert` (ensuring any `K` survivors hold cryptographic proof that finalization committed!). Strictly separated from **`COMMITTED`**.
5. **Defensible Product Promise**:
   > **HarnessFS provides one linearizable canonical repository history during normal operation. Subject to its declared durability profile, ANY `K` cooperating machines out of `2^K` holding valid shares can reconstruct 100% of certified strict metadata/commits/data, threshold-sign a `RECOVERY_FORK_ONLY` genesis (`HFRC`), and establish locally linearizable consensus on `refs/recovery/<fork_id>/...`. Concurrent islands write to disjoint registers (`R_{F_A}` vs `R_{F_B}`), never corrupting canonical `main`, and converge deterministically via set-union DAG exchange + 3-way Merkle merge + Conflict MR.**

---

## 2. Five-Layer Constructive Architecture

### Layer I — `Q_K` Boolean Hypercube Overlay + Independent Roster Discovery (`MESH-001`)
- Vertices `{0, 1}^K`, edges `popcount(x XOR y) == 1`: degree `K`, diameter `K`, `K` vertex-disjoint paths (verified through `K=10`), `O(K)` routing hops, `K` doubling broadcast rounds (`Θ(N)` messages).
- **Disconnected-Survivor Fix**: Up to `2^{K-1}` even-parity vertices share `0` cube edges. Recovery NEVER relies on cube adjacency — it uses the signed membership roster, endpoint catalog, direct authenticated peer dialing, and offline discovery bundles.

### Layer II — Systematic `GF(2^8)`/`GF(2^16)` MDS, Frozen Codec Registry & Honest `EncodingCert` (`MESH-002..004`)
- **Reject `catid/leopard`**: `leopard.h` mandates `recovery_count <= original_count` (broken at `K=10, N=1024`).
- **Frozen Codec Registry (`wire_and_ports_v2.md` §2, `V21-GRILL-R3-C15`)**: `field_id=1` (`GF(2^8)`, `0x11D`, `g=0x02`, `w=1`, `K=2..8` using ALL 256 elements incl. `0`); `field_id=2` (`GF(2^16)`, `0x1100B`, `g=0x0002`, `w=2`, `K=9..16`); `matrix_id=1` (systematic Vandermonde `G = V*V_0^{-1}`, `alpha_0=0, alpha_i=g^{i-1}`, systematic rows `0..K-1 = I_K`; all `203,258` subsets verified invertible through `K=5`).
- **Exact Padding Law**: For `symbol_width w ∈ {1, 2}`, `HFMX` v2.1 (`236 B`) fixes `shard_bytes = w * ceil(logical_bytes / (K * w))`, `padding_bytes = K * shard_bytes - logical_bytes`, LE symbol packing, and deterministic zero tail padding.
- **Wide Receipt `HFWR` v2.1 (`264 B`) & Membership-Bound `layout_digest` (`V21-GRILL-R3-C10`)**: `layout_digest = BLAKE3("HFMX-LAYOUT-v2.1\0" || canonical_HFMX[0..236] || membership_root[32])` binds the certified roster into `HFWR` with zero wire growth; receipt reuse validates exact `(layout_digest, placement_epoch, signer_node_id, device_incarnation, signer_key_epoch, membership_root)` — any disk replacement, reenrollment, or key rotation invalidates reuse!
- **Per-Shard Merkle Inclusion Proofs & Honest `EncodingCert` (`V21-GRILL-R3-C05/C34`)**:
  - Each shard carries a **`32 * K`-byte Merkle inclusion proof** (sibling path of depth `K` in the `2^K`-leaf binary tree with positional level/index binding).
  - **CFT Profile (`D-03-CFT`, `M-060`)**: Assumes non-malicious encoder; detects bit-rot/tampering via `32 * K`-byte shard inclusion proofs + post-decode `logical_content_root` (optional full re-encode verification available).
  - **BFT Profile (`D-03-BFT`, `M-061`)**: Requires **`>= f + 1` distinct committee validator recomputation attestations** (mechanically proving `>= 1` honest validator verified the RS codeword under `<= f` Byzantine faults, with explicit compute/bandwidth budget).
  - **Separate Storage-Withholding Bound (`s - b >= r`)**: Exact-`K` recovery requires `b = 0` honest/available shares (`1` corrupt/withholding share is 100% detected fail-closed, never zero-filled); tolerating `b` withholding survivors requires `K + b` available participants (or lower code dimension `r = K - b`). Post-recovery BFT `f/q` applies strictly AFTER reconstruction completes!

### Layer III — Independent Threshold Cryptography, Durable-Before-Use Nonces & Revocation (`MESH-006..008`)
- **Strict 5-Way Key Isolation**: Canonical Consensus Key != `K`-of-`N` Recovery Signing Key != Storage Receipt Key != Node mTLS Key != Developer/CI Signing Key. **Recovery-at-rest threshold encryption is explicitly scoped OUT of initial Wave-6 recovery** (requiring a separately audited threshold-DEK profile).
- **Nonzero Injective Signer IDs**: Map 0-based hypercube vertices `v ∈ {0..2^K-1}` injectively to nonzero RFC 9591 FROST participant scalars `participant_id = v + 1`; ALL `N` enrolled nodes MUST acknowledge valid shares for the exact common DKG transcript before sealing.
- **FROST Durable-Before-Use Nonce State Machine**: Monotonic `hfs_wal` ledger: (1) write & `fsync` `NONCE_RESERVED(nonce_id, session_id)` BEFORE emitting Round-1 commitment; (2) write & `fsync` irreversible `NONCE_CONSUMED(nonce_id, msg_hash)` BEFORE computing or transmitting Round-2 signature share; (3) on crash/restart, any `NONCE_RESERVED` entry is permanently abandoned (never retried!). Prohibits restoring nonce WAL from stale backups.
- **Refresh vs. Revocation**: Proactive resharing (`p'(x) = p(x) + z(x)` or Lagrange redistribution `K -> K'`) refreshes shares against a mobile adversary while keeping the group public key constant (invalidating mixed partial shares, NOT old complete-threshold signatures!). True **key revocation** REQUIRES a fresh-key DKG producing a brand-new `recovery_key_id` + certified new public-key epoch!

### Layer IV — Normal Consensus, Wide-Committee Entitlement & True CFT/BFT Decoupling (`MESH-005`, `MESH-009/010/016`, `PLT-017`, `M-060/061`)
- Deterministic certified `Θ(K)` committees under `F <= K - 1`: **`C_CFT = 2K - 1`** (Raft default, `O(K)` control messages/round, learner catch-up + `C_old,new`) vs optional **`C_BFT = 3K - 2`** (`q = n - f`, HotStuff/Simplex in `MESH-009/010`, non-interactive `QuorumCertV21` `BFT_QC` — never misusing FROST!).
- **Wide-Committee Capability Law (`V21-GRILL-R3-C35`)**: Committees exceeding Community's `3`-voter (or Enterprise's `5`-voter) baseline (e.g., `C_CFT = 7` at `K=4`, `C_CFT = 19` at `K=10`) REQUIRE BOTH signed storage-node admission AND a separately versioned **wide-committee qualification & entitlement capability** (`PLT-018`); activation fails closed absent both!
- **Strict Release Profile Separation**:
  - **CFT-First Wave-6 Release (`M-060`)**: **ZERO ancestry** from `{MESH-009, MESH-010, PLT-017, MESH-016, M-061}`!
  - **Optional BFT Qualification (`M-061`)**: Strictly post-`M-060` (`M-060 -> PLT-017`, `MESH-009/010 -> PLT-017 -> MESH-016 -> M-061`), harvesting BFT via `PLT-016`'s opt-in non-`DEFER` `HFS_ENABLE_BFT_AUTHORITY` hook!

### Layer V — Catastrophic Recovery Forks (`MESH-011..013`) & Predicate-Complete `REHYDRATE` (`MESH-014`)
- **Recovery Ceremony (`R0..R5`)**: Direct signed-roster discovery -> select highest complete `SEALED` checkpoint (verifying `SovereignSealCert`!) -> decode `K` verified shards per strict stripe (`COMPLETE | DEGRADED | UNAVAILABLE | UNVERIFIED`; missing economical blobs return `EIO` + `DATA_UNAVAILABLE`, NEVER `ENOENT`/zeros!) -> threshold-sign `HFRC` v2.1 (`338 + sig_len` B = `402 B` payload, signing `body || fork_id || participant_evidence_root`, `RECOVERY_FORK_ONLY`) -> bootstrap local consensus (`floor(K/2)+1` Raft default; **at `K=2`, losing 1 of the 2 survivors (`2 -> 1`) immediately fences ALL writes** without weakening `2/2` quorum and allows ONLY locally verifiable read-only access to complete stripes, `V21-GRILL-R3-C33`!) with recovery-local durability (`REP2`/`REP3`/`2+2`/`3+2`/`4+2`) -> mount read-only `refs/heads/main` + writable `refs/recovery/<fork_id>/...`.
- **Reconciliation (`MESH-013`, via `PLT-013` Neutral DTOs)**: Set-union DAG anti-entropy (`O_merged = U O_i`) emits `RecoveryHead` / `VerifiedImportClosure` / `ImportDisposition` / `MergeProposal` for Forge 3-way merge + Conflict MR; Path A (original authority survives) imports cleanly; Path B (original authority permanently lost) requires **independently enforceable external credential fencing** + signed recovery plan + fresh UUID/CA/keys + persisted `AuthorityResolution` record (`MESH-013 -> MESH-014` mandatory prerequisite!).
- **Nine-Stage CAS-Guarded `REHYDRATE` (`HFRE` `344 B`, `R0..R8`) — Necessary Predicates + Failure Transitions (`V21-GRILL-R3-C31/C32`)**:
  - `R0 RECOVERY_LOCAL` -> `R1 AUTHORITY_RESOLVED` (persisted `AuthorityResolution` from `MESH-013`) -> `R2 TARGET_ENROLLED` (persists actual `retained_count >= K`, enrolling **`N - retained_count`** blank non-voter staging nodes using **migration-scoped enrollment grants** bound to `(migration_id, roster_generation, node_incarnation, non_voter_staging)` integrated with `SEC-008` consumed-token records!) -> `R3 KEYS_READY` (fresh dealerless DKG + all `N` transcript acks) -> `R4 BASE_PINNED` (`S_0` pinned under `HFGP` v2.1) -> **`R5 REENCODING`** (**MUST collect all `N` verified `HFWR` receipts per strict stripe and satisfy `>= ((N-K)/K)*B` reserve**; mid-`R5` blank-node death atomically invalidates the failed node's migration grant, enrolls replacement, reruns DKG, and invalidates affected proofs!) -> **`R6 CAUGHT_UP`** (**MUST durably replay delta journal through bounded authority-fenced final sequence `S_1`** under write-storm cap & admission throttling, binding `S_1` and target coverage into `migration_progress_root`) -> **`R7 AUTHORITY_ACTIVATED`** (**MUST commit verified `QuorumCertV21` authority-cutover certificate** revalidating external fencing on every CAS, retaining BOTH source and target generations intact!) -> **`R8 SOVEREIGN_SEALED`** (**MUST complete 4-state `HFSL` + all-`N` `SovereignSealCert` dissemination**; **ZERO deletion of last verified source generation before `R8` completes!**). Explicit `HFGP` v2.1 pins cover `R4..R8`; downward `RESIZE_DOWN` (`K -> K-1`) runs a separate plan with mandatory re-encoding, target coverage proof, and retirement barrier.

---

## 3. Exact Capacity Admission & Deployment Sweet-Spot Matrix (`V21-GRILL-R3-C28/C29`)

1. **Exact Ideal Planning Envelope (`<= 2.0x` target, denominator-cleared checked `u128`, ZERO floats!)**:
   For `N = 1ULL << K`, strict logical bytes `S`, and economical `4+2` (`3/2`x) logical bytes `E`:
   `2 * (1ULL << K) * S + 3 * K * E <= 4 * K * (S + E)`
   (Equivalently `(N/K)*S + 1.5*E <= 2.0*(S+E)` -> e.g. at `K=6, N=64, S=545, E=9455`: `239,950 <= 240,000` PASS, `S=546`: `240,060 > 240,000` REJECT!)
2. **Actual Live Capacity Admission Law (`V21-GRILL-R3-C29`)**: Because small strict files incur stripe padding (`shard_bytes = w * ceil(L/(K*w))`, e.g. a 1 B strict stripe at `K=6` allocates `64 B` physical!), live storage admission ALWAYS accounts **actual padded stripe allocation** (`sum(N * shard_bytes_strict) + sum(6 * shard_bytes_4p2) + metadata_wal_rocksdb_overhead + staging_budget + repair_reserve <= total_usable_physical_bytes`), retaining the ideal inequality strictly for macro capacity planning! Display `p_max` values below are rounded **strictly downward**:

| K | N = 2^K | Strict Layout | Strict Amp (`2^K/K`) | Crash Losses | Post-Recovery Raft / BFT (`f/q`) | Default Profile & Safe Display `p_max` (`<= 2.0x` ideal) |
|---:|---:|---|---:|---:|---|---|
| **2** | 4 | `2+2` (`GF(2^8)`) | **2.000x** | 2 | `2/2` / `0/2` | `sovereign-strict` (Community `2-4` node entry; `2->1` fences writes!) |
| **3** | 8 | `3+5` (`GF(2^8)`) | **2.667x** (< REP3!) | 5 | `2/3` / `0/3` | `sovereign-strict` (**Commercial sweet spot #1**: 11.1% < REP3, 2/3 Raft!) |
| **4** | 16 | `4+12` (`GF(2^8)`) | **4.000x** | 12 | `3/4` / **`1/3`** | `sovereign-strict` (**Flagship high-assurance**: post-recovery BFT `f=1`!) |
| **5** | 32 | `5+27` (`GF(2^8)`) | **6.400x** | 27 | `3/5` / `1/4` | `sovereign-strict` (Upper strict tier for critical source/metadata) |
| **6** | 64 | `6+58` (`GF(2^8)`) | 10.667x | 58 | `4/6` / `1/5` | `sovereign-control` (`1.5917x` at 1%, safe `p_max <= 5.45%`) |
| **8** | 256 | `8+248` (`GF(2^8)` all 256) | 32.000x | 248 | `5/8` / `2/6` | `sovereign-control` (`1.8050x` at 1%, safe `p_max <= 1.63%`) |
| **10** | 1,024 | `10+1014` (`GF(2^16)`) | 102.400x | 1,014 | `6/10` / `3/7` | `sovereign-control` (`2.5090x` at 1%, safe `p_max <= 0.49%`; requires `PLT-018` paged roster) |

---

## 4. Adversarial Verification Matrix (`D-01..D-18`, Profile-Split `D-03-CFT` vs `D-03-BFT`)

| ID | Profile Gate | Adversarial Condition | Required Oracle Outcome |
|---|---|---|---|
| `D-01`/`D-02` | `M-060` | All `203,258` `K`-subsets (`K<=5`) + random/boundary `K=6..10` + non-divisible `logical_bytes` | 100% exact strict reconstruction & exact padding truncation |
| **`D-03-CFT`** | **`M-060`** | Bit-rot/corrupt shard or wrong `layout_digest` under honest encoder | Rejected via `32*K`-byte inclusion proof + `logical_content_root` + `membership_root`-bound `layout_digest` |
| **`D-03-BFT`** | **`M-061`** | Malicious encoder committing valid Merkle tree over non-RS codeword | Rejected by `>= f+1` distinct validator recomputation `EncodingCert` |
| `D-04`/`D-05` | `M-060` | 1 tampered share at exact `K` / duplicate shard index | Fail-closed detection (never zero-fill) / rejected |
| `D-06`/`D-07` | `M-060` | Missing Nth shard, bootstrap ack, OR `SovereignSealCert` / `K` even-parity vertices | Never advertises `SEALED` / direct signed-roster discovery succeeds |
| `D-08`/`D-09`/`D-10` | `M-060` | Dual `K`-islands sign `epoch+1` / island attempts canonical GC / original resumes / `HFRC` evidence swap | Unique `fork_id`s, 0 canonical `main` writes, 0 parent GC, evidence swap breaks FROST sig |
| `D-11`/`D-12`/`D-13` | `M-060` | Crash mid-FROST Round 1/2 / mixed shares & old complete-key sig post-revocation / obsolete committee votes | `0` nonce reuse (`RESERVED` abandoned) / rejected by new `recovery_key_id` / rejected |
| `D-14`/`D-15` | `M-060` | Crash at `R0..R8`, mid-`R5` death, `R6` storm, `K->K±1` / canonical + 2 forks diverge | Prior gen safe pre-`R8`, target safe post-`R7` / all lineages retained + Conflict MR |
| `D-16`/`D-17`/`D-18` | `M-060` | Missing economical blob / compromised recovery key / padded-allocation reserve exhausted | `EIO` + `DATA_UNAVAILABLE` exact inventory / no canonical promotion / fail closed |
