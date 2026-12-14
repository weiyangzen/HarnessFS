# HarnessFS v2.1 Normative Specification: Decentralized `N = 2^K` Hypercube Cluster with Any-`K` Consensus & Sovereign Recovery

> Governs `PLT-013..018`, `HA-011..013`, `SEC-010`, `VER-009..011`, `MESH-001..016`, `M-055`, `M-060` (CFT-First), `M-061` (Optional BFT).
> Feature bits: `kWideRecoveryLayoutFeature` (`1ULL << 6`), `kScopedRecoveryEpochFeature` (`1ULL << 7`), optional `kByzantineAuthorityFeature` (`1ULL << 8`).
> Command ranges: `0x0200..0x021F` (Recovery/Seal), `0x0220..0x023F` (Authority).
> Exact binary layouts for `HFMX` (`236 B`), `HFWR` (`264 B`), `HFRC` (`272 B` body + sig), `HFRE` (`344 B`), and `HFSL` (`312 B`) are frozen in `Docs/refactor/specs/wire_and_ports_v2.md` §2.

---

## 1. Exact Mathematical Truth & Impossibility Bounds (Zero Hand-Waving)

1. **Pigeonhole Quorum Intersection & CAP Indistinguishability**: For `|U| = N = 2^K` and permitted size-`K` write quorums `A, B`, `min |A ∩ B| = max(0, 2K - 2^K) = 0` for all `K >= 2` (`2^K >= 2K`), yielding up to **`floor(2^K / K)` disjoint islands** (`K=2->2`, `K=4->4`, `K=5->6`, `K=8->32`, `K=10->102`). Under partition `E_{AB}`, two disjoint `K`-node islands cannot both execute linearizable `CAS(main, C0 -> C_A/C_B)`. No hypercube, VRF, FROST, timeout, or post-hoc longest-chain rule changes this theorem.
2. **Byzantine Bound (`n >= 3f + 1`)**: Honest quorum intersection (`2q - n > f`) + liveness (`q <= n - f`) forces `n >= 3f + 1` and conservative `q = n - f` (`2f+1` at `n=3f+1`).
3. **Information-Theoretic Cut-Set Lower Bound (`A_min = 2^K / K`)**: Any scheme reconstructing `H(X) = B` from every `K`-subset obeys `sum_{i=1}^N H(Y_i) >= (N/K)*B = (2^K/K)*B`. Neither RaptorQ (RFC 6330), LRC, nor hierarchical EC can beat `2^K / K`.
4. **Hidden Dissemination Bound (`|W| = N`)**: For 1 shard/node at dimension `r = K`, universal `K`-subset recovery requires `w >= N - K + r = N` (all `N` durable shard receipts). Therefore HarnessFS enforces three explicit seal states: **`SEAL_PREPARED`** -> **`BOOTSTRAP_DURABLE`** (all `N` nodes durably ack bootstrap envelope!) -> **`SEALED` (`SOVEREIGN_SEALED`)** strictly separated from **`COMMITTED`** (`V21-GRILL-R2-93`).
5. **Defensible Product Promise**:
   > **HarnessFS provides one linearizable canonical repository history during normal operation. Subject to its declared durability profile, ANY `K` cooperating machines out of `2^K` holding valid shares can reconstruct 100% of certified strict metadata/commits/data, threshold-sign a `RECOVERY_FORK_ONLY` genesis (`HFRC`), and establish locally linearizable consensus on `refs/recovery/<fork_id>/...`. Concurrent islands write to disjoint registers (`R_{F_A}` vs `R_{F_B}`), never corrupting canonical `main`, and converge deterministically via set-union DAG exchange + 3-way Merkle merge + Conflict MR.**

---

## 2. Five-Layer Constructive Architecture

### Layer I — `Q_K` Boolean Hypercube Overlay + Independent Roster Discovery (`MESH-001`)
- Vertices `{0, 1}^K`, edges `popcount(x XOR y) == 1`: degree `K`, diameter `K`, `K` vertex-disjoint paths (verified through `K=10`), `O(K)` routing hops, `K` doubling broadcast rounds (`Θ(N)` messages).
- **Disconnected-Survivor Fix**: Up to `2^{K-1}` even-parity vertices share `0` cube edges. Recovery NEVER relies on cube adjacency — it uses the signed membership roster, endpoint catalog, direct authenticated peer dialing, and offline discovery bundles.

### Layer II — Systematic `GF(2^8)`/`GF(2^16)` MDS, Non-Divisible Padding & Honest `EncodingCert` (`MESH-002..004`, `V21-GRILL-R2-68..71`)
- **Reject `catid/leopard`**: `leopard.h` mandates `recovery_count <= original_count` (broken at `K=10, N=1024`).
- **Systematic Vandermonde/Cauchy RS**: `GF(2^8)` (`0x11D`) for `K = 2..7` and extended `K = 8` using ALL 256 field elements including `0`; `GF(2^16)` (`0x1100B`) for `K = 9..16` (all `203,258` subsets verified invertible through `K=5`).
- **Exact Padding Law (`V21-GRILL-R2-68`)**: For `symbol_width w ∈ {1, 2}` (`GF(2^8)` vs `GF(2^16)`), `HFMX` v2.1 (`236 B`) fixes `shard_bytes = w * ceil(logical_bytes / (K * w))`, little-endian symbol packing, and deterministic zero tail padding (`logical_bytes` committed in layout & content-root preimage!).
- **Wide Receipt `HFWR` v2.1 (`264 B`) & Strict Reuse Validation (`V21-GRILL-R2-23/94`)**: Uses `LE32` `data_shards`, `total_shards`, `shard_index` (`0..1023+`); receipt reuse validates exact `(layout_digest, placement_epoch, signer_node_id, device_incarnation, signer_key_epoch, membership_root)` — any disk replacement, reenrollment, or key rotation invalidates reuse!
- **Honest `EncodingCert` (`V21-GRILL-R2-69/70/71`)**:
  - **CFT Profile**: Assumes non-malicious encoder (detects bit-rot/corruption via `32K`-byte shard Merkle proofs + post-decode `logical_content_root`; optional full re-encode verification mode available).
  - **BFT Profile**: Requires **`>= f + 1` distinct committee validator recomputation attestations** (mechanically verifiable guarantee that `>= 1` honest validator verified the RS codeword under `<= f` Byzantine faults, with explicit compute/bandwidth budget!).
  - **Separate Storage-Withholding Bound (`s - b >= r`)**: Exact-`K` recovery requires `b = 0` honest/available shares (`1` corrupt/withholding share is 100% detected fail-closed, never zero-filled); tolerating `b` withholding survivors requires `K + b` available participants (or lower code dimension `r = K - b`). Post-recovery BFT `f/q` applies strictly AFTER reconstruction completes!

### Layer III — Independent Threshold Cryptography, Durable-Before-Use Nonces & Revocation (`MESH-006..008`, `V21-GRILL-R2-72..75`)
- **Strict 5-Way Key Isolation**: Canonical Consensus Key != `K`-of-`N` Recovery Signing Key != Storage Receipt Key != Node mTLS Key != Developer/CI Signing Key. **Recovery-at-rest threshold encryption is explicitly scoped OUT of initial Wave-6 recovery** (requiring a separately audited threshold-DEK profile, `V21-GRILL-R2-74`).
- **Nonzero Injective Signer IDs (`V21-GRILL-R2-75`)**: Map 0-based hypercube vertices `v ∈ {0..2^K-1}` injectively to nonzero RFC 9591 FROST participant scalars `participant_id = v + 1` (decoupling topology IDs from cryptographic IDs); ALL `N` enrolled nodes MUST acknowledge valid shares for the exact common DKG transcript before sealing (excluded/failed enrollment triggers explicit replacement or restart!).
- **FROST Durable-Before-Use Nonce State Machine (`V21-GRILL-R2-72`)**: Monotonic `hfs_wal` ledger: (1) write & `fsync` `NONCE_RESERVED(nonce_id, session_id)` BEFORE emitting Round-1 commitment; (2) write & `fsync` irreversible `NONCE_CONSUMED(nonce_id, msg_hash)` BEFORE computing or transmitting Round-2 signature share; (3) on crash/restart, any `NONCE_RESERVED` entry is permanently abandoned (never retried!). Prohibits restoring nonce WAL from stale backups.
- **Refresh vs. Revocation (`V21-GRILL-R2-73`)**: Proactive resharing (`p'(x) = p(x) + z(x)` or Lagrange redistribution `K -> K'`) refreshes shares against a mobile adversary while keeping the group public key constant (invalidating mixed partial shares, NOT old complete-threshold signatures!). True **key revocation** REQUIRES a fresh-key DKG producing a brand-new `recovery_key_id` + certified new public-key epoch!

### Layer IV — Normal Consensus & True CFT-First / Optional-BFT Decoupling (`MESH-005`, `MESH-009/010/016`, `PLT-017`, `M-060/061`)
- Deterministic certified `Θ(K)` committees under `F <= K - 1`: **`C_CFT = 2K - 1`** (Raft default, `O(K)` direct control messages/round, learner catch-up + `C_old,new`) vs optional **`C_BFT = 3K - 2`** (`q = n - f`, HotStuff/Simplex in `MESH-009/010`, non-interactive QC codec — never misusing FROST!).
- **Strict Release Profile Separation (`V21-GRILL-R2-01..03`)**:
  - **CFT-First Wave-6 Release (`M-060`)**: **ZERO ancestry** from `{MESH-009, MESH-010, PLT-017, MESH-016, M-061}`!
  - **Optional BFT Qualification (`M-061`)**: Harvests `MESH-009/010` into shipped binaries via `PLT-017` and qualifies live BFT authority & recovery fault tests via `MESH-016`!

### Layer V — Catastrophic Recovery Forks (`MESH-011..013`) & Complete Failure-Closed `REHYDRATE` (`MESH-014`, `V21-GRILL-R2-14/76`)
- **Recovery Ceremony (`R0..R5`)**: Direct signed-roster discovery -> select highest complete `SEALED` checkpoint -> decode `K` verified shards (`COMPLETE | DEGRADED | UNAVAILABLE | UNVERIFIED`; missing economical blobs return `EIO` + `DATA_UNAVAILABLE`, NEVER `ENOENT`/zeros!) -> threshold-sign `HFRC` v2.1 (`272 B` unsigned body -> unique `fork_id`, `RECOVERY_FORK_ONLY`) -> bootstrap local consensus (`floor(K/2)+1` Raft default; at `K=2`, losing a 2nd survivor enters explicit read-only/blocked state without weakening `2/2`!) with recovery-local durability (`REP2`/`REP3`/`2+2`/`3+2`/`4+2`) -> mount read-only `refs/heads/main` + writable `refs/recovery/<fork_id>/...`.
- **Reconciliation (`MESH-013`, via `PLT-013` Neutral DTOs)**: Set-union DAG anti-entropy (`O_merged = U O_i`) emits `RecoveryHead` / `VerifiedImportClosure` / `MergeProposal` for Forge 3-way merge + Conflict MR; Path A (original authority survives) imports cleanly; Path B (original authority permanently lost) requires **independently enforceable external credential fencing** + signed recovery plan + fresh UUID/CA/keys + persisted `AuthorityResolution` record (`MESH-013 -> MESH-014` mandatory prerequisite!).
- **Nine-Stage CAS-Guarded `REHYDRATE` (`HFReExpansionV21` `344 B`, `R0..R8`) + Failure Transitions (`V21-GRILL-R2-76`)**:
  - Persists actual `retained_count` (`>= K`), enrolling `N - retained_count` blank staging nodes (not hardcoded `N - K`!);
  - **Mid-`R5` blank-node death**: fence failed node, enroll replacement, run fresh share assignment/DKG, invalidate affected proofs;
  - **`R6` write storm**: enforce delta-journal cap, admission throttling, and bounded authority-fenced final sequence `S_1` BEFORE `R7` cutover;
  - **GC during `R4..R8`**: explicit migration pins in `HFGP` v2.1 `snapshots`/`open_pins` cover base, deltas, staged generations, and replacement certs;
  - **Power cut `R7..R8`**: keep `R7` activated distinct from `R8` `SEALED` retaining both generations until all `N` bootstrap envelopes ack; revalidate external fencing on every `CAS`;
  - **Downward `RESIZE_DOWN` (`K -> K-1`)**: separate plan with mandatory re-encoding, target coverage proof, and retirement barrier.

---

## 3. Exact Deployment Sweet-Spot Matrix (`V21-GRILL-R2-67` Rational Admission Law)

Admission checks use **exact integer/rational arithmetic** (`2 * (strict_bytes * (N/K) + econ_bytes * 1.5) <= 2 * total_bytes`, never rounded floats!). Display `p_max` values below are rounded **strictly downward**:

| K | N = 2^K | Strict Layout | Strict Amp (`2^K/K`) | Crash Losses | Post-Recovery Raft / BFT (`f/q`) | Default Profile & Safe Display `p_max` (`<= 2.0x`) |
|---:|---:|---|---:|---:|---|---|
| **2** | 4 | `2+2` (`GF(2^8)`) | **2.000x** | 2 | `2/2` / `0/2` | `sovereign-strict` (Community `2-4` node entry; `2/2` read-only if 3rd fails) |
| **3** | 8 | `3+5` (`GF(2^8)`) | **2.667x** (< REP3!) | 5 | `2/3` / `0/3` | `sovereign-strict` (**Commercial sweet spot #1**: 11.1% < REP3, 2/3 Raft!) |
| **4** | 16 | `4+12` (`GF(2^8)`) | **4.000x** | 12 | `3/4` / **`1/3`** | `sovereign-strict` (**Flagship high-assurance**: post-recovery BFT `f=1`!) |
| **5** | 32 | `5+27` (`GF(2^8)`) | **6.400x** | 27 | `3/5` / `1/4` | `sovereign-strict` (Upper strict tier for critical source/metadata) |
| **6** | 64 | `6+58` (`GF(2^8)`) | 10.667x | 58 | `4/6` / `1/5` | `sovereign-control` (`1.5917x` at 1%, safe `p_max <= 5.45%`) |
| **8** | 256 | `8+248` (`GF(2^8)` all 256) | 32.000x | 248 | `5/8` / `2/6` | `sovereign-control` (`1.8050x` at 1%, safe `p_max <= 1.63%`) |
| **10** | 1,024 | `10+1014` (`GF(2^16)`) | 102.400x | 1,014 | `6/10` / `3/7` | `sovereign-control` (`2.5090x` at 1%, safe `p_max <= 0.49%`; requires `PLT-018` paged roster) |

---

## 4. Adversarial Verification Matrix (`D-01..D-18`)

| ID | Adversarial Condition | Required Oracle Outcome |
|---|---|---|
| `D-01`/`D-02` | All `203,258` `K`-subsets (`K<=5`) + random/boundary `K=6..10` + non-divisible `logical_bytes` | 100% exact strict reconstruction & exact padding truncation |
| `D-03`/`D-04`/`D-05` | Malformed codeword w/ valid Merkle root / 1 bad share at exact `K` / duplicate index | Rejected by `>= f+1` BFT `EncodingCert` (CFT explicitly scoped) / fail-closed / rejected |
| `D-06`/`D-07` | Missing Nth shard or bootstrap ack / `K` disconnected even-parity vertices | Remains `SEAL_PREPARED`/`BOOTSTRAP_DURABLE`, never `SEALED` / direct signed-roster discovery succeeds |
| `D-08`/`D-09`/`D-10` | Dual `K`-islands sign `epoch+1` / island attempts canonical GC / original cluster resumes | Unique `fork_id`s from unsigned `HFRC` body, 0 canonical `main` writes, 0 parent GC, isolated authorities |
| `D-11`/`D-12`/`D-13` | Crash mid-FROST Round 1/2 / mixed shares & old complete-key sig post-revocation / obsolete committee votes | `0` nonce reuse (`RESERVED` abandoned) / rejected by new `recovery_key_id` epoch / rejected |
| `D-14`/`D-15` | Crash at `R0..R8`, mid-`R5` node death, `R6` storm, `K->K±1` / canonical + 2 forks diverge | Prior gen safe pre-`R7`, target safe post-`R7` / all lineages retained + Conflict MR |
| `D-16`/`D-17`/`D-18` | Missing economical blob / compromised recovery key / reserve exhausted in disaster | `EIO` + `DATA_UNAVAILABLE` exact inventory / no canonical promotion / fail closed |
