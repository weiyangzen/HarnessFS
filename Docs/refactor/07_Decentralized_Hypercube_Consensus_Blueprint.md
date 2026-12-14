# HarnessFS v2.1 Decentralized `N = 2^K` Hypercube Consensus & Sovereign Any-`K` Recovery Blueprint

```yaml
blueprint_id: mesh
role: leaf
same_name_gantt: 07_Decentralized_Hypercube_Consensus_Gantt.md
stable_id_pattern: "^MESH-\\d{3}$"
```

> Leaf blueprint owning the mathematically honest decentralized `N = 2^K` Hypercube & Any-`K` Sovereign Recovery layer: `Q_K` Boolean Hypercube routing overlay + independent signed-roster survivor discovery, systematic Vandermonde/Cauchy MDS over `GF(2^8)` (all 256 points) & `GF(2^16)` (rejecting `catid/leopard` rate violations), exact-padded `HFMX` v2.1 (`236 B`) + wide `HFWR` v2.1 (`264 B`) verifiable dispersal (`EncodingCert`: CFT honest-encoder vs BFT `>= f+1` validator recomputation), exact rational durability tiering (`sovereign-strict` `K=2..5` vs `sovereign-control` `K=6..10` respecting `A_min = 2^K / K`), deterministic `Θ(K)` committees (`C_CFT = 2K-1` / `C_BFT = 3K-2`), dealerless DKG (1-based nonzero participant IDs) + RFC 9591 FROST (durable-before-use nonce state machine) + refresh-vs-revocation, strictly decoupled optional BFT profile (`MESH-009/010/016` -> `PLT-017` -> `M-061`, **0% ancestry in CFT gate `M-060`**!), 3-state `HFSL` v2.1 (`312 B`) sealing (`SEAL_PREPARED -> BOOTSTRAP_DURABLE -> SEALED`), `RECOVERY_FORK_ONLY` `HFRC` v2.1 (`272 B` unsigned body -> unique `fork_id`), neutral `PLT-013` set-union reconciliation & Path A/B fenced promotion, and failure-complete 9-stage CAS-guarded `HFRE` v2.1 (`344 B`) `REHYDRATE` / `RESIZE`.
> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `git`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` DI ports (`0` sibling leaf links). Pre-harvest items (`MESH-001..014`, `T0`) execute standalone non-shipped contract/loopback harnesses; live `hfsd`+`hfs` multi-node recovery executes post-harvest in `PLT-016`/`MESH-015` (CFT, `T2`) and `PLT-017`/`MESH-016` (optional BFT, `T2`).
> Normative contract: `Docs/refactor/specs/decentralized_k_of_2k_v21.md` & `Docs/refactor/specs/wire_and_ports_v2.md`.

## Goal

Deliver the strongest mathematically achievable `K`-of-`2^K` decentralized resilience without violating CAP / Pigeonhole Quorum Intersection (`2^K >= 2K`), the information-theoretic cut-set lower bound (`A_min = 2^K / K`), or the `|W| = N` dissemination bound: one linearizable canonical history during normal operation, universal `K`-of-`2^K` reconstruction of certified protected data/metadata/authority into locally consistent `RECOVERY_FORK_ONLY` branches during catastrophe, and zero-silent-loss DAG convergence on reconnection.

## Checklist

- [ ] [MESH-001] `Q_K` Boolean Hypercube Normal Routing Overlay, Vertex-Disjoint Paths & Independent Signed-Roster Survivor Discovery
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/topology/, include/harnessfs/mesh/topology/, tests/cpp/mesh/topology/, verify/gates/MESH-001.sh
  - oracle: verify/gates/MESH-001.sh
  - tier: T0
  - budget: loc<4100
  - est_loc: 2800
  - estimate_basis: Q_K hypercube topology (degree K, diameter K, K internally vertex-disjoint paths verified through K=10) + durable signed membership roster & direct peer/offline survivor discovery (~2800 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS]
  - capability: [platform-di-ports]
  - deliverables: Implement `PlacementResolverPort` Wave-6 hypercube overlay (`V = {0,1}^K`, `popcount(x XOR y) == 1`, `O(K)` neighbor table & hop routing, `K` internally vertex-disjoint paths, `K`-round doubling broadcast with explicit `Θ(N)` message accounting); maintain a durable signed membership roster + endpoint catalog + direct authenticated peer dialing & offline discovery bundle so arbitrary `K` surviving vertices with **zero surviving cube edges** (e.g., all even-parity vertices) still discover and connect cleanly.
  - verification: `D-07`: verifies exact degree `K`, diameter `K`, and `K` vertex-disjoint paths for every nonzero XOR mask through `K=10`; test with `K` mutually non-adjacent even-parity survivors completes direct roster discovery (`T0`).

- [ ] [MESH-002] Systematic Vandermonde/Cauchy MDS Engine over `GF(2^8)` (All 256 Points) & `GF(2^16)` with Exact Padding Law
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/field/, include/harnessfs/mesh/field/, tests/cpp/mesh/field/, verify/gates/MESH-002.sh
  - oracle: verify/gates/MESH-002.sh
  - tier: T0
  - budget: loc<4300
  - est_loc: 2950
  - estimate_basis: systematic RS(K, 2^K) over GF(2^8) (poly 0x11D, all 256 points incl. 0) & GF(2^16) (poly 0x1100B), exact non-divisible symbol padding, vectorized SIMD mul & exhaustive K<=5 rank verification (~2950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-ISAL]
  - capability: [platform-di-ports]
  - deliverables: Implement Wave-6 `ErasureCodecPort` wide-field systematic MDS coding `G = V * V_0^{-1}` over `GF(2^8)` (`0x11D`, `w=1`, `K=2..7` and extended `K=8` using ALL 256 distinct field elements including `0`) and `GF(2^16)` (`0x1100B`, `w=2`, `K=9..16`), rejecting `catid/leopard` (`recovery_count <= original_count` breaks `K=10, N=1024`); enforce exact non-divisible byte padding `shard_bytes = w * ceil(logical_bytes / (K * w))`, `padding_bytes = K * shard_bytes - logical_bytes`, little-endian symbol packing, and deterministic zero tail padding/truncation (`V21-GRILL-R2-68`).
  - verification: `D-01`/`D-02`: exhaustive rank & decode check passes all `203,258` `K`-subsets through `K=5` plus randomized/boundary subsets for `K=6..10` across non-divisible `logical_bytes` matching differential reference byte-for-byte (`T0`).

- [ ] [MESH-003] Verifiable Wide Dispersal (`HFMX` 236 B + `HFWR` 264 B), `32K`-Byte Shard Merkle Proofs & Honest CFT/BFT `EncodingCert`
  - layer: L6
  - depends_on: [MESH-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/dispersal/, include/harnessfs/mesh/dispersal/, tests/cpp/mesh/dispersal/, verify/gates/MESH-003.sh
  - oracle: verify/gates/MESH-003.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3200
  - estimate_basis: HFMXFullV21 (236B) & HFWR (264B) codecs, 32K-byte shard Merkle proofs, CFT honest-encoder vs BFT >=f+1 validator EncodingCert & separate K+b withholding verification (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - deliverables: Implement `HFMX` v2.1 (`236 B`) & wide `HFWR` v2.1 (`264 B` `u32` indices) dispersal (`specs/decentralized_k_of_2k_v21.md` §2 Layer II) with domain-separated `32K`-byte shard Merkle trees AND honest **`EncodingCert`** modes: CFT assumes non-malicious encoder (verifying bit-rot/corruption via Merkle proofs + post-decode `logical_content_root`, with optional full re-encode check), while BFT requires **`>= f + 1` distinct committee validator recomputation attestations** (guaranteeing `>= 1` honest validator verified the RS codeword!); explicitly enforce the separate storage-withholding bound (`s - b >= r`: exact-`K` detects 100% of tampered shares fail-closed without fabricating zeros; tolerating `b` withholding survivors requires `K + b` available shares, `V21-GRILL-R2-69..71`).
  - verification: `D-03`/`D-04`/`D-05`: valid Merkle commitment over malformed codeword rejected by `>= f+1` BFT `EncodingCert`; single tampered share at exact `K` detected fail-closed; duplicate shard index rejected (`T0`).

- [ ] [MESH-004] Exact Rational Durability Tiering Engine (`sovereign-strict` `K=2..5`, `sovereign-control` `K=6..10` & `A_min = 2^K / K` Admission)
  - layer: L6
  - depends_on: [MESH-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/tiering/, include/harnessfs/mesh/tiering/, tests/cpp/mesh/tiering/, verify/gates/MESH-004.sh
  - oracle: verify/gates/MESH-004.sh
  - tier: T0
  - budget: loc<4150
  - est_loc: 2700
  - estimate_basis: exact integer/rational A_min=2^K/K & mixed-profile p_max admission engine (downward display 5.45%/1.63%/0.49%), sovereign-strict/control/economical routing & reserve tests (~2700 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS]
  - capability: [platform-di-ports]
  - deliverables: Implement explicit durability policy routing (`specs/decentralized_k_of_2k_v21.md` §3): Tier-0 control/metadata/commit-DAG/keys + self-contained bootstrap envelope always protected by full `(K, 2^K)` MDS; Tier-1A `sovereign-strict` for `K=2..5` (`2.0x`/`2.667x`/`4.0x`/`6.4x`); Tier-1B `sovereign-control` default for `K=6..10` (strict Tier-0+source + `4+2` `1.5x` bulk); enforce **exact integer/rational capacity admission** (`2*(strict*(N/K) + econ*1.5) <= 2*total`, never rounded floats; safe downward display `p_max <= 5.45%` / `1.63%` / `0.49%`, `V21-GRILL-R2-67`) without ever claiming hierarchical EC or RaptorQ beats `2^K / K`.
  - verification: Exact rational admission rejects over-budget strict claims at exact boundary (`5.46%` at `K=6` rejected while `5.45%` accepted); `D-16`/`D-18` verify fail-closed reserve exhaustion and `EIO`/`DATA_UNAVAILABLE` economical reporting (`T0`).

- [ ] [MESH-005] Certified Membership Roster, Deterministic `Θ(K)` Committee Sizing (`C_CFT = 2K-1` / `C_BFT = 3K-2`) & Activation Law
  - layer: L6
  - depends_on: [MESH-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/committee/, include/harnessfs/mesh/committee/, tests/cpp/mesh/committee/, verify/gates/MESH-005.sh
  - oracle: verify/gates/MESH-005.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2850
  - estimate_basis: permissioned Sybil-resistant roster, deterministic committee sizing C_CFT=2K-1 & C_BFT=3K-2, exact conservative quorum q=n-f, certified handoff rules & hypergeometric risk calculator (~2850 non-blank LOC)
  - canon: [HFS-SPEC, EXT-RAFT, EXT-BFT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement certified failure-domain-isolated membership roster and deterministic `Θ(K)` committee selection (`C_CFT = 2K - 1` for Raft default, `C_BFT = 3K - 2` with conservative `q = n - f` for optional BFT under `F <= K - 1`); enforce strict certified reconfiguration activation (prior canonical authority MUST commit next committee + readiness proof; timers or VRFs alone NEVER activate a competing committee!); reject obsolete committee votes (`D-13`).
  - verification: `D-13`: quorum intersection checked across all `K=2..10`; uncertified timer/VRF committee switch rejected; obsolete committee votes rejected post-activation (`T0`).

- [ ] [MESH-006] Reviewed Dealerless `(K, 2^K)` DKG Integration, 1-Based Signer IDs & All-`N` Common-Transcript Verifier
  - layer: L6
  - depends_on: [MESH-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/dkg/, include/harnessfs/mesh/dkg/, tests/cpp/mesh/dkg/, verify/gates/MESH-006.sh
  - oracle: verify/gates/MESH-006.sh
  - tier: T0
  - budget: loc<4850
  - est_loc: 3600
  - estimate_basis: pinned reviewed dealerless DKG adapter, injective 1-based nonzero participant_id=vertex_id+1 mapping, all-N transcript acks, 5-way key isolation (threshold-DEK out of scope) & loopback harness (~3600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Integrate a pinned, independently reviewed dealerless DKG construction (never assembling master secret on one dealer) over mTLS 1.3 peer channels with Feldman/Pedersen commitments, complaint & exclusion rules, and certified verification-share publication; map 0-based hypercube vertices injectively to **nonzero 1-based RFC 9591 FROST participant scalars (`participant_id = vertex_id + 1`)** (`V21-GRILL-R2-75`); require **ALL `N` enrolled nodes to acknowledge valid shares for the exact common transcript** before sealing (excluded nodes trigger explicit replacement/restart); enforce strict 5-way key isolation with recovery-at-rest threshold-DEK encryption explicitly scoped OUT of initial Wave-6 recovery (`V21-GRILL-R2-74`).
  - verification: Standalone multi-instance loopback DKG harness (`T0`): `vertex_id=0` maps cleanly to `participant_id=1`; transcript divergence, bad share complaint, and missing Nth ack block sealing; zero single node memory contains reconstructed master secret (`T0`).

- [ ] [MESH-007] RFC 9591 FROST `(K, 2^K)` Recovery Signing, Durable-Before-Use Nonce State Machine & Identifiable Abort
  - layer: L6
  - depends_on: [MESH-006, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/signing/, include/harnessfs/mesh/signing/, tests/cpp/mesh/signing/, verify/gates/MESH-007.sh
  - oracle: verify/gates/MESH-007.sh
  - tier: T0
  - budget: loc<4650
  - est_loc: 3350
  - estimate_basis: pinned RFC 9591 FROST ciphersuite adapter, hfs_wal durable-before-use NONCE_RESERVED->NONCE_CONSUMED state machine, RECOVERY_FORK_ONLY domain binding & RFC KAT/crash tests (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST]
  - capability: [crypto-primitives, durable-wal-engine, platform-di-ports, authority-scopes]
  - deliverables: Integrate reviewed RFC 9591 FROST two-round threshold Schnorr signing restricted strictly to `HFRC` v2.1 (`RECOVERY_FORK_ONLY`); enforce **`hfs_wal` durable-before-use nonce state machine** (`V21-GRILL-R2-72`): write & `fsync` `NONCE_RESERVED(nonce_id, session_id)` BEFORE emitting Round-1 commitment -> write & `fsync` irreversible `NONCE_CONSUMED(nonce_id, msg_hash)` BEFORE computing/sending Round-2 signature share -> on crash/restart permanently abandon any `NONCE_RESERVED` entry (prohibiting stale WAL backup restore); enforce group-element validation and identifiable abort with participant replacement when `> K` survivors exist.
  - verification: `D-11` standalone harness (`T0`): RFC 9591 KAT vectors pass; injected crashes before/after Round 1 & Round 2 prove `0` nonce reuse (`NONCE_RESERVED` abandoned cleanly); malicious partial signature triggers exact identifiable abort blame (`T0`).

- [ ] [MESH-008] Proactive Secret Resharing (`p'(x)=p(x)+z(x)` / Weighted Lagrange) vs. True Fresh-Key Revocation Coordinator
  - layer: L6
  - depends_on: [MESH-006, MESH-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/reshare/, include/harnessfs/mesh/reshare/, tests/cpp/mesh/reshare/, verify/gates/MESH-008.sh
  - oracle: verify/gates/MESH-008.sh
  - tier: T0
  - budget: loc<4550
  - est_loc: 3150
  - estimate_basis: proactive zero-constant refresh & weighted Lagrange redistribution (constant group pubkey) strictly separated from fresh-key DKG revocation (new recovery_key_id) + OPENSSL_cleanse tests (~3150 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Implement proactive share refresh (`p'(x) = p(x) + z(x)`, `z(0) = 0`) and weighted Lagrange redistribution (`q_i(0) = lambda_i * s_i`) across `K -> K'` transitions (explicitly scoped to defending against mobile share compromise while keeping group public key constant — invalidating mixed-epoch partial shares, NOT old complete-threshold signatures!); implement **true key revocation** via a fresh-key DKG producing a brand-new `recovery_key_id` + certified new public-key epoch (`V21-GRILL-R2-73`); securely erase superseded shares (`SecretBuffer`/`OPENSSL_cleanse`).
  - verification: `D-12` standalone harness (`T0`): mixed-epoch partial shares rejected; `K=3 -> K=4` redistribution signs under target group; full fresh-key revocation rejects signatures created under superseded `recovery_key_id` (`T0`).

- [ ] [MESH-009] [Optional BFT Profile] Qualified Partially Synchronous BFT Authority Adapter (`HotStuff` / `n >= 3f+1`, `q = n - f`)
  - layer: L6
  - depends_on: [MESH-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/bft/, include/harnessfs/mesh/bft/, tests/cpp/mesh/bft/, verify/gates/MESH-009.sh
  - oracle: verify/gates/MESH-009.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3400
  - estimate_basis: optional kByzantineAuthorityFeature adapter over CertifiedAuthorityPort (strictly outside M-060 CFT closure!) integrating reviewed HotStuff/Simplex core, QC codec & standalone fault tests (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Implement the **optional, strictly decoupled** `kByzantineAuthorityFeature` (`1ULL << 8`) concrete adapter over `CertifiedAuthorityPort` (`PLT-013`, **zero dependency from CFT-first `MESH-011..015`, `PLT-016`, or `M-060`**!) integrating a reviewed partially synchronous HotStuff/Simplex BFT engine enforcing `n >= 3f+1`, conservative `q = n - f` non-interactive quorum certificates (`QuorumCertV21` `BFT_QC`, never misusing interactive FROST!), and equivocation evidence emission.
  - verification: Standalone BFT contract harness (`T0`; live `hfsd` E2E in `PLT-017` & `MESH-016`): conflicting proposals at same view/height rejected with valid QC evidence; `f` Byzantine committee nodes (`n = 3f+1`) cannot violate `CanonicalSingleHistory` (`T0`).

- [ ] [MESH-010] [Optional BFT Profile] Certified BFT Pacemaker, View Changes & Certified Committee Reconfiguration
  - layer: L6
  - depends_on: [MESH-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/pacemaker/, include/harnessfs/mesh/pacemaker/, tests/cpp/mesh/pacemaker/, verify/gates/MESH-010.sh
  - oracle: verify/gates/MESH-010.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3200
  - estimate_basis: optional BFT pacemaker, timeout-certificate view change, certified committee-handoff checkpoint verification & standalone partition/failed-leader liveness harness (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement the optional BFT pacemaker with bounded exponential backoff, timeout certificates (TCs), and certified committee reconfiguration (finalizing reconfig block under old authority -> transferring verified checkpoint -> requiring new-committee readiness evidence -> activating at uniquely certified boundary -> rejecting obsolete configuration votes); wired into live binaries ONLY via optional `PLT-017` (`M-061`).
  - verification: Standalone BFT pacemaker harness (`T0`; live `hfsd` E2E in `PLT-017` & `MESH-016`): repeated crashed/Byzantine leaders & asymmetric network partitions recover liveness after GST without safety violations; obsolete-epoch votes rejected (`T0`).

- [ ] [MESH-011] Three-State Sovereign Sealer (`HFSL` 312 B: `SEAL_PREPARED -> BOOTSTRAP_DURABLE -> SEALED`), `|W| = N` Receipts & Strict Reuse
  - layer: L6
  - depends_on: [MESH-003, MESH-004, MESH-005, MESH-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/seal/, include/harnessfs/mesh/seal/, tests/cpp/mesh/seal/, verify/gates/MESH-011.sh
  - oracle: verify/gates/MESH-011.sh
  - tier: T0
  - budget: loc<4750
  - est_loc: 3450
  - estimate_basis: HFSL (312B, unique magic) 3-state checkpoint sealer (SEAL_PREPARED->BOOTSTRAP_DURABLE->SEALED), strict 6-field receipt reuse validation, telemetry & crash-cutpoint harness (~3450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement the continuous checkpoint sealer (`HFSL` v2.1, `312 B`, unique magic `'HFSL'`) enforcing the `|W| = N` dissemination law across three explicit committed states (`V21-GRILL-R2-25/93`): `SEAL_PREPARED` (all `N` distinct `HFWR` shard receipts collected) -> `BOOTSTRAP_DURABLE` (all `N` enrolled nodes durably acknowledge the self-contained bootstrap envelope!) -> `SEALED` (`SOVEREIGN_SEALED`); validate receipt reuse strictly on exact `(layout_digest, placement_epoch, signer_node_id, device_incarnation, signer_key_epoch, membership_root)` (`V21-GRILL-R2-94`); expose independent `COMMITTED` / `SOVEREIGN_SEALED` / `UNAVAILABLE` telemetry axes.
  - verification: `D-06` standalone contract harness (`T0`; live `hfsd` E2E in `MESH-015`): missing Nth shard receipt OR missing Nth bootstrap ack NEVER advances `SEALED`; disk replacement/key rotation invalidates receipt reuse (`T0`).

- [ ] [MESH-012] Catastrophic `K`-of-`2^K` Island Reconstruction & `RECOVERY_FORK_ONLY` (`HFRC` 272 B) Local Bootstrap (Pure CFT-First)
  - layer: L6
  - depends_on: [MESH-001, MESH-005, MESH-011, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/island/, include/harnessfs/mesh/island/, tests/cpp/mesh/island/, verify/gates/MESH-012.sh
  - oracle: verify/gates/MESH-012.sh
  - tier: T0
  - budget: loc<4750
  - est_loc: 3350
  - estimate_basis: R0..R5 catastrophic K-survivor ceremony, HFRC (272B unsigned body->fork_id), K=2 read-only fence, local Raft genesis over CertifiedAuthorityPort (0 BFT deps!) & dual-island harness (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement the `R0..R5` catastrophic recovery ceremony (`specs/decentralized_k_of_2k_v21.md` §2 Layer V) consuming ONLY generic `CertifiedAuthorityPort` (`PLT-013`, **zero dependency on optional BFT `MESH-009/010`**!): discover `>= K` survivors via signed roster, select highest `SEALED` checkpoint, decode `K` verified shards per strict stripe (`COMPLETE|DEGRADED|UNAVAILABLE|UNVERIFIED`, returning `EIO`+`DATA_UNAVAILABLE` for missing economical blobs), threshold-sign `HFRC` v2.1 (`272 B` unsigned `RecoveryEpochBodyV2` -> deterministic unique `fork_id`, `RECOVERY_FORK_ONLY`), rotate local credentials/leases, bootstrap local `K`-node consensus (`floor(K/2)+1` Raft default; at `K=2`, losing a 2nd survivor enters explicit read-only/blocked state without weakening `2/2`!), and publish read-only `refs/heads/main` + writable `refs/recovery/<fork_id>/...` (forbidding canonical `main` writes and parent-extent GC).
  - verification: `D-08`/`D-09`/`D-10`/`D-17` standalone multi-island harness (`T0`; live `hfsd` E2E in `MESH-015`): exact `K` survivors (`K=2..5`) reconstruct 100% strict data; two disjoint `K`-islands produce distinct `fork_id`s with `0` canonical `main` writes and `0` parent-extent GC; `K=2` 2nd-node loss fences read-only (`T0`).

- [ ] [MESH-013] Multi-Island Set-Union Reconciliation (`PLT-013` Neutral DTOs) & Path A / Path B Externally-Fenced Promotion
  - layer: L6
  - depends_on: [MESH-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/reconcile/, include/harnessfs/mesh/reconcile/, tests/cpp/mesh/reconcile/, verify/gates/MESH-013.sh
  - oracle: verify/gates/MESH-013.sh
  - tier: T0
  - budget: loc<4550
  - est_loc: 3050
  - estimate_basis: set-union DAG anti-entropy emitting PLT-013 neutral DTOs (RecoveryHead/VerifiedImportClosure/MergeProposal), Path A vs Path B external-fencing AuthorityResolution record & tests (~3050 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement partition-heal reconciliation via associative/commutative/idempotent verified object set-union (`O_merged = U O_i`), emitting ONLY **`PLT-013` neutral reconciliation DTOs** (`RecoveryHead`, `VerifiedImportClosure`, `ImportDisposition`, `MergeProposal` — zero `git` leaf import!) so the Forge layer merges & generates Conflict MRs cleanly; enforce strict Path A (original authority survives -> normal import/MR) vs Path B (original authority lost -> independently enforceable external credential fencing + signed recovery plan + fresh UUID/CA/keys + explicit `recovery-commit`) and persist a durable **`AuthorityResolution`** record consumed by `MESH-014` `R1`.
  - verification: `D-10`/`D-15`/`D-17` standalone harness (`T0`; live `hfsd` E2E in `MESH-015`): canonical `main` + two simultaneous recovery islands reconnect -> 100% verified lineages retained; Path B without enforceable external fencing fails closed (`T0`).

- [ ] [MESH-014] Failure-Complete Nine-Stage CAS-Guarded `REHYDRATE` (`HFRE` 344 B) & Bidirectional `RESIZE` (`K <-> K±1`) Engine
  - layer: L6
  - depends_on: [MESH-008, MESH-011, MESH-012, MESH-013, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/resize/, include/harnessfs/mesh/resize/, tests/cpp/mesh/resize/, verify/gates/MESH-014.sh
  - oracle: verify/gates/MESH-014.sh
  - tier: T0
  - budget: loc<4750
  - est_loc: 3350
  - estimate_basis: HFRE (344B) CAS-guarded R0..R8 REHYDRATE (N-retained_count staging, mid-R5 node death, R6 storm cap, R4..R8 GC pins, R7..R8 power cut) + RESIZE_UP/RESIZE_DOWN crash matrix (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT]
  - capability: [durable-wal-engine, platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement `HFRE` v2.1 (`344 B`) CAS-guarded 9-stage `REHYDRATE` (`R0 RECOVERY_LOCAL` -> `R1 AUTHORITY_RESOLVED` [consuming `MESH-013` `AuthorityResolution`!] -> `R2 TARGET_ENROLLED` [persisting `retained_count >= K` and enrolling **`N - retained_count`** blank non-voter staging nodes] -> `R3 KEYS_READY` [fresh dealerless DKG + all `N` acks] -> `R4 BASE_PINNED` [`S_0` pin] -> `R5 REENCODING` [mid-`R5` node death fences failed node, enrolls replacement, reruns DKG & invalidates affected proofs!] -> `R6 CAUGHT_UP` [delta-journal cap + throttling + bounded authority-fenced `S_1`] -> `R7 AUTHORITY_ACTIVATED` [keeping `R7` distinct from `R8` on power cut & revalidating external fencing on every CAS] -> `R8 SOVEREIGN_SEALED`) plus explicit `R4..R8` `HFGP` v2.1 GC pins and separate `RESIZE_UP` / `RESIZE_DOWN` (`K -> K-1`) plans (`V21-GRILL-R2-14/76`).
  - verification: `D-14` standalone crash-matrix harness (`T0`; live `hfsd` E2E in `MESH-015`): crashes at every boundary `R0..R8`, mid-`R5` staging-node death, `R6` write storm, `R7..R8` power cut, and `K -> K±1` prove `0` data loss and prior generation recoverability pre-`R7` (`T0`).

- [ ] [MESH-015] Live CFT-First Distributed Catastrophic Recovery, Dual-Island & Signed `T2+` Scale Qualification Campaign (`D-01..D-18`)
  - layer: L6
  - depends_on: [MESH-013, MESH-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016, plt#PLT-018]
  - owned_paths: tests/w6/mesh/, verify/gates/MESH-015.sh
  - oracle: verify/gates/MESH-015.sh
  - tier: T2
  - budget: loc<4800
  - est_loc: 3450
  - estimate_basis: live PLT-016 CFT hfsd+hfs D-01..D-18 catastrophic recovery campaign (K=2..5 physical + K=6..10 signed qualification_profiles.json & PLT-018 edition-gate checks, exit-77 guard) (~3450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - deliverables: Execute complete CFT-first `D-01..D-18` adversarial suite against **live `PLT-016` binaries (`hfsd` + `hfs`, zero optional BFT dependency!)**: real multi-node `K=2 (N=4)`, `K=3 (N=8)`, `K=4 (N=16)`, and `K=5 (N=32)` catastrophic node destruction + exact-`K` reconstruction + simultaneous dual-island forks + partition heal + Conflict MR convergence + 9-stage `REHYDRATE` back to `SEALED`; verify `PLT-018` signed edition admission (rejecting unauthorized 5th-node mutations with zero research bypass); evaluate `K=6..10` `sovereign-control` mixed-profile & algorithmic scaling against signed `compatibility/w6/qualification_profiles.json` (exiting `77` outside qualified lab, never `0`).
  - verification: All CFT `D-01..D-18` checks & all 13 `model/w6/` formal invariants pass on live `PLT-016` binaries with `0` canonical double-authorizations, `0` silent data discard, and `0` undetected corrupt shards (`T2`/`T2+`).

- [ ] [MESH-016] [Optional BFT Profile] Live Byzantine Authority (`kByzantineAuthorityFeature`), `>= f+1` `EncodingCert` & Post-Recovery BFT Qualification Suite
  - layer: L6
  - depends_on: [MESH-010, MESH-015, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-017]
  - owned_paths: tests/w6/mesh_bft/, verify/gates/MESH-016.sh
  - oracle: verify/gates/MESH-016.sh
  - tier: T2
  - budget: loc<3600
  - est_loc: 2400
  - estimate_basis: live PLT-017 BFT hfsd fault campaign verifying HotStuff/Simplex f-Byzantine safety, >=f+1 validator EncodingCert, BFT_QC HFGP v2.1, pacemaker view-change & K=4 f=1 post-recovery BFT (~2400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT, EXT-MDS, EXT-FROST, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, authority-scopes]
  - deliverables: Execute live adversarial Byzantine qualification against **`PLT-017` BFT-harvested `hfsd` binaries** (strictly outside CFT `M-060`, gated by `M-061`!): inject `f` equivocating/stalling committee nodes (`C_BFT = 3K-2`), malicious non-codeword encoder defeated by `>= f+1` validator `EncodingCert`, `K + b` withholding recovery vs fail-closed exact-`K` tamper detection, `QuorumCertV21` (`BFT_QC`) `HFGP` v2.1 GC verification, pacemaker recovery post-GST, and `K=4` post-recovery `f=1` BFT island liveness (`V21-GRILL-R2-02/03`).
  - verification: Live `PLT-017` BFT fault suite achieves 100% safety/liveness post-GST with `0` conflicting commits and `0` accepted non-codeword commits (`T2`).

## Decisions

- DECIDE recovery_authority_class=recovery_fork_only_separate_register because `2^K >= 2K` proves arbitrary `K`-of-`2^K` canonical write consensus violates CAP/quorum intersection (`C2-D16`); confining `HFRC` v2.1 (`272 B` unsigned body -> unique `fork_id`) to `refs/recovery/<fork_id>/...` changes the write register so disjoint islands never corrupt `main` and converge cleanly via DAG set-union + `PLT-013` neutral DTOs + 3-way Merkle merge (`C2-D08`).
- DECIDE wide_mds_coding=systematic_gf256_all256_and_gf65536_with_honest_cft_bft_encoding_cert because `catid/leopard` forbids `recovery_count > original_count`, RFC 5510's 255-point GF256 misses `N=256`, non-divisible `logical_bytes` requires exact `w*ceil(L/(K*w))` padding (`HFMX` 236 B + `HFWR` 264 B), and BFT malformed-codeword defense requires `>= f+1` distinct validator recomputations (explicitly separated from CFT non-malicious encoder assumptions and `K+b` withholding bounds).
- DECIDE durability_tiering_and_sealing=three_state_hfsl_312b_plus_exact_rational_p_max because universal any-`K` recovery requires `|W| = N` durable shard receipts AND `N` durable bootstrap-envelope acks (`SEAL_PREPARED -> BOOTSTRAP_DURABLE -> SEALED`, unique magic `'HFSL'`), and `2^K / K` cut-set amplification requires exact integer/rational admission (`K=2..5` strict vs `K=6..10` sovereign-control with downward-rounded display `5.45%`/`1.63%`/`0.49%`).
- DECIDE cft_first_bft_decoupling=zero_bft_ancestry_in_m060_separate_plt017_mesh016_m061 because default permissioned deployments run Raft `C_CFT = 2K-1` (`M-060`, 96 items = 54 v2.0 + 42 CFT Wave-6, **0 BFT ancestry!**), while optional BFT (`MESH-009/010` -> `PLT-017` -> `MESH-016` -> `M-061`, +5 items = 101 total) ships and qualifies independently without blocking CFT release (`C2-D06`, `V21-GRILL-R2-01..03`).
