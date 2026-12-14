# HarnessFS v2.1 Decentralized `N = 2^K` Hypercube Consensus & Sovereign Any-`K` Recovery Blueprint

```yaml
blueprint_id: mesh
role: leaf
same_name_gantt: 07_Decentralized_Hypercube_Consensus_Gantt.md
stable_id_pattern: "^MESH-\\d{3}$"
```

> Leaf blueprint owning the mathematically honest decentralized `N = 2^K` Hypercube & Any-`K` Sovereign Recovery layer: `Q_K` Boolean Hypercube routing overlay + independent signed-roster survivor discovery, systematic Vandermonde/Cauchy MDS over `GF(2^8)` (all 256 points) & `GF(2^16)` (explicitly rejecting `catid/leopard` rate violations), verifiable `HFMXLayoutV2` dispersal (`EncodingCert` defeating malformed codewords), honest durability tiering (`sovereign-strict` `K=2..5` vs `sovereign-control` `K=6..10` respecting the cut-set lower bound `A_min = 2^K / K`), deterministic `Θ(K)` committee membership (`C_CFT = 2K-1` / `C_BFT = 3K-2`), dealerless DKG + RFC 9591 FROST recovery signing + proactive resharing, optional cleanly decoupled BFT authority (`MESH-009/010`), `COMMITTED` vs `SOVEREIGN_SEALED` (`|W| = N`) watermarks, `RECOVERY_FORK_ONLY` `K`-survivor reconstruction (`RecoveryEpochCertV2` + `refs/recovery/<fork_id>/...`), set-union DAG reconciliation & Path A/B fenced promotion, and 9-stage CAS-guarded `REHYDRATE` (`R0..R8`) / `RESIZE`.
> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `git`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` DI ports (`0` sibling leaf links).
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

- [ ] [MESH-002] Systematic Vandermonde/Cauchy MDS Engine over `GF(2^8)` (All 256 Points) & `GF(2^16)` (Rejecting `catid/leopard` Low-Rate Trap)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/field/, include/harnessfs/mesh/field/, tests/cpp/mesh/field/, verify/gates/MESH-002.sh
  - oracle: verify/gates/MESH-002.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2850
  - estimate_basis: systematic RS(K, 2^K) over GF(2^8) (poly 0x11D, all 256 elements incl. 0 for K=8) & GF(2^16) (poly 0x1100B for K=9..16), vectorized SIMD mul, differential reference decoder & exhaustive K<=5 rank verification (~2850 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-ISAL]
  - capability: [platform-di-ports]
  - deliverables: Implement Wave-6 `ErasureCodecPort` wide-field systematic MDS coding `G = V * V_0^{-1}` over `GF(2^8)` (`0x11D`, supporting `K=2..7` and extended `K=8` using ALL 256 distinct field elements including `0`) and `GF(2^16)` (`0x1100B`, `K=9..16`), with precomputed generator rows, vectorized SIMD multiplication, bounded streaming batch output, and an independent reference decoder (explicitly rejecting `catid/leopard` whose `recovery_count <= original_count` rule is invalid for `K=10, N=1024`).
  - verification: `D-01`/`D-02`: exhaustive rank & decode check passes all `203,258` `K`-subsets through `K=5` (`6 + 56 + 1,820 + 201,376`) plus randomized/boundary subsets for `K=6..10` (`N=64..1024`) matching differential reference byte-for-byte (`T0`).

- [ ] [MESH-003] Verifiable Wide Dispersal (`HFMXLayoutV2`), `32K`-Byte Shard Merkle Proofs & Malformed-Codeword `EncodingCert`
  - layer: L6
  - depends_on: [MESH-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/dispersal/, include/harnessfs/mesh/dispersal/, tests/cpp/mesh/dispersal/, verify/gates/MESH-003.sh
  - oracle: verify/gates/MESH-003.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3100
  - estimate_basis: HFMXLayoutV2 binary codec, domain-separated 32K-byte shard Merkle trees, deterministic EncodingCert verification defeating non-codeword Merkle commitments & exact-K corruption detection (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - deliverables: Implement `HFMXLayoutV2` dispersal (`specs/decentralized_k_of_2k_v21.md` §2 Layer II) computing domain-separated binary Merkle trees of depth `K` (`32K` B/shard) AND deterministic **`EncodingCert`** validation (defeating malicious encoders that commit valid Merkle trees over non-RS-codeword shards: CFT trusted encoder + receipt checks; BFT requires `>= 1` honest validator full recomputation); enforce post-decode verification against `logical_content_root` and fail-closed exact-`K` corruption detection (`s - b >= r`).
  - verification: `D-03`/`D-04`/`D-05`: valid Merkle commitment over malformed codeword rejected by `EncodingCert`; single tampered share at exact `K` detected fail-closed (never fabricating zero-filled output); duplicate shard presented under alternate index rejected (`T0`).

- [ ] [MESH-004] Honest Durability Tiering Engine (`sovereign-strict` `K=2..5`, `sovereign-control` `K=6..10`, `economical` & Capacity Proof)
  - layer: L6
  - depends_on: [MESH-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/tiering/, include/harnessfs/mesh/tiering/, tests/cpp/mesh/tiering/, verify/gates/MESH-004.sh
  - oracle: verify/gates/MESH-004.sh
  - tier: T0
  - budget: loc<4100
  - est_loc: 2650
  - estimate_basis: strict/sovereign-control/economical/hierarchical durability policy engine enforcing A_min=2^K/K cut-set capacity proofs, mixed amplification budgets & RaptorQ repair-only transport boundary (~2650 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS]
  - capability: [platform-di-ports]
  - deliverables: Implement explicit durability policy routing (`specs/decentralized_k_of_2k_v21.md` §3): Tier-0 control/metadata/commit-DAG/keys + self-contained bootstrap envelope always protected by full `(K, 2^K)` MDS; Tier-1A `sovereign-strict` default candidate for `K=2..5` (`2.0x`/`2.667x`/`4.0x`/`6.4x`); Tier-1B `sovereign-control` default for `K=6..10` (strict Tier-0+source + `4+2` `1.5x` bulk, enforcing explicit `p_max` strict-byte budget and never claiming hierarchical EC or RaptorQ defeats the `2^K / K` cut-set bound!).
  - verification: Capacity admission proofs enforce exact `A_min = 2^K / K` + repair reserve (rejecting under-provisioned strict claims); `D-16`/`D-18` verify fail-closed reserve exhaustion and accurate `economical` survival reporting (`T0`).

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

- [ ] [MESH-006] Reviewed Dealerless `(K, 2^K)` DKG Integration & Feldman/Pedersen VSS Transcript Verifier
  - layer: L6
  - depends_on: [MESH-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/dkg/, include/harnessfs/mesh/dkg/, tests/cpp/mesh/dkg/, verify/gates/MESH-006.sh
  - oracle: verify/gates/MESH-006.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3550
  - estimate_basis: pinned reviewed dealerless DKG adapter (no single-dealer secret assembly), authenticated encrypted peer channels, Feldman/Pedersen VSS commitments, complaint/exclusion transcript & fault tests (~3550 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Integrate a pinned, independently reviewed dealerless DKG construction (never assembling master secret on one dealer) over mTLS 1.3 peer channels with verifiable polynomial commitments, deterministic common transcript agreement, complaint & exclusion rules, and certified verification-share publication; isolate Recovery Signing Key and Recovery Encryption Key into strictly separate cryptographic domains from canonical consensus keys (`C2-D08`).
  - verification: Transcript divergence, bad share complaint, dealer exclusion, and abort-cleanup tests pass across multi-process DKG runs (`K=2..5`, `T1`); zero single node memory contains reconstructed master secret.

- [ ] [MESH-007] RFC 9591 FROST `(K, 2^K)` Recovery Threshold Signing, Durable Single-Use Nonce Ledger & Identifiable Abort
  - layer: L6
  - depends_on: [MESH-006, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/signing/, include/harnessfs/mesh/signing/, tests/cpp/mesh/signing/, verify/gates/MESH-007.sh
  - oracle: verify/gates/MESH-007.sh
  - tier: T1
  - budget: loc<4600
  - est_loc: 3250
  - estimate_basis: pinned RFC 9591 FROST ciphersuite adapter, hfs_wal durable single-use nonce counter/ledger, domain-separated RECOVERY_FORK_ONLY binding, identifiable abort & RFC KAT vectors (~3250 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST]
  - capability: [crypto-primitives, durable-wal-engine, platform-di-ports, authority-scopes]
  - deliverables: Integrate reviewed RFC 9591 FROST two-round threshold Schnorr signing restricted strictly to `RecoveryEpochCertV2` (`RECOVERY_FORK_ONLY`); enforce `hfs_wal`-persisted **single-use nonce accounting** (forbidding backup restoration of reusable nonce state — nonce reuse = key compromise!), domain-separated session/fork/membership binding, group-element validation, and identifiable abort with participant replacement when `> K` survivors exist.
  - verification: `D-11`: RFC 9591 known-answer test vectors pass; signing abort after nonce generation proves `0` nonce reuse on retry/restart; malicious partial signature triggers exact identifiable abort blame (`T1`).

- [ ] [MESH-008] Dynamic Proactive Secret Resharing (`p'(x)=p(x)+z(x)` / Weighted Lagrange `K -> K'`) & Rekey Coordinator
  - layer: L6
  - depends_on: [MESH-006, MESH-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/reshare/, include/harnessfs/mesh/reshare/, tests/cpp/mesh/reshare/, verify/gates/MESH-008.sh
  - oracle: verify/gates/MESH-008.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3100
  - estimate_basis: proactive zero-constant share refresh, weighted Lagrange redistribution across K->K' membership transitions, OPENSSL_cleanse old-share erasure & mixed-epoch rejection tests (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FROST]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Implement proactive share refresh (`p'(x) = p(x) + z(x)`, `z(0) = 0`) and weighted Lagrange redistribution (`q_i(0) = lambda_i * s_i`) across threshold/membership transitions (`K -> K'`) plus full fresh-key rekey + DEK rewrap whenever threshold compromise is suspected; securely erase superseded shares (`SecretBuffer`/`OPENSSL_cleanse`) and certify new verification shares before activation.
  - verification: `D-12`: shares mixed across refresh epochs rejected deterministically; threshold transition `K=3 -> K=4` signs identically under target group while old shares fail verification (`T1`).

- [ ] [MESH-009] [Optional BFT Profile] Qualified Partially Synchronous BFT Authority Adapter (`HotStuff` / `n >= 3f+1`, `q = n - f`)
  - layer: L6
  - depends_on: [MESH-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/bft/, include/harnessfs/mesh/bft/, tests/cpp/mesh/bft/, verify/gates/MESH-009.sh
  - oracle: verify/gates/MESH-009.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3400
  - estimate_basis: optional kByzantineAuthorityFeature adapter over CertifiedAuthorityPort (PLT-013) integrating reviewed HotStuff/Simplex core, QC verification & conflicting-proposal safety tests (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Implement the **optional, cleanly decoupled** `kByzantineAuthorityFeature` (`1ULL << 8`) concrete adapter over `CertifiedAuthorityPort` (`PLT-013`, NOT required by CFT-first `MESH-011..015`!) integrating a reviewed partially synchronous HotStuff/Simplex BFT engine enforcing `n >= 3f+1`, conservative `q = n - f` quorum certificates (separate non-interactive QC codec — never misusing interactive FROST as a HotStuff vote aggregator!), and equivocation slashing/evidence emission.
  - verification: Conflicting proposals at same view/height rejected with valid QC evidence; `f` Byzantine committee nodes (`n = 3f+1`) cannot violate `CanonicalSingleHistory` (`T1`).

- [ ] [MESH-010] [Optional BFT Profile] Certified BFT Pacemaker, View Changes & Certified Committee Reconfiguration
  - layer: L6
  - depends_on: [MESH-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/pacemaker/, include/harnessfs/mesh/pacemaker/, tests/cpp/mesh/pacemaker/, verify/gates/MESH-010.sh
  - oracle: verify/gates/MESH-010.sh
  - tier: T1
  - budget: loc<4700
  - est_loc: 3200
  - estimate_basis: optional BFT pacemaker, timeout-certificate view change, certified committee-handoff checkpoint verification & partition/failed-leader liveness tests (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BFT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement the optional BFT pacemaker with bounded exponential backoff, timeout certificates (TCs), and certified committee reconfiguration (finalizing reconfig block under old authority -> transferring verified checkpoint -> requiring new-committee readiness evidence -> activating at uniquely certified boundary -> rejecting obsolete configuration votes).
  - verification: Repeated crashed/Byzantine leaders & asymmetric network partitions recover liveness after GST without safety violations; obsolete-epoch votes rejected (`T1`).

- [ ] [MESH-011] Sovereign Sealing Watermark (`COMMITTED` vs. `SOVEREIGN_SEALED`), `|W| = N` Receipt Collector & Bootstrap Envelope
  - layer: L6
  - depends_on: [MESH-003, MESH-004, MESH-005, MESH-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/seal/, include/harnessfs/mesh/seal/, tests/cpp/mesh/seal/, verify/gates/MESH-011.sh
  - oracle: verify/gates/MESH-011.sh
  - tier: T1
  - budget: loc<4750
  - est_loc: 3400
  - estimate_basis: HFSovereignSealV21 checkpoint sealer enforcing |W|=N distinct domain receipts, self-contained bootstrap envelope avoiding metadata chicken-and-egg, telemetry JSON & crash-cutpoint tests (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement the continuous checkpoint sealer enforcing the `|W| = N` dissemination law (`specs/decentralized_k_of_2k_v21.md` §1.3): reuse valid unchanged receipts, collect all `N` distinct enrolled-node durable receipts for every newly strict-protected stripe, commit `HFSovereignSealV21` via `CertifiedRootTxnV2`, distribute the small self-contained bootstrap envelope to all `N` nodes (eliminating metadata bootstrap circularity!), and expose independent `COMMITTED` / `SOVEREIGN_SEALED` / `UNAVAILABLE` telemetry axes.
  - verification: `D-06`: missing even 1 of `N` receipts or crashing at any dissemination cutpoint NEVER advances `sovereign_sealed_index`; telemetry accurately reports unsealed lag and protection class (`T1`).

- [ ] [MESH-012] Catastrophic `K`-of-`2^K` Island Reconstruction & `RECOVERY_FORK_ONLY` Local Consensus Bootstrap (CFT-First Decoupled)
  - layer: L6
  - depends_on: [MESH-001, MESH-005, MESH-011, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/island/, include/harnessfs/mesh/island/, tests/cpp/mesh/island/, verify/gates/MESH-012.sh
  - oracle: verify/gates/MESH-012.sh
  - tier: T1
  - budget: loc<4700
  - est_loc: 3300
  - estimate_basis: R0..R5 catastrophic K-survivor recovery ceremony, RecoveryEpochCertV2 (RECOVERY_FORK_ONLY), local Raft/authority genesis over CertifiedAuthorityPort (decoupled from BFT MESH-010) & dual-island tests (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement the `R0..R5` catastrophic recovery ceremony (`specs/decentralized_k_of_2k_v21.md` §2 Layer V) consuming ONLY the generic `CertifiedAuthorityPort` (`PLT-013`, **zero dependency on optional BFT `MESH-009/010`**!): discover `>= K` survivors via signed roster, select highest complete `SOVEREIGN_SEALED` checkpoint, decode `K` verified shards per strict stripe with exact `COMPLETE|DEGRADED|UNAVAILABLE|UNVERIFIED` inventory, threshold-sign `RecoveryEpochCertV2` (`authority_class = RECOVERY_FORK_ONLY`, unique `fork_id`), rotate local credentials/leases, bootstrap local `K`-node consensus (`floor(K/2)+1` CFT Raft default, recovery-local durability `REP2`/`REP3`/`2+2`/`3+2`/`4+2`), and publish read-only `refs/heads/main` + writable `refs/recovery/<fork_id>/...` (forbidding canonical `main` writes and parent-extent GC).
  - verification: `D-08`/`D-09`/`D-10`/`D-17`: exact `K` survivors (`K=2,3,4,5`) reconstruct 100% of certified strict data & resume local writes; two disjoint `K`-node islands produce distinct `fork_id`s with `0` canonical `main` double-writes and `0` parent-extent GC deletions (`T1`).

- [ ] [MESH-013] Multi-Island Set-Union Anti-Entropy Reconciliation & Path A / Path B Externally-Fenced Promotion Coordinator
  - layer: L6
  - depends_on: [MESH-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/reconcile/, include/harnessfs/mesh/reconcile/, tests/cpp/mesh/reconcile/, verify/gates/MESH-013.sh
  - oracle: verify/gates/MESH-013.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3000
  - estimate_basis: verified set-union DAG anti-entropy between canonical cluster & concurrent recovery forks, Path A import + Path B external-fencing promotion checks & zero-silent-discard tests (~3000 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement partition-heal reconciliation via associative/commutative/idempotent verified object set-union (`O_merged = U O_i`) and multi-value recovery-head preservation, submitting imported recovery lineages through `PLT-013` generic platform contracts (zero `git` leaf import!) so the Forge layer merges & generates Conflict MRs cleanly; enforce strict Path A (original authority survives -> normal import/MR) vs Path B (original authority lost -> independently enforceable external credential fencing + signed recovery plan + fresh UUID/CA/keys + explicit `recovery-commit`; never self-promoting on timeouts or survivor counts!).
  - verification: `D-10`/`D-15`/`D-17`: canonical `main` + two simultaneous recovery islands reconnect -> 100% of verified lineages retained with zero silent discard; Path B promotion without valid external fencing fails closed (`T1`).

- [ ] [MESH-014] Nine-Stage CAS-Guarded `REHYDRATE` (`K -> 2^K`) & Dimensional `RESIZE` (`K <-> K±1`) Migration Engine
  - layer: L6
  - depends_on: [MESH-008, MESH-011, MESH-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/mesh/resize/, include/harnessfs/mesh/resize/, tests/cpp/mesh/resize/, verify/gates/MESH-014.sh
  - oracle: verify/gates/MESH-014.sh
  - tier: T1
  - budget: loc<4600
  - est_loc: 3200
  - estimate_basis: HFReExpansionV21 CAS-guarded 9-stage REHYDRATE (R0..R8) separating recovery rehydration from dimensional K<->K+1 RESIZE, delta-journal catchup & dual-generation crash matrix (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT]
  - capability: [durable-wal-engine, platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement `HFReExpansionV21` CAS-guarded 9-stage `REHYDRATE` (`R0 RECOVERY_LOCAL` -> `R1 AUTHORITY_RESOLVED` -> `R2 TARGET_ENROLLED` [`2^K - K` blank non-voter staging nodes] -> `R3 KEYS_READY` [fresh dealerless DKG + all `N` acks] -> `R4 BASE_PINNED` [`S_0` pin] -> `R5 REENCODING` [strict `(K,N)` + `N` receipts, `>= ((N-K)/K)*B`] -> `R6 CAUGHT_UP` [durable delta journal through `S_1`] -> `R7 AUTHORITY_ACTIVATED` -> `R8 SOVEREIGN_SEALED`) and dual-generation `RESIZE` (`0||x` & `1||x'` subcubes + matching), enforcing the strict invariant that no stage deletes the last verified source before the replacement satisfies its durability contract.
  - verification: `D-14`: crash injection at every boundary `R0..R8` and during `K -> K+1` proves prior certified generation remains recoverable before `R7`, target remains authoritative after `R7`, and `0` data loss occurs (`T1`).

- [ ] [MESH-015] Complete Distributed Catastrophic Recovery, Dual-Island & `T2+` Scale Qualification Campaign (`D-01..D-18`)
  - layer: L6
  - depends_on: [MESH-013, MESH-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016]
  - owned_paths: tests/w6/mesh/, verify/gates/MESH-015.sh
  - oracle: verify/gates/MESH-015.sh
  - tier: T2
  - budget: loc<4800
  - est_loc: 3400
  - estimate_basis: full D-01..D-18 catastrophic recovery campaign across live PLT-016 binaries (K=2..5 real multi-node + K=6..10 algorithmic/scale qualification, exit-77 T2+ guard) (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-MDS, EXT-FROST, EXT-RAFT, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - deliverables: Execute complete `D-01..D-18` adversarial suite against live `PLT-016` binaries (`hfsd` + `hfs`): real multi-node `K=2 (N=4)`, `K=3 (N=8)`, `K=4 (N=16)`, and `K=5 (N=32)` catastrophic node destruction + exact-`K` reconstruction + simultaneous dual-island forks + partition heal + Conflict MR convergence + 9-stage `REHYDRATE` back to `SOVEREIGN_SEALED`, plus `K=6..10` `sovereign-control` mixed-profile & algorithmic scaling suite (honestly separating simulation from `T2+` physical qualification and exiting `77` outside qualified scale lab, never `0`).
  - verification: All `D-01..D-18` checks & all 13 `model/w6/` formal invariants pass with `0` canonical double-authorizations, `0` silent data discard, and `0` undetected corrupt shards (`T1`/`T2+`).

## Decisions

- DECIDE recovery_authority_class=recovery_fork_only_separate_register because `2^K >= 2K` proves arbitrary `K`-of-`2^K` canonical write consensus violates CAP/quorum intersection (`C2-D16`); confining `RecoveryEpochCertV2` to `refs/recovery/<fork_id>/...` changes the write register so disjoint islands never corrupt `main` and converge cleanly via DAG set-union + 3-way Merkle merge (`C2-D08`).
- DECIDE wide_mds_coding=systematic_gf256_all256_and_gf65536_with_encoding_cert because `catid/leopard` forbids `recovery_count > original_count` (breaking `K=10, N=1024`), RFC 5510's 255-point GF256 misses `N=256`, Merkle proofs alone do not prove valid RS codewords, and no fountain/hierarchical scheme can beat the information-theoretic cut-set lower bound `A_min = 2^K / K`.
- DECIDE durability_tiering_and_sealing=explicit_committed_vs_sovereign_sealed_plus_k2_5_strict_k6_10_control because universal any-`K` recovery requires `|W| = N` durable receipts (`C2-D15`) and `2^K / K` physical amplification (`2.0x..6.4x` practical for `K=2..5`; `10.67x..102.4x` for `K=6..10` necessitating `sovereign-control` with explicit strict-byte budgets and `EIO`/`DATA_UNAVAILABLE` reporting, `C2-D13..D14`).
- DECIDE cft_first_bft_decoupling=mesh012_uses_certified_authority_port_not_mesh010 because Raft `C_CFT = 2K-1` covers default permissioned deployments with `41` new items (`95` total) while optional BFT (`MESH-009/010`, `+2` items = `97` full reference) remains cleanly pluggable without blocking CFT release (`C2-D06`).
