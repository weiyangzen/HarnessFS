# HarnessFS v2.1 Filesystem-Native Monorepo Forge (GitLab Parity) Blueprint

```yaml
blueprint_id: git
role: leaf
same_name_gantt: 06_Monorepo_GitLab_Gantt.md
stable_id_pattern: "^GIT-\\d{3}$"
```

> Leaf blueprint owning the repository-native Monorepo Forge layer: canonical MSB-9-bit compressed binary radix trie `HFDT` v2.1 (`executable == 0` for non-`FILE`), whole-repo & subtree `HFCM` v2.1 commits, `BlobCID` logical content binding over existing immutable `HFMB` extents (zero second blob store), atomic `CertifiedRootTxnV2` + Raft-embedded `ApplyBundle` (`<= 512 KiB`) ref publication, hardened SHA-1 & SHA-256 `GitObjectBindingV2` projection, bounded integrity-verified quarantine pack ingestion & streaming pack generation, Git protocol v0/v1/v2 fetch/partial-clone & atomic receive-pack, separated Smart HTTP & restricted-OpenSSH adapters (`hfsd --git-gateway` / `hfs git serve --stdio`), algorithm-bound signed `HFEV` v2.1 MR/inline-review/trusted-`CODEOWNERS`/deterministic Merkle 3-way merge/anti-starvation Merge Train/scoped CI receipts & at-least-once outbox, and 10M-file zero-clone workspace interoperability.
> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `raid`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` DI ports (`0` sibling leaf links). Pre-harvest items (`GIT-001..014`, `T0`) execute standalone non-shipped contract/loopback test harnesses; live `hfsd`+`hfs`+FUSE+stock-Git E2E executes post-harvest in `PLT-016` and `GIT-015` (`T2`).
> Normative contract: `Docs/refactor/specs/monorepo_gitlab_v21.md` & `Docs/refactor/specs/wire_and_ports_v2.md`.

## Goal

Achieve CitC/EdenFS-class instant zero-clone monorepo workspaces AND GitLab-grade collaborative repository workflows (Git clone/fetch/push, partial clone, protected branches, CODEOWNERS, inline MRs, deterministic Merkle 3-way merge, Merge Trains, signed CI checks/artifacts) natively inside HarnessFS's existing two-binary architecture (`hfsd` + `hfs`) with **zero external PostgreSQL/Redis/Sidekiq service fleet**.

## Checklist

- [ ] [GIT-001] Canonical `HFDT` v2.1 (MSB-9-Bit Compressed Binary Radix Trie), `HFCM` v2.1 Commit DAG & `BlobCID` Identity Engine
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/tree/, include/harnessfs/git/tree/, tests/cpp/git/tree/, verify/gates/GIT-001.sh
  - oracle: verify/gates/GIT-001.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3100
  - estimate_basis: HFDTNodeV2 MSB-first 9-bit prefix-free compressed binary radix trie with exact logical hash preimages + HFCMCommitV2 + sparse-hole canonical BlobCID + adversarial structural tests (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement `BlobCID = BLAKE3("HFS-BLOB-v2\0" || LE64(L) || B)` over logical byte streams (sparse holes contribute canonical `0x00` bytes; punched holes == explicit zero extents; optional aligned BLAKE3 CV subtree hashing or explicit `O(logical_bytes)` rehashing before publication, `V21-GRILL-R3-C27`); implement `HFDT` v2.1 canonical persistent compressed binary radix trie (`specs/monorepo_gitlab_v21.md` §3.1: MSB-first 9-bit `byte+1` + `0x000` terminator bounded at `2304` bits, exact `EMPTY`/`BRANCH`/`ENTRY` logical hash preimages independent of 16–64 KiB physical page packing, rejecting `.git`/`.hfs`/NUL/`/`/`.`/`..`, requiring **`executable == 0` for all non-`FILE` entries (`SYMLINK|DIR|GITLINK`)** [`V21-GRILL-R3-C25`], validating exact first differing `split_bit`, strictly increasing downward `split_bit`, and checked `subtree_entries <= 2^42 - 1`); implement `HFCM` v2.1 whole-repository & `scope_kind=SUBTREE` commits (`<= 64` parents, `<= 64 KiB`) rejecting noncanonical encodings, cycles, and duplicate entries.
  - verification: `G-01`/`G-02`: identical directory built in 100 random insertion orders produces byte-identical `HFDT` root; non-`FILE` entry with `executable=1` rejected; punched sparse holes and explicit zeros share one `BlobCID` with distinct `VersionID`s; bad `split_bit`, rank overflow, `.git` entries, and cycles rejected (`T0`).

- [ ] [GIT-002] Atomic Repository & Subtree `CertifiedRootTxnV2` + Raft-Embedded `ApplyBundle` & 10-Step Publication Coordinator
  - layer: L6
  - depends_on: [GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/publication/, include/harnessfs/git/publication/, tests/cpp/git/publication/, verify/gates/GIT-002.sh
  - oracle: verify/gates/GIT-002.sh
  - tier: T0
  - budget: loc<4750
  - est_loc: 3500
  - estimate_basis: CertifiedRootTxnV2 (312B) + canonical RefUpdateV2 + Raft-embedded ApplyBundle (<=256 updates, <=512 KiB under 1 MiB cap) + 10-step protocol + 5-key idempotency + guarded subtree rebase (~3500 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn]
  - deliverables: Implement the **10-step atomic publication protocol** (`specs/monorepo_gitlab_v21.md` §3.2–3.3) consuming `MetadataStateMachinePort` (`CertifiedRootTxnV2` 312 B) and `StorageTargetPort`: encode canonical **`RefUpdateV2`** records and embed the bounded **`ApplyBundle`** (`update_count <= 256`, mutations `<= 512 KiB`, `<= 4,096` touched keys) **directly inside the Raft `0x0100` log entry** under the `1 MiB` Raft cap (guaranteeing 100% deterministic zero-IO apply on every voter including lagging followers via Raft replication & `InstallSnapshot`; rejecting oversized batches pre-staging without silent splitting, `V21-GRILL-R3-C17/C19`!); enforce `FILEWRITE` recall on `--flush`, guarded subtree auto-rebase **`T_new = replace(T_current, scope_path, S1)`** requiring **`subtree(T_current, scope_path) == base_subtree`**, unchanged ancestor directory semantics, and unchanged protected-path policies (failing closed on conflict, `V21-GRILL-R3-C18`!), and strict 5-element idempotency lookup key `(authority_scope, session_incarnation, principal_id, client_uuid, request_sequence)` storing `(request_digest, committed_result)` as value (`V21-GRILL-R3-C26`).
  - verification: `G-03`/`G-04`/`G-05`: crash post-staging leaves `0` partial commits; lagging follower applies Raft-embedded `ApplyBundle` with `0` network fetches; concurrent in-scope subtree edit fails closed (`CAS_CONFLICT`) while out-of-scope edits are preserved; 5-key divergent replay fails closed (`T0`).

- [ ] [GIT-003] Hardened Dual-Hash SHA-1 / SHA-256 `GitObjectBindingV2` Projection, Empty-Dir Policy & Exact Signed Envelopes
  - layer: L6
  - depends_on: [GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/oid/, include/harnessfs/git/oid/, tests/cpp/git/oid/, verify/gates/GIT-003.sh
  - oracle: verify/gates/GIT-003.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3450
  - estimate_basis: simultaneous BLAKE3+hardened collision-detecting SHA-1+SHA-256 streaming over logical bytes, empty-dir export policy, Git trailing-'/' tree sorting, exact signed envelopes & golden suite (~3450 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - deliverables: Implement `GitObjectBindingV2` (`specs/monorepo_gitlab_v21.md` §4) streaming canonical logical bytes (with sparse-hole zero expansion; using reusable aligned BLAKE3 CV subtrees when present and explicitly disclosing `O(logical_bytes)` Git SHA-1/SHA-256 warming cost, `V21-GRILL-R3-C27`) once through BLAKE3 + **collision-detecting hardened SHA-1** + SHA-256 into one immutable extent store (rejecting any SHA-1 collision where an existing `git_oid` maps to a different `exact_payload_digest`!); implement canonical Git tree serialization (`100644`/`100755`/`120000`/`040000`/`160000` + trailing-`/` directory sort), explicit per-repo empty-directory export policy (`PRESERVE_SIDECAR | DROP_ON_GIT_EXPORT | REJECT_EMPTY_DIR`, default `PRESERVE_SIDECAR` reporting round-trip Git loss), lazy/background OID warming, and exact raw signed Git commit/tag envelope preservation.
  - verification: `G-07`/`G-08`: byte-for-byte OID agreement with stock `git hash-object`; SHAttered-class SHA-1 collision rejected deterministically; empty-dir policies and translated signed commit envelopes match golden vectors (`T0`).

- [ ] [GIT-004] Bounded Quarantine Packfile Ingestion, Full Integrity/Closure Verification, Versioned Bomb Limits & External Gitlinks
  - layer: L6
  - depends_on: [GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/ingest/, include/harnessfs/git/ingest/, tests/cpp/git/ingest/, verify/gates/GIT-004.sh
  - oracle: verify/gates/GIT-004.sh
  - tier: T0
  - budget: loc<4850
  - est_loc: 3600
  - estimate_basis: bounded quarantine unpacker with pack checksum + per-object OID + full transitive closure verification, concrete versioned limit table, authorized thin-pack/CAS lookup & external gitlinks (~3600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement quarantined packfile ingestion enforcing ALL THREE integrity invariants BEFORE any CAS interning (`V22-GRILL-R2-60`): (1) trailing pack checksum verification, (2) **reconstruction of canonical Git object IDs from `(type, size, inflated_bytes)`** verifying every delta base, tree/commit reference, advertised ref target, and hardened SHA-1 consistency (never assuming nonexistent per-entry claimed OIDs in pack headers!), and (3) complete transitive object-closure & type-compatibility verification; enforce the frozen **`git_limits_v21` resource table** (`specs/monorepo_gitlab_v21.md` §4: `max_pack_compressed=2 GiB`, `max_pack_inflated=8 GiB`, `max_pack_reconstructed=8 GiB`, `max_delta_depth=50`, `max_delta_work_units=10^7`, `max_objects_per_push=250,000`, `max_concurrent_ingest=16`, `global_quarantine_disk_cap=16 GiB`); require **repository + principal authorization** before resolving external thin-pack delta bases or interning into shared CAS; treat gitlinks (`160000`) strictly as typed external terminal references; discard quarantine atomically on any failure.
  - verification: `G-09`: bad pack checksum, tampered object OID, dangling/type-incompatible ref, and zlib/delta/multi-object bombs hit exact `git_limits_v21` ceilings cleanly with `0` published objects; unauthorized thin-pack base fails closed; external gitlink accepted without dereference (`T0`).

- [ ] [GIT-005] Security-Partitioned Reachability Bitmaps & Bounded Streaming Packfile Generator
  - layer: L6
  - depends_on: [GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/pack/, include/harnessfs/git/pack/, tests/cpp/git/pack/, verify/gates/GIT-005.sh
  - oracle: verify/gates/GIT-005.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3350
  - estimate_basis: commit-generation reachability bitmaps & pack caches partitioned by security context, streaming zlib pack synthesis with nondelta binary fast-path & stock git index-pack/fsck check (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Build immutable commit-generation reachability bitmaps and bounded discardable pack caches **partitioned strictly by repository & security context** (preventing unauthorized cross-principal reuse); synthesize Git packfiles on-the-fly directly from native `BlobCID`/`HFDT`/`HFCM` + exact Git envelopes (zero duplicate permanent pack store), streaming canonical zlib objects with depth-bounded deltas, nondelta bypass for large incompressible binaries, and strict `MetricsAndBudgetPort` CPU/RAM pacing.
  - verification: Generated packfiles pass stock `git index-pack --strict` and `git fsck --full` across 10k-commit synthetic histories within bounded RSS; security-context cache isolation verified (`T0`).

- [ ] [GIT-006] Git Protocol v0/v1/v2 Fetch Negotiation, Authorized Promisor Hydration & Bounded Negotiation CPU Caps
  - layer: L6
  - depends_on: [GIT-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/fetch/, include/harnessfs/git/fetch/, tests/cpp/git/fetch/, verify/gates/GIT-006.sh
  - oracle: verify/gates/GIT-006.sh
  - tier: T0
  - budget: loc<4750
  - est_loc: 3400
  - estimate_basis: pkt-line v0/v1/v2 ls-refs/fetch, bounded want/have/deepen CPU caps, authorized reachable+promisor hydration closure, open_pins GC lease & standalone contract harness (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports]
  - deliverables: Implement Git `upload-pack` negotiation supporting protocol v0/v1 and v2 (`ls-refs`, `fetch`), partial-clone filters (`blob:none`, `blob:limit=<n>`, `tree:<depth>`), and shallow/deepen while holding `open_pins` GC leases; authorize any OID within the caller's **authorized reachable OR valid promisor closure** (enabling real `blob:none`/`tree:0` demand hydration while refusing hidden/unauthorized OIDs!); enforce hard caps on `want`/`have` counts, pkt-lines, negotiation rounds, visited commits, deepen depth, and per-principal CPU/wall-clock deadlines (`specs/monorepo_gitlab_v21.md` §4).
  - verification: `G-10`/`G-11` standalone contract harness (pre-harvest `T0`; live `hfsd` E2E in `GIT-015`): partial clone (`blob:none`, `tree:0`) hydrates authorized promisor blobs cleanly while refusing hidden OIDs; hostile `have`/deepen flood terminates within bounded CPU; concurrent GC prune delivers 100% intact bytes (`T0`).

- [ ] [GIT-007] Git `receive-pack` Atomic Multi-Ref Push, Negotiation-Snapshot Ref CAS & Strict Refname Validation
  - layer: L6
  - depends_on: [GIT-002, GIT-004, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/receive/, include/harnessfs/git/receive/, tests/cpp/git/receive/, verify/gates/GIT-007.sh
  - oracle: verify/gates/GIT-007.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3300
  - estimate_basis: receive-pack capability negotiation, frozen (ref_generation, policy_root) snapshot CAS defeating ABA pushes, strict git-check-ref-format + prefix conflict checks & standalone harness (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn]
  - deliverables: Implement `git-receive-pack` (`atomic`, `report-status`, `report-status-v2`, `side-band-64k`, `push-options`) wiring quarantined pack validation (`GIT-004`) through unified protected-branch/`CODEOWNERS`/signature policy enforcement (`GIT-010`) into atomic `CertifiedRootTxnV2` (`GIT-002`); enforce linearizable `(old_oid, new_oid)` CAS on ordinary stock-Git Smart HTTP pushes while **disallowing force-push on protected refs by default**, AND support authenticated generation-bearing push options (`-o hfs-expected-gen=<u64>`) or signed advertisement nonces for strict ABA-proof updates (`V21-GRILL-R3-C21`); enforce strict `git-check-ref-format`, reserved `refs/hfs-internal/` namespace ownership, and post-transaction ref file/directory prefix conflict checks (`refs/heads/a` vs `refs/heads/a/b`).
  - verification: `G-05`/`G-06` standalone contract harness (`T0`; live `hfsd` E2E in `GIT-015`): atomic multi-ref push with one unauthorized ref mutates `0` refs; protected force-push disallowed by default; ABA update with `-o hfs-expected-gen` rejected on mismatch; malformed or prefix-conflicting refnames rejected (`T0`).

- [ ] [GIT-008] Separated Smart HTTP (`hfsd --git-gateway`) & Restricted-OpenSSH (`hfs git serve --stdio`) Ingress Transport Adapters
  - layer: L6
  - depends_on: [GIT-006, GIT-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/gateway/, include/harnessfs/git/gateway/, tests/cpp/git/gateway/, verify/gates/GIT-008.sh
  - oracle: verify/gates/GIT-008.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3050
  - estimate_basis: separated external HTTPS/TLS1.3 HTTP-ALPN gateway + restricted OpenSSH config (DisableForwarding/PermitTTY no) + non-shell SSH_ORIGINAL_COMMAND parser + stdio JSON exemption & loopback harness (~3050 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-TLS13]
  - capability: [platform-di-ports]
  - deliverables: Implement opt-in stateless Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`) for `hfsd --git-gateway` (disabled by default, zero third daemon!) and `hfs git serve --stdio` for SSH `ForceCommand`, **strictly separating external developer ingress auth** (standard HTTPS ALPN + bearer/mTLS client auth; **restricted OpenSSH `sshd_config` template enforcing `DisableForwarding yes`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `PermitTTY no`, `PermitUserRC no`, authenticated key-to-principal binding** PLUS strict non-shell `SSH_ORIGINAL_COMMAND` parser, `V21-GRILL-R3-C22`!) from internal cluster mTLS RPC (`RpcTransportPort`); map verified identities to short-lived repository-scoped `CapabilityAuthPort` tokens; explicitly exempt `git serve --stdio` binary pkt-line stdout from `hfs.cli.v2.1` JSON framing.
  - verification: Standalone TLS/loopback Smart HTTP, restricted-OpenSSH config validator, & stdio harness (`T0`; live `hfsd`+`hfs` stock-Git E2E in `PLT-016` & `GIT-015`) verifies stock `git` pkt-line framing, SHA-1 & read-only SHA-256 endpoints, negative TCP/agent port-forwarding & shell-injection rejection, and zero JSON corruption on `stdio`.

- [ ] [GIT-009] Algorithm-Bound Signed Event-Sourced Merge Request (`HFEV` v2.1) & Rebase-Safe Inline `ReviewAnchorV2` Engine
  - layer: L6
  - depends_on: [GIT-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/review/, include/harnessfs/git/review/, tests/cpp/git/review/, verify/gates/GIT-009.sh
  - oracle: verify/gates/GIT-009.sh
  - tier: T0
  - budget: loc<4350
  - est_loc: 3100
  - estimate_basis: exact HFEV v2.1 algorithm-bound signed envelope (incl. sig_alg/event_kind/schema_version + SSHSIG hfs-event-v2.1 + per-kind payload codecs), ReviewAnchorV2 & deterministic RocksDB 0x43..0x45 replay (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports, certified-root-txn]
  - deliverables: Implement exact signed immutable `HFEV` v2.1 event log (`specs/monorepo_gitlab_v21.md` §3.4: binding `event_kind`, `schema_version`, AND `sig_alg` into the signed preimage with fixed SSH-Ed25519 `SSHSIG` namespace `"hfs-event-v2.1"` and frozen per-`event_kind` canonical LE payload codecs matching `payload_digest`, rejecting duplicate or out-of-order `stream_sequence`, `V21-GRILL-R3-C16`) materialized into RocksDB `cf_version_refs` (`0x43..0x45`); implement `ReviewAnchorV2` binding base/start/head commits, old/new paths, line ranges, blob IDs, and `context_digest`, marking ambiguous post-rebase anchors outdated without silent relocation.
  - verification: Replaying `HFEV` v2.1 chain deterministically reconstructs identical MR/thread projections; tampered field, `sig_alg` swap, wrong `authority_scope`, or out-of-order `stream_sequence` rejected; ambiguous post-rebase inline thread marked outdated (`T0`).

- [ ] [GIT-010] Deterministic Bytewise Trusted-Target `CODEOWNERS`, Protected-Branch Policies & Signed Approval Verifier
  - layer: L6
  - depends_on: [GIT-003, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/policy/, include/harnessfs/git/policy/, tests/cpp/git/policy/, verify/gates/GIT-010.sh
  - oracle: verify/gates/GIT-010.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3350
  - estimate_basis: bytewise last-matching CODEOWNERS grammar against trusted target branch + frozen group snapshot, revision-bound signed approvals & adversarial bypass suite (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports]
  - deliverables: Implement a pinned, **bytewise-deterministic last-matching `CODEOWNERS` grammar** evaluated strictly against the **trusted target branch** and a frozen group-membership snapshot (`specs/monorepo_gitlab_v21.md` §5, never untrusted proposed MR policy!); bind every approval signature over `(repo, MR, revision, base, head, candidate, policyHash, scope)` invalidating automatically on new revisions; verify BOTH old and new paths on renames; enforce old trusted policy on self-modifying `CODEOWNERS` MRs; distinguish Git signature validity from signer trust/revocation lists (`cf_cluster_security`).
  - verification: `G-12`/`G-13`: pushing rev 5 invalidates rev 4 approval; MR editing `CODEOWNERS` to self-approve rejected by old trusted policy; renamed protected path requires old & new owner approval; revoked signer rejected; locale/case-independent bytewise `CODEOWNERS` golden vectors pass (`T0`).

- [ ] [GIT-011] Deterministic Merkle 3-Way Tree Merge Engine & Durable `MergeConflictV2` Representation
  - layer: L6
  - depends_on: [GIT-002, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/merge/, include/harnessfs/git/merge/, tests/cpp/git/merge/, verify/gates/GIT-011.sh
  - oracle: verify/gates/GIT-011.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3400
  - estimate_basis: O(1) subtree-skipping HFDT 3-way merge, pinned deterministic diff3 vectors, bounded criss-cross virtual merge base & durable MergeConflictV2 + conflict-MR builder (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement deterministic Merkle 3-way merge `Merge(B, L, R)` skipping identical `HFDT` subtrees in `O(1)`, running a pinned deterministic `diff3` merger with golden cross-architecture test vectors for eligible text blobs (zero untrusted repo merge drivers in `hfsd`!), handling criss-cross multiple LCAs via depth-bounded deterministic virtual merge base or fail-closed Conflict MR, and emitting durable `MergeConflictV2` objects for binary, delete/modify, mode, rename, and dir/file conflicts.
  - verification: `G-15`: identical inputs yield byte-identical merge trees/conflicts across x86_64/arm64; criss-cross LCA, binary conflict, and delete/modify cases produce durable Conflict MRs with zero silent last-writer-wins (`T0`).

- [ ] [GIT-012] Fully Scoped Signed CI Check Receipts, Single-Use Runner Leases, Artifact Manifests & At-Least-Once Outbox
  - layer: L6
  - depends_on: [GIT-009, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/checks/, include/harnessfs/git/checks/, tests/cpp/git/checks/, verify/gates/GIT-012.sh
  - oracle: verify/gates/GIT-012.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3050
  - estimate_basis: fully scoped CHECK_COMPLETED verifier consuming active runner lease, CAS artifact manifests, explicit at-least-once webhook outbox with allowlist & dead-letter tests (~3050 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports, certified-root-txn]
  - deliverables: Implement signed CI check ingestion (`CHECK_COMPLETED` authenticating `cluster_uuid`, `repository_id`, `authority_scope`, `authority_epoch`, `job_id`, `attempt`, `candidate_commit`, `candidate_tree`, `pipeline_definition_digest`, `policy_root`, `train_generation`, `lease_id`, `expiry`, `runner_identity`, `exit_status`, `artifact_manifest`) atomically consuming the active external-runner lease (zero privileged CI executor inside `hfsd`!); pin CAS artifact manifests under `HFGP` v2.1; implement an explicit **at-least-once** transactional webhook outbox (`cf_version_refs` `0x48`) with stable `event_id` receiver dedup, trusted-policy destination allowlists, versioned configs, bounded retries, and dead-letter state (`specs/monorepo_gitlab_v21.md` §5).
  - verification: Standalone contract harness (`T0`): duplicate CI completions idempotent; wrong `train_generation`/expired `lease_id`/replayed receipt rejected; crashed webhook consumer resumes cleanly from persisted outbox sequence; non-allowlisted webhook URL rejected (`T0`).

- [ ] [GIT-013] Durable Serialized & Speculative Protected-Branch Merge Train Coordinator with Anti-Starvation Eviction
  - layer: L6
  - depends_on: [GIT-010, GIT-011, GIT-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/train/, include/harnessfs/git/train/, tests/cpp/git/train/, verify/gates/GIT-013.sh
  - oracle: verify/gates/GIT-013.sh
  - tier: T0
  - budget: loc<4350
  - est_loc: 3000
  - estimate_basis: ordered per-branch merge train (W=1 default, W=4..16 opt-in), cascade invalidation, attempt deadlines/retries/hung-head eviction & bounded rebuild budgets (~3000 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn]
  - deliverables: Implement one durable ordered Merge Train per protected branch (`cf_version_refs` `0x46`) generating exact speculative merged commits `C_i = Merge(C_{i-1}, R_i)` (`W=1` default, tunable `W=4..16`), binding CI runs to exact `(C_i, train_generation)`, promoting only the head candidate via atomic `CertifiedRootTxnV2` CAS once all policy/approval/CI checks pass, immediately invalidating & rebuilding descendants on predecessor failure/eviction, and enforcing **anti-starvation deadlines, bounded retries/backoff, hung-head eviction on stale/expired runner lease, and bounded speculative rebuild budgets** (`specs/monorepo_gitlab_v21.md` §5).
  - verification: `G-14` standalone contract harness (`T0`; live `hfsd` E2E in `GIT-015`): predecessor CI failure invalidates descendant CI passes; hung head runner is evicted at deadline allowing queue progress; concurrent train submissions preserve linearizable `main` (`T0`).

- [ ] [GIT-014] Repository Workspace Orchestration, Symlink-Contained Views & Storage-Transition Logical Identity Invariance
  - layer: L6
  - depends_on: [GIT-008, GIT-013, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/views/, include/harnessfs/git/views/, tests/cpp/git/views/, verify/gates/GIT-014.sh
  - oracle: verify/gates/GIT-014.sh
  - tier: T0
  - budget: loc<4550
  - est_loc: 3150
  - estimate_basis: RepositoryWorkspaceV2 service, openat2/O_NOFOLLOW symlink containment & .git rejection, path_b64/u64-string hfs.cli.v2.1 DTOs & restripe-invariant logical identity checks (~3150 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FUSE]
  - capability: [platform-di-ports, certified-root-txn]
  - deliverables: Implement `RepositoryWorkspaceV2` orchestration backing `hfs workspace create/fork`, `hfs repo status/commit/diff`, `hfs mr create/review/approve/merge` (emitting `hfs.cli.v2.1` JSON with `path_b64` + decimal-string `u64`s), and `.hfs/repository/*` read-only metadata views with **ZERO sibling leaf include/link edges**; enforce `openat2`/`O_NOFOLLOW` dir-FD containment, treating symlinks strictly as byte data and rejecting `.git` or escaping paths during export/materialization/CI artifact collection; verify logical `BlobCID`/`VersionID`/`TreeID`/`CommitID` invariance across underlying physical Product-RAID layout transitions (`HFPT`).
  - verification: Standalone contract harness (`T0`; live `hfsd`+`hfs`+FUSE E2E in `PLT-016` & `GIT-015`): symlink traversal escape and `.git` injection rejected fail-closed; logical repository hashes remain byte-identical across underlying storage locator re-encodings (`T0`).

- [ ] [GIT-015] Complete Live Monorepo Interoperability, 10M-File Lazy Workspace & Honest A/B Git Benchmark Campaign (`G-01..G-16`)
  - layer: L6
  - depends_on: [GIT-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016]
  - owned_paths: tests/w6/git/, verify/gates/GIT-015.sh
  - oracle: verify/gates/GIT-015.sh
  - tier: T2
  - budget: loc<4700
  - est_loc: 3250
  - estimate_basis: live PLT-016 hfsd+hfs+FUSE+stock-Git G-01..G-16 adversarial campaign, 32-agent + 10M-file overlay matrix & honest cold/warm/native-vs-Git A/B benchmarks gated by signed qualification_profiles.json (~3250 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FUSE, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - deliverables: Execute complete `G-01..G-16` adversarial verification against **live `PLT-016` binaries (`hfsd` + `hfs` + FUSE + stock `git` CLI over HTTPS & SSH)**: 10M-file workspace creation (`p99 <= 20 ms`, `<= 512 B` Raft, `0` copied payload bytes, `0` cold-lookup Raft mutations), FUSE <-> stock-Git immediate dual visibility, 32 concurrent coding-agent workspaces + Merge Train + partial clones (`blob:none`, `tree:0`) + **native FUSE/CLI 10 GiB binary 4 KiB COW edit + outbound Git streaming (separately testing deterministic `PACK_LIMIT_EXCEEDED` rejection on `> 8 GiB` inbound `receive-pack` pushes, `V22-GRILL-R2-61`)** + stock `git fsck`; validate against signed `compatibility/w6/qualification_profiles.json` and publish honest A/B benchmarks separating cold/warm, native vs Git serialization, descriptor creation vs enumeration, logical vs physical bytes, and RAM vs disk (exits `77` outside frozen `T2` lab, never `0`).
  - verification: All `G-01..G-16` checks pass on live `PLT-016` binaries; `0` `st_ino` collisions or cold-lookup Raft writes across 10M files x 1,000 overlays; stock Git clone/push/fsck 100% clean (`T2`).

## Decisions

- DECIDE repository_native_dag_over_bare_git=hfcm_hfdt_blobcid_over_hfmb because maintaining a second authoritative bare Git object store duplicates payload storage and breaks extent-level COW sharing; projecting hardened SHA-1/SHA-256 OIDs (`GitObjectBindingV2`) over one immutable `BlobCID -> HFMB` extent store yields full Git interoperability with zero duplicate blobs (`specs/monorepo_gitlab_v21.md`).
- DECIDE directory_merkle_structure=msb_9bit_compressed_binary_radix_trie because flat sorted entry vectors force `O(N)` rewrites on single edits in 10M-entry directories; prefix-free MSB-first 9-bit `HFDT` v2.1 is insertion-order invariant, bounded at 2304 bits, and gives `O(depth)` deterministic occurrence rank (`<= 2^42 - 1`) for zero-write-on-read `01:20:42` overlay inodes.
- DECIDE deterministic_follower_apply=raft_embedded_apply_bundle_512kib_under_certified_root_txn because out-of-band quorum staging leaves lagging followers without the bundle on commit and external follower fetches break determinism; embedding bounded `ApplyBundle` (`<= 256` `RefUpdateV2`, `<= 512 KiB`) directly inside the Raft `0x0100` entry under the `1 MiB` cap guarantees every applying voter has exact bytes via Raft replication & `InstallSnapshot` (`V21-GRILL-R3-C17`).
- DECIDE collaboration_plane_persistence=signed_hfev_v21_plus_rocksdb_9cf_prefixes because adding PostgreSQL, Redis, or Sidekiq violates HarnessFS's small-architecture two-binary contract (`hfsd` + `hfs`); signed append-only `HFEV` v2.1 chains materialized into existing RocksDB 9 CFs (`0x40..0x48`) keep MR/CODEOWNERS/Merge Train/scoped CI/at-least-once outbox transactional within one consensus authority.
