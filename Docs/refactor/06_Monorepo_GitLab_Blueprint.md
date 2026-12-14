# HarnessFS v2.1 Filesystem-Native Monorepo Forge (GitLab Parity) Blueprint

```yaml
blueprint_id: git
role: leaf
same_name_gantt: 06_Monorepo_GitLab_Gantt.md
stable_id_pattern: "^GIT-\\d{3}$"
```

> Leaf blueprint owning the repository-native Monorepo Forge layer: canonical 9-bit compressed binary radix trie `HFDT` v2, whole-repo & subtree `HFCM` v2 commits, `BlobCID` logical content binding over existing immutable `HFMB` extents (zero second blob store), atomic `CertifiedRootTxnV2` ref publication, bidirectional SHA-1 & SHA-256 `GitObjectBindingV2` projection, bounded quarantine pack ingestion & streaming pack generation, Git protocol v0/v1/v2 fetch/partial-clone & atomic receive-pack, Smart HTTP & SSH adapters (`hfsd --git-gateway` / `hfs git serve --stdio`), signed `HFEventV2` MR/inline-review/trusted-`CODEOWNERS`/deterministic Merkle 3-way merge/speculative Merge Train/CI receipts & outbox, and 10M-file zero-clone workspace interoperability.
> Strictly disjoint from all sibling leaves (`ha`, `perf`, `sec`, `ver`, `mesh`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` DI ports (`0` sibling leaf links).
> Normative contract: `Docs/refactor/specs/monorepo_gitlab_v21.md` & `Docs/refactor/specs/wire_and_ports_v2.md`.

## Goal

Achieve CitC/EdenFS-class instant zero-clone monorepo workspaces AND GitLab-grade collaborative repository workflows (Git clone/fetch/push, partial clone, protected branches, CODEOWNERS, inline MRs, deterministic Merkle 3-way merge, Merge Trains, signed CI checks/artifacts) natively inside HarnessFS's existing two-binary architecture (`hfsd` + `hfs`) with **zero external PostgreSQL/Redis/Sidekiq service fleet**.

## Checklist

- [ ] [GIT-001] Canonical `HFDT` v2 (9-Bit Compressed Binary Radix Trie), `HFCM` v2 Commit DAG & `BlobCID` Identity Engine
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/tree/, include/harnessfs/git/tree/, tests/cpp/git/tree/, verify/gates/GIT-001.sh
  - oracle: verify/gates/GIT-001.sh
  - tier: T0
  - budget: loc<4500
  - est_loc: 3050
  - estimate_basis: HFDTNodeV2 9-bit prefix-free compressed binary radix trie packed into 16-64 KiB immutable pages + HFCMCommitV2 + BlobCID separation + insertion-order & malformed-DAG tests (~3050 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement `BlobCID = BLAKE3("HFS-BLOB-v2\0" || LE64(L) || B)` separating logical file content from `HFVR` `VersionID`; implement `HFDT` v2 canonical persistent compressed binary radix trie (raw byte names, 9-bit `byte+1` + `0` terminator bounded at `2304` bits, exact two nonempty children, `subtree_entries` counts for deterministic rank, `FILE|SYMLINK|DIR|GITLINK` entries, immutable 16-64 KiB physical pages with invariant logical hashes); implement `HFCM` v2 whole-repository & `scope_kind=SUBTREE` commits (`<= 64` parents, `<= 64 KiB` bounded payload) rejecting noncanonical encodings, cycles, and duplicate entries.
  - verification: `G-01`/`G-02`: identical directory built in 100 random insertion orders produces byte-identical `HFDT` root; identical bytes across distinct inodes/extents share one `BlobCID` with distinct `VersionID`s; cyclic/noncanonical/oversized `HFDT`/`HFCM` rejected (`T0`).

- [ ] [GIT-002] Atomic Repository & Subtree `CertifiedRootTxnV2` Publication Coordinator
  - layer: L6
  - depends_on: [GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/publication/, include/harnessfs/git/publication/, tests/cpp/git/publication/, verify/gates/GIT-002.sh
  - oracle: verify/gates/GIT-002.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3350
  - estimate_basis: 10-step linearizable repository/subtree publication coordinator consuming PLT-013 certified-root-txn & authority-scopes + safe subtree rebase & crash/idempotency tests (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement the 10-step atomic publication coordinator (`specs/monorepo_gitlab_v21.md` §3.3) consuming `MetadataStateMachinePort` (`CertifiedRootTxnV2`) and `StorageTargetPort` staging closures strictly under the 1 MiB Raft cap; support `FILEWRITE` recall on `--flush` commits, whole-repo `replace(T0, scope_path, S1)` subtree auto-rebase (ONLY when `base_subtree`, ancestor semantics, and protected-path policies remain unchanged), and idempotent `(client_uuid, request_sequence)` retry across crashes.
  - verification: `G-03`/`G-04`/`G-05`: crash post-staging leaves `0` partial commits; crash post-commit returns original result on idempotent retry; concurrent pushes against identical expected parent produce at most one winner (`T0`).

- [ ] [GIT-003] Bidirectional SHA-1 / SHA-256 `GitObjectBindingV2` Projection & Exact Signed-Object Envelopes
  - layer: L6
  - depends_on: [GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/oid/, include/harnessfs/git/oid/, tests/cpp/git/oid/, verify/gates/GIT-003.sh
  - oracle: verify/gates/GIT-003.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3400
  - estimate_basis: simultaneous BLAKE3+SHA-1+SHA-256 blob streaming, Git canonical tree trailing-'/' sorting, exact signed commit/tag envelope preservation & stock git hash-object golden suite (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - deliverables: Implement `GitObjectBindingV2` (`specs/monorepo_gitlab_v21.md` §4.1) streaming logical blob bytes once through BLAKE3 + SHA-1 + SHA-256 into one immutable extent store (zero second blob store); implement canonical Git tree serialization (`100644`/`100755`/`120000`/`040000`/`160000` + Git's trailing-`/` directory sort rule), lazy/background OID warming, and exact raw signed Git commit/tag envelope preservation (NEVER misrepresenting an original SHA-1 signature as authenticating translated SHA-256 bytes!).
  - verification: `G-07`/`G-08`: byte-for-byte OID agreement with stock `git hash-object` across files, executables, symlinks, gitlinks, and nested directories; translated signed commit preserves original signature separately and refuses forged verification (`T0`).

- [ ] [GIT-004] Bounded Quarantine Packfile Ingestion, Delta Reconstruction & Object-Closure Verifier
  - layer: L6
  - depends_on: [GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/ingest/, include/harnessfs/git/ingest/, tests/cpp/git/ingest/, verify/gates/GIT-004.sh
  - oracle: verify/gates/GIT-004.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3500
  - estimate_basis: bounded quarantine unpacker, OFS_DELTA/REF_DELTA depth-bounded reconstruction with disk spool, OID/closure validation, CAS blob interning & fuzz/malformed-pack suite (~3500 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement quarantined packfile ingestion validating pack checksums, bounding delta chain depth & memory (`MetricsAndBudgetPort` + bounded disk spool for large deltas), verifying every Git OID and full transitive object closure before interning logical blobs into native CAS (`BlobCID`) and building `HFDT`/`HFCM` objects; discard quarantined staging atomically on any validation or policy failure.
  - verification: `G-09`: malformed/truncated packs, zip bombs, cyclic/excessive-depth delta chains, and dangling object references fail cleanly within strict RAM bounds with `0` published objects (`T0`).

- [ ] [GIT-005] Commit-Generation Reachability Bitmaps & Bounded Streaming Packfile Generator
  - layer: L6
  - depends_on: [GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/pack/, include/harnessfs/git/pack/, tests/cpp/git/pack/, verify/gates/GIT-005.sh
  - oracle: verify/gates/GIT-005.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3300
  - estimate_basis: immutable reachability bitmaps keyed by commit generation, streaming zlib pack synthesis with nondelta fast-path for incompressible binaries & stock git index-pack/fsck verification (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Build immutable commit-generation reachability bitmaps and bounded discardable pack caches; synthesize Git packfiles on-the-fly directly from native `BlobCID`/`HFDT`/`HFCM` + exact Git envelopes (zero permanent duplicate pack storage), streaming canonical zlib objects with depth-bounded deltas, nondelta bypass for large incompressible binaries, and strict `MetricsAndBudgetPort` CPU/RAM pacing.
  - verification: Generated packfiles pass stock `git index-pack --strict` and `git fsck --full` across 10k-commit synthetic histories within bounded RSS (`T0`).

- [ ] [GIT-006] Git Protocol v0/v1/v2 Fetch Negotiation (`ls-refs`, `fetch`, Partial Clone `blob:none`/`tree:<depth>`, Shallow & Promisor Hydration)
  - layer: L6
  - depends_on: [GIT-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/fetch/, include/harnessfs/git/fetch/, tests/cpp/git/fetch/, verify/gates/GIT-006.sh
  - oracle: verify/gates/GIT-006.sh
  - tier: T1
  - budget: loc<4700
  - est_loc: 3300
  - estimate_basis: pkt-line protocol v0/v1/v2 ls-refs/fetch, want/have negotiation, blob:none/blob:limit/tree:<depth> filters, shallow/deepen, promisor hydration & reachability authorization (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement Git `upload-pack` negotiation supporting protocol v0/v1 and protocol v2 (`ls-refs`, `fetch`), `want`/`have` common-ancestor negotiation, partial-clone filters (`blob:none`, `blob:limit=<n>`, `tree:<depth>`), shallow/deepen, and promisor-object hydration while holding `open_pins` GC leases during streaming; enforce **strict reachability authorization** (refusing unadvertised OID requests even when caller knows the hash!).
  - verification: `G-10`/`G-11`: stock `git clone --filter=blob:none`, `--filter=tree:0`, and `--depth=1` transfer zero disallowed payloads; unadvertised OID request refused; concurrent GC prune during slow fetch delivers 100% intact bytes (`T1`).

- [ ] [GIT-007] Git `receive-pack` Atomic Multi-Ref Push & Unified State-Machine Policy Dispatch
  - layer: L6
  - depends_on: [GIT-002, GIT-004, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/receive/, include/harnessfs/git/receive/, tests/cpp/git/receive/, verify/gates/GIT-007.sh
  - oracle: verify/gates/GIT-007.sh
  - tier: T1
  - budget: loc<4600
  - est_loc: 3200
  - estimate_basis: receive-pack capability negotiation (atomic, report-status-v2, delete-refs), quarantine-to-CertifiedRootTxnV2 pipeline & racing multi-ref policy tests (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement `git-receive-pack` with `atomic`, `report-status`, `report-status-v2`, and `side-band-64k`; wire quarantined pack validation (`GIT-004`) through unified protected-branch/`CODEOWNERS`/signature policy enforcement (`GIT-010`) into atomic `CertifiedRootTxnV2` (`GIT-002`) so Git push can NEVER bypass native MR/protected-ref rules.
  - verification: `G-05`/`G-06`: atomic multi-ref push with one unauthorized ref mutates `0` refs; racing pushes to `main` preserve linearizable CAS with clear per-ref `report-status` (`T1`).

- [ ] [GIT-008] Stateless Smart HTTP (`hfsd --git-gateway`) & SSH Forced-Command (`hfs git serve --stdio`) Transport Adapters
  - layer: L6
  - depends_on: [GIT-006, GIT-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/gateway/, include/harnessfs/git/gateway/, tests/cpp/git/gateway/, verify/gates/GIT-008.sh
  - oracle: verify/gates/GIT-008.sh
  - tier: T1
  - budget: loc<4300
  - est_loc: 2950
  - estimate_basis: opt-in hfsd --git-gateway Smart HTTP/TLS adapter + hfs git serve --stdio SSH adapter over RpcTransportPort/CapabilityAuthPort + stock git client E2E tests (~2950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-TLS13]
  - capability: [platform-di-ports, authority-scopes]
  - deliverables: Implement opt-in stateless Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack` over TLS 1.3 via `RpcTransportPort`) hosted inside `hfsd --git-gateway` (disabled by default; zero third daemon!) and `hfs git serve --stdio` for SSH `ForceCommand` integration, exposing algorithm-specific endpoints for SHA-1 and read-only SHA-256 projections with bounded request/concurrency backpressure.
  - verification: Stock `git` CLI over both HTTPS and SSH executes clone, partial fetch, push, tag, and atomic multi-ref updates cleanly against live `hfsd` (`T1`).

- [ ] [GIT-009] Signed Event-Sourced Merge Request (`HFEventV2`) & Rebase-Safe Inline `ReviewAnchorV2` Engine
  - layer: L6
  - depends_on: [GIT-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/review/, include/harnessfs/git/review/, tests/cpp/git/review/, verify/gates/GIT-009.sh
  - oracle: verify/gates/GIT-009.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 2950
  - estimate_basis: HFEventV2 signed append-only event log (MR_CREATED..REVIEW_RESOLVED), ReviewAnchorV2 content-digest re-anchoring & deterministic RocksDB projection replay (~2950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports, certified-root-txn]
  - deliverables: Implement signed immutable `HFEventV2` event log (`MR_CREATED`, `MR_UPDATED`, `REVIEW_COMMENT`, `REVIEW_RESOLVED`, `APPROVAL_GRANTED`, `APPROVAL_REVOKED`) materialized into RocksDB `cf_version_refs` (`0x43..0x45`); implement `ReviewAnchorV2` binding base/start/head commits, old/new paths, line ranges, blob IDs, and `context_digest`, preserving original anchors forever and marking ambiguous post-rebase matches outdated (never silently relocating approvals/comments!).
  - verification: Replaying immutable `HFEventV2` chain deterministically reconstructs identical MR/thread projections; post-rebase ambiguous inline thread marked outdated with original anchor intact (`T0`).

- [ ] [GIT-010] Trusted-Target `CODEOWNERS`, Protected-Branch Approval Policies & Signed Commit/Approval Verifier
  - layer: L6
  - depends_on: [GIT-003, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/policy/, include/harnessfs/git/policy/, tests/cpp/git/policy/, verify/gates/GIT-010.sh
  - oracle: verify/gates/GIT-010.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3300
  - estimate_basis: trusted-target CODEOWNERS evaluator, revision-bound signed approvals, Ed25519/SSH signer trust & revocation verifier + adversarial bypass matrix (~3300 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports, authority-scopes]
  - deliverables: Implement deterministic `CODEOWNERS` & protected-branch policy evaluation strictly against the **trusted target branch** (never untrusted proposed MR policy!); bind every approval signature over `(repo, MR, revision, base, head, candidate, policyHash, scope)` invalidating automatically on new revisions; verify BOTH old and new paths on renames; enforce old trusted policy on self-modifying `CODEOWNERS` MRs; distinguish Git signature validity from signer trust/revocation lists (`cf_cluster_security`).
  - verification: `G-12`/`G-13`: pushing rev 5 invalidates rev 4 approval; MR editing `CODEOWNERS` to self-approve is rejected by old trusted policy; renamed protected path requires old & new owner approval; revoked signer key rejected (`T0`).

- [ ] [GIT-011] Deterministic Merkle 3-Way Tree Merge Engine & Durable `MergeConflictV2` Representation
  - layer: L6
  - depends_on: [GIT-002, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/merge/, include/harnessfs/git/merge/, tests/cpp/git/merge/, verify/gates/GIT-011.sh
  - oracle: verify/gates/GIT-011.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3400
  - estimate_basis: O(1) subtree-skipping HFDT 3-way merge, pinned deterministic diff3 text merger, criss-cross virtual merge base & durable MergeConflictV2 + conflict-MR builder (~3400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports]
  - deliverables: Implement deterministic Merkle 3-way merge `Merge(B, L, R)` skipping identical `HFDT` subtrees in `O(1)`, running a pinned deterministic `diff3` merger for eligible text blobs (zero untrusted repo merge drivers executed in `hfsd`!), handling criss-cross multiple LCAs via deterministic recursive virtual merge base or fail-closed Conflict MR, and emitting durable `MergeConflictV2` objects for binary, delete/modify, mode, rename, and dir/file conflicts (also powering Wave-6 recovery-fork reconciliation!).
  - verification: `G-15`: identical inputs yield byte-identical merge trees/conflicts across architectures; criss-cross LCA, binary conflict, and delete/modify cases produce durable Conflict MRs with zero silent last-writer-wins (`T0`).

- [ ] [GIT-012] Signed CI Check Receipts, Short-Lived Runner Capabilities, Artifact Manifests & Transactional Webhook Outbox
  - layer: L6
  - depends_on: [GIT-009, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/checks/, include/harnessfs/git/checks/, tests/cpp/git/checks/, verify/gates/GIT-012.sh
  - oracle: verify/gates/GIT-012.sh
  - tier: T1
  - budget: loc<4300
  - est_loc: 2950
  - estimate_basis: signed CHECK_COMPLETED event verifier, short-lived runner lease tokens, CAS artifact manifests, RocksDB 0x47/0x48 transactional webhook outbox & replay/retention tests (~2950 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-ED25519]
  - capability: [crypto-primitives, platform-di-ports, certified-root-txn]
  - deliverables: Implement signed CI check ingestion (`CHECK_COMPLETED` authenticating `repository_id`, `candidate_commit`, `candidate_tree`, `pipeline_definition_digest`, `runner_identity`, `exit_status`, `artifact_manifest`), short-lived external-runner job leases (zero privileged CI executor inside `hfsd`!), content-addressed artifact manifests pinned under `HFGP` v2.1, and an idempotent transactional webhook outbox (`cf_version_refs` `0x48`) with bounded retries.
  - verification: Duplicate/replayed CI completions are idempotent; unsigned or wrong-candidate CI receipts rejected; crashed webhook consumer resumes cleanly from persisted outbox sequence; pinned artifacts survive GC (`T1`).

- [ ] [GIT-013] Durable Serialized & Speculative Protected-Branch Merge Train Coordinator
  - layer: L6
  - depends_on: [GIT-010, GIT-011, GIT-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/train/, include/harnessfs/git/train/, tests/cpp/git/train/, verify/gates/GIT-013.sh
  - oracle: verify/gates/GIT-013.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 2900
  - estimate_basis: ordered per-branch merge train (W=1 default, W=4..16 speculative), candidate chain C_i=Merge(C_{i-1},R_i), cascade invalidation & CAS promotion tests (~2900 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT]
  - capability: [platform-di-ports, certified-root-txn]
  - deliverables: Implement one durable ordered Merge Train per protected branch (`cf_version_refs` `0x46`) generating exact speculative merged commits `C_i = Merge(C_{i-1}, R_i)` (`W=1` default, tunable `W=4..16`), binding CI runs to exact `C_i`, promoting only the head candidate via atomic `CertifiedRootTxnV2` CAS once all policy/approval/CI checks pass, and immediately invalidating & rebuilding dependent descendants if any predecessor fails or exits.
  - verification: `G-14`: predecessor CI failure or manual eviction immediately invalidates descendant speculative CI approvals (never reusing stale CI pass on rebuilt candidate); concurrent train submissions preserve linearizable `main` (`T1`).

- [ ] [GIT-014] Repository Workspace Orchestration Service, Recovery-Fork Ref Projection & Native/Git Dual-Visibility Bridge
  - layer: L6
  - depends_on: [GIT-008, GIT-013, plt#PLT-000, plt#PLT-013, plt#PLT-014]
  - owned_paths: src/git/views/, include/harnessfs/git/views/, tests/cpp/git/views/, verify/gates/GIT-014.sh
  - oracle: verify/gates/GIT-014.sh
  - tier: T1
  - budget: loc<4400
  - est_loc: 3000
  - estimate_basis: RepositoryWorkspaceV2 service bridging hfs workspace/repo/mr CLI, .hfs/repository/* views, generic platform authority recovery roots (refs/recovery/<fork_id>/*) & dual-visibility tests (~3000 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FUSE]
  - capability: [platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement the high-level repository service wiring `hfs workspace create/fork`, `hfs repo status/commit/diff`, `hfs mr create/review/approve/merge`, `.hfs/repository/*` read-only metadata views, and generic `authority-scopes` projection of scoped recovery roots into `refs/recovery/<fork_id>/...` (consuming ONLY `PLT-013` platform contracts with ZERO `mesh` include/link edge!) so native FUSE edits and stock Git clients share immediate bidirectional visibility.
  - verification: Commit created in FUSE lazy workspace is immediately cloneable by stock `git clone`; commit pushed by stock `git push` is immediately visible in new `< 5 ms` FUSE workspace; recovery root projects cleanly as read-only `refs/heads/main` + writable `refs/recovery/<fork_id>/main` (`T1`).

- [ ] [GIT-015] Complete Monorepo Interoperability, 10M-File Lazy Workspace & Honest A/B Git Benchmark Campaign (`G-01..G-16`)
  - layer: L6
  - depends_on: [GIT-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016]
  - owned_paths: tests/w6/git/, verify/gates/GIT-015.sh
  - oracle: verify/gates/GIT-015.sh
  - tier: T2
  - budget: loc<4650
  - est_loc: 3200
  - estimate_basis: full G-01..G-16 adversarial campaign, stock Git + FUSE + 32-agent + 10M-file workspace matrix & honest cold/warm/native-vs-Git A/B benchmark suite (~3200 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-FUSE, B3-V33]
  - capability: [cluster-test-harness, hfsd-binary-composition, unified-operator-cli]
  - deliverables: Execute complete `G-01..G-16` adversarial verification against live `PLT-016` binaries (`hfsd` + `hfs`): 10M-file workspace creation (`p99 <= 20 ms`, `<= 512 B` Raft, `0` copied payload bytes, `0` cold-lookup Raft mutations), 32 concurrent coding-agent workspaces + Merge Train + partial clones (`blob:none`, `tree:0`) + 10 GiB binary 4 KiB edit + stock `git fsck`; publish honest A/B benchmarks separating cold/warm, native vs Git serialization, descriptor creation vs enumeration, logical vs physical bytes, and metadata RAM vs disk (exits `77` outside frozen `T2` lab, never `0`).
  - verification: All `G-01..G-16` checks pass; `0` `st_ino` collisions or cold-lookup Raft writes across 10M files x 1,000 overlays; stock Git clone/push/fsck 100% clean (`T2`).

## Decisions

- DECIDE repository_native_dag_over_bare_git=hfcm_hfdt_blobcid_over_hfmb because maintaining a second authoritative bare Git object store duplicates payload storage and breaks extent-level COW sharing; projecting Git OIDs (`GitObjectBindingV2`) over one immutable `BlobCID -> HFMB` extent store yields full Git interoperability with zero duplicate blobs (`specs/monorepo_gitlab_v21.md`).
- DECIDE directory_merkle_structure=9bit_compressed_binary_radix_trie because flat sorted entry vectors force `O(N)` rewrites on single edits in 10M-entry directories; prefix-free 9-bit `HFDT` v2 is insertion-order invariant, bounded at 2304 bits, and gives `O(depth)` deterministic occurrence rank for zero-write-on-read `01:20:42` overlay inodes.
- DECIDE collaboration_plane_persistence=signed_hfevent_v2_plus_rocksdb_9cf_prefixes because adding PostgreSQL, Redis, or Sidekiq violates HarnessFS's small-architecture two-binary contract (`hfsd` + `hfs`); signed append-only `HFEventV2` chains materialized into existing RocksDB 9 CFs (`0x40..0x48`) keep MR/CODEOWNERS/Merge Train/CI transactional within one consensus authority.
