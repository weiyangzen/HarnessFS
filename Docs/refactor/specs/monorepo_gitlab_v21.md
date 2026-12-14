# HarnessFS v2.1 Normative Specification: Filesystem-Native Monorepo Forge (GitLab Parity)

> Governs `PLT-013..016`, `VER-009..011`, `HA-011..013`, `SEC-010`, `GIT-001..015`, `M-055`, `M-060`.
> Feature bits: `kRepositoryDagFeature` (`1ULL << 4`), `kSignedCollaborationFeature` (`1ULL << 5`).
> Command ranges: `0x0100..0x0105` (Repository, `bit 4`), `0x0120..0x0125` (Collaboration, `bit 5`).
> Small-architecture law: **zero external PostgreSQL/Redis/Sidekiq/third-daemon fleet**; two shipped binaries only (`hfsd` with opt-in `--git-gateway`, and `hfs` with `git serve --stdio`, `workspace`, `repo`, `mr`).

---

## 1. Honest Architectural Verdict: HarnessFS vs. Monorepo GitLab

HarnessFS v2.1 is a **filesystem-native monorepo forge with bidirectional Git interoperability** — targeting engineering workflow parity with CitC/EdenFS + GitLab without adding a database or worker fleet.

| Capability | Conventional Git / GitLab | HarnessFS v2.1 Forge |
|---|---|---|
| Instant 100k–10M file isolated workspace | Local worktree/index materialization (mitigated by sparse checkout / partial clone) | O(1) `RepositoryWorkspaceV2` + injective `01:20:42` lazy `OverlayDirInode` (`<= 512 B` command body / `<= 1 KiB` framed Raft entry, `0` payload copy, `0` Raft writes on cold `lookup`/`stat`/`readdir`) |
| Large binaries + source code (10–100 GiB) | Split Git blobs + external Git-LFS pointer store | Single `BlobCID -> HFMB` immutable extent store; 4 KiB edit rewrites only touched extent + `O(log N)` manifest blocks (reusable BLAKE3 CV subtree hashing accelerates `BlobCID` incrementally; Git SHA-1/SHA-256 OID recomputation remains `O(logical_bytes)`, warmed asynchronously!) |
| Atomic multi-file / subtree commits | Whole-repo commit + lock contention on `main` | `HFCM` v2.1 whole-repo tree root with `scope_kind=SUBTREE` guarded `replace(T_current, scope_path, S1)` auto-rebase + single linearizable `CertifiedRootTxnV2` (with embedded `<= 512 KiB` `ApplyBundle`) |
| Standard `git clone/fetch/push` & IDEs | Native Git packfiles | Bidirectional `GitObjectBindingV2` projection (`hfsd --git-gateway` Smart HTTP & `hfs git serve --stdio` SSH) without duplicating blob bytes |
| Code review, CODEOWNERS, Merge Train, CI | Postgres + Redis + Sidekiq service fleet | Signed immutable `HFEV` v2.1 chain + RocksDB 9-CF projections (`0x40..0x48`) + transactional at-least-once webhook outbox inside existing consensus |

---

## 2. Four-Identity Model (`BlobCID` vs. `VersionID` vs. `TreeID` vs. `CommitID`)

- **`BlobCID`**: Canonical logical byte stream (sparse holes contribute logical `0x00` bytes; punched holes == explicit zero extents):
  `BlobCID = BLAKE3("HFS-BLOB-v2\0" || LE64(logical_bytes) || logical_byte_stream)`
  Bound via `BlobBinding{logical_bytes, verified_content_digest, hfmb_manifest_root, object_generation}` referencing existing immutable `HFMB` v2 extents. **Incremental Hashing Law (`V21-GRILL-R3-C27`)**: `HFMB` leaf extents optionally store power-of-two-aligned BLAKE3 chaining values (`cv_tree`) to accelerate incremental re-hashing on interior 4 KiB edits; where unaligned or absent, publication explicitly incurs `O(logical_bytes)` sequential BLAKE3 streaming over the logical byte stream before committing `BlobCID`.
- **`VersionID`**: Existing `'HFVR'` v2 filesystem occurrence (`236 B`, immutable `origin_cluster_uuid`).
- **`TreeID`**: Canonical `'HFDT'` v2.1 logical directory tree digest.
- **`CommitID`**: Canonical `'HFCM'` v2.1 commit digest (`BLAKE3("HFCM-ID-v2\0" || canonical_payload)`).

---

## 3. Canonical Repository Wire Schemas (All Primitives per `wire_and_ports_v2.md` §1)

### 3.1 `HFDT` v2.1 — Canonical Persistent Compressed 9-Bit Binary Radix Trie
- **Key Encoding**: Raw filename bytes (`1..255` B; reject empty, NUL, `/`, `.`, `..`, `.hfs`, and `.git` / unsafe filesystem aliases). Encode each byte as an **MSB-first 9-bit symbol** `byte + 1` followed by a 9-bit `0x000` terminator -> prefix-free key bounded at `9 * (255 + 1) = 2304` bits (`288 B`).
- **Node Layout & Exact Logical Hash Preimage** (independent of 16–64 KiB physical page packing):
  - Common 12 B header: `[0..1) kind:u8` (`0=EMPTY|1=BRANCH|2=ENTRY`) + `[1..2) key_encoding:u8` (`=1: MSB9`) + `[2..4) reserved_zero:LE16` + `[4..12) subtree_entries:LE64`.
  - `EMPTY` (`12 B`): `TreeID_empty = BLAKE3("HFDT-EMPTY-v2.1\0" || header[0..12])` (`subtree_entries == 0`).
  - `BRANCH` (`78 B`): `[0..12) header:Bytes12` + `[12..14) split_bit:LE16` (`< 2304`) + `[14..46) left_id:Digest32` + `[46..78) right_id:Digest32`. Validator enforces: exact first differing bit across left/right key prefixes, ALL left keys have bit `split_bit == 0` and ALL right keys have bit `split_bit == 1`, strictly increasing `split_bit` downward, both children nonempty, and `subtree_entries == left.subtree_entries + right.subtree_entries <= 2^42 - 1`. Logical hash: `BLAKE3("HFDT-BRANCH-v2.1\0" || payload[0..78])`.
  - `ENTRY` (`18 + n + target_len` B, max `306 B`): `[12..14+n) name:Bytes16` + `[14+n..15+n) entry_kind:u8` (`1=FILE|2=SYMLINK|3=DIR|4=GITLINK`) + `[15+n..16+n) executable:u8` (`0|1`, **MUST be `0` for ALL non-`FILE` entries (`SYMLINK|DIR|GITLINK`)**, rejecting noncanonical kind/mode combinations per `V21-GRILL-R3-C25`!) + `[16+n..18+n) reserved_zero:LE16` + `[18+n..) target` (`Digest32` for FILE/SYMLINK/DIR, or `GitOID` [21|33 B] for GITLINK). `subtree_entries = 1` (non-DIR) or `1 + child_dir.subtree_entries` (DIR, checked `<= 2^42 - 1`). Logical hash: `BLAKE3("HFDT-ENTRY-v2.1\0" || payload)`.

### 3.2 `HFCM` v2.1 — Whole-Repository & Subtree Commits
- Exact payload (`<= 64 KiB`): `[0..8) required_features:LE64` + `[8..24) repository_id:UUID16` + `[24..56) tree_root:Digest32` + `[56..58) parent_count:LE16` (`<= 64`) + `[58..58+32P) parents[P]:Digest32` + `scope_kind:u8 (1=REPOSITORY|2=SUBTREE)` + `scope_path:Bytes16 (<=4096)` + `base_subtree:OptD32` + `author_record:Digest32` + `committer_record:Digest32` + `authored_s:I64` + `authored_off_m:I16` + `committed_s:I64` + `committed_off_m:I16` + `message_object:Digest32` + `metadata_sidecar:OptD32` + `imported_git_envelope:OptD32` + `immutable_flags:LE32`.
- **Guarded Subtree Auto-Rebase (`V21-GRILL-R3-C18`)**: A `scope_kind=SUBTREE` commit MAY auto-rebase onto `current_target` (head tree `T_current`) as **`T_new = replace(T_current, scope_path, S1)`** ONLY IF ALL THREE guards hold atomically under Raft apply: (1) **`subtree(T_current, scope_path) == base_subtree`** (preventing silent overwrite of concurrent edits inside `scope_path`!), (2) every ancestor directory along `scope_path` preserves identical non-symlink directory semantics, AND (3) protected-path / `CODEOWNERS` policies covering `scope_path` remain unchanged. Otherwise fail closed with `CAS_CONFLICT`!

### 3.3 `CertifiedRootTxnV2` (312 B) + Raft-Embedded `ApplyBundle` (`<= 512 KiB`) & 10-Step Publication (`V21-GRILL-R3-C17/C19/C26`)
- Exact `312 B` fixed header: `[0..16) repository_id:UUID16` + `[16..48) authority_scope:Digest32` + `[48..56) authority_epoch:LE64` + `[56..72) client_uuid:UUID16` + `[72..80) request_sequence:LE64` + `[80..112) expected_policy_root:Digest32` + `[112..144) expected_security_root:Digest32` + `[144..176) updates_root:Digest32` + `[176..208) staged_closure_root:Digest32` + `[208..240) durability_proof_root:Digest32` + `[240..272) root_pin_delta:Digest32` + `[272..304) quota_delta:Digest32` + `[304..308) update_count:LE32` + `[308..312) flags:LE32`.
- **Deterministic Zero-IO Follower Apply via Raft-Embedded `ApplyBundle` (`V21-GRILL-R3-C17`)**: Rather than out-of-band quorum staging (which leaves lagging voter `C` without the bundle on commit!), the bounded **`ApplyBundle`** (`update_count <= 256`, encoded `RefUpdateV2` list + canonical metadata projection deltas `<= 512 KiB`, `<= 4,096` touched keys) is **embedded directly inside the Raft `0x0100` log entry** right after the `312 B` header (`total entry <= 520 KiB`, well under the `1 MiB` Raft cap!). Raft replication and `InstallSnapshot` natively guarantee EVERY applying follower has 100% of the bundle bytes locally with ZERO external network I/O. Oversized atomic batches (`> 512 KiB` or `> 256` updates) fail closed pre-staging (never silently split!).
- **Canonical `RefUpdateV2` Entry (`V21-GRILL-R3-C19`)**: `ref_name:Bytes16` + `op:u8 (1=CAS | 2=CREATE | 3=DELETE)` + `expected_old_commit:OptD32` + `expected_ref_gen:LE64` + `new_commit:OptD32` + `expected_policy_root:Digest32`; `updates_root = BLAKE3("HFS-REFUPDATES-v2.1\0" || canonical_ref_updates)` and `ApplyBundle` digest binds `(principal_id, session_incarnation, updates_root, staged_closure_root, durability_proof_root)`.
- **10-Step Linearizable Publication Protocol (`V21-GRILL-R3-C19`)**: (1) Authenticate principal & session via `CapabilityAuthPort`; (2) recall `FILEWRITE` leases on `--flush`; (3) stage immutable blobs/`HFDT`/`HFCM` & collect `StorageTargetPort` durability receipts; (4) verify full object closure & `staged_closure_root`; (5) evaluate trusted-target policy (`expected_policy_root`, `expected_security_root`) & quota delta; (6) build canonical `RefUpdateV2[]` + bounded `ApplyBundle` (`<= 512 KiB`); (7) check 5-tuple idempotency cache; (8) propose single Raft `0x0100` entry (`CertifiedRootTxnV2` 312 B + embedded `ApplyBundle`); (9) deterministic RocksDB `WriteBatch` apply checking `authority_epoch`, policy/security roots, subtree guards, ref CAS, GC tombstone barrier, and storing idempotency result; (10) return exact committed `(raft_index, ref_generations, commit_ids)`.
- **Strict 5-Element Idempotency Key (`V21-GRILL-R3-C26`)**: Lookup key is strictly **`(authority_scope, session_incarnation, principal_id, client_uuid, request_sequence)`**; stored value is **`(request_digest, committed_result)`** (NEVER placing `request_digest` inside the lookup key!). Matching `request_digest` returns `committed_result`; mismatched `request_digest` fails closed with `IDEMPOTENCY_PAYLOAD_MISMATCH`.

### 3.4 `HFEV` v2.1 — Canonical Signed Collaboration Event (`V21-GRILL-R3-C16`)
- Unsigned body (`213 B` or `245 B`): `[0..2) event_kind:LE16` + `[2..4) schema_version:LE16` (`=1`) + `[4..20) repository_id:UUID16` + `[20..52) authority_scope:Digest32` + `[52..60) authority_epoch:LE64` + `[60..92) stream_id:Digest32` + `[92..100) stream_sequence:LE64` + `previous_event:OptD32` + `actor_key_id:Digest32` + `actor_key_epoch:LE64` + `payload_digest:Digest32` + `policy_root:Digest32` + `issued_ns:LE64`.
- Signed envelope appends `sig_alg:u8 (1=ED25519 | 2=SSH_ED25519_SSHSIG)` + `signature:Bytes16`. **Algorithm-Bound Preimage (`V21-GRILL-R3-C16`)**: signs `BLAKE3("HFEV-SIG-v2.1\0" || LE16(event_kind) || LE16(schema_version) || u8(sig_alg) || unsigned_body)` (with SSH-Ed25519 using fixed `SSHSIG` namespace `"hfs-event-v2.1"`). Stored `event_id = BLAKE3("HFEV-ID-v2.1\0" || signed_envelope)`. Each `event_kind` (`1=MR_CREATED`, `2=MR_UPDATED`, `3=REVIEW_COMMENT`, `4=REVIEW_RESOLVED`, `5=APPROVAL_GRANTED`, `6=APPROVAL_REVOKED`, `7=CHECK_COMPLETED`, `8=TRAIN_STATE`) has a frozen canonical LE payload codec whose digest MUST equal `payload_digest`; duplicate/out-of-order `stream_sequence` rejected deterministically.

---

## 4. Bidirectional Git Interoperability, Security & Versioned Resource Limits (`V21-GRILL-R3-C20..C24`)

- **Hardened Dual-Hash `GitObjectBindingV2`**: Simultaneous BLAKE3 + **collision-detecting hardened SHA-1** + SHA-256 blob streaming into ONE extent store; rejects any SHA-1 collision where existing `git_oid` maps to a different `exact_payload_digest`. Exact raw signed commit/tag bytes preserved; original signatures NEVER claimed over cross-algorithm projections.
- **Quarantine Pack Integrity (`V21-GRILL-R3-C20`)**: Every quarantined pack MUST pass ALL THREE integrity checks BEFORE any CAS interning or ref evaluation: (1) trailing pack SHA-1/SHA-256 checksum verification, (2) recomputation & equality check of EVERY unpacked/reconstructed object OID, and (3) complete transitive object-closure & type-compatibility verification (commit -> tree/parents, tree -> blob/tree/gitlink, tag -> target); any missing, malformed, or type-incompatible object discards the quarantine atomically.
- **Gitlinks & Empty Directories**: Gitlinks (`160000`) are typed external terminal references (never dereferenced/auto-fetched; OID format & `.gitmodules` validated; rejected on unmapped alternate projection). Empty directories obey explicit per-repo export policy (`PRESERVE_SIDECAR | DROP_ON_GIT_EXPORT | REJECT_EMPTY_DIR`, default `PRESERVE_SIDECAR`).
- **Separate External Ingress Auth, Restricted OpenSSH & Symlink Containment (`V21-GRILL-R3-C22`)**:
  - External HTTPS (`hfsd --git-gateway`, HTTP ALPN + bearer/mTLS client auth) maps verified developer identities to scoped `CapabilityAuthPort` tokens before internal mTLS RPC.
  - External SSH (`hfs git serve --stdio`) mandates **restricted OpenSSH `sshd_config`** (`DisableForwarding yes`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `PermitTTY no`, `PermitUserRC no`, `ForceCommand /usr/bin/hfs git serve --stdio`, authenticated key-to-principal binding — since `SSH_ORIGINAL_COMMAND` parsing alone cannot block SSH port forwarding!) plus strict non-shell command parsing and negative forwarding tests!
  - Export/materialization/CI artifact collection uses `openat2`/`O_NOFOLLOW` dir-FD containment, treats symlinks strictly as byte data, and rejects `.git` and unsafe aliases.
- **Partial-Clone Hydration & Shared-CAS Security**: Fetch authorizes any OID within the caller's **authorized reachable OR valid promisor closure** while refusing unauthorized/hidden OIDs. Incoming thin-pack external delta bases and shared-CAS interning REQUIRE principal+repository authorization; reachability and pack caches are partitioned by security context.
- **Honest Smart HTTP Ref CAS & ABA Protection (`V21-GRILL-R3-C21`)**: Ordinary stock-Git Smart HTTP `receive-pack` update lines carry only `(old_oid, new_oid, refname)` and therefore cannot statelessly detect an A->B->A transition between `info/refs` and `POST`. HarnessFS therefore: (1) enforces linearizable `(old_oid, new_oid)` CAS on stock Git pushes while **disallowing force-push on protected refs by default**, AND (2) supports an authenticated generation-bearing Git push option (`-o hfs-expected-gen=<u64>`) or signed advertisement nonce for strict ABA-proof updates (`git-check-ref-format`, reserved `refs/hfs-internal/` namespace ownership, and file/dir prefix conflict checks always enforced).
- **Versioned Hard Resource Limit Table (`V21-GRILL-R3-C24`, `git_limits_v21`, all configurable downward only)**:
  `max_wants = 4,096` | `max_haves = 65,536` | `max_pkt_lines = 131,072` | `max_neg_rounds = 32` | `max_visited_commits = 262,144` | `max_deepen = 1,024` | `max_pack_compressed = 2 GiB` | `max_pack_inflated = 8 GiB` | `max_pack_reconstructed = 8 GiB` | `max_delta_depth = 50` | `max_delta_work_units = 10,000,000` | `max_objects_per_push = 250,000` | `max_concurrent_ingest = 16` | `global_quarantine_disk_cap = 16 GiB` | `per_principal_neg_deadline = 30 s`.

---

## 5. Collaboration Plane, Merge Train Anti-Starvation & Executable `HFGP` v2.1 Barrier (`V21-GRILL-R3-C23`)

- **Deterministic `CODEOWNERS` & Merge**: Bytewise last-matching precedence evaluated against trusted target branch + frozen group-membership snapshot; renames check BOTH old & new paths; self-modifying `CODEOWNERS` MRs satisfy old trusted policy; pinned deterministic `diff3` (zero repo merge drivers); bounded virtual merge base or Conflict MR on criss-cross LCAs.
- **Scoped CI Receipts & Anti-Starvation Merge Train**: Signed `CHECK_COMPLETED` binds `(cluster_uuid, repository_id, authority_scope, authority_epoch, job_id, attempt, candidate_commit, candidate_tree, pipeline_definition_digest, policy_root, train_generation, lease_id, expiry, runner_identity, exit_status, artifact_manifest)` and atomically consumes the active runner lease. Merge Train enforces attempt deadlines, bounded retries/backoff, head eviction on timeout/stale lease, target-generation invalidation, and bounded speculative rebuild budgets (`W=1` default, `W=4..16` opt-in).
- **At-Least-Once Transactional Outbox**: Explicitly guarantees **at-least-once** delivery with stable signed `event_id` for receiver dedup, trusted-policy destination allowlists, versioned endpoint configs, bounded retries, and dead-letter state.
- **Executable `HFGP` v2.1 Anti-Resurrection & Full Typed Root-Inventory Union (`V21-GRILL-R3-C23`)**:
  1. Freeze the complete typed root-inventory union at `frozen_seq`: **`R_total = R_refs ∪ R_open_MRs ∪ R_merge_trains ∪ R_workspaces ∪ R_open_pins ∪ R_snapshots ∪ R_restripe_staging ∪ R_retention_and_migration_roots`** (bound into the 6 typed `ReferenceFence` digests `D_0..D_5`, covering Forge DAGs AND active `HFPT` Product-RAID restripe source/target/staging/delta roots!).
  2. Background mark all immutable DAGs (`HFCM`/`HFDT`/`BlobCID`/`HFMB`/`HFEV`/artifacts) reachable from `R_total`.
  3. **Apply-time dirty-root barrier**: Every Raft mutation at `seq > frozen_seq` attaching any new ref/MR/train/workspace/pin/migration root appends it to the serialized `cf_open_pins` dirty-root log up to `barrier_seq`.
  4. **Recursive dirty-root reconciliation**: Before tombstone CAS, GC recursively marks the FULL transitive closure of every dirty root in `(frozen_seq, barrier_seq]` and merges it with the marked set; if the candidate target is reachable, reject tombstone!
  5. Serialized Raft tombstone CAS checks no newer dirty root arrived after `barrier_seq` (re-marking if needed) and commits generation-bound tombstone; any subsequent publication referencing a tombstoned object fails closed unless allocating a new object generation; grace expiry -> `HFGP` v2.1 + `QuorumCertV21` proof-gated `StorageTargetPort::erase()`.

---

## 6. Adversarial Verification Matrix (`G-01..G-16`)

| ID | Adversarial Condition | Required Oracle Outcome |
|---|---|---|
| `G-01`/`G-02` | 100 random `HFDT` insertion orders + non-FILE `executable=1` / identical bytes across inodes & sparse holes | Byte-identical `HFDT` root + non-FILE exec rejected / identical `BlobCID`, distinct `VersionID`s |
| `G-03`/`G-04` | Crash post-staging / lagging follower apply / divergent idempotency replay | Zero partial commit / follower applies embedded `ApplyBundle` with 0 I/O / 5-key mismatch rejected |
| `G-05`/`G-06` | Racing pushes on `main` (stock CAS + `-o hfs-expected-gen`) / unauthorized ref in atomic batch | Single linearizable winner / 0 refs mutated |
| `G-07`/`G-08` | Signed SHA-1->SHA-256 / SHA-1 collision / gitlinks / empty dirs / `.git` symlink / SSH port-forward | Original sig preserved / collision rejected / external gitlink / `openat2` + `DisableForwarding` enforced |
| `G-09`/`G-10`/`G-11` | Zlib/delta bomb & corrupt pack checksum / hidden OID & thin-pack base vs promisor hydration / concurrent GC | Exact limit-table & integrity refusal / hidden refused & promisor hydrated / 100% intact fetch |
| `G-12`/`G-13` | Rev 5 push after rev 4 approval / MR editing `CODEOWNERS` / replayed CI receipt / `HFEV` alg swap | Approval invalidated / old trusted policy enforced / stale CI lease & `sig_alg` swap rejected |
| `G-14`/`G-15` | Predecessor train fail or hung runner / criss-cross & binary conflict / concurrent in-scope vs out-of-scope subtree rebase | Descendants invalidated & hung head evicted / Conflict MR / in-scope conflict rejected, out-of-scope preserved |
| `G-16` | 10M-file repo x 1,000 overlays + 32 agents + stock Git | Workspace create `p99 <= 20 ms`, `<= 512 B` cmd body, `0` cold-lookup Raft writes, `0` `st_ino` collisions |
