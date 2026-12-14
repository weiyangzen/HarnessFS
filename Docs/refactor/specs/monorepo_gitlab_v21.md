# HarnessFS v2.1 Normative Specification: Filesystem-Native Monorepo Forge (GitLab Parity)

> Governs `PLT-013..016`, `VER-009..011`, `HA-011..013`, `SEC-010`, `GIT-001..015`, `M-055`, `M-060`.
> Feature bits: `kRepositoryDagFeature` (`1ULL << 4`), `kSignedCollaborationFeature` (`1ULL << 5`).
> Command ranges: `0x0100..0x011F` (Repository), `0x0120..0x013F` (Collaboration).
> Small-architecture law: **zero external PostgreSQL/Redis/Sidekiq/third-daemon fleet**; two shipped binaries only (`hfsd` with opt-in `--git-gateway`, and `hfs` with `git serve --stdio`, `workspace`, `repo`, `mr`).

---

## 1. Honest Architectural Verdict: HarnessFS vs. Monorepo GitLab

HarnessFS v2.1 is a **filesystem-native monorepo forge with bidirectional Git interoperability** — targeting engineering workflow parity with CitC/EdenFS + GitLab without adding a database or worker fleet.

| Capability | Conventional Git / GitLab | HarnessFS v2.1 Forge |
|---|---|---|
| Instant 100k–10M file isolated workspace | Local worktree/index materialization (mitigated by sparse checkout / partial clone) | O(1) `RepositoryWorkspaceV2` + injective `01:20:42` lazy `OverlayDirInode` (`<= 512 B` Raft body, `0` payload copy, `0` Raft writes on cold `lookup`/`stat`/`readdir`) |
| Large binaries + source code (10–100 GiB) | Split Git blobs + external Git-LFS pointer store | Single `BlobCID -> HFMB` immutable extent store; 4 KiB edit rewrites only touched extent + `O(log N)` manifest blocks (note: Git SHA-1/SHA-256 OID recomputation remains `O(logical_bytes)`, warmed asynchronously!) |
| Atomic multi-file / subtree commits | Whole-repo commit + lock contention on `main` | `HFCM` v2 whole-repo tree root with `scope_kind=SUBTREE` safe `replace(T_current, scope_path, S1)` auto-rebase + single linearizable `CertifiedRootTxnV2` |
| Standard `git clone/fetch/push` & IDEs | Native Git packfiles | Bidirectional `GitObjectBindingV2` projection (`hfsd --git-gateway` Smart HTTP & `hfs git serve --stdio` SSH) without duplicating blob bytes |
| Code review, CODEOWNERS, Merge Train, CI | Postgres + Redis + Sidekiq service fleet | Signed immutable `HFEventV2` chain + RocksDB 9-CF projections (`0x40..0x48`) + transactional at-least-once webhook outbox inside existing consensus |

---

## 2. Four-Identity Model (`BlobCID` vs. `VersionID` vs. `TreeID` vs. `CommitID`)

- **`BlobCID`**: Canonical logical byte stream (sparse holes contribute logical `0x00` bytes, canonical vectors verify punched holes == explicit zero extents, `V21-GRILL-R2-59`):
  `BlobCID = BLAKE3("HFS-BLOB-v2\0" || LE64(logical_bytes) || logical_byte_stream)`
  Bound via `BlobBinding{logical_bytes, verified_content_digest, hfmb_manifest_root, object_generation}` referencing existing immutable `HFMB` v2 extents.
- **`VersionID`**: Existing `'HFVR'` v2 filesystem occurrence (`236 B`, immutable `origin_cluster_uuid`).
- **`TreeID`**: Canonical `'HFDT'` v2.1 logical directory tree digest.
- **`CommitID`**: Canonical `'HFCM'` v2.1 commit digest (`BLAKE3("HFCM-ID-v2\0" || canonical_payload)`).

---

## 3. Canonical Repository Wire Schemas (All Primitives per `wire_and_ports_v2.md` §1)

### 3.1 `HFDT` v2.1 — Canonical Persistent Compressed 9-Bit Binary Radix Trie (`V21-GRILL-R2-21/56`)
- **Key Encoding**: Raw filename bytes (`1..255` B; reject empty, NUL, `/`, `.`, `..`, `.hfs`, and `.git` / unsafe filesystem aliases per `V21-GRILL-R2-55`). Encode each byte as an **MSB-first 9-bit symbol** `byte + 1` followed by a 9-bit `0x000` terminator -> prefix-free key bounded at `9 * (255 + 1) = 2304` bits (`288 B`).
- **Node Layout & Exact Logical Hash Preimage** (independent of 16–64 KiB physical page packing):
  - Common 12 B header: `[0..1) kind (0=EMPTY|1=BRANCH|2=ENTRY)` + `[1..2) key_encoding (=1: MSB9)` + `[2..4) reserved_zero:LE16` + `[4..12) subtree_entries:LE64`.
  - `EMPTY` (`12 B`): `TreeID_empty = BLAKE3("HFDT-EMPTY-v2.1\0" || header[0..12])` (`subtree_entries == 0`).
  - `BRANCH` (`78 B`): `[12..14) split_bit:LE16 (< 2304)` + `[14..46) left_id:Digest32` + `[46..78) right_id:Digest32`. Validator enforces: exact first differing bit across left/right key prefixes, ALL left keys have bit `split_bit == 0` and ALL right keys have bit `split_bit == 1`, strictly increasing `split_bit` downward, both children nonempty, and `subtree_entries == left.subtree_entries + right.subtree_entries <= 2^42 - 1`. Logical hash: `BLAKE3("HFDT-BRANCH-v2.1\0" || payload[0..78])`.
  - `ENTRY` (`18 + n + target_len` B): `[12..14+n) name:Bytes16` + `[14+n..15+n) entry_kind (1=FILE|2=SYMLINK|3=DIR|4=GITLINK)` + `[15+n..16+n) executable (0|1)` + `[16+n..18+n) reserved_zero:LE16` + `[18+n..) target (Digest32 for FILE/SYMLINK/DIR, or GitOID [21|33 B] for GITLINK)`. `subtree_entries = 1` (for non-DIR) or `1 + child_dir.subtree_entries` (for DIR, checked `<= 2^42 - 1`). Logical hash: `BLAKE3("HFDT-ENTRY-v2.1\0" || payload)`.

### 3.2 `HFCM` v2.1 — Whole-Repository & Subtree Commits (`V21-GRILL-R2-20/64`)
- Exact payload (`<= 64 KiB`): `[0..8) required_features:LE64` + `[8..24) repository_id:UUID16` + `[24..56) tree_root:Digest32` + `[56..58) parent_count:LE16 (<=64)` + `[58..58+32P) parents[P]:Digest32` + `scope_kind:u8 (1=REPOSITORY|2=SUBTREE)` + `scope_path:Bytes16 (<=4096)` + `base_subtree:OptD32` + `author_record:Digest32` + `committer_record:Digest32` + `authored_s:I64` + `authored_off_m:I16` + `committed_s:I64` + `committed_off_m:I16` + `message_object:Digest32` + `metadata_sidecar:OptD32` + `imported_git_envelope:OptD32` + `immutable_flags:LE32`.
- **Safe Subtree Auto-Rebase (`V21-GRILL-R2-64`)**: Subtree commit constructs **`T_new = replace(T_current, scope_path, S1)`** against the **current target head `T_current`** (NEVER stale `T0`, which would discard concurrent out-of-scope edits!), binds parent to `current_target`, recomputes policy & `CommitID`, and CASes against `current_target_generation`!

### 3.3 `CertifiedRootTxnV2` (312 B) + Prepositioned `ApplyBundle` (`V21-GRILL-R2-45/46/47`)
- Exact `312 B` fixed payload: `[0..16) repository_id:UUID16` + `[16..48) authority_scope:Digest32` + `[48..56) authority_epoch:LE64` + `[56..72) client_uuid:UUID16` + `[72..80) request_sequence:LE64` + `[80..112) expected_policy_root:Digest32` + `[112..144) expected_security_root:Digest32` + `[144..176) updates_root:Digest32` + `[176..208) staged_closure_root:Digest32` + `[208..240) durability_proof_root:Digest32` + `[240..272) root_pin_delta:Digest32` + `[272..304) quota_delta:Digest32` + `[304..308) update_count:LE32` + `[308..312) flags:LE32`.
- **Deterministic Zero-IO Follower Apply (`V21-GRILL-R2-45/46`)**: Before `CertifiedRootTxnV2` is proposed to Raft, the leader prepositions a bounded content-addressed **`ApplyBundle`** (`update_count <= 256`, encoded mutations `<= 512 KiB`, touched keys `<= 4,096`, bounded apply RAM/work) onto metadata voters and obtains a quorum **Bundle Readiness Certificate** (persisted through compaction/InstallSnapshot). Oversized atomic batches are rejected pre-staging (never silently split!).
- **Scoped Idempotency (`V21-GRILL-R2-47`)**: Authenticate principal first; deduplicate by `(authority_scope, session_incarnation, principal_id, client_uuid, request_sequence)` storing immutable `request_digest` + exact committed result; divergent payload reuse under same key fails closed!

### 3.4 `HFEV` v2.1 — Canonical Signed Collaboration Event (`V21-GRILL-R2-22`)
- Unsigned body: `[0..2) event_kind:LE16` + `[2..4) schema_version:LE16 (=1)` + `[4..20) repository_id:UUID16` + `[20..52) authority_scope:Digest32` + `[52..60) authority_epoch:LE64` + `[60..92) stream_id:Digest32` + `[92..100) stream_sequence:LE64` + `previous_event:OptD32` + `actor_key_id:Digest32` + `actor_key_epoch:LE64` + `payload_digest:Digest32` + `policy_root:Digest32` + `issued_ns:LE64`.
- Signed envelope appends `sig_alg:u8 (1=ED25519|2=SSH_ED25519)` + `signature:Bytes16` over `BLAKE3("HFEV-SIG-v2.1\0" || unsigned_body)`; stored `event_id = BLAKE3("HFEV-ID-v2.1\0" || signed_envelope)`. Duplicate/out-of-order `stream_sequence` rejected deterministically.

---

## 4. Bidirectional Git Protocol Interoperability, Auth & DoS Hardening (`V21-GRILL-R2-48..61`)

- **Hardened Dual-Hash `GitObjectBindingV2` (`V21-GRILL-R2-53`)**: Simultaneous BLAKE3 + **collision-detecting hardened SHA-1** + SHA-256 blob streaming into ONE extent store; rejects any SHA-1 collision where existing `git_oid` maps to a different `exact_payload_digest`! Exact raw signed commit/tag bytes preserved; original signatures NEVER claimed over cross-algorithm projections.
- **Gitlinks & Empty Directories (`V21-GRILL-R2-54/56`)**: Gitlinks (`160000`) are typed external terminal references (never dereferenced or auto-fetched; validated for OID format & `.gitmodules` policy; rejected on alternate projection without verified mapping). Empty directories follow an explicit per-repository export policy (`PRESERVE_SIDECAR | DROP_ON_GIT_EXPORT | REJECT_EMPTY_DIR`, default `PRESERVE_SIDECAR` reporting round-trip Git loss explicitly).
- **Separate External Ingress Auth & Symlink Containment (`V21-GRILL-R2-48/55`)**: External HTTP/TLS 1.3 (`hfsd --git-gateway`, standard HTTP ALPN + bearer/mTLS client cert/token auth) and SSH (`hfs git serve --stdio` with strict non-shell `SSH_ORIGINAL_COMMAND` parser, denying port-forwarding/shell/exec) map verified developer identities to repository-scoped `CapabilityAuthPort` tokens before forwarding over internal mTLS RPC. Export/materialization/CI artifact collection uses `openat2`/`O_NOFOLLOW` dir-FD containment, treats symlinks strictly as byte data, and rejects `.git` and unsafe aliases.
- **Partial-Clone Hydration & Shared-CAS Security (`V21-GRILL-R2-50/51`)**: Fetch authorizes any OID within the caller's **authorized reachable OR valid promisor closure** (allowing `blob:none`/`tree:0` demand hydration while refusing unauthorized/hidden OIDs!). Incoming thin-pack external delta bases and shared-CAS interning REQUIRE principal+repository authorization; reachability and pack caches are partitioned by security context.
- **Bounded Negotiation, Cumulative Pack Limits & Ref CAS (`V21-GRILL-R2-49/52/60/61`)**: Freeze hard caps on `want`/`have` OIDs, pkt-lines, negotiation rounds, visited commits, deepen depth, per-principal CPU/wall-clock deadlines, AND independent limits on compressed pack bytes, inflated bytes, final reconstructed bytes, delta work units, and quarantine disk. Stock `receive-pack` freezes `(ref_generation, policy_root)` at negotiation snapshot and revalidates at publication (rejecting protected-ref ABA bypasses); refnames validated via strict `git-check-ref-format` with reserved internal/`refs/recovery/<fork_id>/` ownership and post-transaction file/dir prefix conflict checks.

---

## 5. Collaboration Plane, Merge Train Anti-Starvation & `HFGP` v2.1 Anti-Resurrection (`V21-GRILL-R2-43/62..66`)

- **Deterministic `CODEOWNERS` & Merge (`V21-GRILL-R2-65`)**: Bytewise last-matching precedence evaluated against trusted target branch + frozen group-membership snapshot; renames check BOTH old and new paths; self-modifying `CODEOWNERS` MRs satisfy old trusted policy; pinned deterministic `diff3` (zero repo merge drivers); bounded virtual merge base or Conflict MR on criss-cross LCAs.
- **Scoped CI Receipts & Anti-Starvation Merge Train (`V21-GRILL-R2-62/63`)**: Signed `CHECK_COMPLETED` binds `(cluster_uuid, repository_id, authority_scope, authority_epoch, job_id, attempt, candidate_commit, candidate_tree, pipeline_definition_digest, policy_root, train_generation, lease_id, expiry, runner_identity, exit_status, artifact_manifest)` and atomically consumes the active runner lease. Merge Train enforces attempt deadlines, bounded retries/backoff, head eviction on timeout/stale lease, target-generation invalidation, and bounded speculative rebuild budgets (`W=1` default, `W=4..16` opt-in).
- **At-Least-Once Transactional Outbox (`V21-GRILL-R2-66`)**: Explicitly guarantees **at-least-once** delivery with stable signed `event_id` for receiver deduplication, trusted-policy destination allowlists, versioned endpoint configs, bounded retries, and dead-letter state.
- **Executable `HFGP` v2.1 Anti-Resurrection Barrier (`V21-GRILL-R2-43`)**: (1) Freeze root inventory at `frozen_seq`; (2) background mark immutable DAGs; (3) **apply-time publication barrier** records every post-`frozen_seq` newly attached root/dirty ref in `cf_open_pins`; (4) final serialized Raft tombstone CAS reconciles barrier log (rejecting tombstone if newly referenced, or minting generation-bound tombstone); (5) any subsequent publication referencing a tombstoned object is rejected unless creating a new authorized object generation; (6) grace expiry -> `HFGP` v2.1 proof-gated `StorageTargetPort::erase()`.

---

## 6. Adversarial Verification Matrix (`G-01..G-16`)

| ID | Adversarial Condition | Required Oracle Outcome |
|---|---|---|
| `G-01`/`G-02` | 100 random `HFDT` insertion orders / identical bytes across inodes & sparse holes | Byte-identical `HFDT` root / identical `BlobCID`, distinct `VersionID`s |
| `G-03`/`G-04` | Crash post-staging / post-commit before reply / divergent idempotency replay | Zero partial commit / idempotent reply / divergent payload rejected |
| `G-05`/`G-06` | Racing pushes on `main` (incl. ABA) / unauthorized ref in atomic batch | Single linearizable winner / 0 refs mutated |
| `G-07`/`G-08` | Signed SHA-1 -> SHA-256 projection / SHA-1 collision / gitlinks / empty dirs / `.git` symlink | Original sig preserved separately / collision rejected / external terminal gitlink / containment enforced |
| `G-09`/`G-10`/`G-11` | Zlib/delta bomb / hidden OID & unauthorized thin-pack base vs valid promisor hydration / concurrent GC prune | Bounded refusal / hidden refused & promisor hydrated / 100% intact fetch |
| `G-12`/`G-13` | Rev 5 push after rev 4 approval / MR editing `CODEOWNERS` / replayed CI receipt | Approval invalidated / old trusted policy enforced / stale CI lease rejected |
| `G-14`/`G-15` | Predecessor train fail or hung runner / criss-cross & binary conflict / concurrent subtree rebase | Descendants invalidated & hung head evicted / Conflict MR / `replace(T_current, ...)` preserves out-of-scope edits |
| `G-16` | 10M-file repo x 1,000 overlays + 32 agents + stock Git | Workspace create `p99 <= 20 ms`, `<= 512 B` Raft, `0` cold-lookup Raft writes, `0` `st_ino` collisions |
