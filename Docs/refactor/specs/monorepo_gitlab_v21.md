# HarnessFS v2.1 Normative Specification: Filesystem-Native Monorepo Forge (GitLab Parity)

> Governs `PLT-013..016`, `VER-009..011`, `HA-011..013`, `SEC-010`, `GIT-001..015`, `M-055`, `M-060`.
> Feature bits: `kRepositoryDagFeature` (`1ULL << 4`), `kSignedCollaborationFeature` (`1ULL << 5`).
> Command ranges: `0x0100..0x011F` (Repository), `0x0120..0x013F` (Collaboration).
> Small-architecture law: **zero external PostgreSQL/Redis/Sidekiq/third-daemon fleet**; two shipped binaries only (`hfsd` with opt-in `--git-gateway`, and `hfs` with `git serve --stdio`, `workspace`, `repo`, `mr`).

---

## 1. Honest Architectural Verdict: HarnessFS vs. Monorepo GitLab

HarnessFS v2.1 is a **filesystem-native monorepo forge with bidirectional Git interoperability** — NOT a C++ rewrite of every GitLab web/project-management surface.

| Capability | Conventional Git / GitLab | HarnessFS v2.1 Forge |
|---|---|---|
| Instant 100k–10M file isolated workspace | Local worktree/index materialization (mitigated by sparse checkout / partial clone) | O(1) `RepositoryWorkspaceV2` + injective `01:20:42` lazy `OverlayDirInode` (`<= 512 B` Raft entry, `0` payload copy, `0` Raft writes on cold `stat`) |
| Large binaries + source code (10–100 GiB) | Split Git blobs + external Git-LFS pointer store | Single `BlobCID -> HFMB` immutable extent store; 4 KiB edit rewrites only touched extent + `O(log N)` manifest blocks |
| Atomic multi-file / subtree commits | Whole-repo commit + lock contention on `main` | `HFCM` v2 whole-repo tree root with `scope_kind=SUBTREE` safe auto-rebase + single linearizable `CertifiedRootTxnV2` |
| Standard `git clone/fetch/push` & IDEs | Native Git packfiles | Bidirectional `GitObjectBindingV2` projection (`hfsd --git-gateway` Smart HTTP & `hfs git serve --stdio` SSH) without duplicating blob bytes |
| Code review, CODEOWNERS, Merge Train, CI | Postgres + Redis + Sidekiq service fleet | Signed immutable `HFEventV2` chain + RocksDB 9-CF projections (`0x40..0x48`) + transactional webhook outbox inside existing consensus |

---

## 2. Four-Identity Model (`BlobCID` vs. `VersionID` vs. `TreeID` vs. `CommitID`)

`HFVR.version_id` hashes inode, generation, uid/gid, and timestamps, so two files with identical bytes have distinct `VersionID`s. Wave-6 strictly separates logical content from filesystem occurrences:

- **`BlobCID`** (canonical logical file bytes, independent of inode/uid/placement/codec/extent splits):
  `BlobCID = BLAKE3("HFS-BLOB-v2\0" || LE64(logical_bytes) || logical_byte_stream)`
  Mapped via `BlobBinding{logical_bytes, verified_content_digest, hfmb_manifest_root, object_generation}` referencing the exact same `HFMB` v2 manifests and immutable extents as `HFVR`.
- **`VersionID`**: Existing `'HFVR'` v2 filesystem occurrence identity.
- **`TreeID`**: Canonical `'HFDT'` v2 Merkle directory tree root.
- **`CommitID`**: Canonical `'HFCM'` v2 commit identity (`BLAKE3("HFCM-ID-v2\0" || canonical_payload)`).

---

## 3. Canonical Repository Wire Schemas (All Little-Endian, Framed with Hardware CRC32C)

### 3.1 `HFDT` v2 — Canonical Persistent Compressed 9-Bit Binary Radix Trie
Flat sorted entry vectors force `O(N)` rewrites on single-file edits in million-entry directories. `HFDT` v2 uses a **canonical persistent compressed binary radix trie** packed into 16–64 KiB immutable pages (logical node hashes invariant across physical repacking):

- **Key canonicalization**: Raw filename bytes (no locale sort; reject empty, NUL, `/`, `.`, `..`, `.hfs`, and `> 255` B). Encode each byte as a 9-bit symbol `byte + 1` followed by a 9-bit zero terminator -> prefix-free key bounded at `9 * (255 + 1) = 2304` bits!
- **Trie structure**:
  - `HFDTNodeV2{kind:u8 (EMPTY|BRANCH|ENTRY), key_encoding:u8, reserved_zero:u16, subtree_entries:u64, body}`
  - `HFDTBranchV2{split_bit:u16, left_id:D32, right_id:D32}` (exact two nonempty children; `split_bit` strictly increasing downward)
  - `HFDTEntryV2{name:Bytes16, entry_kind:u8 (FILE|SYMLINK|DIR|GITLINK), executable:u8, reserved_zero:u16, target: BlobCID | TreeID | GitOID}`
- **Properties**: Insertion-order invariant canonical root; `O(1)` subtree equality skip; directory rename reuses child `TreeID`; `subtree_entries` enables `O(depth)` deterministic occurrence rank for zero-write-on-read `01:20:42` overlay inodes!

### 3.2 `HFCM` v2 — Whole-Repository & Subtree Commits
- `HFCMCommitV2{required_features:u64, repository_id:U16, tree_root:D32, parent_count:u16 (<=64), parents[parent_count]:D32, scope_kind:u8 (REPOSITORY|SUBTREE), scope_path:Bytes16 (<=4096), base_subtree:OptD32, author_record:D32, committer_record:D32, authored_s:i64, authored_off_m:i16, committed_s:i64, committed_off_m:i16, message_object:D32, metadata_sidecar:OptD32, imported_git_envelope:OptD32, immutable_flags:u32}` (`<= 64 KiB` bounded payload).
- **Subtree commits always carry a whole-repository `tree_root = replace(T0, scope_path, S1)`**, preserving full Git compatibility. Auto-rebase on advancing `main` is permitted ONLY if current `scope_path` subtree still equals `base_subtree`, ancestor semantics/policy inputs are unchanged, and no protected-path decision shifted.

### 3.3 `CertifiedRootTxnV2` — Atomic Multi-Ref Publication (Within 1 MiB Raft Cap)
- `CertifiedRootTxnV2{repository_id:U16, authority_scope:D32, authority_epoch:u64, client_uuid:U16, request_sequence:u64, expected_policy_root:D32, expected_security_root:D32, updates_root:D32, staged_closure_root:D32, durability_proof_root:D32, root_pin_delta:D32, quota_delta:D32, update_count:u32, flags:u32}`
- `RefUpdateV2{refname:Bytes16, expected_generation:u64, expected_target:OptD32, new_target:OptD32, target_kind:u8}`
- **10-Step Linearizable Publication**: (1) pin MVCC snapshot or quarantined pack; (2) resolve versions; (3) recall `FILEWRITE` leases if `--flush`; (4) build & validate changed immutable objects outside Raft; (5) collect storage receipts + staging pins; (6) persist bounded authenticated staging-closure record; (7) submit ONE bounded `CertifiedRootTxnV2` (`<< 1 MiB`); (8) deterministic apply checks auth/epoch/refs/quota/closure with zero network I/O; (9) atomically commit refs/generations/pins/indexes/outbox; (10) return success only after consensus + declared durability pass.

---

## 4. Bidirectional Git Protocol Interoperability (No Second Blob Store)

### 4.1 `GitObjectBindingV2` & SHA-1 / SHA-256 Honesty
- Git hashes `H_a(ASCII(type) || " " || ASCII_decimal(|B|) || 0x00 || B)` (`SHA-1` or `SHA-256`), which cannot be derived from `BlobCID` alone.
- On blob ingestion, stream logical bytes once through **BLAKE3 + SHA-1 + SHA-256** simultaneously into ONE extent store and record `GitObjectBindingV2{repository_id, algorithm (SHA1|SHA256), object_type, git_oid, native_object_id, exact_payload_digest, logical_bytes, raw_envelope:OptD32, projection_version}` indexed in `cf_version_refs` (`0x41`/`0x42`).
- **Signed-Object Integrity**: Translating trees/commits/tags between SHA-1 and SHA-256 alters embedded OIDs and invalidates original Git signatures. Preserve exact imported Git commit/tag raw bytes and original signature evidence; **NEVER claim an original Git signature authenticates translated bytes**. Default to one authoritative Git object format per repository + read-only alternate projection.
- **Filesystem vs Git Rules**: Modes `100644`/`100755`/`120000`/`040000`/`160000`; Git directory-trailing-`/` canonical sort order strictly respected when serializing Git trees; empty dirs preserved natively with explicit export policy; special files rejected; `.hfs/` reserved.

### 4.2 Transport Gateway & Security (`hfsd --git-gateway`, `hfs git serve --stdio`)
- **Fetch/Clone**: Smart HTTP + SSH `git-upload-pack`, protocol v0/v1/v2 (`ls-refs`, `fetch`, `want`/`have`, partial clone `blob:none`, bounded blob filters, `tree:<depth>`, shallow/deepen, promisor hydration, reachability bitmaps, streaming zlib packfiles with bounded delta depth and `MetricsAndBudgetPort` pacing).
- **Push (`git-receive-pack`)**: Bounded quarantine -> validate pack & delta depth -> verify Git OIDs & object closure -> intern logical blobs into native CAS -> build `HFDT`/`HFCM` -> run unified state-machine policy & auth checks -> atomic `CertifiedRootTxnV2` (`atomic` capability supported) -> per-ref `report-status`.
- **Anti-Leakage Rule**: **A Git OID is NEVER an authorization credential.** Fetch refuses any object not reachable from refs the caller is authorized to read.

---

## 5. Collaboration Plane (MRs, Reviews, CODEOWNERS, Deterministic Merge, Merge Train, CI)

Stored strictly as signed immutable `HFEventV2` objects + RocksDB 9-CF binary length-prefixed projections (`cf_version_refs` keys `0x40..0x48`: refs, git_oid->native, native->git_oid, mr, mr_rev, event, train_seq, ci_check, outbox_seq):

- **Event Families**: `MR_CREATED`, `MR_UPDATED`, `REVIEW_COMMENT`, `REVIEW_RESOLVED`, `APPROVAL_GRANTED`, `APPROVAL_REVOKED`, `CHECK_COMPLETED`, `TRAIN_ENQUEUED`, `TRAIN_CANDIDATE`, `MERGE_COMMITTED`, `OUTBOX_DELIVERED`.
- **Rebase-Safe `ReviewAnchorV2`**: Binds `(base_commit, target_start_commit, source_head_commit, old_path, new_path, old/new line ranges, old_blob, new_blob, context_digest)`. Original anchor preserved forever; ambiguous re-anchors marked outdated (never silently moved!).
- **Trusted-Target `CODEOWNERS` & Protected Branches**: Policy evaluated strictly against the **trusted target branch** (MR modifying `CODEOWNERS` must satisfy OLD trusted policy; renames check BOTH old & new paths; approvals bind `(repo, MR, revision, base, head, candidate, policyHash, scope)` and invalidate on new revision). Same state-machine rules guard Git push, `hfs repo`, MR merge, and recovery-fork import!
- **Deterministic 3-Way Merkle Merge (`Merge(B, L, R)`)**: `O(1)` skip when `L==R`, `L==B`, or `R==B`; recurse compatible `HFDT` dirs; pinned deterministic `diff3` for eligible text (zero repo-supplied merge executables in `hfsd`!); recursive virtual merge base or fail-closed Conflict MR on criss-cross LCAs; durable `MergeConflictV2` for binary/delete-modify/rename/mode conflicts.
- **Merge Train**: One durable ordered queue per protected branch computing `C_i = Merge(C_{i-1}, R_i)` (`W=1` default, tunable `W=4..16`), testing exact speculative `C_i` via signed external-runner CI receipts + transactional webhook outbox; predecessor failure immediately invalidates dependent descendants; CAS promotion against target head.
- **`HFGP` v2.1 Reachability**: `Live_t = Reachable(R_refs U R_MR U R_train U R_workspace U R_recovery U R_pins U R_retention)` using MVCC frozen sequence + root-publication write barrier (never synchronous `O(N)` refcount walks on workspace creation!).

---

## 6. Adversarial Verification Matrix (`G-01..G-16`) & Performance Gates

| ID | Adversarial Condition | Required Oracle Outcome |
|---|---|---|
| `G-01` | Same directory inserted in different orders | Byte-identical `HFDT` root |
| `G-02` | Identical bytes across different inodes/extents | Identical `BlobCID`, distinct `VersionID`s |
| `G-03`/`G-04` | Crash post-staging / post-commit before reply | Zero partial commit / idempotent retry |
| `G-05`/`G-06` | Racing pushes on `main` / unauthorized ref in atomic batch | Single winner / 0 refs mutated |
| `G-07` | Signed SHA-1 commit projected to SHA-256 | Original sig preserved separately, never forged |
| `G-08`/`G-09` | Symlinks/gitlinks/exec-bit + truncated/deep delta pack | Exact projection or deterministic bounded refusal |
| `G-10`/`G-11` | Fetch unadvertised OID / fetch under concurrent GC prune | Refused / pinned reader receives complete bytes |
| `G-12`/`G-13` | Author pushes rev 5 after rev 4 approval / edits `CODEOWNERS` | Approval invalidated / old trusted policy enforced |
| `G-14`/`G-15` | Earlier Merge Train item fails / binary conflict | Descendants invalidated / durable Conflict MR |
| `G-16` | 10M-file repo + 1 small edit + 1,000 concurrent overlays | Workspace create `p99 <= 20 ms`, `<= 512 B` Raft, `0` cold-lookup Raft writes, `0` inode collisions |
