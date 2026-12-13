# HarnessFS v2 First-Class File Version Control, MVCC & Agent Workspaces Blueprint

```yaml
blueprint_id: ver
role: leaf
same_name_gantt: 05_File_Version_Control_Gantt.md
stable_id_pattern: "^VER-\\d{3}$"
```

> Leaf blueprint owning unified MVCC namespace, Merkle `HFMB` v2 COW structural sharing & diffing, content-addressed `VersionRecord` DAG (history, tags, branches, retention policies, monotonic rollback, O(1) COW file & workspace forks), unified `SnapshotCatalog`, version-safe BLAKE3 `'HFSGCP'` v2 proof-gated GC with anti-resurrection invariant, inode/version-aware quota accounting, and `.hfs/` FUSE shadow tree + `FICLONE` + agent-harness workflows.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `sec`); depends only on `plt#*`.

## Goal

Deliver production-grade, zero-write-hole, content-addressed **File Version Control** and **instant COW agent-workspace branching/rollback** natively inside HarnessFS's single metadata Raft state machine and immutable extent/locator architecture, gated behind `kFileVersionControlFeature = 1ULL << 1U` with zero extra daemons or sidecars.

## Checklist

- [ ] [VER-001] Unified Raft-Backed MVCC Namespace Engine (Merging `core`, `topology`, `directory`, `attributes` + Authenticated `FileHandle` & Directory Cookies)
  - layer: L3
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006]
  - owned_paths: src/namespace/core/, src/namespace/topology/, src/namespace/directory/, src/namespace/attributes/, src/namespace/handles/, include/harnessfs/namespace/, tests/cpp/namespace/, verify/gates/VER-001.sh
  - oracle: verify/gates/VER-001.sh
  - tier: T1
  - budget: loc<4900
  - est_loc: 4400
  - estimate_basis: merges src/namespace/{core,topology,directory,attributes,handles} (881+1503+879+119+149=3531 nloc) + headers (892 nloc) into one incremental MVCC state machine (~4400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, cluster-core-types]
  - resolves: [AUD-ARCH-05, AUD-SEC-04, AUD-SEC-09, AUD-VER-01]
  - deliverables: Unify the four incompatible namespace state machines (`MvccNamespace`, `Topology`, `DirectoryIndex`, `Attributes`) into one incremental Raft-replicated MVCC state machine (eliminating full-state blob rewrite on every mutation); extend canonical `Inode` with `manifest_root`, `head_version_id`, `data_generation`, `retention_policy_id`, `retained_version_count`, timestamps, mode/uid/gid, xattrs, and ACLs; enforce `is_descendant_or_self` directory-cycle prevention and dir/non-dir compatibility in `renameat2` (`NOREPLACE`/`EXCHANGE`); adopt `FileHandle` with CSPRNG-keyed HMAC-SHA-256 (`PLT-006`) and HMAC-authenticated `DirectoryCookie`/`DirectoryReceipt` (replacing public-keyed FNV-1a in `directory.cc:517-536`); extend `attributes.cc` to serve virtual read-only `user.hfs.version.*` xattrs alongside `user.*` and validated `system.posix_acl_*`.
  - verification: `rename("a", "a/b")` rejected with `EINVAL`; forged `FileHandle` or FNV-1a `DirectoryCookie` rejected; `open-after-unlink` open pins persist across restarts and consult version/snapshot retention before inode reclamation; incremental commit latency stays `O(delta)`, not `O(total_inodes)`.

- [ ] [VER-002] Merkle `HFMB` v2 COW Structural Sharing (`child.generation <= block.generation`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication
  - layer: L3
  - depends_on: [VER-001, plt#PLT-001, plt#PLT-003]
  - owned_paths: src/manifest/, include/harnessfs/manifest/, src/file/, include/harnessfs/file/, tests/cpp/manifest/, tests/cpp/file/, verify/gates/VER-002.sh
  - oracle: verify/gates/VER-002.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: src/manifest+inc (1067 nloc) + src/file+inc (2658 nloc) unified onto disk-backed HFMB v2 with O(log B) receipts & Merkle diff (~3900 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, HFS-COMPAT]
  - capability: [crypto-primitives, format-schema-v2]
  - resolves: [AUD-ARCH-05, AUD-PERF-11, AUD-HA-06, AUD-VER-01, AUD-VER-02]
  - deliverables: Relax `ManifestBlock` invariant (`manifest.cc:145,568`) under `HFMB` v2 (`kFileVersionControlFeature`) to allow `child.generation <= block.generation` and cross-inode immutable `BlockRef` sharing so a 4 KiB overwrite or COW fork of a 10 GiB file rewrites only `O(log N)` Merkle nodes; retire duplicate flat `'HFSM'` `file::core::Manifest` and wire `MutationCoordinator`/`DurabilityCoordinator` directly onto disk-backed `ManifestStore` with authenticated Ed25519 receipts, staging abort/lease-expiry eviction, `O(log B)` receipt indexing (fixing `O(B)` linear scan), cached verified in-RAM blocks (no redundant decode+re-encode+BLAKE3 on `read_inode()`), `O(log L)` binary-search extent lookup, historical version `read(inode, version_id, offset, len)`, and content-addressed `diff_manifests(root_a, root_b)` skipping identical BLAKE3 subtrees in `O(1)` (`O(changed_extents * log N)` total).
  - verification: Overwriting 4 KiB of a 1 GiB file writes `<= O(log N)` new `ManifestBlock`s; `diff_manifests` between two 10 GiB versions differing by 2 extents reads `O(log N)` manifest blocks and `0` data bytes; `record_receipt()` over 10k blocks runs `< 10 us`; crashed staged write releases `pending_inodes` cleanly on lease expiry.

- [ ] [VER-003] Content-Addressed `VersionRecord` DAG, Monotonic Rollback, O(1) COW File/Workspace Forks, Named Tags/Branches, Retention Policies & Fixed `SnapshotCatalog`
  - layer: L3
  - depends_on: [VER-001, VER-002, plt#PLT-001, plt#PLT-002, plt#PLT-003]
  - owned_paths: src/versioning/, include/harnessfs/versioning/, src/snapshot/, include/harnessfs/snapshot/, tests/cpp/versioning/, tests/cpp/snapshot/, verify/gates/VER-003.sh
  - oracle: verify/gates/VER-003.sh
  - tier: T1
  - budget: loc<4800
  - est_loc: 4100
  - estimate_basis: new src/versioning + inc (~2400 nloc) + rebuilt src/snapshot + inc (1194 nloc) + comprehensive DAG/rollback/fork/retention tests (~4100 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-VER-01, AUD-VER-03, AUD-AGENT-01, AUD-AGENT-02]
  - deliverables: Implement Raft-replicated `VersionCatalog` (`'HFVR'` gated by `kFileVersionControlFeature = 1ULL << 1U`): immutable `VersionRecord{version_id=BLAKE3(...), inode, inode_generation, data_generation, parent_version_id, origin_version_id, manifest_root, logical_bytes, content_digest, created_sequence, created_time_ns, author_uid/gid, mode, flags, label_count, pin_count}`; **monotonic rollback** (`restore_version` creates a new `VersionRecord` with `data_generation + 1`, `parent = old_head`, `origin = target`, `manifest_root = target.manifest_root` in `O(1)` metadata time preserving FUSE `InodeCache` monotonicity and full auditability); **O(1) COW file fork (`cow_fork_file`)** and **COW workspace directory fork (`cow_fork_tree`)**; per-file named `VersionRef`s (immutable `tag`s + movable `branch`es); inheritable per-directory/file `VersionRetentionPolicy` (`mode: OFF|ON_FSYNC_AND_CLOSE|EXPLICIT_ONLY|EVERY_PUBLISH`, `min_interval_ms` coalescing, `max_versions`, `max_age_seconds`, `max_retained_bytes`, `archive_on_unlink` + `deleted_ttl_seconds`); rebuild `SnapshotCatalog` on `hfs_wal` + Raft checkpoint compaction fixing tombstone leak (`snapshot.cc:476`), 128 MiB journal wedge (`482-501`), `O(K*V*B)` scan (`898-912` via secondary extent/block refcount index), `UINT64_MAX` wrap (`976`), hardcoded `2..4` storage-node check (`219`), and adding `list_snapshots()` & snapshot tree inspection.
  - verification: Rollback increments `data_generation` monotonically with `0` data bytes copied and keeps failed head inspectable via `parent_version_id`; COW fork of 1 GiB file or 1,000-file agent workspace commits in `< 5 ms` with `0` payload bytes copied; 100k churn cycles with compaction never wedge at 128 MiB or leak deleted tombstones; `UINT64_MAX` boundary test passes.

- [ ] [VER-004] Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFSGCP'` v2, `file_versions` Fence, Joint-Consensus Quorum & Anti-Resurrection Invariant)
  - layer: L3
  - depends_on: [VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003]
  - owned_paths: src/gc/proof/, include/harnessfs/gc/proof/, tests/cpp/gc/proof/, verify/gates/VER-004.sh
  - oracle: verify/gates/VER-004.sh
  - tier: T1
  - budget: loc<3600
  - est_loc: 2400
  - estimate_basis: src/gc/proof+inc (1090 nloc) + concrete Raft MetadataQuorum & DeletionTarget wiring + BLAKE3 HFSGCP v2 & anti-resurrection fuzz tests (~2400 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-RAFT, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2]
  - resolves: [AUD-VER-04, AUD-HA-06]
  - deliverables: Upgrade `gc::proof::Coordinator` to BLAKE3-256 (`hfs_crypto`, replacing 4-lane FNV-1a `DigestBuilder` at `proof.cc:55-90`) and `'HFSGCP'` v2 adding explicit `ReferenceFence file_versions` (covering all non-pruned `VersionRecord`s, tags, branches, explicit pins, open historical-version fds, and unlink archives) alongside `snapshots`, `open_pins`, `directory_versions`, `manifests`, and `locators`; enforce the **Anti-Resurrection Invariant** inside metadata Raft: `restore_version`/`cow_fork` only succeeds if source `VersionRecord` is unpruned, and tombstones are minted strictly after the last referring `VersionRecord` is pruned; support `C_old,new` joint-consensus quorum verification; wire concrete Raft `MetadataQuorum` and storage `DeletionTarget` calling `PgLocatorJournal::erase()` (`HA-002`); make `resume()` of `authorized` intents idempotently honor persisted authorizations instead of discarding them.
  - verification: Adversarial GC race test running concurrent overwrites, rollbacks, COW forks, retention prunes, snapshots, restarts, and joint-consensus changes proves `0` reachable version/snapshot/fork extents are ever deleted, `0` tombstoned extents can be resurrected, and `100%` of pruned unreferenced extents + PG locator entries are reclaimed after reader grace expiry.

- [ ] [VER-005] Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection
  - layer: L3
  - depends_on: [VER-001, VER-003, VER-004, plt#PLT-002]
  - owned_paths: src/namespace/quota/, src/namespace/quota_integration/, src/quota/, include/harnessfs/quota/, tests/cpp/quota/, verify/gates/VER-005.sh
  - oracle: verify/gates/VER-005.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: src/namespace/quota (1120 nloc) + quota_integration (35 nloc) + src/quota+inc (962 nloc) + shared-extent delta charging & repair-reserve tests (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-POSIX]
  - capability: [durable-wal-engine]
  - resolves: [AUD-VER-05, AUD-HA-08, AUD-ARCH-06]
  - deliverables: Fix `NamespaceLedger` (`namespace/quota/quota.cc:366-388,423-430`): charge quota by unique inode + retained version delta extents (never by iterating `dentries`), eliminating hard-link double counting and open-unlinked quota evasion; separate `live_logical_bytes`, `live_raw_bytes`, and `version_retained_raw_bytes`; charge COW forks/incremental versions only for newly staged unique delta extents (`10 GiB` fork does NOT charge `20 GiB`); block `reclaim_unlinked()` while any snapshot/version/unlink-archive pin holds the inode; persist `quota::admission` reservations via `hfs_wal`, prune completed `writes`/`reclaims` maps (fixing unbounded OOM), reconcile in-flight `held` reservations on `replace_quota()`, and strictly include `version_retained_raw_bytes` in device `used_bytes` so versioning NEVER encroaches on `urgent_repair_reserve_bytes` or `kCriticalPercent = 90%`; remove `src/namespace/quota_integration/HFS-C-0084.cc` cross-dir hack.
  - verification: Hard-linked file counts once; open-unlinked file remains charged until closed & unpinned; 10 GiB COW fork increases `raw_bytes` by `< 1 MiB`; filling to 90% sheds oldest unpinned auto-versions or returns `ENOSPC` while keeping `urgent_repair_reserve_bytes` 100% intact; `replace_quota()` mid-write cannot breach lowered limit.

- [ ] [VER-006] FUSE `.hfs/` Shadow Tree, Virtual Version Xattrs, `FICLONE`/`copy_file_range` Zero-Copy Hook & Agent-Harness Workflow Primitives
  - layer: L4
  - depends_on: [VER-001, VER-002, VER-003, VER-004, VER-005, plt#PLT-006]
  - owned_paths: src/client/version_shadow/, include/harnessfs/versioning/shadow_hook.hpp, tests/posix/, verify/gates/VER-006.sh
  - oracle: verify/gates/VER-006.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3000
  - estimate_basis: new src/client/version_shadow implementing VersionShadowHook (PLT-006) + FICLONE/copy_file_range + .hfs/ virtual tree + POSIX/agent workflow tests (~3000 non-blank LOC)
  - canon: [EXT-FUSE, EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types]
  - resolves: [AUD-VER-06, AUD-AGENT-01]
  - deliverables: Implement `VersionShadowHook` (`PLT-006`) exposing reserved hidden `.hfs/` virtual read-only namespace (omitted from ordinary `readdir()` so `find`/`tar`/`git`/`rsync` never recurse, reachable via explicit `lookup(".hfs")`): `<dir>/.hfs/versions/<file>/{<gen>,id-<short>,@latest,tags/<tag>,branches/<branch>}`, `<dir>/.hfs/deleted/<file>@<seq>`, and `<mount>/.hfs/snapshots/<snap>/...` using collision-free virtual inodes and open-version-fd GC pins; expose read-only virtual xattrs `user.hfs.version.{head,parent,origin,count,policy,tags}`; wire `ioctl(FICLONE/FICLONERANGE)` and `copy_file_range` to O(1) `cow_fork_file` so `cp --reflink=auto` and Python `os.copy_file_range` transparently zero-copy clone; deliver Agent-Harness Workflow SDK/CLI primitives (`checkpoint`, parallel `fork` of N isolated workspaces, sub-ms `rollback`, `O(changed*log N)` Merkle `diff`).
  - verification: `find /hfs` omits `.hfs/`; `cat /hfs/dir/.hfs/versions/foo/1` returns exact historical bytes; `cp --reflink=auto` clones 1 GiB file in `< 5 ms` with `0` extra data extents; 16 parallel agent workspace forks + mutations + rollbacks pass isolation and instant-restore latency checks (`< 10 ms`).

- [ ] [VER-007] Formal Rust Model Extension for File Versioning, Live Trace Conformance & Versioned Backup/Restore/Upgrade E2E Gate
  - layer: L5
  - depends_on: [VER-003, VER-004, VER-005, VER-006, plt#PLT-005]
  - owned_paths: Docs/refactor/specs/file_versioning_invariants.md, tests/cpp/versioning/e2e/, verify/gates/VER-007.sh
  - oracle: verify/gates/VER-007.sh
  - tier: T1
  - budget: loc<3200
  - est_loc: 2100
  - estimate_basis: end-to-end versioning crash/GC/quota/backup/restore/upgrade conformance suite + invariant spec (~2100 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP, B3-V33]
  - capability: [cluster-test-harness]
  - resolves: [AUD-VERIF-03, AUD-VER-06, AUD-AGENT-02]
  - deliverables: Certify live C++ `hfsd` versioning traces (`commit_version`, `restore_version`, `cow_fork_file`, `cow_fork_tree`, `tag`, `branch`, `prune`, `gc::proof`) against extended Rust `model/publication` & `model/namespace`; verify rolling upgrade activation of `kFileVersionControlFeature = 1ULL << 1U` (fail-closed `unsupported_feature` on un-upgraded v1.1 nodes, seamless enablement post-quorum); verify versioned backup export (`--history=all|pinned|head` with BLAKE3 cross-version dedup) and byte-exact restore preserving `VersionId`s, tags, and lineage; certify Community->Enterprise WORM/RBAC extension readiness without mutating core `VersionRecord` schema.
  - verification: Live cluster crash+GC+fork+rollback+backup+restore+upgrade stress suite runs 10,000 version operations with `0` model divergences, `0` leaked extents, `0` silent data loss, and `100%` version lineage preservation after DR restore.

## Decisions

- DECIDE version_identity_dual_key=monotonic_data_generation_plus_blake3_version_id because POSIX/FUSE `InodeCache` requires strictly monotonic `data_generation` (for `ESTALE` fencing) while content-addressed `BLAKE3` `VersionId` enables O(1) equality checks, cross-inode COW provenance, and verifiable Merkle diffs.
- DECIDE shadow_tree_visibility=hidden_lookup_only_dot_hfs because listing `.hfs/` in `readdir()` breaks standard Linux tools (`find`, `tar`, `rsync`, `git`) with infinite recursion or bloated archives; explicit lookup matches proven ZFS `.zfs` / CephFS `.snap` ergonomics.
- DECIDE enterprise_worm_boundary=community_core_dag_plus_enterprise_worm_hook because core per-file versioning, rollback, COW forks, and user retention belong in Community without weakening `F_Community`, while immutable legal-hold/WORM compliance and RBAC approval cleanly layer on top in Enterprise (`HFS-E-0013`) via `PLT-004`.
