# HarnessFS v2 First-Class File Version Control, MVCC & Agent Workspaces Blueprint

```yaml
blueprint_id: ver
role: leaf
same_name_gantt: 05_File_Version_Control_Gantt.md
stable_id_pattern: "^VER-\\d{3}$"
```

> Leaf blueprint owning unified Raft+RocksDB MVCC namespace, epoch-rotatable authenticated `FileHandle`/`DirectoryCookie` & virtual xattrs, cross-inode `HFMB` v2 Merkle COW sharing (`height` + `created_raft_sequence`) & `O(changed*log N)` diffing, content-addressed `'HFVR'` v2 `VersionRecord` DAG with two-tier cold `VersionHistoryBlock` spill, O(1) lazy `OverlayDirInode` (`100k`-file workspace forks), break-before-make `FILEWRITE` recall + branch CAS + `OpenVersionPin`, BLAKE3 `'HFSGCP'` v2 anti-resurrection GC, inode/version-aware quota accounting, `.hfs/` FUSE shadow tree + `FICLONE` + SWE-bench/parallel-agent rollout workflows, and Community->Enterprise WORM/RBAC dry-run certification.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `sec`); consumes cross-domain capabilities exclusively via `plt#PLT-011` dependency-inversion ports (`0` sibling leaf links).

## Goal

Deliver production-grade, zero-write-hole, content-addressed **File Version Control** and **O(1) lazy COW agent-workspace branching/rollback** natively inside HarnessFS's single metadata Raft+RocksDB state machine and immutable extent/locator architecture, gated behind `kFileVersionControlFeature = 1ULL << 1U` with zero extra daemons, zero shipped Python, and bounded Raft metadata memory.

## Checklist

- [ ] [VER-001] Unified Raft+RocksDB MVCC Inode, Dentry, Topology & Lazy `OverlayDirInode` Core
  - layer: L3
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/namespace/core/, src/namespace/topology/, include/harnessfs/namespace/core/, include/harnessfs/namespace/topology/, tests/cpp/namespace/core/, tests/cpp/namespace/topology/, verify/gates/VER-001.sh
  - oracle: verify/gates/VER-001.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3400
  - estimate_basis: merges src/namespace/{core,topology} (881+1503=2384 nloc) + headers onto pinned RocksDB CFs implementing PLT-011 MetadataStateMachinePort + OverlayDirInode & renameat2 cycle check (~3400 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-SEC-04, AUD-VER-01]
  - deliverables: Implement `MetadataStateMachinePort` (`PLT-011`) backed by pinned RocksDB Column Families (`cf_inodes`, `cf_dentries`, `cf_overlays`, `cf_versions_hot`, `cf_version_refs`, `cf_open_pins`) unifying `MvccNamespace` and `Topology` and eliminating full-state blob rewrite on every mutation; extend canonical `Inode` with `manifest_root`, `head_version_id`, `history_chain_root`, `data_generation`, `retention_policy_id`, `retained_version_count`, timestamps, mode/uid/gid, xattrs, and ACLs; enforce `is_descendant_or_self` directory-cycle prevention and dir/non-dir compatibility in `renameat2` (`NOREPLACE`/`EXCHANGE`); implement **`OverlayDirInode{base_dir_ino, base_mvcc_seq, depth <= 16, copy_up_map, whiteout_set}`** supporting O(1) lazy subtree forks (auto-collapsing parent chain at `depth == 16`, O(1) single-inode copy-up on first mutation, whiteouts on unlink).
  - verification: `rename("a", "a/b")` rejected with `EINVAL`; `open-after-unlink` open pins persist across restarts and consult version/snapshot retention before reclamation; incremental commit latency stays `O(delta)` (`< 100 us` RocksDB batch); lazy overlay lookup/copy-up/whiteout works across nested depth `1..16`.

- [ ] [VER-008] Authenticated Epoch-Rotatable `FileHandle`/`DirectoryCookie` HMAC, Virtual `user.hfs.version.*` Xattrs & Cleanup of `HFS-C-0016`
  - layer: L3
  - depends_on: [VER-001, plt#PLT-001, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/namespace/directory/, src/namespace/attributes/, src/namespace/handles/, src/client/namespace_backend/, include/harnessfs/namespace/directory/, include/harnessfs/namespace/attributes/, include/harnessfs/namespace/handles/, tests/cpp/namespace/directory/, verify/gates/VER-008.sh
  - oracle: verify/gates/VER-008.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2100
  - estimate_basis: src/namespace/{directory,attributes,handles} (879+119+149=1147 nloc) + cleanup of src/client/namespace_backend/HFS-C-0016.cc (131 nloc) + HMAC handle/cookie rotation & virtual xattr tests (~2100 changed LOC)
  - canon: [EXT-POSIX, EXT-ED25519, HFS-SPEC]
  - capability: [crypto-primitives, cluster-core-types, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-ARCH-06, AUD-SEC-09, AUD-VER-06]
  - deliverables: Adopt canonical `FileHandle{cluster_id, key_epoch, ino, generation, hmac_sha256}` (`PLT-006`) with dual-active-key online rotation (`rotate_handle_key`); replace public-keyed FNV-1a `DirectoryCookie` and `DirectoryReceipt` (`directory.cc:517-536`) with epoch-rotatable HMAC-SHA-256 keyed by CSPRNG cluster secret; extend `attributes.cc` to serve virtual read-only `user.hfs.version.{head,parent,origin,count,policy,tags}` alongside `user.*` and validated `system.posix_acl_*`; cleanly remove the orphaned `src/client/namespace_backend/HFS-C-0016.cc` file and its cross-directory target in `src/namespace/core/hfs-module.cmake` (preventing the `GRILL-R2-03` CMake break!).
  - verification: Forged `FileHandle` or FNV-1a `DirectoryCookie` rejected; online `rotate_handle_key` transitions cleanly across epochs; virtual `user.hfs.version.*` xattrs return accurate read-only values and reject unauthorized writes (`EACCES`/`EROFS`).

- [ ] [VER-002] Cross-Inode `HFMB` v2 Merkle COW Sharing (`height` + `created_raft_sequence`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication
  - layer: L3
  - depends_on: [VER-001, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/manifest/, include/harnessfs/manifest/, src/file/, include/harnessfs/file/, tests/cpp/manifest/, tests/cpp/file/, verify/gates/VER-002.sh
  - oracle: verify/gates/VER-002.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: src/manifest+inc (1067 nloc) + src/file+inc (2658 nloc) unified onto disk-backed HFMB v2 implementing PLT-011 ManifestReaderPort + cross-inode fork & Merkle diff tests (~3900 changed LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, HFS-COMPAT]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-PERF-11, AUD-HA-06, AUD-VER-01, AUD-VER-02]
  - deliverables: Implement `ManifestReaderPort` (`PLT-011`) and `HFMB` v2 (`kFileVersionControlFeature`), replacing fragile `child.generation != block.generation` and `child.block_index == block.block_index` (`manifest.cc:145,150,568`) with **`child.object_id != self_object_id` + strict tree-height monotonicity (`uint8_t height`: leaf=0, `child.height < block.height <= 16`) + cluster-wide `child.created_raft_sequence <= block.created_raft_sequence`** so cross-inode COW forks where `source.data_generation (100) >> fork.data_generation (2)` share subtrees in `O(log N)` cleanly! Retire duplicate flat `'HFSM'` `file::core::Manifest` and wire `MutationCoordinator`/`DurabilityCoordinator` directly onto disk-backed `ManifestStore` via `StorageTargetPort`/`ReceiptSignerPort` (`PLT-011`), with staging abort/lease-expiry eviction, `O(log B)` receipt indexing, cached verified blocks (zero redundant decode+re-encode+BLAKE3 on `read_inode()`), `O(log L)` binary-search extent lookup, historical `read(inode, version_id, offset, len)`, and content-addressed `diff_manifests(root_a, root_b)` skipping identical BLAKE3 subtrees in `O(1)`.
  - verification: Cross-inode COW-fork test where File A (`data_generation=100`) is forked to File B (`data_generation=1`) and File B overwrites 4 KiB (`data_generation=2`) writes `<= O(log N)` new `ManifestBlock`s with `0` `noncanonical` errors; `diff_manifests` on 10 GiB file with 2 changed extents reads `O(log N)` manifest blocks and `0` data bytes; `record_receipt()` over 10k blocks `< 10 us`; crashed staged write frees `pending_inodes` on lease expiry.

- [ ] [VER-003] Two-Tier Content-Addressed `'HFVR'` v2 `VersionCatalog`, O(1) Lazy `100k`-File `cow_fork_tree`, `FILEWRITE`-Safe Rollback & Branch CAS, & Rebuilt `SnapshotCatalog`
  - layer: L3
  - depends_on: [VER-001, VER-002, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/versioning/, include/harnessfs/versioning/, src/snapshot/, include/harnessfs/snapshot/, tests/cpp/versioning/, tests/cpp/snapshot/, verify/gates/VER-003.sh
  - oracle: verify/gates/VER-003.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 4200
  - estimate_basis: new src/versioning + inc (~2600 nloc) + rebuilt src/snapshot + inc (1194 nloc) + two-tier cold VersionHistoryBlock spill, 100k-file lazy overlay, FILEWRITE recall/CAS & hardlink tests (~4200 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-VER-01, AUD-VER-03, AUD-AGENT-01, AUD-AGENT-02]
  - deliverables: Implement Raft+RocksDB `VersionCatalog` (`'HFVR'` v2 gated by `kFileVersionControlFeature = 1ULL << 1U`) using canonical fixed-width `'HFVR'` v2 (`version_id = BLAKE3("HFVR-ID-v2\0" || immutable_fields)`, keeping mutable `label_count`/`pin_count` in a separate index so content-addressed IDs never mutate) and **Two-Tier Version History Storage** (hot head + last `K=16` versions + refs/pins in RocksDB CFs; cold history `> K` spilled into immutable REP2/REP3 `'HFVH'` `VersionHistoryBlock` objects anchored by 32-byte `history_chain_root`, keeping Raft memory strictly `O(inodes + active_pins)` even under 50M auto-versions!); implement:
    - **Monotonic rollback (`restore_version`)** executing break-before-make `FILEWRITE` lease recall + `DATA`/`IATTR` invalidation + mandatory `expected_head_version_id` CAS, appending a new `VersionRecord` with `data_generation + 1`, `parent = old_head`, `origin = target`, `manifest_root = target.manifest_root` in `O(1)`;
    - **O(1) COW file fork (`cow_fork_file`)** & **O(1) lazy `cow_fork_tree`** (`<= 512 B` Raft entry creating `OverlayDirInode` over pinned `base_mvcc_seq`, optional `--flush` `FILEWRITE` recall);
    - **Named `VersionRef`s** (immutable `tag`s; movable `branch`es requiring `expected_old_version_id` CAS on `branch_move` and `FILEWRITE` recall on `checkout`);
    - **Inheritable `VersionRetentionPolicy`** (`mode`, `min_interval_ms` coalescing, `max_versions`, `max_age_seconds`, `max_retained_bytes`, `archive_on_unlink` triggered ONLY on `nlink: 1 -> 0` under `<last_parent>/.hfs/deleted/<name>@<seq>`, never on intermediate hardlink unlinks);
    - **Session-bound `OpenVersionPin{session_id, inode, version_id}`** released on `close()` or session tombstone/fence;
    - Rebuild `SnapshotCatalog` on RocksDB+`hfs_wal` fixing tombstone leak (`snapshot.cc:476`), 128 MiB journal wedge (`482-501`), `O(K*V*B)` scan (`898-912` via secondary extent/block refcount index), `UINT64_MAX` wrap (`976`), hardcoded `2..4` check (`219`), and adding `list_snapshots()`.
  - verification: `cow_fork_tree` on a **100,000-file repository** commits in `< 5 ms` with `<= 1 KiB` Raft command payload and `0` payload bytes copied; 1M auto-version churn spills cleanly to `VersionHistoryBlock` with bounded RocksDB RSS; concurrent writer vs `restore_version`/`checkout` enforces break-before-make `FILEWRITE` recall; concurrent `branch_move` CAS rejects stale `expected_old_version_id`; hardlink `nlink 2->1` does not archive; `UINT64_MAX` wrap test passes.

- [ ] [VER-004] Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFSGCP'` v2, `file_versions` + `OpenVersionPin` + `OverlayBase` Fences, Joint-Consensus Quorum & Anti-Resurrection)
  - layer: L3
  - depends_on: [VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/gc/proof/, include/harnessfs/gc/proof/, tests/cpp/gc/proof/, verify/gates/VER-004.sh
  - oracle: verify/gates/VER-004.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/gc/proof+inc (1090 nloc) + concrete QuorumProverPort/LocatorPort wiring + BLAKE3 HFSGCP v2 (file_versions/OpenVersionPin/OverlayBase/VersionHistoryBlock) & anti-resurrection fuzz tests (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-RAFT, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-VER-04, AUD-HA-06]
  - deliverables: Upgrade `gc::proof::Coordinator` to BLAKE3-256 (`hfs_crypto`, replacing 4-lane FNV-1a `DigestBuilder` at `proof.cc:55-90`) and `'HFSGCP'` v2 adding explicit `ReferenceFence`s for **`file_versions`** (hot + cold `VersionHistoryBlock`s), **`open_version_pins`**, and **`overlay_bases`** (`base_mvcc_seq` of active `OverlayDirInode`s) alongside `snapshots`, `open_pins`, `directory_versions`, `manifests`, and `locators`; enforce the **Anti-Resurrection Invariant** inside metadata Raft (`restore_version`/`cow_fork` only succeeds if source `VersionRecord` is unpruned; tombstones minted strictly after the last referring `VersionRecord` is pruned); support `C_old,new` joint-consensus quorum verification via `QuorumProverPort` (`PLT-011`); wire `DeletionTarget` through `LocatorPort::erase()` + `BackgroundSchedulerBudget` (`PLT-011`); make `resume()` of `authorized` intents idempotently honor persisted authorizations.
  - verification: Adversarial GC race test running concurrent overwrites, rollbacks, 100k-file lazy overlays, open historical fds + client crashes, retention prunes, snapshots, restarts, and `C_old,new` joint consensus proves `0` reachable extents/history-blocks deleted, `0` tombstoned extents resurrected, and `100%` of pruned unreferenced extents + PG locator entries reclaimed after grace expiry.

- [ ] [VER-005] Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection
  - layer: L3
  - depends_on: [VER-001, VER-003, VER-004, plt#PLT-002, plt#PLT-011]
  - owned_paths: src/namespace/quota/, src/namespace/quota_integration/, src/quota/, include/harnessfs/quota/, tests/cpp/quota/, verify/gates/VER-005.sh
  - oracle: verify/gates/VER-005.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: src/namespace/quota (1120 nloc) + quota_integration (35 nloc) + src/quota+inc (962 nloc) decoupled from client_statfs via PLT-011 QuotaReservePort + delta charging tests (~3100 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX]
  - capability: [durable-wal-engine, platform-di-ports]
  - resolves: [AUD-VER-05, AUD-HA-08, AUD-ARCH-06]
  - deliverables: Implement `QuotaReservePort` (`PLT-011`) breaking `quota_admission -> client_statfs` leaf link (`GRILL-R2-02`); fix `NamespaceLedger` (`namespace/quota/quota.cc:366-388,423-430`) to charge quota by unique inode + retained version delta extents (never iterating `dentries`), eliminating hard-link double counting and open-unlinked evasion; separate `live_logical_bytes`, `live_raw_bytes`, and `version_retained_raw_bytes`; charge COW file/workspace forks ONLY for newly staged unique delta extents (`10 GiB` fork does NOT charge `20 GiB`); block `reclaim_unlinked()` while any snapshot/version/open-version-pin/overlay/unlink-archive holds the inode; persist `quota::admission` reservations via `hfs_wal`, prune completed `writes`/`reclaims` maps, reconcile in-flight `held` reservations on `replace_quota()`, and include `version_retained_raw_bytes` in device `used_bytes` so versioning NEVER encroaches on `urgent_repair_reserve_bytes` or `kCriticalPercent = 90%`; delete `src/namespace/quota_integration/HFS-C-0084.cc`.
  - verification: Hard-linked file counts once; open-unlinked file remains charged until closed & unpinned; 10 GiB COW fork increases `raw_bytes` by `< 1 MiB`; filling to 90% sheds oldest unpinned auto-versions or returns `ENOSPC` while keeping `urgent_repair_reserve_bytes` 100% intact; `replace_quota()` mid-write cannot breach lowered limit.

- [ ] [VER-006] FUSE `.hfs/` Shadow Tree, `FICLONE`/`copy_file_range` Zero-Copy Hook & Concrete Agent-Harness Workflow Suite (SWE-Bench / Parallel Rollouts / Build Cache)
  - layer: L4
  - depends_on: [VER-001, VER-002, VER-003, VER-004, VER-005, VER-008, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/version_shadow/, include/harnessfs/versioning/shadow_hook.hpp, tests/posix/, verify/gates/VER-006.sh
  - oracle: verify/gates/VER-006.sh
  - tier: T1
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: new src/client/version_shadow implementing VersionShadowHook (PLT-006) + FICLONE/copy_file_range + .hfs/ virtual tree + SWE-bench/32-way parallel agent rollout POSIX tests (~3100 non-blank LOC)
  - canon: [EXT-FUSE, EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types, platform-di-ports]
  - resolves: [AUD-VER-06, AUD-AGENT-01]
  - deliverables: Implement `VersionShadowHook` (`PLT-006`) exposing reserved hidden `.hfs/` virtual read-only namespace (omitted from ordinary `readdir()` so `find`/`tar`/`git`/`rsync` never recurse; reachable via explicit `lookup(".hfs")`): `<dir>/.hfs/versions/<file>/{<gen>,id-<short>,@latest,tags/<tag>,branches/<branch>}`, `<dir>/.hfs/deleted/<file>@<seq>`, and `<mount>/.hfs/snapshots/<snap>/...` using collision-free virtual inodes and session-bound `OpenVersionPin`s; wire `ioctl(FICLONE/FICLONERANGE)` and `copy_file_range` to O(1) `cow_fork_file` so `cp --reflink=auto` and Python `os.copy_file_range` transparently zero-copy clone; certify concrete AI-agent harness E2E workflows (zero extra daemons, zero shipped Python — consumed strictly via POSIX `.hfs/`, `FICLONE`, virtual xattrs, and `hfs ... --json` CLI): (1) shared immutable Git mirror + shared `ccache` build cache, (2) 32 parallel `cow_fork_tree` coding-agent sandboxes on a 100k-file repo, (3) sub-10ms failed-rollout rollback preserving failed trajectory lineage, and (4) `O(changed*log N)` structured JSON Merkle diff & winning-branch promotion.
  - verification: `find /hfs` omits `.hfs/`; `cat /hfs/dir/.hfs/versions/foo/1` returns exact historical bytes while pinning against concurrent prune; `cp --reflink=auto` clones 1 GiB file `< 5 ms` with `0` extra data extents; 32 parallel agent workspace forks + mutations + rollbacks + JSON Merkle diffs pass isolation and `< 10 ms` latency gates (`T1`).

- [ ] [VER-007] Formal Rust Model Extension for Versioning/Overlays, Live Trace Conformance, Versioned DR/Upgrade & Enterprise `HFS-E-0013` WORM ABI Dry-Run Gate
  - layer: L5
  - depends_on: [VER-003, VER-004, VER-005, VER-006, plt#PLT-004, plt#PLT-005]
  - owned_paths: Docs/refactor/specs/file_versioning_invariants.md, tests/cpp/versioning/e2e/, verify/gates/VER-007.sh
  - oracle: verify/gates/VER-007.sh
  - tier: T1
  - budget: loc<3400
  - est_loc: 2300
  - estimate_basis: E2E versioning crash/GC/quota/backup/restore/upgrade conformance suite + HFS-E-0013 WORM C11 ABI v2 dry-run hook test + invariant spec (~2300 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP, B3-V33]
  - capability: [cluster-test-harness, ffi-abi-v2]
  - resolves: [AUD-VERIF-03, AUD-VER-06, AUD-AGENT-02]
  - deliverables: Certify live C++ `hfsd` versioning & lazy-overlay traces (`commit_version`, `restore_version`, `cow_fork_file`, `cow_fork_tree`, `tag`, `branch_move`, `prune`, `gc::proof`) against extended Rust `model/publication` & `model/namespace`; verify rolling upgrade activation of `kFileVersionControlFeature = 1ULL << 1U` (fail-closed `unsupported_feature` on un-upgraded v1.1 nodes, seamless enablement post-quorum); verify versioned backup export (`--history=all|pinned|head` with BLAKE3 cross-version dedup) and byte-exact DR restore preserving `VersionId`s, tags, and lineage; run a dry-run signed C11 ABI v2 WORM/legal-hold retention hook test proving Enterprise `HFS-E-0013` layers cleanly onto `'HFVR'` v2 without mutating core Community schemas or weakening `F_Community`.
  - verification: Live cluster crash+GC+fork+rollback+backup+restore+upgrade stress suite executes 10,000 version/overlay operations with `0` Rust model divergences, `0` leaked extents, `0` silent data loss, `100%` lineage preservation post-DR, and passing `HFS-E-0013` WORM C11 ABI v2 dry-run.

## Decisions

- DECIDE hfmb_v2_cross_inode_acyclicity=height_plus_created_raft_sequence because comparing per-inode `data_generation` (`child.generation <= block.generation`) or requiring unique per-inode `block_index` rejects cross-inode COW forks whenever `source.data_generation > fork.data_generation`; strict tree height (`child.height < block.height <= 16`) + cluster-wide `created_raft_sequence` guarantees DAG acyclicity across arbitrary COW forks.
- DECIDE cow_fork_tree_scalability=lazy_overlay_dir_inode_depth_16 because eager cloning of a 100k-file repo violates `kMaximumRaftCommandBody = 1 MiB` and stalls parallel AI-agent tree search; `OverlayDirInode` commits a `<= 512 B` Raft entry in `< 5 ms`.
- DECIDE version_history_storage=two_tier_hot_rocksdb_cold_version_history_blocks because storing 50M auto-versions directly inside metadata Raft RAM violates Design Spec §5; keeping hot `K=16` versions + refs/pins in RocksDB CFs and spilling older history to REP2/REP3 `'HFVH'` objects keeps Raft memory strictly `O(inodes + active_pins)`.
- DECIDE rollback_concurrency_safety=filewrite_recall_plus_head_cas_plus_open_version_pin because concurrent active writers, branch moves, and open historical-version fds require break-before-make `FILEWRITE` recall, `expected_head_version_id` / `expected_old_version_id` CAS, and session-bound Raft `OpenVersionPin`s to remain linearizable and crash-safe.
