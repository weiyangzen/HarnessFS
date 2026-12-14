# HarnessFS v2 First-Class File Version Control, MVCC & Agent Workspaces Blueprint

```yaml
blueprint_id: ver
role: leaf
same_name_gantt: 05_File_Version_Control_Gantt.md
stable_id_pattern: "^VER-\\d{3}$"
```

> Leaf blueprint owning unified Raft+RocksDB (9 CFs) MVCC namespace, 72-byte epoch-rotatable authenticated `EncodedHandle` & virtual xattrs, cross-inode `HFMB` v2 Merkle COW sharing (strict tree height `child.height < block.height <= 16`) & `O(changed*log N)` diffing, content-addressed `'HFVR'` v2 `VersionRecord` DAG with two-tier cold `'HFVH'` `VersionHistoryBlock` spill, O(1) lazy `OverlayDirInode` unified onto `cf_snapshots` `base_snapshot_id` (`100k`-file workspace forks), break-before-make `FILEWRITE` recall + branch CAS + `OpenVersionPin`, BLAKE3 `'HFGP'` v2 anti-resurrection GC, inode/version-aware quota accounting, bit-63 `.hfs/` FUSE shadow tree + `FICLONE` + SWE-bench/32-agent rollout workflows, and Community `v2.0 -> HFS-E-0001`/`HFS-E-0013` WORM dry-run certification.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `sec`); consumes cross-domain capabilities exclusively via `plt#PLT-011` dependency-inversion ports (`0` sibling leaf links).

## Goal

Deliver production-grade, zero-write-hole, content-addressed **File Version Control** and **O(1) lazy COW agent-workspace branching/rollback** natively inside HarnessFS's single metadata Raft+RocksDB (9-CF) state machine and immutable extent/locator architecture, gated behind `kFileVersionControlFeature = 1ULL << 1U` (`specs/wire_and_ports_v2.md`) with zero extra daemons, zero shipped Python, and bounded Raft metadata memory.

## Checklist

- [ ] [VER-001] Unified Raft+RocksDB (9-CF) MVCC Inode, Dentry, Topology, Lazy `OverlayDirInode` Core & `HFS-C-0016` Cleanup
  - layer: L3
  - depends_on: [plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/namespace/core/, src/namespace/topology/, src/client/namespace_backend/, include/harnessfs/namespace/core/, include/harnessfs/namespace/topology/, tests/cpp/namespace/core/, tests/cpp/namespace/topology/, verify/gates/VER-001.sh
  - oracle: verify/gates/VER-001.sh
  - tier: T0
  - budget: loc<4600
  - est_loc: 3500
  - estimate_basis: merges src/namespace/{core,topology} (881+1503=2384 nloc) + removal of src/client/namespace_backend/HFS-C-0016.cc (131 nloc) + pinned RocksDB 9-CF MetadataStateMachinePort + OverlayDirInode & renameat2 cycle check (~3500 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX, EXT-BLAKE3]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, cluster-core-types, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-ARCH-06, AUD-SEC-04, AUD-VER-01]
  - deliverables: Implement `MetadataStateMachinePort` (`PLT-011`) backed by the single pinned RocksDB instance with all **9 explicit Column Families** (`cf_inodes`, `cf_dentries`, `cf_overlays`, `cf_versions_hot`, `cf_version_refs`, `cf_open_pins`, `cf_snapshots`, `cf_quota_ledger`, `cf_cluster_security`, per `specs/wire_and_ports_v2.md` §3) unifying `MvccNamespace` and `Topology` and eliminating full-state blob rewrite on every mutation; cleanly delete `src/client/namespace_backend/HFS-C-0016.cc` and its cross-directory target inside `src/namespace/core/hfs-module.cmake` atomically; extend canonical `Inode` (`1..2^62-1`) with `manifest_root`, `head_version_id`, `history_chain_root`, `data_generation`, `retention_policy_id`, `retained_version_count`, timestamps, mode/uid/gid, xattrs, and ACLs; enforce `is_descendant_or_self` directory-cycle prevention and dir/non-dir compatibility in `renameat2` (`NOREPLACE`/`EXCHANGE`); implement **`OverlayDirInode`** (`specs/wire_and_ports_v2.md` §4, `C2-D01..D04`) unified onto internal `base_snapshot_id` in `cf_snapshots`, using **zero-write-on-read injective `01 | overlay_slot:20 | lower_identity:42` `st_ino` packing** (`0` Raft writes on cold `lookup`/`stat`/`readdir`, `0%` collision across 10M files x 1,000 overlays, mutation-only copy-up decoupling `backing_ino` from unchanged `exposed_ino`), handling lower-dir `rename` via O(1) child redirect + whiteout, and collapsing only `<= 512 KiB` sparse deltas at `depth == 16` (`ELOOP` above cap).
  - verification: `rename("a", "a/b")` rejected with `EINVAL`; `open-after-unlink` pins persist across restarts; post-fork mutation to `base_dir` never leaks into live overlay; cold read-only `stat`/`find` issues `0` per-entry Raft mutations; copy-up and intra-fork hardlink preserve identical `exposed_ino`; lower-dir rename executes in `O(1)`; `depth == 16` sparse collapse stays `<= 512 KiB`; incremental commit latency `< 100 us`.

- [ ] [VER-008] Authenticated 72-Byte Epoch-Rotatable `EncodedHandle` HMAC (HKDF Domain Subkeys) & Virtual `user.hfs.version.*` Xattrs
  - layer: L3
  - depends_on: [VER-001, plt#PLT-001, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/namespace/directory/, src/namespace/attributes/, src/namespace/handles/, include/harnessfs/namespace/directory/, include/harnessfs/namespace/attributes/, include/harnessfs/namespace/handles/, tests/cpp/namespace/directory/, verify/gates/VER-008.sh
  - oracle: verify/gates/VER-008.sh
  - tier: T0
  - budget: loc<3500
  - est_loc: 2050
  - estimate_basis: src/namespace/{directory,attributes,handles} (879+119+149=1147 nloc) + 72B LE EncodedHandle HKDF domain subkeys, dual-active key_epoch rotation & virtual xattr tests (~2050 changed LOC)
  - canon: [EXT-POSIX, EXT-ED25519, HFS-SPEC]
  - capability: [crypto-primitives, cluster-core-types, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-SEC-09, AUD-VER-06]
  - deliverables: Adopt canonical 72-byte little-endian `EncodedHandle{cluster_id:16, key_epoch:u64, ino:u64, generation:u64, hmac_sha256:32}` (`PLT-006`, `specs/wire_and_ports_v2.md` §2) with HKDF-SHA-256 domain-separated subkeys (`"HFS-FH-v2"` for `FileHandle`, `"HFS-DC-v2"` for `DirectoryCookie`, `"HFS-DR-v2"` for `DirectoryReceipt`) and dual-active-key online rotation (`HFSC` `rotate_handle_key` persisted in `cf_cluster_security`), replacing public-keyed FNV-1a cookies/receipts (`directory.cc:517-536`); extend `attributes.cc` to serve virtual read-only `user.hfs.version.{head,parent,origin,count,policy,tags}` alongside `user.*` and validated `system.posix_acl_*`.
  - verification: Forged `FileHandle` or cross-domain cookie-as-handle substitution rejected; online `rotate_handle_key` transitions cleanly across epochs; virtual `user.hfs.version.*` xattrs return accurate read-only values and reject unauthorized writes (`EACCES`/`EROFS`).

- [ ] [VER-002] Cross-Inode `HFMB` v2 Merkle COW Sharing (Strict Height `<= 16`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication
  - layer: L3
  - depends_on: [VER-001, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/manifest/, include/harnessfs/manifest/, src/file/, include/harnessfs/file/, tests/cpp/manifest/, tests/cpp/file/, verify/gates/VER-002.sh
  - oracle: verify/gates/VER-002.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 3900
  - estimate_basis: src/manifest+inc (1067 nloc) + src/file+inc (2658 nloc) unified onto disk-backed HFMB v2 implementing PLT-011 MetadataStateMachinePort::ManifestReader + cross-inode fork & Merkle diff tests (~3900 changed LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, HFS-COMPAT]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-ARCH-05, AUD-PERF-11, AUD-HA-06, AUD-VER-01, AUD-VER-02]
  - deliverables: Implement `MetadataStateMachinePort::ManifestReader` view (`PLT-011`) and little-endian `HFMB` v2 (`kFileVersionControlFeature`, `specs/wire_and_ports_v2.md` §2), replacing fragile `child.generation != block.generation` and `child.block_index == block.block_index` (`manifest.cc:145,150,568`) with **`child.object_id != self_object_id` + strict tree-height monotonicity (`uint8_t height`: leaf=0, `child.height < block.height <= 16`) + sorted non-overlapping byte ranges** (zero write-time `created_raft_sequence` chicken-and-egg flaw!) so cross-inode COW forks where `source.data_generation (100) >> fork.data_generation (2)` share subtrees in `O(log N)` cleanly! Retire duplicate flat `'HFSM'` `file::core::Manifest` and wire `MutationCoordinator`/`DurabilityCoordinator` directly onto disk-backed `ManifestStore` via `StorageTargetPort` + `CapabilityAuthPort` (`PLT-011`), with staging abort/lease-expiry eviction, `O(log B)` receipt indexing, cached verified blocks (zero redundant decode+re-encode+BLAKE3 on `read_inode()`), `O(log L)` binary-search extent lookup, historical `read(inode, version_id, offset, len)`, and content-addressed `diff_manifests(root_a, root_b)` skipping identical BLAKE3 subtrees in `O(1)`.
  - verification: Cross-inode COW-fork test where File A (`data_generation=100`) is forked to File B (`data_generation=1`) and File B overwrites 4 KiB (`data_generation=2`) writes `<= O(log N)` new `ManifestBlock`s with `0` `noncanonical` errors; cyclic/equal-height block rejected; `diff_manifests` on 10 GiB file with 2 changed extents reads `O(log N)` manifest blocks and `0` data bytes; `record_receipt()` over 10k blocks `< 10 us`; crashed staged write frees `pending_inodes` on lease expiry.

- [ ] [VER-003] Two-Tier Content-Addressed `'HFVR'` v2 `VersionCatalog`, O(1) Lazy `100k`-File `cow_fork_tree`, `FILEWRITE`-Safe Rollback & Branch CAS, & Unified RocksDB `SnapshotCatalog`
  - layer: L3
  - depends_on: [VER-001, VER-002, plt#PLT-001, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/versioning/, include/harnessfs/versioning/, src/snapshot/, include/harnessfs/snapshot/, tests/cpp/versioning/, tests/cpp/snapshot/, verify/gates/VER-003.sh
  - oracle: verify/gates/VER-003.sh
  - tier: T0
  - budget: loc<4800
  - est_loc: 4200
  - estimate_basis: new src/versioning + inc (~2600 nloc) + rebuilt src/snapshot + inc (1194 nloc) strictly on unified RocksDB 9-CF state machine + two-tier cold HFVH spill, 100k-file lazy overlay, FILEWRITE recall/CAS & hardlink tests (~4200 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, EXT-BLAKE3]
  - capability: [crypto-primitives, format-schema-v2, platform-di-ports]
  - resolves: [AUD-VER-01, AUD-VER-03, AUD-AGENT-01, AUD-AGENT-02]
  - deliverables: Implement `VersionCatalog` and `SnapshotCatalog` strictly inside the unified RocksDB 9-CF metadata state machine (`cf_snapshots`, `cf_versions_hot`, `cf_version_refs`, `cf_open_pins`; zero second `hfs_wal` or `'HFSJ'` dual-persistence drift per `specs/wire_and_ports_v2.md` §2-§4), gated by `kFileVersionControlFeature = 1ULL << 1U`, using 236-byte fixed little-endian `'HFVR'` v2 (`version_id = BLAKE3("HFVR-ID-v2\0" || payload[0..236])`, keeping mutable `label_count`/`pin_count` strictly in `cf_version_refs`/`cf_open_pins`) and **Two-Tier Version History Storage** (hot head + last `K=16` versions + refs/pins in RocksDB CFs; cold history `> K` spilled into immutable REP2/REP3 `'HFVH'` `VersionHistoryBlock` objects anchored by 32-byte `history_chain_root`, keeping Raft memory strictly `O(inodes + active_pins)` even under 50M auto-versions!); implement:
    - **Monotonic rollback (`restore_version`)** executing break-before-make `FILEWRITE` lease recall + `DATA`/`IATTR` invalidation + mandatory `expected_head_version_id` CAS, appending a new `VersionRecord` with `data_generation + 1`, `parent = old_head`, `origin = target`, `manifest_root = target.manifest_root` in `O(1)`;
    - **O(1) COW file fork (`cow_fork_file`)** & **O(1) lazy `cow_fork_tree`** (`<= 512 B` Raft entry pinning an internal `base_snapshot_id` in `cf_snapshots` + creating `OverlayDirInode`, optional `--flush` `FILEWRITE` recall);
    - **Named `VersionRef`s** (immutable `tag`s; movable `branch`es requiring `expected_old_version_id` CAS on `branch_move` and `FILEWRITE` recall on `checkout`);
    - **Inheritable `VersionRetentionPolicy`** (`mode`, `min_interval_ms` coalescing, `max_versions`, `max_age_seconds`, `max_retained_bytes`, `archive_on_unlink` triggered ONLY on `nlink: 1 -> 0` under `<last_parent>/.hfs/deleted/<name>@<seq>`, never on intermediate hardlink unlinks);
    - **Session-bound `OpenVersionPin{session_id, inode, version_id}`** (`HFSC` `open_version_pin`/`release_version_pin`) released on `close()` or session tombstone/fence;
    - Rebuild `SnapshotCatalog` in `cf_snapshots` fixing tombstone leak (`snapshot.cc:476`), 128 MiB journal wedge (`482-501`), `O(K*V*B)` scan (`898-912` via secondary extent/block refcount index), `UINT64_MAX` wrap (`976`), hardcoded `2..4` check (`219`), and adding `list_snapshots()`.
  - verification: `cow_fork_tree` on a **100,000-file repository** commits in `< 5 ms` with `<= 1 KiB` Raft command payload and `0` payload bytes copied; 1M auto-version churn spills cleanly to `'HFVH'` blocks with bounded RocksDB RSS; concurrent writer vs `restore_version`/`checkout` enforces break-before-make `FILEWRITE` recall; concurrent `branch_move` CAS rejects stale `expected_old_version_id`; hardlink `nlink 2->1` does not archive; `UINT64_MAX` wrap test passes.

- [ ] [VER-004] Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFGP'` v2, 6 `ReferenceFence`s, Joint-Consensus Quorum & Anti-Resurrection)
  - layer: L3
  - depends_on: [VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/gc/proof/, include/harnessfs/gc/proof/, tests/cpp/gc/proof/, verify/gates/VER-004.sh
  - oracle: verify/gates/VER-004.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/gc/proof+inc (1090 nloc) + concrete RaftLogPort/StorageTargetPort wiring + BLAKE3 HFGP v2 (6 ReferenceFences) & anti-resurrection fuzz tests (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-RAFT, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-VER-04, AUD-HA-06]
  - deliverables: Upgrade `gc::proof::Coordinator` to BLAKE3-256 (`hfs_crypto`, replacing 4-lane FNV-1a `DigestBuilder` at `proof.cc:55-90`) and little-endian framed **`'HFGP'` v2.0** (`specs/wire_and_ports_v2.md` §2, retaining read-only 8-byte `{'H','F','S','G','C','P',1,0}` v1 decoder) with **6** explicit `ReferenceFence`s (`snapshots` [automatically covering active `OverlayDirInode` `base_snapshot_id`s with zero redundant fence!], `open_pins`, `open_version_pins`, `directory_versions`, `file_versions` [hot + cold `'HFVH'` blocks], and `manifests_and_locators`); enforce the **Anti-Resurrection Invariant** inside metadata Raft (`restore_version`/`cow_fork` only succeeds if source `VersionRecord` is unpruned; tombstones minted strictly after the last referring `VersionRecord` is pruned); support `C_old,new` joint-consensus quorum verification via `RaftLogPort::QuorumProver` (`PLT-011`); wire `DeletionTarget` through `StorageTargetPort::erase()` + `MetricsAndBudgetPort::BackgroundSchedulerBudget` (`PLT-011`); make `resume()` of `authorized` intents idempotently honor persisted authorizations.
  - verification: Adversarial GC race test running concurrent overwrites, rollbacks, 100k-file lazy overlays, open historical fds + client crashes, retention prunes, snapshots, restarts, and `C_old,new` joint consensus proves `0` reachable extents/history-blocks deleted, `0` tombstoned extents resurrected, and `100%` of pruned unreferenced extents + PG locator entries reclaimed after grace expiry.

- [ ] [VER-005] Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection
  - layer: L3
  - depends_on: [VER-001, VER-003, VER-004, plt#PLT-002, plt#PLT-011]
  - owned_paths: src/namespace/quota/, include/harnessfs/namespace/quota/, src/namespace/quota_integration/, src/quota/, include/harnessfs/quota/, tests/cpp/quota/, verify/gates/VER-005.sh
  - oracle: verify/gates/VER-005.sh
  - tier: T0
  - budget: loc<4200
  - est_loc: 3100
  - estimate_basis: src/namespace/quota+inc (1120 nloc) + quota_integration (35 nloc) + src/quota+inc (962 nloc) decoupled from client_statfs via PLT-011 MetricsAndBudgetPort::QuotaReserve + delta charging tests (~3100 changed LOC)
  - canon: [HFS-SPEC, EXT-POSIX]
  - capability: [durable-wal-engine, platform-di-ports]
  - resolves: [AUD-VER-05, AUD-HA-08, AUD-ARCH-06]
  - deliverables: Implement `MetricsAndBudgetPort::QuotaReserve` (`PLT-011`) breaking `quota_admission -> client_statfs` leaf link; fix `NamespaceLedger` (`namespace/quota/quota.cc:366-388,423-430`) persisted in RocksDB `cf_quota_ledger` to charge quota by unique inode + retained version delta extents (never iterating `dentries`), eliminating hard-link double counting and open-unlinked evasion; separate `live_logical_bytes`, `live_raw_bytes`, and `version_retained_raw_bytes`; charge COW file/workspace forks ONLY for newly staged unique delta extents (`10 GiB` fork does NOT charge `20 GiB`); block `reclaim_unlinked()` while any snapshot/version/open-version-pin/overlay/unlink-archive holds the inode; persist node-local `quota::admission` reservations via `hfs_wal`, prune completed `writes`/`reclaims` maps, reconcile in-flight `held` reservations on `replace_quota()`, and include `version_retained_raw_bytes` in device `used_bytes` so versioning NEVER encroaches on `urgent_repair_reserve_bytes` or `kCriticalPercent = 90%`; delete `src/namespace/quota_integration/HFS-C-0084.cc`.
  - verification: Hard-linked file counts once; open-unlinked file remains charged until closed & unpinned; 10 GiB COW fork increases `raw_bytes` by `< 1 MiB`; filling to 90% sheds oldest unpinned auto-versions or returns `ENOSPC` while keeping `urgent_repair_reserve_bytes` 100% intact; `replace_quota()` mid-write cannot breach lowered limit.

- [ ] [VER-006] Bit-63 Collision-Free `.hfs/` FUSE Shadow Tree & `FICLONE`/`copy_file_range` Zero-Copy Hook
  - layer: L4
  - depends_on: [VER-001, VER-002, VER-003, VER-004, VER-005, VER-008, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/version_shadow/, include/harnessfs/versioning/shadow_hook.hpp, tests/posix/, verify/gates/VER-006.sh
  - oracle: verify/gates/VER-006.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: new src/client/version_shadow implementing VersionShadowHook (PLT-006) + bit-63 virtual inode encoding + FICLONE/copy_file_range + in-process FUSE-hook POSIX tests (~2600 non-blank LOC)
  - canon: [EXT-FUSE, EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types, platform-di-ports]
  - resolves: [AUD-VER-06, AUD-AGENT-01]
  - deliverables: Implement `VersionShadowHook` (`PLT-006`) exposing the reserved hidden `.hfs/` virtual read-only namespace (omitted from ordinary `readdir()` so `find`/`tar`/`git`/`rsync` never recurse; reachable via explicit `lookup(".hfs")`): `<dir>/.hfs/versions/<file>/{<gen>,id-<short>,@latest,tags/<tag>,branches/<branch>}`, `<dir>/.hfs/deleted/<file>@<seq>`, and `<mount>/.hfs/snapshots/<snap>/...` using **bit-63 collision-free virtual inode encoding** (`specs/verification_and_handoff_v2.md` §3.2: real inodes `0 < ino < 2^63`, virtual inodes `bit63=1`, `kind:3`, `60-bit BLAKE3` hash with `cf_overlays` reverse map, read-only `EROFS`) and session-bound `OpenVersionPin`s; wire `ioctl(FICLONE/FICLONERANGE)` and `copy_file_range` to O(1) `cow_fork_file` so `cp --reflink=auto` and Python `os.copy_file_range` transparently zero-copy clone. (Full live mounted `hfsd` + `hfs --json` 32-agent rollout E2E runs in `VER-007` at L5 after `PLT-009` & `PLT-012`.)
  - verification: In-process `VersionShadowHook` & POSIX unit harness proves `readdir` omits `.hfs/`, explicit `lookup(".hfs")` resolves historical bytes + pins against concurrent prune, bit-63 virtual inodes never collide with real inodes and reject writes with `EROFS`, and `FICLONE`/`copy_file_range` zero-copy clones in `O(1)` (`T0`).

- [ ] [VER-007] Live 32-Agent SWE-Bench Rollout, Rust Model Trace Conformance, Versioned DR/Upgrade & `HFS-E-0001`/`HFS-E-0013` Promotion Gate
  - layer: L5
  - depends_on: [VER-003, VER-004, VER-005, VER-006, plt#PLT-004, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: Docs/refactor/specs/file_versioning_invariants.md, tests/cpp/versioning/e2e/, verify/gates/VER-007.sh
  - oracle: verify/gates/VER-007.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2700
  - estimate_basis: live mounted hfsd+hfs 32-agent SWE-bench workflow + versioning crash/GC/quota/DR/upgrade conformance + signed Community v2.0->HFS-E-0001 capsule & HFS-E-0013 WORM ABI v2 dry-run (~2700 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP, B3-V33]
  - capability: [cluster-test-harness, ffi-abi-v2, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-VERIF-03, AUD-VER-06, AUD-AGENT-01, AUD-AGENT-02]
  - deliverables: Certify live mounted `hfsd` (`PLT-009`) + `hfs --json` (`PLT-012`) concrete AI-agent harness E2E workflows per `specs/verification_and_handoff_v2.md` §3.3 (zero extra daemons, zero shipped Python: 100k-file Git mirror + shared `ccache`, 32 concurrent `cow_fork_tree` sandboxes, `< 10 ms` failed-rollout rollback with preserved lineage, `O(changed*log N)` JSON Merkle diff & winning-branch promotion); certify live C++ `hfsd` versioning & lazy-overlay traces against extended Rust `model/publication` & `model/namespace`; verify rolling upgrade activation of `kFileVersionControlFeature = 1ULL << 1U` (pre-feature-commit v2.0 node at mask `0x01` fails closed with `unsupported_feature` on v2 records until quorum `commit_format_feature` flips `0x0F`); verify versioned backup export (`--history=all|pinned|head` with BLAKE3 cross-version dedup) and byte-exact DR restore preserving `VersionId`s, tags, and lineage; run the signed Community `v2.0 -> HFS-E-0001` Promotion Capsule dry-run + `HFS-E-0013` WORM/legal-hold C11 ABI v2 retention hook test (`specs/verification_and_handoff_v2.md` §4).
  - verification: 32 parallel mounted agent sandboxes pass isolation & `< 10 ms` fork/rollback latency gates; 10,000 live crash+GC+fork+rollback+DR+upgrade ops show `0` Rust model divergences, `0` leaked extents, `100%` DR lineage preservation, and passing `HFS-E-0001`/`HFS-E-0013` dry-run (`T1`).

- [ ] [VER-009] Wave-6 Atomic `CertifiedRootTxnV2` Engine & 9-CF Typed Binary Prefix Projections (`0x40..0x48`)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, VER-001, VER-005]
  - owned_paths: src/namespace/core/w6/, include/harnessfs/namespace/core/w6/, tests/cpp/namespace/core/w6/, verify/gates/VER-009.sh
  - oracle: verify/gates/VER-009.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3350
  - estimate_basis: Wave-6 MetadataStateMachinePort subinterface implementing all-or-none CertifiedRootTxnV2 CAS, authority_scope namespaces & binary 0x40..0x48 RocksDB CF projections (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement the Wave-6 `MetadataStateMachinePort` subinterface (`PLT-013`) executing all-or-none atomic `CertifiedRootTxnV2` compare-and-swap transitions (with deterministic apply, zero network I/O, idempotent `(client_uuid, request_sequence)` replay, and `authority_scope` isolation across `CANONICAL` vs `RECOVERY_FORK_ONLY`); store repository refs, `GitObjectBindingV2`, MR/review/train/CI/outbox projections strictly in existing RocksDB 9 CFs using binary length-prefixed keys `0x40..0x48` (`specs/wire_and_ports_v2.md` §3).
  - verification: Concurrent stale-root CAS, partial-ref batch failure, crash-and-replay idempotency, and cross-scope write rejection tests pass with `0` torn refsets (`T0`).

- [ ] [VER-010] Wave-6 `HFGP` v2.1 (+128 B) Typed-Root Anti-Resurrection GC, Cross-Scope Protection & Deduplicated Repository Quota
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, VER-004, VER-005, VER-009]
  - owned_paths: src/gc/proof/w6/, src/quota/w6/, tests/cpp/gc/proof/w6/, verify/gates/VER-010.sh
  - oracle: verify/gates/VER-010.sh
  - tier: T1
  - budget: loc<4500
  - est_loc: 3100
  - estimate_basis: HFGP v2.1 (+128 B fixed extension, 6 typed fence roots, strict mask equality, root-publication write barrier) + deduplicated repo/artifact quota accounting (~3100 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-GIT]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, authority-scopes]
  - deliverables: Implement `'HFGP'` v2.1 (`specs/wire_and_ports_v2.md` §2: +128 B fixed extension binding `required_features`, `cluster_uuid`, `authority_scope_id`, `tombstone_seq`, `authority_config_digest`, and 6 typed fence roots `D_0..D_5`); enforce MVCC frozen-sequence background marking + root-publication write barrier covering `R_refs U R_MR U R_train U R_workspace U R_recovery U R_pins U R_retention` without synchronous `O(N)` refcount walks; reject legacy v2.0 deletion authorizations once Wave-6 features activate; forbid recovery islands from authorizing deletion of parent-owned extents; charge deduplicated `BlobCID`, artifact, and staging bytes in `cf_quota_ledger` preserving the 90% repair reserve.
  - verification: Adversarial concurrent GC+fetch+MR+workspace+recovery-fork race suite proves `0` reachable objects deleted, `0` tombstone resurrections, `0` v2.0 proofs accepted post-activation, and `0` cross-scope parent deletions (`T1`).

- [ ] [VER-011] Wave-6 Repository Lower-Tree `01:20:42` Identity Resolver, `RepositoryWorkspaceV2` & `.hfs/repository/` Virtual Views
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, VER-003, VER-006, VER-009]
  - owned_paths: src/versioning/w6/, src/client/version_shadow/w6/, tests/cpp/versioning/w6/, verify/gates/VER-011.sh
  - oracle: verify/gates/VER-011.sh
  - tier: T1
  - budget: loc<4400
  - est_loc: 3000
  - estimate_basis: HFDT cumulative-entry-rank injective lower-tree resolver + RepositoryWorkspaceV2 + kind=6 .hfs/repository/* bit-63 virtual views & 10M x 1000 collision/zero-write tests (~3000 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX, EXT-GIT]
  - capability: [cluster-core-types, platform-di-ports, authority-scopes]
  - deliverables: Extend `OverlayDirInode` and `VersionShadowHook` with a typed repository lower-tree resolver computing deterministic 42-bit occurrence ranks directly from immutable `HFDT` `subtree_entries` counts (distinguishing identical-`BlobCID` independent files from hardlinks, issuing `0` Raft writes on cold `lookup`/`stat`/`readdir`, preserving `exposed_ino` across mutation-only copy-up, enforcing strict slot-reuse fencing); expose bit-63 `kind=6` read-only `.hfs/repository/{refs,commits,merge-requests,checks,artifacts,recovery}` views.
  - verification: 10M-file base x 1,000 concurrent overlays stress test confirms `0` per-entry Raft writes on cold traversal, `0` `st_ino` collisions, `0` copy-up/post-restart `st_ino` changes, and `0` stale-generation handle acceptances (`T1`).

## Decisions

- DECIDE hfmb_v2_cross_inode_acyclicity=strict_tree_height_le_16_plus_non_overlapping_ranges because comparing per-inode `data_generation` rejects cross-inode COW forks whenever `source.data_generation > fork.data_generation`, and adding `created_raft_sequence` causes a pre-Raft serialization chicken-and-egg flaw (`GRILL-R3-06`); strict tree height (`leaf=0`, `child.height < block.height <= 16`) guarantees DAG acyclicity mathematically at write time (`specs/wire_and_ports_v2.md` §2).
- DECIDE cow_fork_tree_scalability=snapshot_unified_lazy_overlay_dir_inode_depth_16 because eager cloning of a 100k-file repo violates `kMaximumRaftCommandBody = 1 MiB`; pinning an internal `base_snapshot_id` in `cf_snapshots` isolates post-fork base mutations, eliminates a redundant `overlay_bases` GC fence, persists stable `(overlay_root_ino, lower_ino)->forked_ino` mappings, and keeps `depth == 16` collapse strictly `<= 512 KiB` (`specs/wire_and_ports_v2.md` §4).
- DECIDE version_history_storage=two_tier_hot_rocksdb_9cf_cold_hfvh_blocks because storing 50M auto-versions directly inside metadata Raft RAM violates Design Spec §5, and mixing RocksDB with a second `hfs_wal`/`'HFSJ'` causes dual-persistence drift (`GRILL-R3-09`); unifying metadata in RocksDB 9 CFs (`K=16` hot) + REP2/REP3 `'HFVH'` cold blocks keeps Raft memory `O(inodes + active_pins)`.
- DECIDE rollback_concurrency_safety=filewrite_recall_plus_head_cas_plus_open_version_pin because concurrent active writers, branch moves, and open historical-version fds require break-before-make `FILEWRITE` recall, `expected_head_version_id` / `expected_old_version_id` CAS, and session-bound Raft `OpenVersionPin`s to remain linearizable and crash-safe.
