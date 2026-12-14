# HarnessFS v2 First-Class File Version Control, MVCC & Agent Workspaces Blueprint

```yaml
blueprint_id: ver
role: leaf
same_name_gantt: 05_File_Version_Control_Gantt.md
stable_id_pattern: "^VER-\\d{3}$"
```

> Leaf blueprint owning unified Raft+RocksDB (9 CFs) MVCC namespace, 72-byte epoch-rotatable authenticated `EncodedHandle` & virtual xattrs, cross-inode `HFMB` v2 Merkle COW sharing (strict tree height `child.height < block.height <= 16`) & `O(changed*log N)` diffing, content-addressed `'HFVR'` v2 `VersionRecord` DAG with two-tier cold `'HFVH'` `VersionHistoryBlock` spill, O(1) lazy `OverlayDirInode` unified onto `cf_snapshots` `base_snapshot_id` (`100k`-file workspace forks), break-before-make `FILEWRITE` recall + branch CAS + `OpenVersionPin`, BLAKE3 `'HFGP'` v2 anti-resurrection GC, inode/version-aware quota accounting, bit-63 `.hfs/` FUSE shadow tree + `FICLONE` + SWE-bench/32-agent rollout workflows, and Community `v2.0 -> HFS-E-0001`/`HFS-E-0013` WORM dry-run certification.
> Strictly disjoint from sibling leaves (`ha`, `perf`, `sec`, `git`, `raid`); consumes cross-domain capabilities exclusively via `plt#PLT-011`/`plt#PLT-013` dependency-inversion ports (`0` sibling leaf links).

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
  - deliverables: Implement `MetadataStateMachinePort` (`PLT-011`) backed by the single pinned RocksDB instance with all **9 explicit Column Families** (`specs/wire_and_ports_v2.md` §3) unifying `MvccNamespace` and `Topology` and eliminating full-state blob rewrite; delete `src/client/namespace_backend/HFS-C-0016.cc` and its cross-directory target inside `src/namespace/core/hfs-module.cmake` atomically; enforce three-predicate inode partition (`is_canonical`: `1..2^62-1`, never setting bit 62/63; `is_overlay_exposed`: `01:slot:20:lower_id:42`; `is_virtual`: bit 63) and run `.hfs` preflight conflict scan on upgrade (`V21-GRILL-R2-39`); extend canonical `Inode` with `manifest_root`, `head_version_id`, `history_chain_root`, `data_generation`, `retention_policy_id`, `retained_version_count`, timestamps, mode/uid/gid, xattrs, and ACLs; enforce `is_descendant_or_self` directory-cycle prevention in `renameat2`; implement **`OverlayDirInode`** (`specs/wire_and_ports_v2.md` §4, `C2-D01..D04`, `V21-GRILL-R2-33/34/37`) persisting immutable `(slot_id, slot_generation, base_snapshot_id, resolver_kind, identity_index_root)`, zero Raft writes on `lookup`/`stat`/`readdir` and already-pinned opens (acquiring durable pin before unprotected historical/unlink-sensitive opens!), mutation-only copy-up preserving `exposed_ino` and persisted checked monotonic non-zero `exposed_generation` (`V21-GRILL-R3-C12`), O(1) lower-dir rename redirect, and `<= 512 KiB` sparse collapse at `depth == 16`.
  - verification: `rename("a", "a/b")` rejected (`EINVAL`); `open-after-unlink` pins persist; post-fork mutation to `base_dir` never leaks into overlay; cold `stat`/`find` issues `0` Raft writes; copy-up and hardlinks preserve identical `exposed_ino` & `exposed_generation`; reused slot rejects stale handles; `.hfs` upgrade conflict scan catches pre-existing `.hfs`; incremental commit `< 100 us`.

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
  - verification: `cow_fork_tree` on a **100,000-file repository** commits in `< 5 ms` with `<= 512 B` Raft command body (`V21-GRILL-R2-40`) and `0` payload bytes copied; 1M auto-version churn spills cleanly to `'HFVH'` blocks with bounded RocksDB RSS; concurrent writer vs `restore_version`/`checkout` enforces break-before-make `FILEWRITE` recall; concurrent `branch_move` CAS rejects stale `expected_old_version_id`; hardlink `nlink 2->1` does not archive; `UINT64_MAX` wrap test passes.

- [ ] [VER-004] Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFGP'` v2, 6 `ReferenceFence`s, Tagged `QuorumCert` & Anti-Resurrection)
  - layer: L3
  - depends_on: [VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]
  - owned_paths: src/gc/proof/, include/harnessfs/gc/proof/, tests/cpp/gc/proof/, verify/gates/VER-004.sh
  - oracle: verify/gates/VER-004.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: src/gc/proof+inc (1090 nloc) + concrete RaftLogPort/StorageTargetPort wiring + BLAKE3 HFGP v2 (6 ReferenceFences + tagged QuorumCert binding cluster_uuid/tombstone_seq) & anti-resurrection fuzz tests (~2600 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-RAFT, EXT-ED25519]
  - capability: [crypto-primitives, durable-wal-engine, format-schema-v2, platform-di-ports]
  - resolves: [AUD-VER-04, AUD-HA-06]
  - deliverables: Upgrade `gc::proof::Coordinator` to BLAKE3-256 (`hfs_crypto`) and little-endian framed **`'HFGP'` v2.0** (`192 B` fixed payload + tagged `QuorumCert` explicitly binding `cluster_uuid`, `membership_digest`, `tombstone_seq`, and separate `C_old`/`C_new` joint-consensus checks per `V21-GRILL-R2-27/28`, retaining read-only 8-byte `'HFSGCP'` v1 decoder) with **6** explicit `ReferenceFence`s (`snapshots`, `open_pins`, `open_version_pins`, `directory_versions`, `file_versions`, `manifests_and_locators`); enforce the **Anti-Resurrection Invariant** inside metadata Raft; wire `DeletionTarget` through `StorageTargetPort::erase()` + `MetricsAndBudgetPort::BackgroundSchedulerBudget`; make `resume()` honor persisted authorized intents under matching committed feature mask (supporting clean activation drain when upgrading to `HFGP` v2.1, `V21-GRILL-R2-44`).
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

- [ ] [VER-006] Bit-63 Bounded-Table `.hfs/` FUSE Shadow Tree & Whole/Range-Splicing `FICLONE`/`copy_file_range` Hook
  - layer: L4
  - depends_on: [VER-001, VER-002, VER-003, VER-004, VER-005, VER-008, plt#PLT-006, plt#PLT-011]
  - owned_paths: src/client/version_shadow/, include/harnessfs/versioning/shadow_hook.hpp, tests/posix/, verify/gates/VER-006.sh
  - oracle: verify/gates/VER-006.sh
  - tier: T0
  - budget: loc<3800
  - est_loc: 2600
  - estimate_basis: new src/client/version_shadow implementing VersionShadowHook (PLT-006) + bounded per-mount virtual inode table + whole-file COW & manifest range-splicing copy_file_range + in-process FUSE-hook tests (~2600 non-blank LOC)
  - canon: [EXT-FUSE, EXT-POSIX, HFS-SPEC]
  - capability: [cluster-core-types, platform-di-ports]
  - resolves: [AUD-VER-06, AUD-AGENT-01]
  - deliverables: Implement `VersionShadowHook` (`PLT-006`) strictly honoring the three-predicate inode partition (`is_canonical`: `1..2^62-1`, `is_overlay_exposed`: `2^62..2^63-1`, `is_virtual`: `2^63..2^64-1`, `V21-GRILL-R2-31`), exposing hidden read-only `.hfs/` views (`<dir>/.hfs/versions/<file>/...`, `<dir>/.hfs/deleted/<file>@<seq>`, `<mount>/.hfs/snapshots/<snap>/...`) via a **bounded per-mount in-memory virtual-node table** keyed by full canonical virtual identity with collision resolution & generation fencing (`0` persistent `cf_overlays` writes on virtual lookups! `V21-GRILL-R2-38`) and durable `OpenVersionPin` acquired BEFORE returning historical file handles (`V21-GRILL-R2-33`); wire whole-file `ioctl(FICLONE)` to O(1) `cow_fork_file` AND implement aligned `HFMB` manifest range-splicing + bounded boundary-copy fallback for partial `FICLONERANGE`/`copy_file_range` honoring offsets, EOF, sparse holes, and overlap rejection (`V21-GRILL-R2-41`).
  - verification: In-process `VersionShadowHook` & POSIX unit harness proves `readdir` omits `.hfs/`, explicit `lookup(".hfs")` resolves historical bytes + pins against prune with `0` `cf_overlays` writes, virtual inodes stay strictly `>= 2^63` (`EROFS` on writes), and whole-file `FICLONE` + partial offset/overlap/EOF `copy_file_range` pass cleanly (`T0`).

- [ ] [VER-007] Standalone Community 32-Agent Rollout, Rust Model Trace Conformance, Versioned DR/Upgrade & Neutral Retention-Hook Dry-Run Gate
  - layer: L5
  - depends_on: [VER-003, VER-004, VER-005, VER-006, plt#PLT-004, plt#PLT-005, plt#PLT-009, plt#PLT-012]
  - owned_paths: Docs/refactor/specs/file_versioning_invariants.md, tests/cpp/versioning/e2e/, verify/gates/VER-007.sh
  - oracle: verify/gates/VER-007.sh
  - tier: T1
  - budget: loc<3800
  - est_loc: 2700
  - estimate_basis: standalone Community live mounted hfsd+hfs 32-agent rollout (zero Wave-6 commands) + versioning crash/GC/quota/DR/upgrade conformance + neutral PLT-004 retention-hook compatibility dry-run (~2700 non-blank LOC)
  - canon: [HFS-SPEC, HFS-COMPAT, HFS-EBP, B3-V33]
  - capability: [cluster-test-harness, ffi-abi-v2, hfsd-binary-composition, unified-operator-cli]
  - resolves: [AUD-VERIF-03, AUD-VER-06, AUD-AGENT-01, AUD-AGENT-02]
  - deliverables: Certify live mounted `hfsd` (`PLT-009`) + `hfs --json` (`PLT-012`, `hfs.cli.v2`) standalone Community 32-agent workflow per `specs/verification_and_handoff_v2.md` §3.3 (**zero Wave-6 `hfs repo`/`hfs mr` commands**, `V21-GRILL-R2-96`!): 100k-file repo + shared `ccache`, 32 concurrent `cow_fork_tree` (`< 5 ms`, `<= 512 B` Raft body, `0` cold-lookup Raft writes), `< 10 ms` `hfs version rollback`, `hfs version diff --json` (`O(changed*log N)`); certify live C++ traces against Rust `model/publication` & `model/namespace`; verify rolling upgrade activation of `kFileVersionControlFeature` (`0x01 -> 0x0F`); verify versioned backup export & byte-exact DR restore preserving immutable `origin_cluster_uuid` & `VersionID`s (`V21-GRILL-R2-42`); run synthetic compatibility test against `PLT-004` neutral `hfs_retention_policy_v2` hook (`V21-GRILL-R2-85`).
  - verification: 32 parallel mounted Community sandboxes pass isolation & `< 5 ms` fork / `< 10 ms` rollback gates; 10,000 live crash+GC+fork+rollback+DR+upgrade ops show `0` Rust model divergences, `0` leaked extents, `100%` DR `VersionID` preservation, and passing neutral retention-hook compatibility test (`T1`).

- [ ] [VER-009] Wave-6 Atomic `CertifiedRootTxnV2` Engine (Raft-Embedded `ApplyBundle`, 5-Key Idempotency & 9-CF `0x40..0x48` Projections)
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-001, VER-005]
  - owned_paths: src/namespace/core/w6/, include/harnessfs/namespace/core/w6/, tests/cpp/namespace/core/w6/, verify/gates/VER-009.sh
  - oracle: verify/gates/VER-009.sh
  - tier: T0
  - budget: loc<4700
  - est_loc: 3350
  - estimate_basis: Wave-6 MetadataStateMachinePort subinterface implementing Raft-embedded ApplyBundle (<=256 RefUpdateV2, <=512 KiB under 1 MiB cap), 5-key idempotency, workspace-root pin contract & 0x40..0x48 projections (~3350 non-blank LOC)
  - canon: [HFS-SPEC, EXT-GIT, EXT-BLAKE3]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement Wave-6 `MetadataStateMachinePort` (`PLT-013`, `include/harnessfs/namespace/core/w6/`) applying `CertifiedRootTxnV2` (`312 B`) with canonical Raft-embedded **`ApplyBundle`** (`bundle_version=2`, sorted deduplicated projection/quota/pin deltas `<= 4,096` keys, `<= 512 KiB`, domain-separated `request_digest` covering every semantic byte, `V22-GRILL-R2-57`); enforce **Step-0 atomic 5-element idempotency** (`(authority_scope, session_incarnation, principal_id, client_uuid, request_sequence) -> (request_digest, committed_result)`, checked pre-precondition at ingress AND atomically first at deterministic Raft apply with snapshot-safe retention floor, `V22-GRILL-R2-58`); verify pre-certified zero-IO subtree auto-rebase `expected_current_root` CAS (`V22-GRILL-R2-56`); persist binary length-prefixed keys `0x40..0x48` in existing RocksDB 9 CFs.
  - verification: Concurrent stale-root CAS, lagging-follower zero-IO apply from Raft-embedded `ApplyBundle`, oversized-batch pre-stage rejection, 5-key divergent-payload idempotency rejection, and cross-cell write rejection pass with `0` torn refsets (`T0`).

- [ ] [VER-010] Wave-6 `HFGP` v2.1 (+128 B + Canonical `QuorumCertV21`), Full Root-Union & Restripe-Pin Recursive Barrier, Feature-Activation Drain & Repo Quota
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-004, VER-005, VER-009]
  - owned_paths: src/gc/proof/w6/, include/harnessfs/gc/proof/w6/, src/quota/w6/, tests/cpp/gc/proof/w6/, verify/gates/VER-010.sh
  - oracle: verify/gates/VER-010.sh
  - tier: T0
  - budget: loc<4550
  - est_loc: 3150
  - estimate_basis: HFGP v2.1 (320 B fixed + optional 56 B layout ext + self-contained 200B+81N QuorumCertV21), full typed root-union + HFPT restripe-root recursive dirty-root barrier, v2.0 delete-intent activation drain & standalone contract race tests (~3150 non-blank LOC)
  - canon: [HFS-SPEC, EXT-BLAKE3, EXT-GIT, EXT-PRODUCT]
  - capability: [format-schema-v2, platform-di-ports, certified-root-txn, product-raid-topology]
  - deliverables: Implement `'HFGP'` v2.1 (`include/harnessfs/gc/proof/w6/`, `specs/wire_and_ports_v2.md` §2: `320 B` fixed + zero-trust purpose-bound `QuorumCertV21`, strictly separating logical-object tombstones `purpose_tag=2` from physical-layout retirement `purpose_tag=6` binding `(cell_uuid, layout_digest, layout_epoch, device_incarnation)` so retiring source layouts after `RESTRIPE` never collides with target layouts sharing the same `object_id`/`VersionID`, `V22-GRILL-R2-23`!); use feature-neutral GC opcodes `0x0080..0x0082` mandated whenever `(committed_mask & 0x0E30ULL) != 0` (`V22-GRILL-R3-12`); implement the complete **6-slot numbered root-type registry (`D_0..D_5`, `V22-GRILL-R2-24`)** (`R_refs ∪ R_open_MRs ∪ R_merge_trains ∪ R_workspaces ∪ R_open_pins ∪ R_snapshots ∪ R_restripe_staging ∪ R_retention_and_migration_roots`, covering pending publication closures, CI artifacts, outbox payloads, backup pins, `HFPC` packed containers, and `HFPT` roots) with identical initial-scan & persisted dirty-root log coverage under ownership-scoped / cross-cell vector-watermark barriers (`V22-GRILL-R2-22`); drain/cancel/re-certify outstanding v2.0 delete intents via `0x0083` BEFORE committing Wave-6 bits; charge deduplicated repo/artifact bytes in `cf_quota_ledger` preserving 90% repair reserve.
  - verification: Standalone GC race contract suite (`T0`; full live workspace-vs-GC & restripe-vs-GC E2E in `GIT-015`/`HRAID-012` post-`PLT-016`) proves `0` reachable objects deleted, `0` tombstone resurrections, `0` v2.0 proofs accepted post-activation, and `0` premature last-source restripe deletions.

- [ ] [VER-011] Wave-6 Repository Lower-Tree `01:20:42` Identity Resolver, `RepositoryWorkspaceV2` & `.hfs/{repository,topology}/` Virtual Views
  - layer: L6
  - depends_on: [plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-003, VER-006, VER-009]
  - owned_paths: src/versioning/w6/, include/harnessfs/versioning/w6/, src/client/version_shadow/w6/, tests/cpp/versioning/w6/, verify/gates/VER-011.sh
  - oracle: verify/gates/VER-011.sh
  - tier: T0
  - budget: loc<4400
  - est_loc: 3000
  - estimate_basis: HFDT checked cumulative-rank 42-bit resolver (Git independent occurrences + optional native hardlink sidecar) + RepositoryWorkspaceV2 + kind=6 .hfs/{repository,topology}/* bounded virtual views & standalone 10M x 1000 tests (~3000 non-blank LOC)
  - canon: [HFS-SPEC, EXT-FUSE, EXT-POSIX, EXT-GIT, EXT-PRODUCT]
  - capability: [cluster-core-types, platform-di-ports, product-raid-topology]
  - deliverables: Implement `RepositoryWorkspaceV2` (`include/harnessfs/versioning/w6/`) computing checked `<= 2^42 - 1` pre-order `HFDT` occurrence ranks (rejecting oversized DAGs with `EOVERFLOW` pre-publication; Git entries independent occurrences by default + optional authenticated native hardlink alias-group sidecar), preserving immutable `resolver_kind`, `exposed_ino`, and **cross-incarnation strictly monotonic non-zero `exposed_generation` persisted per `exposed_ino`** across slot reuse, mutation-only copy-up, and physical Product-RAID restripes (`V22-GRILL-R2-36`); expose `kind=6` read-only `.hfs/repository/{refs,commits,merge-requests,checks,artifacts}` and `.hfs/topology/{geometry,transitions}` via bounded per-mount virtual table.
  - verification: Standalone `T0` stress suite (`10M` entries x `1,000` overlays; live FUSE E2E in `GIT-015`/`HRAID-012` post-`PLT-016`) confirms `0` cold-lookup Raft writes, `0` `st_ino` collisions, `0` copy-up/restripe/post-restart identity shifts, and `EOVERFLOW` above `2^42 - 1`.

## Decisions

- DECIDE hfmb_v2_cross_inode_acyclicity=strict_tree_height_le_16_plus_non_overlapping_ranges because comparing per-inode `data_generation` rejects cross-inode COW forks whenever `source.data_generation > fork.data_generation`, and adding `created_raft_sequence` causes a pre-Raft serialization chicken-and-egg flaw; strict tree height (`leaf=0`, `child.height < block.height <= 16`) guarantees DAG acyclicity mathematically at write time (`specs/wire_and_ports_v2.md` §2).
- DECIDE cow_fork_tree_scalability=injective_01_20_42_lazy_overlay_and_mutation_only_copy_up because eager cloning of a 100k–10M file repo violates `kMaximumRaftCommandBody = 1 MiB`, truncated 62-bit hashing collides at 99.998%, and first-lookup persistence causes a Raft write storm (`C2-D01..D04`, `V21-GRILL-R2-32..37`); pinning `base_snapshot_id` + immutable `resolver_kind` + injective `01:slot:20:lower_id:42` + mutation-only `(slot, slot_generation, lower_identity) -> backing` mapping with `slot_generation`-bound `EncodedHandle` yields `0` cold-lookup Raft writes, `0%` collision, and `<= 512 KiB` collapse at `depth == 16`.
- DECIDE version_history_storage=two_tier_hot_rocksdb_9cf_cold_hfvh_blocks because storing 50M auto-versions directly inside metadata Raft RAM violates Design Spec §5, and mixing RocksDB with a second `hfs_wal`/`'HFSJ'` causes dual-persistence drift; unifying metadata in RocksDB 9 CFs (`K=16` hot) + REP2/REP3 `'HFVH'` cold blocks keeps Raft memory `O(inodes + active_pins)`.
- DECIDE rollback_concurrency_safety=filewrite_recall_plus_head_cas_plus_open_version_pin because concurrent active writers, branch moves, and open historical-version fds require break-before-make `FILEWRITE` recall, `expected_head_version_id` / `expected_old_version_id` CAS, and durable session-bound `OpenVersionPin` acquired BEFORE exposing unprotected historical handles (`V21-GRILL-R2-33`).
