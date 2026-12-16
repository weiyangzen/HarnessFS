# HarnessFS Community v2.0 File Version Control Invariants Specification

> Normative specification owned by `ver#VER-007` (`Docs/refactor/05_File_Version_Control_Blueprint.md`).
> Governs Community v2.0 File Version Control (`required_format_features = 0x0F`), standalone 32-agent workspaces, proof-gated GC, quota/reserve accounting, versioned DR, rolling upgrade, neutral `PLT-004` retention hooks, and Rust trace conformance (`model/publication`, `model/namespace`, `model/replay`).

---

## 1. Feature Gate, Scope & Community v2.0 (`0x0F`) Boundary

| Constant | Bit / Mask | Normative Rule |
|---|---|---|
| `kBaseV11Feature` | `0x01` (`1 << 0`) | Baseline v1.1 single-version namespace & manifest operations |
| `kFileVersionControlFeature` | `0x02` (`1 << 1`) | Gates all Community v2.0 `HFVR`/`HFVH`/`HFMB` v2/overlay/snapshot/`.hfs/` operations |
| `kCommunityV2FullMask` | `0x0F` (`0x01..0x08`) | Authoritative Community v2.0 committed feature mask (`2..4` storage nodes) |
| `kRetiredV21FeatureBits` | `0x01C0` | Permanently retired; MUST be `0` in every persisted header, Raft command, and `HFGP` v2 proof |
| `kWave6ActiveFeatureBits` | `0x0E30` | Strictly disabled in Community v2.0 (`0x0F`); MUST NOT be activated or invoked by `VER-007` |

1. **Frozen CLI Contract (`hfs.cli.v2`)**: Every Community v2.0 `hfs --json` response emits the exact 9-key envelope (`schema_version`, `command`, `ok`, `exit_code`, `error_code`, `cluster_uuid`, `cluster_epoch`, `raft_index`, `data`) with `schema_version == "hfs.cli.v2"`.
2. **Zero Wave-6 Commands**: Standalone Community v2.0 workflows MUST NOT depend on `hfs workspace`, `hfs repo`, `hfs mr`, `hfs topology`, or `hfs license`. Invoking any of those commands against the Community `0x0F` binary MUST fail closed with exit code `2` and `error_code == "feature_disabled_community_0x0f"`.

---

## 2. Three-Predicate 64-Bit Inode Partition & Injective `01:20:42` Overlay Identity

Every 64-bit inode identifier (`InodeId`) MUST belong to exactly one disjoint predicate:

| Predicate | Bit Layout (`63..0`) | Range | Persistence & Mutation Law |
|---|---|---|---|
| `is_canonical` | `00` \| `ino:62` | `[1, 2^62 - 1]` | Durable in RocksDB `cf_inodes`; never sets bits `62` or `63` |
| `is_overlay_exposed` | `01` \| `slot_id:20` \| `lower_id:42` | `[2^62, 2^63 - 1]` | `slot_id in [1, 2^20 - 1]`, `lower_id in [1, 2^42 - 1]`; 100% injective (`0` collisions) |
| `is_virtual` | `1` \| `virtual_id:63` | `[2^63, 2^64 - 1]` | Bounded per-mount in-memory virtual-node table; `0` `cf_overlays`/Raft writes; `EROFS` on writes |

### 2.1 O(1) Lazy `OverlayDirInode` (`cow_fork_tree`) Invariants
1. **Bounded O(1) Fork Command**: `OverlayForkTreeCommandV2` body MUST serialize to `<= 512` bytes and its framed `HFSC` `RaftCommandV2` entry MUST remain `<= 1024` bytes (`<= 1 KiB`), independent of lower-tree file count (`100,000+` files), copying `0` payload bytes (`< 5 ms` per fork).
2. **Immutable Snapshot Pinning**: Fork creation atomically pins an internal `cf_snapshots` record (`base_snapshot_id`, `base_snapshot_seq`) and persists immutable `(slot_id, slot_generation, base_snapshot_id, resolver_kind, identity_index_root)` in `cf_overlays`. Subsequent mutations to the lower base directory MUST NEVER leak into any existing overlay.
3. **Zero Cold-Lookup Raft/KV Writes**: `lookup`, `getattr`, and `readdir` on untouched lower entries in an overlay MUST execute purely against `cf_overlays` + `base_snapshot_id` with `0` KV write batches and `0` Raft log mutations.
4. **Mutation-Only Copy-Up & Identity Preservation**: First mutation or hardlink on a lower entry allocates a canonical backing inode while keeping the exact same `exposed_ino` (`01:slot:lower_id`) and a persisted, strictly monotonic, non-zero `exposed_generation`.
5. **Cross-Sandbox Isolation**: Mutations in overlay slot `A` MUST NEVER become visible in overlay slot `B` (`A != B`) or in the shared lower base tree; shared read/write directories outside the overlay (e.g., `/ccache`) remain addressable independently without cross-overlay contamination.
6. **Bounded Redirect & Slot Reuse Fencing**: Lower-directory rename inside an overlay uses an O(1) redirect entry, collapsing sparsely (`<= 512 KiB`) when `depth == 16`. Retiring and reusing `slot_id` increments `slot_generation` monotonically so stale `EncodedHandle`s from prior incarnations fail closed (`ESTALE`).
7. **Directory Acyclicity**: `renameat2` MUST reject any move where destination is a descendant of or equal to source (`is_descendant_or_self` -> `EINVAL` / `RenameCycle`).

---

## 3. Cross-Inode `HFMB` v2 Strict-Height Acyclicity, `HFSR` Receipts & `O(changed * log N)` Diff

1. **Content-Addressed Merkle Identity**: Every `HFMB` v2 block (`magic = "HFMB"`, `version = 2.0`) is content-addressed by domain-separated `BLAKE3-256("HFMB-v2\0" || canonical_block_bytes)`.
2. **Strict-Height Mathematical Acyclicity**:
   - Leaf blocks (`ManifestBlockKindV2::leaf`) MUST have `height == 0` with strictly sorted, non-overlapping `[logical_offset, logical_offset + logical_length)` extents (`ManifestExtentV2`, `88 B` each).
   - Branch blocks (`ManifestBlockKindV2::branch`) MUST have `1 <= height <= 16` (`kMaximumManifestHeight = 16`), strictly sorted non-overlapping children (`ManifestChildRefV2`, `49 B` each), and every child MUST satisfy `child.height < block.height`.
   - Acyclicity holds strictly by height induction at write time without requiring `source.data_generation <= fork.data_generation`, enabling zero-copy cross-inode `cow_fork_file`, `FICLONE`, and aligned `FICLONERANGE` / `copy_file_range` splicing.
3. **Write-After-Protection (`HFSR` v2 Quorum)**: No `HFMB` v2 manifest root may be published to an inode head until every required replica/shard holds a verified Ed25519-signed `HFSR` v2 `DurableReceiptV2` (`240 B` frame, `160 B` signed prefix under domain `"HFSR-v2\0"`). Publication with incomplete protection MUST fail closed (`IncompleteProtection`) with zero state mutation.
4. **`O(changed * log N)` Merkle Diff**: `diff_manifests(root_a, root_b)` skips identical subtree digests in O(1) without descending or reading data extent payloads (`data_bytes_read == 0`), visiting only paths whose block digests differ.

---

## 4. `HFVR` / `HFVH` Content-Addressed DAG, Two-Tier Spill & O(1) Monotonic Rollback

1. **Immutable `VersionID` Content Addressing**: Each `HFVR` v2 `VersionRecordV2` (`252 B` frame, `236 B` payload) derives its 32-byte `VersionID = BLAKE3-256("HFVR-ID-v2\0" || canonical_fields)`, binding immutable `origin_cluster_uuid`, `ino`, `inode_gen`, `data_gen`, `manifest_root`, `parent_version_id`, `content_digest`, and metadata attributes.
2. **Two-Tier Hot/Cold Storage**:
   - Up to `K` newest versions per inode (default `K = 16`) live hot in RocksDB `cf_versions_hot`.
   - Older versions spill deterministically into immutable content-addressed REP2/REP3 `HFVH` `VersionHistoryBlockV2` objects (`<= 65,536 B` frame) linked via `history_chain_root`, keeping Raft metadata RAM `O(inodes + active_pins)`.
3. **O(1) Monotonic Rollback (`restore_version`)**:
   - **Break-Before-Make Recall**: MUST invoke `FileWriteRecallHook::recall_and_invalidate` to fence active `FILEWRITE` capability holders BEFORE applying metadata commit.
   - **Strict CAS**: MUST verify `expected_head_version_id` matches current `inode.head_version_id` (and `expected_old_version_id` for `set_version_ref` / `delete_version_ref`), rejecting concurrent races with conflict (`EAGAIN`/CAS mismatch).
   - **Forward-Only Monotonic History**: Rollback NEVER mutates or deletes prior `HFVR` records; it commits a new `VersionRecordV2` pointing to the target's `manifest_root` with strictly monotonic `data_gen' = data_gen + 1` and `parent_version_id = old_head_vid` (`< 10 ms` latency target).
4. **Durable `OpenVersionPin` & `.hfs/` Shadow Views**:
   - `MountVersionShadowHook` exposes `<dir>/.hfs/versions/<file>/...`, `<dir>/.hfs/deleted/<file>@<seq>`, and `<mount>/.hfs/snapshots/<snap>/...` strictly under bit-63 virtual inodes (`>= 2^63`), omitting `.hfs` from normal `readdir`.
   - Opening any historical version MUST persist a session-bound `OpenVersionPin` in `cf_open_pins` BEFORE returning a readable handle, preventing concurrent `prune_versions` or GC from reclaiming that version while open.
   - `archive_on_unlink = true` archives unlinked inodes (`nlink == 0`) in `cf_version_refs` so historical data remains recoverable until explicitly pruned and unpinned.

---

## 5. Proof-Gated `HFGP` v2 6-Fence GC & Raft-Atomic Anti-Resurrection

1. **Six Frozen Reachability Fences (`GcFenceSlotV2`, slots `0..5`)**: Before any object `(content_id, generation)` may be certified for physical erasure, `UnifiedVersionGcBridgeV2::freeze_six_fences` MUST prove zero references across all 6 fences at a frozen Raft sequence `frozen_seq`:
   - Fence 0: Live namespace inodes & active `HFMB` v2 manifest trees (`cf_inodes`, `cf_dentries`).
   - Fence 1: Retained hot `cf_versions_hot` (`HFVR` v2) AND spilled cold `HFVH` chains.
   - Fence 2: Active user & internal `cf_snapshots` records.
   - Fence 3: Active/retiring `cf_overlays` descriptors & copy-up mappings.
   - Fence 4: Durable `cf_open_pins` (open-fd pins & `OpenVersionPin`s).
   - Fence 5: Active staging / PG locator pins.
2. **Grace & Epoch Drain**: Tombstoning MUST be rejected if the object is reachable or current (`CurrentGeneration`, `GenerationPinned`). Erasure authorization MUST wait until `not_before_seq`, `reader_epoch`, and `grace_drained_epoch` satisfy grace drain (`GraceNotElapsed` otherwise).
3. **Quorum-Certified `HFGP` v2 Proofs**: Every deletion proof (`magic = "HFGP"`, `>= 208 B` frame, domain `"HFGP-PROOF-v2\0"`) MUST carry valid Ed25519 signatures from a strict quorum of voters (`>= floor(n/2) + 1`, honoring dual quorum during joint consensus) and MUST NOT contain retired bits `0x01C0`.
4. **Raft-Atomic Anti-Resurrection**: Once `(content_id, generation)` enters the tombstone/authorized/erased ledger, ANY subsequent publication, version commit, rollback, or fork referencing a manifest tree containing that `(content_id, generation)` MUST fail closed with `resurrection_denied`. Zero live or reachable extents may ever be deleted; zero orphaned extents may leak post-GC.

---

## 6. Inode/Version-Aware Quota Accounting & 90% Repair-Reserve Invariant

1. **Deduplicated Quota Ledger (`cf_quota_ledger`)**: `RocksDbQuotaLedgerV2` separately tracks `live_logical_bytes`, `live_raw_bytes`, and `version_retained_raw_bytes` using extent-level refcounts `(quota_dir_ino, content_id, gen) -> (raw_bytes, live_refs, version_refs)`.
   - `cow_fork_file` and `cow_fork_tree` MUST charge `0` duplicated raw payload bytes for shared extents.
   - Reclaiming an unlinked inode MUST remain blocked while any of the 7 blockers (`live_links`, `open_fd_pin`, `open_version_pin`, `retained_version`, `snapshot_hold`, `overlay_hold`, `unlink_archive`) is active.
2. **90% Repair-Reserve Protection (`quota::reserve::Ledger`)**:
   - Every storage device reserves frozen `urgent_repair_reserve_bytes` (10% reserve / 90% critical watermark).
   - Foreground writes (`ChargeClass::foreground`) MUST respect `foreground_ceiling = min(critical_watermark_bytes, total_bytes - urgent_repair_reserve_bytes)` (`foreground_reserve_invariant() == true`), failing closed with `critical_watermark` or `repair_reserve` before touching the repair reserve.
   - Urgent repair (`ChargeClass::urgent_repair`) MAY allocate inside the repair reserve to restore redundancy.
   - Under space pressure, `shed_oldest_unpinned_auto_versions` reclaims ONLY oldest unpinned auto-versions, NEVER shedding head, pinned, tagged/branched, snapshot-protected, or legal-hold versions.

---

## 7. Versioned DR Preservation (`origin_cluster_uuid`, `VersionID`) & `0x01 -> 0x0F` Rolling Upgrade

### 7.1 Off-Cluster Versioned DR Backup & Restore
1. **Signed Complete Export**: A versioned backup captures the 9-CF metadata snapshot, all referenced cold `HFVH` blocks, all referenced `HFMB` v2 blocks, and all extent payloads, authenticated by BLAKE3 digests and an Ed25519 manifest signature (tampered bytes MUST fail verification).
2. **Identity Rotation with Immutable Provenance**: Restoring onto a replacement cluster MUST rotate `cluster_uuid` (`target_cluster_uuid != origin_cluster_uuid`), `cluster_epoch`, and credential/fencing keys while preserving:
   - `rec.origin_cluster_uuid == original_cluster_uuid` on EVERY restored hot and cold `HFVR` record,
   - **100% byte-exact `VersionID`** (`compute_version_id_v2(rec)`) for every restored version,
   - **100% byte-exact extent payloads** and `0` leaked/missing extents.
3. **Post-DR Continuity**: Committing a new version on the restored cluster assigns `origin_cluster_uuid = target_cluster_uuid` to the new record while chaining cleanly onto the preserved `parent_version_id` without altering prior history.

### 7.2 Rolling Upgrade `0x01 -> 0x0F`
1. **Pre-Activation Guard**: While `committed_feature_mask == 0x01`, versioning Raft opcodes MUST be rejected (`unsupported_feature`), preserving full v1.1 compatibility during rolling binary upgrades.
2. **`.hfs` Preflight Conflict Scan**: Before activating `kFileVersionControlFeature` (`0x02`) into `0x0F`, `scan_hfs_upgrade_conflicts` MUST verify zero pre-existing literal `".hfs"` dentries exist; any conflict MUST block activation (`EEXIST`, `HfsPreflightStatus::conflict_blocked`) until resolved.
3. **Atomic Activation & Zero Loss**: Once all nodes support `0x0F` and preflight is `clean`, committing `RaftCommandKindV2::commit_format_feature(0x0F)` persists atomically across restarts with `0` lost inodes/versions/extents, reserves literal `".hfs"` against subsequent creation/rename (`EEXIST`), and rejects `0x01C0` / unsupported bits.

---

## 8. Neutral Fail-Safe C11 ABI v2 Retention Hook (`hfs_retention_policy_v2`) & Continuity Law

Defined by `PLT-004` (`include/harnessfs/extensions/retention/extension.h`, `plugin_abi_v2.h`):

1. **Pre-`dlopen` Ed25519 Verification & Pure C11 Boundary**: Signed dynamic retention plugins (`HFS_EXTENSION_KIND_RETENTION_V2`, ABI `0x00020000`) MUST pass detached Ed25519 signature verification (`HFS-EXT-PLUGIN-SIG-v2\0`) before `dlopen()`. Tampered binaries or untrusted keys MUST be rejected without invoking library constructors.
2. **Read-Only Request & Non-Mutation of `HFVR`/`HFMB`**: `hfs_retention_request_v2` (`208 B`) passes value copies only (zero mutable metadata pointers). A legal-hold decision (`HFS_RETENTION_OUTCOME_HOLD`, `HFS_RETENTION_REASON_LEGAL_HOLD`) MUST block `VersionCatalog::prune_versions` without mutating any `HFVR` record, `HFMB` block, or `VersionID`.
3. **Fail-Safe Quarantine**: Callback error, malformed `hfs_retention_decision_v2` (`64 B`), or exceeding `maximum_call_nanoseconds` (`<= 10 ms`) MUST fail closed to `HFS_RETENTION_OUTCOME_HOLD` (`HFS_RETENTION_REASON_FAIL_SAFE_HOLD`) and quarantine the hook so held versions are never silently deleted.
4. **Byte-Identical Community Restoration**: Unregistering/unloading the retention hook MUST drain in-flight calls and immediately restore byte-identical Community pruning (`HFS_RETENTION_REASON_COMMUNITY_DEFAULT`).
5. **Continuity Law (Non-Bricking Guarantee)**: Operations `continuity_read`, `continuity_write`, `continuity_repair`, and `continuity_replace` MUST ALWAYS bypass the retention hook and return `HFS_RETENTION_OUTCOME_ALLOW` (`HFS_RETENTION_REASON_CONTINUITY_LAW`), even when `entitlement_state == HFS_RETENTION_ENTITLEMENT_EXPIRED`.

---

## 9. `VER-007` Conformance & Verification Matrix

| Invariant Family | C++20 E2E Harness (`ver007_e2e_test.cc`) | Live `hfsd` + `hfs --json` (`PLT-009`/`PLT-012`) | Rust Formal Model (`--locked --offline`) | Tier |
|---|---|---|---|---|
| 100k-file repo + shared `ccache` + 32-agent `cow_fork_tree` (`< 5 ms`, `<= 512 B`, `0` copied bytes, `0` cold-lookup writes) | Full in-process 9-CF + `OverlayDirManager` + `MountVersionShadowHook` | 32 concurrent `hfs version fork / --json`, isolated commits, `hfs.cli.v2`, zero Wave-6 cmds | `model/namespace` + `hfs_model_trace_replay` | `T0` + `T1` |
| `HFMB` v2 acyclicity, `O(changed * log N)` diff, `< 10 ms` monotonic rollback + `FILEWRITE` recall + CAS | `ManifestStoreV2` + `VersionCatalog` + `FileWriteRecallHook` | `hfs version commit/tag/diff/rollback/list --json` | `model/publication` + `model/session` | `T0` + `T1` |
| `HFGP` v2 6-fence GC, anti-resurrection, quota & 90% repair reserve | `UnifiedVersionGcBridgeV2` + `CoordinatorV2` + `RocksDbQuotaLedgerV2` + `quota::reserve::Ledger` | `hfs quota set/status`, `hfs snapshot`, `hfs version prune` | `model/publication` (`tombstone`, `commit/apply_delete_intent`) | `T0` |
| `0x01 -> 0x0F` rolling upgrade & `.hfs` conflict preflight | Durable `KvEngine9Cf` restart + `commit_format_feature(0x0F)` | `hfs upgrade --canary --plan/--apply --json` | `format_v2` (`0x01 -> 0x0F`, reject `0x01C0`) | `T0` |
| Off-cluster versioned DR (`origin_cluster_uuid` & `VersionID`) | Hot+cold `HFVR`/`HFVH` + `HFMB` Ed25519 export & rotated-UUID restore | `hfs backup create`, `hfs restore verify/bootstrap --force-new-cluster --json` | `wal` + `format_v2` + `core` + `publication` | `T0` |
| Neutral `PLT-004` `hfs_retention_policy_v2` + Continuity Law | Direct C11 vtable + Ed25519-signed dynamic `synthetic_retention_plugin.c` | Community default `hfs version prune --json` | N/A (C11 FFI boundary) | `T0` |
| 10,000-op live trace conformance + negative trace rejection | Emits `10,000` live C++ ops + 5 violating counterexample traces | Verified alongside live binary smoke | `hfs_model_trace_replay --trace` (`0` divergences; 5/5 neg rejected) | `T0` |
| Live mounted FUSE3 32-agent rollout | Guarded by Linux root + `/dev/kvm` + `/dev/fuse` (`exit 77` on macOS) | Live FUSE3 mount + `hfsd` + `hfs --json` | Same `hfs.model.trace.v1` invariants | `T1` |
