# HarnessFS v2 / v2.1 Normative Wire Schemas, Persistence Law & Platform DI Ports

> Governs `PLT-003`, `PLT-006`, `PLT-011`, `PLT-013`, `HA-001..013`, `PERF-001..005`, `SEC-002..010`, `VER-001..011`, `GIT-001..015`, `MESH-001..015`.
> All v2 / v2.1 on-disk and wire formats use **little-endian** encoding (`format::detail::encode_frame` + hardware CRC32C). Existing v1.0/v1.1 decoders remain read-only compatible for golden tests.
> **Campaign 2 Pre-Freeze Corrections Applied**: `HFVR` v2 explicit `reserved_zero[28]` (exact 236 B payload), `HFSC` v2 range `10..27` (18 commands), zero-write-on-read injective `01:20:42` overlay inode packing (`C2-D01..D04`), `HFGP` v2.1 (+128 B typed-fence/scope extension), and Wave-6 feature bits `4..8` (preserving Community v2.0 `0x0F` immutable!).

---

## 1. Feature-Bit Registry (`required_format_features: u64`)

| Bit | Constant | Value | Scope / Meaning |
|---:|---|---:|---|
| 0 | `kBaseV11Feature` | `1ULL << 0` | Baseline Community v1.1 persistent & wire formats |
| 1 | `kFileVersionControlFeature` | `1ULL << 1` | `HFMB` v2, `'HFVR'` v2, `'HFVH'` v2, `'HFGP'` v2.0, `OverlayDirInode`, versioning `HFSC` commands |
| 2 | `kJointConsensusFeature` | `1ULL << 2` | Durable Raft `C_old,new` / `C_new` joint-consensus log entries |
| 3 | `kAuthenticatedReceiptV2Feature` | `1ULL << 3` | 224-byte Ed25519-signed `HFSR` v2 `DurableReceipt` & `HFSP` v2 `required_format_features` |
| — | `kCommunityV2FullMask` | `0x000000000000000FULL` | **Immutable Community v2.0 mask (`M-050`)** committed via Raft `commit_format_feature` |
| 4 | `kRepositoryDagFeature` | `1ULL << 4` | Wave-6 Monorepo Forge: `BlobCID`, `HFDT` v2, `HFCM` v2, `CertifiedRootTxnV2`, `HFGP` v2.1 |
| 5 | `kSignedCollaborationFeature` | `1ULL << 5` | Wave-6 Signed Collaboration: `HFEventV2`, MR/review/CODEOWNERS/Merge Train/CI receipts |
| 6 | `kWideRecoveryLayoutFeature` | `1ULL << 6` | Wave-6 Decentralized MDS: `HFMXLayoutV2` wide `(K, 2^K)` layouts & verifiable encoding certificates |
| 7 | `kScopedRecoveryEpochFeature` | `1ULL << 7` | Wave-6 Sovereign Recovery: `RecoveryEpochCertV2` (`RECOVERY_FORK_ONLY`), `refs/recovery/<fork_id>/`, `HFReExpansionV21`, `HFSovereignSealV21` |
| 8 | `kByzantineAuthorityFeature` | `1ULL << 8` | Optional qualified BFT authority profile (`MESH-009/010`) |
| — | `kWave6FullMask` | `0x00000000000001FFULL` | Full Wave-6 Forge + Mesh + BFT feature mask (`0x00FF` for CFT-first Forge + Mesh) |

Any node receiving a wire frame or reading a persistent record whose `required_format_features & ~local_supported_features != 0` MUST fail closed with `FormatErrc::unsupported_feature`.

---

## 2. Canonical v2 / v2.1 Binary Schemas (Little-Endian, Zero Magic Collisions)

| Magic | Ver | Fixed / Bounded Layout | Key Invariants |
|---|---|---|---|
| `HFSP` | 2.0 | **124 B** payload: v1.0 116 B fields + `required_format_features: u64` | Shard/extent immutable header for Community `k<=4, m<=2`; v1.0 (116 B) remains readable |
| `HFSR` | 2.0 | **224 B** payload: v1.0 152 B fields + `signer_key_epoch: u64` + `ed25519_sig: [u8;64]` | Storage node signs `BLAKE3("HFSR-v2\0" \|\| payload[0..160])`; Raft rejects unsigned receipts |
| `HFMB` | 2.0 | `kind: u8` (`0=leaf,1=branch`), `height: u8` (`0..16`), `object_id: [u8;32]`, `logical_begin/end: u64`, sorted non-overlapping `extents[]` or `children[{object_id, height, logical_begin, logical_end}]` | **Cross-inode COW DAG acyclicity**: `leaf => height==0`; `branch => child.height < block.height <= 16` (no `created_raft_sequence`, no per-inode `data_generation`/`block_index` constraint!). `O(1)` subtree skip on `diff_manifests` |
| `HFVR` | 2.0 | **236 B** fixed immutable payload: `cluster_uuid:16 \| ino:u64 \| inode_gen:u64 \| data_gen:u64 \| parent_vid:32 \| origin_vid:32 \| manifest_root:32 \| logical_bytes:u64 \| content_digest:32 \| created_seq:u64 \| created_ns:u64 \| uid:u32 \| gid:u32 \| mode:u32 \| immutable_flags:u32 \| reserved_zero:[u8;28]` (`208 + 28 = 236 B`) | `version_id = BLAKE3("HFVR-ID-v2\0" \|\| payload[0..236])`. `reserved_zero[28]` MUST be all-zero and is hashed; mutable `label_count`/`pin_count` live strictly in `cf_version_refs`/`cf_open_pins` |
| `HFVH` | 2.0 | Cold `VersionHistoryBlock` stored as REP2/REP3 segment object: `prev_block_id:32 \| count:u16 \| records[count]` (`<= 64 KiB` / block) | Anchored by 32 B `Inode.history_chain_root`; spills history older than hot `K=16` out of Raft RAM |
| `HFGP` | 2.0 | Framed GC Proof (`'HFGP'` v2.0, **192 B** fixed payload + `quorum_cert`, 208 B framed excl. cert): `cluster_epoch:u64 \| frozen_seq:u64 \| target_content_id:32 \| target_generation:u64 \| grace_epoch:u64 \| 6 x ReferenceFence(16B=96B) \| blake3_proof:32 \| quorum_cert` | Replaces 4-lane FNV-1a; retains read-only 8-byte `{'H','F','S','G','C','P',1,0}` v1 decoder. Valid strictly when Wave-6 features (`bits 4..8`) are OFF (`mask == 0x0F`) |
| **`HFGP`** | **2.1** | Framed GC Proof (`'HFGP'` v2.1, **320 B** fixed payload = v2.0 192 B + **128 B** fixed extension + `quorum_cert`, 336 B framed excl. cert): inserts at offset `160..287` `required_features:u64 (8) \| cluster_uuid:16 \| authority_scope_id:32 \| tombstone_seq:u64 (8) \| authority_config_digest:32 \| typed_fence_root:32` before `blake3_proof:32` (`288..319`) and `quorum_cert` (`320..`) | Preserves the exact 6 fences (`snapshots`, `open_pins`, `open_version_pins`, `directory_versions`, `file_versions`, `manifests_and_locators`) while binding typed inventory roots `D_i = BLAKE3("HFS-GC-FENCE-v2.1\0" \|\| LE16(i) \|\| LE64(frozen_seq) \|\| fence_i \|\| inv_root_i)` and `typed_fence_root`. Once any Wave-6 bit activates, **v2.0 deletion proofs are rejected**; proof `required_features` MUST equal committed GC feature mask; recovery islands CANNOT authorize deletion of parent-owned extents |
| `HFSW` / `HFSC` | 1.1 / 2.0 / 2.1 | `HFSC` v2.0 uses kinds **`10..27`** (18 commands: `commit_version`, `restore_version`, `pin_version`, `unpin_version`, `set_version_ref`, `delete_version_ref`, `set_version_policy`, `prune_versions`, `cow_fork_file`, `overlay_fork_tree`, `snapshot_create`, `snapshot_delete`, `joint_config`, `rotate_ca`, `revoke_issuer`, `rotate_handle_key`, `open_version_pin`, `release_version_pin`). Wave-6 reserves disjoint ranges: `0x0100..0x011F` (Repository), `0x0120..0x013F` (Collaboration), `0x0200..0x021F` (Recovery/Seal), `0x0220..0x023F` (Authority) | All mutating commands carry `(client_uuid, req_seq)` for idempotent replay; `restore_version`/`branch_checkout` enforce `FILEWRITE` recall + `expected_head_version_id` CAS |
| `EncodedHandle` | 2.0 | **72 B** fixed: `cluster_id:16 \| key_epoch:u64 \| ino:u64 \| generation:u64 \| hmac_sha256:32` | Authenticated via HKDF-SHA-256 domain subkeys: `"HFS-FH-v2"` (`FileHandle`), `"HFS-DC-v2"` (`DirectoryCookie`), `"HFS-DR-v2"` (`DirectoryReceipt`) with dual-active `key_epoch` rotation; `ino` carries `exposed_ino` (unchanged across copy-up!) |
| `HFDT` / `HFCM` / `HFEV` | 2.1 | Wave-6 Monorepo Forge (`kRepositoryDagFeature` / `kSignedCollaborationFeature`): canonical 9-bit binary radix trie `HFDTNodeV2`, whole-repo/subtree `HFCMCommitV2`, `CertifiedRootTxnV2`, `GitObjectBindingV2`, signed `HFEventV2` | Full wire layouts specified in `Docs/refactor/specs/monorepo_gitlab_v21.md` |
| `HFMX` / `HFRC` / `HFRE` / `HFSS` | 2.1 | Wave-6 Decentralized Recovery (`kWideRecoveryLayoutFeature` / `kScopedRecoveryEpochFeature`): wide `uint32_t` MDS layout `HFMXLayoutV2`, `RecoveryEpochCertV2` (`RECOVERY_FORK_ONLY`), `HFReExpansionV21`, `HFSovereignSealV21` | Never mutates v2.0 `HFSP` `uint8_t k,m,shard_index`; full wire layouts specified in `Docs/refactor/specs/decentralized_k_of_2k_v21.md` |

---

## 3. Unified Persistence Law (Zero Dual-Persistence Drift)

1. **Metadata Consensus Log (`HA-001`, `HA-013`)**: `hfs_wal` (`PLT-002`) — preallocated torn-tail-safe WAL with `flock`, parent-dir `fsync`, adaptive `50..200 us` group commit, `PreVote`, `CheckQuorum`, `CLOCK_MONOTONIC` leases (`heartbeat=100ms`, `election=500..1000ms`, `lease<=350ms`), and bulk-lane throttled `InstallSnapshot`.
2. **Materialized Metadata State Machine (`VER-001..011`, `SEC-003/004/010`, `GIT-*`, `MESH-*`)**: One pinned **RocksDB** instance with the **same 9 explicit Column Families** (Wave-6 uses binary length-prefixed typed keys `0x40..0x48` — zero second DB, zero SQL/Redis fleet!):
   - `cf_inodes` (latest + MVCC seq-indexed inode records + workspace roots)
   - `cf_dentries` (MVCC seq-indexed `(parent_ino, name) -> child_ino`, never eagerly expanded for Git trees)
   - `cf_overlays` (`OverlayDescriptorV21` `slot/<slot_id>`, mutation-only `copy/<slot_id>/<slot_generation>/<lower_identity> -> (backing_ino, backing_gen)`, `whiteout/<dir>/<name>`, repo lower-tree descriptors)
   - `cf_versions_hot` (hot `K=16` `'HFVR'` v2 records per inode)
   - `cf_version_refs` (tags, branches, mutable `label_count`/`pin_count`, retention policies + Wave-6 `0x40..0x48` repo refs, `GitObjectBindingV2`, MR/review/train/CI/outbox projections)
   - `cf_open_pins` (open-unlinked pins + session-bound `OpenVersionPin` + active fetch/CI/quarantine/migration leases)
   - `cf_snapshots` (unified global & internal overlay `base_snapshot_id` pins, secondary refcounts, durable repository root pins, recovery checkpoints & forks)
   - `cf_quota_ledger` (unique-inode + retained-version + deduplicated repo/artifact delta byte usage)
   - `cf_cluster_security` (CA trust snapshots, CRLs, revoked Ed25519 issuers, dual-active `key_epoch` handle secrets, session tombstones, scope-bound credentials & recovery/membership roots)
3. **Node-Local Storage / Locator / Repair / Quota Admission (`HA-002`, `HA-004`, `HA-009`, `HA-011`, `VER-005`)**: `hfs_wal` (`PLT-002`) + immutable 256 MiB segments (`*.hfsseg`) with bounded ref-counted `SegmentReader` FD LRU (`min(cap, RLIMIT_NOFILE/4)`, synchronous FD eviction on `forget_segment`).

---

## 4. Zero-Write-On-Read Injective `OverlayDirInode` Invariants (`C2-D01..D04`, `VER-001`, `VER-003`, `VER-011`)

1. **Snapshot-Unified Isolation**: `overlay_fork_tree(src_dir, dst_parent, dst_name)` (and `hfs workspace create`) commits ONE `<= 512 B` Raft command that allocates a unique `overlay_slot` (`1..2^20-1`) + `slot_generation`, pins an internal `base_snapshot_id` in `cf_snapshots`, and binds an immutable `identity_index_root` (`OverlayDescriptorV21`).
2. **Zero-Write-On-Read Injective `01:20:42` `st_ino` Packing (Replacing Truncated Hashing & First-Lookup Persistence!)**:
   - **64-bit inode namespace partition**:
     - `0`: invalid / negative lookup
     - `00 | canonical_inode_id:62` (`1 .. 2^62 - 1`): canonical real & upper backing inodes
     - `01 | overlay_slot:20 | lower_identity:42` (`2^62 .. 2^63 - 1`): **deterministic collision-free overlay exposed `st_ino`** (`1,048,575` concurrent slots × `4,398,046,511,103` distinct lower identities/overlay; **0% collision** vs 99.998% birthday collision of 62-bit hashing across 10M × 1,000 overlays!)
     - `1 | virtual_inode_id:63` (`2^63 .. 2^64 - 1`): reserved `.hfs/` read-only virtual namespace
   - **`lower_identity:42` Resolver**: Resolved purely in-memory from the pinned immutable snapshot rank tree (order-statistic tree for native base / `HFDT` cumulative `subtree_entries` occurrence rank for repository base — distinguishing identical-`BlobCID` independent files from genuine hardlinks; explicit fast-path when canonical allocator `< 2^42`; fail-closed `EOVERFLOW` if bounds exceeded).
   - **Zero Raft Writes on Read**: `lookup`, `stat`, `readdir`, and read-only `open` perform **ZERO durable Raft/RocksDB writes**!
   - **Mutation-Only Copy-Up Preserving `exposed_ino`**: First write, `chmod`/ACL/xattr mutation, or hardlink atomically allocates a canonical `backing_ino` (`00:...`) and writes `copy/<slot_id>/<slot_generation>/<lower_identity> -> (backing_ino, backing_gen)` in `cf_overlays`, while continuing to expose the **exact same `exposed_ino`** (`01:slot:lower_id`) in `st_ino` and `EncodedHandle.ino`!
   - **Slot Reuse Fencing**: An `overlay_slot` is reusable ONLY after zero live descriptors/descendant snapshots/escaped inodes/open pins remain, FUSE lookup refs & cache leases drain/fence, GC grace expires, and `slot_generation` increments (`ENOSPC` on exhaustion).
3. **Lower-Dir `rename` & `depth <= 16` Bound**: Renaming an uncopied lower subdirectory creates an O(1) child redirect preserving the original identity resolver + whiteout; moving out of an overlay materializes backing while retaining `exposed_ino`; `is_descendant_or_self` walks live parent links; reaching `depth == 16` merges ONLY sparse `(copy_up, whiteout)` deltas bounded `<= 512 KiB` (`ELOOP` above cap).

---

## 5. Eight Cohesive Platform Dependency-Inversion Ports (`PLT-011`, Extended Versioned Subinterfaces in `PLT-013`)

Every leaf (`ha`, `perf`, `sec`, `ver`, `git`, `mesh`) depends ONLY on `plt` headers; concrete implementations are injected solely by `harvest: true` roots (`PLT-008`, `PLT-009`, `PLT-007`, `PLT-012`, `PLT-016`). `include/harnessfs/platform/ports/` may `#include` ONLY C++ stdlib, `format/`, `platform/crypto/`, and `platform/cluster/`.

| # | Port Family (`include/harnessfs/platform/ports/`) | Concrete Owner(s) | Consuming Leaves | Wave-6 Versioned Subinterface (`PLT-013`) |
|---:|---|---|---|---|
| 1 | `RpcTransportPort` | `sec#SEC-002` | `ha`, `perf`, `ver`, `git`, `mesh` | Authenticated peer streams & bounded `--git-gateway` ingress |
| 2 | `RaftLogPort` (plus generic `CertifiedAuthorityPort` view) | `ha#HA-001`, `ha#HA-013` (+ optional `mesh#MESH-009/010`) | `sec`, `ver`, `git`, `mesh` | Generic versioned canonical authority ops & certified commit/read barriers (CFT Raft default; optional BFT pluggable) |
| 3 | `MetadataStateMachinePort` (incl. `ManifestReader` view) | `ver#VER-001/002/009..011` (Wave-2 stub in `PLT-008`) | `ha`, `perf`, `sec`, `git`, `mesh` | `CertifiedRootTxnV2`, typed root traversal, `authority_scope` namespaces & repository lower-tree resolver |
| 4 | `StorageTargetPort` (segment store + PG locator) | `ha#HA-002/003/011` | `perf`, `ver`, `git`, `mesh` | Immutable staging closures & wide-layout (`HFMX`) generation storage/erasure |
| 5 | `CapabilityAuthPort` (Ed25519 verify/sign + session fence) | `sec#SEC-004/010` | `ha`, `perf`, `ver`, `git`, `mesh` | Scope-bound identities (`CANONICAL` vs `RECOVERY_FORK_ONLY`), recovery certificates & key epochs |
| 6 | `ErasureCodecPort` | `perf#PERF-004`, `mesh#MESH-002` | `ha`, `mesh` | Batch codec capability negotiation & wide-field (`GF(2^8)`/`GF(2^16)`) descriptor |
| 7 | `PlacementResolverPort` | `perf#PERF-005`, `mesh#MESH-001/004` | `plt#PLT-004`, `ha`, `sec#SEC-006`, `mesh` | Certified recovery membership roster & failure-domain wide placement |
| 8 | `MetricsAndBudgetPort` (HDR `MetricsSink`, `QuotaReserve`, `BufferPool`/`MemoryBudget`, `BackgroundSchedulerBudget`) | `perf#PERF-005` + `ver#VER-005/010` + `plt#PLT-011` | `ha`, `perf`, `sec`, `ver`, `git`, `mesh` | Packfile streaming, Merkle merge, wide dispersal, DKG & recovery resource budgets |
