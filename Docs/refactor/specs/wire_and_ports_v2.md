# HarnessFS v2 Normative Wire Schemas, Persistence Law & Platform DI Ports

> Governs `PLT-003`, `PLT-006`, `PLT-011`, `HA-001..010`, `PERF-001..005`, `SEC-002..008`, `VER-001..008`.
> All v2 on-disk and wire formats use **little-endian** encoding (`format::detail::encode_frame` + hardware CRC32C). Existing v1.0/v1.1 decoders remain read-only compatible for golden tests.

---

## 1. Feature-Bit Registry (`required_format_features: u64`)

| Bit | Constant | Value | Meaning |
|---:|---|---:|---|
| 0 | `kBaseV11Feature` | `1ULL << 0` | Baseline Community v1.1 persistent & wire formats |
| 1 | `kFileVersionControlFeature` | `1ULL << 1` | `HFMB` v2, `'HFVR'` v2, `'HFVH'` v2, `'HFGP'` v2, `OverlayDirInode`, versioning `HFSC` commands |
| 2 | `kJointConsensusFeature` | `1ULL << 2` | Durable Raft `C_old,new` / `C_new` joint-consensus log entries |
| 3 | `kAuthenticatedReceiptV2Feature` | `1ULL << 3` | 224-byte Ed25519-signed `HFSR` v2 `DurableReceipt` & `HFSP` v2 `required_format_features` |
| — | `kCommunityV2FullMask` | `0x000000000000000FULL` | Full Community v2.0 feature mask committed via Raft `commit_format_feature` |

Any node receiving a wire frame or reading a persistent record whose `required_format_features & ~local_supported_features != 0` MUST fail closed with `FormatErrc::unsupported_feature`.

---

## 2. Canonical v2 Binary Schemas (Little-Endian, Zero Magic Collisions)

| Magic | Ver | Fixed / Bounded Layout | Key Invariants |
|---|---|---|---|
| `HFSP` | 2.0 | **124 B** payload: v1.0 116B fields + `required_format_features: u64` | Shard/extent immutable header; v1.0 (116B) remains readable |
| `HFSR` | 2.0 | **224 B** payload: v1.0 152B fields + `signer_key_epoch: u64` + `ed25519_sig: [u8;64]` | Storage node signs `BLAKE3("HFSR-v2\0" \|\| payload[0..160])`; Raft rejects unsigned receipts |
| `HFMB` | 2.0 | `kind: u8` (`0=leaf,1=branch`), `height: u8` (`0..16`), `object_id: [u8;32]`, `logical_begin/end: u64`, sorted non-overlapping `extents[]` or `children[{object_id, height, logical_begin, logical_end}]` | **Cross-inode COW DAG acyclicity**: `leaf => height==0`; `branch => child.height < block.height <= 16` (no `created_raft_sequence` chicken-and-egg, no per-inode `data_generation`/`block_index` constraint!). `O(1)` subtree skip on `diff_manifests` |
| `HFVR` | 2.0 | **236 B** fixed immutable payload: `cluster_uuid:16 \| ino:u64 \| inode_gen:u64 \| data_gen:u64 \| parent_vid:32 \| origin_vid:32 \| manifest_root:32 \| logical_bytes:u64 \| content_digest:32 \| created_seq:u64 \| created_ns:u64 \| uid:u32 \| gid:u32 \| mode:u32 \| immutable_flags:u32` | `version_id = BLAKE3("HFVR-ID-v2\0" \|\| payload[0..236])`. Mutable `label_count` and `pin_count` live strictly in `cf_version_refs` / `cf_open_pins` (NEVER hashed into `version_id`) |
| `HFVH` | 2.0 | Cold `VersionHistoryBlock` stored as REP2/REP3 segment object: `prev_block_id:32 \| count:u16 \| records[count]` (`<= 64 KiB` / block) | Anchored by 32B `Inode.history_chain_root`; spills history older than hot `K=16` out of Raft RAM |
| `HFGP` | 2.0 | Framed GC Proof (`'HFGP'` v2.0, `encode_frame` CRC32C): `cluster_epoch:u64 \| frozen_seq:u64 \| target_key:(32+8) \| grace_epoch:u64 \| 6 x ReferenceFence(snapshots, open_pins, open_version_pins, directory_versions, file_versions, manifests_and_locators) \| blake3_proof:32 \| quorum_cert` | Replaces 4-lane FNV-1a; retains read-only 8-byte `{'H','F','S','G','C','P',1,0}` v1 decoder |
| `HFSW` / `HFSC` | 1.1 / 2.0 | `HFSC` adds kinds `10..26`: `commit_version`, `restore_version`, `pin_version`, `unpin_version`, `set_version_ref`, `delete_version_ref`, `set_version_policy`, `prune_versions`, `cow_fork_file`, `overlay_fork_tree`, `snapshot_create`, `snapshot_delete`, `joint_config`, `rotate_ca`, `revoke_issuer`, `rotate_handle_key`, `open_version_pin`, `release_version_pin` | All mutating commands carry `(client_uuid, req_seq)` for idempotent replay; `restore_version`/`branch_checkout` enforce `FILEWRITE` recall + `expected_head_version_id` CAS |
| `EncodedHandle` | 2.0 | **72 B** fixed: `cluster_id:16 \| key_epoch:u64 \| ino:u64 \| generation:u64 \| hmac_sha256:32` | Authenticated via HKDF-SHA-256 domain subkeys: `"HFS-FH-v2"` (`FileHandle`), `"HFS-DC-v2"` (`DirectoryCookie`), `"HFS-DR-v2"` (`DirectoryReceipt`) with dual-active `key_epoch` rotation |

---

## 3. Unified Persistence Law (Zero Dual-Persistence Drift)

1. **Metadata Raft Consensus Log (`HA-001`)**: `hfs_wal` (`PLT-002`) — preallocated torn-tail-safe WAL with `flock`, parent-dir `fsync`, adaptive `50..200 us` group commit, `PreVote`, `CheckQuorum`, `CLOCK_MONOTONIC` leases (`heartbeat=100ms`, `election=500..1000ms`, `lease<=350ms`), and bulk-lane throttled `InstallSnapshot`.
2. **Materialized Metadata State Machine (`VER-001`, `VER-003`, `VER-005`, `SEC-003/004`)**: One pinned **RocksDB** instance with **9 explicit Column Families**:
   - `cf_inodes` (latest + MVCC seq-indexed inode records incl. `manifest_root`, `head_version_id`, `history_chain_root`)
   - `cf_dentries` (MVCC seq-indexed `(parent_ino, name) -> child_ino`)
   - `cf_overlays` (`OverlayDirInode` descriptors + lazy `(overlay_root_ino, lower_ino) -> forked_ino` stable `st_ino` map + whiteouts)
   - `cf_versions_hot` (hot `K=16` `'HFVR'` v2 records per inode)
   - `cf_version_refs` (tags, branches, mutable `label_count`/`pin_count`, retention policies)
   - `cf_open_pins` (open-unlinked pins + session-bound `OpenVersionPin{session_id, ino, version_id}`)
   - `cf_snapshots` (unified global & internal overlay base `SnapshotId -> mvcc_seq` pins + secondary extent/block refcounts)
   - `cf_quota_ledger` (unique-inode + retained-version delta byte usage)
   - `cf_cluster_security` (CA trust snapshots, CRLs, revoked Ed25519 issuers, dual-active `key_epoch` handle secrets, session tombstones)
3. **Node-Local Storage / Locator / Repair / Quota Admission (`HA-002`, `HA-004`, `HA-009`, `VER-005`)**: `hfs_wal` (`PLT-002`) + immutable 256 MiB segments (`*.hfsseg`) with bounded ref-counted `SegmentReader` FD LRU (`min(cap, RLIMIT_NOFILE/4)`, synchronous FD eviction on `forget_segment`).

---

## 4. `OverlayDirInode` O(1) Lazy COW Subtree Invariants (`VER-001`, `VER-003`)

1. **Snapshot-Unified Isolation**: `overlay_fork_tree(src_dir, dst_parent, dst_name)` commits ONE `<= 512 B` Raft command that pins an internal `base_snapshot_id` in `cf_snapshots` (isolating the fork completely from any later mutations to `src_dir` and letting `'HFGP'` v2 protect overlay bases through the existing `snapshots` fence with zero extra GC fence!).
2. **Stable `st_ino` & Hardlink Preservation**: On first lookup/open of a lower entry `(lower_ino)`, `cf_overlays` deterministically allocates and persists `(overlay_root_ino, lower_ino) -> forked_ino`. Subsequent reads, writes (copy-up), and intra-fork hardlinks all observe the exact same `st_ino` without colliding with `base`'s `InodeCache`/`flock`.
3. **Lower-Dir `rename` & `depth <= 16` Bound**: Renaming an uncopied lower subdirectory creates a child `OverlayDirInode` redirect + whiteout (`O(1)`, zero subtree copy); moving out of an overlay materializes/copies-up; `is_descendant_or_self` walks live parent links; reaching `depth == 16` merges ONLY sparse `(copy_up_map, whiteout_set)` deltas bounded `<= 512 KiB` (returning `ELOOP` above cap, never materializing base entries in Raft).

---

## 5. Eight Cohesive Platform Dependency-Inversion Ports (`PLT-011`)

Every leaf (`ha`, `perf`, `sec`, `ver`) depends ONLY on `plt` headers; concrete implementations are injected solely by `harvest: true` roots (`PLT-008`, `PLT-009`, `PLT-007`, `PLT-012`). `include/harnessfs/platform/ports/` may `#include` ONLY C++ stdlib, `format/`, `platform/crypto/`, and `platform/cluster/`.

| # | Port Interface (`include/harnessfs/platform/ports/`) | Concrete Owner | Consuming Leaves |
|---:|---|---|---|
| 1 | `RpcTransportPort` (mTLS 1.3 client/server + passkey dispatch + emergency issuer-socket close) | `sec#SEC-002` | `ha`, `perf`, `ver` |
| 2 | `RaftLogPort` (replicated append/commit + `QuorumProver` `C_old,new` proof) | `ha#HA-001` | `sec`, `ver` |
| 3 | `MetadataStateMachinePort` (apply/query MVCC inodes, versions, snapshots, security state, & read-only `ManifestReader` view) | `ver#VER-001` + `ver#VER-002` (Wave-2 stub in `PLT-008`) | `ha`, `perf`, `sec` |
| 4 | `StorageTargetPort` (segment read/write + PG locator pin/CAS/proof-gated `erase`) | `ha#HA-002` / `ha#HA-003` | `perf`, `ver` |
| 5 | `CapabilityAuthPort` (Ed25519 capability verify + `DurableReceipt` sign/verify + session fence) | `sec#SEC-004` | `ha`, `perf`, `ver` |
| 6 | `ErasureCodecPort` (stripe-level batch encode/decode/reconstruct — zero per-byte virtual dispatch) | `perf#PERF-004` | `ha` (`HA-003`, `HA-005`, `HA-009`) |
| 7 | `PlacementResolverPort` (deterministic PG placement lookup & repair-flow certification) | `perf#PERF-005` | `plt#PLT-004`, `ha`, `sec#SEC-006` |
| 8 | `MetricsAndBudgetPort` (lock-free HDR `MetricsSink`, `QuotaReservePort`, `BufferPool`/`MemoryBudget`, `BackgroundSchedulerBudget`) | `perf#PERF-005` + `ver#VER-005` + `plt#PLT-011` | `ha`, `perf`, `sec`, `ver` |
