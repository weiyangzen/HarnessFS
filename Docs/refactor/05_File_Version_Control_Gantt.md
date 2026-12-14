# 05_File_Version_Control — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/05_File_Version_Control_Blueprint.md` (`blueprint_id: ver`, `sha256: ee20993a5b17e0c7`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **11** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **11** | Total Est LOC: **34,150**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[ ]` | `VER-001` | Unified Raft+RocksDB (9-CF) MVCC Inode, Dentry, Topology, Lazy `OverlayDirInode` Core & `HFS-C-0016` Cleanup | `3,500 / loc<4600` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-001.sh` |
| `L3` | `[ ]` | `VER-008` | Authenticated 72-Byte Epoch-Rotatable `EncodedHandle` HMAC (HKDF Domain Subkeys) & Virtual `user.hfs.version.*` Xattrs | `2,050 / loc<3500` | `[VER-001, plt#PLT-001, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-008.sh` |
| `L3` | `[ ]` | `VER-002` | Cross-Inode `HFMB` v2 Merkle COW Sharing (Strict Height `<= 16`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication | `3,900 / loc<4800` | `[VER-001, plt#PLT-001, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-002.sh` |
| `L3` | `[ ]` | `VER-003` | Two-Tier Content-Addressed `'HFVR'` v2 `VersionCatalog`, O(1) Lazy `100k`-File `cow_fork_tree`, `FILEWRITE`-Safe Rollback & Branch CAS, & Unified RocksDB `SnapshotCatalog` | `4,200 / loc<4800` | `[VER-001, VER-002, plt#PLT-001, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-003.sh` |
| `L3` | `[ ]` | `VER-004` | Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFGP'` v2, 6 `ReferenceFence`s, Tagged `QuorumCert` & Anti-Resurrection) | `2,600 / loc<3800` | `[VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-004.sh` |
| `L3` | `[ ]` | `VER-005` | Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection | `3,100 / loc<4200` | `[VER-001, VER-003, VER-004, plt#PLT-002, plt#PLT-011]` | `verify/gates/VER-005.sh` |
| `L4` | `[ ]` | `VER-006` | Bit-63 Bounded-Table `.hfs/` FUSE Shadow Tree & Whole/Range-Splicing `FICLONE`/`copy_file_range` Hook | `2,600 / loc<3800` | `[VER-001, VER-002, VER-003, VER-004, VER-005, VER-008, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-006.sh` |
| `L5` | `[ ]` | `VER-007` | Standalone Community 32-Agent Rollout, Rust Model Trace Conformance, Versioned DR/Upgrade & Neutral Retention-Hook Dry-Run Gate | `2,700 / loc<3800` | `[VER-003, VER-004, VER-005, VER-006, plt#PLT-004, plt#PLT-005, plt#PLT-009, plt#PLT-012]` | `verify/gates/VER-007.sh` |
| `L6` | `[ ]` | `VER-009` | Wave-6 Atomic `CertifiedRootTxnV2` Engine (Raft-Embedded `ApplyBundle`, 5-Key Idempotency & 9-CF `0x40..0x48` Projections) | `3,350 / loc<4700` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-001, VER-005]` | `verify/gates/VER-009.sh` |
| `L6` | `[ ]` | `VER-010` | Wave-6 `HFGP` v2.1 (+128 B + Canonical `QuorumCertV21`), Full Root-Union & Restripe-Pin Recursive Barrier, Feature-Activation Drain & Repo Quota | `3,150 / loc<4550` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-004, VER-005, VER-009]` | `verify/gates/VER-010.sh` |
| `L6` | `[ ]` | `VER-011` | Wave-6 Repository Lower-Tree `01:20:42` Identity Resolver, `RepositoryWorkspaceV2` & `.hfs/{repository,topology}/` Virtual Views | `3,000 / loc<4400` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014, VER-003, VER-006, VER-009]` | `verify/gates/VER-011.sh` |

```mermaid
flowchart LR
    VER_001["VER-001 [ ]"]
    VER_008["VER-008 [ ]"]
    VER_002["VER-002 [ ]"]
    VER_003["VER-003 [ ]"]
    VER_004["VER-004 [ ]"]
    VER_005["VER-005 [ ]"]
    VER_006["VER-006 [ ]"]
    VER_007["VER-007 [ ]"]
    VER_009["VER-009 [ ]"]
    VER_010["VER-010 [ ]"]
    VER_011["VER-011 [ ]"]
    VER_001 --> VER_008
    VER_001 --> VER_002
    VER_001 --> VER_003
    VER_002 --> VER_003
    VER_002 --> VER_004
    VER_003 --> VER_004
    VER_001 --> VER_005
    VER_003 --> VER_005
    VER_004 --> VER_005
    VER_001 --> VER_006
    VER_002 --> VER_006
    VER_003 --> VER_006
    VER_004 --> VER_006
    VER_005 --> VER_006
    VER_008 --> VER_006
    VER_003 --> VER_007
    VER_004 --> VER_007
    VER_005 --> VER_007
    VER_006 --> VER_007
    VER_001 --> VER_009
    VER_005 --> VER_009
    VER_004 --> VER_010
    VER_005 --> VER_010
    VER_009 --> VER_010
    VER_003 --> VER_011
    VER_006 --> VER_011
    VER_009 --> VER_011
```
