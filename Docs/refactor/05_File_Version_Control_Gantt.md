# 05_File_Version_Control — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/05_File_Version_Control_Blueprint.md` (`blueprint_id: ver`, `sha256: d2e34060aaf97f55`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **8** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **8** | Total Est LOC: **24,700**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[ ]` | `VER-001` | Unified Raft+RocksDB MVCC Inode, Dentry, Topology & Lazy `OverlayDirInode` Core | `3,400 / loc<4600` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-001.sh` |
| `L3` | `[ ]` | `VER-008` | Authenticated Epoch-Rotatable `FileHandle`/`DirectoryCookie` HMAC, Virtual `user.hfs.version.*` Xattrs & Cleanup of `HFS-C-0016` | `2,100 / loc<3500` | `[VER-001, plt#PLT-001, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-008.sh` |
| `L3` | `[ ]` | `VER-002` | Cross-Inode `HFMB` v2 Merkle COW Sharing (`height` + `created_raft_sequence`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication | `3,900 / loc<4800` | `[VER-001, plt#PLT-001, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-002.sh` |
| `L3` | `[ ]` | `VER-003` | Two-Tier Content-Addressed `'HFVR'` v2 `VersionCatalog`, O(1) Lazy `100k`-File `cow_fork_tree`, `FILEWRITE`-Safe Rollback & Branch CAS, & Rebuilt `SnapshotCatalog` | `4,200 / loc<4800` | `[VER-001, VER-002, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-003.sh` |
| `L3` | `[ ]` | `VER-004` | Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFSGCP'` v2, `file_versions` + `OpenVersionPin` + `OverlayBase` Fences, Joint-Consensus Quorum & Anti-Resurrection) | `2,600 / loc<3800` | `[VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-011]` | `verify/gates/VER-004.sh` |
| `L3` | `[ ]` | `VER-005` | Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection | `3,100 / loc<4200` | `[VER-001, VER-003, VER-004, plt#PLT-002, plt#PLT-011]` | `verify/gates/VER-005.sh` |
| `L4` | `[ ]` | `VER-006` | FUSE `.hfs/` Shadow Tree, `FICLONE`/`copy_file_range` Zero-Copy Hook & Concrete Agent-Harness Workflow Suite (SWE-Bench / Parallel Rollouts / Build Cache) | `3,100 / loc<4200` | `[VER-001, VER-002, VER-003, VER-004, VER-005, VER-008, plt#PLT-006, plt#PLT-011]` | `verify/gates/VER-006.sh` |
| `L5` | `[ ]` | `VER-007` | Formal Rust Model Extension for Versioning/Overlays, Live Trace Conformance, Versioned DR/Upgrade & Enterprise `HFS-E-0013` WORM ABI Dry-Run Gate | `2,300 / loc<3400` | `[VER-003, VER-004, VER-005, VER-006, plt#PLT-004, plt#PLT-005]` | `verify/gates/VER-007.sh` |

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
```
