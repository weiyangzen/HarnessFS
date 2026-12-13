# 05_File_Version_Control — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/05_File_Version_Control_Blueprint.md` (`blueprint_id: ver`, `sha256: 924b04bf01f754da`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **7** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **7** | Total Est LOC: **23,000**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L3` | `[ ]` | `VER-001` | Unified Raft-Backed MVCC Namespace Engine (Merging `core`, `topology`, `directory`, `attributes` + Authenticated `FileHandle` & Directory Cookies) | `4,400 / loc<4900` | `[plt#PLT-000, plt#PLT-001, plt#PLT-002, plt#PLT-003, plt#PLT-006]` | `verify/gates/VER-001.sh` |
| `L3` | `[ ]` | `VER-002` | Merkle `HFMB` v2 COW Structural Sharing (`child.generation <= block.generation`), Disk-Backed `ManifestStore`, `O(changed*log N)` Diff & Unified `file/` Publication | `3,900 / loc<4800` | `[VER-001, plt#PLT-001, plt#PLT-003]` | `verify/gates/VER-002.sh` |
| `L3` | `[ ]` | `VER-003` | Content-Addressed `VersionRecord` DAG, Monotonic Rollback, O(1) COW File/Workspace Forks, Named Tags/Branches, Retention Policies & Fixed `SnapshotCatalog` | `4,100 / loc<4800` | `[VER-001, VER-002, plt#PLT-001, plt#PLT-002, plt#PLT-003]` | `verify/gates/VER-003.sh` |
| `L3` | `[ ]` | `VER-004` | Version-Safe Proof-Gated GC v2 (BLAKE3 `'HFSGCP'` v2, `file_versions` Fence, Joint-Consensus Quorum & Anti-Resurrection Invariant) | `2,400 / loc<3600` | `[VER-002, VER-003, plt#PLT-001, plt#PLT-002, plt#PLT-003]` | `verify/gates/VER-004.sh` |
| `L3` | `[ ]` | `VER-005` | Inode & Version-Aware Quota Accounting, Shared-Extent Delta Charging & Strict Repair-Reserve Protection | `3,100 / loc<4200` | `[VER-001, VER-003, VER-004, plt#PLT-002]` | `verify/gates/VER-005.sh` |
| `L4` | `[ ]` | `VER-006` | FUSE `.hfs/` Shadow Tree, Virtual Version Xattrs, `FICLONE`/`copy_file_range` Zero-Copy Hook & Agent-Harness Workflow Primitives | `3,000 / loc<4200` | `[VER-001, VER-002, VER-003, VER-004, VER-005, plt#PLT-006]` | `verify/gates/VER-006.sh` |
| `L5` | `[ ]` | `VER-007` | Formal Rust Model Extension for File Versioning, Live Trace Conformance & Versioned Backup/Restore/Upgrade E2E Gate | `2,100 / loc<3200` | `[VER-003, VER-004, VER-005, VER-006, plt#PLT-005]` | `verify/gates/VER-007.sh` |

```mermaid
flowchart LR
    VER_001["VER-001 [ ]"]
    VER_002["VER-002 [ ]"]
    VER_003["VER-003 [ ]"]
    VER_004["VER-004 [ ]"]
    VER_005["VER-005 [ ]"]
    VER_006["VER-006 [ ]"]
    VER_007["VER-007 [ ]"]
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
    VER_003 --> VER_007
    VER_004 --> VER_007
    VER_005 --> VER_007
    VER_006 --> VER_007
```
