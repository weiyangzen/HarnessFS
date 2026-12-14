# 06_Monorepo_GitLab — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/06_Monorepo_GitLab_Blueprint.md` (`blueprint_id: git`, `sha256: 732b389d398708cd`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **15** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **15** | Total Est LOC: **49,050**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L6` | `[ ]` | `GIT-001` | Canonical `HFDT` v2.1 (MSB-9-Bit Compressed Binary Radix Trie), `HFCM` v2.1 Commit DAG & `BlobCID` Identity Engine | `3,100 / loc<4500` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-001.sh` |
| `L6` | `[ ]` | `GIT-002` | Atomic Repository & Subtree `CertifiedRootTxnV2` + Raft-Embedded `ApplyBundle` & 10-Step Publication Coordinator | `3,500 / loc<4750` | `[GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-002.sh` |
| `L6` | `[ ]` | `GIT-003` | Hardened Dual-Hash SHA-1 / SHA-256 `GitObjectBindingV2` Projection, Empty-Dir Policy & Exact Signed Envelopes | `3,450 / loc<4700` | `[GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-003.sh` |
| `L6` | `[ ]` | `GIT-004` | Bounded Quarantine Packfile Ingestion, Full Integrity/Closure Verification, Versioned Bomb Limits & External Gitlinks | `3,600 / loc<4850` | `[GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-004.sh` |
| `L6` | `[ ]` | `GIT-005` | Security-Partitioned Reachability Bitmaps & Bounded Streaming Packfile Generator | `3,350 / loc<4600` | `[GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-005.sh` |
| `L6` | `[ ]` | `GIT-006` | Git Protocol v0/v1/v2 Fetch Negotiation, Authorized Promisor Hydration & Bounded Negotiation CPU Caps | `3,400 / loc<4750` | `[GIT-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-006.sh` |
| `L6` | `[ ]` | `GIT-007` | Git `receive-pack` Atomic Multi-Ref Push, Negotiation-Snapshot Ref CAS & Strict Refname Validation | `3,300 / loc<4700` | `[GIT-002, GIT-004, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-007.sh` |
| `L6` | `[ ]` | `GIT-008` | Separated Smart HTTP (`hfsd --git-gateway`) & Restricted-OpenSSH (`hfs git serve --stdio`) Ingress Transport Adapters | `3,050 / loc<4400` | `[GIT-006, GIT-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-008.sh` |
| `L6` | `[ ]` | `GIT-009` | Algorithm-Bound Signed Event-Sourced Merge Request (`HFEV` v2.1) & Rebase-Safe Inline `ReviewAnchorV2` Engine | `3,100 / loc<4350` | `[GIT-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-009.sh` |
| `L6` | `[ ]` | `GIT-010` | Deterministic Bytewise Trusted-Target `CODEOWNERS`, Protected-Branch Policies & Signed Approval Verifier | `3,350 / loc<4600` | `[GIT-003, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-010.sh` |
| `L6` | `[ ]` | `GIT-011` | Deterministic Merkle 3-Way Tree Merge Engine & Durable `MergeConflictV2` Representation | `3,400 / loc<4700` | `[GIT-002, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-011.sh` |
| `L6` | `[ ]` | `GIT-012` | Fully Scoped Signed CI Check Receipts, Single-Use Runner Leases, Artifact Manifests & At-Least-Once Outbox | `3,050 / loc<4400` | `[GIT-009, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-012.sh` |
| `L6` | `[ ]` | `GIT-013` | Durable Serialized & Speculative Protected-Branch Merge Train Coordinator with Anti-Starvation Eviction | `3,000 / loc<4350` | `[GIT-010, GIT-011, GIT-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-013.sh` |
| `L6` | `[ ]` | `GIT-014` | Repository Workspace Orchestration, Symlink-Contained Views & Storage-Transition Logical Identity Invariance | `3,150 / loc<4550` | `[GIT-008, GIT-013, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-014.sh` |
| `L6` | `[ ]` | `GIT-015` | Complete Live Monorepo Interoperability, 10M-File Lazy Workspace & Honest A/B Git Benchmark Campaign (`G-01..G-16`) | `3,250 / loc<4700` | `[GIT-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016]` | `verify/gates/GIT-015.sh` |

```mermaid
flowchart LR
    GIT_001["GIT-001 [ ]"]
    GIT_002["GIT-002 [ ]"]
    GIT_003["GIT-003 [ ]"]
    GIT_004["GIT-004 [ ]"]
    GIT_005["GIT-005 [ ]"]
    GIT_006["GIT-006 [ ]"]
    GIT_007["GIT-007 [ ]"]
    GIT_008["GIT-008 [ ]"]
    GIT_009["GIT-009 [ ]"]
    GIT_010["GIT-010 [ ]"]
    GIT_011["GIT-011 [ ]"]
    GIT_012["GIT-012 [ ]"]
    GIT_013["GIT-013 [ ]"]
    GIT_014["GIT-014 [ ]"]
    GIT_015["GIT-015 [ ]"]
    GIT_001 --> GIT_002
    GIT_001 --> GIT_003
    GIT_003 --> GIT_004
    GIT_003 --> GIT_005
    GIT_005 --> GIT_006
    GIT_002 --> GIT_007
    GIT_004 --> GIT_007
    GIT_010 --> GIT_007
    GIT_006 --> GIT_008
    GIT_007 --> GIT_008
    GIT_002 --> GIT_009
    GIT_003 --> GIT_010
    GIT_009 --> GIT_010
    GIT_002 --> GIT_011
    GIT_009 --> GIT_011
    GIT_009 --> GIT_012
    GIT_010 --> GIT_012
    GIT_010 --> GIT_013
    GIT_011 --> GIT_013
    GIT_012 --> GIT_013
    GIT_008 --> GIT_014
    GIT_013 --> GIT_014
    GIT_014 --> GIT_015
```
