# 06_Monorepo_GitLab — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/06_Monorepo_GitLab_Blueprint.md` (`blueprint_id: git`, `sha256: 379b237ec2a089da`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **15** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **15** | Total Est LOC: **47,750**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L6` | `[ ]` | `GIT-001` | Canonical `HFDT` v2 (9-Bit Compressed Binary Radix Trie), `HFCM` v2 Commit DAG & `BlobCID` Identity Engine | `3,050 / loc<4500` | `[plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-001.sh` |
| `L6` | `[ ]` | `GIT-002` | Atomic Repository & Subtree `CertifiedRootTxnV2` Publication Coordinator | `3,350 / loc<4600` | `[GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-002.sh` |
| `L6` | `[ ]` | `GIT-003` | Bidirectional SHA-1 / SHA-256 `GitObjectBindingV2` Projection & Exact Signed-Object Envelopes | `3,400 / loc<4700` | `[GIT-001, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-003.sh` |
| `L6` | `[ ]` | `GIT-004` | Bounded Quarantine Packfile Ingestion, Delta Reconstruction & Object-Closure Verifier | `3,500 / loc<4800` | `[GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-004.sh` |
| `L6` | `[ ]` | `GIT-005` | Commit-Generation Reachability Bitmaps & Bounded Streaming Packfile Generator | `3,300 / loc<4600` | `[GIT-003, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-005.sh` |
| `L6` | `[ ]` | `GIT-006` | Git Protocol v0/v1/v2 Fetch Negotiation (`ls-refs`, `fetch`, Partial Clone `blob:none`/`tree:<depth>`, Shallow & Promisor Hydration) | `3,300 / loc<4700` | `[GIT-005, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-006.sh` |
| `L6` | `[ ]` | `GIT-007` | Git `receive-pack` Atomic Multi-Ref Push & Unified State-Machine Policy Dispatch | `3,200 / loc<4600` | `[GIT-002, GIT-004, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-007.sh` |
| `L6` | `[ ]` | `GIT-008` | Stateless Smart HTTP (`hfsd --git-gateway`) & SSH Forced-Command (`hfs git serve --stdio`) Transport Adapters | `2,950 / loc<4300` | `[GIT-006, GIT-007, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-008.sh` |
| `L6` | `[ ]` | `GIT-009` | Signed Event-Sourced Merge Request (`HFEventV2`) & Rebase-Safe Inline `ReviewAnchorV2` Engine | `2,950 / loc<4200` | `[GIT-002, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-009.sh` |
| `L6` | `[ ]` | `GIT-010` | Trusted-Target `CODEOWNERS`, Protected-Branch Approval Policies & Signed Commit/Approval Verifier | `3,300 / loc<4600` | `[GIT-003, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-010.sh` |
| `L6` | `[ ]` | `GIT-011` | Deterministic Merkle 3-Way Tree Merge Engine & Durable `MergeConflictV2` Representation | `3,400 / loc<4700` | `[GIT-002, GIT-009, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-011.sh` |
| `L6` | `[ ]` | `GIT-012` | Signed CI Check Receipts, Short-Lived Runner Capabilities, Artifact Manifests & Transactional Webhook Outbox | `2,950 / loc<4300` | `[GIT-009, GIT-010, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-012.sh` |
| `L6` | `[ ]` | `GIT-013` | Durable Serialized & Speculative Protected-Branch Merge Train Coordinator | `2,900 / loc<4200` | `[GIT-010, GIT-011, GIT-012, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-013.sh` |
| `L6` | `[ ]` | `GIT-014` | Repository Workspace Orchestration Service, Recovery-Fork Ref Projection & Native/Git Dual-Visibility Bridge | `3,000 / loc<4400` | `[GIT-008, GIT-013, plt#PLT-000, plt#PLT-013, plt#PLT-014]` | `verify/gates/GIT-014.sh` |
| `L6` | `[ ]` | `GIT-015` | Complete Monorepo Interoperability, 10M-File Lazy Workspace & Honest A/B Git Benchmark Campaign (`G-01..G-16`) | `3,200 / loc<4650` | `[GIT-014, plt#PLT-000, plt#PLT-013, plt#PLT-014, plt#PLT-015, plt#PLT-016]` | `verify/gates/GIT-015.sh` |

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
