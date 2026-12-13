# 04_Security_Hardening — Read-Only Gantt Projection

> **READ-ONLY PROJECTION** generated from `Docs/refactor/04_Security_Hardening_Blueprint.md` (`blueprint_id: sec`, `sha256: 9c4fe9cc12afae19`).
> Do not edit manually or parse back as authority (b3ehive Law 1).

- Items: **7** | Accepted `[x]`: **0** | Submitted `[_]`: **0** | Open `[ ]`: **7** | Total Est LOC: **18,600**

| Layer | Mark | ID | Title | Est / Budget | Depends On | Oracle |
|:---:|:---:|:---:|---|:---:|---|---|
| `L0` | `[ ]` | `SEC-001` | Wave 0 Security Triage: Real Security Contacts, Scrub Leaked LAN/MAC/Sudo Evidence & Bootstrap Advisory Fence | `900 / loc<1800` | `[plt#PLT-000, plt#PLT-001, plt#PLT-003]` | `verify/gates/SEC-001.sh` |
| `L2` | `[ ]` | `SEC-002` | Real OpenSSL 3 Mutual TLS 1.3 Socket Transport, Private Passkey `Server::dispatch` & Hardened Join Bootstrap | `3,900 / loc<4800` | `[SEC-001, plt#PLT-000, plt#PLT-001, plt#PLT-003, plt#PLT-006]` | `verify/gates/SEC-002.sh` |
| `L2` | `[ ]` | `SEC-003` | Real OpenSSL X.509 CA Certificate Chain, Fingerprint, EKU & Revocation Verifier + Identity Mapper | `2,300 / loc<3500` | `[SEC-002, plt#PLT-001, plt#PLT-003]` | `verify/gates/SEC-003.sh` |
| `L2` | `[ ]` | `SEC-004` | Asymmetric Ed25519 Capability Tokens, Replay/Revocation Ledger, Raft-Bound `CommitProof` & Strict-Term Session Fencing | `3,300 / loc<4500` | `[SEC-002, SEC-003, plt#PLT-001, plt#PLT-002, plt#PLT-003]` | `verify/gates/SEC-004.sh` |
| `L2` | `[ ]` | `SEC-005` | Production POSIX Permission, ACL, SUID/SGID & Xattr Quota Security Engine (Wired Live into FUSE) | `2,200 / loc<3500` | `[plt#PLT-001, plt#PLT-006]` | `verify/gates/SEC-005.sh` |
| `L4` | `[ ]` | `SEC-006` | Device-FD TOCTOU Elimination, Bounded `O_NOFOLLOW` Plan IO, Hardened Systemd Unit, Complete `.deb` Dependencies & Binary SPDX SBOM | `2,900 / loc<4200` | `[SEC-001, SEC-002, plt#PLT-000, plt#PLT-001, plt#PLT-002]` | `verify/gates/SEC-006.sh` |
| `L5` | `[ ]` | `SEC-007` | Release Supply-Chain, Seccomp `AUDIT_ARCH`, ELF Normalizer & Full Adversarial Security Matrix Gate | `3,100 / loc<4200` | `[SEC-002, SEC-003, SEC-004, SEC-005, SEC-006, plt#PLT-005]` | `verify/gates/SEC-007.sh` |

```mermaid
flowchart LR
    SEC_001["SEC-001 [ ]"]
    SEC_002["SEC-002 [ ]"]
    SEC_003["SEC-003 [ ]"]
    SEC_004["SEC-004 [ ]"]
    SEC_005["SEC-005 [ ]"]
    SEC_006["SEC-006 [ ]"]
    SEC_007["SEC-007 [ ]"]
    SEC_001 --> SEC_002
    SEC_002 --> SEC_003
    SEC_002 --> SEC_004
    SEC_003 --> SEC_004
    SEC_001 --> SEC_006
    SEC_002 --> SEC_006
    SEC_002 --> SEC_007
    SEC_003 --> SEC_007
    SEC_004 --> SEC_007
    SEC_005 --> SEC_007
    SEC_006 --> SEC_007
```
