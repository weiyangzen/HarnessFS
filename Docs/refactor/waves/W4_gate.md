# Wave 4 Full `hfsd`+`hfs` Integration, DR/Quorum-Salvage, Upgrade, Agent Workflows & Packaging Closure Gate Ledger (`M-040`)

## Gate Identity & Barrier Policy
- **Blueprint Item**: `top#M-040` (`Docs/refactor/00_Master_Refactor_Blueprint.md`, `Docs/refactor/stack_ir.json`)
- **Layer / Tier**: `L4` / `T1` (`--t0-only` runs all `T0` integration/hygiene/boundary/binary/Rust/packaging checks and exits `0` on macOS; unknown flags exit `2`; default mode runs all `T0` checks first and exits `77` `UNQUALIFIED_ENV` on non-Linux/non-KVM hosts; qualified Ubuntu 24.04 Linux KVM root executes live `.deb` + `hfsd`/`hfs` + `/dev/fuse` E2E)
- **Oracle**: `verify/gates/M-040.sh`
- **Budget**: `loc < 2200` (`est_loc: 1550`; hard cap `< 5000`)
- **Resolves**: `AUD-ARCH-04`, `AUD-HA-07`, `AUD-BUILD-01`, `AUD-AGENT-01`, `AUD-AGENT-02`
- **Dependencies**: `M-030`, `PLT-007`, `PLT-009`, `PLT-012`, `HA-005`, `HA-006`, `HA-007`, `HA-010`, `PERF-006`, `SEC-009`, `VER-006`
- **Strict Wave 4 -> Wave 5 Barrier**: `M-040` MUST pass and commit on `main` before advancing Wave 5 (`L5`: `HA-008`, `PERF-007`, `SEC-007`, `VER-007`, `M-050`).

---

## Wave 4 Commit Ledger (`main`, Baseline `b697649`, Wave 3 `6c89a0a`)

| Order | Item | Layer | Tier | Commit SHA | Parent SHA | Files | Changed LOC (`--no-renames`) | Budget | Status |
|---:|---|---|---|---|---|---:|---:|---|---|
| 0 | `top#M-030` | `L3` | T1 | `6c89a0a5aeff5de066f336e0781fe40bfaee2edc` | `7d389be` | 2 | 808 | `< 2000` | Closed (`W3` barrier) |
| 1 | `ha#HA-007` | `L4` | T1 | `f317d7b01a7f56325c752ebd76a53e68d0cd2a15` | `d56fd8c` | 15 | 3125 | `< 3200` | Closed (`T0` PASS, `T1` `77`) |
| 2 | `ha#HA-005` | `L4` | T1 | `c12903518fcf5a0cee6ba22f3917d5e664f186b0` | `52cb35f` | 20 | 3947 | `< 4000` | Closed (`T0` PASS, `T1` `77`) |
| 3 | `ha#HA-006` | `L4` | T1 | `4ab14c65e11f79281cf8cb29d43fedd6a940e204` | `c129035` | 9 | 3425 | `< 3500` | Closed (`T0` PASS, `T1` `77`) |
| 4 | `ha#HA-010` | `L4` | T1 | `7d389bef6800a1eca3d1f352b55662d4b2280240` | `4ab14c6` | 9 | 2886 | `< 3000` | Closed (`T0` PASS, `T1` `77`) |
| 5 | `ver#VER-006` | `L4` | T0 | `977f98084151486378db0a45be1aa7e80f63667b` | `6c89a0a` | 6 | 3436 | `< 3500` | Closed (`VER-006.sh` PASS) |
| 6 | `perf#PERF-006` | `L4` | T1 | `5d03c6da046a8bca6f69e3951505d979aedd3f7d` | `977f980` | 17 | 4248 | `< 4800` | Closed (`T0` PASS, `T1` `77`) |
| 7 | `sec#SEC-009` | `L4` | T1 | `310f5d8d75d60ec365c55b89452cd57b17c5ad2a` | `5d03c6d` | 22 | 1809 | `< 2200` | Closed (`T0` PASS, `T1` `77`) |
| 8 | `plt#PLT-009` | `L4` | T1 | `65dcc120704648b2832b1dee74d666111d9f3779` | `310f5d8` | 8 | 3601 | `< 3800` | Closed (`T0` PASS, `T1` `77`) |
| 9 | `plt#PLT-007` | `L4` | T1 | `ade06c669022edd8e35f5c79e4554596f82893cf` | `65dcc12` | 17 | 3399 | `< 3800` | Closed (`T0` PASS, `T1` `77`) |
| 10 | `plt#PLT-012` | `L4` | T1 | `ee57c9dd0a9ac70667c6d9c87d6cc7294ef82cda` | `ade06c6` | 18 | 3664 | `< 3800` | Closed (`T0` PASS, `T1` `77`) |

---

## Wave 4 Ratchet Retirement & Architecture Verification

| Invariant | `M-030` Baseline | `M-040` Achieved | Verification Method |
|---|---:|---:|---|
| Cross-leaf C/C++ `#include` violations repo-wide | `<= 2` (`src/backup/*`) | **`0`** | `tools/build/verify_module_boundaries.py --milestone M-040` (Python 3.9.6 & 3.15.2) |
| Cross-leaf CMake `MODULE_DEPENDENCIES` repo-wide | `<= 2` | **`0`** | `verify_module_boundaries.py --milestone M-040` + negative depfile rejection |
| `cmake_language(DEFER)` under `src/` | `6` (`src/cli/extensions/HFS-C-*`) | **`0`** (`1` repo-wide in `tools/release/reproduce`, retired at `SEC-007`/`M-050`) | `verify_module_boundaries.py --milestone M-040` |
| Hash-duplication lint (`check_no_hash_duplication.py`) | `5` baseline hits (`4` `control.cc` + `1` `frame.cc`) | **`0` violations** (`1` delegating wrapper in `src/rpc/frame/frame.cc`) | `check_no_hash_duplication.py --milestone M-010` |
| Security scan (`provenance/security_scan.py`) | `0` active violations | **`0` active / `0` ratchet violations** | `provenance/security_scan.py --milestone L0` |
| Shipped binaries (`hfsd` + `hfs`, zero external DB/daemon) | Partial `hfsd` | **Live `hfsd` + `hfs` (`hfs.cli.v2` `--json`, mTLS 1.3 RPC E2E)** | `M-040.sh` live mTLS loopback E2E + `SEC-009` two-binary packaging audit |
| All 49 `L0..L4` gate scripts | 38 (`L0..L3`) | **49 / 49 executable, `bash -n` clean, honest tier guards** | `M-040.sh` gate-inventory & `--bad-flag` (`exit 2`) audit |

---

## Hardware Tiering & Honest Sign-Off Notes

1. **`T0` (Executed & Passed Locally on macOS)**:
   - Verifies all 49 `L0..L4` gate scripts, strict wave ancestry (`b697649 -> 02503eb -> eda51ec -> 2534fef -> 6c89a0a` + all 10 L4 leaf commits), `M-040` zero-cross-leaf / zero-`src/`-DEFER boundaries (dual Python + negative depfile rejection), zero hash-duplication/security violations, live compiled `hfsd`+`hfs` mTLS 1.3 RPC E2E (`hfs.cli.v2` JSON & exit codes `0/2/4/5`), Wave-4 DR/quorum-salvage/upgrade/shadow-clone/packaging/SBOM/Rust benchmark suites, `tests/test_hfs_plan.py` (23/23), `verify_v22_blueprint.py --mode fast`, `b3ehive validate stack|boundaries --strict-budget`, `b3ehive gantt --check`, and zero modifications to immutable Campaign 1–3 audit artifacts relative to `b697649`.
2. **`T1` (Qualified Linux Ubuntu 24.04 KVM Root Required)**:
   - On macOS (`Darwin`) or any non-KVM/non-root host, default invocation prints `UNQUALIFIED_ENV` and exits **`77`** (never `0`).
   - On a qualified Ubuntu 24.04 Linux KVM host with `/dev/kvm`, `/dev/fuse`, `dpkg-deb`, `systemd-analyze`, and `CAP_SYS_ADMIN`, `T1` runs live `.deb` packaging + `systemd-analyze security`, live `hfsd` + `hfs` + FUSE3 mounted operator workflow, rolling upgrade, and DR/quorum-salvage verification.

## L5 Admission Verdict

All 10 `L4` leaf items (`HA-005`, `HA-006`, `HA-007`, `HA-010`, `VER-006`, `PERF-006`, `SEC-009`, `PLT-007`, `PLT-009`, `PLT-012`) and `M-040` pass `T0` verification (`verify/gates/M-040.sh --t0-only` -> `0`) with `0` cross-leaf dependencies repo-wide and `0` `src/` `DEFER`s, while `T1` Linux KVM/packaging checks honestly exit `77` (`UNQUALIFIED_ENV`) on macOS. Wave 4 (`L4`) is closed for `T0` execution, unblocking Wave 5 (`L5`: `HA-008`, `PERF-007`, `SEC-007`, `VER-007`, `M-050`).
