# Wave 0 Stop-Bleeding Closure Gate Ledger (`M-000`)

## Gate Identity & Barrier Policy
- **Blueprint Item**: `top#M-000` (`Docs/refactor/00_Master_Refactor_Blueprint.md`, `Docs/refactor/stack_ir.json`)
- **Layer / Tier**: `L0` / `T0` (strict local hard-fail; `exit 77` is forbidden on `T0`)
- **Oracle**: `verify/gates/M-000.sh`
- **Budget**: `loc < 1200` (`est_loc: 850`; hard cap `< 5000`)
- **Resolves**: `AUD-SEC-01`, `AUD-BUILD-03`
- **Dependencies**: `plt#PLT-000`, `plt#PLT-010`, `perf#PERF-000`, `sec#SEC-001`
- **Strict Wave 0 -> Wave 1 Barrier**: `M-000` MUST pass and commit on `main` before dispatching ANY `L1` item (`plt#PLT-001`, `plt#PLT-002`, `plt#PLT-003`, `plt#PLT-004`, `plt#PLT-005`, `plt#PLT-006`, `plt#PLT-011`, `top#M-010`).

---

## Wave 0 Commit Ledger (`main`, Baseline `b697649`)

| Order | Item | Commit SHA | Parent SHA | Files | Ins (+) | Del (-) | Changed LOC | Budget | Status |
|---:|---|---|---|---:|---:|---:|---:|---|---|
| 0 | Baseline | `b697649884a2465b51af15eb5d88e3d8f331c47e` | `5d7e5bf` | — | — | — | — | — | `refactor/v2-b3ehive-blueprint` |
| 1 | `plt#PLT-000` | `b77e652f879656d6b5a0b46bb07d191aa91e90fc` | `b697649` | 16 | 2390 | 741 | 3131 | `< 3200` | Closed & re-verified by `M-000.sh` |
| 2 | `plt#PLT-010` | `b88e702fa634a99a0b8c2c9fc3d87b96f64418c7` | `b77e652` | 5 | 446 | 7 | 453 | `< 1200` | Closed (`PLT-010.sh` PASS) |
| 3 | `perf#PERF-000` | `525bbca495bd7de406b6f76c7850bb352cdbc267` | `b88e702` | 6 | 1702 | 611 | 2313 | `< 2500` | Closed (`PERF-000.sh` PASS) |
| 4 | `sec#SEC-001` | `a0d5cf1c2aaf64a21e171b786b49af93401482c5` | `525bbca` | 52 | 1690 | 675 | 2365 | `< 2400` | Closed (`SEC-001.sh` PASS) |
| 5 | `top#M-000` | Pending commit on `main` | `a0d5cf1` | 2 | — | — | `< 1200` | `< 1200` | Closure gate active |

---

## Verified Wave 0 Stop-Bleeding Evidence

1. **Backdoor Removal & FUSE3 Safety (`perf#PERF-000`)**:
   - `0` matches for `\b(system|popen)\s*\(` and `0` matches for `RESULT_BASE` across `src/` and `include/`.
   - `src/client/mount/mount.cc` removes the `::system()` backdoor, `RESULT_BASE` marker writes, custom `dlopen` ABI shims, and `geteuid() == 0` privilege bypasses.
   - Uses official `<fuse3/fuse_lowlevel.h>` guarded cleanly behind `#if defined(__linux__) && __has_include(<fuse3/fuse_lowlevel.h>)`, null-context fail-closed checks, `fuse_req_getgroups()`, `access()` `ENOSYS`, and overflow-safe timestamp handling.
   - Verified via ASan+UBSan `mount_contract_test`, `clang++ -MD/-MF` depfile audit, and outer poisoned-`PATH` + `RESULT_BASE` child-spawn canary.

2. **Legacy `v0.1` Harness Teardown & Quarantine (`plt#PLT-010`)**:
   - `tools/harnessfs_execution_tick.sh` and `tools/harnessfs_execution_controller.py` (direct execution, `main()`, and AST-verified `__main__` guard) fail closed with exit code `2` and non-empty stderr notice.
   - `Docs/refactor/archive/inert_archive_manifest.json` pins all `6` quarantined legacy files (`tools/harnessfs_execution_tick.sh`, `tools/harnessfs_execution_controller.py`, `tools/harnessfs_execution_authority.py`, `tools/harnessfs_loc_auditor.py`, `tools/harnessfs_task_finalize.py`, `tests/test_harnessfs_execution_controller.py`) by `byte_size`, `line_count`, `git_blob_sha256`, `raw_sha256`, and `git_blob_sha1`, with `0` active build/source references.
   - `Docs/refactor/archive/legacy_v01_harness_provenance.md` records full quarantine provenance; `tools/hfs_plan.py` and `tests/test_hfs_plan.py` remain unmodified vs `b697649`.

3. **Security Scrub & Active-Path Leak Gate (`sec#SEC-001`)**:
   - `SECURITY.md` (`security@harnessfs.org`, GitHub PVR URI) and `provenance/` (`README.md`, SLSA v1 `harnessfs-community.source.intoto.json`) are scrubbed of RFC 2606 stub domains and verified by SHA-256.
   - All `46` JSON evidence files in `Artifacts/evidence/community-deployment/` are redacted in place, with `15` non-HarnessFS NFSv4.2/mdadm files explicitly classified.
   - `provenance/security_scan.py --self-test` and `--milestone L0 --json` pass on both `/usr/bin/python3` (`3.9.6`) and `/opt/homebrew/bin/python3` (`3.15.2`) with `plt010_verified: true`, `plt010_excluded_count: 6`, `active_violations: 0`, `ratchet_violations: 0`, and `historical_artifact_violations: 0`.

4. **Build Root, Boundary & Baseline Verification (`plt#PLT-000` & Oracles)**:
   - Root `CMakeLists.txt` and `tools/build/` enforce locked offline dependencies (`dependencies.v1.json`, 6 pinned C++ deps), `HfsModule.cmake` `PUBLIC` `STATIC_LIBRARY` linkage, and `6` validation profiles (`cpp-build`, `cpp-unit`, `rust-build`, `rust-unit`, `community-production`, `v2-refactor`).
   - `src/build_smoke.cc` and `benchmarks/analysis/src/.lib.rs.gdtp68cb` remain deleted (`tests/cpp/build_smoke.cc` intact).
   - Real `clang++ -MD/-MF` depfile checking and synthetic relative-path negative rejection pass via `tools/build/verify_module_boundaries.py`.
   - All `6` `tools/build/run-profile` profiles execute cleanly on macOS via `tools/build/native_macos_driver.py` (with `cmake`/`ctest` executed automatically when `cmake` is available).
   - `tests/test_hfs_plan.py` passes `23/23` tests; all `11` baseline/smoke Rust crates pass `83/83` tests (`--locked --offline`).
   - `Docs/refactor/verify/verify_v22_blueprint.py --mode fast`, `b3ehive validate stack --strict-budget`, and `b3ehive validate boundaries --strict-budget` pass (`8` blueprints, `95` items, `515` edges).
   - Zero diff vs `b697649` across all `5` immutable artifacts: `Docs/refactor/optimization/`, `Docs/refactor/optimization_v21/`, `Docs/refactor/optimization_v22/`, `Docs/refactor/optimization_v22/rubric_v22.json`, and `Docs/refactor/verify/verify_refactor_blueprint.py`.

---

## Ratchets & Host Deferrals Carried Forward

1. **Module Boundary & `DEFER` Ratchet (`tools/build/boundary_ratchet.v1.json`)**:
   - `forbidden_includes`: `32` (`2` retiring at `M-010` via `plt#PLT-004`, `26` at `M-020`, `2` at `M-030`, `2` at `M-040`); `new_forbidden_count == 0`, `retired_violation_includes_count == 0`.
   - `forbidden_cmake_src_deps`: `35` (`1` retiring at `M-010`, `30` at `M-020`, `2` at `M-030`, `2` at `M-040`); `new_forbidden_cmake_count == 0`.
   - `defer_allowlist`: `9` paths (`1` `tests/model/namespace/conformance/hfs-module.cmake` retiring at `L1` `plt#PLT-005`, `<= 1` & `0` in `src/` at `M-040`, `0` repo-wide at `M-050`); `new_defer_count == 0`.
   - `unowned_src_include_count == 0`, `ambiguous_role_count == 0`, `stray_dotfiles_count == 0`, `bad_extensions_count == 0`, `cargo_forbidden_count == 0`, `bp_sccs_outside_allowlist == []`, `item_sccs_outside_allowlist == []`, `python_bad_imports == []`.

2. **Security Scan Ratchet (`provenance/security_scan_ratchet.v1.json`)**:
   - `17` ratcheted entries (`6` historical docs/blueprints, `4` permanent negative SBOM fixtures + `verify/gates/PLT-010.sh`, `4` `L4` `sec#SEC-009` packaging/SBOM files, `3` `L5` `sec#SEC-007` release crates), enforced under `monotonic_multiset_sha256`.

3. **Legacy Durability-Bypass Ratchets (`L2` / `L4` / `L5`)**:
   - `HFS_DEFER_FILE_DURABILITY` is strictly confined to the single legacy line `src/one_host/assembly.cc:457` (ratcheted for removal at `L2` `ha#HA-003` / `M-020`), with `0` occurrences in `include/`, `verify/`, `tests/harness/`, or any other `src/` file, and `unset` during all gate runs.
   - `HFS_ALLOW_FILE_DEVICE` in `src/` and `include/` is strictly confined to legacy files `src/one_host/assembly.cc`, `src/control/control.cc`, and `include/harnessfs/control/control.hpp` (ratcheted for `L2` `ha#HA-003`, `L4` `plt#PLT-007`/`plt#PLT-012`, and `L5` `ha#HA-008`).

4. **`PLT-000.sh` Tip-Only Diff Note & `T1` Linux CI Deferral**:
   - `verify/gates/PLT-000.sh:209-221` runs an unfiltered `git diff --name-only b697649` against `HEAD`, which was written for `PLT-000` at tip `b77e652` and fails once subsequent Wave 0 commits land. `verify/gates/M-000.sh` preserves `PLT-000.sh` unmodified, verifies commit `b77e652` scope/budget directly (`16` files, `3131 < 3200` LOC), and re-executes all `PLT-000` functional checks against `HEAD`.
   - Live `cmake`/`ctest` builds (when `cmake` is absent on the `T0` macOS host) and live Linux `/dev/fuse` mount runtime (`LibfuseSession`) are deferred to `T1` Linux CI (`cmake`/`ctest` runs automatically wherever `cmake` is installed).

---

## L1 Admission Verdict

Wave 0 (`PLT-000`, `PLT-010`, `PERF-000`, `SEC-001`, `M-000`) satisfies all `L0` stop-bleeding, quarantine, scrub, build, boundary, and oracle requirements. Upon commit of `Docs/refactor/waves/W0_gate.md` and `verify/gates/M-000.sh` with a passing run of `verify/gates/M-000.sh`, Wave 1 (`L1`: `PLT-001`, `PLT-002`, `PLT-003`, `PLT-004`, `PLT-005`, `PLT-006`, `PLT-011`, `M-010`) is unblocked.
