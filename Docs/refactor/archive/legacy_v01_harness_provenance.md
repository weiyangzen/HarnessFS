# Legacy `v0.1` Execution-Harness Provenance & Inert-Archive Quarantine (`PLT-010`)

## 1. Historical Origin
The six files listed in `Docs/refactor/archive/inert_archive_manifest.json` originated in the `HarnessFS v0.1.0` blueprint execution harness (inherited from `main` `121aced` and the v2.2 blueprint baseline `b697649`, verified at `PLT-000` baseline `b77e652`). They implemented an earlier cron-driven tmux/Codex scheduler and its unit test suite and are superseded by the HarnessFS v2.2 architecture (`hfsd`, `hfs`, and `b3ehive`).

## 2. Quarantine Rationale (`< 5000` Changed-Line Law, Zero Deletion Waiver)
Deleting all six legacy `v0.1` files totals **41,783** deleted lines (`9 + 5069 + 31757 + 699 + 286 + 3963`). Under `Docs/HarnessFS_Design_Specification.md` §0, deletions count toward `hand_written_changed_lines`, which must remain strictly `< 5000` per item without teardown waivers, and `PLT-010` carries a strict `< 600` changed-line target (`budget_loc: 1200`, `est_loc: 540`).

Accordingly, `PLT-010` deactivates all direct execution entry points on the two `PLT-010`-owned files so every invocation fails closed immediately with exit code `2`, while preserving the historical archive bytes unmodified for the remaining four unowned files:
- `tools/harnessfs_execution_tick.sh`: replaced with a fail-closed bash stub (`exit 2`, removing `/home/sansha/` host paths and `exec /usr/bin/python3 ...`).
- `tools/harnessfs_execution_controller.py`: `main()` returns `2` immediately on entry and `if __name__ == "__main__":` writes a deactivation notice to `stderr` and exits with `raise SystemExit(2)` without invoking `main()`, preserving stdlib-only Python `3.9.6` / `3.15.2` AST validity for `tools/build/verify_module_boundaries.py`.

## 3. Quarantined Inventory & Post-Deactivation Hashes
| Path | Lines | Bytes | `git_blob_sha256` | `git_blob_sha1` | Status |
|---|---:|---:|---|---|---|
| `tools/harnessfs_execution_tick.sh` | 5 | 160 | `b2d009a15564c093d048e10045c083a767ed859b62604fe30d93175cd3d31693` | `eb4e4334cdefe1d0682d4c52034e3ba904a2d4f2` | Deactivated (`owned_by_plt010: true`, exit `2`) |
| `tools/harnessfs_execution_controller.py` | 5076 | 270788 | `d4353f43337e6c5ee35027463647c8decf2344ba9fd1bd814c6ff24a474a6c47` | `f094f567a852978b4b72a0883355c382cfa4a82f` | Deactivated `main()` & `__main__` (`owned_by_plt010: true`, exit `2`) |
| `tools/harnessfs_execution_authority.py` | 31757 | 2074318 | `2c9d958d336225b3aefd0af696977a1b04b72bef300600f63d01ed81cdbd16e0` | `8c558ecc8413c318ab59c0df550218701dd2a037` | Quarantined immutable library (`owned_by_plt010: false`) |
| `tools/harnessfs_loc_auditor.py` | 699 | 33205 | `319f5bac92f0ea04d5cf87eee0220a7c107fd96d43d9971bc2fb1296d96a2080` | `b137350f5ccca09d904fe40c658b4fc1f1d34494` | Quarantined historical tool (`owned_by_plt010: false`) |
| `tools/harnessfs_task_finalize.py` | 286 | 11524 | `4304fddd5c0e83197fed52b71d979477723e61c429f06c074716c3108cc01e3b` | `2d2e3d28a41546f2b183f57a4a4ea4bd9dacd92a` | Quarantined historical template (`owned_by_plt010: false`) |
| `tests/test_harnessfs_execution_controller.py` | 3963 | 203005 | `049729599b1e83e45b3df5873ad7ebd6298e4d61314bd44f8d51b1a4ba3d9f60` | `a90c35966388c42d3605ddff600dd2de2cc5de90` | Quarantined historical test (`owned_by_plt010: false`) |

## 4. Hash Algorithm Definitions
This repository uses Git object format `sha1` (`git rev-parse --show-object-format`), so `git hash-object <path>` yields the 40-hex SHA-1 object ID. To satisfy both `01_Platform_Foundation_Blueprint.md` / `04_Security_Hardening_Blueprint.md` (git-blob SHA-256) and local Git object verification unambiguously, `inert_archive_manifest.json` pins all three deterministic digests computed over exact disk bytes `data`:
- `git_blob_sha256`: `sha256(b"blob " + str(len(data)).encode("ascii") + b"\0" + data)`
- `raw_sha256`: `sha256(data)`
- `git_blob_sha1`: `sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data)` (identical to `git hash-object <path>`)

## 5. `PLT-010` -> `SEC-001` Fail-Closed Verification Contract
Per `V21-GRILL-R3-C41` (`Docs/refactor/04_Security_Hardening_Blueprint.md`), `SEC-001` and active scanners MUST fail closed unless every condition below passes before excluding these six paths from CMake builds, `.deb` packaging, and active PII/secret scans:
1. The `archived_files` path set in `Docs/refactor/archive/inert_archive_manifest.json` equals the exact six paths above.
2. Every file's live on-disk `byte_size`, `git_blob_sha256`, `raw_sha256`, and `git hash-object` (`git_blob_sha1`) exactly match the manifest; any subsequent modification invalidates exclusion.
3. Both `tools/harnessfs_execution_tick.sh` and `tools/harnessfs_execution_controller.py` (`owned_by_plt010: true`) fail closed with exit code `2`, and `tools/harnessfs_execution_controller.py`'s `if __name__ == "__main__":` block does not invoke `main()`.

## 6. Preserved Active Planning Tooling
`tools/hfs_plan.py` and `tests/test_hfs_plan.py` have zero imports or runtime references to `tools/harnessfs_*` and remain active, unmodified relative to `b697649`, and passing (`23/23` tests). Active `CMakeLists.txt`, `tools/build/`, `src/`, `include/`, and `packaging/` contain zero references to the quarantined archive.
