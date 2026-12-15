# HarnessFS v2.2 Opaque-Box E2E Test Suite (`tests/e2e_v22/`)

Requirement-driven, opaque-box 4-tier E2E test suite for **HarnessFS v2.2** (`hfsd` + `hfs`, zero external DB/daemon fleet).

## Architecture

```
tests/e2e_v22/
├── README.md
├── run_e2e.py                 # Auto-discovers tier{1,2,3,4}/test_*.py
├── lib/
│   ├── __init__.py
│   ├── registry.py            # E2ETestCase, TestRegistry, exit code constants
│   ├── env.py                 # HostCapabilities, EphemeralKeys, E2EContext, binary discovery
│   └── assertions.py          # hfs.cli.v2 / v2.1, CRC32C, 12B+4B wire frames, Git pkt-line
├── tier1/                     # Happy-path functional & contract tests (>=6 per feature)
├── tier2/                     # Boundary, negative, & adversarial tests (>=6 per feature)
├── tier3/                     # Pairwise cross-feature integration tests (E2E-M3)
└── tier4/                     # Real-world end-to-end application scenarios (E2E-M3)
```

All tests are derived exclusively from the normative specifications (`Docs/refactor/specs/*`, `Docs/refactor/00..07`, `Docs/refactor/Blueprint_Topology_Advisor_Truth.{md,json}`, and `Docs/refactor/verify/advisor_query.py`) without depending on internal C++ headers.

## CLI Usage

Run from repository root:

```bash
# Validate runner, harness helpers, and assertion contracts
python3 tests/e2e_v22/run_e2e.py --self-test

# List all discovered tests
python3 tests/e2e_v22/run_e2e.py --list

# Run Tier 1 & Tier 2 for a specific feature (e.g., F2 Topology Advisor)
python3 tests/e2e_v22/run_e2e.py --tier 1 --feature F2
python3 tests/e2e_v22/run_e2e.py --tier 2 --feature F2

# Run only T0 tests (offline macOS/Linux) with explicit binaries & JSON report
python3 tests/e2e_v22/run_e2e.py --t0-only --hfs-bin /path/to/hfs --hfsd-bin /path/to/hfsd --report-json /tmp/e2e_report.json

# Run all tiers strictly (fail if any T1/T2/T2+ test returns 77)
python3 tests/e2e_v22/run_e2e.py --tier all --strict-all-tiers
```

### Binary Discovery Order
For both `hfs` and `hfsd`:
1. `--hfs-bin` / `--hfsd-bin` CLI flag
2. `HFS_BIN` / `HFSD_BIN` environment variable
3. `.hfs-build/*/tree/**/{hfs,hfsd}` and `.hfs-build/**/{hfs,hfsd}`
4. `build/**/{hfs,hfsd}`
5. `PATH` (`shutil.which`)

Directories and non-executable files are skipped.

## Exit Code & Hardware Tiering Semantics (`0 / 77 / 1`)

Per-test status mapping:
- **`0` (`PASS`)**: Test assertions succeeded.
- **`77` (`UNQUALIFIED_ENV`)**: Genuine hardware/OS/kernel/lab requirement is not satisfied on the host (via `UnqualifiedEnvError`). **NEVER converted to `0` on `T1`/`T2`/`T2+` tests.**
- **`1` (`FAIL`)**: Test assertion failed, target binary crashed/non-compliant, or a required `T0` binary (`ctx.require_hfs()` / `ctx.require_hfsd()`) is missing (`MissingBinaryError`).

Runner exit codes:
- `0`: At least 1 test executed, `failed == 0` (and `unqualified_env == 0` if `--strict-all-tiers`).
- `1`: `failed > 0`, or `0` tests matched, or `--strict-all-tiers` saw `unqualified_env > 0`.
- `2`: Invalid CLI arguments.

### Hardware Tiers
- **`T0`**: Runs offline on macOS and Linux using deterministic ephemeral Ed25519 / X.509 keys (`ctx.keys`) inside an isolated `ctx.workdir`. Tests requiring `hfs`/`hfsd` MUST call `ctx.require_hfs()` / `ctx.require_hfsd()` and fail (`1`) if missing.
- **`T1`**: Requires Linux KVM (`/dev/kvm`), `/dev/fuse`, `dm-flakey`, `io_uring`, `netns`, or `systemd`. Must call `ctx.require_t1(...)` -> exits `77` on macOS.
- **`T2`**: Requires 4-node 25GbE + NVMe bare-metal lab (`HFS_T2_LAB_CONFIG` on Linux). Must call `ctx.require_t2(...)` -> exits `77` on macOS.
- **`T2+`**: Requires `8`/`16`/`64+` multi-cell scale lab (`HFS_T2_PLUS_LAB_CONFIG` on Linux). Must call `ctx.require_t2_plus(...)` -> exits `77` on macOS.

## Frozen Test Module Contract (for `E2E-M2` & `E2E-M3`)

1. Place test files in `tier1/test_*.py`, `tier2/test_*.py`, `tier3/test_*.py`, or `tier4/test_*.py`.
2. Each module MUST export `register_tests(registry: TestRegistry) -> None` registering unique `E2ETestCase(id, tier, hw_tier, feature, title, fn)` entries:
   - `tier` in `{1, 2, 3, 4}`
   - `hw_tier` in `{"T0", "T1", "T2", "T2+"}`
   - `feature` in `"F1".."F9"`
3. Test signature: `fn(ctx: E2EContext) -> int` (returning `0`, `77`, or `1`, or raising `AssertionError` / `MissingBinaryError` / `UnqualifiedEnvError`).
4. Available `E2EContext` attributes & helpers:
   - `ctx.repo_root`, `ctx.workdir` (auto-cleaned temp dir), `ctx.hfs_bin`, `ctx.hfsd_bin`
   - `ctx.advisor_script`, `ctx.verify_blueprint_script`, `ctx.truth_json_path`
   - `ctx.host` (`HostCapabilities`), `ctx.keys` (`EphemeralKeys`: `ed25519_keypair`, `sign_ed25519`, `verify_ed25519`, `x509_self_signed`, `role_keys`)
   - `ctx.require_hfs()`, `ctx.require_hfsd()`
   - `ctx.require_t1(...)`, `ctx.require_t2(...)`, `ctx.require_t2_plus(...)`
   - `ctx.run_cmd(...)`, `ctx.run_advisor(...)`, `ctx.spawn_daemon(...)`, `ctx.daemon_logs(proc)`
5. Available `lib.assertions` helpers:
   - `check(cond: bool, msg: str = "") -> None` (non-strippable under `python3 -O`)
   - `assert_cli_v2_envelope(obj, expected_cmd=None, expected_ok=None, expected_exit_code=None)`
   - `assert_cli_v21_envelope(obj, expected_cmd=None, expected_ok=None, expected_exit_code=None, require_path_b64=False, u64_fields=())`
   - `crc32c(data: bytes) -> int`
   - `encode_hfs_frame(magic: bytes, major: int, minor: int, payload: bytes) -> bytes`
   - `parse_hfs_frame(raw: bytes) -> tuple[bytes, int, int, bytes]`
   - `assert_git_pktline_not_json(raw_bytes: bytes)`
