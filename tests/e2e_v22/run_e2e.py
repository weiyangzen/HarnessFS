#!/usr/bin/env python3
"""Unified opaque-box E2E test runner for HarnessFS v2.2 (Tiers 1-4)."""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import time
import traceback
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent.parent

if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from lib.assertions import (  # noqa: E402
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
    crc32c,
    encode_hfs_frame,
    parse_hfs_frame,
)
from lib.env import (  # noqa: E402
    E2EContext,
    HostCapabilities,
    MissingBinaryError,
    UnqualifiedEnvError,
    discover_binary,
    probe_host_capabilities,
)
from lib.registry import (  # noqa: E402
    EXIT_BAD_ARGS,
    EXIT_FAIL,
    EXIT_PASS,
    EXIT_UNQUALIFIED_ENV,
    VALID_FEATURES,
    E2ETestCase,
    TestRegistry,
)


def discover_test_modules(
    base_dir: pathlib.Path,
    registry: TestRegistry,
    *,
    module_prefix: str = "e2e_v22_dyn",
) -> List[pathlib.Path]:
    """Auto-discover tier{1,2,3,4}/test_*.py modules exporting register_tests(registry)."""
    loaded_paths: List[pathlib.Path] = []
    for tier_num in (1, 2, 3, 4):
        tier_dir = base_dir / f"tier{tier_num}"
        if not tier_dir.is_dir():
            continue
        for test_file in sorted(tier_dir.glob("test_*.py")):
            mod_name = f"{module_prefix}_t{tier_num}_{test_file.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, str(test_file))
            if spec is None or spec.loader is None:
                raise RuntimeError(f"Failed to load spec for {test_file}")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            reg_fn = getattr(mod, "register_tests", None)
            if not callable(reg_fn):
                raise RuntimeError(
                    f"Test module {test_file} must export register_tests(registry)"
                )
            before_ids = registry.ids()
            reg_fn(registry)
            after_ids = registry.ids()
            if after_ids == before_ids:
                # Gracefully allow empty stub if intended, though normally tests register cases
                pass
            loaded_paths.append(test_file)
    return loaded_paths


def execute_case(
    case: E2ETestCase,
    *,
    repo_root: pathlib.Path,
    hfs_bin: Optional[pathlib.Path],
    hfsd_bin: Optional[pathlib.Path],
    host: HostCapabilities,
    verbose: bool = False,
) -> Dict[str, Any]:
    """Execute a single E2ETestCase inside an isolated E2EContext."""
    t0 = time.monotonic()
    exit_code = EXIT_FAIL
    status = "FAIL"
    detail = ""

    with E2EContext(
        repo_root=repo_root,
        hfs_bin=hfs_bin,
        hfsd_bin=hfsd_bin,
        host=host,
    ) as ctx:
        try:
            raw_rc = case.fn(ctx)
            if isinstance(raw_rc, bool):
                exit_code = EXIT_FAIL
                status = "FAIL"
                detail = (
                    f"Test returned invalid bool {raw_rc!r}; expected int status code (0/77/1)"
                )
            else:
                rc = EXIT_PASS if raw_rc is None else int(raw_rc)
                if rc == EXIT_PASS:
                    exit_code = EXIT_PASS
                    status = "PASS"
                    detail = "ok"
                elif rc == EXIT_UNQUALIFIED_ENV:
                    exit_code = EXIT_UNQUALIFIED_ENV
                    status = "UNQUALIFIED_ENV"
                    detail = "returned 77 (UNQUALIFIED_ENV)"
                else:
                    exit_code = EXIT_FAIL if rc == 0 else rc
                    status = "FAIL"
                    detail = f"returned non-zero status {rc}"
        except UnqualifiedEnvError as exc:
            exit_code = EXIT_UNQUALIFIED_ENV
            status = "UNQUALIFIED_ENV"
            detail = str(exc)
        except MissingBinaryError as exc:
            exit_code = EXIT_FAIL
            status = "FAIL"
            detail = f"MissingBinaryError: {exc}"
        except AssertionError as exc:
            exit_code = EXIT_FAIL
            status = "FAIL"
            detail = f"AssertionError: {exc}"
            if verbose:
                detail += "\n" + traceback.format_exc()
        except Exception as exc:
            exit_code = EXIT_FAIL
            status = "FAIL"
            detail = f"{type(exc).__name__}: {exc}"
            if verbose:
                detail += "\n" + traceback.format_exc()

    duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "id": case.id,
        "tier": case.tier,
        "hw_tier": case.hw_tier,
        "feature": case.feature,
        "title": case.title,
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "detail": detail,
    }


def run_suite(
    cases: Sequence[E2ETestCase],
    *,
    repo_root: pathlib.Path,
    hfs_bin: Optional[pathlib.Path],
    hfsd_bin: Optional[pathlib.Path],
    host: HostCapabilities,
    verbose: bool = False,
    strict_all_tiers: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Run filtered cases and return (runner_exit_code, report_dict)."""
    results: List[Dict[str, Any]] = []
    pass_count = 0
    unqualified_count = 0
    fail_count = 0

    for case in cases:
        res = execute_case(
            case,
            repo_root=repo_root,
            hfs_bin=hfs_bin,
            hfsd_bin=hfsd_bin,
            host=host,
            verbose=verbose,
        )
        results.append(res)
        if res["status"] == "PASS":
            pass_count += 1
        elif res["status"] == "UNQUALIFIED_ENV":
            unqualified_count += 1
        else:
            fail_count += 1

        if verbose or res["status"] != "PASS":
            print(
                f"[{res['status']:15s}] {res['id']} (T{res['tier']}/{res['hw_tier']}/{res['feature']}) "
                f"{res['duration_ms']:.1f}ms — {res['detail']}"
            )
        else:
            print(
                f"[{res['status']:15s}] {res['id']} (T{res['tier']}/{res['hw_tier']}/{res['feature']}) "
                f"{res['duration_ms']:.1f}ms"
            )

    total = len(results)
    if total == 0:
        runner_rc = EXIT_FAIL
    elif fail_count > 0:
        runner_rc = EXIT_FAIL
    elif strict_all_tiers and unqualified_count > 0:
        runner_rc = EXIT_FAIL
    else:
        runner_rc = EXIT_PASS

    report = {
        "schema_version": "hfs.e2e_v22.report.v1",
        "host": {
            "system": host.system,
            "kernel_release": host.kernel_release,
            "arch": host.arch,
            "is_macos": host.is_macos,
            "is_linux": host.is_linux,
            "has_kvm": host.has_kvm,
            "has_dev_fuse": host.has_dev_fuse,
            "has_io_uring": host.has_io_uring,
            "has_dm_flakey": host.has_dm_flakey,
            "has_netns": host.has_netns,
            "has_systemd": host.has_systemd,
            "has_t2_lab": host.has_t2_lab,
            "has_t2_plus_lab": host.has_t2_plus_lab,
        },
        "binaries": {
            "hfs_bin": str(hfs_bin) if hfs_bin else None,
            "hfsd_bin": str(hfsd_bin) if hfsd_bin else None,
        },
        "summary": {
            "total": total,
            "passed": pass_count,
            "unqualified_env": unqualified_count,
            "failed": fail_count,
            "runner_exit_code": runner_rc,
        },
        "results": results,
    }
    return runner_rc, report


def _run_self_test() -> int:
    """Self-test validating runner discovery, filters, 0/77/1 mapping, assertions, and env helpers."""
    # 1. Assertions: CRC32C known Castagnoli vector & frame roundtrip/corruption
    check(crc32c(b"123456789") == 0xE3069283, "CRC32C standard test vector mismatch")
    payload = b"\x01\x02\x03\x04hello-hfs"
    frame = encode_hfs_frame(b"HFPR", 2, 2, payload)
    check(len(frame) == 12 + len(payload) + 4, "Encoded frame length mismatch")
    magic, maj, min_, dec_payload = parse_hfs_frame(frame)
    check((magic, maj, min_, dec_payload) == (b"HFPR", 2, 2, payload), "Decoded frame mismatch")

    # Corrupted CRC, truncated frame, trailing bytes must fail
    bad_crc = frame[:-1] + bytes([frame[-1] ^ 0xFF])
    for bad in (frame[:-1], frame + b"\x00", bad_crc):
        try:
            parse_hfs_frame(bad)
            raise AssertionError("Expected parse_hfs_frame to reject malformed frame")
        except ValueError:
            pass

    # 2. CLI v2 and v2.1 envelope assertions (incl. ok/exit_code, NaN/Inf, u64 bounds)
    v2_ok = {
        "schema_version": "hfs.cli.v2",
        "command": "status",
        "ok": True,
        "exit_code": 0,
        "error_code": "",
        "cluster_uuid": "0194b8c2-1111-4222-8333-444455556666",
        "cluster_epoch": 7,
        "raft_index": 419284,
        "data": {"health": "OK"},
    }
    assert_cli_v2_envelope(v2_ok, expected_cmd="status", expected_ok=True, expected_exit_code=0)
    v2_extra = dict(v2_ok, authority_scope="root")
    raised = False
    try:
        assert_cli_v2_envelope(v2_extra)
    except AssertionError:
        raised = True
    check(raised, "v2 envelope must reject extra keys")

    for bad_v2 in (
        dict(v2_ok, ok=True, exit_code=2, error_code=""),
        dict(v2_ok, ok=False, exit_code=0, error_code="E_FAIL"),
    ):
        raised = False
        try:
            assert_cli_v2_envelope(bad_v2)
        except AssertionError:
            raised = True
        check(raised, f"v2 envelope must reject ok/exit_code contradiction: {bad_v2}")

    raw_non_utf8 = b"/repo/\xff\xfe/file.bin"
    v21_ok = {
        "schema_version": "hfs.cli.v2.1",
        "command": "repo.status",
        "ok": True,
        "exit_code": 0,
        "error_code": "",
        "cluster_uuid": "0194b8c2-1111-4222-8333-444455556666",
        "cluster_epoch": "7",
        "raft_index": "18446744073709551615",
        "authority_scope": "repo:main",
        "elapsed_ms": 1.25,
        "data": {
            "path_b64": base64.b64encode(raw_non_utf8).decode("ascii"),
            "inode_id": "9223372036854775809",
        },
    }
    assert_cli_v21_envelope(
        v21_ok,
        expected_cmd="repo.status",
        expected_ok=True,
        expected_exit_code=0,
        require_path_b64=True,
        u64_fields=("inode_id", "raft_index"),
    )
    v21_int_u64 = json.loads(json.dumps(v21_ok))
    v21_int_u64["data"]["inode_id"] = 9223372036854775809
    raised = False
    try:
        assert_cli_v21_envelope(v21_int_u64, u64_fields=("inode_id",))
    except AssertionError:
        raised = True
    check(raised, "v2.1 must reject integer u64 instead of decimal string")

    for bad_v21 in (
        dict(v21_ok, ok=True, exit_code=3, error_code=""),
        dict(v21_ok, ok=False, exit_code=0, error_code="E_FAIL"),
        dict(v21_ok, elapsed_ms=float("nan")),
        dict(v21_ok, elapsed_ms=float("inf")),
        dict(v21_ok, cluster_epoch=2**64),
        dict(v21_ok, raft_index=2**65),
    ):
        raised = False
        try:
            assert_cli_v21_envelope(bad_v21)
        except AssertionError:
            raised = True
        check(raised, f"v2.1 envelope must reject invalid field: {bad_v21}")

    # 3. Git pkt-line assertion
    pkt = b"001e# service=git-upload-pack\n0000"
    pkts = assert_git_pktline_not_json(pkt)
    check(pkts == [b"# service=git-upload-pack\n", None], "pkt-line parse mismatch")
    raised = False
    try:
        assert_git_pktline_not_json(json.dumps(v2_ok).encode("utf-8"))
    except AssertionError:
        raised = True
    check(raised, "pkt-line assertion must reject JSON envelope")

    # 4. Synthetic fixture discovery, tiering, binary discovery, EphemeralKeys & cleanup
    with tempfile.TemporaryDirectory(prefix="hfs_e2e_selftest_") as td:
        tmp = pathlib.Path(td)
        # Non-executable file & dir must be ignored by discover_binary
        non_exec = tmp / "hfs"
        non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(non_exec, 0o644)
        check(discover_binary("hfs", explicit=non_exec) is None, "non-exec file must be ignored")

        sub_dir = tmp / "hfs_dir"
        sub_dir.mkdir()
        check(discover_binary("hfs", explicit=sub_dir) is None, "directory must be ignored")

        # EphemeralKeys deterministic Ed25519 + label collision resistance + 0o555 cleanup + >64KiB daemon logs
        ctx_probe = E2EContext(repo_root=REPO_ROOT)
        wd_path = ctx_probe.workdir
        check(wd_path.is_dir(), "E2EContext workdir must exist")
        priv1, pub1 = ctx_probe.keys.ed25519_keypair("unit-key")
        sig = ctx_probe.keys.sign_ed25519("unit-key", b"test-payload")
        check(len(sig) == 64, "Ed25519 signature must be 64 bytes")
        check(ctx_probe.keys.verify_ed25519(pub1, b"test-payload", sig), "Valid Ed25519 signature failed")
        check(not ctx_probe.keys.verify_ed25519(pub1, b"tampered", sig), "Tampered payload verified unexpectedly")

        # Verify distinct punctuation labels ("foo:bar" vs "foo/bar") do NOT collide
        priv_c1, pub_c1 = ctx_probe.keys.ed25519_keypair("foo:bar")
        priv_c2, pub_c2 = ctx_probe.keys.ed25519_keypair("foo/bar")
        check(priv_c1 != priv_c2 and pub_c1 != pub_c2, "EphemeralKeys labels foo:bar and foo/bar collided on path")
        check(
            pub_c1.read_text(encoding="utf-8") != pub_c2.read_text(encoding="utf-8"),
            "EphemeralKeys labels foo:bar and foo/bar produced identical public keys",
        )

        roles = ctx_probe.keys.role_keys()
        check(len(roles) == 5, "Expected 5 key roles")
        pub_contents = {p[1].read_text() for p in roles.values()}
        check(len(pub_contents) == 5, "All 5 key roles must have distinct keys")

        # Verify spawn_daemon > 64 KiB output does not deadlock
        noisy_proc = ctx_probe.spawn_daemon(
            [sys.executable, "-c", "import sys; sys.stdout.write('A'*131072); sys.stderr.write('B'*131072)"]
        )
        noisy_rc = noisy_proc.wait(timeout=5)
        check(noisy_rc == 0, f"Noisy daemon exited {noisy_rc}")
        out_log, err_log = ctx_probe.daemon_logs(noisy_proc)
        check(out_log.stat().st_size == 131072 and err_log.stat().st_size == 131072, "Daemon log size mismatch")

        # Verify spawn_daemon --ready-fd pipe inheritance works end-to-end across execve
        ready_child = tmp / "ready_child.py"
        ready_child.write_text(
            "\n".join(
                [
                    "import argparse, os",
                    "ap = argparse.ArgumentParser()",
                    "ap.add_argument('--ready-fd', type=int, required=True)",
                    "args = ap.parse_args()",
                    "os.write(args.ready_fd, b'R')",
                    "os.close(args.ready_fd)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        r_fd, w_fd = os.pipe()
        os.set_inheritable(w_fd, True)
        ready_proc = ctx_probe.spawn_daemon(
            [sys.executable, str(ready_child), "--ready-fd", str(w_fd)],
            pass_fds=(w_fd,),
        )
        os.close(w_fd)
        try:
            ready_bytes = os.read(r_fd, 64)
        finally:
            os.close(r_fd)
        ready_rc = ready_proc.wait(timeout=5)
        check(ready_rc == 0, f"ready-fd explicit pass_fds child exited {ready_rc}")
        check(
            ready_bytes == b"R",
            f"Expected b'R' from spawn_daemon --ready-fd with pass_fds, got {ready_bytes!r}",
        )

        # Verify defensive --ready-fd=<fd> auto-forwarding when pass_fds is omitted
        r_fd2, w_fd2 = os.pipe()
        ready_proc2 = ctx_probe.spawn_daemon(
            [sys.executable, str(ready_child), f"--ready-fd={w_fd2}"],
        )
        os.close(w_fd2)
        try:
            ready_bytes2 = os.read(r_fd2, 64)
        finally:
            os.close(r_fd2)
        ready_rc2 = ready_proc2.wait(timeout=5)
        check(ready_rc2 == 0, f"ready-fd auto-forward child exited {ready_rc2}")
        check(
            ready_bytes2 == b"R",
            f"Expected b'R' from spawn_daemon --ready-fd=<fd> auto-forwarding, got {ready_bytes2!r}",
        )

        # Create 0o555 subdir & 0o444 file inside workdir and ensure cleanup removes all of it
        ro_dir = wd_path / "ro_subdir"
        ro_dir.mkdir()
        ro_file = ro_dir / "locked.txt"
        ro_file.write_text("locked", encoding="utf-8")
        os.chmod(ro_file, 0o444)
        os.chmod(ro_dir, 0o555)
        ctx_probe.cleanup()
        check(not wd_path.exists(), "E2EContext cleanup must delete owned workdir including 0o555 subdirs")

        # Build synthetic test suite in temp dir and test runner discovery + CLI + return False -> FAIL
        suite_dir = tmp / "synth_suite"
        (suite_dir / "tier1").mkdir(parents=True)
        (suite_dir / "tier2").mkdir(parents=True)
        (suite_dir / "tier1" / "test_synth_t1.py").write_text(
            "\n".join(
                [
                    "from lib.registry import E2ETestCase",
                    "def _pass(ctx): return 0",
                    "def _unqual(ctx): ctx.require_t1('synthetic T1 check')",
                    "def _missing_bin(ctx): ctx.require_hfs()",
                    "def _ret_false(ctx): return False",
                    "def register_tests(reg):",
                    "    reg.register(E2ETestCase('SYN_1', 1, 'T0', 'F1', 'synth pass', _pass))",
                    "    reg.register(E2ETestCase('SYN_2', 1, 'T1', 'F4', 'synth t1 unqual', _unqual))",
                    "    reg.register(E2ETestCase('SYN_3', 1, 'T0', 'F1', 'synth missing bin', _missing_bin))",
                    "    reg.register(E2ETestCase('SYN_5', 1, 'T0', 'F1', 'synth bool false', _ret_false))",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (suite_dir / "tier2" / "test_synth_t2.py").write_text(
            "\n".join(
                [
                    "from lib.registry import E2ETestCase",
                    "def _pass_t2(ctx): return 0",
                    "def register_tests(reg):",
                    "    reg.register(E2ETestCase('SYN_4', 2, 'T0', 'F2', 'synth t2 pass', _pass_t2))",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        reg = TestRegistry()
        discover_test_modules(suite_dir, reg, module_prefix="e2e_selftest")
        check(len(reg) == 5, f"Expected 5 synthetic tests, got {len(reg)}")
        # Test duplicate id rejection
        try:
            reg.add("SYN_1", 1, "T0", "F1", "dup", lambda ctx: 0)
            raise AssertionError("Duplicate id must raise ValueError")
        except ValueError:
            pass

        # Test filtering (--tier, --t0-only, --feature)
        check([c.id for c in reg.filter(tier=2)] == ["SYN_4"], "tier=2 filter mismatch")
        check([c.id for c in reg.filter(tier=1, t0_only=True)] == ["SYN_1", "SYN_3", "SYN_5"], "t0_only filter mismatch")
        check([c.id for c in reg.filter(features=["F4"])] == ["SYN_2"], "feature filter mismatch")

        # Test 0 / 77 / 1 / bool-False mapping using forced Darwin-like host capabilities for deterministic 77 test
        fake_non_t1_host = HostCapabilities(
            system="Darwin",
            is_macos=True,
            is_linux=False,
            kernel_release="25.0.0",
            arch="arm64",
            has_kvm=False,
            has_dev_fuse=False,
            has_io_uring=False,
            has_dm_flakey=False,
            has_netns=False,
            has_systemd=False,
            has_t2_lab=False,
            has_t2_plus_lab=False,
            openssl3_bin=probe_host_capabilities().openssl3_bin,
        )
        rc_all, rep_all = run_suite(
            reg.cases(),
            repo_root=REPO_ROOT,
            hfs_bin=None,
            hfsd_bin=None,
            host=fake_non_t1_host,
        )
        check(rc_all == EXIT_FAIL, f"Expected EXIT_FAIL, got {rc_all}")
        by_id = {r["id"]: r for r in rep_all["results"]}
        check(by_id["SYN_1"]["status"] == "PASS" and by_id["SYN_1"]["exit_code"] == 0, "SYN_1 status mismatch")
        check(by_id["SYN_2"]["status"] == "UNQUALIFIED_ENV" and by_id["SYN_2"]["exit_code"] == 77, "SYN_2 status mismatch")
        check(by_id["SYN_3"]["status"] == "FAIL" and by_id["SYN_3"]["exit_code"] == 1, "SYN_3 status mismatch")
        check("MissingBinaryError" in by_id["SYN_3"]["detail"], "SYN_3 detail mismatch")
        check(by_id["SYN_4"]["status"] == "PASS" and by_id["SYN_4"]["exit_code"] == 0, "SYN_4 status mismatch")
        check(by_id["SYN_5"]["status"] == "FAIL" and by_id["SYN_5"]["exit_code"] == 1, "return False MUST map to FAIL (1)")

        # Test report-json write & strict-all-tiers on PASS+77 subset
        pass_and_unqual = [c for c in reg.cases() if c.id in ("SYN_1", "SYN_2")]
        rc_ok, rep_ok = run_suite(
            pass_and_unqual,
            repo_root=REPO_ROOT,
            hfs_bin=None,
            hfsd_bin=None,
            host=fake_non_t1_host,
            strict_all_tiers=False,
        )
        check(rc_ok == EXIT_PASS, f"Expected EXIT_PASS on PASS+77 subset, got {rc_ok}")
        rc_strict, _ = run_suite(
            pass_and_unqual,
            repo_root=REPO_ROOT,
            hfs_bin=None,
            hfsd_bin=None,
            host=fake_non_t1_host,
            strict_all_tiers=True,
        )
        check(rc_strict == EXIT_FAIL, f"Expected EXIT_FAIL under strict_all_tiers, got {rc_strict}")

        rep_path = tmp / "report.json"
        rep_path.write_text(json.dumps(rep_ok, indent=2), encoding="utf-8")
        loaded = json.loads(rep_path.read_text(encoding="utf-8"))
        check(loaded["summary"]["passed"] == 1, "report passed count mismatch")
        check(loaded["summary"]["unqualified_env"] == 1, "report unqualified_env count mismatch")
        check(loaded["summary"]["failed"] == 0, "report failed count mismatch")

    print("SELF-TEST PASSED: registry, env, assertions, 0/77/1 mapping, MissingBinaryError, UnqualifiedEnvError, cleanup verified.")
    return EXIT_PASS


def _parse_features(raw_vals: Optional[List[str]]) -> Optional[List[str]]:
    if not raw_vals:
        return None
    out: List[str] = []
    for item in raw_vals:
        for tok in item.split(","):
            t = tok.strip().upper()
            if not t:
                continue
            if t not in VALID_FEATURES:
                raise ValueError(
                    f"Invalid feature {t!r}; expected subset of {sorted(VALID_FEATURES)}"
                )
            if t not in out:
                out.append(t)
    if not out:
        raise ValueError("Empty --feature specification")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="HarnessFS v2.2 Opaque-Box E2E Test Runner (Tiers 1-4)"
    )
    ap.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "all"),
        default="all",
        help="Filter tests by E2E tier (default: all)",
    )
    ap.add_argument(
        "--t0-only",
        action="store_true",
        help="Run only T0 hardware-tier tests (exclude T1/T2/T2+)",
    )
    ap.add_argument(
        "--feature",
        action="append",
        default=None,
        help="Comma-separated feature filter (e.g. F1,F2)",
    )
    ap.add_argument("--hfs-bin", default=None, help="Explicit path to hfs CLI binary")
    ap.add_argument("--hfsd-bin", default=None, help="Explicit path to hfsd daemon binary")
    ap.add_argument(
        "--report-json",
        default=None,
        help="Write structured JSON execution report to PATH",
    )
    ap.add_argument(
        "--list",
        action="store_true",
        help="List discovered/filtered test cases without executing",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run runner & harness self-test on synthetic fixtures",
    )
    ap.add_argument("--verbose", action="store_true", help="Print verbose details/tracebacks")
    ap.add_argument(
        "--strict-all-tiers",
        action="store_true",
        help="Fail (exit 1) if any test returns UNQUALIFIED_ENV (77)",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    try:
        features = _parse_features(args.feature)
    except ValueError as exc:
        sys.stderr.write(f"Argument error: {exc}\n")
        return EXIT_BAD_ARGS

    tier_filter = None if args.tier == "all" else int(args.tier)

    registry = TestRegistry()
    discover_test_modules(THIS_DIR, registry)
    selected = registry.filter(
        tier=tier_filter,
        features=features,
        t0_only=args.t0_only,
    )

    if args.list:
        for c in selected:
            print(f"{c.id}\tT{c.tier}\t{c.hw_tier}\t{c.feature}\t{c.title}")
        print(f"Total listed: {len(selected)}")
        return EXIT_PASS

    hfs_bin = discover_binary(
        "hfs", explicit=args.hfs_bin, env_var="HFS_BIN", repo_root=REPO_ROOT
    )
    hfsd_bin = discover_binary(
        "hfsd", explicit=args.hfsd_bin, env_var="HFSD_BIN", repo_root=REPO_ROOT
    )
    host = probe_host_capabilities()

    runner_rc, report = run_suite(
        selected,
        repo_root=REPO_ROOT,
        hfs_bin=hfs_bin,
        hfsd_bin=hfsd_bin,
        host=host,
        verbose=args.verbose,
        strict_all_tiers=args.strict_all_tiers,
    )

    if args.report_json:
        rp = pathlib.Path(args.report_json)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    s = report["summary"]
    print(
        f"\nE2E Summary: total={s['total']} passed={s['passed']} "
        f"unqualified_env={s['unqualified_env']} failed={s['failed']} exit={runner_rc}"
    )
    return runner_rc


if __name__ == "__main__":
    sys.exit(main())
