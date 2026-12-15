"""Tier 2 boundary & negative E2E tests for F1: CLI, Wire Frames & Sparse HFSC Opcodes."""

from __future__ import annotations

import base64
import json
import pathlib
import shutil
import socket
import struct
import time
from typing import Dict, List

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    check,
    encode_hfs_frame,
    parse_hfs_frame,
)
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _state_env(ctx: E2EContext, name: str = "state") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_cluster_state(ctx: E2EContext, name: str = "state") -> tuple[pathlib.Path, Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _state_env(ctx, name)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    port = _free_tcp_port()
    disk = ctx.workdir / f"{name}_disk0.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))

    plan_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            f"cl-{name}",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(plan_res.returncode == 0, f"hfs init --plan failed: {plan_res.stderr}")
    plan_obj = assert_cli_v2_envelope(
        json.loads(plan_res.stdout),
        expected_cmd="init",
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_hash = plan_obj["data"].get("plan_hash") or plan_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "Missing plan_hash from hfs init --plan")

    apply_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            f"cl-{name}",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk),
            "--apply",
            str(plan_hash),
            "--json",
        ],
        env=env,
    )
    check(apply_res.returncode == 0, f"hfs init --apply failed: {apply_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(apply_res.stdout),
        expected_cmd="init",
        expected_ok=True,
        expected_exit_code=0,
    )
    return sdir, env, port


def _start_and_verify_server(ctx: E2EContext, env: Dict[str, str], port: int):
    hfsd = ctx.require_hfsd()
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    deadline = time.monotonic() + 5.0
    connected = False
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out_p, err_p = ctx.daemon_logs(proc)
            raise AssertionError(
                f"Positive control hfsd --server exited early ({proc.returncode}): {err_p.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                connected = True
                break
        except OSError:
            time.sleep(0.05)
    check(connected, f"Positive control hfsd --server failed to bind 127.0.0.1:{port} within 5s")
    return proc


def _discover_wal_targets(state_dir: pathlib.Path) -> List[pathlib.Path]:
    found = sorted(
        p
        for p in state_dir.rglob("*")
        if p.is_file() and (p.suffix == ".wal" or "wal" in p.name.lower())
    )
    if found:
        return found
    return [
        state_dir / "raft.wal",
        state_dir / "locator.wal",
        state_dir / "segment-index.wal",
        state_dir / "wal" / "hfs.wal",
    ]


def test_f1_t2_01_non_utf8_posix_path_b64(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    raw_path = b"/monorepo/\xff\xfe/non_utf8_blob\x80.bin"

    res = ctx.run_cmd(
        [
            hfs,
            "repo",
            "status",
            raw_path,
            "--json",
        ],
        env=env,
    )
    check(res.returncode in (0, 2, 3), f"Unexpected crash/rc {res.returncode}: {res.stderr}")
    obj = json.loads(res.stdout)
    assert_cli_v21_envelope(
        obj,
        expected_cmd="repo.status",
        expected_ok=(res.returncode == 0),
        expected_exit_code=res.returncode,
        require_path_b64=True,
    )
    got_b64 = obj.get("path_b64") or obj["data"].get("path_b64")
    check(isinstance(got_b64, str), "path_b64 must be a string")
    check(
        base64.b64decode(got_b64.encode("ascii"), validate=True) == raw_path,
        "Decoded path_b64 did not preserve exact raw POSIX bytes",
    )
    return 0


def _assert_no_unquoted_large_u64(node: object, path: str = "data") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _assert_no_unquoted_large_u64(v, f"{path}.{k}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_unquoted_large_u64(item, f"{path}[{idx}]")
    elif isinstance(node, int) and not isinstance(node, bool):
        check(
            node <= (1 << 53) - 1,
            f"{path}={node} exceeds 2^53-1 and MUST be serialized as a quoted decimal string",
        )
    elif isinstance(node, float):
        check(
            abs(node) <= (1 << 53) - 1,
            f"{path}={node!r} exceeds 2^53-1 as float; u64 values MUST be decimal strings",
        )


def test_f1_t2_02_u64_decimal_string_above_2_pow_53(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    # Test uint64 decimal-string preservation in hfs.cli.v2.1 (including > 2^53 - 1)
    u64_edge_vals = [
        str((1 << 54) + 17),
        str((1 << 62) + 17),
        str((1 << 63) + 99),
    ]
    sw_data_u64_candidates = (
        "expected_epoch",
        "cluster_epoch",
        "raft_index",
        "plan_epoch",
        "topology_epoch",
    )
    ps_data_u64_candidates = (
        "logical_bytes",
        "min_target_capacity_bytes",
        "min_per_device_bytes",
    )
    for edge in u64_edge_vals:
        edge_str = str(edge)
        sw_res = ctx.run_cmd(
            [
                hfs,
                "topology",
                "switch",
                "--plan-uuid",
                "0194b8c2-0000-4000-8000-000000000001",
                "--json",
            ],
            env=env,
        )
        check(
            sw_res.returncode in (0, 2, 3),
            f"Unexpected rc {sw_res.returncode}: {sw_res.stderr}",
        )
        obj = json.loads(sw_res.stdout)
        sw_data = obj.get("data") if isinstance(obj, dict) else None
        sw_present_u64 = [
            f"data.{k}" for k in sw_data_u64_candidates if isinstance(sw_data, dict) and k in sw_data
        ]
        assert_cli_v21_envelope(
            obj,
            expected_cmd="topology.switch",
            expected_ok=(sw_res.returncode == 0),
            expected_exit_code=sw_res.returncode,
            u64_fields=("cluster_epoch", "raft_index", *sw_present_u64),
        )
        for ukey in ("cluster_epoch", "raft_index"):
            uval = obj[ukey]
            check(isinstance(uval, str), f"{ukey} in hfs.cli.v2.1 must be str, got {type(uval).__name__}")
            check(
                f'"{uval}"' in sw_res.stdout,
                f"{ukey}={uval!r} must be serialized as quoted decimal string in stdout",
            )
        for dkey in sw_data_u64_candidates:
            if dkey in obj["data"]:
                dval = obj["data"][dkey]
                check(
                    isinstance(dval, str),
                    f"data.{dkey} in hfs.cli.v2.1 must be decimal string, got {type(dval).__name__}",
                )
                check(
                    f'"{dval}"' in sw_res.stdout,
                    f"data.{dkey}={dval!r} must be serialized as quoted decimal string in stdout",
                )
        _assert_no_unquoted_large_u64(obj["data"], "topology.switch.data")

        # Also exercise plan-switch with > 2^53 - 1 logical_bytes
        ps_res = ctx.run_cmd(
            [
                hfs,
                "topology",
                "plan-switch",
                "--from-sides",
                "8",
                "--from-parities",
                "1",
                "--to-sides",
                "8",
                "--to-parities",
                "2",
                "--logical-bytes",
                edge_str,
                "--requested-fast-path",
                "RESTRIPE",
                "--json",
            ],
            env=env,
        )
        check(ps_res.returncode in (0, 2), f"Unexpected plan-switch rc {ps_res.returncode}: {ps_res.stderr}")
        ps_obj = json.loads(ps_res.stdout)
        ps_data = ps_obj.get("data") if isinstance(ps_obj, dict) else None
        ps_present_u64 = [
            f"data.{k}" for k in ps_data_u64_candidates if isinstance(ps_data, dict) and k in ps_data
        ]
        assert_cli_v21_envelope(
            ps_obj,
            expected_cmd="topology.plan-switch",
            expected_ok=(ps_res.returncode == 0),
            expected_exit_code=ps_res.returncode,
            u64_fields=("cluster_epoch", "raft_index", *ps_present_u64),
        )
        for ukey in ("cluster_epoch", "raft_index"):
            check(
                f'"{ps_obj[ukey]}"' in ps_res.stdout,
                f"{ukey} must appear as quoted string in stdout",
            )
        for dkey in ps_data_u64_candidates:
            if dkey in ps_obj["data"]:
                dval = ps_obj["data"][dkey]
                check(
                    isinstance(dval, str),
                    f"data.{dkey} in hfs.cli.v2.1 must be decimal string, got {type(dval).__name__}",
                )
                check(
                    f'"{dval}"' in ps_res.stdout,
                    f"data.{dkey}={dval!r} must appear as quoted decimal string in stdout",
                )
        if ps_res.returncode == 0:
            check(
                bool(ps_present_u64),
                f"topology.plan-switch data must report u64 capacity/logical_bytes fields: {ps_obj['data']}",
            )
            if "logical_bytes" in ps_obj["data"]:
                check(
                    ps_obj["data"]["logical_bytes"] == edge_str,
                    f"logical_bytes mismatch: expected {edge_str!r}, got {ps_obj['data']['logical_bytes']!r}",
                )
                check(
                    f'"{edge_str}"' in ps_res.stdout,
                    f"logical_bytes edge {edge_str!r} must be preserved as quoted decimal string in stdout",
                )
            elif edge_str in ps_res.stdout:
                check(
                    f'"{edge_str}"' in ps_res.stdout,
                    f"logical_bytes edge {edge_str!r} appeared unquoted in stdout",
                )
        _assert_no_unquoted_large_u64(ps_obj["data"], "topology.plan-switch.data")
    return 0


def test_f1_t2_03_retired_and_unassigned_hfsc_opcodes_fail_closed(ctx: E2EContext) -> int:
    hfsd = ctx.require_hfsd()
    clean_dir, clean_env, clean_port = _init_cluster_state(ctx, "hfsc_clean")

    # Positive control: clean initialized state starts hfsd --server cleanly
    proc = _start_and_verify_server(ctx, clean_env, clean_port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(clean_dir)

    # Retired range 0x0200..0x023F + unassigned 0x0084 / 0x033F must fail closed on startup
    for opcode in (0x0200, 0x023F, 0x0084, 0x033F):
        bad_dir = ctx.workdir / f"hfsc_bad_{opcode:04x}"
        shutil.copytree(clean_dir, bad_dir)
        bad_env = {"HFS_STATE_DIRECTORY": str(bad_dir)}
        payload = struct.pack("<HQ", opcode, 0) + b"\x00" * 16
        frame = encode_hfs_frame(b"HFSC", 2, 2, payload)
        for rel in wal_targets:
            target = bad_dir / rel.relative_to(clean_dir)
            target.parent.mkdir(parents=True, exist_ok=True)
            existing = target.read_bytes() if target.is_file() else b""
            target.write_bytes(existing + frame)

        bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=bad_env)
        try:
            rc = bad_proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(bad_proc)
            raise AssertionError(
                f"Retired/unassigned HFSC opcode 0x{opcode:04x} did not fail closed within 5s"
            ) from exc
        check(rc > 0, f"Retired/unassigned HFSC opcode 0x{opcode:04x} MUST fail closed (rc={rc})")
        out_p, err_p = ctx.daemon_logs(bad_proc)
        diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
        check(
            any(tok in diag for tok in ("unsupported", "unknown", "opcode", "corrupt", "invalid", "failed", "error")),
            f"Expected fail-closed diagnostic for HFSC 0x{opcode:04x}, got: {diag!r}",
        )
    return 0


def test_f1_t2_04_corrupted_crc_truncated_trailing_and_legacy_hfwr_264b(
    ctx: E2EContext,
) -> int:
    hfsd = ctx.require_hfsd()
    clean_dir, clean_env, clean_port = _init_cluster_state(ctx, "frame_clean")

    # Positive control: hfsd --self-test and clean server startup pass
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=clean_env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    proc = _start_and_verify_server(ctx, clean_env, clean_port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(clean_dir)

    valid_hfwr = encode_hfs_frame(b"HFWR", 2, 2, b"\x00" * 260)
    check(len(valid_hfwr) == 276, "HFWR v2.2 framed length must be 276 B")
    bad_crc = valid_hfwr[:-1] + bytes([valid_hfwr[-1] ^ 0x01])
    truncated = valid_hfwr[:-4]
    trailing = valid_hfwr + b"\xaa"
    legacy_hfwr = encode_hfs_frame(b"HFWR", 2, 1, b"\x00" * 264)
    check(len(legacy_hfwr) == 280, "Legacy HFWR minor=1 framed length must be 280 B")

    for bad in (bad_crc, truncated, trailing):
        try:
            parse_hfs_frame(bad)
            raise AssertionError("parse_hfs_frame accepted malformed frame")
        except ValueError:
            pass

    for idx, blob in enumerate((bad_crc, legacy_hfwr)):
        bad_dir = ctx.workdir / f"frame_bad_{idx}"
        shutil.copytree(clean_dir, bad_dir)
        bad_env = {"HFS_STATE_DIRECTORY": str(bad_dir)}
        for rel in wal_targets:
            target = bad_dir / rel.relative_to(clean_dir)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)

        bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=bad_env)
        try:
            rc = bad_proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(bad_proc)
            raise AssertionError(f"Malformed/legacy frame #{idx} did not fail closed within 5s") from exc
        check(rc > 0, f"Malformed/legacy frame #{idx} MUST fail closed (rc={rc})")
        out_p, err_p = ctx.daemon_logs(bad_proc)
        diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
        check(
            any(tok in diag for tok in ("checksum", "crc", "corrupt", "unsupported", "invalid", "failed", "error")),
            f"Expected frame/checksum diagnostic for case #{idx}, got: {diag!r}",
        )
    return 0


def test_f1_t2_05_secret_argv_rejected_token_file_required(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    token_file = ctx.workdir / "join_token.sec"
    token_file.write_text("ephemeral-join-secret-v22\n", encoding="utf-8")
    disk0 = ctx.workdir / "d0.img"
    disk0.write_bytes(b"\x00" * (16 * 1024 * 1024))

    # Passing raw secret directly via --token in argv must be rejected (never leaked via ps argv)
    argv_secret_res = ctx.run_cmd(
        [
            hfs,
            "join",
            "127.0.0.1:7420",
            "--token",
            "plaintext-secret-on-argv",
            "--disk",
            str(disk0),
            "--identity",
            "node-2",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(
        argv_secret_res.returncode in (2, 4),
        f"Expected CLI argv secret rejection (exit 2 or 4), got {argv_secret_res.returncode}: {argv_secret_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(argv_secret_res.stdout),
        expected_cmd="join",
        expected_ok=False,
        expected_exit_code=argv_secret_res.returncode,
    )

    # --token-file flag with --current-storage must be accepted by parser
    file_secret_res = ctx.run_cmd(
        [
            hfs,
            "join",
            "127.0.0.1:7420",
            "--token-file",
            str(token_file),
            "--disk",
            str(disk0),
            "--identity",
            "node-2",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--plan",
            "--json",
        ],
        env=env,
    )
    stderr_lower = file_secret_res.stderr.lower()
    check(
        "unrecognized" not in stderr_lower and "unknown option" not in stderr_lower,
        f"--token-file rejected by CLI parser: {file_secret_res.stderr}",
    )
    check(
        file_secret_res.returncode != 2,
        f"--token-file join --plan returned syntax/arg error 2: {file_secret_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(file_secret_res.stdout),
        expected_cmd="join",
        expected_ok=(file_secret_res.returncode == 0),
        expected_exit_code=file_secret_res.returncode,
    )
    return 0


def test_f1_t2_06_status_bounded_display_and_stale_plan_exit_3(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster_state(ctx, "scrub_state")

    st_res = ctx.run_cmd([hfs, "status"], env=env)
    check(st_res.returncode == 0, f"hfs status failed: {st_res.stderr}")
    lines = st_res.stdout.splitlines()
    check(1 <= len(lines) <= 30, f"hfs status exceeded 30 rows ({len(lines)} rows)")
    for idx, line in enumerate(lines, 1):
        check(
            len(line) <= 120,
            f"hfs status line {idx} exceeded 120 cols ({len(line)} cols): {line!r}",
        )
    for required_tok in ("HEALTH", "NODES", "EDITION", "VALIDATED", "META", "NEXT"):
        check(
            required_tok in st_res.stdout,
            f"hfs status missing required section token {required_tok!r}",
        )

    # Positive control: valid scrub --plan succeeds
    plan_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env)
    check(plan_res.returncode == 0, f"hfs scrub --plan --json failed: {plan_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(plan_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )

    # Stale/mismatched --apply plan hash on initialized cluster must exit 3
    stale_res = ctx.run_cmd(
        [hfs, "scrub", "--apply", "deadbeef" * 8, "--json"],
        env=env,
    )
    check(
        stale_res.returncode == 3,
        f"Expected stale --apply plan hash to exit 3, got {stale_res.returncode}: {stale_res.stderr}",
    )
    stale_obj = assert_cli_v2_envelope(
        json.loads(stale_res.stdout),
        expected_cmd="scrub",
        expected_ok=False,
        expected_exit_code=3,
    )
    check(
        "stale" in stale_obj["error_code"].lower() or "unplanned" in stale_obj["error_code"].lower(),
        f"Expected stale/unplanned error_code, got {stale_obj['error_code']!r}",
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F1_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="Non-UTF8 POSIX path lossless path_b64 round-trip in hfs.cli.v2.1",
            fn=test_f1_t2_01_non_utf8_posix_path_b64,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="u64 > 2^53-1 decimal-string preservation without float rounding",
            fn=test_f1_t2_02_u64_decimal_string_above_2_pow_53,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="Retired HFSC opcodes 0x0200..0x023F and unassigned opcodes fail closed",
            fn=test_f1_t2_03_retired_and_unassigned_hfsc_opcodes_fail_closed,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="Corrupted CRC32C, truncated/trailing frames, and legacy HFWR minor=1 (264B) fail closed",
            fn=test_f1_t2_04_corrupted_crc_truncated_trailing_and_legacy_hfwr_264b,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="Secret handling rejects CLI argv --token and requires --token-file",
            fn=test_f1_t2_05_secret_argv_rejected_token_file_required,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T2_06",
            tier=2,
            hw_tier="T0",
            feature="F1",
            title="hfs status bounded <=120x30 output and stale --apply exit 3",
            fn=test_f1_t2_06_status_bounded_display_and_stale_plan_exit_3,
        )
    )
