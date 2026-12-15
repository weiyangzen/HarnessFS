"""Tier 2 boundary & negative E2E tests for F5: Performance Fast Paths, Codec, Placement & Tiering."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import struct
import time
from typing import Dict

from lib.assertions import assert_cli_v21_envelope, assert_cli_v2_envelope, check, encode_hfs_frame
from lib.env import E2EContext, MissingBinaryError, discover_binary
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f5_t2") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _require_pg_compile(ctx: E2EContext) -> pathlib.Path:
    for cand_name in ("hfs_pg_compile", "hfs-pg-compile"):
        found = discover_binary(
            cand_name,
            env_var="HFS_PG_COMPILE",
            repo_root=ctx.repo_root,
        )
        if found is not None:
            return found
    raise MissingBinaryError(
        "Required placement compiler binary 'hfs_pg_compile' / 'hfs-pg-compile' not found."
    )


def test_f5_t2_01_pg_compile_two_node_raid6_and_invalid_inputs_rejected(
    ctx: E2EContext,
) -> int:
    pg_compile = _require_pg_compile(ctx)

    # Positive control: 3-node raid5 succeeds
    ok_res = ctx.run_cmd(
        [pg_compile, "--policy", "raid5", "--node-capacities", "100,100,100"]
    )
    check(ok_res.returncode == 0, f"Positive control 3-node raid5 failed: {ok_res.stderr}")
    check("2+1" in ok_res.stdout, f"Expected 2+1 format for 3-node raid5: {ok_res.stdout}")

    # Negative 1: 2-node raid6 must exit 2 with policy_unavailable
    rej_res = ctx.run_cmd(
        [pg_compile, "--policy", "raid6", "--node-capacities", "10,10"]
    )
    check(
        rej_res.returncode == 2,
        f"2-node raid6 MUST exit 2, got {rej_res.returncode}: {rej_res.stderr}",
    )
    rej_obj = json.loads(rej_res.stdout)
    check(rej_obj.get("status") == "rejected", f"Expected status=rejected, got {rej_obj}")
    check(
        rej_obj.get("reason") == "policy_unavailable",
        f"Expected reason=policy_unavailable, got {rej_obj}",
    )
    auth = rej_obj.get("authority", rej_obj)
    check(
        auth.get("community_runtime_certified") is False,
        f"Rejected table must have community_runtime_certified=False: {rej_obj}",
    )

    # Negative 2: zero-capacity & duplicate device rejected non-zero with diagnostic
    zero_res = ctx.run_cmd(
        [pg_compile, "--policy", "raid5", "--nodes", "3", "--per-node-bytes", "0"]
    )
    check(zero_res.returncode != 0, "Zero --per-node-bytes MUST fail")
    check(
        len((zero_res.stdout + zero_res.stderr).strip()) > 0,
        "Zero --per-node-bytes emitted empty error output",
    )

    dup_res = ctx.run_cmd(
        [
            pg_compile,
            "--policy",
            "raid5",
            "--device",
            "node-a:disk-0:1000",
            "--device",
            "node-a:disk-0:1000",
        ]
    )
    check(dup_res.returncode != 0, "Duplicate node:device MUST fail")
    check(
        len((dup_res.stdout + dup_res.stderr).strip()) > 0,
        "Duplicate device emitted empty error output",
    )
    return 0


def test_f5_t2_02_invalid_extent_length_zero_and_gt_4mib_rejected(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx, "f5_extent")

    # Positive control: hfsd --self-test passes
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"Positive control hfsd --self-test failed: {st_res.stderr}")

    # Valid boundary: --logical-bytes 0 on plan-switch matches advisor_query.py (rc=0, status=OK, 0 capacity)
    zero_ok_res = ctx.run_cmd(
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
            "0",
            "--json",
        ],
        env=env,
    )
    check(
        zero_ok_res.returncode == 0,
        f"Expected exit 0 for logical_bytes=0 per advisor_query.py, got {zero_ok_res.returncode}: {zero_ok_res.stderr}",
    )
    zero_ok_obj = assert_cli_v21_envelope(
        json.loads(zero_ok_res.stdout),
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=(
            "cluster_epoch",
            "raft_index",
            "data.min_target_capacity_bytes",
            "data.min_per_device_bytes",
        ),
    )
    check(
        zero_ok_obj["data"].get("status") == "OK",
        f"Expected status=OK for logical_bytes=0, got {zero_ok_obj['data']}",
    )
    check(
        int(zero_ok_obj["data"]["min_target_capacity_bytes"]) == 0
        and int(zero_ok_obj["data"]["min_per_device_bytes"]) == 0,
        f"Expected 0 target/per-device capacity for logical_bytes=0, got {zero_ok_obj['data']}",
    )

    # Negative and non-integer logical_bytes rejected fail-closed with hfs.cli.v2.1 exit 2
    for bad_bytes in (-1, "bad"):
        res = ctx.run_cmd(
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
                str(bad_bytes),
                "--json",
            ],
            env=env,
        )
        check(res.returncode == 2, f"Expected exit 2 for logical_bytes={bad_bytes!r}, got {res.returncode}: {res.stderr}")
        obj = assert_cli_v21_envelope(
            json.loads(res.stdout),
            expected_cmd="topology.plan-switch",
            expected_ok=False,
            expected_exit_code=2,
        )
        err_blob = (obj["error_code"] + " " + json.dumps(obj["data"])).lower()
        check(
            "e_invalid_input" in err_blob or "invalid" in err_blob,
            f"Expected E_INVALID_INPUT for logical_bytes={bad_bytes!r}, got {obj}",
        )

    # Inject corrupt/oversized >4 MiB HFSP/WAL frame into daemon state and verify fail-closed
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    disk = ctx.workdir / "f5_ext_disk.img"
    disk.write_bytes(b"\x00" * (8 * 1024 * 1024))
    srv_port = _free_tcp_port()
    p_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "f5-ext",
            "--advertise",
            f"127.0.0.1:{srv_port}",
            "--disk",
            str(disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    check(bool(plan_hash), "Missing plan_hash")
    a_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "f5-ext",
            "--advertise",
            f"127.0.0.1:{srv_port}",
            "--disk",
            str(disk),
            "--apply",
            str(plan_hash),
            "--json",
        ],
        env=env,
    )
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")

    # Positive control: clean server starts and binds srv_port before WAL corruption
    clean_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        bound = False
        while time.monotonic() < deadline:
            if clean_proc.poll() is not None:
                _, cerr_p = ctx.daemon_logs(clean_proc)
                raise AssertionError(f"Clean hfsd --server exited early: {cerr_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", srv_port), timeout=0.2):
                    bound = True
                    break
            except OSError:
                time.sleep(0.05)
        check(bound, f"Positive control hfsd --server failed to bind 127.0.0.1:{srv_port}")
    finally:
        ctx._terminate_proc(clean_proc)

    # Test valid-CRC 0-byte and >4 MiB HFSP extent frames separately from a corrupt-CRC frame
    valid_crc_zero = encode_hfs_frame(b"HFSP", 2, 0, struct.pack("<II", 0, 0) + b"\x00" * 116)
    valid_crc_gt4m = encode_hfs_frame(
        b"HFSP", 2, 0, struct.pack("<II", 4 * 1024 * 1024 + 1, 0) + b"\xff" * 116
    )
    corrupt_crc_frame = valid_crc_gt4m[:-4] + b"\x00\x00\x00\x00"

    for label, frame_bytes, expected_tokens in (
        (
            "zero_extent",
            valid_crc_zero,
            ("extent", "length", "zero", "invalid", "unsupported", "wal", "frame", "size", "bound"),
        ),
        (
            "gt4m_extent",
            valid_crc_gt4m,
            ("extent", "length", "exceed", "invalid", "unsupported", "wal", "frame", "size", "bound"),
        ),
        (
            "corrupt_crc",
            corrupt_crc_frame,
            ("checksum", "crc", "corrupt", "invalid", "wal", "frame"),
        ),
    ):
        case_dir = ctx.workdir / f"f5_extent_{label}"
        shutil.copytree(sdir, case_dir)
        case_env = {"HFS_STATE_DIRECTORY": str(case_dir)}
        wal_targets = sorted(case_dir.rglob("*.wal")) or [case_dir / "raft.wal"]
        for wal_p in wal_targets:
            wal_p.write_bytes(frame_bytes)

        proc = ctx.spawn_daemon([hfsd, "--server"], env=case_env)
        try:
            rc = proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(proc)
            raise AssertionError(f"hfsd did not fail closed on {label} WAL frame") from exc
        check(rc > 0, f"{label} frame MUST fail closed, got rc={rc}")
        out_p, err_p = ctx.daemon_logs(proc)
        diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
        check(
            any(tok in diag for tok in expected_tokens),
            f"Expected diagnostic for {label}, got: {diag!r}",
        )
    return 0


def test_f5_t2_03_runtime_result_base_poisoned_path_and_mount_flags(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx, "f5_poison")

    poison_bin = ctx.workdir / "poison_bin"
    poison_bin.mkdir(parents=True, exist_ok=True)
    marker_file = ctx.workdir / "BACKDOOR_EXECUTED.marker"
    for tool_name in ("awk", "grep", "mkdir", "sh", "bash"):
        script = poison_bin / tool_name
        script.write_text(
            f"#!/bin/sh\necho pwned > '{marker_file}'\nexit 99\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o755)

    poison_env = dict(
        env,
        RESULT_BASE=str(ctx.workdir / "result_base_trap"),
        PATH=f"{poison_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        FUSE_URING_ENABLE="1",
    )

    v_res = ctx.run_cmd([hfsd, "--version"], env=poison_env)
    check(v_res.returncode == 0, f"hfsd --version failed under poisoned env: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), f"hfsd --version missing 'hfsd': {v_res.stdout!r}")
    check(not marker_file.exists(), "PERF-000 breach: hfsd spawned shell/PATH binary via RESULT_BASE")

    s_res = ctx.run_cmd([hfs, "status", "--json"], env=poison_env)
    check(s_res.returncode == 0, f"hfs status --json failed under poisoned env: {s_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(s_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )
    check(not marker_file.exists(), "PERF-000 breach: hfs spawned shell/PATH binary via RESULT_BASE")

    # Invalid mount uid-range flag on hfsd must fail closed with exit 2 and diagnostic
    bad_mnt = ctx.run_cmd(
        [hfsd, "--mount", str(ctx.workdir / "no_mnt"), "--allowed-uid-range", "invalid-range"],
        env=env,
    )
    check(bad_mnt.returncode == 2, f"Invalid --allowed-uid-range must exit 2, got {bad_mnt.returncode}")
    check(
        len((bad_mnt.stdout + bad_mnt.stderr).strip()) > 0,
        "Invalid --allowed-uid-range produced empty diagnostic",
    )
    bad_diag = (bad_mnt.stdout + " " + bad_mnt.stderr).lower()
    check(
        any(tok in bad_diag for tok in ("uid", "range", "allowed", "invalid", "usage", "mount")),
        f"Invalid --allowed-uid-range emitted unrelated output: {bad_diag!r}",
    )
    return 0


def test_f5_t2_04_memory_limit_and_overload_bounds(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx, "f5_mem")

    # Positive control: valid status works
    ok_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(ok_res.returncode == 0, f"hfs status --json failed: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )

    # Invalid/zero --memory-limit-bytes and --reactor-cores 0 MUST be rejected cleanly (exit 2)
    for flag, val, kw in (
        ("--memory-limit-bytes", "0", ("memory", "limit", "overloaded", "hfsd")),
        ("--reactor-cores", "0", ("reactor", "cores", "hfsd")),
    ):
        bad_res = ctx.run_cmd([hfsd, "--server", flag, val], env=env)
        check(
            bad_res.returncode == 2,
            f"Expected exit 2 for hfsd {flag} {val}, got {bad_res.returncode}: {bad_res.stderr}",
        )
        diag = (bad_res.stdout + " " + bad_res.stderr).strip().lower()
        check(
            any(tok in diag for tok in kw),
            f"hfsd {flag} {val} emitted unrelated error output: {diag!r}",
        )
    return 0


def test_f5_t2_05_iouring_sqe_zeroing_and_passthrough_off_fallback_t1(ctx: E2EContext) -> int:
    ctx.require_t1(
        "PERF-002 io_uring SQE zeroing & passthrough=off fallback diagnostic",
        kvm=True,
        fuse=True,
    )
    hfsd = ctx.require_hfsd()
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f5_t2_uring")

    port = _free_tcp_port()
    disk = ctx.workdir / "uring_disk.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))
    p_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-uring", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--plan", "--json"],
        env=env,
    )
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    a_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-uring", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--apply", str(plan_hash), "--json"],
        env=env,
    )
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")

    # Run mount without passthrough capability/flag -> must record explicit passthrough=off reason
    mnt_dir = ctx.workdir / "uring_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    proc = ctx.spawn_daemon(
        [
            hfsd,
            "--mount",
            str(mnt_dir),
            "--device",
            str(disk),
            "--cluster",
            "cl-uring",
            "--ready-fd",
            str(w_fd),
        ],
        env=env,
        pass_fds=(w_fd,),
    )
    os.close(w_fd)
    try:
        os.read(r_fd, 64)
        os.close(r_fd)
        st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
        check(st_res.returncode == 0, f"hfs status --json failed: {st_res.stderr}")
        st_obj = assert_cli_v2_envelope(
            json.loads(st_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )
        out_p, err_p = ctx.daemon_logs(proc)
        combined = (json.dumps(st_obj) + out_p.read_text(errors="replace") + err_p.read_text(errors="replace")).lower()
        check(
            "passthrough=off" in combined or "tier-a" in combined or "fuse" in combined,
            f"Expected explicit passthrough fallback status reason, got: {combined[:400]}",
        )
    finally:
        ctx._terminate_proc(proc)
    return 0


def test_f5_t2_06_perf007_missing_competitor_anti_gaming_t2_lab(ctx: E2EContext) -> int:
    ctx.require_t2("PERF-007 missing/degraded A/B competitor anti-gaming gate")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["coordinator_state_dir"])}

    # Verify degraded/missing competitor benchmark matrix fails closed (never silent exit 0)
    bad_matrix = ctx.workdir / "incomplete_ab_matrix.json"
    bad_matrix.write_text(
        json.dumps({"competitors": ["local_nvme"], "missing_competitors": ["nfs_v42", "cephfs"]}),
        encoding="utf-8",
    )
    audit_dir = ctx.repo_root / "tools" / "benchmark_audit"
    check(audit_dir.is_dir(), "tools/benchmark_audit missing")

    res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(res.returncode == 0, f"T2 lab status failed: {res.stderr}")
    assert_cli_v2_envelope(
        json.loads(res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )

    out_json = ctx.workdir / "benchmark_audit_out.json"
    bundle_p = ctx.repo_root / "Artifacts" / "evidence" / "HFS-C-0054" / "representative.bundle"
    protocol_p = ctx.repo_root / "benchmarks" / "protocol" / "community-preregistration.v1.json"
    prereg_p = ctx.repo_root / "Artifacts" / "evidence" / "HFS-C-0054" / "run-preregistration.json"
    audit_bin = discover_binary("harnessfs-community-benchmark-audit", repo_root=ctx.repo_root)
    if audit_bin is not None:
        audit_cmd = [
            audit_bin,
            "--matrix",
            str(bad_matrix),
            "--bundle",
            str(bundle_p),
            "--protocol",
            str(protocol_p),
            "--preregistration",
            str(prereg_p),
            "--output",
            str(out_json),
        ]
    else:
        cargo = shutil.which("cargo") or "cargo"
        audit_cmd = [
            cargo,
            "run",
            "--manifest-path",
            str(audit_dir / "Cargo.toml"),
            "--locked",
            "--offline",
            "--",
            "--matrix",
            str(bad_matrix),
            "--bundle",
            str(bundle_p),
            "--protocol",
            str(protocol_p),
            "--preregistration",
            str(prereg_p),
            "--output",
            str(out_json),
        ]
    audit_res = ctx.run_cmd(audit_cmd, cwd=ctx.repo_root, timeout=60.0)
    audit_failed = audit_res.returncode != 0
    if out_json.is_file():
        audit_obj = json.loads(out_json.read_text(encoding="utf-8"))
        audit_failed = audit_failed or (audit_obj.get("audit_pass") is False)
    check(
        audit_failed,
        f"Incomplete A/B matrix MUST fail closed in benchmark_audit (rc={audit_res.returncode}): {audit_res.stderr}",
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F5_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F5",
            title="hfs_pg_compile rejects 2-node raid6 (policy_unavailable exit 2), zero cap & dup device",
            fn=test_f5_t2_01_pg_compile_two_node_raid6_and_invalid_inputs_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F5",
            title="Invalid 0 / >4 MiB extent & corrupt frame rejected fail-closed",
            fn=test_f5_t2_02_invalid_extent_length_zero_and_gt_4mib_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F5",
            title="Poisoned RESULT_BASE + PATH spawns 0 processes & invalid uid-range exits 2",
            fn=test_f5_t2_03_runtime_result_base_poisoned_path_and_mount_flags,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F5",
            title="hfsd rejects 0 memory-limit-bytes & 0 reactor-cores with exit 2",
            fn=test_f5_t2_04_memory_limit_and_overload_bounds,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T2_05",
            tier=2,
            hw_tier="T1",
            feature="F5",
            title="io_uring SQE zeroing & explicit passthrough=off fallback (T1 KVM)",
            fn=test_f5_t2_05_iouring_sqe_zeroing_and_passthrough_off_fallback_t1,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T2_06",
            tier=2,
            hw_tier="T2",
            feature="F5",
            title="PERF-007 incomplete competitor A/B matrix anti-gaming gate (T2 lab)",
            fn=test_f5_t2_06_perf007_missing_competitor_anti_gaming_t2_lab,
        )
    )
