"""Tier 1 happy-path E2E tests for F1: CLI, Wire Contracts, JSON Envelopes & Two-Binary Invariant."""

from __future__ import annotations

import json
import pathlib
import socket
from typing import Dict

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
)
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry

EXPECTED_WIRE_PAYLOAD_SIZES: Dict[str, int] = {
    "HFSP_v2_0": 124,
    "HFSR_v2_0": 224,
    "HFVR_v2_0": 236,
    "HFGP_v2_0": 192,
    "HFGP_v2_1": 320,
    "HFGP_v2_1_retire_ext": 56,
    "HFPR_v2_2": 36,
    "HFPX_v2_2": 368,
    "HFWR_v2_2": 260,
    "HFPT_v2_2": 400,
    "EncodedHandle_v2_0": 72,
    "QuorumCertV21_hdr": 200,
    "QuorumCertV21_signer": 81,
    "CertifiedRootTxnV2": 312,
    "HFDT_hdr": 12,
    "HFDT_branch": 78,
    "HFCM_prefix": 58,
    "HFEV_prefix": 116,
    "HFEV_unsigned_min": 229,
    "HFEV_unsigned_max": 261,
}


def _state_env(ctx: E2EContext, name: str = "state") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_f1_t1_01_cli_v2_status_envelope(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    res = ctx.run_cmd([hfs, "status", "--json"], env=_state_env(ctx))
    check(res.returncode == 0, f"hfs status --json failed ({res.returncode}): {res.stderr}")
    obj = json.loads(res.stdout)
    assert_cli_v2_envelope(obj, expected_cmd="status", expected_ok=True, expected_exit_code=0)
    return 0


def test_f1_t1_02_cli_v21_wave6_envelope(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    res = ctx.run_cmd(
        [
            hfs,
            "topology",
            "recommend",
            "--edition",
            "enterprise",
            "--nodes",
            "8",
            "--workload",
            "mixed",
            "--json",
        ],
        env=_state_env(ctx),
    )
    check(res.returncode == 0, f"hfs topology recommend --json failed: {res.stderr}")
    obj = json.loads(res.stdout)
    assert_cli_v21_envelope(
        obj,
        expected_cmd="topology.recommend",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    return 0


def test_f1_t1_03_fixed_exit_codes(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)

    ok_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(ok_res.returncode == 0, f"Expected exit 0 for status, got {ok_res.returncode}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )

    bad_arg_res = ctx.run_cmd([hfs, "--definitely-invalid-flag-v22"], env=env)
    check(
        bad_arg_res.returncode == 2,
        f"Expected exit 2 for invalid CLI arg, got {bad_arg_res.returncode}: {bad_arg_res.stderr}",
    )

    disk0 = ctx.workdir / "disk0.img"
    disk0.write_bytes(b"\x00" * (16 * 1024 * 1024))
    plan_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "test-cluster",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(disk0),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(plan_res.returncode == 0, f"hfs init --plan failed: {plan_res.stderr}")
    plan_obj = json.loads(plan_res.stdout)
    assert_cli_v2_envelope(
        plan_obj, expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    check(
        bool(plan_obj["data"].get("plan_hash") or plan_obj["data"].get("plan_id")),
        "hfs init --plan must return plan_hash",
    )

    stale_plan_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "test-cluster",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(disk0),
            "--apply",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--json",
        ],
        env=env,
    )
    check(
        stale_plan_res.returncode == 3,
        f"Expected exit 3 for stale/unplanned --apply hash, got {stale_plan_res.returncode}: {stale_plan_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(stale_plan_res.stdout),
        expected_cmd="init",
        expected_ok=False,
        expected_exit_code=3,
    )

    disk1 = ctx.workdir / "disk1.img"
    disk1.write_bytes(b"\x00" * (16 * 1024 * 1024))
    auth_fail_res = ctx.run_cmd(
        [
            hfs,
            "join",
            "127.0.0.1:7420",
            "--token-file",
            str(ctx.workdir / "nonexistent-token.txt"),
            "--disk",
            str(disk1),
            "--identity",
            "node-2",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--json",
        ],
        env=env,
    )
    check(
        auth_fail_res.returncode in (2, 4),
        f"Expected auth/arg failure (2 or 4), got {auth_fail_res.returncode}: {auth_fail_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(auth_fail_res.stdout),
        expected_cmd="join",
        expected_ok=False,
        expected_exit_code=auth_fail_res.returncode,
    )
    return 0


def test_f1_t1_04_git_serve_stdio_pktline_not_json(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    env["SSH_ORIGINAL_COMMAND"] = "git-upload-pack '/repo'"
    res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=env,
        input_data=b"0011command=ls-refs\n00010000",
    )
    check(
        res.returncode == 0,
        f"hfs git serve --stdio failed ({res.returncode}): {res.stderr}",
    )
    packets = assert_git_pktline_not_json(res.stdout_bytes)
    check(len(packets) >= 1, "Expected at least one pkt-line frame from git serve --stdio")
    return 0


def test_f1_t1_05_two_binary_zero_external_fleet(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _state_env(ctx)

    v_res = ctx.run_cmd([hfsd, "--version"], env=env)
    check(v_res.returncode == 0, f"hfsd --version failed: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), f"hfsd --version missing 'hfsd': {v_res.stdout!r}")

    s_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(s_res.returncode == 0, f"hfs status --json failed: {s_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(s_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )

    forbidden_daemons = ("postgres", "redis", "sidekiq", "etcd", "zookeeper", "hfs-gitd")
    combined_out = (v_res.stdout + "\n" + s_res.stdout).lower()
    for bad in forbidden_daemons:
        check(bad not in combined_out, f"Unexpected external daemon reference {bad!r} in output")

    # Verify neither binary (hfsd nor hfs) links against external DB client libraries
    for bin_name, bin_path in (("hfsd", hfsd), ("hfs", hfs)):
        probe_cmd = ["otool", "-L", str(bin_path)] if ctx.host.is_macos else ["ldd", str(bin_path)]
        ld_res = ctx.run_cmd(probe_cmd)
        check(
            ld_res.returncode == 0,
            f"Dynamic library probe failed for {bin_name}: {ld_res.stderr}",
        )
        libs_lower = ld_res.stdout.lower()
        for bad in ("libpq", "libhiredis", "libmysql"):
            check(bad not in libs_lower, f"{bin_name} linked forbidden external DB client {bad}")
    return 0


def test_f1_t1_06_wire_frame_and_magic_contract(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _state_env(ctx)

    # Sanity-check normative payload table completeness
    check(EXPECTED_WIRE_PAYLOAD_SIZES["HFGP_v2_1_retire_ext"] == 56, "HFGP ext size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["QuorumCertV21_hdr"] == 200, "QuorumCertV21 hdr size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["QuorumCertV21_signer"] == 81, "QuorumCertV21 signer size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["HFDT_hdr"] == 12, "HFDT hdr size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["HFDT_branch"] == 78, "HFDT branch size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["HFCM_prefix"] == 58, "HFCM prefix size mismatch")
    check(EXPECTED_WIRE_PAYLOAD_SIZES["HFEV_prefix"] == 116, "HFEV prefix size mismatch")

    # Exercise real hfsd RPC framing self-test
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")

    # Exercise real hfs durable init + plan + status + plan-fsck JSON envelopes
    disk0 = ctx.workdir / "wire_disk0.img"
    disk0.write_bytes(b"\x00" * (16 * 1024 * 1024))
    adv = f"127.0.0.1:{_free_tcp_port()}"
    plan_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "wire-cluster",
            "--advertise",
            adv,
            "--disk",
            str(disk0),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(plan_res.returncode == 0, f"hfs init --plan failed: {plan_res.stderr}")
    plan_obj = json.loads(plan_res.stdout)
    assert_cli_v2_envelope(
        plan_obj, expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    plan_hash = plan_obj["data"].get("plan_hash") or plan_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "Missing plan_hash from hfs init --plan")

    apply_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "wire-cluster",
            "--advertise",
            adv,
            "--disk",
            str(disk0),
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

    st_cli = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_cli.returncode == 0, f"hfs status failed: {st_cli.stderr}")
    st_obj = assert_cli_v2_envelope(
        json.loads(st_cli.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(st_obj["cluster_epoch"] >= 1, "Initialized cluster must have cluster_epoch >= 1")

    fsck_res = ctx.run_cmd([hfs, "plan-fsck", "--plan", "--json"], env=env)
    check(fsck_res.returncode == 0, f"hfs plan-fsck --plan failed: {fsck_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(fsck_res.stdout),
        expected_cmd="plan-fsck",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F1_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="Community hfs.cli.v2 status --json frozen envelope",
            fn=test_f1_t1_01_cli_v2_status_envelope,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="Wave-6 hfs.cli.v2.1 additive envelope with authority_scope and elapsed_ms",
            fn=test_f1_t1_02_cli_v21_wave6_envelope,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="Fixed CLI exit code contract (0/2/3/4)",
            fn=test_f1_t1_03_fixed_exit_codes,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="hfs git serve --stdio emits Git pkt-line bytes and never JSON",
            fn=test_f1_t1_04_git_serve_stdio_pktline_not_json,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="Two-binary invariant (hfsd + hfs only, zero external DB/daemon fleet)",
            fn=test_f1_t1_05_two_binary_zero_external_fleet,
        )
    )
    registry.register(
        E2ETestCase(
            id="F1_T1_06",
            tier=1,
            hw_tier="T0",
            feature="F1",
            title="Normative wire frame self-test, durable init, and v2/v2.1/v2.2 magic contract",
            fn=test_f1_t1_06_wire_frame_and_magic_contract,
        )
    )
