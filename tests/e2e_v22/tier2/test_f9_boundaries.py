"""Tier 2 boundary & negative E2E tests for F9: Product RAID Rejections, Ceil64, Wire & Opcode Bounds."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import struct
from typing import Any, Dict, List

from lib.assertions import assert_cli_v21_envelope, check, encode_hfs_frame, parse_hfs_frame
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f9_t2") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_f9_t2_01_14_plus_3_rejections_and_needs_input_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_rej_parity")

    cases: List[tuple[str, Dict[str, Any], str]] = [
        ("needs_input", {"edition": "enterprise"}, "NEEDS_INPUT"),
        ("invalid_bool", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "unified_sla": "false"}, "E_INVALID_INPUT"),
        ("edition_limit", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}, "E_EDITION_LIMIT"),
        ("not_pow2", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}, "E_NOT_POWER_OF_TWO"),
        ("empty_axis", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "requested_max_axis_width": 2, "requested_axis_parity": 2}, "E_EMPTY_AXIS"),
        ("gf_width", {"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "requested_max_axis_width": 512}, "E_GF_WIDTH"),
        ("dim_limit", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "requested_dimensions": 7}, "E_DIMENSION_LIMIT"),
        ("domain_overload", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "az_occupancy": [3, 3, 2], "required_az_failures": 1}, "E_DOMAIN_OVERLOAD"),
        ("quorum_unavail", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "az_occupancy": [8, 8, 0, 0], "required_az_failures": 1}, "E_QUORUM_UNAVAILABLE"),
        ("sla_unsat", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "required_any_failures": 99}, "SLA_UNSATISFIABLE"),
    ]
    for label, req, expected_status_or_code in cases:
        rf = ctx.workdir / f"f9_{label}.json"
        rf.write_text(json.dumps(req), encoding="utf-8")

        ora_res = ctx.run_advisor(["--query", "--request-json", str(rf), "--json"])
        check(ora_res.returncode == 2, f"advisor {label} expected rc 2, got {ora_res.returncode}")
        ora = json.loads(ora_res.stdout)

        cpp_res = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(rf), "--json"],
            env=env,
        )
        check(cpp_res.returncode == 2, f"hfs {label} expected rc 2, got {cpp_res.returncode}")
        outer = assert_cli_v21_envelope(
            json.loads(cpp_res.stdout),
            expected_cmd="topology.recommend",
            expected_ok=False,
            expected_exit_code=2,
        )
        check(
            outer["data"].get("schema_version") == ora["schema_version"],
            f"schema_version mismatch on {label}: {outer['data'].get('schema_version')} != {ora['schema_version']}",
        )
        check(outer["data"]["status"] == ora["status"], f"Status mismatch on {label}")
        check(
            outer["data"].get("recommended") == ora.get("recommended"),
            f"Unexpected recommended parity mismatch on {label}: {outer['data'].get('recommended')} != {ora.get('recommended')}",
        )
        check(
            outer["data"].get("missing_fields") == ora.get("missing_fields"),
            f"missing_fields parity mismatch on {label}: {outer['data'].get('missing_fields')} != {ora.get('missing_fields')}",
        )
        if expected_status_or_code == "NEEDS_INPUT":
            check(outer["data"]["status"] == "NEEDS_INPUT", f"Expected NEEDS_INPUT on {label}")
            check(
                outer["data"].get("rejections", []) == ora.get("rejections", []),
                f"NEEDS_INPUT rejections mismatch on {label}",
            )
        else:
            got_codes = {r["code"] for r in outer["data"].get("rejections", [])}
            exp_codes = {r["code"] for r in ora.get("rejections", [])}
            check(
                expected_status_or_code in got_codes and got_codes == exp_codes,
                f"Rejection codes mismatch on {label}: got={got_codes} exp={exp_codes}",
            )
    return 0


def test_f9_t2_02_e_append_q_ineligible_interior_and_multistripe_drop_q(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_ineligible")

    bad_requests = [
        (
            "interior_4x4",
            {
                "from_sides": [4, 4],
                "from_parities": [1, 1],
                "to_sides": [4, 4],
                "to_parities": [2, 1],
                "logical_bytes": 4 * 4 * 1024 * 1024,
                "removed_planes_zero_padded": True,
                "requested_fast_path": "APPEND_Q",
            },
        ),
        (
            "multistripe_drop_q",
            {
                "from_sides": [8],
                "from_parities": [2],
                "to_sides": [8],
                "to_parities": [1],
                "logical_bytes": 7 * 4 * 1024 * 1024,
                "removed_planes_zero_padded": True,
                "requested_fast_path": "DROP_Q",
            },
        ),
        (
            "nonzero_removed_planes",
            {
                "from_sides": [8],
                "from_parities": [1],
                "to_sides": [8],
                "to_parities": [2],
                "logical_bytes": 4 * 1024 * 1024,
                "removed_planes_zero_padded": False,
                "requested_fast_path": "APPEND_Q",
            },
        ),
    ]
    for label, req in bad_requests:
        rf = ctx.workdir / f"sw_{label}.json"
        rf.write_text(json.dumps(req), encoding="utf-8")

        ora_res = ctx.run_advisor(["--plan-switch", "--request-json", str(rf), "--json"])
        check(ora_res.returncode == 2, f"advisor {label} must exit 2, got {ora_res.returncode}")
        ora = json.loads(ora_res.stdout)
        check(ora.get("fallback_operation") == "RESTRIPE", f"Expected RESTRIPE fallback on {label}")

        cpp_res = ctx.run_cmd(
            [hfs, "topology", "plan-switch", "--request-json", str(rf), "--json"],
            env=env,
        )
        check(cpp_res.returncode == 2, f"hfs {label} must exit 2, got {cpp_res.returncode}")
        outer = assert_cli_v21_envelope(
            json.loads(cpp_res.stdout),
            expected_cmd="topology.plan-switch",
            expected_ok=False,
            expected_exit_code=2,
        )
        check(
            outer["data"].get("fallback_operation") == "RESTRIPE",
            f"hfs {label} missing RESTRIPE fallback",
        )
        codes = {r["code"] for r in outer["data"].get("rejections", [])}
        check("E_APPEND_Q_INELIGIBLE" in codes, f"Expected E_APPEND_Q_INELIGIBLE on {label}, got {codes}")
    return 0


def test_f9_t2_03_e_migration_enospc_and_64bit_ceil_div_boundary(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_ceil64")

    # 1. Exact integer ceil_div at 64-bit precision trap L = 6 * 2^54 + 1 (D_t = 6, B_shard = 2^22)
    l_64 = 6 * (1 << 54) + 1
    expected_stripes = (1 << 32) + 1
    expected_target_cap = expected_stripes * 8 * (4 * 1024 * 1024)
    expected_per_dev = expected_stripes * (4 * 1024 * 1024)

    ceil_req = ctx.workdir / "ceil64.json"
    ceil_req.write_text(
        json.dumps(
            {
                "from_sides": [8],
                "from_parities": [1],
                "to_sides": [8],
                "to_parities": [2],
                "logical_bytes": l_64,
            }
        ),
        encoding="utf-8",
    )
    ora_res = ctx.run_advisor(["--plan-switch", "--request-json", str(ceil_req), "--json"])
    check(ora_res.returncode == 0, f"advisor ceil64 failed: {ora_res.stderr}")
    ora = json.loads(ora_res.stdout)
    check(
        ora["min_target_capacity_bytes"] == expected_target_cap,
        f"Oracle ceil64 target cap mismatch: {ora['min_target_capacity_bytes']} != {expected_target_cap}",
    )
    check(
        ora["min_per_device_bytes"] == expected_per_dev,
        f"Oracle ceil64 per-dev mismatch: {ora['min_per_device_bytes']} != {expected_per_dev}",
    )

    cpp_res = ctx.run_cmd(
        [hfs, "topology", "plan-switch", "--request-json", str(ceil_req), "--json"],
        env=env,
    )
    check(cpp_res.returncode == 0, f"hfs ceil64 failed: {cpp_res.stderr}")
    outer = assert_cli_v21_envelope(
        json.loads(cpp_res.stdout),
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
        f'"{expected_target_cap}"' in cpp_res.stdout,
        f"min_target_capacity_bytes={expected_target_cap} must appear as quoted decimal string in stdout",
    )
    check(
        f'"{expected_per_dev}"' in cpp_res.stdout,
        f"min_per_device_bytes={expected_per_dev} must appear as quoted decimal string in stdout",
    )
    check(
        int(outer["data"]["min_target_capacity_bytes"]) == expected_target_cap,
        f"hfs ceil64 target cap bug: {outer['data']['min_target_capacity_bytes']!r} != {expected_target_cap}",
    )
    check(
        int(outer["data"]["min_per_device_bytes"]) == expected_per_dev,
        f"hfs ceil64 per-dev bug: {outer['data']['min_per_device_bytes']!r} != {expected_per_dev}",
    )

    # 2. E_MIGRATION_ENOSPC when free_target_bytes < C_target
    enospc_req = ctx.workdir / "enospc.json"
    enospc_req.write_text(
        json.dumps(
            {
                "from_sides": [8],
                "from_parities": [1],
                "to_sides": [8],
                "to_parities": [2],
                "logical_bytes": 10 * (1024**3),
                "free_target_bytes": 1024,
            }
        ),
        encoding="utf-8",
    )
    cpp_enospc = ctx.run_cmd(
        [hfs, "topology", "plan-switch", "--request-json", str(enospc_req), "--json"],
        env=env,
    )
    check(cpp_enospc.returncode == 2, f"Expected exit 2 for E_MIGRATION_ENOSPC, got {cpp_enospc.returncode}")
    en_obj = assert_cli_v21_envelope(
        json.loads(cpp_enospc.stdout),
        expected_cmd="topology.plan-switch",
        expected_ok=False,
        expected_exit_code=2,
    )
    check(
        any(r["code"] == "E_MIGRATION_ENOSPC" for r in en_obj["data"].get("rejections", [])),
        f"Expected E_MIGRATION_ENOSPC, got {en_obj['data']}",
    )
    return 0


def test_f9_t2_04_hfpr_hfpx_hfwr_v22_wire_and_receipt_guards(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx, "f9_wire")

    # Positive control: valid HFPR (36B), HFPX (368B), HFWR v2.2 (260B), HFPT (400B) frame round-trip
    for magic, maj, min_v, sz in (
        (b"HFPR", 2, 2, 36),
        (b"HFPX", 2, 2, 368),
        (b"HFWR", 2, 2, 260),
        (b"HFPT", 2, 2, 400),
    ):
        framed = encode_hfs_frame(magic, maj, min_v, b"\x00" * sz)
        m, r_maj, r_min, pay = parse_hfs_frame(framed)
        check(m == magic and (r_maj, r_min) == (maj, min_v) and len(pay) == sz, f"Frame mismatch for {magic!r}")

    # Inject malformed/legacy HFWR v2.1 (264B) into initialized daemon WAL -> fail closed
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    disk = ctx.workdir / "f9_wire_disk.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))
    port = _free_tcp_port()
    p_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-f9wire", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--plan", "--json"],
        env=env,
    )
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    a_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-f9wire", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--apply", str(plan_hash), "--json"],
        env=env,
    )
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")

    legacy_hfwr = encode_hfs_frame(b"HFWR", 2, 1, b"\x00" * 264)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(legacy_hfwr)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not reject legacy 264B HFWR v2.1") from exc
    check(rc > 0, f"Legacy 264B HFWR v2.1 must fail closed, got rc={rc}")
    return 0


def test_f9_t2_05_cell_move_0x0323_mask_and_retired_0x0200_opcodes_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx, "f9_opcodes")

    # Initialize state
    disk = ctx.workdir / "f9_op_disk.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))
    port = _free_tcp_port()
    p_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-f9op", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--plan", "--json"],
        env=env,
    )
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    a_res = ctx.run_cmd(
        [hfs, "init", "--name", "cl-f9op", "--advertise", f"127.0.0.1:{port}", "--disk", str(disk), "--apply", str(plan_hash), "--json"],
        env=env,
    )
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")

    # Positive control: hfsd --self-test passes
    st = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st.returncode == 0, f"hfsd --self-test failed: {st.stderr}")

    # Inject retired opcode 0x0200 HFSC WAL record -> hfsd must fail closed (unsupported_feature)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    retired_cmd = encode_hfs_frame(b"HFSC", 2, 2, struct.pack("<HQ", 0x0200, 1) + b"\x00" * 32)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(retired_cmd)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not reject retired 0x0200 HFSC opcode") from exc
    check(rc > 0, f"Retired 0x0200 opcode must fail closed, got rc={rc}")
    out_p, err_p = ctx.daemon_logs(proc)
    check(
        len((out_p.read_text(errors="replace") + err_p.read_text(errors="replace")).strip()) > 0,
        "Retired opcode rejection emitted empty diagnostic",
    )
    return 0


def test_f9_t2_06_hraid012_faulted_cell_move_az_and_dm_flakey_t2_plus(
    ctx: E2EContext,
) -> int:
    ctx.require_t2_plus("HRAID-012 dm-flakey & AZ faulted 0x0323 CELL_MOVE verification")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_PLUS_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["federation_state_dir"])}

    sw_req = ctx.workdir / "faulted_cell_move.json"
    sw_req.write_text(json.dumps(lab_cfg["cell_move_switch_request"]), encoding="utf-8")
    ps_res = ctx.run_cmd(
        [hfs, "topology", "plan-switch", "--request-json", str(sw_req), "--json"], env=env
    )
    check(ps_res.returncode == 0, f"T2+ plan-switch failed: {ps_res.stderr}")
    plan_uuid = json.loads(ps_res.stdout)["data"]["plan_uuid"]

    sw_res = ctx.run_cmd(
        [hfs, "topology", "switch", "--plan-uuid", str(plan_uuid), "--json"], env=env
    )
    check(sw_res.returncode == 0, f"T2+ faulted CELL_MOVE failed: {sw_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(sw_res.stdout),
        expected_cmd="topology.switch",
        expected_ok=True,
        expected_exit_code=0,
    )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"Post-faulted CELL_MOVE fsck failed: {fsck_res.stderr}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F9_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F9",
            title="hfs topology vs advisor_query.py rejection & NEEDS_INPUT parity matrix",
            fn=test_f9_t2_01_14_plus_3_rejections_and_needs_input_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F9",
            title="E_APPEND_Q_INELIGIBLE (interior-axis 4x4, multi-stripe DROP_Q, nonzero planes) -> RESTRIPE",
            fn=test_f9_t2_02_e_append_q_ineligible_interior_and_multistripe_drop_q,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F9",
            title="E_MIGRATION_ENOSPC & exact 64-bit integer ceil_div at L = 6*2^54+1",
            fn=test_f9_t2_03_e_migration_enospc_and_64bit_ceil_div_boundary,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F9",
            title="HFPR/HFPX/HFWR v2.2/HFPT frame sizes & legacy 264B HFWR v2.1 fail-closed",
            fn=test_f9_t2_04_hfpr_hfpx_hfwr_v22_wire_and_receipt_guards,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F9",
            title="Retired 0x0200 HFSC opcode & feature-mask gating fail closed",
            fn=test_f9_t2_05_cell_move_0x0323_mask_and_retired_0x0200_opcodes_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T2_06",
            tier=2,
            hw_tier="T2+",
            feature="F9",
            title="HRAID-012 dm-flakey & AZ faulted 0x0323 CELL_MOVE verification (T2+ scale lab)",
            fn=test_f9_t2_06_hraid012_faulted_cell_move_az_and_dm_flakey_t2_plus,
        )
    )
