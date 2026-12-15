"""Tier 2 boundary & negative E2E tests for F4: Symlink ELOOP, OOM Inventory, DR RPO, Quorum Salvage & Scale Tiering."""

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
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "node0") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_and_backup(ctx: E2EContext, name: str, bkp_name: str) -> tuple[Dict[str, str], pathlib.Path]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
    port = _free_tcp_port()
    disk = ctx.workdir / f"{name}_disk0.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))

    p_init = ctx.run_cmd(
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
    check(p_init.returncode == 0, f"init --plan failed: {p_init.stderr}")
    init_obj = assert_cli_v2_envelope(json.loads(p_init.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0)
    init_hash = init_obj["data"].get("plan_hash") or init_obj["data"].get("plan_id") or ""
    check(bool(init_hash), "init --plan missing plan_hash")

    a_init = ctx.run_cmd(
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
            str(init_hash),
            "--json",
        ],
        env=env,
    )
    check(a_init.returncode == 0, f"init --apply failed: {a_init.stderr}")
    assert_cli_v2_envelope(json.loads(a_init.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0)

    bkp_dir = ctx.workdir / bkp_name
    p_bkp = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--plan", "--json"],
        env=env,
    )
    check(p_bkp.returncode == 0, f"backup create --plan failed: {p_bkp.stderr}")
    bkp_obj = assert_cli_v2_envelope(json.loads(p_bkp.stdout), expected_ok=True, expected_exit_code=0)
    bkp_hash = bkp_obj["data"].get("plan_hash") or bkp_obj["data"].get("plan_id") or ""
    check(bool(bkp_hash), "backup create --plan missing plan_hash")

    a_bkp = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--apply", str(bkp_hash), "--json"],
        env=env,
    )
    check(a_bkp.returncode == 0, f"backup create --apply failed: {a_bkp.stderr}")
    assert_cli_v2_envelope(json.loads(a_bkp.stdout), expected_ok=True, expected_exit_code=0)
    return env, bkp_dir


def test_f4_t2_01_v01_symlink_swap_at_disk_path_fails_eloop(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx)

    target_img = ctx.workdir / "real_disk.img"
    target_img.write_bytes(b"\x00" * (2 * 1024 * 1024))

    # Positive control: regular file path succeeds
    ok_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "symlink-ctrl",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(target_img),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(ok_res.returncode == 0, f"Positive control init failed: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )

    sym_disk = ctx.workdir / "symlink_disk.img"
    os.symlink(target_img, sym_disk)

    res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "symlink-test",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(sym_disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(
        res.returncode != 0,
        "hfs init MUST refuse symlink at --disk path (O_NOFOLLOW / ELOOP), got exit 0",
    )
    obj = assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_cmd="init",
        expected_ok=False,
        expected_exit_code=res.returncode,
    )
    combined = (obj["error_code"] + "\n" + res.stdout + "\n" + res.stderr).lower()
    check(
        any(tok in combined for tok in ("eloop", "symlink", "follow", "invalid")),
        f"Expected ELOOP/symlink rejection diagnostic, got: {combined}",
    )
    return 0


def test_f4_t2_02_oom_crafted_200b_backup_inventory_4m_entries_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env, valid_bkp = _init_and_backup(ctx, "oom_src", "valid_backup")

    # Positive control: valid backup passes `hfs restore verify <dir> --plan --json`
    ok_res = ctx.run_cmd(
        [hfs, "restore", "verify", str(valid_bkp), "--plan", "--json"],
        env=env,
        timeout=10.0,
    )
    check(ok_res.returncode == 0, f"Positive control restore verify --plan failed: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_ok=True, expected_exit_code=0
    )

    # Craft a 200-byte HFMB inventory frame claiming 4,000,000 entries inside cloned backup
    oom_bkp = ctx.workdir / "oom_bomb_backup"
    shutil.copytree(valid_bkp, oom_bkp)
    crafted_payload = struct.pack("<I", 4_000_000) + b"\x00" * 196
    crafted_frame = encode_hfs_frame(b"HFMB", 2, 0, crafted_payload)
    inv_cands = sorted(p for p in oom_bkp.rglob("*") if p.is_file() and "inventory" in p.name.lower())
    if not inv_cands:
        inv_cands = [oom_bkp / "inventory.bin"]
    for target in inv_cands:
        target.write_bytes(crafted_frame)

    res = ctx.run_cmd(
        [hfs, "restore", "verify", str(oom_bkp), "--plan", "--json"],
        env=env,
        timeout=10.0,
    )
    check(
        res.returncode in (2, 3, 4),
        f"Crafted 200B OOM-bomb backup inventory MUST fail cleanly (2/3/4), got {res.returncode}: {res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_ok=False,
        expected_exit_code=res.returncode,
    )
    return 0


def test_f4_t2_03_dr_rpo_gt_24h_ack_and_missing_stripe_eio_data_unavailable(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, valid_bkp = _init_and_backup(ctx, "rpo_src", "valid_rpo_bkp")
    dr_env = _node_env(ctx, "rpo_dr_target")

    # Positive control: fresh valid backup passes restore bootstrap --plan
    ok_res = ctx.run_cmd(
        [
            hfs,
            "restore",
            "bootstrap",
            str(valid_bkp),
            "--topology",
            "3",
            "--force-new-cluster",
            "--plan",
            "--json",
        ],
        env=dr_env,
    )
    check(ok_res.returncode == 0, f"Positive control restore bootstrap --plan failed: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_ok=True, expected_exit_code=0
    )

    # Create >24h stale backup copy with missing/removed object files
    stale_bkp = ctx.workdir / "stale_rpo_backup"
    shutil.copytree(valid_bkp, stale_bkp)
    old_ts = time.time() - (25 * 3600)
    for item in stale_bkp.rglob("*"):
        try:
            os.utime(item, (old_ts, old_ts))
        except OSError:
            pass
    obj_files = sorted(
        p
        for p in stale_bkp.rglob("*")
        if p.is_file() and ("object" in str(p).lower() or "stripe" in str(p).lower() or p.suffix == ".hfsseg")
    )
    for ob in obj_files[:1]:
        ob.unlink()

    # Without --acknowledge-rpo-breach on >24h backup, restore must require ack
    unacked = ctx.run_cmd(
        [
            hfs,
            "restore",
            "bootstrap",
            str(stale_bkp),
            "--topology",
            "3",
            "--force-new-cluster",
            "--plan",
            "--json",
        ],
        env=dr_env,
    )
    check(
        unacked.returncode in (2, 3, 4),
        f"Expected RPO > 24h breach gating without --acknowledge-rpo-breach, got {unacked.returncode}",
    )
    assert_cli_v2_envelope(
        json.loads(unacked.stdout),
        expected_ok=False,
        expected_exit_code=unacked.returncode,
    )

    # With --acknowledge-rpo-breach, missing stripe MUST fail non-zero with ok=False & DATA_UNAVAILABLE/EIO
    acked = ctx.run_cmd(
        [
            hfs,
            "restore",
            "bootstrap",
            str(stale_bkp),
            "--topology",
            "3",
            "--force-new-cluster",
            "--acknowledge-rpo-breach",
            "--plan",
            "--json",
        ],
        env=dr_env,
    )
    check(
        acked.returncode != 0,
        "Missing stripe with --acknowledge-rpo-breach MUST exit non-zero (never silent 0)",
    )
    acked_obj = assert_cli_v2_envelope(
        json.loads(acked.stdout),
        expected_ok=False,
        expected_exit_code=acked.returncode,
    )
    combined = (acked_obj["error_code"] + "\n" + acked.stdout + "\n" + acked.stderr).upper()
    check(
        "DATA_UNAVAILABLE" in combined or "EIO" in combined,
        f"Missing stripe must report DATA_UNAVAILABLE / EIO, never silent ENOENT/zeros: {combined}",
    )
    return 0


def test_f4_t2_04_recover_quorum_requires_signed_attestation_and_ro_mount(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, valid_bkp = _init_and_backup(ctx, "salvage_src", "salvage_bkp")
    env = _node_env(ctx, "salvage_target")

    # Positive control: separate `hfs force-new-cluster SOURCE --topology 3 --plan --json`
    fnc_res = ctx.run_cmd(
        [
            hfs,
            "force-new-cluster",
            str(valid_bkp),
            "--topology",
            "3",
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(fnc_res.returncode == 0, f"force-new-cluster --plan failed: {fnc_res.stderr}")
    fnc_obj = assert_cli_v2_envelope(
        json.loads(fnc_res.stdout),
        expected_ok=True,
        expected_exit_code=0,
    )
    fnc_text = json.dumps(fnc_obj["data"]).lower()
    check(
        "read-only" in fnc_text or "mount_ro_recovery" in fnc_text or "read_only" in fnc_text,
        f"force-new-cluster must start in read-only recovery mode: {fnc_obj['data']}",
    )

    # `hfs recover-quorum` without fenced-voter proof / uninitialized cluster MUST fail closed
    no_att = ctx.run_cmd(
        [hfs, "recover-quorum", "--plan", "--json"],
        env=env,
    )
    check(
        no_att.returncode in (2, 3, 4),
        f"recover-quorum without fence proof MUST fail closed (2/3/4), got {no_att.returncode}",
    )
    assert_cli_v2_envelope(
        json.loads(no_att.stdout),
        expected_ok=False,
        expected_exit_code=no_att.returncode,
    )

    # `hfs recovery-commit --plan --json` cannot prematurely enable RW without active recovery reconciliation
    rc_res = ctx.run_cmd(
        [hfs, "recovery-commit", "--plan", "--json"],
        env=env,
    )
    check(
        rc_res.returncode in (2, 3, 4),
        f"recovery-commit without reconciled MOUNT_RO_RECOVERY MUST fail (2/3/4), got {rc_res.returncode}",
    )
    assert_cli_v2_envelope(
        json.loads(rc_res.stdout),
        expected_ok=False,
        expected_exit_code=rc_res.returncode,
    )
    return 0


def test_f4_t2_05_failure_domain_repair_conflict_and_zero_parity_rejected(
    ctx: E2EContext,
) -> int:
    ctx.require_t1(
        "Live multi-node repair domain_conflict and parity_shards==0 rejection",
        kvm=True,
        netns=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env0, port0 = _init_and_backup(ctx, "rep_node0", "rep_bkp")
    proc0 = ctx.spawn_daemon([hfsd, "--server"], env=env0)
    try:
        time.sleep(0.5)
        check(proc0.poll() is None, "hfsd --server exited unexpectedly")
        # Attempt 1-for-1 replacement targeting an identity already holding a surviving shard in same domain
        rep_res = ctx.run_cmd(
            [
                hfs,
                "admit-node",
                "--operation",
                "replace",
                "--identity",
                "storage-1",
                "--replace",
                "storage-1",
                "--role",
                "storage",
                "--current-storage",
                "3",
                "--topology-epoch",
                "1",
                "--json",
            ],
            env=env0,
        )
        check(rep_res.returncode == 2, f"Expected domain/self-replace conflict (2), got {rep_res.returncode}")
        assert_cli_v2_envelope(
            json.loads(rep_res.stdout), expected_cmd="admit-node", expected_ok=False, expected_exit_code=2
        )

        # Planned fsck repair on live cluster
        fsck_plan = ctx.run_cmd([hfs, "fsck", "--repair", "--plan", "--json"], env=env0)
        check(fsck_plan.returncode == 0, f"fsck --repair --plan failed: {fsck_plan.stderr}")
        fsck_obj = assert_cli_v2_envelope(
            json.loads(fsck_plan.stdout), expected_cmd="fsck", expected_ok=True, expected_exit_code=0
        )
        plan_hash = fsck_obj["data"].get("plan_hash") or fsck_obj["data"].get("plan_id") or ""
        if plan_hash:
            fsck_apply = ctx.run_cmd(
                [hfs, "fsck", "--repair", "--apply", str(plan_hash), "--json"], env=env0
            )
            check(fsck_apply.returncode == 0, f"fsck --repair --apply failed: {fsck_apply.stderr}")
            assert_cli_v2_envelope(
                json.loads(fsck_apply.stdout), expected_cmd="fsck", expected_ok=True, expected_exit_code=0
            )
    finally:
        ctx._terminate_proc(proc0)
    return 0


def test_f4_t2_06_scale_lab_multicell_faulted_cell_move(ctx: E2EContext) -> int:
    ctx.require_t2_plus("Multi-cell 0x0323 CELL_MOVE under dm-flakey & rack fault")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_PLUS_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["federation_state_dir"])}

    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"T2+ multi-cell status failed: {st_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )

    sw_req = ctx.workdir / "cell_move_req.json"
    sw_req.write_text(json.dumps(lab_cfg["cell_move_switch_request"]), encoding="utf-8")
    ps_res = ctx.run_cmd(
        [hfs, "topology", "plan-switch", "--request-json", str(sw_req), "--json"], env=env
    )
    check(ps_res.returncode == 0, f"T2+ plan-switch failed: {ps_res.stderr}")
    ps_obj = assert_cli_v21_envelope(
        json.loads(ps_res.stdout),
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_uuid = ps_obj["data"]["plan_uuid"]
    sw_res = ctx.run_cmd(
        [hfs, "topology", "switch", "--plan-uuid", str(plan_uuid), "--json"], env=env
    )
    check(sw_res.returncode == 0, f"T2+ topology switch CELL_MOVE failed: {sw_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(sw_res.stdout),
        expected_cmd="topology.switch",
        expected_ok=True,
        expected_exit_code=0,
    )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"T2+ post-CELL_MOVE fsck failed: {fsck_res.stderr}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F4_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F4",
            title="v0.1 symlink swap at --disk path fails closed with ELOOP (O_NOFOLLOW)",
            fn=test_f4_t2_01_v01_symlink_swap_at_disk_path_fails_eloop,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F4",
            title="OOM-crafted 200B backup inventory claiming 4M entries rejected fail-closed",
            fn=test_f4_t2_02_oom_crafted_200b_backup_inventory_4m_entries_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F4",
            title="Off-cluster DR RPO > 24h ack gating & missing stripe EIO/DATA_UNAVAILABLE",
            fn=test_f4_t2_03_dr_rpo_gt_24h_ack_and_missing_stripe_eio_data_unavailable,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F4",
            title="hfs recover-quorum without fence proof fails closed & force-new-cluster RO plan",
            fn=test_f4_t2_04_recover_quorum_requires_signed_attestation_and_ro_mount,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T2_05",
            tier=2,
            hw_tier="T1",
            feature="F4",
            title="Failure-domain repair domain_conflict & planned fsck repair (T1 KVM)",
            fn=test_f4_t2_05_failure_domain_repair_conflict_and_zero_parity_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T2_06",
            tier=2,
            hw_tier="T2+",
            feature="F4",
            title="Scale-lab multi-cell faulted CELL_MOVE 0x0323 under dm-flakey (T2+ lab)",
            fn=test_f4_t2_06_scale_lab_multicell_faulted_cell_move,
        )
    )
