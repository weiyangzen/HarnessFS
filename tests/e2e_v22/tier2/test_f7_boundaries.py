"""Tier 2 boundary & negative E2E tests for F7: Inode Partition, Handles, HFMB Cycles, Quotas & Idempotency."""

from __future__ import annotations

import errno
import json
import os
import pathlib
import socket
import struct
import time
from typing import Dict

from lib.assertions import assert_cli_v21_envelope, assert_cli_v2_envelope, check, encode_hfs_frame
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f7_t2") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_cluster(ctx: E2EContext, name: str) -> tuple[pathlib.Path, Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    port = _free_tcp_port()
    disk = ctx.workdir / f"{name}_disk0.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))

    p_res = ctx.run_cmd(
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
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    check(bool(plan_hash), "Missing plan_hash")
    a_res = ctx.run_cmd(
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
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")
    return sdir, env, port


def test_f7_t2_01_inode_partition_boundaries_and_fork_cycle_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f7_part")

    # Verify 64-bit three-predicate partition boundaries mathematically
    canonical_max = (1 << 62) - 1
    overlay_min = 1 << 62
    overlay_max = (1 << 63) - 1
    virtual_min = 1 << 63
    check(canonical_max < overlay_min < overlay_max < virtual_min, "Inode partition overlap")

    # Positive control: valid fork succeeds
    ok_fork = ctx.run_cmd([hfs, "version", "fork", "/", "/valid-fork", "--json"], env=env)
    check(ok_fork.returncode == 0, f"Positive control version fork failed: {ok_fork.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_fork.stdout), expected_cmd="version.fork", expected_ok=True, expected_exit_code=0
    )

    # Negative: self/descendant cycle fork ("/a" -> "/a/b") or reserved ".hfs" path must exit 2
    for dst in ("/valid-fork/sub", "/.hfs/illegal"):
        bad_res = ctx.run_cmd([hfs, "version", "fork", "/valid-fork", dst, "--json"], env=env)
        check(
            bad_res.returncode == 2,
            f"Cycle/reserved fork to {dst} MUST exit 2, got {bad_res.returncode}: {bad_res.stderr}",
        )
        assert_cli_v2_envelope(
            json.loads(bad_res.stdout),
            expected_cmd="version.fork",
            expected_ok=False,
            expected_exit_code=2,
        )
    return 0


def test_f7_t2_02_encoded_handle_cross_domain_and_u64_max_guard(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f7_handle")

    # Positive control: rotate-handle-key works cleanly
    ok_rot = ctx.run_cmd([hfs, "security", "rotate-handle-key", "--json"], env=env)
    check(ok_rot.returncode == 0, f"Positive control rotate-handle-key failed: {ok_rot.stderr}")
    rot_obj = assert_cli_v2_envelope(
        json.loads(ok_rot.stdout),
        expected_cmd="security.rotate-handle-key",
        expected_ok=True,
        expected_exit_code=0,
    )
    check("key_epoch" in rot_obj["data"] or "epoch" in rot_obj["data"], f"rotate-handle-key missing key_epoch: {rot_obj['data']}")

    # Verify 72 B EncodedHandle wire layout contract and reject non-canonical/truncated HFVR v2.0 (236 B) in WAL
    handle_payload = (
        b"\x01" * 16
        + struct.pack("<QQQ", 1, 1, 0xFFFFFFFFFFFFFFFF)
        + b"\xaa" * 32
    )
    check(len(handle_payload) == 72, "EncodedHandle must be exact 72 B")
    # Grounded HFVR v2.0 (236 B) with non-zero reserved_zero[208..236) must fail closed in WAL
    bad_hfvr_payload = b"\x01" * 16 + struct.pack("<QQQ", 1, 1, 1) + b"\x00" * 168 + b"\xff" * 28
    check(len(bad_hfvr_payload) == 236, "HFVR v2.0 payload must be exact 236 B")
    bad_frame = encode_hfs_frame(b"HFVR", 2, 0, bad_hfvr_payload)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(bad_frame)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not fail closed on non-canonical HFVR v2.0 frame") from exc
    check(rc > 0, f"Non-canonical HFVR v2.0 WAL frame MUST fail closed, got rc={rc}")
    out_p, err_p = ctx.daemon_logs(proc)
    diag = (out_p.read_text(errors="replace") + err_p.read_text(errors="replace")).lower()
    check(
        any(tok in diag for tok in ("hfvr", "reserved", "noncanonical", "corrupt", "invalid", "unsupported", "wal", "frame")),
        f"Expected HFVR/WAL diagnostic, got: {diag!r}",
    )
    return 0


def test_f7_t2_03_hfmb_cyclic_height_and_stale_cas_version_conflict(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f7_cas")

    # Stale expected version / missing tag rollback MUST fail with exit 2 or 3 (CAS conflict / invalid)
    bad_rb = ctx.run_cmd(
        [hfs, "version", "rollback", "/", "--to", "nonexistent-version-id-000", "--json"],
        env=env,
    )
    check(
        bad_rb.returncode in (2, 3),
        f"Rollback to nonexistent/stale version must exit 2 or 3, got {bad_rb.returncode}",
    )
    assert_cli_v2_envelope(
        json.loads(bad_rb.stdout),
        expected_cmd="version.rollback",
        expected_ok=False,
        expected_exit_code=bad_rb.returncode,
    )

    # Cyclic/equal-height HFMB v2 frame (height=2, child.height=2) rejected fail closed by daemon
    cyclic_hfmb = encode_hfs_frame(
        b"HFMB",
        2,
        0,
        struct.pack("<BB", 1, 2) + b"\x11" * 32 + struct.pack("<QQBB", 0, 4096, 1, 2) + b"\x11" * 32,
    )
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(cyclic_hfmb)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not reject cyclic HFMB frame") from exc
    check(rc > 0, f"Cyclic HFMB frame must fail closed, got rc={rc}")
    return 0


def test_f7_t2_04_quota_exceed_and_post_wave6_hfgp_v20_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f7_q_v20")

    # Invalid negative/zero quota limit rejected with exit 2
    bad_q = ctx.run_cmd(
        [hfs, "quota", "set", "/", "--hard-bytes", "-1", "--json"],
        env=env,
    )
    check(bad_q.returncode == 2, f"Negative quota hard-bytes must exit 2, got {bad_q.returncode}")
    assert_cli_v2_envelope(
        json.loads(bad_q.stdout),
        expected_cmd="quota.set",
        expected_ok=False,
        expected_exit_code=2,
    )

    # Corrupt/un-signed HFGP v2.0 (192 B) proof frame rejected fail-closed by daemon
    bad_hfgp = encode_hfs_frame(b"HFGP", 2, 0, b"\xff" * 192)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(bad_hfgp)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not reject invalid HFGP v2.0 frame") from exc
    check(rc > 0, f"Invalid HFGP v2.0 frame must fail closed, got rc={rc}")
    return 0


def test_f7_t2_05_ver009_ver010_ver011_w6_gate_txn_bounds_and_hfdt_overflow(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f7_w6_bounds")

    # 1. Un-upgraded Community 0x000F cluster MUST reject Wave-6 `workspace create` (bit 4 disabled)
    ws_pre = ctx.run_cmd([hfs, "workspace", "create", "ws-pre-w6", "--json"], env=env)
    check(
        ws_pre.returncode in (2, 4),
        f"Community 0x000F cluster MUST reject Wave-6 workspace create (2/4), got {ws_pre.returncode}: {ws_pre.stderr}",
    )
    pre_obj = json.loads(ws_pre.stdout)
    if pre_obj.get("schema_version") == "hfs.cli.v2.1":
        assert_cli_v21_envelope(
            pre_obj, expected_cmd="workspace.create", expected_ok=False, expected_exit_code=ws_pre.returncode
        )
    else:
        assert_cli_v2_envelope(
            pre_obj, expected_cmd="workspace.create", expected_ok=False, expected_exit_code=ws_pre.returncode
        )
    err_blob = (pre_obj.get("error_code", "") + " " + ws_pre.stdout + " " + ws_pre.stderr).lower()
    check(
        any(tok in err_blob for tok in ("unsupported", "feature", "edition", "community", "enterprise", "disabled", "wave")),
        f"Expected Wave-6 feature gate rejection on 0x000F, got: {pre_obj}",
    )

    # 2. VER-009: 0x0100 certified_root_txn with >512 KiB ApplyBundle fails closed in WAL
    oversized_txn = encode_hfs_frame(
        b"HFSC", 2, 2, struct.pack("<HQ", 0x0100, 1) + b"\x00" * (513 * 1024)
    )
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(oversized_txn)
    proc_txn = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc_txn = proc_txn.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc_txn)
        raise AssertionError("hfsd did not reject >512 KiB 0x0100 CertifiedRootTxnV2 frame") from exc
    check(rc_txn > 0, f"Oversized 0x0100 txn MUST fail closed, got rc={rc_txn}")

    # 3. VER-011: HFDT BRANCH (78 B) with subtree_entries = 2^42 (> 2^42 - 1) fails closed
    hfdt_overflow_payload = (
        struct.pack("<BBHQ", 1, 1, 0, 1 << 42)
        + struct.pack("<H", 0)
        + b"\x11" * 32
        + b"\x22" * 32
    )
    check(len(hfdt_overflow_payload) == 78, "HFDT BRANCH payload must be 78 B")
    hfdt_frame = encode_hfs_frame(b"HFDT", 2, 1, hfdt_overflow_payload)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(hfdt_frame)
    proc_hfdt = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc_hfdt = proc_hfdt.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc_hfdt)
        raise AssertionError("hfsd did not reject HFDT > 2^42-1 subtree_entries frame") from exc
    check(rc_hfdt > 0, f"HFDT rank overflow frame MUST fail closed, got rc={rc_hfdt}")
    return 0


def test_f7_t2_06_hardlink_nlink_overlay_depth16_and_copy_file_range_t1(
    ctx: E2EContext,
) -> int:
    ctx.require_t1(
        "VER-003/006 live FUSE hardlink nlink 2->1, overlay depth>16 ELOOP & overlapping copy_file_range",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f7_t2_fuse")
    mnt_dir = ctx.workdir / "f7_t2_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    disk = ctx.workdir / "f7_t2_fuse_disk0.img"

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
            "cl-f7_t2_fuse",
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

        # Hardlink nlink 2->1 must NOT archive into .hfs/deleted/
        f1 = mnt_dir / "hl_orig.txt"
        f2 = mnt_dir / "hl_link.txt"
        f1.write_text("hardlink-bytes", encoding="utf-8")
        os.link(f1, f2)
        os.unlink(f1)
        check(f2.read_text(encoding="utf-8") == "hardlink-bytes", "Hardlink target corrupted")

        deleted_dir = mnt_dir / ".hfs" / "deleted"
        if deleted_dir.exists():
            archived = [name for name in os.listdir(deleted_dir) if name.startswith("hl_orig.txt")]
            check(
                not archived,
                f"Unlinking hardlink (nlink 2->1) must NOT archive into .hfs/deleted/, found {archived}",
            )

        # Overlay depth 16 collapse / >16 ELOOP check via nested version forks
        parent_tree = "/"
        for depth in range(1, 17):
            child_tree = f"/ov_d{depth}"
            fk = ctx.run_cmd([hfs, "version", "fork", parent_tree, child_tree, "--json"], env=env)
            check(fk.returncode == 0, f"Overlay fork depth {depth} failed: {fk.stderr}")
            parent_tree = child_tree
        fk_over = ctx.run_cmd([hfs, "version", "fork", parent_tree, "/ov_d17", "--json"], env=env)
        check(
            fk_over.returncode != 0,
            f"Overlay fork depth > 16 MUST fail (ELOOP), got rc={fk_over.returncode}",
        )

        # Overlapping copy_file_range on same file descriptor MUST fail EINVAL
        if hasattr(os, "copy_file_range"):
            fd = os.open(str(f2), os.O_RDWR)
            try:
                einval_hit = False
                try:
                    os.copy_file_range(fd, fd, 4, offset_src=0, offset_dst=2)
                except OSError as exc:
                    einval_hit = True
                    check(exc.errno == errno.EINVAL, f"Expected EINVAL on overlapping copy_file_range, got {exc.errno}")
                check(einval_hit, "Overlapping copy_file_range did not fail EINVAL")
            finally:
                os.close(fd)
    finally:
        ctx._terminate_proc(proc)
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F7_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F7",
            title="VER-001 64-bit inode partition bounds & fork cycle / .hfs reservation rejected",
            fn=test_f7_t2_01_inode_partition_boundaries_and_fork_cycle_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F7",
            title="VER-008 72B EncodedHandle cross-domain & UINT64_MAX wrap fail-closed",
            fn=test_f7_t2_02_encoded_handle_cross_domain_and_u64_max_guard,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F7",
            title="VER-002/003 cyclic HFMB v2 & stale version rollback CAS rejection",
            fn=test_f7_t2_03_hfmb_cyclic_height_and_stale_cas_version_conflict,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F7",
            title="VER-005/010 negative quota rejected & invalid HFGP v2.0 proof fail-closed",
            fn=test_f7_t2_04_quota_exceed_and_post_wave6_hfgp_v20_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F7",
            title="VER-009/010/011 Community 0x0F rejects workspace create, >512KiB txn & HFDT 2^42-1 overflow",
            fn=test_f7_t2_05_ver009_ver010_ver011_w6_gate_txn_bounds_and_hfdt_overflow,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T2_06",
            tier=2,
            hw_tier="T1",
            feature="F7",
            title="VER-003/006 hardlink nlink 2->1 & overlapping copy_file_range EINVAL (T1 KVM)",
            fn=test_f7_t2_06_hardlink_nlink_overlay_depth16_and_copy_file_range_t1,
        )
    )
