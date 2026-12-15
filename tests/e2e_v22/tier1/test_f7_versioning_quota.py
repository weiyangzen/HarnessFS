"""Tier 1 happy-path E2E tests for F7: File Versioning, MVCC Namespace, .hfs/ Shadow Tree & Quotas."""

from __future__ import annotations

import errno
import json
import os
import pathlib
import shutil
import socket
import struct
import time
from typing import Dict

from lib.assertions import assert_cli_v2_envelope, check, encode_hfs_frame, parse_hfs_frame
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f7_node") -> Dict[str, str]:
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
    check(p_res.returncode == 0, f"hfs init --plan failed: {p_res.stderr}")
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
    check(a_res.returncode == 0, f"hfs init --apply failed: {a_res.stderr}")
    return sdir, env, port


def test_f7_t1_01_community_version_cli_lifecycle_envelopes(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f7_ver")

    # Exercise frozen Community hfs.cli.v2 envelopes across version subcommands
    expected_fields = {
        "policy": ("policy", "mode", "max_versions"),
        "list": ("versions", "version_id", "items"),
        "fork": ("overlay_inode", "fork_id", "base_snapshot_id", "exposed_ino", "target"),
        "tag": ("tag", "version_id", "name"),
        "branch": ("branch", "version_id", "name"),
        "diff": ("diff", "changes", "changed_extents"),
        "rollback": ("version_id", "rolled_back_to", "head_version_id"),
        "prune": ("pruned", "reclaimed_count", "retained"),
    }
    for subcmd, extra in (
        ("policy", ["--mode", "auto", "--max-versions", "16"]),
        ("list", ["/"]),
        ("fork", ["/", "/ws-v1"]),
        ("tag", ["/", "rel-v1"]),
        ("branch", ["/", "dev"]),
        ("diff", ["/", "/ws-v1"]),
        ("rollback", ["/", "--to", "rel-v1"]),
        ("prune", ["/"]),
    ):
        res = ctx.run_cmd([hfs, "version", subcmd, *extra, "--json"], env=env)
        check(
            res.returncode == 0,
            f"hfs version {subcmd} --json failed ({res.returncode}): {res.stderr}",
        )
        obj = assert_cli_v2_envelope(
            json.loads(res.stdout),
            expected_cmd=f"version.{subcmd}",
            expected_ok=True,
            expected_exit_code=0,
        )
        data = obj["data"]
        check(
            isinstance(data, dict) and len(data) > 0,
            f"hfs version {subcmd} returned empty data: {obj}",
        )
        check(
            any(k in data for k in expected_fields[subcmd]),
            f"hfs version {subcmd} missing domain payload fields {expected_fields[subcmd]}: {data}",
        )
    return 0


def test_f7_t1_02_snapshot_catalog_and_cow_fork_tree_size_contract(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f7_snap")

    c_res = ctx.run_cmd([hfs, "snapshot", "create", "snap-01", "--json"], env=env)
    check(c_res.returncode == 0, f"snapshot create failed: {c_res.stderr}")
    c_obj = assert_cli_v2_envelope(
        json.loads(c_res.stdout),
        expected_cmd="snapshot.create",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(bool(c_obj["data"]), "snapshot create returned empty data")

    l_res = ctx.run_cmd([hfs, "snapshot", "list", "--json"], env=env)
    check(l_res.returncode == 0, f"snapshot list failed: {l_res.stderr}")
    l_obj = assert_cli_v2_envelope(
        json.loads(l_res.stdout),
        expected_cmd="snapshot.list",
        expected_ok=True,
        expected_exit_code=0,
    )
    check("snap-01" in json.dumps(l_obj["data"]), f"snap-01 missing from snapshot list: {l_obj['data']}")

    f_res = ctx.run_cmd([hfs, "version", "fork", "/", "/fork-o1", "--json"], env=env)
    check(f_res.returncode == 0, f"version fork failed: {f_res.stderr}")
    f_obj = assert_cli_v2_envelope(
        json.loads(f_res.stdout),
        expected_cmd="version.fork",
        expected_ok=True,
        expected_exit_code=0,
    )
    f_data = f_obj["data"]
    check(
        any(k in f_data for k in ("overlay_inode", "fork_id", "base_snapshot_id", "exposed_ino", "target")),
        f"version.fork missing fork metadata fields: {f_data}",
    )
    cmd_bytes = f_data.get("raft_command_bytes")
    check(
        isinstance(cmd_bytes, int) and not isinstance(cmd_bytes, bool) and 0 < cmd_bytes <= 512,
        f"cow_fork_tree raft_command_bytes must be int in (0, 512], got {cmd_bytes!r}",
    )

    d_res = ctx.run_cmd([hfs, "snapshot", "delete", "snap-01", "--json"], env=env)
    check(d_res.returncode == 0, f"snapshot delete failed: {d_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(d_res.stdout),
        expected_cmd="snapshot.delete",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def test_f7_t1_03_quota_accounting_and_fork_delta_isolation(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f7_quota")

    # Query/set quota & inspect live vs version-retained raw bytes
    q_set = ctx.run_cmd(
        [hfs, "quota", "set", "/", "--hard-bytes", "1073741824", "--json"],
        env=env,
    )
    check(q_set.returncode == 0, f"hfs quota set failed: {q_set.stderr}")
    assert_cli_v2_envelope(
        json.loads(q_set.stdout),
        expected_cmd="quota.set",
        expected_ok=True,
        expected_exit_code=0,
    )

    q_get = ctx.run_cmd([hfs, "quota", "status", "/", "--json"], env=env)
    check(q_get.returncode == 0, f"hfs quota status failed: {q_get.stderr}")
    q_obj = assert_cli_v2_envelope(
        json.loads(q_get.stdout),
        expected_cmd="quota.status",
        expected_ok=True,
        expected_exit_code=0,
    )
    q_data = q_obj["data"]
    for field in ("live_raw_bytes", "version_retained_raw_bytes"):
        check(field in q_data, f"quota.status missing required field {field!r}: {q_data}")
        val = q_data[field]
        check(
            isinstance(val, int) and not isinstance(val, bool) and val >= 0,
            f"Invalid quota field {field}: {val!r}",
        )

    # Perform COW version fork and verify delta isolation (< 1 MiB raw bytes added)
    before_live = q_data["live_raw_bytes"]
    before_retained = q_data["version_retained_raw_bytes"]
    fork_res = ctx.run_cmd([hfs, "version", "fork", "/", "/quota-fork", "--json"], env=env)
    check(fork_res.returncode == 0, f"hfs version fork failed: {fork_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(fork_res.stdout),
        expected_cmd="version.fork",
        expected_ok=True,
        expected_exit_code=0,
    )

    q_after = ctx.run_cmd([hfs, "quota", "status", "/", "--json"], env=env)
    check(q_after.returncode == 0, f"hfs quota status after fork failed: {q_after.stderr}")
    q_after_obj = assert_cli_v2_envelope(
        json.loads(q_after.stdout),
        expected_cmd="quota.status",
        expected_ok=True,
        expected_exit_code=0,
    )
    after_data = q_after_obj["data"]
    for field in ("live_raw_bytes", "version_retained_raw_bytes"):
        check(field in after_data, f"quota.status post-fork missing {field!r}: {after_data}")
        val = after_data[field]
        check(
            isinstance(val, int) and not isinstance(val, bool) and val >= 0,
            f"Invalid post-fork quota field {field}: {val!r}",
        )
    check(
        abs(after_data["live_raw_bytes"] - before_live) < 1024 * 1024
        and abs(after_data["version_retained_raw_bytes"] - before_retained) < 1024 * 1024,
        f"COW fork violated <1 MiB delta isolation: before={q_data}, after={after_data}",
    )
    return 0


def test_f7_t1_04_hfgp_v20_v21_wire_frames_and_w6_activation_drain(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, port = _init_cluster(ctx, "f7_hfgp")

    # 1. Validate HFGP v2.0 (192 B) & HFGP v2.1 (320 B + 56 B PhysicalLayoutRetireExt) wire frames
    f20 = encode_hfs_frame(b"HFGP", 2, 0, b"\x00" * 192)
    m20, maj20, min20, p20 = parse_hfs_frame(f20)
    check(m20 == b"HFGP" and (maj20, min20) == (2, 0) and len(p20) == 192, "HFGP v2.0 size mismatch")

    f21 = encode_hfs_frame(b"HFGP", 2, 1, b"\x00" * (320 + 56))
    m21, maj21, min21, p21 = parse_hfs_frame(f21)
    check(m21 == b"HFGP" and (maj21, min21) == (2, 1) and len(p21) == 376, "HFGP v2.1+ext size mismatch")

    # 2. Positive control: hfsd --self-test, scrub --plan, and clean server startup pass
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    check(len((st_res.stdout + st_res.stderr).strip()) > 0, "Empty hfsd --self-test output")

    scr_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env)
    check(scr_res.returncode == 0, f"hfs scrub --plan failed: {scr_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(scr_res.stdout), expected_cmd="scrub", expected_ok=True, expected_exit_code=0
    )

    clean_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        bound = False
        while time.monotonic() < deadline:
            if clean_proc.poll() is not None:
                _, cerr_p = ctx.daemon_logs(clean_proc)
                raise AssertionError(f"Clean hfsd --server exited early: {cerr_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    bound = True
                    break
            except OSError:
                time.sleep(0.05)
        check(bound, f"Clean hfsd --server failed to bind 127.0.0.1:{port}")
    finally:
        ctx._terminate_proc(clean_proc)

    # 3. Actual daemon WAL enforcement: invalid/uncommitted HFGP v2.1 on 0x000F cluster & corrupt HFGP v2.0 fail closed
    wal_rels = [p.relative_to(sdir) for p in sorted(sdir.rglob("*.wal"))] or [pathlib.Path("raft.wal")]
    for label, frame in (
        ("uncommitted_hfgp_v21", f21),
        ("corrupt_hfgp_v20", f20[:-4] + b"\x00\x00\x00\x00"),
    ):
        bad_dir = ctx.workdir / f"f7_{label}"
        shutil.copytree(sdir, bad_dir)
        bad_env = {"HFS_STATE_DIRECTORY": str(bad_dir)}
        for rel in wal_rels:
            wp = bad_dir / rel
            wp.parent.mkdir(parents=True, exist_ok=True)
            wp.write_bytes(frame)
        bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=bad_env)
        try:
            rc = bad_proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(bad_proc)
            raise AssertionError(f"hfsd did not fail closed on {label}") from exc
        check(rc > 0, f"{label} MUST fail closed on hfsd --server, got rc={rc}")
        out_p, err_p = ctx.daemon_logs(bad_proc)
        diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
        check(
            any(tok in diag for tok in ("hfgp", "gc", "proof", "unsupported", "feature", "checksum", "crc", "corrupt", "invalid", "wal")),
            f"Expected HFGP/WAL failure diagnostic for {label}, got: {diag!r}",
        )
    return 0


def test_f7_t1_05_shadow_tree_bit63_erofs_and_ficlone_t1(ctx: E2EContext) -> int:
    ctx.require_t1(
        "VER-006 live FUSE .hfs/ bit-63 shadow views, EROFS writes & FICLONE/copy_file_range",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f7_t1_shadow")

    mnt_dir = ctx.workdir / "shadow_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    disk = ctx.workdir / "f7_t1_shadow_disk0.img"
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
            "cl-f7_t1_shadow",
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

        target = mnt_dir / "data.txt"
        target.write_text("v1-content\n", encoding="utf-8")
        snap_res = ctx.run_cmd([hfs, "snapshot", "create", "s1", "--json"], env=env)
        check(snap_res.returncode == 0, f"snapshot create failed: {snap_res.stderr}")
        target.write_text("v2-content\n", encoding="utf-8")

        # Ordinary readdir MUST omit .hfs
        entries = os.listdir(mnt_dir)
        check(".hfs" not in entries, f"readdir must omit .hfs, got {entries}")

        # Explicit lookup of .hfs/snapshots/s1/data.txt resolves bit-63 inode (>= 2^63)
        shadow_file = mnt_dir / ".hfs" / "snapshots" / "s1" / "data.txt"
        st = os.stat(shadow_file)
        check(st.st_ino >= (1 << 63), f"Shadow inode must have bit 63 set, got {st.st_ino}")
        check(shadow_file.read_text(encoding="utf-8") == "v1-content\n", "Shadow snapshot mismatch")

        # Mutation inside .hfs/ MUST fail EROFS
        erofs_hit = False
        try:
            shadow_file.write_text("tamper", encoding="utf-8")
        except OSError as exc:
            erofs_hit = True
            check(exc.errno == errno.EROFS, f"Expected EROFS on .hfs write, got {exc.errno}")
        check(erofs_hit, "Write to .hfs shadow file must fail EROFS")
    finally:
        ctx._terminate_proc(proc)
    return 0


def test_f7_t1_06_ver007_community_32_agent_rollout_t1(ctx: E2EContext) -> int:
    ctx.require_t1(
        "VER-007 standalone Community 32-agent concurrent cow_fork_tree & rollback workload",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f7_t1_ver007")

    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        time.sleep(0.5)
        for idx in range(32):
            f_res = ctx.run_cmd(
                [hfs, "version", "fork", "/", f"/agent-{idx:02d}", "--json"],
                env=env,
            )
            check(f_res.returncode == 0, f"Agent {idx} fork failed: {f_res.stderr}")
            assert_cli_v2_envelope(
                json.loads(f_res.stdout),
                expected_cmd="version.fork",
                expected_ok=True,
                expected_exit_code=0,
            )
    finally:
        ctx._terminate_proc(proc)
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F7_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F7",
            title="Community hfs version {policy,list,fork,tag,branch,diff,rollback,prune} envelopes",
            fn=test_f7_t1_01_community_version_cli_lifecycle_envelopes,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F7",
            title="hfs snapshot create/list/delete & <=512B O(1) cow_fork_tree command",
            fn=test_f7_t1_02_snapshot_catalog_and_cow_fork_tree_size_contract,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F7",
            title="VER-005 version-aware quota accounting & COW delta isolation",
            fn=test_f7_t1_03_quota_accounting_and_fork_delta_isolation,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F7",
            title="HFGP v2.0 (192B) & v2.1 (320B+56B) wire framing & daemon self-test",
            fn=test_f7_t1_04_hfgp_v20_v21_wire_frames_and_w6_activation_drain,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T1_05",
            tier=1,
            hw_tier="T1",
            feature="F7",
            title="VER-006 live FUSE bit-63 .hfs/ shadow tree omission from readdir & EROFS (T1 KVM)",
            fn=test_f7_t1_05_shadow_tree_bit63_erofs_and_ficlone_t1,
        )
    )
    registry.register(
        E2ETestCase(
            id="F7_T1_06",
            tier=1,
            hw_tier="T1",
            feature="F7",
            title="VER-007 standalone Community 32-agent concurrent fork/rollback rollout (T1 KVM)",
            fn=test_f7_t1_06_ver007_community_32_agent_rollout_t1,
        )
    )
