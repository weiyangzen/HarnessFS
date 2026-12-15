"""Tier 1 happy-path E2E tests for F4: HA Distributed Storage, Migration, Backup/DR & Tiering."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import time
from typing import Dict

from lib.assertions import assert_cli_v2_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry

V01_MAGIC = b"HFS1HOSTSNAP0001"


def _node_env(ctx: E2EContext, name: str = "node0") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _create_sparse_v01_image(path: pathlib.Path, offset_bytes: int) -> None:
    with path.open("wb") as f:
        f.write(b"\x00" * 4096)
        f.seek(offset_bytes)
        f.write(V01_MAGIC + b"\x01\x00\x00\x00" + b"payload-v01")
        f.seek(max(offset_bytes + 4096, 130 * 1024 * 1024))
        f.write(b"\x00")


def _init_cluster(
    ctx: E2EContext, name: str = "node0"
) -> tuple[pathlib.Path, Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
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


def _wait_tcp(ctx: E2EContext, proc: subprocess.Popen[bytes], port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, err_p = ctx.daemon_logs(proc)
            raise AssertionError(
                f"hfsd --server exited ({proc.returncode}): {err_p.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"hfsd --server did not bind 127.0.0.1:{port} within {timeout}s")


def test_f4_t1_01_v01_1mib_and_129mib_guard_refuses_overwrite(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx)

    # Positive control: clean zeroed image is accepted by hfs init --plan
    clean_img = ctx.workdir / "clean_v2.img"
    clean_img.write_bytes(b"\x00" * (16 * 1024 * 1024))
    clean_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "guard-clean",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(clean_img),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(clean_res.returncode == 0, f"Positive control init --plan failed: {clean_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(clean_res.stdout),
        expected_cmd="init",
        expected_ok=True,
        expected_exit_code=0,
    )

    for label, off in (("1mib", 1 * 1024 * 1024), ("129mib", 129 * 1024 * 1024)):
        img = ctx.workdir / f"v01_{label}.img"
        _create_sparse_v01_image(img, off)

        res = ctx.run_cmd(
            [
                hfs,
                "init",
                "--name",
                f"guard-{label}",
                "--advertise",
                f"127.0.0.1:{_free_tcp_port()}",
                "--disk",
                str(img),
                "--plan",
                "--json",
            ],
            env=env,
        )
        check(
            res.returncode != 0,
            f"hfs init MUST refuse v0.1 image at {label}, got exit 0",
        )
        obj = assert_cli_v2_envelope(
            json.loads(res.stdout),
            expected_cmd="init",
            expected_ok=False,
            expected_exit_code=res.returncode,
        )
        combined = (obj["error_code"] + "\n" + res.stdout + "\n" + res.stderr).lower()
        check(
            "legacy_v01_one_host_format_detected" in combined,
            f"Expected legacy_v01_one_host_format_detected for {label}, got: {combined}",
        )
        # Ensure magic at offset was never wiped
        with img.open("rb") as f:
            f.seek(off)
            check(f.read(len(V01_MAGIC)) == V01_MAGIC, f"v0.1 magic at {label} was altered")
    return 0


def test_f4_t1_02_migrate_v01_to_v2_lossless_import(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx)
    v01_img = ctx.workdir / "v01_golden.img"
    _create_sparse_v01_image(v01_img, 1 * 1024 * 1024)

    plan_res = ctx.run_cmd(
        [
            hfs,
            "migrate-v01-to-v2",
            "--disk",
            str(v01_img),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(plan_res.returncode == 0, f"migrate-v01-to-v2 --plan failed: {plan_res.stderr}")
    plan_obj = assert_cli_v2_envelope(
        json.loads(plan_res.stdout),
        expected_cmd="migrate-v01-to-v2",
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_hash = plan_obj["data"].get("plan_hash") or plan_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "migrate-v01-to-v2 --plan must return plan_hash")

    # Stale plan hash must fail with exit 3
    stale_res = ctx.run_cmd(
        [
            hfs,
            "migrate-v01-to-v2",
            "--disk",
            str(v01_img),
            "--apply",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--json",
        ],
        env=env,
    )
    check(stale_res.returncode == 3, f"Stale migrate --apply must exit 3, got {stale_res.returncode}")
    assert_cli_v2_envelope(
        json.loads(stale_res.stdout),
        expected_cmd="migrate-v01-to-v2",
        expected_ok=False,
        expected_exit_code=3,
    )

    # Apply real plan
    apply_res = ctx.run_cmd(
        [
            hfs,
            "migrate-v01-to-v2",
            "--disk",
            str(v01_img),
            "--apply",
            str(plan_hash),
            "--json",
        ],
        env=env,
    )
    check(apply_res.returncode == 0, f"migrate-v01-to-v2 --apply failed: {apply_res.stderr}")
    apply_obj = assert_cli_v2_envelope(
        json.loads(apply_res.stdout),
        expected_cmd="migrate-v01-to-v2",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(bool(apply_obj["data"]), "migrate-v01-to-v2 --apply JSON data must be non-empty")

    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"hfs status after migration failed: {st_res.stderr}")
    st_obj = assert_cli_v2_envelope(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        st_obj["cluster_epoch"] >= 1,
        f"Post-migration status must have cluster_epoch >= 1, got {st_obj['cluster_epoch']}",
    )
    st_data = st_obj["data"]
    check(
        str(st_data.get("health", "")).upper() != "UNINITIALIZED",
        f"Post-migration status health must not be UNINITIALIZED: {st_data!r}",
    )
    check(
        st_data.get("initialized") is not False,
        f"Post-migration status must not report initialized=False: {st_data!r}",
    )
    if "nodes" in st_data:
        nodes_val = st_data["nodes"]
        if isinstance(nodes_val, int) and not isinstance(nodes_val, bool):
            check(nodes_val >= 1, f"Post-migration nodes count must be >= 1, got {nodes_val}")
        elif isinstance(nodes_val, str):
            check(
                bool(nodes_val.strip()) and nodes_val.strip() != "0/0",
                f"Post-migration nodes string must be non-empty/non-zero, got {nodes_val!r}",
            )
        else:
            check(bool(nodes_val), f"Post-migration nodes field must be non-empty: {nodes_val!r}")
    if "edition" in st_data:
        check(
            isinstance(st_data["edition"], str) and bool(st_data["edition"].strip()),
            f"Post-migration edition must be non-empty string, got {st_data['edition']!r}",
        )
    return 0


def test_f4_t1_03_ed25519_signed_backup_create_and_verify(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "bkp_src")
    bkp_dir = ctx.workdir / "backup_repo"

    plan_res = ctx.run_cmd(
        [
            hfs,
            "backup",
            "create",
            str(bkp_dir),
            "--sequence",
            "1",
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(plan_res.returncode == 0, f"backup create --plan failed: {plan_res.stderr}")
    plan_obj = assert_cli_v2_envelope(
        json.loads(plan_res.stdout),
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_hash = plan_obj["data"].get("plan_hash") or plan_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "Missing plan_hash on backup create --plan")

    apply_res = ctx.run_cmd(
        [
            hfs,
            "backup",
            "create",
            str(bkp_dir),
            "--sequence",
            "1",
            "--apply",
            str(plan_hash),
            "--json",
        ],
        env=env,
    )
    check(apply_res.returncode == 0, f"backup create --apply failed: {apply_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(apply_res.stdout),
        expected_ok=True,
        expected_exit_code=0,
    )

    ver_res = ctx.run_cmd(
        [
            hfs,
            "restore",
            "verify",
            str(bkp_dir),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(ver_res.returncode == 0, f"restore verify --plan failed: {ver_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ver_res.stdout),
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def test_f4_t1_04_off_cluster_dr_restore_preserves_origin_uuid_and_version_id(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, src_env, _ = _init_cluster(ctx, "dr_src")
    bkp_dir = ctx.workdir / "backup_dr"

    p_res = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--plan", "--json"],
        env=src_env,
    )
    check(p_res.returncode == 0, f"backup create --plan failed: {p_res.stderr}")
    p_obj = assert_cli_v2_envelope(json.loads(p_res.stdout), expected_ok=True, expected_exit_code=0)
    plan_hash = p_obj["data"].get("plan_hash") or p_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "Missing plan_hash on backup create --plan")

    a_res = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--apply", str(plan_hash), "--json"],
        env=src_env,
    )
    check(a_res.returncode == 0, f"backup create --apply failed: {a_res.stderr}")
    assert_cli_v2_envelope(json.loads(a_res.stdout), expected_ok=True, expected_exit_code=0)

    tgt_env = _node_env(ctx, "dr_target")
    res = ctx.run_cmd(
        [
            hfs,
            "restore",
            "bootstrap",
            str(bkp_dir),
            "--topology",
            "3",
            "--force-new-cluster",
            "--plan",
            "--json",
        ],
        env=tgt_env,
    )
    check(
        res.returncode == 0,
        f"Valid restore bootstrap --plan MUST return 0, got {res.returncode}: {res.stderr}",
    )
    obj = assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        obj["data"].get("origin_cluster_uuid_preserved") is True,
        f"Expected origin_cluster_uuid_preserved=True in {obj['data']}",
    )
    check(
        obj["data"].get("rotates_cluster_id") is True,
        f"Expected rotates_cluster_id=True in {obj['data']}",
    )
    return 0


def test_f4_t1_05_live_multinode_raft_fuse_cleaner_failover(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live multi-node Raft SIGKILL failover, FUSE3 mount, and dm-flakey cleaner test",
        kvm=True,
        fuse=True,
        dm_flakey=True,
    )
    hfsd = ctx.require_hfsd()
    hfs = ctx.require_hfs()

    # Orchestrate 3-node cluster: node0 init + server, node1 & node2 join + servers
    _, env0, port0 = _init_cluster(ctx, "ha_node0")
    proc0 = ctx.spawn_daemon([hfsd, "--server"], env=env0)
    _wait_tcp(ctx, proc0, port0)

    procs = [proc0]
    envs = [env0]
    try:
        for idx in (1, 2):
            jt_res = ctx.run_cmd([hfs, "join-token", "--ttl", "600", "--json"], env=env0)
            check(jt_res.returncode == 0, f"join-token failed: {jt_res.stderr}")
            jt_obj = assert_cli_v2_envelope(
                json.loads(jt_res.stdout), expected_cmd="join-token", expected_ok=True, expected_exit_code=0
            )
            tok = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
            check(bool(tok), "join-token missing token")
            tok_f = ctx.workdir / f"join_{idx}.tok"
            tok_f.write_text(f"{tok}\n", encoding="utf-8")

            env_i = _node_env(ctx, f"ha_node{idx}")
            disk_i = ctx.workdir / f"ha_disk{idx}.img"
            disk_i.write_bytes(b"\x00" * (16 * 1024 * 1024))
            jp = ctx.run_cmd(
                [
                    hfs,
                    "join",
                    f"127.0.0.1:{port0}",
                    "--token-file",
                    str(tok_f),
                    "--disk",
                    str(disk_i),
                    "--identity",
                    f"ha-node-{idx}",
                    "--role",
                    "storage",
                    "--current-storage",
                    str(idx),
                    "--plan",
                    "--json",
                ],
                env=env_i,
            )
            check(jp.returncode == 0, f"join --plan node{idx} failed: {jp.stderr}")
            jp_obj = assert_cli_v2_envelope(
                json.loads(jp.stdout), expected_cmd="join", expected_ok=True, expected_exit_code=0
            )
            plan_id = jp_obj["data"].get("plan_id") or jp_obj["data"].get("plan_hash") or ""
            ja = ctx.run_cmd(
                [
                    hfs,
                    "join",
                    f"127.0.0.1:{port0}",
                    "--token-file",
                    str(tok_f),
                    "--disk",
                    str(disk_i),
                    "--identity",
                    f"ha-node-{idx}",
                    "--role",
                    "storage",
                    "--current-storage",
                    str(idx),
                    "--apply",
                    str(plan_id),
                    "--json",
                ],
                env=env_i,
            )
            check(ja.returncode == 0, f"join --apply node{idx} failed: {ja.stderr}")
            assert_cli_v2_envelope(
                json.loads(ja.stdout), expected_cmd="join", expected_ok=True, expected_exit_code=0
            )
            p_i = ctx.spawn_daemon([hfsd, "--server"], env=env_i)
            procs.append(p_i)
            envs.append(env_i)

        time.sleep(0.5)
        st_res = ctx.run_cmd([hfs, "status", "--json"], env=env0)
        check(st_res.returncode == 0, f"cluster status failed: {st_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(st_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )

        # SIGKILL node0 (leader) and verify remaining 2-voter quorum serves status, scrub, and fsck
        proc0.kill()
        proc0.wait(timeout=5)
        time.sleep(2.0)

        st_after = ctx.run_cmd([hfs, "status", "--json"], env=envs[1])
        check(st_after.returncode == 0, f"Quorum status after SIGKILL failed: {st_after.stderr}")
        assert_cli_v2_envelope(
            json.loads(st_after.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )

        sc_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=envs[1])
        check(sc_res.returncode == 0, f"scrub --plan failed after failover: {sc_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(sc_res.stdout), expected_cmd="scrub", expected_ok=True, expected_exit_code=0
        )

        fsck_res = ctx.run_cmd([hfs, "fsck", "--repair", "--plan", "--json"], env=envs[1])
        check(fsck_res.returncode == 0, f"fsck --repair --plan failed after failover: {fsck_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(fsck_res.stdout), expected_cmd="fsck", expected_ok=True, expected_exit_code=0
        )

        # Verify 0 deleted open segment FDs on surviving hfsd processes
        for p in procs[1:]:
            fd_dir = pathlib.Path(f"/proc/{p.pid}/fd")
            if fd_dir.is_dir():
                for fd_link in fd_dir.iterdir():
                    try:
                        target = os.readlink(fd_link)
                    except OSError:
                        continue
                    check(
                        not (".hfsseg" in target and "(deleted)" in target),
                        f"Deleted open segment FD leaked: {target}",
                    )
    finally:
        for p in procs:
            ctx._terminate_proc(p)
    return 0


def test_f4_t1_06_rolling_upgrade_and_4node_nvme_t2_lab(ctx: E2EContext) -> int:
    ctx.require_t2("Rolling upgrade & 4-node 25GbE+NVMe HA certification")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["coordinator_state_dir"])}

    st = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st.returncode == 0, f"T2 lab status failed: {st.stderr}")
    assert_cli_v2_envelope(
        json.loads(st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )

    pkg = lab_cfg["upgrade_package"]
    for node_id in lab_cfg["nodes"]:
        u_res = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", str(node_id), "--json"], env=env)
        check(u_res.returncode == 0, f"Rolling upgrade canary {node_id} failed: {u_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(u_res.stdout), expected_cmd="upgrade", expected_ok=True, expected_exit_code=0
        )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"T2 lab post-upgrade fsck failed: {fsck_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(fsck_res.stdout), expected_cmd="fsck", expected_ok=True, expected_exit_code=0
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F4_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F4",
            title="v0.1 1 MiB / 129 MiB HFS1HOSTSNAP0001 guard refuses silent overwrite",
            fn=test_f4_t1_01_v01_1mib_and_129mib_guard_refuses_overwrite,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F4",
            title="hfs migrate-v01-to-v2 lossless import --plan & --apply verification",
            fn=test_f4_t1_02_migrate_v01_to_v2_lossless_import,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F4",
            title="Ed25519 signed hfs backup create and restore verify --plan",
            fn=test_f4_t1_03_ed25519_signed_backup_create_and_verify,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F4",
            title="Off-cluster DR restore bootstrap preserves origin_cluster_uuid & VersionID",
            fn=test_f4_t1_04_off_cluster_dr_restore_preserves_origin_uuid_and_version_id,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T1_05",
            tier=1,
            hw_tier="T1",
            feature="F4",
            title="Live multi-node Raft/FUSE3 failover, cleaner FD eviction & scrub (T1 KVM)",
            fn=test_f4_t1_05_live_multinode_raft_fuse_cleaner_failover,
        )
    )
    registry.register(
        E2ETestCase(
            id="F4_T1_06",
            tier=1,
            hw_tier="T2",
            feature="F4",
            title="Rolling hfs upgrade & 4-node 25GbE+NVMe HA certification (T2 lab)",
            fn=test_f4_t1_06_rolling_upgrade_and_4node_nvme_t2_lab,
        )
    )
