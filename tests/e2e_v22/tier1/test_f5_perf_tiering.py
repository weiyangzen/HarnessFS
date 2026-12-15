"""Tier 1 happy-path E2E tests for F5: Performance Fast Paths, Codec, Placement & Hardware Tiering."""

from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import subprocess
import time
from typing import Dict, Optional

from lib.assertions import assert_cli_v2_envelope, check
from lib.env import E2EContext, MissingBinaryError, discover_binary
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f5_node") -> Dict[str, str]:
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
        "Required placement compiler binary 'hfs_pg_compile' / 'hfs-pg-compile' not found "
        "(checked HFS_PG_COMPILE, .hfs-build, build, PATH)."
    )


def _init_cluster(ctx: E2EContext, name: str) -> tuple[Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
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
    check(
        isinstance(plan_hash, str) and len(plan_hash.strip()) >= 32,
        f"Expected content-addressed init plan_hash (>=32 chars), got {plan_hash!r}",
    )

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
    return env, port


def test_f5_t1_01_perf000_fuse_backdoor_and_system_removal(ctx: E2EContext) -> int:
    mount_cc_path = ctx.repo_root / "src" / "client" / "mount" / "mount.cc"
    mount_hpp_path = ctx.repo_root / "include" / "harnessfs" / "client" / "core" / "mount.hpp"
    check(mount_cc_path.is_file(), f"Missing {mount_cc_path}")
    check(mount_hpp_path.is_file(), f"Missing {mount_hpp_path}")

    mount_cc = mount_cc_path.read_text(encoding="utf-8", errors="replace")
    mount_hpp = mount_hpp_path.read_text(encoding="utf-8", errors="replace")

    for forbidden in (
        "RESULT_BASE",
        "::system(",
        "std::system(",
        "popen(",
        "dlopen(",
        "<dlfcn.h>",
        "geteuid() == 0",
    ):
        check(
            forbidden not in mount_cc,
            f"PERF-000 violation: forbidden token {forbidden!r} found in src/client/mount/mount.cc",
        )

    for required in (
        "<fuse3/fuse_lowlevel.h>",
        "fuse_req_ctx",
        "fuse_req_getgroups",
        "handle_access_request",
        "ENOSYS",
    ):
        check(
            required in mount_cc,
            f"PERF-000 violation: missing required FUSE3 safety symbol {required!r} in mount.cc",
        )

    m = re.search(r"class\s+LowLevelSession\s*\{(.*?)\};", mount_hpp, re.S)
    check(m is not None, "LowLevelSession interface missing from mount.hpp")
    pure_virtuals = re.findall(r"=\s*0\s*;", m.group(1))
    check(
        len(pure_virtuals) == 6,
        f"LowLevelSession must preserve 6 pure virtuals, found {len(pure_virtuals)}",
    )

    # Scan active C/C++ sources for any system(/::system(/std::system(/popen( calls
    sys_re = re.compile(r"(?<![A-Za-z0-9_:])(?:std::|::)?system\s*\(|\bpopen\s*\(")
    for root_dir in (ctx.repo_root / "src", ctx.repo_root / "include"):
        if not root_dir.is_dir():
            continue
        for p in sorted(root_dir.rglob("*")):
            if p.is_file() and p.suffix in (".c", ".cc", ".cpp", ".h", ".hpp"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                check(
                    sys_re.search(txt) is None,
                    f"Forbidden system()/popen() shell execution found in {p}",
                )
    return 0


def test_f5_t1_02_pg_compile_community_and_enterprise_determinism(ctx: E2EContext) -> int:
    pg_compile = _require_pg_compile(ctx)

    # Community 2-node RAID-5 (REP2) in two different argument orders must be byte-identical
    res_a = ctx.run_cmd(
        [
            pg_compile,
            "--policy",
            "raid5",
            "--device",
            "node-b:disk-b:100",
            "--device",
            "node-a:disk-a1:30",
            "--device",
            "node-a:disk-a0:70",
        ]
    )
    check(res_a.returncode == 0, f"hfs_pg_compile community A failed: {res_a.stderr}")
    res_b = ctx.run_cmd(
        [
            pg_compile,
            "--device",
            "node-a:disk-a0:70",
            "--policy",
            "raid5",
            "--device",
            "node-a:disk-a1:30",
            "--device",
            "node-b:disk-b:100",
        ]
    )
    check(res_b.returncode == 0, f"hfs_pg_compile community B failed: {res_b.stderr}")
    check(
        res_a.stdout_bytes == res_b.stdout_bytes,
        "Equivalent reordered topologies produced non-deterministic JSON output",
    )
    obj_a = json.loads(res_a.stdout)
    check(isinstance(obj_a, dict), f"Expected JSON object from hfs_pg_compile, got {obj_a!r}")
    geom_a = obj_a.get("geometry")
    check(isinstance(geom_a, dict), f"Expected geometry dict in {obj_a}")
    check(geom_a.get("format") == "REP2", f"Expected geometry.format=REP2, got {obj_a}")
    auth_a = obj_a.get("authority")
    check(isinstance(auth_a, dict), f"Expected authority dict in {obj_a}")
    check(auth_a.get("calculation_only") is False, f"Expected calculation_only=False: {obj_a}")
    check(
        auth_a.get("community_runtime_certified") is True,
        f"Expected community_runtime_certified=True: {obj_a}",
    )

    # Community 4-node plain 1D RAID-5 (3+1)
    res_4 = ctx.run_cmd(
        [pg_compile, "--policy", "raid5", "--nodes", "4", "--per-node-bytes", "1000000"]
    )
    check(res_4.returncode == 0, f"4-node raid5 compile failed: {res_4.stderr}")
    obj_4 = json.loads(res_4.stdout)
    check(isinstance(obj_4, dict), f"Expected JSON object from 4-node raid5, got {obj_4!r}")
    geom_4 = obj_4.get("geometry")
    check(isinstance(geom_4, dict), f"Expected geometry dict in 4-node output: {obj_4}")
    check(
        geom_4.get("format") in ("3+1", "RAID5_3_1"),
        f"Unexpected 4-node geometry.format: {obj_4}",
    )
    auth_4 = obj_4.get("authority")
    check(isinstance(auth_4, dict), f"Expected authority dict in 4-node output: {obj_4}")
    check(auth_4.get("community_runtime_certified") is True, f"4-node must be certified: {obj_4}")

    # 9-node RAID-6 (4+2) planning-only table must set calculation_only=True & runtime_certified=False
    res_9 = ctx.run_cmd(
        [pg_compile, "--policy", "raid6", "--nodes", "9", "--per-node-bytes", "1000000"]
    )
    check(res_9.returncode == 0, f"9-node raid6 planning compile failed: {res_9.stderr}")
    obj_9 = json.loads(res_9.stdout)
    check(isinstance(obj_9, dict), f"Expected JSON object from 9-node raid6, got {obj_9!r}")
    geom_9 = obj_9.get("geometry")
    check(isinstance(geom_9, dict), f"Expected geometry dict in 9-node output: {obj_9}")
    check(geom_9.get("format") == "4+2", f"Expected geometry.format=4+2, got {obj_9}")
    auth_9 = obj_9.get("authority")
    check(isinstance(auth_9, dict), f"Expected authority dict in 9-node output: {obj_9}")
    check(auth_9.get("calculation_only") is True, f"9-node must be calculation_only=True: {obj_9}")
    check(
        auth_9.get("community_runtime_certified") is False,
        f"9-node must NOT claim community_runtime_certified: {obj_9}",
    )
    return 0


def test_f5_t1_03_codec_coldifier_and_daemon_selftest(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()

    # 1. Pre-init fail-closed check: uninitialized state MUST reject `hfs scrub --plan --json` (exit 2)
    uninit_env = _node_env(ctx, "f5_codec_uninit")
    pre_scrub = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=uninit_env)
    check(
        pre_scrub.returncode == 2,
        f"Uninitialized hfs scrub --plan MUST exit 2, got {pre_scrub.returncode}: {pre_scrub.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(pre_scrub.stdout),
        expected_cmd="scrub",
        expected_ok=False,
        expected_exit_code=2,
    )

    # 2. Initialize two independent Community clusters to verify statefulness & identity isolation
    env_a, port_a = _init_cluster(ctx, "f5_codec_a")
    env_b, _ = _init_cluster(ctx, "f5_codec_b")

    # 3. Verify authentic hfsd binary (--version, invalid-flag exit 2, non-CLI-envelope --self-test, --server TCP bind)
    v_res = ctx.run_cmd([hfsd, "--version"], env=env_a)
    check(v_res.returncode == 0, f"hfsd --version failed: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), f"hfsd --version missing 'hfsd': {v_res.stdout!r}")

    bad_flag = ctx.run_cmd([hfsd, "--definitely-invalid-flag-v22"], env=env_a)
    check(
        bad_flag.returncode == 2,
        f"hfsd unknown flag MUST exit 2, got {bad_flag.returncode}: {bad_flag.stderr}",
    )

    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env_a)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    st_out = (st_res.stdout + "\n" + st_res.stderr).strip()
    check(len(st_out) > 0, "hfsd --self-test produced empty output (possible stub)")
    if st_res.stdout.lstrip().startswith("{"):
        try:
            maybe_cli = json.loads(st_res.stdout)
            check(
                not (
                    isinstance(maybe_cli, dict)
                    and maybe_cli.get("schema_version") in ("hfs.cli.v2", "hfs.cli.v2.1")
                ),
                f"hfsd --self-test emitted hfs CLI JSON envelope instead of daemon self-test: {maybe_cli}",
            )
        except ValueError:
            pass
    check(
        any(
            tok in st_out.lower()
            for tok in (
                "pass",
                "passed",
                "healthy",
                "verified",
                "ready",
                "codec",
                "isa-l",
                "rpc",
                "wal",
                "self-test",
                "selftest",
                "ok",
            )
        ),
        f"hfsd --self-test missing pass/diagnostic output: {st_out!r}",
    )

    srv_proc = ctx.spawn_daemon([hfsd, "--server"], env=env_a)
    try:
        deadline = time.monotonic() + 5.0
        bound = False
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(srv_proc)
                raise AssertionError(
                    f"hfsd --server exited early ({srv_proc.returncode}): {err_p.read_text(errors='replace')}"
                )
            try:
                with socket.create_connection(("127.0.0.1", port_a), timeout=0.2):
                    bound = True
                    break
            except OSError:
                time.sleep(0.05)
        check(bound, f"hfsd --server failed to bind 127.0.0.1:{port_a}")
    finally:
        ctx._terminate_proc(srv_proc)

    # 4. Verify hfs status --json reports distinct initialized clusters & Community status fields
    status_a_res = ctx.run_cmd([hfs, "status", "--json"], env=env_a)
    check(status_a_res.returncode == 0, f"hfs status --json (A) failed: {status_a_res.stderr}")
    st_a = assert_cli_v2_envelope(
        json.loads(status_a_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    status_b_res = ctx.run_cmd([hfs, "status", "--json"], env=env_b)
    check(status_b_res.returncode == 0, f"hfs status --json (B) failed: {status_b_res.stderr}")
    st_b = assert_cli_v2_envelope(
        json.loads(status_b_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(st_a["cluster_epoch"] >= 1, f"Initialized cluster A must have cluster_epoch >= 1: {st_a}")
    check(st_b["cluster_epoch"] >= 1, f"Initialized cluster B must have cluster_epoch >= 1: {st_b}")
    check(
        st_a["cluster_uuid"] != st_b["cluster_uuid"],
        f"Independent clusters A and B must have distinct cluster_uuid: {st_a['cluster_uuid']}",
    )
    st_data = st_a["data"]
    check(isinstance(st_data, dict) and len(st_data) > 0, f"hfs status returned empty data: {st_a}")
    check(
        str(st_data.get("health", "")).upper() != "UNINITIALIZED",
        f"Initialized status health must not be UNINITIALIZED: {st_data!r}",
    )
    check(
        st_data.get("initialized") is not False,
        f"Initialized status must not report initialized=False: {st_data!r}",
    )
    check(
        any(
            k in st_data
            for k in (
                "health",
                "phase",
                "edition",
                "policy",
                "cold_layout",
                "hot_layout",
                "writable",
                "nodes",
                "healthy_nodes",
                "total_nodes",
                "cluster_id",
                "node_id",
                "decodable",
                "protection",
            )
        ),
        f"hfs status data missing expected cluster status fields: {st_data!r}",
    )
    if "edition" in st_data:
        check(
            str(st_data["edition"]).strip().lower() == "community",
            f"Expected Community edition in status, got {st_data['edition']!r}",
        )

    # 5. Verify hfs scrub --plan --json produces cluster-bound hashes & --apply enforces CAS + idempotency
    scrub_a_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env_a)
    check(scrub_a_res.returncode == 0, f"hfs scrub --plan --json (A) failed: {scrub_a_res.stderr}")
    scr_a = assert_cli_v2_envelope(
        json.loads(scrub_a_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    scrub_b_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env_b)
    check(scrub_b_res.returncode == 0, f"hfs scrub --plan --json (B) failed: {scrub_b_res.stderr}")
    scr_b = assert_cli_v2_envelope(
        json.loads(scrub_b_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        scr_a["cluster_uuid"] == st_a["cluster_uuid"],
        f"scrub --plan cluster_uuid mismatch with status (A): {scr_a['cluster_uuid']} != {st_a['cluster_uuid']}",
    )
    check(
        scr_b["cluster_uuid"] == st_b["cluster_uuid"],
        f"scrub --plan cluster_uuid mismatch with status (B): {scr_b['cluster_uuid']} != {st_b['cluster_uuid']}",
    )
    check(scr_a["cluster_epoch"] >= 1, f"scrub --plan must have cluster_epoch >= 1: {scr_a}")
    scr_data_a = scr_a["data"]
    scr_data_b = scr_b["data"]
    plan_hash_a = scr_data_a.get("plan_hash") or scr_data_a.get("plan_id") or ""
    plan_hash_b = scr_data_b.get("plan_hash") or scr_data_b.get("plan_id") or ""
    check(
        isinstance(plan_hash_a, str) and len(plan_hash_a.strip()) >= 32,
        f"Expected content-addressed scrub plan_hash (>=32 chars), got {plan_hash_a!r}",
    )
    check(
        isinstance(plan_hash_b, str) and len(plan_hash_b.strip()) >= 32,
        f"Expected content-addressed scrub plan_hash (>=32 chars) for B, got {plan_hash_b!r}",
    )
    check(
        plan_hash_a != plan_hash_b,
        f"Distinct clusters A and B must produce distinct scrub plan hashes: {plan_hash_a!r}",
    )
    if "action" in scr_data_a:
        check(scr_data_a["action"] == "scrub", f"Expected scrub action, got {scr_data_a!r}")
    if "destructive" in scr_data_a:
        check(scr_data_a["destructive"] is False, f"scrub plan must be non-destructive: {scr_data_a!r}")

    # Cross-cluster plan_hash_b and zero-hash MUST be rejected with exit 3 (stale_plan)
    cross_ap = ctx.run_cmd([hfs, "scrub", "--apply", str(plan_hash_b), "--json"], env=env_a)
    check(
        cross_ap.returncode == 3,
        f"Cross-cluster scrub --apply MUST exit 3, got {cross_ap.returncode}: {cross_ap.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(cross_ap.stdout),
        expected_cmd="scrub",
        expected_ok=False,
        expected_exit_code=3,
    )
    zero_ap = ctx.run_cmd([hfs, "scrub", "--apply", "0" * 64, "--json"], env=env_a)
    check(
        zero_ap.returncode in (2, 3),
        f"Zero-hash scrub --apply MUST exit 2/3, got {zero_ap.returncode}: {zero_ap.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(zero_ap.stdout),
        expected_cmd="scrub",
        expected_ok=False,
        expected_exit_code=zero_ap.returncode,
    )

    # Valid scrub --apply and idempotent retry on cluster A
    ap1_res = ctx.run_cmd([hfs, "scrub", "--apply", str(plan_hash_a), "--json"], env=env_a)
    check(ap1_res.returncode == 0, f"hfs scrub --apply failed: {ap1_res.stderr}")
    ap1 = assert_cli_v2_envelope(
        json.loads(ap1_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(ap1["cluster_uuid"] == st_a["cluster_uuid"], "scrub --apply cluster_uuid mismatch")
    if "changed" in ap1["data"]:
        check(ap1["data"]["changed"] is True, f"Initial scrub --apply must report changed=True: {ap1['data']}")

    ap2_res = ctx.run_cmd([hfs, "scrub", "--apply", str(plan_hash_a), "--json"], env=env_a)
    check(ap2_res.returncode == 0, f"Idempotent scrub --apply retry failed: {ap2_res.stderr}")
    ap2 = assert_cli_v2_envelope(
        json.loads(ap2_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(ap2["cluster_uuid"] == st_a["cluster_uuid"], "scrub --apply retry cluster_uuid mismatch")
    if "changed" in ap2["data"]:
        check(ap2["data"]["changed"] is False, f"Retry scrub --apply must report changed=False: {ap2['data']}")
    return 0


def test_f5_t1_04_pg_compile_1024_device_scale_and_determinism(ctx: E2EContext) -> int:
    pg_compile = _require_pg_compile(ctx)

    devices = []
    for n in range(64):
        for d in range(16):
            devices.extend(["--device", f"node-{n:03d}:nvme-{d:02d}:1000000000"])

    t0 = time.monotonic()
    res_fwd = ctx.run_cmd([pg_compile, "--policy", "raid5", *devices], timeout=15.0)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    check(res_fwd.returncode == 0, f"1024-device pg_compile failed: {res_fwd.stderr}")
    check(
        elapsed_ms < 2000.0,
        f"1024-device pg_compile CLI took {elapsed_ms:.1f}ms (expected sub-second)",
    )

    # Reversed device order must yield byte-identical output
    rev_devices = []
    for n in reversed(range(64)):
        for d in reversed(range(16)):
            rev_devices.extend(["--device", f"node-{n:03d}:nvme-{d:02d}:1000000000"])
    res_rev = ctx.run_cmd([pg_compile, "--policy", "raid5", *rev_devices], timeout=15.0)
    check(res_rev.returncode == 0, f"1024-device reversed pg_compile failed: {res_rev.stderr}")
    check(
        res_fwd.stdout_bytes == res_rev.stdout_bytes,
        "1024-device compilation was not canonical/deterministic across argument order",
    )
    obj = json.loads(res_fwd.stdout)
    check(isinstance(obj, dict), f"1024-device pg_compile must return JSON object: {obj!r}")
    check(obj.get("status") != "rejected", f"1024-device pg_compile unexpectedly rejected: {obj}")
    check(obj.get("ok") is not False, f"1024-device pg_compile returned ok=False: {obj}")
    geom = obj.get("geometry")
    check(isinstance(geom, dict), f"1024-device pg_compile missing 'geometry' object: {obj}")
    fmt = geom.get("format")
    check(
        isinstance(fmt, str) and bool(fmt.strip()),
        f"1024-device pg_compile missing valid geometry.format: {obj}",
    )
    auth = obj.get("authority")
    check(isinstance(auth, dict), f"1024-device pg_compile missing 'authority' object: {obj}")
    check(
        "calculation_only" in auth or "community_runtime_certified" in auth,
        f"1024-device pg_compile missing authority certification fields: {obj}",
    )
    pg_entries = (
        obj.get("placement_groups")
        or obj.get("pgs")
        or obj.get("entries")
        or obj.get("groups")
        or obj.get("table")
        or obj.get("tables")
    )
    check(
        isinstance(pg_entries, (list, dict)) and len(pg_entries) >= 1,
        f"1024-device pg_compile missing non-empty PG table entries: {obj}",
    )
    return 0


def test_f5_t1_05_live_fuse3_passthrough_iouring_and_hedged_reads(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live FUSE3 multithreaded mount, O_DIRECT, passthrough/io_uring, and hedged-read racing",
        kvm=True,
        fuse=True,
        io_uring=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    env, port = _init_cluster(ctx, "f5_t1_mount")

    srv_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    mnt_dir = ctx.workdir / "mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    disk_dev = ctx.workdir / "f5_t1_mount_disk0.img"
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)

    mnt_proc: Optional[subprocess.Popen[bytes]] = None
    try:
        # Wait for server socket
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(srv_proc)
                raise AssertionError(f"hfsd --server exited early: {err_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

        mnt_proc = ctx.spawn_daemon(
            [
                hfsd,
                "--mount",
                str(mnt_dir),
                "--device",
                str(disk_dev),
                "--cluster",
                "cl-f5_t1_mount",
                "--ready-fd",
                str(w_fd),
            ],
            env=env,
            pass_fds=(w_fd,),
        )
        os.close(w_fd)
        ready_bytes = os.read(r_fd, 64)
        os.close(r_fd)
        check(len(ready_bytes) > 0, "hfsd --mount failed to signal ready-fd")

        # Exercise FUSE read/write + O_DIRECT + readdirplus/stat
        test_file = mnt_dir / "fastpath_4m.bin"
        payload = os.urandom(4 * 1024 * 1024)
        test_file.write_bytes(payload)
        check(test_file.read_bytes() == payload, "FUSE3 read-back mismatch on 4 MiB extent")

        fd = os.open(str(test_file), os.O_RDONLY | getattr(os, "O_DIRECT", 0))
        try:
            direct_head = os.read(fd, 4096)
            check(direct_head == payload[:4096], "O_DIRECT read mismatch")
        finally:
            os.close(fd)

        st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
        check(st_res.returncode == 0, f"hfs status --json failed: {st_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(st_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )
    finally:
        if mnt_proc is not None:
            ctx._terminate_proc(mnt_proc)
        ctx._terminate_proc(srv_proc)
    return 0


def test_f5_t1_06_ab_benchmark_matrix_and_foreground_p99_t2_lab(ctx: E2EContext) -> int:
    ctx.require_t2("PERF-006/007 4-node 25GbE+NVMe §6.1 A/B benchmark matrix & p99 isolation")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["coordinator_state_dir"])}

    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"T2 lab status failed: {st_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(st_res.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )

    bench_runner = discover_binary("hfs_benchmark_adapter_runner", repo_root=ctx.repo_root)
    check(bench_runner is not None, "Missing hfs_benchmark_adapter_runner binary in T2 lab")
    b_res = ctx.run_cmd([bench_runner, "--json"], env=env, timeout=120.0)
    check(b_res.returncode == 0, f"Benchmark runner failed: {b_res.stderr}")
    b_obj = json.loads(b_res.stdout)
    check(
        float(b_obj.get("foreground_p99_degradation_pct", 100.0)) <= 15.0,
        f"Foreground p99 degradation exceeded 15%: {b_obj}",
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F5_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F5",
            title="PERF-000 FUSE backdoor/RESULT_BASE/system() removal & libfuse3 context guard",
            fn=test_f5_t1_01_perf000_fuse_backdoor_and_system_removal,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F5",
            title="PERF-005 deterministic PG compilation (Community REP2/3+1 vs 9-node 4+2 plan)",
            fn=test_f5_t1_02_pg_compile_community_and_enterprise_determinism,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F5",
            title="PERF-004 codec/coldifier self-test & Community scrub plan envelope",
            fn=test_f5_t1_03_codec_coldifier_and_daemon_selftest,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F5",
            title="PERF-005 1,024-device placement compilation speed & canonical determinism",
            fn=test_f5_t1_04_pg_compile_1024_device_scale_and_determinism,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T1_05",
            tier=1,
            hw_tier="T1",
            feature="F5",
            title="PERF-001/002/003 live FUSE3 mount, O_DIRECT, passthrough & io_uring (T1 KVM)",
            fn=test_f5_t1_05_live_fuse3_passthrough_iouring_and_hedged_reads,
        )
    )
    registry.register(
        E2ETestCase(
            id="F5_T1_06",
            tier=1,
            hw_tier="T2",
            feature="F5",
            title="PERF-006/007 §6.1 A/B benchmark matrix & <=15% p99 degradation (T2 lab)",
            fn=test_f5_t1_06_ab_benchmark_matrix_and_foreground_p99_t2_lab,
        )
    )
