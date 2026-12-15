"""Tier 1 happy-path E2E tests for F8: Monorepo GitLab Forge, Smart HTTP, SSH stdio & Workspaces."""

from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Dict, Optional

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
)
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f8_node") -> Dict[str, str]:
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
    p_obj = assert_cli_v2_envelope(
        json.loads(p_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    plan_hash = p_obj["data"].get("plan_hash") or p_obj["data"].get("plan_id") or ""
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
    assert_cli_v2_envelope(
        json.loads(a_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    return sdir, env, port


def test_f8_t1_01_git_serve_stdio_pktline_exempt_from_json(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_stdio")

    upload_env = dict(env, SSH_ORIGINAL_COMMAND="git-upload-pack '/repo/main'")
    ls_refs_req = b"0014command=ls-refs\n00010000"
    assert_git_pktline_not_json(ls_refs_req)
    up_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=upload_env,
        input_data=ls_refs_req,
    )
    check(up_res.returncode == 0, f"git serve --stdio upload-pack failed: {up_res.stderr}")
    pkts = assert_git_pktline_not_json(up_res.stdout_bytes)
    check(len(pkts) >= 1, "Expected at least one pkt-line frame on stdout")
    return 0


def test_f8_t1_02_workspace_create_and_fork_cli_v21(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_ws")

    c_res = ctx.run_cmd([hfs, "workspace", "create", "ws-alpha", "--json"], env=env)
    check(c_res.returncode == 0, f"workspace create failed: {c_res.stderr}")
    c_obj = assert_cli_v21_envelope(
        json.loads(c_res.stdout),
        expected_cmd="workspace.create",
        expected_ok=True,
        expected_exit_code=0,
        require_path_b64=True,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    check(bool(c_obj["data"]), "workspace create returned empty data")

    f_res = ctx.run_cmd(
        [hfs, "workspace", "fork", "ws-alpha", "ws-beta", "--json"], env=env
    )
    check(f_res.returncode == 0, f"workspace fork failed: {f_res.stderr}")
    f_obj = assert_cli_v21_envelope(
        json.loads(f_res.stdout),
        expected_cmd="workspace.fork",
        expected_ok=True,
        expected_exit_code=0,
        require_path_b64=True,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    check(bool(f_obj["data"]), "workspace fork returned empty data")
    check(
        int(f_obj["raft_index"]) > int(c_obj["raft_index"]),
        f"workspace fork must advance raft_index ({f_obj['raft_index']} <= {c_obj['raft_index']})",
    )
    return 0


def test_f8_t1_03_repo_status_subtree_commit_and_diff(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_repo")

    st_res = ctx.run_cmd([hfs, "repo", "status", "--json"], env=env)
    check(st_res.returncode == 0, f"repo status failed: {st_res.stderr}")
    st_obj = assert_cli_v21_envelope(
        json.loads(st_res.stdout),
        expected_cmd="repo.status",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )

    cm_res = ctx.run_cmd(
        [
            hfs,
            "repo",
            "commit",
            "--scope",
            "services/api",
            "--message",
            "feat(api): subtree commit",
            "--json",
        ],
        env=env,
    )
    check(cm_res.returncode == 0, f"repo commit --scope failed: {cm_res.stderr}")
    cm_obj = assert_cli_v21_envelope(
        json.loads(cm_res.stdout),
        expected_cmd="repo.commit",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    check(
        bool(cm_obj["data"].get("commit_id") or cm_obj["data"].get("tree_id")),
        f"repo commit missing commit_id/tree_id: {cm_obj['data']}",
    )
    check(
        int(cm_obj["raft_index"]) > int(st_obj["raft_index"]),
        f"repo commit must advance raft_index ({cm_obj['raft_index']} <= {st_obj['raft_index']})",
    )

    df_res = ctx.run_cmd([hfs, "repo", "diff", "--json"], env=env)
    check(df_res.returncode == 0, f"repo diff failed: {df_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(df_res.stdout),
        expected_cmd="repo.diff",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    return 0


def test_f8_t1_04_mr_create_review_approve_and_merge_lifecycle(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_mr")

    cr_res = ctx.run_cmd(
        [
            hfs,
            "mr",
            "create",
            "--source",
            "feature/x",
            "--target",
            "main",
            "--title",
            "Add feature X",
            "--json",
        ],
        env=env,
    )
    check(cr_res.returncode == 0, f"mr create failed: {cr_res.stderr}")
    cr_obj = assert_cli_v21_envelope(
        json.loads(cr_res.stdout),
        expected_cmd="mr.create",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    cr_data = cr_obj["data"]
    raw_mr_id = cr_data.get("mr_id")
    check(
        isinstance(raw_mr_id, (str, int))
        and not isinstance(raw_mr_id, bool)
        and bool(str(raw_mr_id).strip()),
        f"mr create must return non-empty mr_id in data: {cr_data}",
    )
    mr_id = str(raw_mr_id).strip()
    if "state" in cr_data:
        check(
            str(cr_data["state"]).lower() in ("open", "opened", "created"),
            f"Unexpected mr create state: {cr_data}",
        )
    cr_idx = int(cr_obj["raft_index"])

    rv_res = ctx.run_cmd(
        [hfs, "mr", "review", mr_id, "--comment", "LGTM on core path", "--json"],
        env=env,
    )
    check(rv_res.returncode == 0, f"mr review failed: {rv_res.stderr}")
    rv_obj = assert_cli_v21_envelope(
        json.loads(rv_res.stdout),
        expected_cmd="mr.review",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    rv_data = rv_obj["data"]
    check(
        any(
            k in rv_data
            for k in (
                "mr_id",
                "event_id",
                "review_id",
                "comment_id",
                "stream_sequence",
                "state",
                "verdict",
                "comment",
                "anchor_path",
            )
        ),
        f"mr review data missing semantic HFEV/review fields: {rv_data}",
    )
    if "mr_id" in rv_data:
        check(str(rv_data["mr_id"]).strip() == mr_id, f"mr review mr_id mismatch: {rv_data}")
    rv_idx = int(rv_obj["raft_index"])
    check(rv_idx > cr_idx, f"mr review must advance raft_index ({rv_idx} <= {cr_idx})")

    ap_res = ctx.run_cmd([hfs, "mr", "approve", mr_id, "--json"], env=env)
    check(ap_res.returncode == 0, f"mr approve failed: {ap_res.stderr}")
    ap_obj = assert_cli_v21_envelope(
        json.loads(ap_res.stdout),
        expected_cmd="mr.approve",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    ap_data = ap_obj["data"]
    check(
        any(
            k in ap_data
            for k in (
                "mr_id",
                "event_id",
                "approval_id",
                "approved",
                "state",
                "target_head_commit",
                "target_tree",
                "codeowners_epoch",
                "stream_sequence",
            )
        ),
        f"mr approve data missing semantic HFEV/approval fields: {ap_data}",
    )
    if "mr_id" in ap_data:
        check(str(ap_data["mr_id"]).strip() == mr_id, f"mr approve mr_id mismatch: {ap_data}")
    if "approved" in ap_data:
        check(ap_data["approved"] is True, f"mr approve returned approved!=True: {ap_data}")
    ap_idx = int(ap_obj["raft_index"])
    check(ap_idx > rv_idx, f"mr approve must advance raft_index ({ap_idx} <= {rv_idx})")

    mg_res = ctx.run_cmd([hfs, "mr", "merge", mr_id, "--json"], env=env)
    check(mg_res.returncode == 0, f"mr merge failed: {mg_res.stderr}")
    mg_obj = assert_cli_v21_envelope(
        json.loads(mg_res.stdout),
        expected_cmd="mr.merge",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    mg_data = mg_obj["data"]
    check(
        any(
            k in mg_data
            for k in (
                "merged",
                "merge_commit",
                "commit_id",
                "tree_id",
                "event_id",
                "train_id",
                "train_gen",
                "mr_id",
                "state",
            )
        ),
        f"mr merge data missing semantic merge/train/commit fields: {mg_data}",
    )
    if "mr_id" in mg_data:
        check(str(mg_data["mr_id"]).strip() == mr_id, f"mr merge mr_id mismatch: {mg_data}")
    if "merged" in mg_data:
        check(mg_data["merged"] is True, f"mr merge returned merged!=True: {mg_data}")
    if "state" in mg_data:
        check(
            str(mg_data["state"]).lower() in ("merged", "completed", "done", "closed"),
            f"Unexpected mr merge state: {mg_data}",
        )
    mg_idx = int(mg_obj["raft_index"])
    check(mg_idx > ap_idx, f"mr merge must advance raft_index ({mg_idx} <= {ap_idx})")
    return 0


def _validate_status_envelope(raw: str) -> Dict[str, object]:
    obj = json.loads(raw)
    if obj.get("schema_version") == "hfs.cli.v2.1":
        return assert_cli_v21_envelope(
            obj, expected_cmd="status", expected_ok=True, expected_exit_code=0
        )
    return assert_cli_v2_envelope(
        obj, expected_cmd="status", expected_ok=True, expected_exit_code=0
    )


def _discover_gateway_url(
    ctx: E2EContext, hfs: pathlib.Path, env: Dict[str, str], proc
) -> Optional[str]:
    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    if st_res.returncode == 0 and st_res.stdout.strip():
        st_obj = _validate_status_envelope(st_res.stdout)
        data = st_obj.get("data", {})
        if isinstance(data, dict):
            for key in ("git_gateway_url", "gateway_url"):
                val = data.get(key)
                if isinstance(val, str) and val.startswith("http"):
                    return val.rstrip("/")
            gw_port = data.get("git_gateway_port")
            if isinstance(gw_port, int) and not isinstance(gw_port, bool) and gw_port > 0:
                return f"http://127.0.0.1:{gw_port}"
            gw_sub = data.get("git_gateway")
            if isinstance(gw_sub, dict):
                if isinstance(gw_sub.get("url"), str) and gw_sub["url"].startswith("http"):
                    return gw_sub["url"].rstrip("/")
                if isinstance(gw_sub.get("port"), int) and gw_sub["port"] > 0:
                    return f"http://127.0.0.1:{gw_sub['port']}"
    out_p, err_p = ctx.daemon_logs(proc)
    logs = out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")
    m = re.search(r"(https?://127\.0\.0\.1:\d+)", logs)
    if m:
        return m.group(1).rstrip("/")
    m2 = re.search(r"git[-_ ]gateway[^\n]*127\.0\.0\.1:(\d+)", logs, re.IGNORECASE)
    if m2:
        return f"http://127.0.0.1:{m2.group(1)}"
    return None


def _gateway_ssl_context(gw_url: str, env: Dict[str, str]) -> Optional[ssl.SSLContext]:
    if not gw_url.startswith("https://"):
        return None
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    for pat in ("*gateway*ca*.pem", "*gateway*ca*.crt", "*http*ca*.pem"):
        for cand in sorted(sdir.rglob(pat)):
            if cand.is_file():
                try:
                    ctx_ssl = ssl.create_default_context(cafile=str(cand))
                    ctx_ssl.check_hostname = False
                    return ctx_ssl
                except ssl.SSLError:
                    continue
    ctx_ssl = ssl.create_default_context()
    ctx_ssl.check_hostname = False
    ctx_ssl.verify_mode = ssl.CERT_NONE
    return ctx_ssl


def test_f8_t1_05_hfsd_git_gateway_opt_in_smart_http(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "f8_gw")

    # 1. Default hfsd --server (without --git-gateway) must report gateway disabled / expose no HTTP gateway
    srv_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(srv_proc)
                raise AssertionError(f"hfsd --server died: {err_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

        st_default = ctx.run_cmd([hfs, "status", "--json"], env=env)
        check(st_default.returncode == 0, f"hfs status --json failed: {st_default.stderr}")
        st_obj = _validate_status_envelope(st_default.stdout)
        check(
            st_obj["data"].get("git_gateway_enabled") is not True,
            f"Git gateway must be disabled by default: {st_obj['data']}",
        )
        check(
            _discover_gateway_url(ctx, hfs, env, srv_proc) is None,
            "Git gateway listener must NOT open without --git-gateway",
        )
    finally:
        ctx._terminate_proc(srv_proc)

    # 2. Opt-in hfsd --server --git-gateway binds Smart HTTP endpoint discovered via status/logs
    gw_proc = ctx.spawn_daemon([hfsd, "--server", "--git-gateway"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        gw_url: Optional[str] = None
        while time.monotonic() < deadline:
            if gw_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(gw_proc)
                raise AssertionError(f"hfsd --git-gateway died: {err_p.read_text(errors='replace')}")
            gw_url = _discover_gateway_url(ctx, hfs, env, gw_proc)
            if gw_url is not None:
                break
            time.sleep(0.05)
        check(gw_url is not None, "hfsd --server --git-gateway did not expose gateway URL in status/logs")

        req = urllib.request.Request(
            f"{gw_url}/repo/main.git/info/refs?service=git-upload-pack"
        )
        ssl_ctx = _gateway_ssl_context(gw_url, env)
        try:
            with urllib.request.urlopen(req, timeout=5.0, context=ssl_ctx) as resp:
                body = resp.read()
                assert_git_pktline_not_json(body)
        except urllib.error.HTTPError as exc:
            # Auth-required 401/403 is valid if gateway enforces auth by default
            check(exc.code in (401, 403), f"Unexpected Smart HTTP error {exc.code}")
    finally:
        ctx._terminate_proc(gw_proc)
    return 0


def test_f8_t1_06_git015_live_4node_10m_workspace_and_stock_git_t2(
    ctx: E2EContext,
) -> int:
    ctx.require_t2("GIT-015 live 4-node 10M-file/1000-overlay Forge & stock git clone/fsck")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["coordinator_state_dir"])}

    t0 = time.monotonic()
    ws_res = ctx.run_cmd([hfs, "workspace", "create", "git015-ws", "--json"], env=env)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    check(ws_res.returncode == 0, f"GIT-015 workspace create failed: {ws_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(ws_res.stdout),
        expected_cmd="workspace.create",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(elapsed_ms <= 200.0, f"Workspace create CLI took too long in T2 lab: {elapsed_ms:.1f}ms")

    git_url = lab_cfg.get("git_gateway_url")
    if git_url:
        clone_dir = ctx.workdir / "clone_partial"
        cl = ctx.run_cmd(["git", "clone", "--filter=blob:none", git_url, str(clone_dir)], timeout=60.0)
        check(cl.returncode == 0, f"Stock git partial clone failed: {cl.stderr}")
        fsck = ctx.run_cmd(["git", "-C", str(clone_dir), "fsck", "--full"], timeout=60.0)
        check(fsck.returncode == 0, f"git fsck --full failed: {fsck.stderr}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F8_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F8",
            title="hfs git serve --stdio emits raw Git pkt-line bytes (exempt from JSON envelope)",
            fn=test_f8_t1_01_git_serve_stdio_pktline_exempt_from_json,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F8",
            title="hfs workspace create & fork emit hfs.cli.v2.1 with path_b64 & decimal u64s",
            fn=test_f8_t1_02_workspace_create_and_fork_cli_v21,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F8",
            title="hfs repo status, subtree commit (--scope) & diff hfs.cli.v2.1 lifecycle",
            fn=test_f8_t1_03_repo_status_subtree_commit_and_diff,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F8",
            title="hfs mr create, review, approve & merge signed HFEV lifecycle",
            fn=test_f8_t1_04_mr_create_review_approve_and_merge_lifecycle,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F8",
            title="hfsd --git-gateway Smart HTTP opt-in (disabled by default; pkt-line when enabled)",
            fn=test_f8_t1_05_hfsd_git_gateway_opt_in_smart_http,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T1_06",
            tier=1,
            hw_tier="T2",
            feature="F8",
            title="GIT-015 live 4-node 10M-file workspace & stock git partial clone/fsck (T2 lab)",
            fn=test_f8_t1_06_git015_live_4node_10m_workspace_and_stock_git_t2,
        )
    )
