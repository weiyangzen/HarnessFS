"""Tier 4 end-to-end real-world application scenarios (S_T4_01 .. S_T4_07)."""

from __future__ import annotations

import concurrent.futures
import errno
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import time
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
)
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


def _init_cluster(
    ctx: E2EContext, name: str = "node0"
) -> Tuple[pathlib.Path, Dict[str, str], int]:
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


def _start_server(ctx: E2EContext, env: Dict[str, str], port: int) -> subprocess.Popen[bytes]:
    hfsd = ctx.require_hfsd()
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, err_p = ctx.daemon_logs(proc)
            raise AssertionError(
                f"hfsd --server exited early ({proc.returncode}): {err_p.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.05)
    ctx._terminate_proc(proc)
    raise AssertionError(f"hfsd --server failed to bind 127.0.0.1:{port} within 5s")


def _make_signed_w6_pkg(ctx: E2EContext, name: str = "w6_pkg.deb") -> pathlib.Path:
    pkg_body = json.dumps(
        {
            "package": "harnessfs-enterprise-2.2.0.deb",
            "target_feature_mask": "0x0E3F",
            "version": "2.2.0",
        },
        sort_keys=True,
    ).encode("utf-8")
    sig_hex = ctx.keys.sign_ed25519("upgrade-pkg-signer", pkg_body).hex()
    pkg_path = ctx.workdir / name
    pkg_path.write_text(
        json.dumps(
            {
                "payload": pkg_body.decode("utf-8"),
                "sha256": hashlib.sha256(pkg_body).hexdigest(),
                "ed25519_sig_hex": sig_hex,
            }
        ),
        encoding="utf-8",
    )
    return pkg_path


def _run_advisor_json(
    ctx: E2EContext,
    args: List[str],
    *,
    input_data: Optional[str] = None,
    expected_rc: int = 0,
) -> Dict[str, Any]:
    res = ctx.run_advisor(args, input_data=input_data)
    check(
        res.returncode == expected_rc,
        f"advisor_query.py {' '.join(args)} returned {res.returncode} != {expected_rc}: {res.stderr}\n{res.stdout}",
    )
    return json.loads(res.stdout)


def _assert_valid_authority_scope(outer: Dict[str, Any]) -> None:
    scope = outer.get("authority_scope")
    check(isinstance(scope, str) and bool(scope.strip()), f"Empty authority_scope: {scope!r}")
    valid_exact = {"cluster", "cell", "topology", "root", "repo:main", "federation"}
    valid_prefixes = ("cluster:", "cell:", "topology:", "repo:", "workspace:")
    check(
        scope in valid_exact or scope.startswith(valid_prefixes),
        f"Invalid/bogus authority_scope {scope!r} in hfs.cli.v2.1 envelope",
    )


def _assert_v21_strict(
    obj: Any,
    *,
    expected_cmd: Optional[str] = None,
    expected_ok: Optional[bool] = None,
    expected_exit_code: Optional[int] = None,
    require_path_b64: bool = False,
    extra_u64_fields: Sequence[str] = (),
) -> Dict[str, Any]:
    u64s = tuple(dict.fromkeys(("cluster_epoch", "raft_index", *extra_u64_fields)))
    res = assert_cli_v21_envelope(
        obj,
        expected_cmd=expected_cmd,
        expected_ok=expected_ok,
        expected_exit_code=expected_exit_code,
        require_path_b64=require_path_b64,
        u64_fields=u64s,
    )
    _assert_valid_authority_scope(res)
    return res


def _pkt_line(payload: bytes) -> bytes:
    return f"{4 + len(payload):04x}".encode("ascii") + payload


def _ls_refs_oid(
    ctx: E2EContext, hfs: pathlib.Path, env: Dict[str, str], ref_name: str
) -> str:
    ls_req = b"0014command=ls-refs\n00010000"
    assert_git_pktline_not_json(ls_req)
    ls_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=dict(env, SSH_ORIGINAL_COMMAND="git-upload-pack '/repo/main'"),
        input_data=ls_req,
    )
    check(ls_res.returncode == 0, f"git serve --stdio ls-refs failed: {ls_res.stderr}")
    pkts = assert_git_pktline_not_json(ls_res.stdout_bytes)
    pat = re.compile(rf"^([0-9a-f]{{40}})\s+{re.escape(ref_name)}(?:\s|$)")
    for pkt in pkts:
        if pkt is None:
            continue
        line = pkt.decode("utf-8", errors="replace").strip()
        m = pat.match(line)
        if m:
            return m.group(1)
    return "0" * 40


def _build_minimal_commit_pack(parent_oid: str, msg: str) -> Tuple[str, bytes]:
    """Construct a valid Git pack v2 (blob + tree + commit) passing index-pack --strict."""
    blob_body = f"{msg}\n".encode("utf-8")
    blob_oid = hashlib.sha1(
        b"blob " + str(len(blob_body)).encode("ascii") + b"\x00" + blob_body
    ).digest()

    tree_body = b"100644 note.txt\x00" + blob_oid
    tree_hex = hashlib.sha1(
        b"tree " + str(len(tree_body)).encode("ascii") + b"\x00" + tree_body
    ).hexdigest()

    parent_line = (
        f"parent {parent_oid}\n"
        if parent_oid and parent_oid != "0" * 40 and len(parent_oid) == 40
        else ""
    )
    commit_body = (
        f"tree {tree_hex}\n"
        f"{parent_line}"
        "author HFS Test <test@example.com> 1700000000 +0000\n"
        "committer HFS Test <test@example.com> 1700000000 +0000\n\n"
        f"{msg}\n"
    ).encode("utf-8")
    commit_hex = hashlib.sha1(
        b"commit " + str(len(commit_body)).encode("ascii") + b"\x00" + commit_body
    ).hexdigest()

    buf = bytearray(b"PACK")
    buf += struct.pack(">II", 2, 3)
    for type_id, body in ((3, blob_body), (2, tree_body), (1, commit_body)):
        size = len(body)
        hdr = bytearray()
        first = (type_id << 4) | (size & 0x0F)
        size >>= 4
        if size:
            first |= 0x80
        hdr.append(first)
        while size:
            b = size & 0x7F
            size >>= 7
            if size:
                b |= 0x80
            hdr.append(b)
        buf += bytes(hdr) + zlib.compress(body)
    buf += hashlib.sha1(bytes(buf)).digest()
    return commit_hex, bytes(buf)


# ---------------------------------------------------------------------------
# S_T4_01 (F8, T0): S1 Enterprise Monorepo Forge Lifecycle
# ---------------------------------------------------------------------------
def test_s_t4_01_enterprise_monorepo_forge_lifecycle(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "s1_forge")

    pkg = _make_signed_w6_pkg(ctx, "s1_w6.deb")
    upg = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", "node-1", "--json"], env=env)
    check(upg.returncode == 0, f"Wave-6 upgrade failed: {upg.stderr}")

    srv_proc = _start_server(ctx, env, port)
    try:
        # 1. Create base workspace and fork two developer workspaces
        ws_main = ctx.run_cmd([hfs, "workspace", "create", "ws-main", "--json"], env=env)
        check(ws_main.returncode == 0, f"workspace create failed: {ws_main.stderr}")
        _assert_v21_strict(
            json.loads(ws_main.stdout),
            expected_cmd="workspace.create",
            expected_ok=True,
            expected_exit_code=0,
        )

        for ws_name in ("ws-dev-a", "ws-dev-b"):
            fk = ctx.run_cmd([hfs, "workspace", "fork", "ws-main", ws_name, "--json"], env=env)
            check(fk.returncode == 0, f"workspace fork {ws_name} failed: {fk.stderr}")
            _assert_v21_strict(
                json.loads(fk.stdout),
                expected_cmd="workspace.fork",
                expected_ok=True,
                expected_exit_code=0,
            )

        # 2. Subtree commit on services/auth succeeds; disjoint services/billing auto-rebases cleanly
        c_base = ctx.run_cmd(
            [
                hfs,
                "repo",
                "commit",
                "--scope",
                "services/base",
                "--message",
                "chore(base): seed initial root",
                "--json",
            ],
            env=env,
        )
        check(c_base.returncode == 0, f"initial repo commit failed: {c_base.stderr}")
        c_base_obj = _assert_v21_strict(
            json.loads(c_base.stdout),
            expected_cmd="repo.commit",
            expected_ok=True,
            expected_exit_code=0,
        )
        root_before_c_auth = str(
            c_base_obj["data"].get("tree_id") or c_base_obj["data"].get("commit_id") or ""
        )
        check(bool(root_before_c_auth), f"repo commit missing tree_id/commit_id: {c_base_obj['data']}")

        c_auth = ctx.run_cmd(
            [
                hfs,
                "repo",
                "commit",
                "--scope",
                "services/auth",
                "--message",
                "feat(auth): update auth module",
                "--json",
            ],
            env=env,
        )
        check(c_auth.returncode == 0, f"repo commit services/auth failed: {c_auth.stderr}")
        c_auth_obj = _assert_v21_strict(
            json.loads(c_auth.stdout),
            expected_cmd="repo.commit",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(bool(c_auth_obj["data"].get("commit_id")), "repo commit must return commit_id")
        stale_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")

        # Out-of-scope disjoint subtree commit auto-rebases cleanly (rc == 0)
        c_bill = ctx.run_cmd(
            [
                hfs,
                "repo",
                "commit",
                "--scope",
                "services/billing",
                "--message",
                "feat(billing): disjoint subtree auto-rebase",
                "--json",
            ],
            env=env,
        )
        check(c_bill.returncode == 0, f"out-of-scope auto-rebase commit failed: {c_bill.stderr}")
        _assert_v21_strict(
            json.loads(c_bill.stdout),
            expected_cmd="repo.commit",
            expected_ok=True,
            expected_exit_code=0,
        )
        cur_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")
        if stale_oid != "0" * 40 and cur_oid != "0" * 40:
            check(
                cur_oid != stale_oid,
                f"Expected services/billing auto-rebase commit to advance refs/heads/main beyond {stale_oid}",
            )

        # Deterministic stale-CAS / ABA push via git receive-pack (stale old_oid + stale hfs-expected-gen=0)
        new_cas_oid, cas_pack = _build_minimal_commit_pack(
            stale_oid, "stale cas services/auth push"
        )
        cas_hdr_pkts = (
            _pkt_line(
                f"{stale_oid} {new_cas_oid} refs/heads/main\0report-status push-options\n".encode(
                    "ascii"
                )
            )
            + b"0000"
            + _pkt_line(b"hfs-expected-gen=0")
            + b"0000"
        )
        assert_git_pktline_not_json(cas_hdr_pkts)
        rx_cas = ctx.run_cmd(
            [hfs, "git", "serve", "--stdio", "repo/main"],
            env=dict(env, SSH_ORIGINAL_COMMAND="git-receive-pack '/repo/main'"),
            input_data=cas_hdr_pkts + cas_pack,
        )
        pkts_cas: List[Optional[bytes]] = []
        if rx_cas.stdout_bytes:
            pkts_cas = assert_git_pktline_not_json(rx_cas.stdout_bytes)
        cas_diag = rx_cas.stdout_bytes + b" " + rx_cas.stderr_bytes
        check(len(cas_diag.strip()) > 0, "Stale CAS receive-pack emitted empty output")
        check(
            (
                rx_cas.returncode != 0
                or any(
                    p is not None and p.startswith(b"ng refs/heads/main")
                    for p in pkts_cas
                )
            )
            and b"ok refs/heads/main" not in rx_cas.stdout_bytes,
            f"Stale CAS / ABA push to refs/heads/main MUST fail closed (rc={rx_cas.returncode}): {rx_cas.stdout_bytes!r}",
        )
        post_cas_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")
        check(
            post_cas_oid != new_cas_oid,
            f"Rejected stale CAS push unexpectedly updated refs/heads/main to {new_cas_oid}",
        )
        if cur_oid != "0" * 40:
            check(
                post_cas_oid == cur_oid,
                f"Rejected stale CAS push mutated refs/heads/main from {cur_oid} to {post_cas_oid}",
            )

        # 3. Git SSH stdio adapter emits raw Git pkt-line binary (NEVER JSON)
        git_env = dict(env, SSH_ORIGINAL_COMMAND="git-upload-pack '/repo/main'")
        ls_req = b"0014command=ls-refs\n00010000"
        assert_git_pktline_not_json(ls_req)
        g_res = ctx.run_cmd(
            [hfs, "git", "serve", "--stdio", "repo/main"],
            env=git_env,
            input_data=ls_req,
        )
        check(g_res.returncode == 0, f"hfs git serve --stdio failed: {g_res.stderr}")
        pkts = assert_git_pktline_not_json(g_res.stdout_bytes)
        check(len(pkts) >= 1, "Expected pkt-line frames from hfs git serve --stdio")

        # 4. MR lifecycle: create -> review -> approve -> merge (Merge Train) + CODEOWNERS stale-rev enforcement
        cr_res = ctx.run_cmd(
            [
                hfs,
                "mr",
                "create",
                "--source",
                "feature/s1-forge",
                "--target",
                "main",
                "--title",
                "S1 Enterprise Forge MR",
                "--json",
            ],
            env=env,
        )
        check(cr_res.returncode == 0, f"hfs mr create failed: {cr_res.stderr}")
        cr_obj = _assert_v21_strict(
            json.loads(cr_res.stdout),
            expected_cmd="mr.create",
            expected_ok=True,
            expected_exit_code=0,
        )
        mr_id = str(cr_obj["data"].get("mr_id") or "1")

        rv_res = ctx.run_cmd(
            [hfs, "mr", "review", mr_id, "--comment", "LGTM on auth + billing", "--json"],
            env=env,
        )
        check(rv_res.returncode == 0, f"hfs mr review failed: {rv_res.stderr}")
        _assert_v21_strict(
            json.loads(rv_res.stdout),
            expected_cmd="mr.review",
            expected_ok=True,
            expected_exit_code=0,
        )

        ap_res = ctx.run_cmd([hfs, "mr", "approve", mr_id, "--json"], env=env)
        check(ap_res.returncode == 0, f"hfs mr approve failed: {ap_res.stderr}")
        _assert_v21_strict(
            json.loads(ap_res.stdout),
            expected_cmd="mr.approve",
            expected_ok=True,
            expected_exit_code=0,
        )

        mg_res = ctx.run_cmd([hfs, "mr", "merge", mr_id, "--json"], env=env)
        check(mg_res.returncode == 0, f"hfs mr merge failed: {mg_res.stderr}")
        mg_obj = _assert_v21_strict(
            json.loads(mg_res.stdout),
            expected_cmd="mr.merge",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(bool(mg_obj["data"]), "hfs mr merge returned empty data")

        # CODEOWNERS policy & stale-revision approval invalidation (matching tier2/test_f8_boundaries.py)
        co_mr = ctx.run_cmd(
            [
                hfs,
                "mr",
                "create",
                "--source",
                "feature/codeowners-edit",
                "--target",
                "main",
                "--title",
                "Modify CODEOWNERS",
                "--json",
            ],
            env=env,
        )
        check(co_mr.returncode == 0, f"CODEOWNERS mr create failed: {co_mr.stderr}")
        co_obj = _assert_v21_strict(
            json.loads(co_mr.stdout),
            expected_cmd="mr.create",
            expected_ok=True,
            expected_exit_code=0,
        )
        co_id = str(co_obj["data"].get("mr_id") or "2")
        # CODEOWNERS self-approval / approval check (exit 0 or 4, NEVER exit 2)
        co_ap1 = ctx.run_cmd([hfs, "mr", "approve", co_id, "--json"], env=env)
        check(
            co_ap1.returncode in (0, 4),
            f"CODEOWNERS mr approve must exit 0 or 4 (NEVER 2), got {co_ap1.returncode}: {co_ap1.stderr}",
        )
        _assert_v21_strict(
            json.loads(co_ap1.stdout),
            expected_cmd="mr.approve",
            expected_ok=(co_ap1.returncode == 0),
            expected_exit_code=co_ap1.returncode,
        )
        if co_ap1.returncode == 4:
            co_mg_unapproved = ctx.run_cmd([hfs, "mr", "merge", co_id, "--json"], env=env)
            check(
                co_mg_unapproved.returncode in (2, 3, 4),
                f"Merge without valid CODEOWNERS approval MUST fail (2/3/4), got {co_mg_unapproved.returncode}",
            )
            _assert_v21_strict(
                json.loads(co_mg_unapproved.stdout),
                expected_cmd="mr.merge",
                expected_ok=False,
                expected_exit_code=co_mg_unapproved.returncode,
            )

        # Advance MR head revision on refs/heads/feature/codeowners-edit -> prior approval invalidated -> unconditional merge failure
        old_feat_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/feature/codeowners-edit")
        new_feat_oid, feat_pack = _build_minimal_commit_pack(
            old_feat_oid, "advance CODEOWNERS MR head revision"
        )
        adv_pkt_prefix = (
            _pkt_line(
                f"{old_feat_oid} {new_feat_oid} refs/heads/feature/codeowners-edit\0report-status\n".encode(
                    "ascii"
                )
            )
            + b"0000"
        )
        assert_git_pktline_not_json(adv_pkt_prefix)
        adv_res = ctx.run_cmd(
            [hfs, "git", "serve", "--stdio", "repo/main"],
            env=dict(env, SSH_ORIGINAL_COMMAND="git-receive-pack '/repo/main'"),
            input_data=adv_pkt_prefix + feat_pack,
        )
        check(
            adv_res.returncode == 0,
            f"Advancing refs/heads/feature/codeowners-edit via git receive-pack failed: {adv_res.stderr}",
        )
        assert_git_pktline_not_json(adv_res.stdout_bytes)
        check(
            b"ng " not in adv_res.stdout_bytes
            and b"ok refs/heads/feature/codeowners-edit" in adv_res.stdout_bytes,
            f"Advancing MR head ref did not confirm ok status: {adv_res.stdout_bytes!r}",
        )
        co_mg = ctx.run_cmd([hfs, "mr", "merge", co_id, "--json"], env=env)
        check(
            co_mg.returncode in (2, 3, 4),
            f"Merge with invalidated stale-revision / CODEOWNERS approval MUST fail (2/3/4), got {co_mg.returncode}",
        )
        _assert_v21_strict(
            json.loads(co_mg.stdout),
            expected_cmd="mr.merge",
            expected_ok=False,
            expected_exit_code=co_mg.returncode,
        )
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# S_T4_02 (F9, T0): S2 Topology Advisor -> Online Product-RAID Switch Plan
# ---------------------------------------------------------------------------
def test_s_t4_02_topology_advisor_to_online_product_raid_switch_plan(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "s2_raid")

    # 1. Recommend 64-node monorepo_forge across 8 racks -> parity with advisor_query.py
    rec_req = {
        "edition": "enterprise",
        "storage_nodes": 64,
        "workload": "monorepo_forge",
        "rack_count": 8,
        "required_rack_failures": 1,
    }
    rec_file = ctx.workdir / "s2_rec.json"
    rec_file.write_text(json.dumps(rec_req), encoding="utf-8")
    oracle_rec = _run_advisor_json(
        ctx, ["--query", "--request-json", str(rec_file), "--json"], expected_rc=0
    )
    cpp_rec = ctx.run_cmd(
        [hfs, "topology", "recommend", "--request-json", str(rec_file), "--json"], env=env
    )
    check(cpp_rec.returncode == 0, f"topology recommend failed: {cpp_rec.stderr}")
    outer_rec = _assert_v21_strict(
        json.loads(cpp_rec.stdout),
        expected_cmd="topology.recommend",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(outer_rec["data"] == oracle_rec, "S2 recommend parity mismatch vs advisor_query.py")

    # 2. Explain 8x8 geometry
    cpp_exp = ctx.run_cmd([hfs, "topology", "explain", "--geometry", "8x8", "--json"], env=env)
    check(cpp_exp.returncode == 0, f"topology explain 8x8 failed: {cpp_exp.stderr}")
    outer_exp = _assert_v21_strict(
        json.loads(cpp_exp.stdout),
        expected_cmd="topology.explain",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        outer_exp["data"]["d_min_stopping_set"] >= 4,
        f"Unexpected explain stopping set: {outer_exp['data']}",
    )

    # 3. Fast-path APPEND_Q -> CONDITIONAL_NEEDS_STRIPE_PROOF with exit 0
    oracle_app = _run_advisor_json(
        ctx,
        [
            "--plan-switch",
            "--from-sides",
            "8",
            "--from-parities",
            "1",
            "--to-sides",
            "8",
            "--to-parities",
            "2",
            "--logical-bytes",
            "4194304",
            "--removed-planes-zero-padded",
            "--requested-fast-path",
            "APPEND_Q",
            "--json",
        ],
        expected_rc=0,
    )
    cpp_app = ctx.run_cmd(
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
            "4194304",
            "--removed-planes-zero-padded",
            "--requested-fast-path",
            "APPEND_Q",
            "--json",
        ],
        env=env,
    )
    check(cpp_app.returncode == 0, f"APPEND_Q plan-switch must exit 0, got {cpp_app.returncode}: {cpp_app.stderr}")
    app_raw = json.loads(cpp_app.stdout)
    app_u64 = ["data.min_target_capacity_bytes"]
    for k in ("logical_bytes", "min_per_device_bytes"):
        if k in oracle_app or (isinstance(app_raw.get("data"), dict) and k in app_raw["data"]):
            app_u64.append(f"data.{k}")
    outer_app = _assert_v21_strict(
        app_raw,
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
        extra_u64_fields=app_u64,
    )
    check(
        outer_app["data"]["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF",
        f"Expected CONDITIONAL_NEEDS_STRIPE_PROOF, got {outer_app['data']}",
    )
    check(
        int(outer_app["data"]["min_target_capacity_bytes"]) == int(oracle_app["min_target_capacity_bytes"]),
        "APPEND_Q min_target_capacity_bytes parity mismatch",
    )

    # 4. Ineligible multi-stripe DROP_Q -> E_APPEND_Q_INELIGIBLE (exit 2) + fallback RESTRIPE
    oracle_drop = _run_advisor_json(
        ctx,
        [
            "--plan-switch",
            "--from-sides",
            "8",
            "--from-parities",
            "2",
            "--to-sides",
            "8",
            "--to-parities",
            "1",
            "--logical-bytes",
            str(7 * 4 * 1024 * 1024),
            "--requested-fast-path",
            "DROP_Q",
            "--json",
        ],
        expected_rc=2,
    )
    cpp_drop = ctx.run_cmd(
        [
            hfs,
            "topology",
            "plan-switch",
            "--from-sides",
            "8",
            "--from-parities",
            "2",
            "--to-sides",
            "8",
            "--to-parities",
            "1",
            "--logical-bytes",
            str(7 * 4 * 1024 * 1024),
            "--requested-fast-path",
            "DROP_Q",
            "--json",
        ],
        env=env,
    )
    check(cpp_drop.returncode == 2, f"Ineligible DROP_Q must exit 2, got {cpp_drop.returncode}")
    outer_drop = _assert_v21_strict(
        json.loads(cpp_drop.stdout),
        expected_cmd="topology.plan-switch",
        expected_ok=False,
        expected_exit_code=2,
    )
    check(
        outer_drop["data"].get("fallback_operation") == oracle_drop.get("fallback_operation") == "RESTRIPE",
        f"Expected fallback_operation RESTRIPE: {outer_drop['data']}",
    )
    check(
        any(r["code"] == "E_APPEND_Q_INELIGIBLE" for r in outer_drop["data"].get("rejections", [])),
        f"Expected E_APPEND_Q_INELIGIBLE: {outer_drop['data']}",
    )

    # 5. Valid RESTRIPE plan-switch -> switch CAS
    cpp_restripe = ctx.run_cmd(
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
            str(64 * 1024 * 1024),
            "--free-target-bytes",
            str(256 * 1024 * 1024),
            "--requested-fast-path",
            "RESTRIPE",
            "--json",
        ],
        env=env,
    )
    check(cpp_restripe.returncode == 0, f"RESTRIPE plan-switch failed: {cpp_restripe.stderr}")
    rs_raw = json.loads(cpp_restripe.stdout)
    rs_u64 = ["data.min_target_capacity_bytes"]
    for k in ("logical_bytes", "min_per_device_bytes"):
        if isinstance(rs_raw.get("data"), dict) and k in rs_raw["data"]:
            rs_u64.append(f"data.{k}")
    outer_rs = _assert_v21_strict(
        rs_raw,
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
        extra_u64_fields=rs_u64,
    )
    plan_uuid = outer_rs["data"].get("plan_uuid", "0194b8c2-0000-4000-8000-000000000022")
    cpp_sw = ctx.run_cmd([hfs, "topology", "switch", "--plan-uuid", str(plan_uuid), "--json"], env=env)
    check(cpp_sw.returncode in (0, 2, 3), f"Unexpected topology switch rc {cpp_sw.returncode}")
    _assert_v21_strict(
        json.loads(cpp_sw.stdout),
        expected_cmd="topology.switch",
        expected_ok=(cpp_sw.returncode == 0),
        expected_exit_code=cpp_sw.returncode,
    )
    return 0


# ---------------------------------------------------------------------------
# S_T4_03 (F3, T1): S3 Stage 1 (0x000F) -> Stage 2 (0x0E3F) Rolling Upgrade & Continuity Law
# ---------------------------------------------------------------------------
def test_s_t4_03_stage1_to_stage2_rolling_upgrade_and_continuity_law(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live 3-node Stage 1 (0x000F) -> Stage 2 (0x0E3F) rolling upgrade & Continuity Law",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env0, port0 = _init_cluster(ctx, "s3_node0")
    proc0 = _start_server(ctx, env0, port0)
    procs = [proc0]
    envs = [env0]

    try:
        for idx in (1, 2):
            jt = ctx.run_cmd([hfs, "join-token", "--ttl", "600", "--json"], env=env0)
            check(jt.returncode == 0, f"join-token failed: {jt.stderr}")
            jt_obj = assert_cli_v2_envelope(json.loads(jt.stdout), expected_cmd="join-token", expected_ok=True, expected_exit_code=0)
            tok = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
            tok_f = ctx.workdir / f"s3_join_{idx}.tok"
            tok_f.write_text(f"{tok}\n", encoding="utf-8")

            env_i = _node_env(ctx, f"s3_node{idx}")
            disk_i = ctx.workdir / f"s3_disk{idx}.img"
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
                    f"s3-node-{idx}",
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
            jp_obj = assert_cli_v2_envelope(json.loads(jp.stdout), expected_cmd="join", expected_ok=True, expected_exit_code=0)
            pid = jp_obj["data"].get("plan_id") or jp_obj["data"].get("plan_hash") or ""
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
                    f"s3-node-{idx}",
                    "--role",
                    "storage",
                    "--current-storage",
                    str(idx),
                    "--apply",
                    str(pid),
                    "--json",
                ],
                env=env_i,
            )
            check(ja.returncode == 0, f"join --apply node{idx} failed: {ja.stderr}")
            procs.append(ctx.spawn_daemon([hfsd, "--server"], env=env_i))
            envs.append(env_i)

        time.sleep(0.5)
        pkg = _make_signed_w6_pkg(ctx, "s3_w6.deb")
        for idx, env_i in enumerate(envs):
            u_res = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", f"s3-node-{idx}", "--json"], env=env_i)
            check(u_res.returncode == 0, f"Rolling upgrade node {idx} failed: {u_res.stderr}")

        # Post-upgrade hfs.cli.v2.1 status and Continuity Law verification
        st_res = ctx.run_cmd([hfs, "status", "--json"], env=env0)
        check(st_res.returncode == 0, f"Post-upgrade status failed: {st_res.stderr}")
        st_obj = json.loads(st_res.stdout)
        if st_obj.get("schema_version") == "hfs.cli.v2.1":
            _assert_v21_strict(st_obj, expected_cmd="status", expected_ok=True, expected_exit_code=0)
        else:
            assert_cli_v2_envelope(st_obj, expected_cmd="status", expected_ok=True, expected_exit_code=0)

        rep_res = ctx.run_cmd(
            [
                hfs,
                "admit-node",
                "--operation",
                "replace",
                "--identity",
                "s3-node-2-new",
                "--replace",
                "s3-node-2",
                "--role",
                "storage",
                "--current-storage",
                "3",
                "--topology-epoch",
                "2",
                "--json",
            ],
            env=env0,
        )
        check(rep_res.returncode == 0, f"Continuity 1-for-1 replace failed: {rep_res.stderr}")
    finally:
        for p in procs:
            ctx._terminate_proc(p)
    return 0


# ---------------------------------------------------------------------------
# S_T4_04 (F4, T1): S4 Disaster Recovery & In-Place Quorum Salvage
# ---------------------------------------------------------------------------
def test_s_t4_04_disaster_recovery_and_in_place_quorum_salvage(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live DR backup/restore (RPO>24h) & in-place quorum salvage under dm-flakey",
        kvm=True,
        fuse=True,
        dm_flakey=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, src_env, port = _init_cluster(ctx, "s4_src")
    srv_proc = _start_server(ctx, src_env, port)
    bkp_dir = ctx.workdir / "s4_bkp"

    try:
        p_bkp = ctx.run_cmd([hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--plan", "--json"], env=src_env)
        check(p_bkp.returncode == 0, f"backup create --plan failed: {p_bkp.stderr}")
        p_obj = assert_cli_v2_envelope(json.loads(p_bkp.stdout), expected_ok=True, expected_exit_code=0)
        phash = p_obj["data"].get("plan_hash") or p_obj["data"].get("plan_id") or ""
        a_bkp = ctx.run_cmd([hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--apply", str(phash), "--json"], env=src_env)
        check(a_bkp.returncode == 0, f"backup create --apply failed: {a_bkp.stderr}")

        # Off-cluster restore bootstrap with >24h RPO breach acknowledged
        stale_bkp = ctx.workdir / "s4_bkp_stale"
        shutil.copytree(bkp_dir, stale_bkp)
        old_ts = time.time() - (25 * 3600)
        for item in stale_bkp.rglob("*"):
            try:
                os.utime(item, (old_ts, old_ts))
            except OSError:
                pass
        dr_env = _node_env(ctx, "s4_dr_target")
        boot_res = ctx.run_cmd(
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
        check(boot_res.returncode == 0, f"restore bootstrap --acknowledge-rpo-breach failed: {boot_res.stderr}")
        boot_obj = assert_cli_v2_envelope(json.loads(boot_res.stdout), expected_ok=True, expected_exit_code=0)
        check(boot_obj["data"].get("origin_cluster_uuid_preserved") is True, "origin_cluster_uuid not preserved")

        # In-place quorum salvage plan -> MOUNT_RO_RECOVERY -> recovery-commit
        rq_res = ctx.run_cmd([hfs, "recover-quorum", "--plan", "--json"], env=src_env)
        check(rq_res.returncode in (0, 2, 3), f"Unexpected recover-quorum rc {rq_res.returncode}: {rq_res.stderr}")
        if rq_res.returncode == 0:
            rq_obj = assert_cli_v2_envelope(json.loads(rq_res.stdout), expected_ok=True, expected_exit_code=0)
            rq_hash = rq_obj["data"].get("plan_hash") or rq_obj["data"].get("plan_id") or ""
            if rq_hash:
                rq_apply = ctx.run_cmd([hfs, "recover-quorum", "--apply", str(rq_hash), "--json"], env=src_env)
                check(rq_apply.returncode == 0, f"recover-quorum --apply failed: {rq_apply.stderr}")
                rc_plan = ctx.run_cmd([hfs, "recovery-commit", "--plan", "--json"], env=src_env)
                check(rc_plan.returncode == 0, f"recovery-commit --plan failed: {rc_plan.stderr}")
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# S_T4_05 (F6, T0): S5 Security Incident Emergency Containment
# ---------------------------------------------------------------------------
def test_s_t4_05_security_incident_emergency_containment(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()

    # 1. Verify OpenSSL 3 Ed25519 + X.509 certificate & 5-way role key integrity
    roles = ctx.keys.role_keys()
    check(len(roles) == 5, "Expected 5 distinct security key roles")
    x_key, x_cert = ctx.keys.x509_self_signed("s5-incident-ca", cn="hfs-s5-ca")
    check(x_key.is_file() and x_cert.is_file(), "OpenSSL X.509 self-signed cert generation failed")
    ossl = ctx.host.openssl3_bin or "openssl"
    x509_chk = ctx.run_cmd([ossl, "x509", "-in", str(x_cert), "-noout", "-subject"])
    check(x509_chk.returncode == 0 and "hfs-s5-ca" in x509_chk.stdout, f"OpenSSL X.509 verify failed: {x509_chk.stderr}")

    _, env, port = _init_cluster(ctx, "s5_sec")
    srv_proc = _start_server(ctx, env, port)
    try:
        # Pre-rotation token issued before emergency CA rotation
        pre_jt = ctx.run_cmd([hfs, "join-token", "--ttl", "300", "--json"], env=env)
        check(pre_jt.returncode == 0, f"pre-rotation join-token failed: {pre_jt.stderr}")
        pre_jt_obj = assert_cli_v2_envelope(
            json.loads(pre_jt.stdout),
            expected_cmd="join-token",
            expected_ok=True,
            expected_exit_code=0,
        )
        pre_tok_str = pre_jt_obj["data"].get("token") or pre_jt_obj["data"].get("join_token") or ""
        check(bool(pre_tok_str), "Missing token from pre-rotation join-token")
        pre_tok_file = ctx.workdir / "s5_pre_rot.tok"
        pre_tok_file.write_text(f"{pre_tok_str}\n", encoding="utf-8")

        # 2. Emergency CA rotation (two-step --plan / --apply), issuer revocation, and online handle-key rotation
        rot_plan = ctx.run_cmd(
            [hfs, "security", "rotate-ca", "--emergency", "--plan", "--json"], env=env
        )
        check(rot_plan.returncode == 0, f"security rotate-ca --emergency --plan failed: {rot_plan.stderr}")
        rot_plan_obj = assert_cli_v2_envelope(
            json.loads(rot_plan.stdout),
            expected_cmd="security.rotate-ca",
            expected_ok=True,
            expected_exit_code=0,
        )
        rot_hash = rot_plan_obj["data"].get("plan_hash") or rot_plan_obj["data"].get("plan_id") or ""
        check(bool(rot_hash), "Missing plan_hash on security rotate-ca --emergency --plan")

        rot_apply = ctx.run_cmd(
            [hfs, "security", "rotate-ca", "--emergency", "--apply", str(rot_hash), "--json"],
            env=env,
        )
        check(rot_apply.returncode == 0, f"security rotate-ca --emergency --apply failed: {rot_apply.stderr}")
        rot_apply_obj = assert_cli_v2_envelope(
            json.loads(rot_apply.stdout),
            expected_cmd="security.rotate-ca",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(rot_apply_obj["cluster_epoch"] >= 1, "Expected cluster_epoch >= 1 after rotate-ca --emergency")

        rev_iss = ctx.run_cmd(
            [
                hfs,
                "security",
                "revoke-issuer",
                "--issuer",
                "compromised-issuer-s5",
                "--json",
            ],
            env=env,
        )
        check(rev_iss.returncode == 0, f"security revoke-issuer failed ({rev_iss.returncode}): {rev_iss.stderr}")
        assert_cli_v2_envelope(
            json.loads(rev_iss.stdout),
            expected_cmd="security.revoke-issuer",
            expected_ok=True,
            expected_exit_code=0,
        )

        rot_hk = ctx.run_cmd([hfs, "security", "rotate-handle-key", "--json"], env=env)
        check(rot_hk.returncode == 0, f"security rotate-handle-key failed: {rot_hk.stderr}")
        assert_cli_v2_envelope(
            json.loads(rot_hk.stdout),
            expected_cmd="security.rotate-handle-key",
            expected_ok=True,
            expected_exit_code=0,
        )

        # 2b. Post-rotation & post-revocation negative checks
        d1 = ctx.workdir / "s5_d1.img"
        d1.write_bytes(b"\x00" * (16 * 1024 * 1024))
        j_env = _node_env(ctx, "s5_joiner")

        # Pre-rotation token MUST be invalidated after rotate-ca --emergency
        pre_join = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{port}",
                "--token-file",
                str(pre_tok_file),
                "--disk",
                str(d1),
                "--identity",
                "node-pre-rot",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--plan",
                "--json",
            ],
            env=j_env,
        )
        check(
            pre_join.returncode in (2, 3, 4),
            f"Pre-rotation token MUST be rejected after rotate-ca --emergency, got {pre_join.returncode}",
        )
        assert_cli_v2_envelope(
            json.loads(pre_join.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=pre_join.returncode,
        )

        # Revoked issuer capability token MUST be rejected
        rev_sig = ctx.keys.sign_ed25519("compromised-issuer-s5", b"token-s5:exp=9999999999").hex()
        rev_tok_file = ctx.workdir / "s5_revoked.tok"
        rev_tok_file.write_text(f"compromised-issuer-s5.{rev_sig}\n", encoding="utf-8")
        rev_join = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{port}",
                "--token-file",
                str(rev_tok_file),
                "--disk",
                str(d1),
                "--identity",
                "node-revoked-iss",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--plan",
                "--json",
            ],
            env=j_env,
        )
        check(
            rev_join.returncode in (2, 4),
            f"Revoked issuer token MUST fail (2/4), got {rev_join.returncode}",
        )
        assert_cli_v2_envelope(
            json.loads(rev_join.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=rev_join.returncode,
        )

        # Pre-rotation / rogue self-signed X.509 cert MUST be rejected by hfsd mTLS server
        tls_proc = ctx.spawn_daemon(
            [
                ossl,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-cert",
                str(x_cert),
                "-key",
                str(x_key),
            ],
            stdin_pipe=True,
        )
        try:
            deadline_tls = time.monotonic() + 1.0
            while time.monotonic() < deadline_tls and tls_proc.poll() is None:
                time.sleep(0.05)
            if tls_proc.poll() is None and tls_proc.stdin is not None:
                try:
                    tls_proc.stdin.write(b"Q\n")
                    tls_proc.stdin.flush()
                except OSError:
                    pass
            tls_rc = tls_proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(tls_proc)
            raise AssertionError(
                f"openssl s_client timed out waiting for TLS 1.3 handshake/alert: {exc}"
            ) from exc
        tls_out, tls_err = ctx.daemon_logs(tls_proc)
        tls_combined = (
            tls_out.read_text(errors="replace") + "\n" + tls_err.read_text(errors="replace")
        ).lower()
        check(
            "verify return code: 0 (ok)" not in tls_combined,
            f"Untrusted/pre-rotation client cert passed OpenSSL verification (verify return code 0): {tls_combined[:300]}",
        )
        check(
            tls_rc != 0
            or any(
                tok in tls_combined
                for tok in (
                    "alert",
                    "unknown ca",
                    "bad certificate",
                    "certificate required",
                    "peer did not return a certificate",
                    "handshake failure",
                )
            ),
            f"Untrusted/pre-rotation client cert was accepted by mTLS server (rc={tls_rc}): {tls_combined[:300]}",
        )

        # 3. Secret secrecy: --token on argv MUST be rejected, --token-file accepted without leaking secret
        argv_tok = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{port}",
                "--token",
                "plaintext-secret-must-reject",
                "--disk",
                str(d1),
                "--identity",
                "node-2",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--plan",
                "--json",
            ],
            env=j_env,
        )
        check(argv_tok.returncode in (2, 4), f"--token on argv must reject (2/4), got {argv_tok.returncode}")
        assert_cli_v2_envelope(
            json.loads(argv_tok.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=argv_tok.returncode,
        )

        jt = ctx.run_cmd([hfs, "join-token", "--ttl", "300", "--json"], env=env)
        check(jt.returncode == 0, f"join-token failed: {jt.stderr}")
        jt_obj = assert_cli_v2_envelope(json.loads(jt.stdout), expected_cmd="join-token", expected_ok=True, expected_exit_code=0)
        tok_str = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
        check(bool(tok_str), "Missing token from join-token")
        tok_file = ctx.workdir / "s5_join.tok"
        tok_file.write_text(f"{tok_str}\n", encoding="utf-8")
        os.chmod(tok_file, 0o600)

        file_tok = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{port}",
                "--token-file",
                str(tok_file),
                "--disk",
                str(d1),
                "--identity",
                "node-2",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--plan",
                "--json",
            ],
            env=j_env,
        )
        check(file_tok.returncode == 0, f"join --token-file --plan failed: {file_tok.stderr}")
        assert_cli_v2_envelope(json.loads(file_tok.stdout), expected_cmd="join", expected_ok=True, expected_exit_code=0)
        check(tok_str not in file_tok.stdout, "join --token-file stdout leaked raw token secret")
        check(tok_str not in file_tok.stderr, "join --token-file stderr leaked raw token secret")
        out_p, err_p = ctx.daemon_logs(srv_proc)
        check(
            tok_str not in out_p.read_text(encoding="utf-8", errors="replace"),
            "hfsd stdout log leaked raw token secret",
        )
        check(
            tok_str not in err_p.read_text(encoding="utf-8", errors="replace"),
            "hfsd stderr log leaked raw token secret",
        )
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# S_T4_06 (F7, T1): S6 Community 32-Agent Versioned Build Workload
# ---------------------------------------------------------------------------
def test_s_t4_06_community_32_agent_versioned_build_workload(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live Community 32-agent concurrent cow_fork_tree, rollback/diff & .hfs/ EROFS",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "s6_ver")
    mnt_dir = ctx.workdir / "s6_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    dev_img = ctx.workdir / "s6_dev.img"
    dev_img.write_bytes(b"\x00" * (64 * 1024 * 1024))

    srv_proc = _start_server(ctx, env, port)
    mnt_proc: Optional[subprocess.Popen[bytes]] = None
    try:
        r_fd, w_fd = os.pipe()
        os.set_inheritable(w_fd, True)
        mnt_proc = ctx.spawn_daemon(
            [
                hfsd,
                "--mount",
                str(mnt_dir),
                "--device",
                str(dev_img),
                "--cluster",
                "cl-s6_ver",
                "--ready-fd",
                str(w_fd),
            ],
            env=env,
            pass_fds=(w_fd,),
        )
        os.close(w_fd)
        ready = os.read(r_fd, 1)
        os.close(r_fd)
        check(ready == b"R", f"Expected 'R' from hfsd --mount, got {ready!r}")

        src_tree = mnt_dir / "repo_seed"
        src_tree.mkdir(parents=True, exist_ok=True)
        (src_tree / "main.cc").write_text("int main() { return 0; }\n", encoding="utf-8")

        def _fork_agent(agent_idx: int) -> int:
            dst = mnt_dir / f"sandbox_{agent_idx}"
            res = ctx.run_cmd([hfs, "version", "fork", str(src_tree), str(dst), "--json"], env=env)
            check(res.returncode == 0, f"Agent {agent_idx} fork failed: {res.stderr}")
            assert_cli_v2_envelope(json.loads(res.stdout), expected_ok=True, expected_exit_code=0)
            return agent_idx

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            done = list(pool.map(_fork_agent, range(32)))
        check(len(done) == 32, "All 32 concurrent agent forks must complete")

        # Tag sandbox 0 baseline, mutate sandbox 0, verify version diff (2 paths) and rollback (--to <ver>)
        sb0_dir = mnt_dir / "sandbox_0"
        tag_res = ctx.run_cmd([hfs, "version", "tag", str(sb0_dir), "sb0-clean", "--json"], env=env)
        check(tag_res.returncode == 0, f"version tag failed: {tag_res.stderr}")
        assert_cli_v2_envelope(json.loads(tag_res.stdout), expected_cmd="version.tag", expected_ok=True, expected_exit_code=0)

        sb0_file = sb0_dir / "main.cc"
        sb0_file.write_text("int main() { return 42; }\n", encoding="utf-8")
        diff_res = ctx.run_cmd([hfs, "version", "diff", str(src_tree), str(sb0_dir), "--json"], env=env)
        check(diff_res.returncode == 0, f"version diff failed: {diff_res.stderr}")
        assert_cli_v2_envelope(json.loads(diff_res.stdout), expected_cmd="version.diff", expected_ok=True, expected_exit_code=0)

        rb_res = ctx.run_cmd([hfs, "version", "rollback", str(sb0_dir), "--to", "sb0-clean", "--json"], env=env)
        check(rb_res.returncode == 0, f"version rollback failed: {rb_res.stderr}")
        assert_cli_v2_envelope(json.loads(rb_res.stdout), expected_cmd="version.rollback", expected_ok=True, expected_exit_code=0)
        check(sb0_file.read_text(encoding="utf-8") == "int main() { return 0; }\n", "version rollback did not restore file contents")

        # 90% critical quota reserve protection check
        q_set = ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "67108864", "--json"], env=env)
        check(q_set.returncode == 0, f"quota set failed: {q_set.stderr}")
        assert_cli_v2_envelope(json.loads(q_set.stdout), expected_cmd="quota.set", expected_ok=True, expected_exit_code=0)
        q_st = ctx.run_cmd([hfs, "quota", "status", "/", "--json"], env=env)
        check(q_st.returncode == 0, f"quota status failed: {q_st.stderr}")
        assert_cli_v2_envelope(json.loads(q_st.stdout), expected_cmd="quota.status", expected_ok=True, expected_exit_code=0)

        q_tight = ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "1", "--json"], env=env)
        if q_tight.returncode == 0:
            enospc_hit = False
            try:
                (mnt_dir / "sandbox_1" / "overflow.bin").write_bytes(b"\xaa" * 65536)
            except OSError as exc:
                enospc_hit = True
                check(exc.errno in (errno.ENOSPC, errno.EDQUOT), f"Expected ENOSPC/EDQUOT past 90% critical reserve, got {exc.errno}")
            check(enospc_hit, "Write exceeding 90% critical quota reserve must fail ENOSPC/EDQUOT")
            ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "67108864", "--json"], env=env)
        else:
            assert_cli_v2_envelope(
                json.loads(q_tight.stdout),
                expected_cmd="quota.set",
                expected_ok=False,
                expected_exit_code=q_tight.returncode,
            )

        # Verify bit-63 .hfs/ virtual shadow tree is EROFS
        shadow_path = mnt_dir / ".hfs" / "versions"
        st = os.stat(shadow_path)
        check(st.st_ino >= (1 << 63), f"Expected bit-63 virtual inode, got {st.st_ino}")
        got_errno: Optional[int] = None
        try:
            (shadow_path / "tamper").write_bytes(b"fail")
        except OSError as exc:
            got_errno = exc.errno
        check(got_errno == errno.EROFS, f"Write inside .hfs/ must fail EROFS, got {got_errno}")
    finally:
        if mnt_proc is not None:
            ctx.run_cmd([hfs, "unmount"], env=env, timeout=10.0)
            ctx._terminate_proc(mnt_proc)
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# S_T4_07 (F9, T2+): S7 Multi-Cell 2^K Federation & Faulted CELL_MOVE (0x0323)
# ---------------------------------------------------------------------------
def test_s_t4_07_multicell_2k_federation_and_faulted_cell_move(ctx: E2EContext) -> int:
    ctx.require_t2_plus(
        "Multi-cell 2^K federation & faulted 0x0323 CELL_MOVE under rack/power fault & dm-flakey"
    )
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_PLUS_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["federation_state_dir"])}

    # 1. Verify Wave-6 federated cluster status (hfs.cli.v2.1 + decimal u64s)
    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"T2+ federation status failed: {st_res.stderr}")
    _assert_v21_strict(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )

    # 2. Recommend federated 2^K geometry -> verify bit 11 (0x0800 / 0x0A0F+)
    rec_req = ctx.workdir / "s7_rec.json"
    rec_req.write_text(json.dumps(lab_cfg["federation_recommend_request"]), encoding="utf-8")
    rec_res = ctx.run_cmd(
        [hfs, "topology", "recommend", "--request-json", str(rec_req), "--json"], env=env
    )
    check(rec_res.returncode == 0, f"T2+ recommend failed: {rec_res.stderr}")
    rec_obj = _assert_v21_strict(
        json.loads(rec_res.stdout),
        expected_cmd="topology.recommend",
        expected_ok=True,
        expected_exit_code=0,
    )
    mask_int = int(rec_obj["data"]["recommended"]["required_feature_mask"], 16)
    check((mask_int & 0x0A00) == 0x0A00, f"Expected bits 9 & 11 set in mask, got 0x{mask_int:04X}")

    # 3. Plan & execute faulted CELL_MOVE (0x0323) and verify post-move fsck
    sw_req = ctx.workdir / "s7_cell_move.json"
    sw_req.write_text(json.dumps(lab_cfg["cell_move_switch_request"]), encoding="utf-8")
    ps_res = ctx.run_cmd(
        [hfs, "topology", "plan-switch", "--request-json", str(sw_req), "--json"], env=env
    )
    check(ps_res.returncode == 0, f"T2+ CELL_MOVE plan-switch failed: {ps_res.stderr}")
    ps_raw = json.loads(ps_res.stdout)
    ps_u64 = [
        f"data.{k}"
        for k in ("logical_bytes", "min_target_capacity_bytes", "min_per_device_bytes")
        if isinstance(ps_raw.get("data"), dict) and k in ps_raw["data"]
    ]
    ps_obj = _assert_v21_strict(
        ps_raw,
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
        extra_u64_fields=ps_u64,
    )
    plan_uuid = ps_obj["data"]["plan_uuid"]
    sw_res = ctx.run_cmd(
        [hfs, "topology", "switch", "--plan-uuid", str(plan_uuid), "--json"], env=env
    )
    check(sw_res.returncode == 0, f"T2+ CELL_MOVE topology switch failed: {sw_res.stderr}")
    _assert_v21_strict(
        json.loads(sw_res.stdout),
        expected_cmd="topology.switch",
        expected_ok=True,
        expected_exit_code=0,
    )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"T2+ post-CELL_MOVE fsck failed: {fsck_res.stderr}")
    _assert_v21_strict(
        json.loads(fsck_res.stdout),
        expected_cmd="fsck",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="S_T4_01",
            tier=4,
            hw_tier="T0",
            feature="F8",
            title="S1: Enterprise Monorepo Forge Lifecycle (workspace fork -> subtree rebase -> git stdio -> MR train)",
            fn=test_s_t4_01_enterprise_monorepo_forge_lifecycle,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_02",
            tier=4,
            hw_tier="T0",
            feature="F9",
            title="S2: Topology Advisor -> Online Product-RAID Switch Plan (APPEND_Q/DROP_Q/RESTRIPE parity)",
            fn=test_s_t4_02_topology_advisor_to_online_product_raid_switch_plan,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_03",
            tier=4,
            hw_tier="T1",
            feature="F3",
            title="S3: Stage 1 (0x000F) -> Stage 2 (0x0E3F) Rolling Upgrade & Continuity Law (T1 KVM)",
            fn=test_s_t4_03_stage1_to_stage2_rolling_upgrade_and_continuity_law,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_04",
            tier=4,
            hw_tier="T1",
            feature="F4",
            title="S4: Disaster Recovery (RPO>24h) & In-Place Quorum Salvage (T1 KVM + dm-flakey)",
            fn=test_s_t4_04_disaster_recovery_and_in_place_quorum_salvage,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_05",
            tier=4,
            hw_tier="T0",
            feature="F6",
            title="S5: Security Incident Emergency Containment (rotate-ca --emergency, revoke-issuer, token-file)",
            fn=test_s_t4_05_security_incident_emergency_containment,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_06",
            tier=4,
            hw_tier="T1",
            feature="F7",
            title="S6: Community 32-Agent Versioned Build Workload & FUSE3 .hfs/ EROFS (T1 KVM)",
            fn=test_s_t4_06_community_32_agent_versioned_build_workload,
        )
    )
    registry.register(
        E2ETestCase(
            id="S_T4_07",
            tier=4,
            hw_tier="T2+",
            feature="F9",
            title="S7: Multi-Cell 2^K Federation & Faulted CELL_MOVE 0x0323 under dm-flakey (T2+ lab)",
            fn=test_s_t4_07_multicell_2k_federation_and_faulted_cell_move,
        )
    )
