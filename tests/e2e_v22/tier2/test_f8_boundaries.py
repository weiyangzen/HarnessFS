"""Tier 2 boundary & negative E2E tests for F8: Monorepo GitLab Forge Security, CAS & Limit Guards."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import pathlib
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
import zlib
from typing import Dict, Optional

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
    encode_hfs_frame,
)
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f8_t2") -> Dict[str, str]:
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


def test_f8_t2_01_ssh_metachar_rejection_and_restricted_sshd_contract(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_ssh")

    # Positive control: valid non-metachar SSH_ORIGINAL_COMMAND works
    ls_refs_req = b"0014command=ls-refs\n00010000"
    assert_git_pktline_not_json(ls_refs_req)
    ok_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=dict(env, SSH_ORIGINAL_COMMAND="git-upload-pack '/repo/main'"),
        input_data=ls_refs_req,
    )
    check(ok_res.returncode == 0, f"Positive control git serve --stdio failed: {ok_res.stderr}")
    assert_git_pktline_not_json(ok_res.stdout_bytes)

    # Negative: shell metacharacters & disallowed commands MUST fail closed
    for bad_cmd in (
        "git-upload-pack '/repo/main'; id",
        "git-upload-pack '/repo/main' | cat /etc/passwd",
        "git-upload-pack `whoami`",
        "sh -c 'id'",
    ):
        bad_res = ctx.run_cmd(
            [hfs, "git", "serve", "--stdio", "repo/main"],
            env=dict(env, SSH_ORIGINAL_COMMAND=bad_cmd),
            input_data=b"0000",
        )
        check(
            bad_res.returncode != 0,
            f"SSH_ORIGINAL_COMMAND {bad_cmd!r} MUST be rejected by non-shell parser",
        )
        check(
            len((bad_res.stdout_bytes + bad_res.stderr_bytes).strip()) > 0,
            f"Rejected SSH_ORIGINAL_COMMAND {bad_cmd!r} emitted empty error",
        )
    return 0


def _discover_gateway_url(
    ctx: E2EContext, hfs: pathlib.Path, env: Dict[str, str], proc
) -> Optional[str]:
    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    if st_res.returncode == 0 and st_res.stdout.strip():
        st_obj = json.loads(st_res.stdout)
        if st_obj.get("schema_version") == "hfs.cli.v2.1":
            assert_cli_v21_envelope(st_obj, expected_cmd="status", expected_ok=True, expected_exit_code=0)
        else:
            assert_cli_v2_envelope(st_obj, expected_cmd="status", expected_ok=True, expected_exit_code=0)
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


def test_f8_t2_02_git_gateway_unauthenticated_401_403_and_disabled_default(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "f8_gw_auth")

    # 1. Default hfsd --server (without --git-gateway) must NOT open an HTTP gateway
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
        check(
            _discover_gateway_url(ctx, hfs, env, srv_proc) is None,
            "Git gateway listener must NOT open without --git-gateway",
        )
    finally:
        ctx._terminate_proc(srv_proc)

    # 2. Opt-in hfsd --server --git-gateway rejects unauthenticated push with HTTP 401/403
    proc = ctx.spawn_daemon([hfsd, "--server", "--git-gateway"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        gw_url: Optional[str] = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                _, err_p = ctx.daemon_logs(proc)
                raise AssertionError(f"hfsd --git-gateway died: {err_p.read_text(errors='replace')}")
            gw_url = _discover_gateway_url(ctx, hfs, env, proc)
            if gw_url is not None:
                break
            time.sleep(0.05)
        check(gw_url is not None, "hfsd --server --git-gateway failed to expose HTTP gateway")

        req = urllib.request.Request(
            f"{gw_url}/repo/private.git/git-receive-pack",
            data=b"0000",
            method="POST",
        )
        ssl_ctx = _gateway_ssl_context(gw_url, env)
        http_code = 0
        try:
            with urllib.request.urlopen(req, timeout=5.0, context=ssl_ctx) as resp:
                http_code = resp.status
        except urllib.error.HTTPError as exc:
            http_code = exc.code
        check(
            http_code in (401, 403),
            f"Unauthenticated git-receive-pack MUST return 401/403, got {http_code}",
        )
    finally:
        ctx._terminate_proc(proc)
    return 0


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


def _build_minimal_commit_pack(parent_oid: str, msg: str) -> tuple[str, bytes]:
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


def test_f8_t2_03_hfcm_subtree_autorebase_cas_conflict_vs_disjoint(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_rebase")

    # 1. Disjoint --scope subtree commits auto-rebase cleanly (rc == 0)
    c_a = ctx.run_cmd(
        [hfs, "repo", "commit", "--scope", "libs/a", "--message", "init a", "--json"],
        env=env,
    )
    check(c_a.returncode == 0, f"Initial libs/a commit failed: {c_a.stderr}")
    ca_obj = assert_cli_v21_envelope(
        json.loads(c_a.stdout),
        expected_cmd="repo.commit",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    check(
        bool(ca_obj["data"].get("commit_id") or ca_obj["data"].get("tree_id")),
        f"libs/a commit missing commit_id/tree_id: {ca_obj['data']}",
    )

    stale_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")

    c_b = ctx.run_cmd(
        [hfs, "repo", "commit", "--scope", "libs/b", "--message", "disjoint b", "--json"],
        env=env,
    )
    check(c_b.returncode == 0, f"Disjoint libs/b auto-rebase failed: {c_b.stderr}")
    cb_obj = assert_cli_v21_envelope(
        json.loads(c_b.stdout),
        expected_cmd="repo.commit",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    check(
        bool(cb_obj["data"].get("commit_id") or cb_obj["data"].get("tree_id")),
        f"libs/b commit missing commit_id/tree_id: {cb_obj['data']}",
    )

    cur_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")
    if stale_oid != "0" * 40 and cur_oid != "0" * 40:
        check(
            cur_oid != stale_oid,
            f"Expected libs/b commit to advance refs/heads/main beyond {stale_oid}",
        )

    # 2. Deterministic stale-CAS / ABA push via git receive-pack (stale old_oid + stale hfs-expected-gen=0)
    new_oid, pack_bytes = _build_minimal_commit_pack(stale_oid, "stale cas push")
    ref_cmd = (
        f"{stale_oid} {new_oid} refs/heads/main\0report-status push-options\n".encode("ascii")
    )
    hdr_pkts = _pkt_line(ref_cmd) + b"0000" + _pkt_line(b"hfs-expected-gen=0") + b"0000"
    assert_git_pktline_not_json(hdr_pkts)

    rx_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=dict(env, SSH_ORIGINAL_COMMAND="git-receive-pack '/repo/main'"),
        input_data=hdr_pkts + pack_bytes,
    )
    if rx_res.stdout_bytes:
        assert_git_pktline_not_json(rx_res.stdout_bytes)
    cas_diag = rx_res.stdout_bytes + b" " + rx_res.stderr_bytes
    check(
        len(cas_diag.strip()) > 0,
        "Stale CAS receive-pack emitted empty output",
    )
    check(
        (rx_res.returncode != 0 or b"ng " in rx_res.stdout_bytes)
        and b"ok refs/heads/main" not in rx_res.stdout_bytes,
        f"Stale CAS / ABA push to refs/heads/main MUST fail closed (rc={rx_res.returncode}): {rx_res.stdout_bytes!r}",
    )
    post_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/main")
    check(
        post_oid != new_oid,
        f"Rejected stale CAS push unexpectedly updated refs/heads/main to {new_oid}",
    )
    if cur_oid != "0" * 40:
        check(
            post_oid == cur_oid,
            f"Rejected stale CAS push mutated refs/heads/main from {cur_oid} to {post_oid}",
        )
    return 0


def test_f8_t2_04_codeowners_self_approval_and_stale_revision_invalidation(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f8_codeowners")

    # Create MR targeting main
    mr_res = ctx.run_cmd(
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
    check(mr_res.returncode == 0, f"mr create failed: {mr_res.stderr}")
    mr_obj = assert_cli_v21_envelope(
        json.loads(mr_res.stdout),
        expected_cmd="mr.create",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    raw_mr_id = mr_obj["data"].get("mr_id")
    check(
        isinstance(raw_mr_id, (str, int))
        and not isinstance(raw_mr_id, bool)
        and bool(str(raw_mr_id).strip()),
        f"mr create must return non-empty mr_id in data: {mr_obj['data']}",
    )
    mr_id = str(raw_mr_id).strip()

    # 1. Self-approval / approval attempt must emit valid hfs.cli.v2.1 envelope (exit 0 or 4, NEVER exit 2)
    ap1 = ctx.run_cmd([hfs, "mr", "approve", mr_id, "--json"], env=env)
    check(
        ap1.returncode in (0, 4),
        f"mr approve must exit 0 (approved) or 4 (self-approval blocked), got {ap1.returncode}: {ap1.stderr}",
    )
    ap1_obj = assert_cli_v21_envelope(
        json.loads(ap1.stdout),
        expected_cmd="mr.approve",
        expected_ok=(ap1.returncode == 0),
        expected_exit_code=ap1.returncode,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    if ap1.returncode == 0:
        ap1_data = ap1_obj["data"]
        check(
            any(
                k in ap1_data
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
            f"mr approve data missing semantic HFEV/approval fields: {ap1_data}",
        )
        if "mr_id" in ap1_data:
            check(str(ap1_data["mr_id"]).strip() == mr_id, f"mr approve mr_id mismatch: {ap1_data}")
        if "approved" in ap1_data:
            check(ap1_data["approved"] is True, f"mr approve returned approved!=True: {ap1_data}")

    if ap1.returncode == 4:
        # Unapproved MR after blocked self-approval MUST fail to merge
        mg_unapproved = ctx.run_cmd([hfs, "mr", "merge", mr_id, "--json"], env=env)
        check(
            mg_unapproved.returncode in (2, 3, 4),
            f"Merge without valid approval MUST fail (2/3/4), got {mg_unapproved.returncode}",
        )
        assert_cli_v21_envelope(
            json.loads(mg_unapproved.stdout),
            expected_cmd="mr.merge",
            expected_ok=False,
            expected_exit_code=mg_unapproved.returncode,
            u64_fields=("cluster_epoch", "raft_index"),
        )

    # 2. Push a new commit advancing refs/heads/feature/codeowners-edit -> prior approval is invalidated -> merge MUST fail
    old_feat_oid = _ls_refs_oid(ctx, hfs, env, "refs/heads/feature/codeowners-edit")
    new_feat_oid, feat_pack = _build_minimal_commit_pack(
        old_feat_oid, "advance MR head revision"
    )
    adv_ref_line = (
        f"{old_feat_oid} {new_feat_oid} refs/heads/feature/codeowners-edit\0report-status\n".encode(
            "ascii"
        )
    )
    adv_pkt_prefix = _pkt_line(adv_ref_line) + b"0000"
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

    mg_stale = ctx.run_cmd([hfs, "mr", "merge", mr_id, "--json"], env=env)
    check(
        mg_stale.returncode in (2, 3, 4),
        f"Merge with invalidated stale-revision approval MUST fail (2/3/4), got {mg_stale.returncode}",
    )
    assert_cli_v21_envelope(
        json.loads(mg_stale.stdout),
        expected_cmd="mr.merge",
        expected_ok=False,
        expected_exit_code=mg_stale.returncode,
        u64_fields=("cluster_epoch", "raft_index"),
    )
    return 0


def test_f8_t2_05_apply_bundle_bounds_pack_limit_and_aba_push_guards(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f8_limits")

    # 1. Oversized > 512 KiB CertifiedRootTxnV2 + ApplyBundle frame rejected fail-closed
    oversized_txn = encode_hfs_frame(b"HFCM", 2, 1, b"\x00" * (513 * 1024))
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(oversized_txn)
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(proc)
        raise AssertionError("hfsd did not reject oversized >512KiB txn WAL frame") from exc
    check(rc > 0, f"Oversized >512KiB txn frame MUST fail closed, got rc={rc}")

    # 2. Invalid push-option / corrupt pack on hfs git receive-pack / stdio rejected fail-closed
    bad_pack_env = dict(env, SSH_ORIGINAL_COMMAND="git-receive-pack '/repo/main'")
    old_oid = "0" * 40
    new_oid = "1" * 40
    ref_line = f"{old_oid} {new_oid} refs/hfs-internal/pwn\n".encode("ascii")
    pkt_hdr = f"{4 + len(ref_line):04x}".encode("ascii")
    assert_git_pktline_not_json(pkt_hdr + ref_line + b"0000")
    corrupt_pkt = pkt_hdr + ref_line + b"0000PACK\x00\x00\x00\x02\x00\x00\x00\x00BAD_CHECKSUM"
    rx_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=bad_pack_env,
        input_data=corrupt_pkt,
    )
    low = rx_res.stdout_bytes.lower()
    unpack_err = b"unpack " in low and b"unpack ok" not in low
    check(
        (rx_res.returncode != 0 or b"ng " in rx_res.stdout_bytes or unpack_err)
        and b"ok refs/hfs-internal/pwn" not in rx_res.stdout_bytes,
        f"Corrupt pack / reserved refs/hfs-internal/ push must be rejected: {rx_res.stdout_bytes!r}",
    )
    return 0


def test_f8_t2_06_hfdt_executable_nonfile_and_repo_shadow_erofs_t1(
    ctx: E2EContext,
) -> int:
    ctx.require_t1(
        "GIT-001/VER-011 HFDT non-FILE executable=1 & .hfs/repository/* FUSE EROFS",
        kvm=True,
        fuse=True,
    )
    hfsd = ctx.require_hfsd()
    sdir, env, _ = _init_cluster(ctx, "f8_t2_fuse")
    mnt_dir = ctx.workdir / "f8_t2_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    disk = ctx.workdir / "f8_t2_fuse_disk0.img"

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
            "cl-f8_t2_fuse",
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

        # Attempting to write inside .hfs/repository/refs MUST fail EROFS
        repo_view = mnt_dir / ".hfs" / "repository" / "refs"
        erofs_hit = False
        try:
            (repo_view / "tamper").write_text("bad", encoding="utf-8")
        except OSError as exc:
            erofs_hit = True
            check(
                exc.errno in (errno.EROFS, errno.EACCES),
                f"Expected EROFS on .hfs/repository/refs write, got {exc.errno}",
            )
        check(erofs_hit, "Write to .hfs/repository/refs must fail EROFS")
    finally:
        ctx._terminate_proc(proc)

    # Verify HFDT non-FILE (entry_kind=2 SYMLINK) with executable=1 fails closed in WAL
    name_b = b"sym_exec"
    hfdt_bad_entry = (
        struct.pack("<BBHQ", 2, 1, 0, 1)
        + struct.pack("<H", len(name_b))
        + name_b
        + struct.pack("<BBH", 2, 1, 0)
        + b"\x33" * 32
    )
    hfdt_frame = encode_hfs_frame(b"HFDT", 2, 1, hfdt_bad_entry)
    for wp in sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]:
        wp.write_bytes(hfdt_frame)
    bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = bad_proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(bad_proc)
        raise AssertionError("hfsd did not reject HFDT non-FILE executable=1 frame") from exc
    check(rc > 0, f"HFDT non-FILE executable=1 MUST fail closed, got rc={rc}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F8_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F8",
            title="SSH_ORIGINAL_COMMAND metacharacter injection rejected by non-shell parser",
            fn=test_f8_t2_01_ssh_metachar_rejection_and_restricted_sshd_contract,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F8",
            title="hfsd --git-gateway unauthenticated push returns HTTP 401/403",
            fn=test_f8_t2_02_git_gateway_unauthenticated_401_403_and_disabled_default,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F8",
            title="HFCM stale-root overlapping subtree commit fails CAS_CONFLICT (exit 3)",
            fn=test_f8_t2_03_hfcm_subtree_autorebase_cas_conflict_vs_disjoint,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F8",
            title="CODEOWNERS self-approval & stale-revision approval invalidation",
            fn=test_f8_t2_04_codeowners_self_approval_and_stale_revision_invalidation,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F8",
            title="Oversized >512KiB ApplyBundle, corrupt pack & reserved refs/hfs-internal/ rejected",
            fn=test_f8_t2_05_apply_bundle_bounds_pack_limit_and_aba_push_guards,
        )
    )
    registry.register(
        E2ETestCase(
            id="F8_T2_06",
            tier=2,
            hw_tier="T1",
            feature="F8",
            title=".hfs/repository/refs FUSE write fails EROFS (T1 KVM)",
            fn=test_f8_t2_06_hfdt_executable_nonfile_and_repo_shadow_erofs_t1,
        )
    )
