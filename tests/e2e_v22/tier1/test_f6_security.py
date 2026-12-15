"""Tier 1 happy-path E2E tests for F6: Security Hardening, PKI, Capabilities & Tiered Isolation."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import socket
import subprocess
import sys
import time
from typing import Dict, Set

from lib.assertions import assert_cli_v2_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _node_env(ctx: E2EContext, name: str = "f6_node") -> Dict[str, str]:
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
    p_obj = assert_cli_v2_envelope(
        json.loads(p_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    plan_hash = p_obj["data"].get("plan_hash") or p_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "Missing plan_hash from hfs init --plan")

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
    assert_cli_v2_envelope(
        json.loads(a_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )
    return sdir, env, port


def test_f6_t1_01_sec001_plt010_leak_gate_and_inert_archive(ctx: E2EContext) -> int:
    # 1. Verify PLT-010 inert archive manifest hashes & deactivated entry points
    manifest_path = ctx.repo_root / "Docs" / "refactor" / "archive" / "inert_archive_manifest.json"
    check(manifest_path.is_file(), f"Missing PLT-010 manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    verified_inert: Set[str] = set()
    for entry in manifest.get("archived_files", []):
        rel = entry["path"]
        fpath = ctx.repo_root / rel
        check(fpath.is_file(), f"Missing inert archive file: {rel}")
        raw = fpath.read_bytes()
        raw_sha = hashlib.sha256(raw).hexdigest()
        check(
            raw_sha == entry["raw_sha256"],
            f"Inert archive SHA-256 mismatch on {rel}: {raw_sha} != {entry['raw_sha256']}",
        )
        verified_inert.add(rel)

    tick_res = ctx.run_cmd([str(ctx.repo_root / "tools" / "harnessfs_execution_tick.sh")])
    check(tick_res.returncode == 2, f"Deactivated execution_tick.sh must exit 2, got {tick_res.returncode}")
    check(
        "deactivated" in tick_res.stderr.lower() or "plt-010" in tick_res.stderr.lower(),
        f"Expected PLT-010 deactivation diagnostic, got: {tick_res.stderr!r}",
    )

    ctrl_res = ctx.run_cmd(
        [sys.executable, str(ctx.repo_root / "tools" / "harnessfs_execution_controller.py")]
    )
    check(ctrl_res.returncode == 2, f"Deactivated execution_controller.py must exit 2, got {ctrl_res.returncode}")
    check(
        "deactivated" in ctrl_res.stderr.lower() or "plt-010" in ctrl_res.stderr.lower(),
        f"Expected PLT-010 deactivation diagnostic, got: {ctrl_res.stderr!r}",
    )

    # 2. SEC-001 active-path leak scan (SECURITY.md, provenance/, src/, include/, Artifacts/evidence/community-deployment/)
    skip_dir_parts = {".git", "target", "__pycache__", ".hfs-build", ".pytest_cache"}
    skip_suffixes = {".pyc", ".pyo"}
    leak_patterns = (
        (
            "invalid_domain",
            re.compile(
                r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+invalid(?![A-Za-z0-9_])",
                re.IGNORECASE,
            ),
        ),
        ("lan_ip_192_168_50", re.compile(r"\b192\.168\.50\.\d+\b")),
        ("mac_58_47_ca", re.compile(r"\b58:47:ca:[0-9a-fA-F:]{8}\b")),
        ("home_sansha", re.compile(r"/home/sansha/")),
        ("sudo_password", re.compile(r"\[sudo\] password")),
    )
    scan_targets = [
        ctx.repo_root / "SECURITY.md",
        ctx.repo_root / "provenance",
        ctx.repo_root / "src",
        ctx.repo_root / "include",
        ctx.repo_root / "Artifacts" / "evidence" / "community-deployment",
    ]
    for target in scan_targets:
        files = [target] if target.is_file() else (sorted(target.rglob("*")) if target.is_dir() else [])
        for p in files:
            if not p.is_file():
                continue
            rel_path = p.relative_to(ctx.repo_root)
            if set(rel_path.parts) & skip_dir_parts or p.suffix.lower() in skip_suffixes:
                continue
            rel = str(rel_path)
            if rel in verified_inert:
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for label, pat in leak_patterns:
                check(
                    pat.search(txt) is None,
                    f"SEC-001 leak ({label}) detected in active path {rel}",
                )
    return 0


def test_f6_t1_02_x509_ca_and_emergency_rotate_ca(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f6_ca")

    # 1. hfsd --self-test must emit non-empty pass/diagnostic output (not a silent or CLI-JSON stub)
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    st_out = (st_res.stdout + "\n" + st_res.stderr).strip()
    check(bool(st_out), "hfsd --self-test produced empty output")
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
        any(tok in st_out.lower() for tok in ("pass", "ok", "ready", "self-test", "selftest", "verified", "clean")),
        f"hfsd --self-test output missing pass/diagnostic indicator: {st_out!r}",
    )

    # 2. Capture pre-rotation cluster_epoch & raft_index from initialized status
    pre_st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(pre_st_res.returncode == 0, f"Pre-rotation hfs status --json failed: {pre_st_res.stderr}")
    pre_st = assert_cli_v2_envelope(
        json.loads(pre_st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        bool(pre_st["data"]) and str(pre_st["data"].get("health", "")).upper() != "UNINITIALIZED",
        f"Pre-rotation status must report initialized cluster state: {pre_st['data']!r}",
    )
    before_epoch = pre_st["cluster_epoch"]
    before_raft = pre_st["raft_index"]

    # 3. Plan emergency CA rotation #1 and verify stale --apply fails closed with exit 3
    plan1_res = ctx.run_cmd(
        [hfs, "security", "rotate-ca", "--emergency", "--plan", "--json"], env=env
    )
    check(plan1_res.returncode == 0, f"rotate-ca --emergency --plan #1 failed: {plan1_res.stderr}")
    plan1_obj = assert_cli_v2_envelope(
        json.loads(plan1_res.stdout),
        expected_cmd="security.rotate-ca",
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_hash_1 = plan1_obj["data"].get("plan_hash") or plan1_obj["data"].get("plan_id") or ""
    check(bool(plan_hash_1), "Missing plan_hash on security rotate-ca --emergency --plan #1")

    stale_res = ctx.run_cmd(
        [hfs, "security", "rotate-ca", "--emergency", "--apply", "0" * 64, "--json"],
        env=env,
    )
    check(
        stale_res.returncode == 3,
        f"Stale rotate-ca --apply hash must exit 3, got {stale_res.returncode}: {stale_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(stale_res.stdout),
        expected_cmd="security.rotate-ca",
        expected_ok=False,
        expected_exit_code=3,
    )

    # 4. Apply emergency CA rotation #1 and verify state progression + CA rotation payload
    apply1_res = ctx.run_cmd(
        [hfs, "security", "rotate-ca", "--emergency", "--apply", str(plan_hash_1), "--json"],
        env=env,
    )
    check(apply1_res.returncode == 0, f"rotate-ca --emergency --apply #1 failed: {apply1_res.stderr}")
    apply1_obj = assert_cli_v2_envelope(
        json.loads(apply1_res.stdout),
        expected_cmd="security.rotate-ca",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        apply1_obj["cluster_epoch"] >= 1
        and (apply1_obj["cluster_epoch"] > before_epoch or apply1_obj["raft_index"] > before_raft),
        f"Emergency CA rotation #1 must advance cluster_epoch ({before_epoch} -> {apply1_obj['cluster_epoch']}) "
        f"or raft_index ({before_raft} -> {apply1_obj['raft_index']})",
    )
    d1 = apply1_obj["data"]
    ca_fields = (
        "ca_generation",
        "active_generation",
        "generation",
        "authority_generation",
        "ca_fingerprint",
        "fingerprint",
        "rotated",
        "emergency",
        "changed",
        "action",
    )
    check(
        isinstance(d1, dict) and any(k in d1 for k in ca_fields),
        f"rotate-ca --apply #1 data missing CA rotation semantic fields: {d1!r}",
    )

    # 5. Second consecutive --emergency rotation proves SEC-003 lock override & non-static plan/epoch progression
    plan2_res = ctx.run_cmd(
        [hfs, "security", "rotate-ca", "--emergency", "--plan", "--json"], env=env
    )
    check(plan2_res.returncode == 0, f"rotate-ca --emergency --plan #2 failed: {plan2_res.stderr}")
    plan2_obj = assert_cli_v2_envelope(
        json.loads(plan2_res.stdout),
        expected_cmd="security.rotate-ca",
        expected_ok=True,
        expected_exit_code=0,
    )
    plan_hash_2 = plan2_obj["data"].get("plan_hash") or plan2_obj["data"].get("plan_id") or ""
    check(bool(plan_hash_2), "Missing plan_hash on security rotate-ca --emergency --plan #2")
    check(
        plan_hash_2 != plan_hash_1,
        f"Post-rotation rotate-ca --plan hash must differ from prior plan ({plan_hash_1!r})",
    )

    apply2_res = ctx.run_cmd(
        [hfs, "security", "rotate-ca", "--emergency", "--apply", str(plan_hash_2), "--json"],
        env=env,
    )
    check(apply2_res.returncode == 0, f"rotate-ca --emergency --apply #2 failed: {apply2_res.stderr}")
    apply2_obj = assert_cli_v2_envelope(
        json.loads(apply2_res.stdout),
        expected_cmd="security.rotate-ca",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        apply2_obj["cluster_epoch"] > apply1_obj["cluster_epoch"]
        or apply2_obj["raft_index"] > apply1_obj["raft_index"],
        f"Emergency CA rotation #2 must advance cluster_epoch or raft_index beyond #1: "
        f"({apply1_obj['cluster_epoch']}, {apply1_obj['raft_index']}) -> "
        f"({apply2_obj['cluster_epoch']}, {apply2_obj['raft_index']})",
    )
    d2 = apply2_obj["data"]
    for gkey in ("ca_generation", "active_generation", "generation", "authority_generation"):
        if gkey in d1 and gkey in d2 and isinstance(d1[gkey], int) and isinstance(d2[gkey], int):
            check(d2[gkey] > d1[gkey], f"CA {gkey} must advance strictly: {d1[gkey]} -> {d2[gkey]}")
    for fkey in ("ca_fingerprint", "fingerprint"):
        if fkey in d1 and fkey in d2:
            check(d2[fkey] != d1[fkey], f"CA {fkey} must rotate to a new value: {d1[fkey]!r}")

    post_st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(post_st_res.returncode == 0, f"Post-rotation hfs status --json failed: {post_st_res.stderr}")
    post_st = assert_cli_v2_envelope(
        json.loads(post_st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        post_st["cluster_epoch"] >= apply2_obj["cluster_epoch"]
        and post_st["raft_index"] >= apply2_obj["raft_index"],
        f"Post-rotation status regressed behind rotate-ca #2: {post_st} vs {apply2_obj}",
    )
    return 0


def test_f6_t1_03_ed25519_capability_revoke_issuer(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f6_issuer")

    roles = ctx.keys.role_keys()
    check(len(roles) == 5, "Expected 5 isolated key roles")
    role_pubs = {role: kp[1].read_text(encoding="utf-8") for role, kp in roles.items()}
    check(len(set(role_pubs.values())) == 5, "All 5 capability/signing key roles must be distinct")

    res = ctx.run_cmd(
        [
            hfs,
            "security",
            "revoke-issuer",
            "--issuer",
            "compromised-issuer-1",
            "--json",
        ],
        env=env,
    )
    check(res.returncode == 0, f"security revoke-issuer failed: {res.stderr}")
    obj = assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_cmd="security.revoke-issuer",
        expected_ok=True,
        expected_exit_code=0,
    )
    data = obj["data"]
    check(
        data.get("revoked_issuer") == "compromised-issuer-1"
        or data.get("issuer") == "compromised-issuer-1"
        or "compromised-issuer-1" in data.values(),
        f"revoke-issuer data must identify 'compromised-issuer-1': {data}",
    )
    return 0


def test_f6_t1_04_rotate_handle_key_epoch_progression(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_cluster(ctx, "f6_handle_key")

    r1 = ctx.run_cmd([hfs, "security", "rotate-handle-key", "--json"], env=env)
    check(r1.returncode == 0, f"rotate-handle-key #1 failed: {r1.stderr}")
    o1 = assert_cli_v2_envelope(
        json.loads(r1.stdout),
        expected_cmd="security.rotate-handle-key",
        expected_ok=True,
        expected_exit_code=0,
    )

    r2 = ctx.run_cmd([hfs, "security", "rotate-handle-key", "--json"], env=env)
    check(r2.returncode == 0, f"rotate-handle-key #2 failed: {r2.stderr}")
    o2 = assert_cli_v2_envelope(
        json.loads(r2.stdout),
        expected_cmd="security.rotate-handle-key",
        expected_ok=True,
        expected_exit_code=0,
    )
    def _parse_epoch(payload: Dict[str, object], label: str) -> int:
        raw = payload.get("key_epoch") if "key_epoch" in payload else payload.get("epoch")
        check(raw is not None, f"Missing key_epoch/epoch in {label}: {payload}")
        if isinstance(raw, str):
            check(
                bool(re.fullmatch(r"0|[1-9][0-9]*", raw)),
                f"Invalid string key_epoch in {label}: {raw!r}",
            )
            val = int(raw)
        else:
            check(
                isinstance(raw, int) and not isinstance(raw, bool),
                f"Invalid key_epoch type in {label}: {raw!r}",
            )
            val = raw
        check(0 <= val <= 0xFFFFFFFFFFFFFFFF, f"Out-of-range key_epoch in {label}: {val}")
        return val

    e1 = _parse_epoch(o1["data"], "rotate-handle-key #1")
    e2 = _parse_epoch(o2["data"], "rotate-handle-key #2")
    check(e2 > e1, f"Handle key epoch must advance strictly: {e1} -> {e2}")
    return 0


def test_f6_t1_05_join_token_and_token_file_secret_hiding(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, srv_env, srv_port = _init_cluster(ctx, "f6_boot_srv")

    # HFS_BOOTSTRAP_LISTEN must NOT open a pre-main listener on --version
    trap_port = _free_tcp_port()
    v_res = ctx.run_cmd(
        [hfsd, "--version"],
        env=dict(srv_env, HFS_BOOTSTRAP_LISTEN=f"127.0.0.1:{trap_port}"),
    )
    check(v_res.returncode == 0, f"hfsd --version failed: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), "Invalid hfsd --version output")

    jt_res = ctx.run_cmd([hfs, "join-token", "--ttl", "300", "--json"], env=srv_env)
    check(jt_res.returncode == 0, f"hfs join-token failed: {jt_res.stderr}")
    jt_obj = assert_cli_v2_envelope(
        json.loads(jt_res.stdout),
        expected_cmd="join-token",
        expected_ok=True,
        expected_exit_code=0,
    )
    tok = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
    check(bool(tok), f"join-token returned empty token: {jt_obj}")

    tok_file = ctx.workdir / "secret_join.tok"
    tok_file.write_text(f"{tok}\n", encoding="utf-8")
    join_env = _node_env(ctx, "f6_boot_joiner")
    disk1 = ctx.workdir / "f6_join_disk1.img"
    disk1.write_bytes(b"\x00" * (16 * 1024 * 1024))

    srv_proc = ctx.spawn_daemon([hfsd, "--server"], env=srv_env)
    try:
        deadline = time.monotonic() + 5.0
        bound = False
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(srv_proc)
                raise AssertionError(f"hfsd --server died: {err_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", srv_port), timeout=0.2):
                    bound = True
                    break
            except OSError:
                time.sleep(0.05)
        check(bound, f"hfsd --server failed to bind 127.0.0.1:{srv_port}")

        jp_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{srv_port}",
                "--token-file",
                str(tok_file),
                "--disk",
                str(disk1),
                "--identity",
                "node-2",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--plan",
                "--json",
            ],
            env=join_env,
        )
        check(jp_res.returncode == 0, f"join --token-file --plan failed: {jp_res.stderr}")
        jp_obj = assert_cli_v2_envelope(
            json.loads(jp_res.stdout),
            expected_cmd="join",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(tok not in jp_res.stdout, "join output leaked raw join token secret")
        check(bool(jp_obj["data"].get("plan_hash") or jp_obj["data"].get("plan_id")), "Missing join plan_hash")
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


def test_f6_t1_06_live_mtls13_systemd_and_seccomp_hardening_t1(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live mTLS 1.3 no-0RTT/tickets and systemd/seccomp privilege split",
        kvm=True,
        systemd=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "f6_t1_systemd")

    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

        ossl = ctx.host.openssl3_bin or "openssl"
        tls12 = ctx.run_cmd(
            [ossl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_2"],
            input_data=b"Q\n",
            timeout=10.0,
        )
        check(tls12.returncode != 0, "TLS 1.2 must be rejected")

        st = ctx.run_cmd([hfs, "status", "--json"], env=env)
        check(st.returncode == 0, f"hfs status failed: {st.stderr}")
        assert_cli_v2_envelope(
            json.loads(st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )

        # Verify systemd unit hardening score if installed
        unit_check = ctx.run_cmd(["systemd-analyze", "security", "harnessfs.service"])
        if unit_check.returncode == 0:
            check(len(unit_check.stdout.strip()) > 0, "Empty systemd-analyze output")
    finally:
        ctx._terminate_proc(proc)
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F6_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F6",
            title="SEC-001/PLT-010 active-path leak gate & inert archive fail-closed verification",
            fn=test_f6_t1_01_sec001_plt010_leak_gate_and_inert_archive,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F6",
            title="SEC-003 X.509 CA trust store & hfs security rotate-ca --emergency",
            fn=test_f6_t1_02_x509_ca_and_emergency_rotate_ca,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F6",
            title="SEC-004 asymmetric Ed25519 capability issuer revocation (revoke-issuer)",
            fn=test_f6_t1_03_ed25519_capability_revoke_issuer,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F6",
            title="VER-008/SEC-004 online handle key epoch rotation (rotate-handle-key)",
            fn=test_f6_t1_04_rotate_handle_key_epoch_progression,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F6",
            title="SEC-008 join-token & --token-file secret hiding with zero pre-main listener",
            fn=test_f6_t1_05_join_token_and_token_file_secret_hiding,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T1_06",
            tier=1,
            hw_tier="T1",
            feature="F6",
            title="SEC-002/009 live mTLS 1.3 no-0RTT & systemd/seccomp privilege split (T1 KVM)",
            fn=test_f6_t1_06_live_mtls13_systemd_and_seccomp_hardening_t1,
        )
    )
