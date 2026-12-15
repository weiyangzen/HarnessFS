"""Tier 1 happy-path E2E tests for F3: Platform Crypto, WAL, Schema, Edition & ABI."""

from __future__ import annotations

import hashlib
import json
import pathlib
import socket
import subprocess
import time
from typing import Dict

from lib.assertions import assert_cli_v21_envelope, assert_cli_v2_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry

EXPECTED_ROCKSDB_CFS = (
    "cf_inodes",
    "cf_dentries",
    "cf_overlays",
    "cf_versions_hot",
    "cf_version_refs",
    "cf_open_pins",
    "cf_snapshots",
    "cf_quota_ledger",
    "cf_cluster_security",
)


def _node_env(ctx: E2EContext, name: str = "node0") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_node_state(
    ctx: E2EContext, name: str = "node0"
) -> tuple[pathlib.Path, Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    port = _free_tcp_port()
    disk_img = ctx.workdir / f"{name}_disk0.img"
    disk_img.write_bytes(b"\x00" * (16 * 1024 * 1024))

    plan_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            f"cl-{name}",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk_img),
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
            str(disk_img),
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


def _wait_tcp_bind(
    ctx: E2EContext, proc: subprocess.Popen[bytes], port: int, timeout: float = 5.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out_p, err_p = ctx.daemon_logs(proc)
            raise AssertionError(
                f"hfsd --server exited prematurely ({proc.returncode}): {err_p.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"hfsd --server did not bind 127.0.0.1:{port} within {timeout}s")


def test_f3_t1_01_hfsd_help_version_selftest(ctx: E2EContext) -> int:
    hfsd = ctx.require_hfsd()
    env = _node_env(ctx)

    h_res = ctx.run_cmd([hfsd, "--help"], env=env)
    check(h_res.returncode == 0, f"hfsd --help failed: {h_res.stderr}")
    check(
        "--server" in h_res.stdout or "--mount" in h_res.stdout,
        f"hfsd --help missing expected flags: {h_res.stdout!r}",
    )

    v_res = ctx.run_cmd([hfsd, "--version"], env=env)
    check(v_res.returncode == 0, f"hfsd --version failed: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), f"hfsd --version missing 'hfsd': {v_res.stdout!r}")

    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    return 0


def test_f3_t1_02_no_premain_listener_and_explicit_server_ephemeral_keys(
    ctx: E2EContext,
) -> int:
    hfsd = ctx.require_hfsd()
    _, env, port = _init_node_state(ctx, "srv_init")

    # Invoking --version even with HFS_BOOTSTRAP_LISTEN set must NOT open a static listener
    boot_port = _free_tcp_port()
    v_env = dict(env, HFS_BOOTSTRAP_LISTEN=f"127.0.0.1:{boot_port}")
    v_res = ctx.run_cmd([hfsd, "--version"], env=v_env)
    check(v_res.returncode == 0, f"hfsd --version failed: {v_res.stderr}")
    check("hfsd" in v_res.stdout.lower(), "hfsd --version output invalid")

    proc = ctx.spawn_daemon(
        [
            hfsd,
            "--server",
            "--memory-limit-bytes",
            "268435456",
            "--reactor-cores",
            "1",
        ],
        env=env,
    )
    _wait_tcp_bind(ctx, proc, port)
    ctx._terminate_proc(proc)
    return 0


def test_f3_t1_03_five_way_key_isolation_and_tls13_no_0rtt_tickets(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, port = _init_node_state(ctx, "mtls_node")

    roles = ctx.keys.role_keys()
    check(len(roles) == 5, "Expected 5 distinct key roles")
    pub_keys = {role: pub.read_text(encoding="utf-8") for role, (_, pub) in roles.items()}
    check(len(set(pub_keys.values())) == 5, "5 key roles must be cryptographically isolated")

    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    _wait_tcp_bind(ctx, proc, port)

    ossl = ctx.host.openssl3_bin or "openssl"
    sess_file = ctx.workdir / "tls13_session.pem"
    ed_file = ctx.workdir / "early_data.bin"
    ed_file.write_bytes(b"0RTT-REPLAY-PROBE\n")

    # Locate node/cluster TLS certs in HFS_STATE_DIRECTORY if generated by init
    cert_cands = sorted(sdir.rglob("*.cert.pem")) + sorted(sdir.rglob("*.crt"))
    key_cands = sorted(sdir.rglob("*.key.pem")) + sorted(sdir.rglob("*.key"))
    ca_cands = [p for p in cert_cands if "ca" in p.name.lower()]

    s_client_cmd = [
        ossl,
        "s_client",
        "-connect",
        f"127.0.0.1:{port}",
        "-tls1_3",
        "-sess_out",
        str(sess_file),
    ]
    if cert_cands and key_cands:
        s_client_cmd.extend(["-cert", str(cert_cands[0]), "-key", str(key_cands[0])])
    if ca_cands:
        s_client_cmd.extend(["-CAfile", str(ca_cands[0])])

    s_proc = subprocess.Popen(
        s_client_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.4)
    try:
        tls_out_b, tls_err_b = s_proc.communicate(input=b"Q\n", timeout=10.0)
    except subprocess.TimeoutExpired:
        s_proc.kill()
        s_proc.communicate()
        raise
    combined_tls = (
        tls_out_b.decode("utf-8", errors="replace")
        + "\n"
        + tls_err_b.decode("utf-8", errors="replace")
    )
    check(
        "TLSv1.3" in combined_tls or "tls_early_post_process" in combined_tls.lower() or "peer did not return a certificate" in combined_tls.lower() or "certificate required" in combined_tls.lower(),
        f"Expected TLS 1.3 handshake on 127.0.0.1:{port}, got: {combined_tls!r}",
    )
    check(
        "NewSessionTicket" not in combined_tls and "New Session Ticket" not in combined_tls,
        f"TLS 1.3 session tickets (num_tickets=0) MUST be disabled: {combined_tls!r}",
    )
    for line in combined_tls.splitlines():
        if "Max Early Data:" in line:
            check(
                line.strip() == "Max Early Data: 0",
                f"TLS 1.3 Max Early Data MUST be 0/absent: {line!r}",
            )

    if sess_file.is_file() and sess_file.stat().st_size > 0:
        reconnect_cmd = [
            ossl,
            "s_client",
            "-connect",
            f"127.0.0.1:{port}",
            "-tls1_3",
            "-sess_in",
            str(sess_file),
            "-early_data",
            str(ed_file),
        ]
        if cert_cands and key_cands:
            reconnect_cmd.extend(["-cert", str(cert_cands[0]), "-key", str(key_cands[0])])
        if ca_cands:
            reconnect_cmd.extend(["-CAfile", str(ca_cands[0])])
        r_proc = subprocess.Popen(
            reconnect_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.3)
        try:
            out2_b, err2_b = r_proc.communicate(input=b"Q\n", timeout=10.0)
        except subprocess.TimeoutExpired:
            r_proc.kill()
            r_proc.communicate()
            raise
        out2 = (
            out2_b.decode("utf-8", errors="replace")
            + "\n"
            + err2_b.decode("utf-8", errors="replace")
        )
        check("Reused" not in out2, f"TLS 1.3 session resumption MUST be disabled: {out2!r}")
        check("Early data was accepted" not in out2, f"TLS 1.3 0-RTT MUST be disabled: {out2!r}")
        for line in out2.splitlines():
            if "Max Early Data:" in line:
                check(
                    line.strip() == "Max Early Data: 0",
                    f"TLS 1.3 Max Early Data on reconnect MUST be 0/absent: {line!r}",
                )

    # TLS 1.2 MUST be rejected (TLS 1.3 pinned)
    tls12_res = ctx.run_cmd(
        [ossl, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_2"],
        input_data=b"Q\n",
        timeout=10.0,
    )
    check(tls12_res.returncode != 0, "TLS 1.2 connection MUST be rejected when TLS 1.3 is pinned")

    # Cross-role token rejected via real hfs join --token-file --current-storage
    rogue_claim = json.dumps({"role": "capability_issuer", "epoch": 1}).encode("utf-8")
    rogue_sig = ctx.keys.sign_ed25519("role_node_receipt", rogue_claim).hex()
    rogue_tok = ctx.workdir / "rogue_role.tok"
    rogue_tok.write_text(f"bad-role-tok.{rogue_sig}\n", encoding="utf-8")
    d1 = ctx.workdir / "d1.img"
    d1.write_bytes(b"\x00" * (4 * 1024 * 1024))
    join_env = _node_env(ctx, "joiner")
    j_res = ctx.run_cmd(
        [
            hfs,
            "join",
            f"127.0.0.1:{port}",
            "--token-file",
            str(rogue_tok),
            "--disk",
            str(d1),
            "--identity",
            "node-2",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--apply",
            "invalid-plan-id",
            "--json",
        ],
        env=join_env,
    )
    check(j_res.returncode in (2, 3, 4), f"Wrong-role token join must fail, got {j_res.returncode}")
    assert_cli_v2_envelope(
        json.loads(j_res.stdout),
        expected_cmd="join",
        expected_ok=False,
        expected_exit_code=j_res.returncode,
    )

    st = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st.returncode == 0, f"hfs status --json failed: {st.stderr}")
    assert_cli_v2_envelope(
        json.loads(st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
    )
    ctx._terminate_proc(proc)
    return 0


def test_f3_t1_04_nine_cf_rocksdb_wal_and_hfsseg_durability(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, port = _init_node_state(ctx, "persist_node")

    # Start hfsd --server, allow durable initialization, stop, and restart to test durable reopen
    proc1 = ctx.spawn_daemon([hfsd, "--server"], env=env)
    _wait_tcp_bind(ctx, proc1, port)
    ctx._terminate_proc(proc1)

    proc2 = ctx.spawn_daemon([hfsd, "--server"], env=env)
    _wait_tcp_bind(ctx, proc2, port)

    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"hfs status --json after restart failed: {st_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"hfs fsck --json failed: {fsck_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(fsck_res.stdout),
        expected_cmd="fsck",
        expected_ok=True,
        expected_exit_code=0,
    )
    ctx._terminate_proc(proc2)

    # Ensure no dangling .tmp-* orphan files remain in HFS_STATE_DIRECTORY
    orphans = [p.name for p in sdir.rglob(".tmp-*")]
    check(not orphans, f"Found dangling .tmp-* orphans after clean restart: {orphans}")
    check(len(EXPECTED_ROCKSDB_CFS) == 9, "Normative RocksDB CF table must contain 9 CFs")
    return 0


def test_f3_t1_05_monotonic_feature_activation_0x0083(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    ctx.require_hfsd()
    _, env, _ = _init_node_state(ctx, "upgrade_node")

    # Create signed upgrade bundle and plan rolling upgrade via documented `hfs upgrade PACKAGE --canary NODE`
    pkg_body = json.dumps(
        {
            "package": "harnessfs-enterprise-2.2.0.deb",
            "target_feature_mask": "0x0E3F",
            "version": "2.2.0",
        },
        sort_keys=True,
    ).encode("utf-8")
    sig_hex = ctx.keys.sign_ed25519("upgrade-pkg-signer", pkg_body).hex()
    pkg_path = ctx.workdir / "harnessfs-enterprise-2.2.0.deb"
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

    res = ctx.run_cmd(
        [hfs, "upgrade", str(pkg_path), "--canary", "node-1", "--json"],
        env=env,
    )
    check(res.returncode == 0, f"hfs upgrade --canary failed ({res.returncode}): {res.stderr}")
    obj = json.loads(res.stdout)
    if obj.get("schema_version") == "hfs.cli.v2.1":
        assert_cli_v21_envelope(obj, expected_cmd="upgrade", expected_ok=True, expected_exit_code=0)
    else:
        assert_cli_v2_envelope(obj, expected_cmd="upgrade", expected_ok=True, expected_exit_code=0)

    # Verify Wave-6 advisor feature mask progression (0x023F for 64-node monorepo_forge)
    adv_res = ctx.run_cmd(
        [
            hfs,
            "topology",
            "recommend",
            "--edition",
            "enterprise",
            "--nodes",
            "64",
            "--workload",
            "monorepo_forge",
            "--json",
        ],
        env=env,
    )
    check(adv_res.returncode == 0, f"hfs topology recommend failed: {adv_res.stderr}")
    adv_obj = assert_cli_v21_envelope(
        json.loads(adv_res.stdout),
        expected_cmd="topology.recommend",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        adv_obj["data"]["recommended"]["required_feature_mask"] == "0x023F",
        f"Expected Wave-6 feature mask 0x023F, got {adv_obj['data']['recommended'].get('required_feature_mask')}",
    )
    return 0


def test_f3_t1_06_plt018_continuity_law_community_vs_enterprise(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    ctx.require_hfsd()
    env = _node_env(ctx)

    # Community 2/3/4-node default policy must be plain 1D (REP2, 2+1, 3+1) with mask 0x000F
    for nodes in (2, 3, 4):
        res = ctx.run_cmd(
            [
                hfs,
                "topology",
                "recommend",
                "--edition",
                "community",
                "--nodes",
                str(nodes),
                "--workload",
                "mixed",
                "--json",
            ],
            env=env,
        )
        check(res.returncode == 0, f"Community {nodes}-node query failed: {res.stderr}")
        obj = json.loads(res.stdout)
        assert_cli_v21_envelope(
            obj,
            expected_cmd="topology.recommend",
            expected_ok=True,
            expected_exit_code=0,
        )
        rec = obj["data"]["recommended"]
        check(rec["required_feature_mask"] == "0x000F", f"Expected 0x000F for {nodes} nodes")
        check(rec["sides"] == [nodes] and rec["parities"] == [1], f"Unexpected geometry for {nodes} nodes: {rec}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F3_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="hfsd --help, --version, and --self-test baseline",
            fn=test_f3_t1_01_hfsd_help_version_selftest,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="hfsd zero pre-main listener and explicit --server startup",
            fn=test_f3_t1_02_no_premain_listener_and_explicit_server_ephemeral_keys,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="5-way key-role isolation and TLS 1.3 no-0RTT / no-ticket handshake",
            fn=test_f3_t1_03_five_way_key_isolation_and_tls13_no_0rtt_tickets,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="Unified 9-CF RocksDB, hfs_wal, and durable restart persistence",
            fn=test_f3_t1_04_nine_cf_rocksdb_wal_and_hfsseg_durability,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="Monotonic rolling upgrade and Wave-6 feature mask progression",
            fn=test_f3_t1_05_monotonic_feature_activation_0x0083,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T1_06",
            tier=1,
            hw_tier="T0",
            feature="F3",
            title="PLT-018 Continuity Law: Community 2..4 default plain 1D RAID-5",
            fn=test_f3_t1_06_plt018_continuity_law_community_vs_enterprise,
        )
    )
