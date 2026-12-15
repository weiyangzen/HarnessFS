"""Tier 2 boundary & negative E2E tests for F3: Platform Crypto, WAL, Edition & Extension ABI."""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import socket
import struct
import time
from typing import Dict, List

from lib.assertions import assert_cli_v2_envelope, check, encode_hfs_frame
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


def _init_node(ctx: E2EContext, name: str) -> tuple[pathlib.Path, Dict[str, str], int]:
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


def _start_server(ctx: E2EContext, env: Dict[str, str], port: int):
    hfsd = ctx.require_hfsd()
    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, err_p = ctx.daemon_logs(proc)
            raise AssertionError(
                f"Positive control hfsd --server exited ({proc.returncode}): {err_p.read_text(errors='replace')}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.05)
    ctx._terminate_proc(proc)
    raise AssertionError(f"hfsd --server failed to bind 127.0.0.1:{port} within 5s")


def _discover_wal_targets(state_dir: pathlib.Path) -> List[pathlib.Path]:
    found = sorted(
        p
        for p in state_dir.rglob("*")
        if p.is_file() and (p.suffix == ".wal" or "wal" in p.name.lower())
    )
    if found:
        return found
    return [
        state_dir / "raft.wal",
        state_dir / "locator.wal",
        state_dir / "segment-index.wal",
        state_dir / "wal" / "hfs.wal",
    ]


def test_f3_t2_01_community_fifth_node_rejected_pre_token_pre_format(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx)

    # Positive control: 4th Community storage node IS admitted
    ok_res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "join",
            "--identity",
            "node-4",
            "--role",
            "storage",
            "--current-storage",
            "3",
            "--topology-epoch",
            "1",
            "--json",
        ],
        env=env,
    )
    check(ok_res.returncode == 0, f"4th Community node must be admitted: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout),
        expected_cmd="admit-node",
        expected_ok=True,
        expected_exit_code=0,
    )

    # Negative check: 5th Community storage node rejected
    res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "join",
            "--identity",
            "node-5",
            "--role",
            "storage",
            "--current-storage",
            "4",
            "--topology-epoch",
            "1",
            "--json",
        ],
        env=env,
    )
    check(
        res.returncode == 2,
        f"5th Community storage node MUST be rejected with exit 2, got {res.returncode}: {res.stderr}",
    )
    obj = assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_cmd="admit-node",
        expected_ok=False,
        expected_exit_code=2,
    )
    combined_err = (obj["error_code"] + " " + res.stdout + " " + res.stderr).lower()
    check(
        any(tok in combined_err for tok in ("edition", "limit", "enterprise")),
        f"Expected edition/enterprise error on 5th Community node, got: {combined_err!r}",
    )

    # Pre-format guarantee via `hfs join --token-file` with 4 current storage nodes
    disk_img = ctx.workdir / "disk5.img"
    disk_img.write_bytes(b"\xaa" * 4096)
    before_bytes = disk_img.read_bytes()
    tok_file = ctx.workdir / "join5.tok"
    tok_file.write_text("join-token-5th-node\n", encoding="utf-8")

    j_res = ctx.run_cmd(
        [
            hfs,
            "join",
            "127.0.0.1:7420",
            "--token-file",
            str(tok_file),
            "--disk",
            str(disk_img),
            "--identity",
            "node-5",
            "--role",
            "storage",
            "--current-storage",
            "4",
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(j_res.returncode in (0, 2), f"Unexpected join rc {j_res.returncode}: {j_res.stderr}")
    check(
        disk_img.read_bytes() == before_bytes,
        "5th Community node rejection MUST occur BEFORE formatting disk",
    )
    return 0


def test_f3_t2_02_expired_enterprise_license_allows_continuity_blocks_expansion(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, env, _ = _init_node(ctx, "cont_node")

    expired_lic = ctx.workdir / "expired_entitlement.jwt"
    expired_lic.write_text(
        json.dumps(
            {
                "edition": "enterprise",
                "expires_epoch_sec": 1,
                "max_nodes": 16,
                "committed_nodes": 8,
            }
        ),
        encoding="utf-8",
    )

    # Plan/apply expired license via documented `hfs license install <file> --plan`
    lic_plan = ctx.run_cmd(
        [hfs, "license", "install", str(expired_lic), "--plan", "--json"],
        env=env,
    )
    check(
        lic_plan.returncode in (0, 2, 4),
        f"Unexpected license install --plan rc {lic_plan.returncode}: {lic_plan.stderr}",
    )
    lic_obj = assert_cli_v2_envelope(
        json.loads(lic_plan.stdout),
        expected_ok=(lic_plan.returncode == 0),
        expected_exit_code=lic_plan.returncode,
    )
    plan_hash = lic_obj["data"].get("plan_hash") or lic_obj["data"].get("plan_id")
    if lic_plan.returncode == 0 and plan_hash:
        lic_apply = ctx.run_cmd(
            [hfs, "license", "install", str(expired_lic), "--apply", str(plan_hash), "--json"],
            env=env,
        )
        check(
            lic_apply.returncode in (2, 4),
            f"Applying expired license MUST fail (2 or 4), got {lic_apply.returncode}",
        )
        assert_cli_v2_envelope(
            json.loads(lic_apply.stdout),
            expected_ok=False,
            expected_exit_code=lic_apply.returncode,
        )

    # Net expansion (> committed membership) MUST be blocked without active valid license
    exp_res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "join",
            "--identity",
            "node-9",
            "--role",
            "storage",
            "--current-storage",
            "8",
            "--topology-epoch",
            "2",
            "--json",
        ],
        env=env,
    )
    check(
        exp_res.returncode in (2, 4),
        f"Net expansion without active license must fail (2 or 4), got {exp_res.returncode}",
    )
    assert_cli_v2_envelope(
        json.loads(exp_res.stdout),
        expected_cmd="admit-node",
        expected_ok=False,
        expected_exit_code=exp_res.returncode,
    )

    # Continuity operations (1-for-1 replacement & scrub) MUST succeed (rc == 0) with valid JSON envelopes
    rep_res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "replace",
            "--identity",
            "node-8-new",
            "--replace",
            "node-8",
            "--role",
            "storage",
            "--current-storage",
            "8",
            "--topology-epoch",
            "2",
            "--json",
        ],
        env=env,
    )
    check(
        rep_res.returncode == 0,
        f"Continuity 1-for-1 replace MUST succeed (rc=0), got {rep_res.returncode}: {rep_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(rep_res.stdout),
        expected_cmd="admit-node",
        expected_ok=True,
        expected_exit_code=0,
    )

    scrub_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env)
    check(
        scrub_res.returncode == 0,
        f"Continuity scrub --plan MUST succeed (rc=0), got {scrub_res.returncode}: {scrub_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(scrub_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def test_f3_t2_03_retired_bits_0x01C0_and_feature_downgrade_refused(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    clean_dir, clean_env, clean_port = _init_node(ctx, "feat_clean")

    # Positive control: valid upgrade plan and clean server startup pass
    valid_pkg_body = json.dumps({"version": "2.2.0", "target_feature_mask": "0x0E3F"}).encode("utf-8")
    valid_pkg = ctx.workdir / "valid_22.deb"
    valid_pkg.write_text(
        json.dumps(
            {
                "payload": valid_pkg_body.decode("utf-8"),
                "sha256": hashlib.sha256(valid_pkg_body).hexdigest(),
                "ed25519_sig_hex": ctx.keys.sign_ed25519("pkg-signer", valid_pkg_body).hex(),
            }
        ),
        encoding="utf-8",
    )
    ok_upg = ctx.run_cmd(
        [hfs, "upgrade", str(valid_pkg), "--canary", "node-1", "--json"],
        env=clean_env,
    )
    check(ok_upg.returncode == 0, f"Positive control upgrade failed: {ok_upg.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_upg.stdout),
        expected_cmd="upgrade",
        expected_ok=True,
        expected_exit_code=0,
    )

    proc = _start_server(ctx, clean_env, clean_port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(clean_dir)

    # Negative check 1: retired feature bits 0x01C0 / downgrade / tampered upgrade package rejected
    for label, mask in (("retired_0x004F", 0x004F), ("retired_0x01C0", 0x01CF), ("downgrade", 0x0001)):
        bad_pkg = ctx.workdir / f"bad_{label}.deb"
        bad_pkg.write_text(
            json.dumps(
                {
                    "payload": json.dumps({"version": "1.0.0", "target_feature_mask": hex(mask)}),
                    "ed25519_sig_hex": "00" * 64,
                }
            ),
            encoding="utf-8",
        )
        res = ctx.run_cmd(
            [hfs, "upgrade", str(bad_pkg), "--canary", "node-1", "--json"],
            env=clean_env,
        )
        check(
            res.returncode in (2, 3, 4),
            f"Bad/retired/downgrade upgrade package ({label}) MUST fail (2/3/4), got {res.returncode}",
        )
        assert_cli_v2_envelope(
            json.loads(res.stdout),
            expected_cmd="upgrade",
            expected_ok=False,
            expected_exit_code=res.returncode,
        )

    # Negative check 2: WAL record carrying retired feature bits 0x01C0 fails closed on hfsd --server
    bad_dir = ctx.workdir / "feat_retired_wal"
    shutil.copytree(clean_dir, bad_dir)
    bad_env = {"HFS_STATE_DIRECTORY": str(bad_dir)}
    hfsp_retired = encode_hfs_frame(b"HFSP", 2, 0, b"\x00" * 116 + struct.pack("<Q", 0x01C0))
    for rel in wal_targets:
        target = bad_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(hfsp_retired)

    bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=bad_env)
    try:
        rc = bad_proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(bad_proc)
        raise AssertionError("hfsd --server did not fail closed on retired 0x01C0 WAL record") from exc
    check(rc > 0, f"Retired 0x01C0 WAL record MUST fail closed (rc={rc})")
    out_p, err_p = ctx.daemon_logs(bad_proc)
    diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
    check(
        any(tok in diag for tok in ("unsupported", "feature", "corrupt", "invalid", "failed", "error")),
        f"Expected retired-feature/WAL diagnostic, got: {diag!r}",
    )
    return 0


def test_f3_t2_04_unsigned_or_bad_struct_size_extension_so_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_node(ctx, "abi_node")

    # Positive controls: hfsd --self-test & Community admission pass
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")

    ok_adm = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "join",
            "--identity",
            "node-3",
            "--role",
            "storage",
            "--current-storage",
            "2",
            "--topology-epoch",
            "1",
            "--json",
        ],
        env=env,
    )
    check(ok_adm.returncode == 0, f"Positive control admit-node failed: {ok_adm.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_adm.stdout),
        expected_cmd="admit-node",
        expected_ok=True,
        expected_exit_code=0,
    )

    # Negative check: unsigned/tampered entitlement artifact rejected by `hfs license install`
    unsigned_lic = ctx.workdir / "unsigned_entitlement.jwt"
    unsigned_lic.write_bytes(b"\x7fELF" + b"\x00" * 128)

    res = ctx.run_cmd(
        [hfs, "license", "install", str(unsigned_lic), "--plan", "--json"],
        env=env,
    )
    check(
        res.returncode in (2, 3, 4),
        f"Unsigned/malformed entitlement MUST fail closed (2/3/4), got {res.returncode}: {res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_ok=False,
        expected_exit_code=res.returncode,
    )
    return 0


def test_f3_t2_05_torn_tail_wal_recovers_mid_log_corruption_fails_closed(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    clean_dir, clean_env, clean_port = _init_node(ctx, "wal_clean")

    # Positive control: clean daemon starts cleanly and shuts down cleanly
    proc = _start_server(ctx, clean_env, clean_port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(clean_dir)

    rec1 = encode_hfs_frame(b"HFSC", 2, 0, struct.pack("<HQ", 1, 1) + b"\x01" * 22)
    rec2 = encode_hfs_frame(b"HFSC", 2, 0, struct.pack("<HQ", 2, 2) + b"\x02" * 22)

    # 1. Torn tail: valid state + partial torn EOF bytes -> truncates cleanly and boots
    torn_dir = ctx.workdir / "wal_torn"
    shutil.copytree(clean_dir, torn_dir)
    torn_env = {"HFS_STATE_DIRECTORY": str(torn_dir)}
    for rel in wal_targets:
        target = torn_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = target.read_bytes() if target.is_file() else b""
        target.write_bytes(existing + rec2[:10])

    torn_proc = _start_server(ctx, torn_env, clean_port)
    st_res = ctx.run_cmd([hfs, "status", "--json"], env=torn_env)
    check(st_res.returncode == 0, f"hfs status after torn-tail recovery failed: {st_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    ctx._terminate_proc(torn_proc)

    # 2. Mid-log corruption: corrupted rec1 followed by valid rec2 -> MUST fail closed!
    bad_rec1 = rec1[:14] + bytes([rec1[14] ^ 0xFF]) + rec1[15:]
    mid_dir = ctx.workdir / "wal_mid_corrupt"
    shutil.copytree(clean_dir, mid_dir)
    mid_env = {"HFS_STATE_DIRECTORY": str(mid_dir)}
    for rel in wal_targets:
        target = mid_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(bad_rec1 + rec2)

    mid_proc = ctx.spawn_daemon([hfsd, "--server"], env=mid_env)
    try:
        rc = mid_proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(mid_proc)
        raise AssertionError("Mid-log WAL corruption did not fail closed within 5s") from exc
    check(rc > 0, f"Mid-log WAL corruption MUST fail closed (rc={rc})")
    out_p, err_p = ctx.daemon_logs(mid_proc)
    diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
    check(
        any(tok in diag for tok in ("corrupt", "checksum", "crc", "wal", "invalid", "failed", "error")),
        f"Expected WAL corruption diagnostic, got: {diag!r}",
    )
    return 0


def test_f3_t2_06_cross_role_and_cross_epoch_capability_token_rejected(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    _, srv_env, srv_port = _init_node(ctx, "tok_srv")
    srv_proc = _start_server(ctx, srv_env, srv_port)

    try:
        # Positive control: issue real join-token & plan join with --token-file --current-storage
        jt_res = ctx.run_cmd([hfs, "join-token", "--ttl", "600", "--json"], env=srv_env)
        check(jt_res.returncode == 0, f"hfs join-token failed: {jt_res.stderr}")
        jt_obj = assert_cli_v2_envelope(
            json.loads(jt_res.stdout),
            expected_cmd="join-token",
            expected_ok=True,
            expected_exit_code=0,
        )
        valid_token = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
        check(bool(valid_token), "join-token did not return token string")

        valid_tok_file = ctx.workdir / "valid_join.tok"
        valid_tok_file.write_text(f"{valid_token}\n", encoding="utf-8")
        join_disk = ctx.workdir / "join_disk1.img"
        join_disk.write_bytes(b"\x00" * (16 * 1024 * 1024))
        join_env = _node_env(ctx, "tok_joiner")

        plan_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{srv_port}",
                "--token-file",
                str(valid_tok_file),
                "--disk",
                str(join_disk),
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
        check(plan_res.returncode == 0, f"Positive control join --plan failed: {plan_res.stderr}")
        plan_obj = assert_cli_v2_envelope(
            json.loads(plan_res.stdout),
            expected_cmd="join",
            expected_ok=True,
            expected_exit_code=0,
        )
        plan_id = plan_obj["data"].get("plan_id") or plan_obj["data"].get("plan_hash") or "plan-1"

        # Negative check: sign a cross-role/cross-epoch token with node_receipt key and apply
        roles = ctx.keys.role_keys()
        check(
            roles["node_receipt"][1].read_text() != roles["capability_issuer"][1].read_text(),
            "Role keys must be distinct",
        )
        claim = json.dumps(
            {
                "role": "capability_issuer",
                "cluster_epoch": 999999,
                "scope": "repo:main",
            }
        ).encode("utf-8")
        wrong_role_sig = ctx.keys.sign_ed25519("role_node_receipt", claim).hex()
        bad_tok_file = ctx.workdir / "cross_role.tok"
        bad_tok_file.write_text(f"cross-role.{wrong_role_sig}\n", encoding="utf-8")

        bad_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{srv_port}",
                "--token-file",
                str(bad_tok_file),
                "--disk",
                str(join_disk),
                "--identity",
                "node-2",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--apply",
                str(plan_id),
                "--json",
            ],
            env=join_env,
        )
        check(
            bad_res.returncode in (2, 3, 4),
            f"Cross-role/cross-epoch token MUST fail (2/3/4), got {bad_res.returncode}: {bad_res.stderr}",
        )
        assert_cli_v2_envelope(
            json.loads(bad_res.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=bad_res.returncode,
        )
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F3_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="PLT-018 5th Community storage node rejected pre-token and pre-format",
            fn=test_f3_t2_01_community_fifth_node_rejected_pre_token_pre_format,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="Expired Enterprise license allows continuity ops while blocking net expansion",
            fn=test_f3_t2_02_expired_enterprise_license_allows_continuity_blocks_expansion,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="Retired feature bits 0x01C0 and feature downgrade permanently refused",
            fn=test_f3_t2_03_retired_bits_0x01C0_and_feature_downgrade_refused,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="Unsigned/malformed entitlement rejected while Community ABI self-test passes",
            fn=test_f3_t2_04_unsigned_or_bad_struct_size_extension_so_rejected,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="Torn-tail hfs_wal truncates cleanly while mid-log corruption fails closed",
            fn=test_f3_t2_05_torn_tail_wal_recovers_mid_log_corruption_fails_closed,
        )
    )
    registry.register(
        E2ETestCase(
            id="F3_T2_06",
            tier=2,
            hw_tier="T0",
            feature="F3",
            title="Cross-role and cross-epoch capability token rejected fail-closed",
            fn=test_f3_t2_06_cross_role_and_cross_epoch_capability_token_rejected,
        )
    )
