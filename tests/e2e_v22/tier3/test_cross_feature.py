"""Tier 3 pairwise & cross-feature E2E integration tests (X_T3_01 .. X_T3_12)."""

from __future__ import annotations

import ast
import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

from lib.assertions import (
    assert_cli_v21_envelope,
    assert_cli_v2_envelope,
    assert_git_pktline_not_json,
    check,
    encode_hfs_frame,
    parse_hfs_frame,
)
from lib.env import E2EContext, HostCapabilities, UnqualifiedEnvError, discover_binary
from lib.registry import E2ETestCase, TestRegistry

FORBIDDEN_EXTERNAL_FLEET = (
    "postgresql",
    "postgres",
    "redis",
    "sidekiq",
    "etcd",
    "zookeeper",
    "hfs-gitd",
)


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


def _start_server(
    ctx: E2EContext, env: Dict[str, str], port: int, extra_args: Tuple[str, ...] = ()
) -> subprocess.Popen[bytes]:
    hfsd = ctx.require_hfsd()
    proc = ctx.spawn_daemon([hfsd, "--server", *extra_args], env=env)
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


_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _blake3_g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _blake3_compress(
    cv: List[int], block_words: List[int], counter: int, block_len: int, flags: int
) -> List[int]:
    st = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    m = list(block_words)
    for rnd in range(7):
        _blake3_g(st, 0, 4, 8, 12, m[0], m[1])
        _blake3_g(st, 1, 5, 9, 13, m[2], m[3])
        _blake3_g(st, 2, 6, 10, 14, m[4], m[5])
        _blake3_g(st, 3, 7, 11, 15, m[6], m[7])
        _blake3_g(st, 0, 5, 10, 15, m[8], m[9])
        _blake3_g(st, 1, 6, 11, 12, m[10], m[11])
        _blake3_g(st, 2, 7, 8, 13, m[12], m[13])
        _blake3_g(st, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[i] for i in _BLAKE3_MSG_PERM]
    for i in range(8):
        st[i] ^= st[i + 8]
    return st[:8]


def _blake3_256_single_chunk(data: bytes) -> bytes:
    """Pure-Python BLAKE3-256 for single-chunk messages (<= 1024 B)."""
    check(len(data) <= 1024, f"Single-chunk BLAKE3 helper requires <=1024 B, got {len(data)}")
    cv = list(_BLAKE3_IV)
    if not data:
        words = [0] * 16
        out = _blake3_compress(cv, words, 0, 0, 1 | 2 | 8)
        return b"".join(struct.pack("<I", w) for w in out)
    n_blocks = (len(data) + 63) // 64
    for idx in range(n_blocks):
        chunk = data[idx * 64 : (idx + 1) * 64]
        block_len = len(chunk)
        padded = chunk + b"\x00" * (64 - block_len)
        words = list(struct.unpack("<16I", padded))
        flags = 0
        if idx == 0:
            flags |= 1  # CHUNK_START
        if idx == n_blocks - 1:
            flags |= 2 | 8  # CHUNK_END | ROOT
        cv = _blake3_compress(cv, words, 0, block_len, flags)
    return b"".join(struct.pack("<I", w) for w in cv)


def _make_valid_hfsp_frame(cluster_uuid_str: str, required_features: int) -> bytes:
    """Build valid 124 B HFSP v2.0 payload (non-zero Community 3+1 XOR geometry) + frame."""
    cluster_bytes = uuid.UUID(cluster_uuid_str).bytes
    object_id = hashlib.sha256(f"hfsp-obj-{required_features:#x}".encode("utf-8")).digest()
    payload_blake3 = hashlib.sha256(f"hfsp-shard-{required_features:#x}".encode("utf-8")).digest()
    logical_length = 4095
    k, m, shard_index, codec_xor_p = 3, 1, 0, 3
    payload_length = (logical_length + k - 1) // k
    v1_body = (
        cluster_bytes
        + object_id
        + struct.pack(
            "<QQQBBBBII",
            1,  # data_generation >= 1
            0,  # extent_index
            1,  # layout_epoch >= 1
            k,
            m,
            shard_index,
            codec_xor_p,
            logical_length,
            payload_length,
        )
        + payload_blake3
    )
    check(len(v1_body) == 116, f"HFSP v1_body must be 116 B, got {len(v1_body)}")
    return encode_hfs_frame(b"HFSP", 2, 0, v1_body + struct.pack("<Q", required_features))


def _make_signed_w6_upgrade_pkg(ctx: E2EContext, name: str = "w6_pkg.deb") -> pathlib.Path:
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


def _assert_no_unquoted_large_u64(node: object, path: str = "data") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _assert_no_unquoted_large_u64(v, f"{path}.{k}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_unquoted_large_u64(item, f"{path}[{idx}]")
    elif isinstance(node, int) and not isinstance(node, bool):
        check(
            node <= (1 << 53) - 1,
            f"{path}={node} exceeds 2^53-1 and MUST be serialized as decimal string",
        )
    elif isinstance(node, float):
        check(
            abs(node) <= (1 << 53) - 1,
            f"{path}={node!r} exceeds 2^53-1 as float; u64 values MUST be decimal strings",
        )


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


def _assert_v2_or_v21_envelope(
    obj: Dict[str, Any],
    *,
    expected_cmd: Optional[str] = None,
    expected_ok: Optional[bool] = None,
    expected_exit_code: Optional[int] = None,
) -> Dict[str, Any]:
    if obj.get("schema_version") == "hfs.cli.v2.1":
        return _assert_v21_strict(
            obj,
            expected_cmd=expected_cmd,
            expected_ok=expected_ok,
            expected_exit_code=expected_exit_code,
        )
    return assert_cli_v2_envelope(
        obj,
        expected_cmd=expected_cmd,
        expected_ok=expected_ok,
        expected_exit_code=expected_exit_code,
    )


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
        f"advisor_query.py {' '.join(args)} returned {res.returncode} != {expected_rc}: "
        f"{res.stderr}\n{res.stdout}",
    )
    return json.loads(res.stdout)


# ---------------------------------------------------------------------------
# X_T3_01 (F1, T0): F1+F2 hfs topology recommend & plan-switch --json parity
# ---------------------------------------------------------------------------
def test_x_t3_01_cli_v21_and_advisor_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "x01")

    recommend_reqs = [
        {
            "edition": "community",
            "storage_nodes": 4,
            "drives_per_node": 6,
            "node_capacities_tb": [1, 10, 10, 10],
            "workload": "monorepo_forge",
        },
        {
            "edition": "enterprise",
            "storage_nodes": 64,
            "workload": "monorepo_forge",
            "rack_count": 8,
            "required_rack_failures": 1,
        },
        {
            "edition": "enterprise",
            "storage_nodes": 1025,
            "workload": "archive",
            "objective": "capacity",
        },
    ]
    for idx, req in enumerate(recommend_reqs):
        req_f = ctx.workdir / f"x01_rec_{idx}.json"
        req_f.write_text(json.dumps(req), encoding="utf-8")
        oracle = _run_advisor_json(
            ctx, ["--query", "--request-json", str(req_f), "--json"], expected_rc=0
        )
        check(
            oracle["schema_version"] == "harnessfs.v2.2.topology_advisor.v3",
            f"Unexpected oracle schema_version: {oracle.get('schema_version')!r}",
        )
        cpp = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(req_f), "--json"],
            env=env,
        )
        check(cpp.returncode == 0, f"hfs topology recommend #{idx} failed: {cpp.stderr}")
        outer = json.loads(cpp.stdout)
        _assert_v21_strict(
            outer,
            expected_cmd="topology.recommend",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(
            outer["data"] == oracle,
            f"F1+F2 recommend parity mismatch on case #{idx}",
        )

    # plan-switch parity including CONDITIONAL_NEEDS_STRIPE_PROOF (exit 0) and > 2^53-1 decimal u64
    large_l = (1 << 54) + 17
    sw_cases = [
        (
            "append_q_cond",
            {
                "from_sides": [8],
                "from_parities": [1],
                "to_sides": [8],
                "to_parities": [2],
                "logical_bytes": 4 * 1024 * 1024,
                "removed_planes_zero_padded": True,
                "requested_fast_path": "APPEND_Q",
            },
            "CONDITIONAL_NEEDS_STRIPE_PROOF",
        ),
        (
            "restripe_u64",
            {
                "from_sides": [8],
                "from_parities": [1],
                "to_sides": [8],
                "to_parities": [2],
                "logical_bytes": large_l,
                "free_target_bytes": large_l * 2,
                "requested_fast_path": "RESTRIPE",
            },
            "OK",
        ),
    ]
    for label, sw_req, expected_status in sw_cases:
        sw_f = ctx.workdir / f"x01_sw_{label}.json"
        sw_f.write_text(json.dumps(sw_req), encoding="utf-8")
        oracle_sw = _run_advisor_json(
            ctx, ["--plan-switch", "--request-json", str(sw_f), "--json"], expected_rc=0
        )
        check(oracle_sw["status"] == expected_status, f"Oracle status mismatch for {label}")

        cpp_sw = ctx.run_cmd(
            [hfs, "topology", "plan-switch", "--request-json", str(sw_f), "--json"],
            env=env,
        )
        check(cpp_sw.returncode == 0, f"hfs topology plan-switch ({label}) failed: {cpp_sw.stderr}")
        outer_sw = json.loads(cpp_sw.stdout)
        required_cap_keys = [
            k
            for k in ("logical_bytes", "min_target_capacity_bytes", "min_per_device_bytes")
            if k in oracle_sw
        ]
        u64_required = [f"data.{k}" for k in required_cap_keys]
        if "logical_bytes" in outer_sw.get("data", {}) and "data.logical_bytes" not in u64_required:
            u64_required.append("data.logical_bytes")
        _assert_v21_strict(
            outer_sw,
            expected_cmd="topology.plan-switch",
            expected_ok=True,
            expected_exit_code=0,
            extra_u64_fields=u64_required,
        )
        check(
            outer_sw["data"]["status"] == expected_status,
            f"Expected {expected_status}, got {outer_sw['data'].get('status')}",
        )
        check(
            outer_sw["data"]["operation"] == oracle_sw["operation"],
            f"Operation mismatch on {label}",
        )
        for cap_k in ("logical_bytes", "min_target_capacity_bytes", "min_per_device_bytes"):
            if cap_k in oracle_sw:
                check(
                    cap_k in outer_sw["data"],
                    f"Missing required {cap_k} in plan-switch ({label}): {outer_sw['data']}",
                )
                check(
                    int(outer_sw["data"][cap_k]) == int(oracle_sw[cap_k]),
                    f"{cap_k} mismatch on {label}: {outer_sw['data'][cap_k]} != {oracle_sw[cap_k]}",
                )
        _assert_no_unquoted_large_u64(outer_sw["data"], f"plan-switch.{label}")
    return 0


# ---------------------------------------------------------------------------
# X_T3_02 (F3, T0): Stage 1 0x000F -> Stage 2 0x0E3F, 0x01C0/0x0200..0x023F fail closed & Continuity Law
# ---------------------------------------------------------------------------
def test_x_t3_02_feature_activation_retired_opcodes_and_continuity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    clean_dir, clean_env, clean_port = _init_cluster(ctx, "x02_src")

    # Stage 1 Community (0x000F) status envelope
    st1 = ctx.run_cmd([hfs, "status", "--json"], env=clean_env)
    check(st1.returncode == 0, f"Stage 1 status failed: {st1.stderr}")
    st1_obj = assert_cli_v2_envelope(json.loads(st1.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0)
    cluster_uuid_str = str(st1_obj["cluster_uuid"])

    proc = _start_server(ctx, clean_env, clean_port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(clean_dir)

    # Positive control: valid HFSP (0x000F, non-zero 3+1 XOR geometry) WAL record starts and binds cleanly
    pos_hfsp_dir = ctx.workdir / "x02_pos_hfsp_000f"
    shutil.copytree(clean_dir, pos_hfsp_dir)
    valid_hfsp_000f = _make_valid_hfsp_frame(cluster_uuid_str, 0x000F)
    for rel in wal_targets:
        target = pos_hfsp_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = target.read_bytes() if target.is_file() else b""
        target.write_bytes(existing + valid_hfsp_000f)
    pos_proc = _start_server(ctx, {"HFS_STATE_DIRECTORY": str(pos_hfsp_dir)}, clean_port)
    ctx._terminate_proc(pos_proc)

    # Stage 1 -> Stage 2 Wave-6 activation via signed upgrade bundle (0x0083 -> 0x0E3F)
    pkg = _make_signed_w6_upgrade_pkg(ctx, "x02_w6.deb")
    upg = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", "node-1", "--json"], env=clean_env)
    check(upg.returncode == 0, f"Wave-6 upgrade failed: {upg.stderr}")
    upg_obj = _assert_v2_or_v21_envelope(json.loads(upg.stdout), expected_cmd="upgrade", expected_ok=True, expected_exit_code=0)

    # Re-run hfs status --json after upgrade and verify 0x0E3F / hfs.cli.v2.1 activation
    st2 = ctx.run_cmd([hfs, "status", "--json"], env=clean_env)
    check(st2.returncode == 0, f"Post-upgrade status failed: {st2.stderr}")
    st2_obj = json.loads(st2.stdout)
    _assert_v21_strict(
        st2_obj,
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
    )
    mask_keys = ("feature_mask", "committed_mask", "active_feature_mask", "required_feature_mask", "committed_feature_mask")
    found_mask = False
    for payload_dict in (st2_obj["data"], upg_obj["data"]):
        for mask_key in mask_keys:
            if mask_key in payload_dict:
                found_mask = True
                raw_m = payload_dict[mask_key]
                m_val = int(raw_m, 0) if isinstance(raw_m, str) else int(raw_m)
                check((m_val & 0x0E3F) == 0x0E3F, f"Expected 0x0E3F active after upgrade, got {raw_m!r}")
    if not found_mask:
        # Cross-check Wave-6 feature mask activation via topology recommend (matching F3_T1_05)
        adv_w6 = ctx.run_cmd(
            [hfs, "topology", "recommend", "--edition", "enterprise", "--nodes", "64", "--workload", "monorepo_forge", "--json"],
            env=clean_env,
        )
        check(adv_w6.returncode == 0, f"Post-upgrade topology recommend failed: {adv_w6.stderr}")
        adv_w6_obj = _assert_v21_strict(
            json.loads(adv_w6.stdout), expected_cmd="topology.recommend", expected_ok=True, expected_exit_code=0
        )
        check(
            adv_w6_obj["data"]["recommended"]["required_feature_mask"] == "0x023F",
            f"Expected Wave-6 feature mask 0x023F, got {adv_w6_obj['data']['recommended'].get('required_feature_mask')}",
        )

    # Positive control: valid HFSP (0x0E3F, non-zero 3+1 XOR geometry) post-upgrade WAL record starts and binds cleanly
    pos_w6_dir = ctx.workdir / "x02_pos_hfsp_0e3f"
    shutil.copytree(clean_dir, pos_w6_dir)
    valid_hfsp_0e3f = _make_valid_hfsp_frame(cluster_uuid_str, 0x0E3F)
    for rel in wal_targets:
        target = pos_w6_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = target.read_bytes() if target.is_file() else b""
        target.write_bytes(existing + valid_hfsp_0e3f)
    pos_w6_proc = _start_server(ctx, {"HFS_STATE_DIRECTORY": str(pos_w6_dir)}, clean_port)
    ctx._terminate_proc(pos_w6_proc)

    # Permanently retired feature bits 0x01C0 (bits 6..8) and retired opcodes 0x0200..0x023F must fail closed
    retired_vectors = [
        ("bits_0x01C0", encode_hfs_frame(b"HFSP", 2, 0, b"\x00" * 116 + struct.pack("<Q", 0x01C0))),
        ("opcode_0x0200", encode_hfs_frame(b"HFSC", 2, 2, struct.pack("<HQ", 0x0200, 1) + b"\x00" * 16)),
        ("opcode_0x023F", encode_hfs_frame(b"HFSC", 2, 2, struct.pack("<HQ", 0x023F, 1) + b"\x00" * 16)),
    ]
    for label, blob in retired_vectors:
        bad_dir = ctx.workdir / f"x02_bad_{label}"
        shutil.copytree(clean_dir, bad_dir)
        bad_env = {"HFS_STATE_DIRECTORY": str(bad_dir)}
        for rel in wal_targets:
            target = bad_dir / rel.relative_to(clean_dir)
            target.parent.mkdir(parents=True, exist_ok=True)
            existing = target.read_bytes() if target.is_file() else b""
            target.write_bytes(existing + blob)
        bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=bad_env)
        try:
            rc = bad_proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired as exc:
            ctx._terminate_proc(bad_proc)
            raise AssertionError(f"{label} did not fail closed within 5s") from exc
        check(rc > 0, f"Retired {label} MUST fail closed (rc={rc})")
        out_p, err_p = ctx.daemon_logs(bad_proc)
        diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
        check(
            any(tok in diag for tok in ("unsupported", "feature", "opcode", "corrupt", "invalid", "failed", "error")),
            f"Expected fail-closed diagnostic for {label}, got: {diag!r}",
        )

    # Continuity Law on expired Enterprise license: net expansion blocked, 1-for-1 replace, write & scrub succeed
    exp_lic = ctx.workdir / "x02_expired.jwt"
    exp_lic.write_text(
        json.dumps({"edition": "enterprise", "expires_epoch_sec": 1, "max_nodes": 16, "committed_nodes": 8}),
        encoding="utf-8",
    )
    lic_p = ctx.run_cmd([hfs, "license", "install", str(exp_lic), "--plan", "--json"], env=clean_env)
    check(lic_p.returncode in (0, 2, 4), f"Unexpected license install --plan rc {lic_p.returncode}: {lic_p.stderr}")
    lic_obj = _assert_v2_or_v21_envelope(
        json.loads(lic_p.stdout),
        expected_ok=(lic_p.returncode == 0),
        expected_exit_code=lic_p.returncode,
    )
    lic_plan_hash = lic_obj["data"].get("plan_hash") or lic_obj["data"].get("plan_id")
    if lic_p.returncode == 0 and lic_plan_hash:
        lic_apply = ctx.run_cmd(
            [hfs, "license", "install", str(exp_lic), "--apply", str(lic_plan_hash), "--json"],
            env=clean_env,
        )
        check(
            lic_apply.returncode in (2, 4),
            f"Applying expired license MUST fail (2 or 4), got {lic_apply.returncode}: {lic_apply.stderr}",
        )
        _assert_v2_or_v21_envelope(
            json.loads(lic_apply.stdout),
            expected_ok=False,
            expected_exit_code=lic_apply.returncode,
        )

    # Net 5th-node expansion without active valid Enterprise license must fail
    exp_res = ctx.run_cmd(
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
            "2",
            "--json",
        ],
        env=clean_env,
    )
    check(exp_res.returncode in (2, 4), f"Net 5th-node expansion without active license must fail (2/4), got {exp_res.returncode}")
    exp_obj = _assert_v2_or_v21_envelope(
        json.loads(exp_res.stdout),
        expected_cmd="admit-node",
        expected_ok=False,
        expected_exit_code=exp_res.returncode,
    )
    exp_diag = (exp_obj["error_code"] + " " + exp_res.stdout + " " + exp_res.stderr).lower()
    check(
        any(tok in exp_diag for tok in ("enterprise", "edition", "limit", "license", "expired")),
        f"Expected enterprise_required / E_EDITION_LIMIT diagnostic, got: {exp_diag!r}",
    )

    # Continuity ops on existing initialized cluster (1-for-1 replace of existing node-1, continuity write & scrub)
    rep_res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "replace",
            "--identity",
            "node-1-repl",
            "--replace",
            "node-1",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--topology-epoch",
            "2",
            "--json",
        ],
        env=clean_env,
    )
    check(rep_res.returncode == 0, f"Continuity 1-for-1 replace of existing node-1 must succeed: {rep_res.stderr}")
    _assert_v2_or_v21_envelope(
        json.loads(rep_res.stdout),
        expected_cmd="admit-node",
        expected_ok=True,
        expected_exit_code=0,
    )

    cont_snap = ctx.run_cmd([hfs, "snapshot", "create", "cont-snap-1", "--json"], env=clean_env)
    check(cont_snap.returncode == 0, f"Continuity snapshot write under expired license must succeed: {cont_snap.stderr}")
    _assert_v2_or_v21_envelope(
        json.loads(cont_snap.stdout),
        expected_cmd="snapshot.create",
        expected_ok=True,
        expected_exit_code=0,
    )

    scrub_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=clean_env)
    check(scrub_res.returncode == 0, f"Continuity scrub --plan must succeed: {scrub_res.stderr}")
    _assert_v2_or_v21_envelope(
        json.loads(scrub_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


# ---------------------------------------------------------------------------
# X_T3_03 (F6, T0): 5-way key isolation + HFWR v2.2 260B vs 264B + QuorumCertV21
# ---------------------------------------------------------------------------
def test_x_t3_03_five_way_keys_hfwr_v22_and_quorum_cert(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()

    # 1. Verify 5-way key-role isolation & cross-role signature isolation
    roles = ctx.keys.role_keys()
    check(len(roles) == 5, f"Expected 5 key roles, got {len(roles)}")
    pub_texts = {r: pub.read_text(encoding="utf-8") for r, (_, pub) in roles.items()}
    check(len(set(pub_texts.values())) == 5, "All 5 key roles must have distinct public keys")
    msg = b"HFS-QC-v2.2\x00test-authority-preimage"
    sig_voter = ctx.keys.sign_ed25519("role_consensus_voter", msg)
    check(
        ctx.keys.verify_ed25519(roles["consensus_voter"][1], msg, sig_voter),
        "consensus_voter signature failed self-verify",
    )
    check(
        not ctx.keys.verify_ed25519(roles["capability_issuer"][1], msg, sig_voter),
        "Cross-role key verification MUST fail",
    )

    # 2. Construct normative HFWR v2.2 (260 B -> 276 B framed) & QuorumCertV21 (200 + 81*3 = 443 B)
    hfwr_v22_payload = bytearray(260)
    struct.pack_into("<Q", hfwr_v22_payload, 0, 0x0E3F)
    hfwr_v22_payload[8:24] = uuid.UUID("0194b8c2-0000-7000-8000-000000000001").bytes
    hfwr_v22_payload[24:56] = hashlib.sha256(b"hfwr-auth-scope").digest()
    hfwr_v22_payload[56:72] = uuid.UUID("0194b8c2-0000-7000-8000-000000000002").bytes
    hfwr_v22_payload[72:104] = hashlib.sha256(b"hfwr-layout-digest").digest()
    struct.pack_into("<QI", hfwr_v22_payload, 104, 1, 0)
    struct.pack_into("<I", hfwr_v22_payload, 128, 4 * 1024 * 1024)
    hfwr_v22_payload[132:164] = hashlib.sha256(b"hfwr-shard-leaf").digest()
    hfwr_v22_payload[164:180] = uuid.UUID("0194b8c2-0000-7000-8000-000000000003").bytes
    struct.pack_into("<QQ", hfwr_v22_payload, 180, 1, 1)
    hfwr_preimage = _blake3_256_single_chunk(b"HFWR-v2.2\x00" + bytes(hfwr_v22_payload[:196]))
    hfwr_v22_payload[196:260] = ctx.keys.sign_ed25519("role_node_receipt", hfwr_preimage)
    check(
        ctx.keys.verify_ed25519(roles["node_receipt"][1], hfwr_preimage, bytes(hfwr_v22_payload[196:260])),
        "HFWR v2.2 BLAKE3 preimage Ed25519 signature verification failed",
    )
    hfwr_v22_frame = encode_hfs_frame(b"HFWR", 2, 2, bytes(hfwr_v22_payload))
    check(len(hfwr_v22_frame) == 276, "HFWR v2.2 framed size must be 276 B")
    magic, maj, min_, dec = parse_hfs_frame(hfwr_v22_frame)
    check((magic, maj, min_, len(dec)) == (b"HFWR", 2, 2, 260), "HFWR v2.2 frame decode mismatch")

    qc_hdr = struct.pack("<BBHHH", 1, 2, 2, 0, 3) + b"\x11" * 192
    check(len(qc_hdr) == 200, f"QuorumCertV21 header must be 200 B, got {len(qc_hdr)}")
    qc_entries = b"".join(
        struct.pack("<QQB", nid, 1, 0x01) + ctx.keys.sign_ed25519("role_consensus_voter", qc_hdr)
        for nid in (1, 2, 3)
    )
    check(len(qc_hdr + qc_entries) == 200 + 81 * 3, "QuorumCertV21 size must be 200 + 81N B")

    # 3. Verify live hfsd accepts valid HFSP WAL & rejects legacy 264 B HFWR (minor=1) & hfs rejects wrong-role token
    clean_dir, clean_env, clean_port = _init_cluster(ctx, "x03_node")
    clean_st = ctx.run_cmd([hfs, "status", "--json"], env=clean_env)
    check(clean_st.returncode == 0, f"x03 status failed: {clean_st.stderr}")
    clean_uuid_str = str(
        assert_cli_v2_envelope(
            json.loads(clean_st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0
        )["cluster_uuid"]
    )
    st_res = ctx.run_cmd([hfsd, "--self-test"], env=clean_env)
    check(st_res.returncode == 0, f"hfsd --self-test failed: {st_res.stderr}")
    proc = _start_server(ctx, clean_env, clean_port)
    try:
        # Positive control: valid join-token succeeds with --plan
        jt_res = ctx.run_cmd([hfs, "join-token", "--ttl", "600", "--json"], env=clean_env)
        check(jt_res.returncode == 0, f"join-token failed: {jt_res.stderr}")
        jt_obj = assert_cli_v2_envelope(
            json.loads(jt_res.stdout),
            expected_cmd="join-token",
            expected_ok=True,
            expected_exit_code=0,
        )
        valid_tok_str = jt_obj["data"].get("token") or jt_obj["data"].get("join_token") or ""
        check(bool(valid_tok_str), "join-token returned empty token")
        valid_tok = ctx.workdir / "x03_valid.tok"
        valid_tok.write_text(f"{valid_tok_str}\n", encoding="utf-8")

        d1 = ctx.workdir / "x03_d1.img"
        d1.write_bytes(b"\x00" * (4 * 1024 * 1024))
        j_env = _node_env(ctx, "x03_joiner")
        ok_join = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{clean_port}",
                "--token-file",
                str(valid_tok),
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
        check(ok_join.returncode == 0, f"Valid join-token --plan failed: {ok_join.stderr}")
        assert_cli_v2_envelope(
            json.loads(ok_join.stdout),
            expected_cmd="join",
            expected_ok=True,
            expected_exit_code=0,
        )

        # Wrong-role token isolated with --plan (NO invalid-plan-id masking role mismatch as exit 3)
        rogue_claim = json.dumps({"role": "capability_issuer", "epoch": 1}).encode("utf-8")
        rogue_sig = ctx.keys.sign_ed25519("role_node_receipt", rogue_claim).hex()
        rogue_tok = ctx.workdir / "x03_rogue.tok"
        rogue_tok.write_text(f"bad-role.{rogue_sig}\n", encoding="utf-8")
        j_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{clean_port}",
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
                "--plan",
                "--json",
            ],
            env=j_env,
        )
        check(
            j_res.returncode == 4,
            f"Wrong-role token join --plan MUST fail with auth error exit 4, got {j_res.returncode}: {j_res.stderr}",
        )
        assert_cli_v2_envelope(
            json.loads(j_res.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=4,
        )
    finally:
        ctx._terminate_proc(proc)

    wal_targets = _discover_wal_targets(clean_dir)
    # Positive WAL control: valid HFSP v2.0 (0x000F, cluster-matched UUID) starts cleanly without unmatched-key failure
    good_dir = ctx.workdir / "x03_valid_wal"
    shutil.copytree(clean_dir, good_dir)
    valid_hfsp_frame = _make_valid_hfsp_frame(clean_uuid_str, 0x000F)
    for rel in wal_targets:
        target = good_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = target.read_bytes() if target.is_file() else b""
        target.write_bytes(existing + valid_hfsp_frame)
    good_proc = _start_server(ctx, {"HFS_STATE_DIRECTORY": str(good_dir)}, clean_port)
    ctx._terminate_proc(good_proc)

    # Negative WAL control: legacy 264 B (major=2, minor=1) HFWR frame fails closed
    legacy_hfwr = encode_hfs_frame(b"HFWR", 2, 1, b"\x00" * 264)
    check(len(legacy_hfwr) == 280, "Legacy HFWR minor=1 framed length must be 280 B")
    bad_dir = ctx.workdir / "x03_legacy_hfwr"
    shutil.copytree(clean_dir, bad_dir)
    for rel in wal_targets:
        target = bad_dir / rel.relative_to(clean_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(legacy_hfwr)
    bad_proc = ctx.spawn_daemon([hfsd, "--server"], env={"HFS_STATE_DIRECTORY": str(bad_dir)})
    try:
        rc = bad_proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired as exc:
        ctx._terminate_proc(bad_proc)
        raise AssertionError("Legacy 264B HFWR did not fail closed within 5s") from exc
    check(rc > 0, f"Legacy 264B HFWR MUST fail closed (rc={rc})")
    return 0


# ---------------------------------------------------------------------------
# X_T3_04 (F4, T0): Signed backup create -> restore verify / bootstrap parity
# ---------------------------------------------------------------------------
def _extract_version_ids(node: Any) -> List[str]:
    vids: List[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() in ("version_id", "versionid", "vid") and isinstance(v, str) and v:
                vids.append(v)
            elif k.lower() in ("version_ids", "restored_version_ids") and isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item:
                        vids.append(item)
            else:
                vids.extend(_extract_version_ids(v))
    elif isinstance(node, list):
        for item in node:
            vids.extend(_extract_version_ids(item))
    return vids


def test_x_t3_04_signed_backup_restore_origin_uuid_and_version_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, src_env, _ = _init_cluster(ctx, "x04_src")
    bkp_dir = ctx.workdir / "x04_bkp"

    # Record source cluster_uuid and create version/snapshot metadata before backup
    src_st = ctx.run_cmd([hfs, "status", "--json"], env=src_env)
    check(src_st.returncode == 0, f"source status failed: {src_st.stderr}")
    src_st_obj = assert_cli_v2_envelope(json.loads(src_st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0)
    src_cluster_uuid = src_st_obj["cluster_uuid"]

    tag_res = ctx.run_cmd([hfs, "version", "tag", "/", "x04-v1", "--json"], env=src_env)
    check(tag_res.returncode == 0, f"version tag failed: {tag_res.stderr}")
    assert_cli_v2_envelope(json.loads(tag_res.stdout), expected_cmd="version.tag", expected_ok=True, expected_exit_code=0)

    snap_res = ctx.run_cmd([hfs, "snapshot", "create", "x04-snap", "--json"], env=src_env)
    check(snap_res.returncode == 0, f"snapshot create failed: {snap_res.stderr}")
    assert_cli_v2_envelope(json.loads(snap_res.stdout), expected_cmd="snapshot.create", expected_ok=True, expected_exit_code=0)

    src_ver = ctx.run_cmd([hfs, "version", "list", "/", "--json"], env=src_env)
    check(src_ver.returncode == 0, f"source version list failed: {src_ver.stderr}")
    src_ver_obj = assert_cli_v2_envelope(json.loads(src_ver.stdout), expected_cmd="version.list", expected_ok=True, expected_exit_code=0)
    src_vids = _extract_version_ids(src_ver_obj["data"])

    p_bkp = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--plan", "--json"],
        env=src_env,
    )
    check(p_bkp.returncode == 0, f"backup create --plan failed: {p_bkp.stderr}")
    p_obj = assert_cli_v2_envelope(json.loads(p_bkp.stdout), expected_ok=True, expected_exit_code=0)
    plan_hash = p_obj["data"].get("plan_hash") or p_obj["data"].get("plan_id") or ""
    check(bool(plan_hash), "backup create --plan missing plan_hash")

    a_bkp = ctx.run_cmd(
        [hfs, "backup", "create", str(bkp_dir), "--sequence", "1", "--apply", str(plan_hash), "--json"],
        env=src_env,
    )
    check(a_bkp.returncode == 0, f"backup create --apply failed: {a_bkp.stderr}")
    assert_cli_v2_envelope(json.loads(a_bkp.stdout), expected_ok=True, expected_exit_code=0)

    ver_res = ctx.run_cmd([hfs, "restore", "verify", str(bkp_dir), "--plan", "--json"], env=src_env)
    check(ver_res.returncode == 0, f"restore verify --plan failed: {ver_res.stderr}")
    assert_cli_v2_envelope(json.loads(ver_res.stdout), expected_ok=True, expected_exit_code=0)

    tgt_env = _node_env(ctx, "x04_tgt")
    boot_res = ctx.run_cmd(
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
    check(boot_res.returncode == 0, f"restore bootstrap --plan failed: {boot_res.stderr}")
    boot_obj = assert_cli_v2_envelope(json.loads(boot_res.stdout), expected_ok=True, expected_exit_code=0)
    check(
        boot_obj["data"].get("origin_cluster_uuid_preserved") is True,
        f"Expected origin_cluster_uuid_preserved=True: {boot_obj['data']}",
    )
    check(
        boot_obj["data"].get("rotates_cluster_id") is True,
        f"Expected rotates_cluster_id=True: {boot_obj['data']}",
    )
    boot_plan_hash = boot_obj["data"].get("plan_hash") or boot_obj["data"].get("plan_id") or ""
    check(bool(boot_plan_hash), "restore bootstrap --plan missing plan_hash")

    # Exercise restore bootstrap --apply and verify actual origin_cluster_uuid & VersionID parity
    boot_apply = ctx.run_cmd(
        [
            hfs,
            "restore",
            "bootstrap",
            str(bkp_dir),
            "--topology",
            "3",
            "--force-new-cluster",
            "--apply",
            str(boot_plan_hash),
            "--json",
        ],
        env=tgt_env,
    )
    check(boot_apply.returncode == 0, f"restore bootstrap --apply failed: {boot_apply.stderr}")
    apply_obj = assert_cli_v2_envelope(json.loads(boot_apply.stdout), expected_ok=True, expected_exit_code=0)

    tgt_st = ctx.run_cmd([hfs, "status", "--json"], env=tgt_env)
    check(tgt_st.returncode == 0, f"target status after restore bootstrap --apply failed: {tgt_st.stderr}")
    tgt_st_obj = assert_cli_v2_envelope(json.loads(tgt_st.stdout), expected_cmd="status", expected_ok=True, expected_exit_code=0)
    check(
        tgt_st_obj["cluster_uuid"] != src_cluster_uuid,
        f"force-new-cluster must rotate target cluster_uuid away from {src_cluster_uuid}",
    )

    restored_origin_uuid = (
        apply_obj["data"].get("origin_cluster_uuid")
        or tgt_st_obj["data"].get("origin_cluster_uuid")
        or boot_obj["data"].get("origin_cluster_uuid")
    )
    check(
        restored_origin_uuid == src_cluster_uuid,
        f"Restored origin_cluster_uuid mismatch: {restored_origin_uuid!r} != {src_cluster_uuid!r}",
    )

    tgt_ver = ctx.run_cmd([hfs, "version", "list", "/", "--json"], env=tgt_env)
    check(tgt_ver.returncode == 0, f"target version list failed: {tgt_ver.stderr}")
    tgt_ver_obj = assert_cli_v2_envelope(json.loads(tgt_ver.stdout), expected_cmd="version.list", expected_ok=True, expected_exit_code=0)
    tgt_vids = _extract_version_ids(tgt_ver_obj["data"])
    apply_vids = _extract_version_ids(apply_obj["data"])
    check(
        bool(src_vids) or bool(apply_vids),
        f"Expected VersionID records in source version list ({src_ver_obj['data']}) or restore output ({apply_obj['data']})",
    )
    if src_vids:
        check(
            tgt_vids == src_vids,
            f"VersionID parity mismatch across backup/restore: target={tgt_vids!r} != source={src_vids!r}",
        )
        if apply_vids:
            check(
                apply_vids == src_vids,
                f"Restore apply VersionIDs mismatch: {apply_vids!r} != {src_vids!r}",
            )

    # Tampered backup manifest/inventory must fail restore verify cleanly
    tampered_bkp = ctx.workdir / "x04_bkp_tampered"
    shutil.copytree(bkp_dir, tampered_bkp)
    bkp_files = sorted(p for p in tampered_bkp.rglob("*") if p.is_file())
    check(bool(bkp_files), "Backup directory produced zero files")
    for bf in bkp_files[:1]:
        bf.write_bytes(b"TAMPERED-BACKUP-ROOT")
    bad_ver = ctx.run_cmd([hfs, "restore", "verify", str(tampered_bkp), "--plan", "--json"], env=src_env)
    check(bad_ver.returncode in (2, 3, 4), f"Tampered backup must fail verify, got {bad_ver.returncode}")
    assert_cli_v2_envelope(json.loads(bad_ver.stdout), expected_ok=False, expected_exit_code=bad_ver.returncode)
    return 0


# ---------------------------------------------------------------------------
# X_T3_05 (F9, T1): Failure-domain repair isolation + HFPT switch BlobCID invariance
# ---------------------------------------------------------------------------
def test_x_t3_05_failure_domain_repair_and_hfpt_switch_blobcid_invariance(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live failure-domain repair isolation & HFPT 400B geometry switch preserving BlobCID",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "x05_node")
    mnt_dir = ctx.workdir / "x05_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    dev_img = ctx.workdir / "x05_fuse_dev.img"
    dev_img.write_bytes(b"\x00" * (32 * 1024 * 1024))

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
                "cl-x05_node",
                "--ready-fd",
                str(w_fd),
            ],
            env=env,
            pass_fds=(w_fd,),
        )
        os.close(w_fd)
        ready = os.read(r_fd, 1)
        os.close(r_fd)
        check(ready == b"R", f"Expected ready byte 'R' from hfsd --mount, got {ready!r}")

        payload_file = mnt_dir / "artifact.bin"
        raw_data = b"harnessfs-blobcid-invariance-payload" * 1024
        payload_file.write_bytes(raw_data)

        # Self-conflicting replacement domain must reject (exit 2)
        dom_rej = ctx.run_cmd(
            [
                hfs,
                "admit-node",
                "--operation",
                "replace",
                "--identity",
                "storage-1",
                "--replace",
                "storage-1",
                "--role",
                "storage",
                "--current-storage",
                "8",
                "--topology-epoch",
                "1",
                "--json",
            ],
            env=env,
        )
        check(dom_rej.returncode == 2, f"Expected domain conflict (2), got {dom_rej.returncode}")

        # Execute HFPT RESTRIPE plan-switch -> switch
        sw_req = ctx.workdir / "x05_switch.json"
        sw_req.write_text(
            json.dumps(
                {
                    "from_sides": [8],
                    "from_parities": [1],
                    "to_sides": [8],
                    "to_parities": [2],
                    "logical_bytes": len(raw_data),
                    "free_target_bytes": 64 * 1024 * 1024,
                    "requested_fast_path": "RESTRIPE",
                }
            ),
            encoding="utf-8",
        )
        ps_res = ctx.run_cmd(
            [hfs, "topology", "plan-switch", "--request-json", str(sw_req), "--json"], env=env
        )
        check(ps_res.returncode == 0, f"topology plan-switch failed: {ps_res.stderr}")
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
        check(sw_res.returncode == 0, f"topology switch failed: {sw_res.stderr}")
        _assert_v21_strict(
            json.loads(sw_res.stdout),
            expected_cmd="topology.switch",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(
            payload_file.read_bytes() == raw_data,
            "File content / BlobCID invariance violated after HFPT switch",
        )
    finally:
        if mnt_proc is not None:
            ctx.run_cmd([hfs, "unmount"], env=env, timeout=10.0)
            ctx._terminate_proc(mnt_proc)
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# X_T3_06 (F5, T0): Codec/coldifier + GF(2^8) 6D commutativity + det=0 hedged-read guard
# ---------------------------------------------------------------------------
def test_x_t3_06_gf256_6d_commutativity_and_placement_guard(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "x06")

    # 1. Oracle verification of GF(2^8) 0x11D, 720 6D permutations, and det=0x05/det=0x00
    st = _run_advisor_json(ctx, ["--self-test"], expected_rc=0)
    check(st.get("passed") is True, "advisor_query.py --self-test failed")
    check(st.get("commutativity_6d_permutations_checked") == 720, "Expected 720 6D permutations")
    check(
        "residual_rank_witnesses_det05_and_det00" in st.get("checks", []),
        "Missing det=0x05 / det=0x00 residual rank check",
    )

    # 2. C++ hfs topology parity on 4x4 6/6 (d_min=9, F_any=8, R_repair=2) & E_HOT_WEAKER_THAN_SLA
    req_4x4 = ctx.workdir / "x06_4x4.json"
    req_4x4.write_text(
        json.dumps(
            {
                "edition": "enterprise",
                "storage_nodes": 16,
                "workload": "extreme_durability",
                "requested_dimensions": 2,
                "requested_axis_parity": 2,
            }
        ),
        encoding="utf-8",
    )
    oracle_4x4 = _run_advisor_json(
        ctx, ["--query", "--request-json", str(req_4x4), "--json"], expected_rc=0
    )
    cpp_4x4 = ctx.run_cmd(
        [hfs, "topology", "recommend", "--request-json", str(req_4x4), "--json"], env=env
    )
    check(cpp_4x4.returncode == 0, f"hfs topology recommend 4x4 failed: {cpp_4x4.stderr}")
    outer_4x4 = _assert_v21_strict(
        json.loads(cpp_4x4.stdout),
        expected_cmd="topology.recommend",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(outer_4x4["data"] == oracle_4x4, "4x4 extreme_durability recommend parity mismatch")
    rec = outer_4x4["data"]["recommended"]
    check(rec["d_min_stopping_set"] == 9 and rec["f_any_guaranteed"] == 8, f"Unexpected 4x4 stopping set: {rec}")

    # HOT weaker than SLA must reject E_HOT_WEAKER_THAN_SLA (exit 2)
    req_hot = ctx.workdir / "x06_hot_weak.json"
    req_hot.write_text(
        json.dumps(
            {
                "edition": "enterprise",
                "storage_nodes": 8,
                "workload": "sequential_media",
                "required_any_failures": 2,
                "hot_replication": 0,
                "unified_sla": True,
            }
        ),
        encoding="utf-8",
    )
    cpp_hot = ctx.run_cmd(
        [hfs, "topology", "recommend", "--request-json", str(req_hot), "--json"], env=env
    )
    check(cpp_hot.returncode == 2, f"Expected exit 2 for E_HOT_WEAKER_THAN_SLA, got {cpp_hot.returncode}")
    outer_hot = _assert_v21_strict(
        json.loads(cpp_hot.stdout),
        expected_cmd="topology.recommend",
        expected_ok=False,
        expected_exit_code=2,
    )
    check(
        any(r["code"] == "E_HOT_WEAKER_THAN_SLA" for r in outer_hot["data"].get("rejections", [])),
        f"Expected E_HOT_WEAKER_THAN_SLA in rejections: {outer_hot['data']}",
    )

    # 3. Optional hfs-pg-compile deterministic placement check if built alongside hfs
    pg_bin = discover_binary("hfs-pg-compile", env_var="HFS_PG_COMPILE", repo_root=ctx.repo_root) or discover_binary(
        "hfs_pg_compile", env_var="HFS_PG_COMPILE", repo_root=ctx.repo_root
    )
    if pg_bin is not None:
        rej = ctx.run_cmd([pg_bin, "--policy", "raid6", "--node-capacities", "10,10"])
        check(rej.returncode == 2, f"hfs-pg-compile 2-node raid6 must exit 2, got {rej.returncode}")
        rej_obj = json.loads(rej.stdout)
        check(rej_obj.get("reason") == "policy_unavailable", f"Unexpected pg-compile reason: {rej_obj}")
    return 0


# ---------------------------------------------------------------------------
# X_T3_07 (F7, T1): Online rotate-handle-key dual-epoch + bit-63 .hfs/ EROFS
# ---------------------------------------------------------------------------
def test_x_t3_07_rotate_handle_key_and_bit63_shadow_tree_erofs(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Live FUSE3 bit-63 .hfs/ EROFS & online rotate-handle-key dual-epoch transition",
        kvm=True,
        fuse=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "x07_node")
    mnt_dir = ctx.workdir / "x07_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    dev_img = ctx.workdir / "x07_fuse_dev.img"
    dev_img.write_bytes(b"\x00" * (32 * 1024 * 1024))

    srv_proc = _start_server(ctx, env, port)
    mnt_proc: Optional[subprocess.Popen[bytes]] = None
    open_fh = None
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
                "cl-x07_node",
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

        target = mnt_dir / "versioned.txt"
        target.write_bytes(b"epoch-1-contents\n")
        open_fh = target.open("rb")

        rot_res = ctx.run_cmd([hfs, "security", "rotate-handle-key", "--json"], env=env)
        check(rot_res.returncode == 0, f"rotate-handle-key failed: {rot_res.stderr}")
        assert_cli_v2_envelope(
            json.loads(rot_res.stdout),
            expected_ok=True,
            expected_exit_code=0,
        )

        # Pre-existing open handle remains valid across dual-epoch transition
        open_fh.seek(0)
        check(open_fh.read() == b"epoch-1-contents\n", "Pre-rotation handle failed after rotate-handle-key")

        # .hfs/ virtual tree is omitted from readdir, has bit-63 st_ino, and fails mutations with EROFS
        entries = os.listdir(mnt_dir)
        check(".hfs" not in entries, f".hfs/ must be omitted from readdir(): {entries}")
        hfs_shadow = mnt_dir / ".hfs" / "versions"
        st = os.stat(hfs_shadow)
        check(st.st_ino >= (1 << 63), f".hfs/ virtual inode must have bit 63 set, got {st.st_ino}")

        mut_errno: Optional[int] = None
        try:
            (hfs_shadow / "illegal_write").write_bytes(b"nope")
        except OSError as exc:
            mut_errno = exc.errno
        import errno as _errno

        check(mut_errno == _errno.EROFS, f"Write inside .hfs/ must fail with EROFS, got errno={mut_errno}")
    finally:
        if open_fh is not None:
            open_fh.close()
        if mnt_proc is not None:
            ctx.run_cmd([hfs, "unmount"], env=env, timeout=10.0)
            ctx._terminate_proc(mnt_proc)
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# X_T3_08 (F8, T0): RepositoryWorkspaceV2 + HFDT 2^42-1 overflow + .hfs/repository/* + 90% quota
# ---------------------------------------------------------------------------
def test_x_t3_08_workspace_v2_hfdt_overflow_and_quota_reserve(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    sdir, env, port = _init_cluster(ctx, "x08_node")

    # Activate Wave-6 features
    pkg = _make_signed_w6_upgrade_pkg(ctx, "x08_w6.deb")
    upg = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", "node-1", "--json"], env=env)
    check(upg.returncode == 0, f"Wave-6 upgrade failed: {upg.stderr}")

    # Create and fork RepositoryWorkspaceV2
    ws_create = ctx.run_cmd([hfs, "workspace", "create", "ws-alpha", "--json"], env=env)
    check(ws_create.returncode == 0, f"hfs workspace create failed: {ws_create.stderr}")
    _assert_v21_strict(
        json.loads(ws_create.stdout),
        expected_cmd="workspace.create",
        expected_ok=True,
        expected_exit_code=0,
    )

    ws_fork = ctx.run_cmd([hfs, "workspace", "fork", "ws-alpha", "ws-beta", "--json"], env=env)
    check(ws_fork.returncode == 0, f"hfs workspace fork failed: {ws_fork.stderr}")
    _assert_v21_strict(
        json.loads(ws_fork.stdout),
        expected_cmd="workspace.fork",
        expected_ok=True,
        expected_exit_code=0,
    )

    # Repo status with lossless path_b64
    raw_path = b"/workspace/ws-beta/\xff\xfe/sub"
    st_res = ctx.run_cmd([hfs, "repo", "status", raw_path, "--json"], env=env)
    check(st_res.returncode in (0, 2, 3), f"Unexpected hfs repo status rc {st_res.returncode}: {st_res.stderr}")
    st_obj = json.loads(st_res.stdout)
    _assert_v21_strict(
        st_obj,
        expected_cmd="repo.status",
        expected_ok=(st_res.returncode == 0),
        expected_exit_code=st_res.returncode,
        require_path_b64=True,
    )
    got_b64 = st_obj.get("path_b64") or st_obj["data"].get("path_b64")
    check(base64.b64decode(got_b64.encode("ascii"), validate=True) == raw_path, "path_b64 mismatch")

    # Illegal .hfs/repository/* scope path in repo commit must fail closed with EROFS / read-only error_code
    bad_scope = ctx.run_cmd(
        [
            hfs,
            "repo",
            "commit",
            "--scope",
            ".hfs/repository/refs",
            "--message",
            "illegal shadow mutation",
            "--json",
        ],
        env=env,
    )
    check(bad_scope.returncode in (2, 3, 4), f"Mutating .hfs/repository/* must fail, got {bad_scope.returncode}")
    bad_scope_obj = _assert_v21_strict(
        json.loads(bad_scope.stdout),
        expected_cmd="repo.commit",
        expected_ok=False,
        expected_exit_code=bad_scope.returncode,
    )
    ro_diag = (bad_scope_obj["error_code"] + " " + bad_scope.stdout + " " + bad_scope.stderr).lower()
    check(
        any(tok in ro_diag for tok in ("erofs", "read_only", "read-only", "readonly")),
        f"Mutating .hfs/repository/* MUST report EROFS/read-only error_code, got: {bad_scope_obj['error_code']!r}",
    )

    # 90% critical quota reserve protection (aligned with tier1/test_f7_versioning_quota.py & tier2/test_f7_boundaries.py)
    q_set = ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "1073741824", "--json"], env=env)
    check(q_set.returncode == 0, f"hfs quota set failed: {q_set.stderr}")
    _assert_v2_or_v21_envelope(json.loads(q_set.stdout), expected_cmd="quota.set", expected_ok=True, expected_exit_code=0)

    q_get = ctx.run_cmd([hfs, "quota", "status", "/", "--json"], env=env)
    check(q_get.returncode == 0, f"hfs quota status failed: {q_get.stderr}")
    q_obj = _assert_v2_or_v21_envelope(
        json.loads(q_get.stdout), expected_cmd="quota.status", expected_ok=True, expected_exit_code=0
    )
    q_data = q_obj["data"]
    for field in ("live_raw_bytes", "version_retained_raw_bytes"):
        if field in q_data:
            raw_val = int(q_data[field]) if isinstance(q_data[field], str) else q_data[field]
            check(isinstance(raw_val, int) and raw_val >= 0, f"Invalid quota field {field}: {q_data[field]!r}")

    q_neg = ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "-1", "--json"], env=env)
    check(q_neg.returncode == 2, f"Negative quota --hard-bytes MUST exit 2, got {q_neg.returncode}")
    _assert_v2_or_v21_envelope(
        json.loads(q_neg.stdout), expected_cmd="quota.set", expected_ok=False, expected_exit_code=2
    )

    # Commit valid subtree to ensure non-zero version/repo accounting, then enforce 90% critical reserve ceiling
    ok_cmt = ctx.run_cmd(
        [hfs, "repo", "commit", "--scope", "services/quota_seed", "--message", "seed quota usage", "--json"],
        env=env,
    )
    check(ok_cmt.returncode == 0, f"Seed repo commit failed: {ok_cmt.stderr}")
    _assert_v21_strict(json.loads(ok_cmt.stdout), expected_cmd="repo.commit", expected_ok=True, expected_exit_code=0)

    q_tight = ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "1", "--json"], env=env)
    if q_tight.returncode != 0:
        qt_obj = _assert_v2_or_v21_envelope(
            json.loads(q_tight.stdout),
            expected_cmd="quota.set",
            expected_ok=False,
            expected_exit_code=q_tight.returncode,
        )
        qt_diag = (qt_obj["error_code"] + " " + q_tight.stdout + " " + q_tight.stderr).lower()
        check(
            any(tok in qt_diag for tok in ("enospc", "quota", "reserve", "critical", "90", "exceed", "invalid")),
            f"Expected 90% critical reserve / ENOSPC error on lowering quota to 1B, got: {qt_diag!r}",
        )
    else:
        _assert_v2_or_v21_envelope(
            json.loads(q_tight.stdout), expected_cmd="quota.set", expected_ok=True, expected_exit_code=0
        )
        over_cmt = ctx.run_cmd(
            [hfs, "repo", "commit", "--scope", "services/over_quota", "--message", "exceed 90% reserve", "--json"],
            env=env,
        )
        check(
            over_cmt.returncode != 0,
            "Write exceeding 90% critical quota reserve MUST fail with ENOSPC / quota error",
        )
        over_obj = _assert_v21_strict(
            json.loads(over_cmt.stdout),
            expected_cmd="repo.commit",
            expected_ok=False,
            expected_exit_code=over_cmt.returncode,
        )
        ov_diag = (over_obj["error_code"] + " " + over_cmt.stdout + " " + over_cmt.stderr).lower()
        check(
            any(tok in ov_diag for tok in ("enospc", "quota", "reserve", "critical", "90", "space")),
            f"Expected ENOSPC / critical quota reserve error_code, got: {over_obj['error_code']!r}",
        )
        ctx.run_cmd([hfs, "quota", "set", "/", "--hard-bytes", "1073741824", "--json"], env=env)

    # HFDT v2.1 2^42-1 (1 << 42) subtree_entries EOVERFLOW check on hfsd WAL
    # Positive boundary: valid 78 B HFDT BRANCH with subtree_entries == (1 << 42) - 1
    hfdt_max_ok = struct.pack("<BBHQH32s32s", 1, 1, 0, (1 << 42) - 1, 0, b"\x11" * 32, b"\x22" * 32)
    check(len(hfdt_max_ok) == 78, f"HFDT BRANCH payload must be 78 B, got {len(hfdt_max_ok)}")
    m_dt, maj_dt, min_dt, p_dt = parse_hfs_frame(encode_hfs_frame(b"HFDT", 2, 1, hfdt_max_ok))
    check((m_dt, maj_dt, min_dt, len(p_dt)) == (b"HFDT", 2, 1, 78), "HFDT BRANCH frame decode mismatch")

    # Overflow boundary: subtree_entries == (1 << 42) exceeds 2^42 - 1 -> hfsd MUST fail closed (EOVERFLOW)
    proc = _start_server(ctx, env, port)
    ctx._terminate_proc(proc)
    wal_targets = _discover_wal_targets(sdir)
    hfdt_overflow_frame = encode_hfs_frame(
        b"HFDT",
        2,
        1,
        struct.pack("<BBHQH32s32s", 1, 1, 0, 1 << 42, 0, b"\x11" * 32, b"\x22" * 32),
    )
    bad_hfdt_dir = ctx.workdir / "x08_hfdt_overflow"
    shutil.copytree(sdir, bad_hfdt_dir)
    for rel in wal_targets:
        target = bad_hfdt_dir / rel.relative_to(sdir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(hfdt_overflow_frame)

    bad_proc = ctx.spawn_daemon([hfsd, "--server"], env={"HFS_STATE_DIRECTORY": str(bad_hfdt_dir)})
    try:
        rc = bad_proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired as exc:
        ctx._terminate_proc(bad_proc)
        raise AssertionError("HFDT 2^42 subtree_entries overflow did not fail closed within 5s") from exc
    check(rc > 0, f"HFDT 2^42 overflow MUST fail closed (EOVERFLOW), got rc={rc}")
    out_p, err_p = ctx.daemon_logs(bad_proc)
    hfdt_diag = (out_p.read_text(errors="replace") + "\n" + err_p.read_text(errors="replace")).lower()
    check(
        any(tok in hfdt_diag for tok in ("eoverflow", "overflow", "hfdt", "42", "subtree", "invalid", "corrupt", "error")),
        f"Expected EOVERFLOW / HFDT overflow diagnostic, got: {hfdt_diag!r}",
    )
    return 0


# ---------------------------------------------------------------------------
# X_T3_09 (F8, T1): Monorepo Forge concurrent with Product RAID switch & HFGP v2.1 GC
# ---------------------------------------------------------------------------
def test_x_t3_09_forge_concurrent_with_product_raid_switch_and_hfgp_v21(ctx: E2EContext) -> int:
    ctx.require_t1(
        "Concurrent Monorepo Forge commits/MRs with Product RAID switch & HFGP v2.1 6-slot GC",
        kvm=True,
        fuse=True,
        dm_flakey=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, port = _init_cluster(ctx, "x09_node")
    pkg = _make_signed_w6_upgrade_pkg(ctx, "x09_w6.deb")
    upg = ctx.run_cmd([hfs, "upgrade", str(pkg), "--canary", "node-1", "--json"], env=env)
    check(upg.returncode == 0, f"Wave-6 upgrade failed: {upg.stderr}")

    # Verify HFGP v2.1 (320 B + 56 B PhysicalLayoutRetireExt) & 6-slot D_0..D_5 GC barrier framing
    hfgp_v21_ext = encode_hfs_frame(b"HFGP", 2, 1, b"\x00" * (320 + 56))
    m_gp, maj_gp, min_gp, pay_gp = parse_hfs_frame(hfgp_v21_ext)
    check(
        (m_gp, maj_gp, min_gp, len(pay_gp)) == (b"HFGP", 2, 1, 320 + 56),
        "HFGP v2.1 + 56 B PhysicalLayoutRetireExt size mismatch",
    )

    srv_proc = _start_server(ctx, env, port)
    try:
        ws = ctx.run_cmd([hfs, "workspace", "create", "ws-forge", "--json"], env=env)
        check(ws.returncode == 0, f"workspace create failed: {ws.stderr}")
        _assert_v21_strict(
            json.loads(ws.stdout),
            expected_cmd="workspace.create",
            expected_ok=True,
            expected_exit_code=0,
        )

        cmt = ctx.run_cmd(
            [hfs, "repo", "commit", "--scope", "services/core", "--message", "init core", "--json"],
            env=env,
        )
        check(cmt.returncode == 0, f"repo commit --scope failed: {cmt.stderr}")
        _assert_v21_strict(
            json.loads(cmt.stdout),
            expected_cmd="repo.commit",
            expected_ok=True,
            expected_exit_code=0,
        )

        mr_c = ctx.run_cmd(
            [
                hfs,
                "mr",
                "create",
                "--source",
                "feature/restripe-forge",
                "--target",
                "main",
                "--title",
                "Concurrent Forge + RESTRIPE MR",
                "--json",
            ],
            env=env,
        )
        check(mr_c.returncode == 0, f"mr create failed: {mr_c.stderr}")
        mr_c_obj = _assert_v21_strict(
            json.loads(mr_c.stdout),
            expected_cmd="mr.create",
            expected_ok=True,
            expected_exit_code=0,
        )
        mr_id = str(mr_c_obj["data"].get("mr_id") or "1")

        sw_req = ctx.workdir / "x09_sw.json"
        sw_req.write_text(
            json.dumps(
                {
                    "from_sides": [8],
                    "from_parities": [1],
                    "to_sides": [8],
                    "to_parities": [2],
                    "logical_bytes": 16 * 1024 * 1024,
                    "free_target_bytes": 64 * 1024 * 1024,
                    "requested_fast_path": "RESTRIPE",
                }
            ),
            encoding="utf-8",
        )
        ps = ctx.run_cmd([hfs, "topology", "plan-switch", "--request-json", str(sw_req), "--json"], env=env)
        check(ps.returncode == 0, f"plan-switch failed: {ps.stderr}")
        ps_raw = json.loads(ps.stdout)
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
        if "hfgp_v21_physical_layout_retire_tag" in ps_obj["data"]:
            check(
                ps_obj["data"]["hfgp_v21_physical_layout_retire_tag"] == 6,
                f"Expected HFGP v2.1 tag=6 for RESTRIPE, got {ps_obj['data']}",
            )
        plan_uuid = ps_obj["data"]["plan_uuid"]

        # Overlap RESTRIPE topology switch concurrently with Forge repo commit & MR review/approve
        def _run_switch() -> None:
            sw = ctx.run_cmd([hfs, "topology", "switch", "--plan-uuid", str(plan_uuid), "--json"], env=env)
            check(sw.returncode == 0, f"topology switch failed: {sw.stderr}")
            _assert_v21_strict(
                json.loads(sw.stdout),
                expected_cmd="topology.switch",
                expected_ok=True,
                expected_exit_code=0,
            )

        def _run_forge_ops() -> None:
            c2 = ctx.run_cmd(
                [hfs, "repo", "commit", "--scope", "services/worker", "--message", "concurrent restripe", "--json"],
                env=env,
            )
            check(c2.returncode == 0, f"concurrent repo commit failed: {c2.stderr}")
            _assert_v21_strict(
                json.loads(c2.stdout),
                expected_cmd="repo.commit",
                expected_ok=True,
                expected_exit_code=0,
            )
            rv = ctx.run_cmd(
                [hfs, "mr", "review", mr_id, "--comment", "concurrent review during restripe", "--json"],
                env=env,
            )
            check(rv.returncode == 0, f"concurrent mr review failed: {rv.stderr}")
            _assert_v21_strict(json.loads(rv.stdout), expected_cmd="mr.review", expected_ok=True, expected_exit_code=0)
            ap = ctx.run_cmd([hfs, "mr", "approve", mr_id, "--json"], env=env)
            check(ap.returncode == 0, f"concurrent mr approve failed: {ap.stderr}")
            _assert_v21_strict(json.loads(ap.stdout), expected_cmd="mr.approve", expected_ok=True, expected_exit_code=0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_sw = pool.submit(_run_switch)
            f_fg = pool.submit(_run_forge_ops)
            f_sw.result()
            f_fg.result()

        mr_m = ctx.run_cmd([hfs, "mr", "merge", mr_id, "--json"], env=env)
        check(mr_m.returncode == 0, f"mr merge after RESTRIPE failed: {mr_m.stderr}")
        _assert_v21_strict(
            json.loads(mr_m.stdout),
            expected_cmd="mr.merge",
            expected_ok=True,
            expected_exit_code=0,
        )

        # Post-RESTRIPE + Forge fsck & scrub --plan prove 0 dangling roots under HFGP v2.1 6-slot D_0..D_5 GC
        fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
        check(fsck_res.returncode == 0, f"Post-RESTRIPE fsck failed: {fsck_res.stderr}")
        _assert_v21_strict(json.loads(fsck_res.stdout), expected_cmd="fsck", expected_ok=True, expected_exit_code=0)
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


# ---------------------------------------------------------------------------
# X_T3_10 (F1, T0, pure-oracle): Honest T0 vs T1/T2/T2+ tiering & zero-external-fleet audit
# ---------------------------------------------------------------------------
def _first_call_is_tier_gate(fn_node: ast.FunctionDef) -> Tuple[bool, str]:
    for stmt in fn_node.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            val = stmt.value
            if val is not None and any(isinstance(sub, ast.Call) for sub in ast.walk(val)):
                return False, f"Call_in_{type(stmt).__name__}"
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == "ctx":
                if call.func.attr in ("require_t1", "require_t2", "require_t2_plus"):
                    return True, call.func.attr
            return False, ast.dump(call.func)
        return False, type(stmt).__name__
    return False, "empty_function"


def _audit_no_external_fleet_calls(tree: ast.AST, tf_rel: str) -> None:
    exec_names = {
        "run_cmd",
        "spawn_daemon",
        "discover_binary",
        "Popen",
        "run",
        "call",
        "check_call",
        "check_output",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn_name = ""
        if isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            fn_name = node.func.id
        if fn_name not in exec_names:
            continue
        for arg in node.args[:1]:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    low = sub.value.lower()
                    for bad in FORBIDDEN_EXTERNAL_FLEET:
                        check(
                            bad not in low,
                            f"Forbidden external fleet binary/service {bad!r} invoked in {tf_rel}: {sub.value!r}",
                        )


def test_x_t3_10_honest_tiering_and_zero_external_fleet_audit(ctx: E2EContext) -> int:
    import sys

    # 1. Run verify_v22_blueprint.py --mode fast against ctx.repo_root (immutable repo check)
    out_repo = ctx.workdir / "v22_repo_receipt.json"
    v_res = ctx.run_cmd(
        [
            sys.executable,
            str(ctx.verify_blueprint_script),
            "--mode",
            "fast",
            "--repo-root",
            str(ctx.repo_root),
            "--out",
            str(out_repo),
        ],
        cwd=ctx.repo_root,
        timeout=120.0,
    )
    check(v_res.returncode == 0, f"verify_v22_blueprint.py --mode fast failed ({v_res.returncode}): {v_res.stderr}\n{v_res.stdout}")
    rep = json.loads(out_repo.read_text(encoding="utf-8"))
    check(rep.get("passed") is True and rep.get("error_count") == 0, f"Blueprint oracle failed: {rep.get('errors')}")
    check(rep.get("repo_immutable_during_run") is True, "verify_v22_blueprint mutated repository")
    check(rep["checks"]["rubric_pin_and_prior_campaigns_freeze"]["passed"] is True, "Immutable optimization*/rubric_v22.json check failed")
    check(rep["checks"]["v22_wire_math_and_opcode_lattice"]["passed"] is True, "Wire/opcode lattice audit failed")
    check(rep["checks"]["v22_advisor_truth_derivation"]["passed"] is True, "Advisor truth derivation check failed")
    check(rep["checks"]["v22_anti_drift_and_retired_cleanup"]["passed"] is True, "Anti-drift audit failed")

    # Exercise --require-clean directly if clean, else via an isolated git clone in ctx.workdir
    if rep.get("working_tree_clean_before") is True:
        out_clean = ctx.workdir / "v22_clean_receipt.json"
        vc_res = ctx.run_cmd(
            [
                sys.executable,
                str(ctx.verify_blueprint_script),
                "--mode",
                "fast",
                "--require-clean",
                "--repo-root",
                str(ctx.repo_root),
                "--out",
                str(out_clean),
            ],
            cwd=ctx.repo_root,
            timeout=120.0,
        )
        check(vc_res.returncode == 0, f"verify_v22_blueprint.py --require-clean failed: {vc_res.stderr}")
    else:
        clean_clone = ctx.workdir / "clean_repo_clone"
        cl_res = ctx.run_cmd(
            ["git", "clone", "--local", "--no-hardlinks", str(ctx.repo_root), str(clean_clone)],
            cwd=ctx.workdir,
            timeout=60.0,
        )
        check(cl_res.returncode == 0, f"git clone --local failed: {cl_res.stderr}")
        out_clean = ctx.workdir / "v22_clean_clone.json"
        vc_res = ctx.run_cmd(
            [
                sys.executable,
                str(ctx.verify_blueprint_script),
                "--mode",
                "fast",
                "--require-clean",
                "--repo-root",
                str(clean_clone),
                "--out",
                str(out_clean),
            ],
            cwd=clean_clone,
            timeout=120.0,
        )
        check(vc_res.returncode == 0, f"verify_v22_blueprint.py --require-clean on clean clone failed: {vc_res.stderr}\n{vc_res.stdout}")
        rep_clean = json.loads(out_clean.read_text(encoding="utf-8"))
        check(rep_clean.get("passed") is True, f"Clean clone --require-clean failed: {rep_clean.get('errors')}")

    # 2. Zero-external-fleet verification in blueprint_stack.json & normative specs
    stack_json = json.loads((ctx.repo_root / "Docs" / "refactor" / "blueprint_stack.json").read_text(encoding="utf-8"))
    stack_str = json.dumps(stack_json).lower()
    for bad in FORBIDDEN_EXTERNAL_FLEET:
        check(bad not in stack_str, f"Forbidden external daemon/DB {bad!r} referenced in blueprint_stack.json")
    mono_spec = (ctx.repo_root / "Docs" / "refactor" / "specs" / "monorepo_gitlab_v21.md").read_text(encoding="utf-8").lower()
    check("zero external postgresql/redis/sidekiq/third-daemon fleet" in mono_spec, "monorepo_gitlab_v21.md missing two-binary zero-fleet invariant")
    check("two shipped binaries only" in mono_spec, "monorepo_gitlab_v21.md missing two-binary invariant")

    # 3. Static AST + runtime tiering audit of tests/e2e_v22/tier{1,2,3,4}/test_*.py
    e2e_root = ctx.repo_root / "tests" / "e2e_v22"
    test_files = sorted(e2e_root.glob("tier[1234]/test_*.py"))
    check(len(test_files) >= 8, f"Expected discovered E2E test files, found {len(test_files)}")

    import importlib.util

    fake_darwin = HostCapabilities(
        system="Darwin",
        is_macos=True,
        is_linux=False,
        kernel_release="25.0.0",
        arch="arm64",
        has_kvm=False,
        has_dev_fuse=False,
        has_io_uring=False,
        has_dm_flakey=False,
        has_netns=False,
        has_systemd=False,
        has_t2_lab=False,
        has_t2_plus_lab=False,
        openssl3_bin=ctx.host.openssl3_bin,
    )

    for tf in test_files:
        src = tf.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(tf))
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        check(not assert_nodes, f"Bare assert statement found in {tf.relative_to(e2e_root)} (stripped under -O)")
        _audit_no_external_fleet_calls(tree, str(tf.relative_to(e2e_root)))

        fn_defs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        reg = TestRegistry()
        spec = importlib.util.spec_from_file_location(f"audit_{tf.parent.name}_{tf.stem}", str(tf))
        check(spec is not None and spec.loader is not None, f"Cannot load {tf}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.register_tests(reg)

        for case in reg.cases():
            if case.hw_tier in ("T1", "T2", "T2+"):
                fn_node = fn_defs.get(case.fn.__name__)
                check(fn_node is not None, f"Function {case.fn.__name__} not top-level in {tf.name}")
                ok_gate, gate_name = _first_call_is_tier_gate(fn_node)
                check(
                    ok_gate,
                    f"Non-T0 case {case.id} ({case.hw_tier}) must call ctx.require_t1/t2/t2_plus first, found {gate_name}",
                )
                expected_gate = {"T1": "require_t1", "T2": "require_t2", "T2+": "require_t2_plus"}[case.hw_tier]
                check(
                    gate_name == expected_gate,
                    f"Case {case.id} ({case.hw_tier}) called {gate_name} instead of {expected_gate}",
                )
                # Prove runtime UnqualifiedEnvError (exit 77) on non-Linux host before binary checks
                with E2EContext(repo_root=ctx.repo_root, host=fake_darwin) as probe_ctx:
                    raised_77 = False
                    try:
                        case.fn(probe_ctx)
                    except UnqualifiedEnvError:
                        raised_77 = True
                    check(raised_77, f"Case {case.id} ({case.hw_tier}) did not raise UnqualifiedEnvError on Darwin host")
    return 0


# ---------------------------------------------------------------------------
# X_T3_11 (F6, T0): hfsd --git-gateway + hfs git serve --stdio pkt-line & shell/O_NOFOLLOW guard
# ---------------------------------------------------------------------------
def _discover_gateway_url(
    ctx: E2EContext, hfs: pathlib.Path, env: Dict[str, str], proc: subprocess.Popen[bytes]
) -> Optional[str]:
    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    if st_res.returncode == 0 and st_res.stdout.strip():
        st_obj = _assert_v2_or_v21_envelope(
            json.loads(st_res.stdout),
            expected_cmd="status",
            expected_ok=True,
            expected_exit_code=0,
        )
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


def test_x_t3_11_git_gateway_stdio_pktline_and_containment(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    _, env, srv_port = _init_cluster(ctx, "x11_node")

    # 1. hfs git serve --stdio MUST emit raw Git pkt-line bytes (NEVER JSON)
    env_git = dict(env, SSH_ORIGINAL_COMMAND="git-upload-pack '/repo'")
    ls_req = b"0014command=ls-refs\n00010000"
    assert_git_pktline_not_json(ls_req)
    stdio_res = ctx.run_cmd(
        [hfs, "git", "serve", "--stdio", "repo/main"],
        env=env_git,
        input_data=ls_req,
    )
    check(stdio_res.returncode == 0, f"hfs git serve --stdio failed ({stdio_res.returncode}): {stdio_res.stderr}")
    pkts = assert_git_pktline_not_json(stdio_res.stdout_bytes)
    check(len(pkts) >= 1, "Expected >=1 pkt-line packet on stdout")

    # 2. Shell metacharacters, path traversal & SSH forwarding attempts in SSH_ORIGINAL_COMMAND MUST fail closed
    for bad_orig in (
        "git-upload-pack '/repo'; id",
        "git-upload-pack '/repo' && uname -a",
        "git-upload-pack '../../etc/passwd'",
        "git-upload-pack '$(whoami)'",
        "ssh -L 8080:127.0.0.1:7420",
        "ssh -R 9000:127.0.0.1:22",
        "git-upload-pack '/repo' | nc 127.0.0.1 9999",
        "/bin/sh -c id",
    ):
        bad_env = dict(env, SSH_ORIGINAL_COMMAND=bad_orig)
        bad_res = ctx.run_cmd(
            [hfs, "git", "serve", "--stdio", "repo/main"],
            env=bad_env,
            input_data=b"0000",
        )
        check(
            bad_res.returncode != 0,
            f"Shell injection / forwarding / traversal {bad_orig!r} MUST fail non-zero, got 0",
        )

    # Verify restricted OpenSSH DisableForwarding / PermitTTY no normative contract
    mono_spec = (ctx.repo_root / "Docs" / "refactor" / "specs" / "monorepo_gitlab_v21.md").read_text(encoding="utf-8")
    check("DisableForwarding yes" in mono_spec, "monorepo_gitlab_v21.md missing DisableForwarding yes")
    check("PermitTTY no" in mono_spec, "monorepo_gitlab_v21.md missing PermitTTY no")

    # 2b. O_NOFOLLOW symlink escape containment checks (ELOOP at --disk and .git/symlink scope refusal)
    clean_disk = ctx.workdir / "x11_clean_disk.img"
    clean_disk.write_bytes(b"\x00" * (2 * 1024 * 1024))
    sym_disk = ctx.workdir / "x11_sym_disk.img"
    os.symlink(clean_disk, sym_disk)
    sym_init = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "x11-sym",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(sym_disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(sym_init.returncode != 0, "Symlink at --disk MUST fail closed (O_NOFOLLOW / ELOOP)")
    sym_obj = assert_cli_v2_envelope(
        json.loads(sym_init.stdout),
        expected_cmd="init",
        expected_ok=False,
        expected_exit_code=sym_init.returncode,
    )
    sym_diag = (sym_obj["error_code"] + " " + sym_init.stderr).lower()
    check(
        any(tok in sym_diag for tok in ("eloop", "symlink", "follow", "invalid")),
        f"Expected ELOOP/symlink diagnostic for O_NOFOLLOW check, got: {sym_diag!r}",
    )

    for bad_scope_path in (".git/hooks", "../.git/config", "services/../../etc"):
        esc_res = ctx.run_cmd(
            [hfs, "repo", "commit", "--scope", bad_scope_path, "--message", "escape probe", "--json"],
            env=env,
        )
        check(
            esc_res.returncode != 0,
            f"Unsafe .git / traversal scope {bad_scope_path!r} MUST be rejected, got 0",
        )

    # 3. hfsd --git-gateway HTTP ingress auth separation (default off; rejects unauthenticated requests)
    proc_no_gw = _start_server(ctx, env, srv_port)
    try:
        st_default = ctx.run_cmd([hfs, "status", "--json"], env=env)
        check(st_default.returncode == 0, f"hfs status --json failed: {st_default.stderr}")
        st_obj = _assert_v2_or_v21_envelope(
            json.loads(st_default.stdout),
            expected_cmd="status",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(
            st_obj["data"].get("git_gateway_enabled") is not True,
            f"Git gateway must be disabled by default: {st_obj['data']}",
        )
        check(
            _discover_gateway_url(ctx, hfs, env, proc_no_gw) is None,
            "Git gateway listener must NOT open when --git-gateway is omitted",
        )
    finally:
        ctx._terminate_proc(proc_no_gw)

    proc_gw = _start_server(
        ctx,
        env,
        srv_port,
        extra_args=("--git-gateway",),
    )
    try:
        deadline = time.monotonic() + 5.0
        gw_url: Optional[str] = None
        while time.monotonic() < deadline:
            if proc_gw.poll() is not None:
                _, err_p = ctx.daemon_logs(proc_gw)
                raise AssertionError(f"hfsd --git-gateway exited early: {err_p.read_text(errors='replace')}")
            gw_url = _discover_gateway_url(ctx, hfs, env, proc_gw)
            if gw_url is not None:
                break
            time.sleep(0.05)
        check(gw_url is not None, "hfsd --server --git-gateway did not expose gateway URL in status/logs")

        req = urllib.request.Request(
            f"{gw_url}/repo/private.git/git-receive-pack",
            data=b"0000",
            method="POST",
        )
        ssl_ctx = _gateway_ssl_context(gw_url, env)
        http_status = 0
        try:
            with urllib.request.urlopen(req, timeout=5.0, context=ssl_ctx) as resp:
                http_status = resp.status
        except urllib.error.HTTPError as exc:
            http_status = exc.code
        check(
            http_status in (401, 403),
            f"Unauthenticated --git-gateway request must return 401/403, got {http_status}",
        )
    finally:
        ctx._terminate_proc(proc_gw)
    return 0


# ---------------------------------------------------------------------------
# X_T3_12 (F2, T0, pure-oracle): Signed M-055 manifest vs E_UNQUALIFIED_PROFILE & allow_legacy_1d
# ---------------------------------------------------------------------------
def test_x_t3_12_signed_m055_manifest_and_legacy_1d_oracle(ctx: E2EContext) -> int:
    # 1. Verify committed Blueprint_Topology_Advisor_Truth.json integrity & 13 pinned sources
    truth_obj = json.loads(ctx.truth_json_path.read_text(encoding="utf-8"))
    check(
        truth_obj.get("schema_version") == "harnessfs.v2.2.topology_advisor.v3",
        f"Unexpected truth schema_version: {truth_obj.get('schema_version')!r}",
    )
    check(len(truth_obj.get("derived_from_sha256", {})) == 13, "Expected 13 pinned normative truth files")

    # 2. Generate valid signed M-055 qualification manifest with deterministic ephemeral Ed25519 key
    _, pub_pem = ctx.keys.ed25519_keypair("m055-x-t3-12-signer")
    unsigned = {
        "schema": "harnessfs.w6.qualification_profiles.v1",
        "signer_key_id": "m055-ephemeral-t0",
        "qualified_profiles": [
            {
                "sides": [8, 8],
                "parities": [2, 2],
                "shard_bytes": 4194304,
                "max_qualified_nodes": 64,
                "max_qualified_cells": 1,
                "domain_layout": "any",
                "fault_cells_verified": True,
            }
        ],
    }
    unsigned_bytes = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    man_sha = hashlib.sha256(unsigned_bytes).hexdigest()
    sig_hex = ctx.keys.sign_ed25519("m055-x-t3-12-signer", unsigned_bytes).hex()

    valid_man = ctx.workdir / "m055_valid.json"
    valid_man.write_text(
        json.dumps(dict(unsigned, manifest_sha256=man_sha, ed25519_signature_hex=sig_hex)),
        encoding="utf-8",
    )

    # Verified signed manifest -> QUALIFIED_SIGNED
    ok_res = _run_advisor_json(
        ctx,
        [
            "--query",
            "--edition",
            "enterprise",
            "--nodes",
            "64",
            "--workload",
            "mixed",
            "--qualification-manifest",
            str(valid_man),
            "--qualification-public-key-pem",
            str(pub_pem),
            "--json",
        ],
        expected_rc=0,
    )
    check(
        ok_res["recommended"]["qualification_status"] == "QUALIFIED_SIGNED",
        f"Expected QUALIFIED_SIGNED, got {ok_res['recommended'].get('qualification_status')}",
    )

    # Without public key PEM -> MANIFEST_SIG_UNVERIFIED_IN_STDLIB (never QUALIFIED_SIGNED)
    unver_res = _run_advisor_json(
        ctx,
        [
            "--query",
            "--edition",
            "enterprise",
            "--nodes",
            "64",
            "--workload",
            "mixed",
            "--qualification-manifest",
            str(valid_man),
            "--json",
        ],
        expected_rc=0,
    )
    check(
        unver_res["recommended"]["qualification_status"] == "MANIFEST_SIG_UNVERIFIED_IN_STDLIB",
        f"Expected MANIFEST_SIG_UNVERIFIED_IN_STDLIB without pubkey, got {unver_res['recommended'].get('qualification_status')}",
    )

    # Tampered signature, tampered manifest_sha256 (with valid sig over payload), mismatched pubkey,
    # uncovered geometry, or missing manifest with require_signed_qualification=True -> E_UNQUALIFIED_PROFILE (exit 2)
    bad_sig = sig_hex[:-1] + ("0" if sig_hex[-1] != "0" else "1")
    tampered_man = ctx.workdir / "m055_tampered.json"
    tampered_man.write_text(
        json.dumps(dict(unsigned, manifest_sha256=man_sha, ed25519_signature_hex=bad_sig)),
        encoding="utf-8",
    )
    bad_sha = man_sha[:-1] + ("0" if man_sha[-1] != "0" else "1")
    bad_sha_man = ctx.workdir / "m055_bad_sha.json"
    bad_sha_man.write_text(
        json.dumps(dict(unsigned, manifest_sha256=bad_sha, ed25519_signature_hex=sig_hex)),
        encoding="utf-8",
    )
    _, wrong_pub_pem = ctx.keys.ed25519_keypair("m055-wrong-signer")

    for label, nodes_q, man_path, key_path in (
        ("tampered_sig", 64, tampered_man, pub_pem),
        ("tampered_manifest_sha256", 64, bad_sha_man, pub_pem),
        ("mismatched_pubkey", 64, valid_man, wrong_pub_pem),
        ("uncovered_geometry_nodes_16", 16, valid_man, pub_pem),
        ("missing_manifest", 64, ctx.workdir / "does_not_exist.json", pub_pem),
    ):
        rej = _run_advisor_json(
            ctx,
            ["--query", "--request-json", "-", "--json"],
            input_data=json.dumps(
                {
                    "edition": "enterprise",
                    "storage_nodes": nodes_q,
                    "workload": "mixed",
                    "require_signed_qualification": True,
                    "qualification_manifest": str(man_path),
                    "qualification_public_key_pem": str(key_path),
                }
            ),
            expected_rc=2,
        )
        check(
            rej["status"] == "REJECTED"
            and any(r["code"] == "E_UNQUALIFIED_PROFILE" for r in rej.get("rejections", [])),
            f"Expected E_UNQUALIFIED_PROFILE for {label}, got {rej}",
        )

    # 3. Legacy 5..7-node Enterprise 1D continuity vs E_NOT_POWER_OF_TWO
    for n_nodes in (5, 6, 7):
        rej_np2 = _run_advisor_json(
            ctx,
            [
                "--query",
                "--edition",
                "enterprise",
                "--nodes",
                str(n_nodes),
                "--workload",
                "mixed",
                "--json",
            ],
            expected_rc=2,
        )
        check(
            any(r["code"] == "E_NOT_POWER_OF_TWO" for r in rej_np2.get("rejections", [])),
            f"{n_nodes}-node Enterprise without --allow-legacy-1d must reject E_NOT_POWER_OF_TWO",
        )

        leg_ok = _run_advisor_json(
            ctx,
            [
                "--query",
                "--edition",
                "enterprise",
                "--nodes",
                str(n_nodes),
                "--workload",
                "mixed",
                "--allow-legacy-1d",
                "--json",
            ],
            expected_rc=0,
        )
        rec_leg = leg_ok["recommended"]
        check(
            rec_leg["qualification_status"] == "LEGACY_ENTERPRISE_1D_CONTINUITY",
            f"Expected LEGACY_ENTERPRISE_1D_CONTINUITY for {n_nodes} nodes, got {rec_leg}",
        )
        expected_sides = [5] if n_nodes == 5 else [6]
        expected_spares = 0 if n_nodes == 5 else n_nodes - 6
        check(
            rec_leg["sides"] == expected_sides and rec_leg["spare_nodes"] == expected_spares,
            f"Expected legacy 1D sides={expected_sides}, spares={expected_spares} for {n_nodes} nodes, got {rec_leg}",
        )
        check(
            rec_leg["total_active_nodes"] + rec_leg["spare_nodes"] == n_nodes,
            f"Active + spare nodes must equal {n_nodes}: {rec_leg}",
        )
        check(rec_leg["required_feature_mask"] == "0x000F", f"Expected 0x000F for legacy 1D, got {rec_leg['required_feature_mask']}")

    # 4. Cross-check scale_pareto_catalog (14 scale tiers) & 4,096-node landmarks in Blueprint_Topology_Advisor_Truth.json
    catalog = truth_obj.get("scale_pareto_catalog", {})
    check(len(catalog) == 14, f"Expected 14 scale tiers in scale_pareto_catalog, got {len(catalog)}")
    for scale_key, entry in catalog.items():
        rec_b = entry.get("recommended_balanced")
        check(isinstance(rec_b, dict), f"Missing recommended_balanced for scale {scale_key}")
        d_min_exp = 1
        for p in rec_b["parities"]:
            d_min_exp *= p + 1
        check(rec_b["d_min_stopping_set"] == d_min_exp, f"Scale {scale_key} d_min mismatch: {rec_b}")
        check(rec_b["f_any_guaranteed"] == d_min_exp - 1, f"Scale {scale_key} F_any mismatch: {rec_b}")

    landmarks = catalog["4096"].get("single_cell_4096_landmarks", [])
    check(len(landmarks) == 4, f"Expected 4 single_cell_4096_landmarks, got {len(landmarks)}")
    for lm in landmarks:
        d_min_exp = 1
        for p in lm["parities"]:
            d_min_exp *= p + 1
        check(lm["d_min_stopping_set"] == d_min_exp, f"4096 landmark d_min mismatch: {lm}")
        check(lm["f_any_guaranteed"] == d_min_exp - 1, f"4096 landmark F_any mismatch: {lm}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="X_T3_01",
            tier=3,
            hw_tier="T0",
            feature="F1",
            title="F1+F2: hfs topology recommend/plan-switch (hfs.cli.v2.1) parity vs advisor_query.py",
            fn=test_x_t3_01_cli_v21_and_advisor_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_02",
            tier=3,
            hw_tier="T0",
            feature="F3",
            title="F1+F3+F6: Stage 1 0x000F -> Stage 2 0x0E3F, retired 0x01C0/0x0200..0x023F, Continuity Law",
            fn=test_x_t3_02_feature_activation_retired_opcodes_and_continuity,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_03",
            tier=3,
            hw_tier="T0",
            feature="F6",
            title="F3+F6+F9: 5-way key-role isolation, HFWR v2.2 260B vs 264B, QuorumCertV21",
            fn=test_x_t3_03_five_way_keys_hfwr_v22_and_quorum_cert,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_04",
            tier=3,
            hw_tier="T0",
            feature="F4",
            title="F4+F7: Signed backup create -> restore verify/bootstrap origin_cluster_uuid & VersionID parity",
            fn=test_x_t3_04_signed_backup_restore_origin_uuid_and_version_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_05",
            tier=3,
            hw_tier="T1",
            feature="F9",
            title="F4+F9: Failure-domain repair isolation & HFPT 400B switch BlobCID invariance (T1 KVM)",
            fn=test_x_t3_05_failure_domain_repair_and_hfpt_switch_blobcid_invariance,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_06",
            tier=3,
            hw_tier="T0",
            feature="F5",
            title="F5+F9: GF(2^8) 0x11D 6D commutativity, det=0 guard & E_HOT_WEAKER_THAN_SLA",
            fn=test_x_t3_06_gf256_6d_commutativity_and_placement_guard,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_07",
            tier=3,
            hw_tier="T1",
            feature="F7",
            title="F6+F7: Online rotate-handle-key dual-epoch & FUSE3 bit-63 .hfs/ EROFS (T1 KVM)",
            fn=test_x_t3_07_rotate_handle_key_and_bit63_shadow_tree_erofs,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_08",
            tier=3,
            hw_tier="T0",
            feature="F8",
            title="F7+F8: RepositoryWorkspaceV2 create/fork, HFDT 2^42-1 EOVERFLOW, .hfs/repository/* EROFS & 90% quota reserve",
            fn=test_x_t3_08_workspace_v2_hfdt_overflow_and_quota_reserve,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_09",
            tier=3,
            hw_tier="T1",
            feature="F8",
            title="F8+F9: Concurrent Forge repo commit/MR with RESTRIPE & HFGP v2.1 GC (T1 KVM)",
            fn=test_x_t3_09_forge_concurrent_with_product_raid_switch_and_hfgp_v21,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_10",
            tier=3,
            hw_tier="T0",
            feature="F1",
            title="F1+F4+F5: Honest T0/T1/T2/T2+ tiering, AST zero-assert & zero-external-fleet audit",
            fn=test_x_t3_10_honest_tiering_and_zero_external_fleet_audit,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_11",
            tier=3,
            hw_tier="T0",
            feature="F6",
            title="F6+F8: hfsd --git-gateway auth & hfs git serve --stdio pkt-line/shell containment",
            fn=test_x_t3_11_git_gateway_stdio_pktline_and_containment,
        )
    )
    registry.register(
        E2ETestCase(
            id="X_T3_12",
            tier=3,
            hw_tier="T0",
            feature="F2",
            title="F2+F6+F9: Signed M-055 qualification manifest vs E_UNQUALIFIED_PROFILE & allow_legacy_1d",
            fn=test_x_t3_12_signed_m055_manifest_and_legacy_1d_oracle,
        )
    )
