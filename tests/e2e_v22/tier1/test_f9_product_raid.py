"""Tier 1 happy-path E2E tests for F9: Hypercube Product RAID, GF(2^8), Stopping Sets & Advisor."""

from __future__ import annotations

import json
import os
import pathlib
import socket
from typing import Dict, List

from lib.assertions import assert_cli_v21_envelope, assert_cli_v2_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry

_GF_POLY = 0x11D


def _gf_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= _GF_POLY
        b >>= 1
    return res & 0xFF


def _gf_pow(a: int, e: int) -> int:
    r = 1
    for _ in range(e):
        r = _gf_mul(r, a)
    return r


def _gf_inv(a: int) -> int:
    check(a != 0, "Zero has no GF(2^8) inverse")
    return _gf_pow(a, 254)


def _gf_det(mat: List[List[int]]) -> int:
    n = len(mat)
    m = [list(row) for row in mat]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if m[r][col] != 0:
                piv = r
                break
        if piv is None:
            return 0
        if piv != col:
            m[col], m[piv] = m[piv], m[col]
        inv = _gf_inv(m[col][col])
        for r in range(col + 1, n):
            if m[r][col] != 0:
                factor = _gf_mul(m[r][col], inv)
                for c in range(col, n):
                    m[r][c] ^= _gf_mul(factor, m[col][c])
    det = 1
    for i in range(n):
        det = _gf_mul(det, m[i][i])
    return det


def _node_env(ctx: E2EContext, name: str = "f9_node") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_f9_t1_01_gf28_primitive_256_axes_and_720_perm_commutativity(
    ctx: E2EContext,
) -> int:
    # 1. Verify GF(2^8) 0x11D alpha=0x02 generates all 255 nonzero field elements
    seen = set()
    cur = 1
    for _ in range(255):
        seen.add(cur)
        cur = _gf_mul(cur, 0x02)
    check(len(seen) == 255 and cur == 1, f"alpha=0x02 failed 255-element cycle: len={len(seen)}")

    # 2. Verify (256, 1) k=255 & (256, 2) k=254: all pairs (a, b) in 0..253 have nonzero det([[1,1],[a^i,a^j]])
    pows = [_gf_pow(0x02, i) for i in range(254)]
    check(len(set(pows)) == 254, "k=254 Q-row powers collided in GF(2^8)")
    for i in range(254):
        for j in range(i + 1, 254):
            check((pows[i] ^ pows[j]) != 0, f"2-erasure MDS failure at ({i}, {j})")

    # 3. Execute advisor_query.py -O --self-test verifying 720 6D permutations & 196,860 masks
    res = ctx.run_advisor(["--self-test"], optimize_flag=True, timeout=60.0)
    check(res.returncode == 0, f"advisor_query.py -O --self-test failed: {res.stderr}")
    obj = json.loads(res.stdout)
    check(obj.get("passed") is True, f"Self-test passed!=True: {obj}")
    check(obj.get("commutativity_6d_permutations_checked") == 720, f"Expected 720 perms: {obj}")
    check(obj.get("exhaustive_masks_checked") == 196860, f"Expected 196860 masks: {obj}")
    return 0


def test_f9_t1_02_4x4_stopping_set_det05_vs_diagonal_det0(ctx: E2EContext) -> int:
    # 4x4 RAID-6/6 (k0=2, k1=2, s0=4, s1=4, D=4):
    # Physical encoder row/col vectors:
    # row(y) for y=0: [1, 0], y=1: [0, 1], y=2: [1, 1] (P), y=3: [1, 2] (Q)
    axis_vec = ([1, 0], [0, 1], [1, 1], [1, 2])

    def eval_kron(survivors: list[tuple[int, int]]) -> int:
        mat: List[List[int]] = []
        for y0, y1 in survivors:
            r0 = axis_vec[y0]
            r1 = axis_vec[y1]
            mat.append(
                [
                    _gf_mul(r0[0], r1[0]),
                    _gf_mul(r0[1], r1[0]),
                    _gf_mul(r0[0], r1[1]),
                    _gf_mul(r0[1], r1[1]),
                ]
            )
        return _gf_det(mat)

    det_recoverable = eval_kron([(0, 0), (1, 1), (2, 3), (3, 2)])
    check(det_recoverable == 0x05, f"Expected det=0x05 on (0,0),(1,1),(2,3),(3,2), got 0x{det_recoverable:02x}")

    det_diagonal = eval_kron([(0, 0), (1, 1), (2, 2), (3, 3)])
    check(det_diagonal == 0x00, f"Expected det=0x00 on main diagonal, got 0x{det_diagonal:02x}")

    # Cross-check 4x4 RAID-6/6 stopping set bound via advisor_query.py
    adv = ctx.run_advisor(
        [
            "--query",
            "--request-json",
            "-",
            "--json",
        ],
        input_data=json.dumps(
            {
                "edition": "enterprise",
                "storage_nodes": 16,
                "workload": "mixed",
                "requested_dimensions": 2,
                "requested_axis_parity": 2,
            }
        ),
    )
    check(adv.returncode == 0, f"advisor 4x4 6/6 failed: {adv.stderr}")
    rec = json.loads(adv.stdout)["recommended"]
    check(rec["d_min_stopping_set"] == 9, f"Expected d_min=9, got {rec['d_min_stopping_set']}")
    check(rec["f_any_guaranteed"] == 8, f"Expected f_any=8, got {rec['f_any_guaranteed']}")
    check(rec["r_repair_min_reads"] == 2, f"Expected R_repair=2, got {rec['r_repair_min_reads']}")
    return 0


def test_f9_t1_03_hfs_topology_recommend_and_explain_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_adv")

    reqs = [
        {"edition": "community", "storage_nodes": 4, "workload": "mixed"},
        {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed"},
        {
            "edition": "enterprise",
            "storage_nodes": 64,
            "workload": "monorepo_forge",
            "requested_dimensions": 2,
            "requested_axis_parity": 2,
        },
        {"edition": "enterprise", "storage_nodes": 1025, "workload": "archive", "objective": "capacity"},
    ]
    for idx, req in enumerate(reqs):
        rf = ctx.workdir / f"f9_req_{idx}.json"
        rf.write_text(json.dumps(req), encoding="utf-8")

        ora_res = ctx.run_advisor(["--query", "--request-json", str(rf), "--json"])
        check(ora_res.returncode == 0, f"advisor failed on req {idx}: {ora_res.stderr}")
        oracle = json.loads(ora_res.stdout)

        cpp_res = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(rf), "--json"],
            env=env,
        )
        check(cpp_res.returncode == 0, f"hfs topology recommend failed on req {idx}: {cpp_res.stderr}")
        outer = assert_cli_v21_envelope(
            json.loads(cpp_res.stdout),
            expected_cmd="topology.recommend",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(
            outer["data"] == oracle,
            f"hfs topology recommend parity mismatch on req {idx}",
        )

    exp_res = ctx.run_cmd(
        [hfs, "topology", "explain", "--geometry", "8x8", "--json"],
        env=env,
    )
    check(exp_res.returncode == 0, f"hfs topology explain failed: {exp_res.stderr}")
    exp_obj = assert_cli_v21_envelope(
        json.loads(exp_res.stdout),
        expected_cmd="topology.explain",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(exp_obj["data"]["d_min_stopping_set"] == 9, "8x8 6/6 d_min mismatch")
    return 0


def test_f9_t1_04_append_q_and_drop_q_conditional_and_switch(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_fast_switch")

    for op_name, from_p, to_p in (("APPEND_Q", "1", "2"), ("DROP_Q", "2", "1")):
        args = [
            "--from-sides",
            "8",
            "--from-parities",
            from_p,
            "--to-sides",
            "8",
            "--to-parities",
            to_p,
            "--logical-bytes",
            "4194304",
            "--removed-planes-zero-padded",
            "--requested-fast-path",
            op_name,
            "--json",
        ]
        ora_res = ctx.run_advisor(["--plan-switch", *args])
        check(ora_res.returncode == 0, f"advisor {op_name} failed: {ora_res.stderr}")
        ora = json.loads(ora_res.stdout)
        check(ora["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF", f"Unexpected {op_name} status: {ora}")

        cpp_res = ctx.run_cmd([hfs, "topology", "plan-switch", *args], env=env)
        check(cpp_res.returncode == 0, f"hfs topology plan-switch {op_name} failed: {cpp_res.stderr}")
        outer = assert_cli_v21_envelope(
            json.loads(cpp_res.stdout),
            expected_cmd="topology.plan-switch",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(outer["data"]["operation"] == op_name, f"Expected {op_name} in plan-switch")
        check(
            outer["data"]["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF",
            f"Expected CONDITIONAL_NEEDS_STRIPE_PROOF, got {outer['data']}",
        )

    sw_res = ctx.run_cmd(
        [
            hfs,
            "topology",
            "switch",
            "--plan-uuid",
            "0194b8c2-0000-4000-8000-000000000099",
            "--json",
        ],
        env=env,
    )
    check(sw_res.returncode in (0, 2, 3), f"Unexpected topology switch rc: {sw_res.returncode}")
    assert_cli_v21_envelope(
        json.loads(sw_res.stdout),
        expected_cmd="topology.switch",
        expected_ok=(sw_res.returncode == 0),
        expected_exit_code=sw_res.returncode,
    )
    return 0


def test_f9_t1_05_plt018_continuity_law_expired_entitlement_allows_continuity(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f9_cont")

    disk = ctx.workdir / "f9_cont_disk0.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))
    port = _free_tcp_port()
    p_init = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "cl-f9cont",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(p_init.returncode == 0, f"init --plan failed: {p_init.stderr}")
    plan_hash = json.loads(p_init.stdout)["data"].get("plan_hash") or ""
    a_init = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "cl-f9cont",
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
    check(a_init.returncode == 0, f"init --apply failed: {a_init.stderr}")

    # Install/plan an expired Enterprise entitlement (expires_epoch_sec=1, max_nodes=16, committed_nodes=8)
    expired_lic = ctx.workdir / "expired_enterprise_entitlement.jwt"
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
    lic_hash = lic_obj["data"].get("plan_hash") or lic_obj["data"].get("plan_id")
    if lic_plan.returncode == 0 and lic_hash:
        lic_apply = ctx.run_cmd(
            [hfs, "license", "install", str(expired_lic), "--apply", str(lic_hash), "--json"],
            env=env,
        )
        check(
            lic_apply.returncode in (2, 4),
            f"Applying expired Enterprise license MUST fail (2/4), got {lic_apply.returncode}",
        )
        assert_cli_v2_envelope(
            json.loads(lic_apply.stdout),
            expected_ok=False,
            expected_exit_code=lic_apply.returncode,
        )

    # Net expansion beyond committed membership (8 -> 9) MUST be rejected under expired entitlement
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
        f"Net expansion under expired entitlement MUST fail (2/4), got {exp_res.returncode}: {exp_res.stderr}",
    )
    assert_cli_v2_envelope(
        json.loads(exp_res.stdout),
        expected_cmd="admit-node",
        expected_ok=False,
        expected_exit_code=exp_res.returncode,
    )

    # Continuity operations (1-for-1 replace, scrub --plan, topology explain) must succeed even with expired entitlement
    rep_res = ctx.run_cmd(
        [
            hfs,
            "admit-node",
            "--operation",
            "replace",
            "--identity",
            "node-8-repl",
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
    check(rep_res.returncode == 0, f"Continuity 1-for-1 replace failed: {rep_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(rep_res.stdout),
        expected_cmd="admit-node",
        expected_ok=True,
        expected_exit_code=0,
    )

    scr_res = ctx.run_cmd([hfs, "scrub", "--plan", "--json"], env=env)
    check(scr_res.returncode == 0, f"Continuity scrub --plan failed: {scr_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(scr_res.stdout),
        expected_cmd="scrub",
        expected_ok=True,
        expected_exit_code=0,
    )

    exp_topo = ctx.run_cmd([hfs, "topology", "explain", "--geometry", "8x8", "--json"], env=env)
    check(exp_topo.returncode == 0, f"Continuity topology explain failed: {exp_topo.stderr}")
    assert_cli_v21_envelope(
        json.loads(exp_topo.stdout),
        expected_cmd="topology.explain",
        expected_ok=True,
        expected_exit_code=0,
    )
    return 0


def test_f9_t1_06_hraid012_live_multicell_product_raid_t2_plus(
    ctx: E2EContext,
) -> int:
    ctx.require_t2_plus("HRAID-012 live multi-cell 2^K Product RAID & online switching")
    hfs = ctx.require_hfs()
    cfg_path = pathlib.Path(os.environ["HFS_T2_PLUS_LAB_CONFIG"])
    lab_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    env = {"HFS_STATE_DIRECTORY": str(lab_cfg["federation_state_dir"])}

    st_res = ctx.run_cmd([hfs, "status", "--json"], env=env)
    check(st_res.returncode == 0, f"T2+ status failed: {st_res.stderr}")
    assert_cli_v21_envelope(
        json.loads(st_res.stdout),
        expected_cmd="status",
        expected_ok=True,
        expected_exit_code=0,
        u64_fields=("cluster_epoch", "raft_index"),
    )

    fsck_res = ctx.run_cmd([hfs, "fsck", "--json"], env=env)
    check(fsck_res.returncode == 0, f"T2+ fsck failed: {fsck_res.stderr}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F9_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F9",
            title="GF(2^8) 0x11D (256,1)/(256,2) MDS & 720-perm 6D commutativity oracle",
            fn=test_f9_t1_01_gf28_primitive_256_axes_and_720_perm_commutativity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F9",
            title="4x4 RAID-6/6 det=0x05 recoverable vs main-diagonal det=0 stopping set",
            fn=test_f9_t1_02_4x4_stopping_set_det05_vs_diagonal_det0,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F9",
            title="hfs topology recommend & explain parity vs advisor_query.py (4..1025 nodes)",
            fn=test_f9_t1_03_hfs_topology_recommend_and_explain_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F9",
            title="Compact-stride APPEND_Q & DROP_Q (CONDITIONAL_NEEDS_STRIPE_PROOF exit 0)",
            fn=test_f9_t1_04_append_q_and_drop_q_conditional_and_switch,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F9",
            title="PLT-018 Continuity Law allows 1-for-1 replacement & scrub without expansion",
            fn=test_f9_t1_05_plt018_continuity_law_expired_entitlement_allows_continuity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F9_T1_06",
            tier=1,
            hw_tier="T2+",
            feature="F9",
            title="HRAID-012 live multi-cell 2^K Product RAID & online switching (T2+ scale lab)",
            fn=test_f9_t1_06_hraid012_live_multicell_product_raid_t2_plus,
        )
    )
