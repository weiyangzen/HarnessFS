"""Tier 1 happy-path & oracle parity E2E tests for F2: Topology Advisor."""

from __future__ import annotations

import json
import shutil
from typing import Any, Dict

from lib.assertions import assert_cli_v21_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _state_env(ctx: E2EContext) -> Dict[str, str]:
    sdir = ctx.workdir / "state"
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _run_advisor_json(
    ctx: E2EContext,
    args: list[str],
    *,
    input_data: str | None = None,
    expected_rc: int = 0,
) -> Dict[str, Any]:
    res = ctx.run_advisor(args, input_data=input_data)
    check(
        res.returncode == expected_rc,
        f"advisor_query.py {' '.join(args)} returned {res.returncode} != {expected_rc}: {res.stderr}\n{res.stdout}",
    )
    return json.loads(res.stdout)


def test_f2_t1_01_advisor_self_test_under_python_O(ctx: E2EContext) -> int:
    res = ctx.run_advisor(["--self-test"], optimize_flag=True, timeout=60.0)
    check(res.returncode == 0, f"advisor_query.py -O --self-test failed: {res.stderr}\n{res.stdout}")
    obj = json.loads(res.stdout)
    check(obj.get("passed") is True, f"Expected passed=True, got {obj}")
    check(
        obj.get("exhaustive_masks_checked") == 196860,
        f"Expected 196860 masks, got {obj.get('exhaustive_masks_checked')}",
    )
    check(
        obj.get("commutativity_6d_permutations_checked") == 720,
        f"Expected 720 6D permutations, got {obj.get('commutativity_6d_permutations_checked')}",
    )
    check(len(obj.get("rejection_codes_verified", [])) == 14, "Expected 14 rejection codes verified")
    return 0


def test_f2_t1_02_generate_truth_determinism_in_workdir(ctx: E2EContext) -> int:
    # Copy the 13 pinned normative sources + advisor_query.py into ctx.workdir so Docs/ is NEVER modified
    truth_json_disk = ctx.repo_root / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.json"
    truth_md_disk = ctx.repo_root / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.md"
    truth_data = json.loads(truth_json_disk.read_text(encoding="utf-8"))
    pinned_files = list(truth_data["derived_from_sha256"].keys())

    sandbox = ctx.workdir / "truth_sandbox"
    for rel in pinned_files:
        src = ctx.repo_root / rel
        dst = sandbox / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    adv_dst = sandbox / "Docs" / "refactor" / "verify" / "advisor_query.py"
    adv_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ctx.advisor_script, adv_dst)

    import sys

    res = ctx.run_cmd(
        [sys.executable, str(adv_dst), "--generate-truth", "--repo-root", str(sandbox)],
        cwd=sandbox,
        timeout=60.0,
    )
    check(res.returncode == 0, f"--generate-truth failed: {res.stderr}\n{res.stdout}")

    regen_json = (sandbox / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.json").read_bytes()
    regen_md = (sandbox / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.md").read_bytes()
    check(
        regen_json == truth_json_disk.read_bytes(),
        "Regenerated Blueprint_Topology_Advisor_Truth.json differs from committed file",
    )
    check(
        regen_md == truth_md_disk.read_bytes(),
        "Regenerated Blueprint_Topology_Advisor_Truth.md differs from committed file",
    )
    return 0


def test_f2_t1_03_oracle_baseline_profiles_and_switch(ctx: E2EContext) -> int:
    # Community 4-node plain 1D RAID-5 (3+1) + unequal drive waterline
    comm4 = _run_advisor_json(
        ctx,
        ["--query", "--request-json", "-", "--json"],
        input_data=json.dumps(
            {
                "edition": "community",
                "storage_nodes": 4,
                "drives_per_node": 6,
                "node_capacities_tb": [1, 10, 10, 10],
                "workload": "monorepo_forge",
            }
        ),
    )
    check(comm4["status"] == "OK", f"Expected OK, got {comm4}")
    check(comm4["recommended"]["required_feature_mask"] == "0x000F", "Community mask mismatch")
    check(comm4["recommended"]["sides"] == [4], "Community 4-node sides mismatch")
    check(comm4["recommended"]["parities"] == [1], "Community 4-node parity mismatch")
    check(comm4["recommended"]["waterline_usable_logical_tb"] == 3.0, "Waterline mismatch")

    # Enterprise 64-node monorepo_forge across 8 racks surviving 1 rack failure
    ent64 = _run_advisor_json(
        ctx,
        [
            "--query",
            "--edition",
            "enterprise",
            "--nodes",
            "64",
            "--workload",
            "monorepo_forge",
            "--rack-count",
            "8",
            "--required-rack-failures",
            "1",
            "--json",
        ],
    )
    check(ent64["status"] == "OK", f"Expected OK, got {ent64}")
    check(ent64["recommended"]["total_active_nodes"] == 64, "Active nodes mismatch")
    check(ent64["recommended"]["required_feature_mask"] == "0x023F", "Feature mask mismatch")

    # Enterprise 1025-node non-power-of-two quotient+remainder
    ent1025 = _run_advisor_json(
        ctx,
        [
            "--query",
            "--edition",
            "enterprise",
            "--nodes",
            "1025",
            "--workload",
            "archive",
            "--objective",
            "capacity",
            "--json",
        ],
    )
    check(ent1025["status"] == "OK", f"Expected OK, got {ent1025}")
    check(ent1025["recommended"]["total_active_nodes"] == 1024, "1025-node active count mismatch")
    check(ent1025["recommended"]["spare_nodes"] == 1, "1025-node spare count mismatch")

    # Switch plan APPEND_Q -> CONDITIONAL_NEEDS_STRIPE_PROOF with exit 0
    sw = _run_advisor_json(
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
    check(sw["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF", f"Unexpected switch status: {sw}")
    check(sw["operation"] == "APPEND_Q", "Switch operation mismatch")
    check(sw["min_target_capacity_bytes"] == 8388608, "min_target_capacity_bytes mismatch")
    return 0


def test_f2_t1_04_hfs_topology_recommend_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    requests = [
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
    for idx, req in enumerate(requests):
        req_file = ctx.workdir / f"req_{idx}.json"
        req_file.write_text(json.dumps(req), encoding="utf-8")

        oracle = _run_advisor_json(
            ctx, ["--query", "--request-json", str(req_file), "--json"], expected_rc=0
        )
        cpp_res = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(req_file), "--json"],
            env=env,
        )
        check(
            cpp_res.returncode == 0,
            f"hfs topology recommend failed for req {idx}: {cpp_res.stderr}",
        )
        outer = json.loads(cpp_res.stdout)
        assert_cli_v21_envelope(
            outer,
            expected_cmd="topology.recommend",
            expected_ok=True,
            expected_exit_code=0,
        )
        check(
            outer["data"] == oracle,
            f"hfs topology recommend parity mismatch on req {idx}",
        )
    return 0


def test_f2_t1_05_hfs_topology_explain_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)

    oracle = _run_advisor_json(
        ctx,
        [
            "--query",
            "--request-json",
            "-",
            "--json",
        ],
        input_data=json.dumps(
            {
                "edition": "enterprise",
                "storage_nodes": 64,
                "workload": "mixed",
                "requested_dimensions": 2,
                "requested_axis_parity": 2,
            }
        ),
        expected_rc=0,
    )
    exp_rec = oracle["recommended"]

    res = ctx.run_cmd(
        [
            hfs,
            "topology",
            "explain",
            "--geometry",
            "8x8",
            "--json",
        ],
        env=env,
    )
    check(res.returncode == 0, f"hfs topology explain failed: {res.stderr}")
    outer = json.loads(res.stdout)
    assert_cli_v21_envelope(
        outer,
        expected_cmd="topology.explain",
        expected_ok=True,
        expected_exit_code=0,
    )
    data = outer["data"]
    check(data["d_min_stopping_set"] == exp_rec["d_min_stopping_set"], "d_min_stopping_set mismatch")
    check(data["f_any_guaranteed"] == exp_rec["f_any_guaranteed"], "f_any_guaranteed mismatch")
    check(data["r_repair_min_reads"] == exp_rec["r_repair_min_reads"], "r_repair_min_reads mismatch")
    check(abs(data["efficiency_eta"] - exp_rec["efficiency_eta"]) < 1e-6, "efficiency_eta mismatch")
    return 0


def test_f2_t1_06_hfs_topology_plan_switch_and_switch_parity(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)

    oracle_sw = _run_advisor_json(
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
    cpp_plan = ctx.run_cmd(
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
    check(
        cpp_plan.returncode == 0,
        f"Expected exit 0 for CONDITIONAL_NEEDS_STRIPE_PROOF, got {cpp_plan.returncode}: {cpp_plan.stderr}",
    )
    outer_plan = json.loads(cpp_plan.stdout)
    assert_cli_v21_envelope(
        outer_plan,
        expected_cmd="topology.plan-switch",
        expected_ok=True,
        expected_exit_code=0,
    )
    check(
        outer_plan["data"]["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF",
        f"Expected CONDITIONAL_NEEDS_STRIPE_PROOF, got {outer_plan['data'].get('status')}",
    )
    for key in ("operation", "min_target_capacity_bytes", "min_per_device_bytes"):
        check(
            outer_plan["data"][key] == oracle_sw[key],
            f"Mismatch on switch_plan.{key}: {outer_plan['data'][key]} != {oracle_sw[key]}",
        )

    plan_uuid = outer_plan["data"].get("plan_uuid", "0194b8c2-0000-4000-8000-000000000002")
    cpp_sw = ctx.run_cmd(
        [hfs, "topology", "switch", "--plan-uuid", plan_uuid, "--json"],
        env=env,
    )
    check(
        cpp_sw.returncode in (0, 2, 3),
        f"Unexpected switch exit {cpp_sw.returncode}: {cpp_sw.stderr}",
    )
    sw_obj = json.loads(cpp_sw.stdout)
    assert_cli_v21_envelope(
        sw_obj,
        expected_cmd="topology.switch",
        expected_ok=(cpp_sw.returncode == 0),
        expected_exit_code=cpp_sw.returncode,
    )
    check(sw_obj["exit_code"] == cpp_sw.returncode, "switch envelope exit_code mismatch")
    check(sw_obj["ok"] == (cpp_sw.returncode == 0), "switch envelope ok mismatch")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F2_T1_01",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="advisor_query.py --self-test passes under python3 -O (196,860 masks, 720 perms)",
            fn=test_f2_t1_01_advisor_self_test_under_python_O,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T1_02",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="advisor_query.py --generate-truth deterministic vs committed Blueprint_Topology_Advisor_Truth.{json,md}",
            fn=test_f2_t1_02_generate_truth_determinism_in_workdir,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T1_03",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="advisor_query.py baseline Community/Enterprise recommend & APPEND_Q switch oracle",
            fn=test_f2_t1_03_oracle_baseline_profiles_and_switch,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T1_04",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="hfs topology recommend --json parity vs advisor_query.py",
            fn=test_f2_t1_04_hfs_topology_recommend_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T1_05",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="hfs topology explain --geometry 8x8 --json parity",
            fn=test_f2_t1_05_hfs_topology_explain_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T1_06",
            tier=1,
            hw_tier="T0",
            feature="F2",
            title="hfs topology plan-switch & switch parity (CONDITIONAL_NEEDS_STRIPE_PROOF exit 0)",
            fn=test_f2_t1_06_hfs_topology_plan_switch_and_switch_parity,
        )
    )
