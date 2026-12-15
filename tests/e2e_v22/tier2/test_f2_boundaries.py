"""Tier 2 boundary & negative E2E tests for F2: Topology Advisor Parity & Rejections."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List

from lib.assertions import assert_cli_v21_envelope, check
from lib.env import E2EContext
from lib.registry import E2ETestCase, TestRegistry


def _state_env(ctx: E2EContext) -> Dict[str, str]:
    sdir = ctx.workdir / "state"
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _query_oracle(ctx: E2EContext, payload: Dict[str, Any], *, expected_rc: int = 2) -> Dict[str, Any]:
    res = ctx.run_advisor(
        ["--query", "--request-json", "-", "--json"],
        input_data=json.dumps(payload, allow_nan=True),
    )
    check(
        res.returncode == expected_rc,
        f"Expected exit {expected_rc}, got {res.returncode}: {res.stderr}\n{res.stdout}",
    )
    return json.loads(res.stdout)


def _plan_switch_oracle(ctx: E2EContext, payload: Dict[str, Any], *, expected_rc: int = 2) -> Dict[str, Any]:
    res = ctx.run_advisor(
        ["--plan-switch", "--request-json", "-", "--json"],
        input_data=json.dumps(payload),
    )
    check(
        res.returncode == expected_rc,
        f"Expected exit {expected_rc}, got {res.returncode}: {res.stderr}\n{res.stdout}",
    )
    return json.loads(res.stdout)


def test_f2_t2_01_needs_input_and_type_precedence(ctx: E2EContext) -> int:
    # Missing mandatory fields -> NEEDS_INPUT exit 2
    ni = _query_oracle(ctx, {"edition": "enterprise"}, expected_rc=2)
    check(ni["status"] == "NEEDS_INPUT", f"Expected NEEDS_INPUT, got {ni}")
    check("storage_nodes" in ni["missing_fields"], "storage_nodes missing from missing_fields")
    check("workload" in ni["missing_fields"], "workload missing from missing_fields")

    # required_rack_failures > 0 without rack_count or rack_occupancy -> NEEDS_INPUT
    ni_dom = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 16,
            "workload": "mixed",
            "required_rack_failures": 1,
        },
        expected_rc=2,
    )
    check(ni_dom["status"] == "NEEDS_INPUT", f"Expected NEEDS_INPUT, got {ni_dom}")
    check("rack_count_or_rack_occupancy" in ni_dom["missing_fields"], "rack_count_or_rack_occupancy missing")

    # Invalid required_*_failures type MUST fail with E_INVALID_INPUT BEFORE NEEDS_INPUT!
    bad_type = _query_oracle(
        ctx,
        {"edition": "enterprise", "required_rack_failures": "bad"},
        expected_rc=2,
    )
    check(bad_type["status"] == "REJECTED", f"Expected REJECTED, got {bad_type}")
    check(
        any(r["code"] == "E_INVALID_INPUT" for r in bad_type["rejections"]),
        f"Expected E_INVALID_INPUT, got {bad_type}",
    )
    return 0


def test_f2_t2_02_strict_boolean_int_nan_shard_bytes_validation(ctx: E2EContext) -> int:
    # String "false" MUST NOT coerce to True
    str_bool = _query_oracle(
        ctx,
        {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "unified_sla": "false"},
        expected_rc=2,
    )
    check(str_bool["status"] == "REJECTED", "str_bool must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in str_bool["rejections"]), "str_bool must give E_INVALID_INPUT")

    # Boolean true for integer storage_nodes MUST reject (bool is subclass of int in Python!)
    bool_int = _query_oracle(
        ctx,
        {"edition": "enterprise", "storage_nodes": True, "workload": "mixed"},
        expected_rc=2,
    )
    check(bool_int["status"] == "REJECTED", "bool_int must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in bool_int["rejections"]), "bool_int must give E_INVALID_INPUT")

    # bg_share=0 MUST reject E_INVALID_INPUT (no ZeroDivisionError)
    bg_zero = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 8,
            "workload": "mixed",
            "repair_window_sec": 3600,
            "bg_share": 0,
        },
        expected_rc=2,
    )
    check(bg_zero["status"] == "REJECTED", "bg_zero must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in bg_zero["rejections"]), "bg_zero must give E_INVALID_INPUT")

    # Explicit NaN and Inf MUST reject E_INVALID_INPUT with exit 2
    nan_req = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 8,
            "workload": "mixed",
            "repair_window_sec": float("nan"),
        },
        expected_rc=2,
    )
    check(nan_req["status"] == "REJECTED", "NaN repair_window_sec must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in nan_req["rejections"]), "NaN must give E_INVALID_INPUT")

    inf_req = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 8,
            "workload": "mixed",
            "repair_window_sec": 3600,
            "bg_share": float("inf"),
        },
        expected_rc=2,
    )
    check(inf_req["status"] == "REJECTED", "Inf bg_share must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in inf_req["rejections"]), "Inf must give E_INVALID_INPUT")

    # Bad shard_bytes & mismatched node_capacities_tb length
    bad_shard = _query_oracle(
        ctx,
        {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "shard_bytes": 12345},
        expected_rc=2,
    )
    check(bad_shard["status"] == "REJECTED", "bad_shard must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in bad_shard["rejections"]), "bad_shard must give E_INVALID_INPUT")

    bad_caps = _query_oracle(
        ctx,
        {
            "edition": "community",
            "storage_nodes": 4,
            "workload": "mixed",
            "node_capacities_tb": [10, 10, 10],
        },
        expected_rc=2,
    )
    check(bad_caps["status"] == "REJECTED", "bad_caps must reject")
    check(any(r["code"] == "E_INVALID_INPUT" for r in bad_caps["rejections"]), "bad_caps must give E_INVALID_INPUT")
    return 0


def test_f2_t2_03_empty_domains_and_bin_packing_traps(ctx: E2EContext) -> int:
    # Empty domains [8, 8, 0, 0] -> only 2 occupied AZs -> E_QUORUM_UNAVAILABLE
    emp = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 16,
            "workload": "mixed",
            "az_occupancy": [8, 8, 0, 0],
            "required_az_failures": 1,
        },
        expected_rc=2,
    )
    check(emp["status"] == "REJECTED", "empty AZ domains must reject")
    check(any(r["code"] == "E_QUORUM_UNAVAILABLE" for r in emp["rejections"]), "Expected E_QUORUM_UNAVAILABLE")

    # [3, 3, 3, 3, 2, 2] on 4x4 R5 (f=1) and 4x4 R6 (f=2) -> E_DOMAIN_OVERLOAD
    for par, req_f in ((1, 1), (2, 2)):
        bp = _query_oracle(
            ctx,
            {
                "edition": "enterprise",
                "storage_nodes": 16,
                "workload": "mixed",
                "rack_occupancy": [3, 3, 3, 3, 2, 2],
                "required_rack_failures": req_f,
                "requested_dimensions": 2,
                "requested_axis_parity": par,
            },
            expected_rc=2,
        )
        check(bp["status"] == "REJECTED", "bin-pack [3,3,3,3,2,2] must reject")
        check(any(r["code"] == "E_DOMAIN_OVERLOAD" for r in bp["rejections"]), "Expected E_DOMAIN_OVERLOAD")

    # 32 nodes [7, 7, 7, 7, 4] on 2x(4x4) R5 f=1 REJECTS, while 2x(4x4) R6 f=1 ACCEPTS
    r5_bad = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 32,
            "workload": "mixed",
            "rack_occupancy": [7, 7, 7, 7, 4],
            "required_rack_failures": 1,
            "requested_dimensions": 2,
            "requested_axis_parity": 1,
            "requested_max_axis_width": 4,
        },
        expected_rc=2,
    )
    check(r5_bad["status"] == "REJECTED", "r5_bad must reject")
    check(any(r["code"] == "E_DOMAIN_OVERLOAD" for r in r5_bad["rejections"]), "Expected E_DOMAIN_OVERLOAD")

    r6_ok = _query_oracle(
        ctx,
        {
            "edition": "enterprise",
            "storage_nodes": 32,
            "workload": "mixed",
            "rack_occupancy": [7, 7, 7, 7, 4],
            "required_rack_failures": 1,
            "requested_dimensions": 2,
            "requested_axis_parity": 2,
            "requested_max_axis_width": 4,
        },
        expected_rc=0,
    )
    check(r6_ok["status"] == "OK", "r6_ok must accept")
    check(r6_ok["recommended"]["cells"] == 2, "Expected 2 cells")
    check(r6_ok["recommended"]["sides"] == [4, 4], "Expected 4x4 cell sides")
    check(r6_ok["recommended"]["parities"] == [2, 2], "Expected 2,2 parities")
    return 0


def test_f2_t2_04_multi_stripe_drop_q_and_interior_axis_append_q(ctx: E2EContext) -> int:
    # Multi-stripe DROP_Q: 8 RAID-6 -> 8 RAID-5 with 7*4 MiB > min(6,7)*4 MiB
    dq = _plan_switch_oracle(
        ctx,
        {
            "from_sides": [8],
            "from_parities": [2],
            "to_sides": [8],
            "to_parities": [1],
            "logical_bytes": 7 * 4 * 1024 * 1024,
            "removed_planes_zero_padded": True,
            "requested_fast_path": "DROP_Q",
        },
        expected_rc=2,
    )
    check(dq["status"] == "REJECTED", "Multi-stripe DROP_Q must reject")
    check(dq.get("fallback_operation") == "RESTRIPE", "Expected fallback_operation RESTRIPE")
    check(any(r["code"] == "E_APPEND_Q_INELIGIBLE" for r in dq["rejections"]), "Expected E_APPEND_Q_INELIGIBLE")

    # Interior-axis APPEND_Q: [4,4] (1,1) -> [4,4] (2,1) (axis 0 < d-1)
    aq = _plan_switch_oracle(
        ctx,
        {
            "from_sides": [4, 4],
            "from_parities": [1, 1],
            "to_sides": [4, 4],
            "to_parities": [2, 1],
            "logical_bytes": 4 * 4 * 1024 * 1024,
            "removed_planes_zero_padded": True,
            "requested_fast_path": "APPEND_Q",
        },
        expected_rc=2,
    )
    check(aq["status"] == "REJECTED", "Interior-axis APPEND_Q must reject")
    check(aq.get("fallback_operation") == "RESTRIPE", "Expected fallback_operation RESTRIPE")
    check(any(r["code"] == "E_APPEND_Q_INELIGIBLE" for r in aq["rejections"]), "Expected E_APPEND_Q_INELIGIBLE")
    return 0


def test_f2_t2_05_all_remaining_rejection_codes_matrix(ctx: E2EContext) -> int:
    query_matrix = [
        ("E_EDITION_LIMIT", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}),
        ("E_NOT_POWER_OF_TWO", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}),
        (
            "E_EMPTY_AXIS",
            {
                "edition": "enterprise",
                "storage_nodes": 8,
                "workload": "mixed",
                "requested_max_axis_width": 2,
                "requested_axis_parity": 2,
            },
        ),
        (
            "E_GF_WIDTH",
            {
                "edition": "enterprise",
                "storage_nodes": 512,
                "workload": "mixed",
                "requested_max_axis_width": 512,
            },
        ),
        (
            "E_DIMENSION_LIMIT",
            {
                "edition": "enterprise",
                "storage_nodes": 128,
                "workload": "mixed",
                "requested_dimensions": 7,
            },
        ),
        (
            "E_DOMAIN_ALIAS",
            {
                "edition": "enterprise",
                "storage_nodes": 64,
                "workload": "mixed",
                "shared_rack_tor_alias": True,
            },
        ),
        (
            "E_NODE_COLOCATION",
            {
                "edition": "enterprise",
                "storage_nodes": 8,
                "drives_per_node": 24,
                "workload": "mixed",
                "allow_node_colocation": True,
            },
        ),
        (
            "E_HOT_WEAKER_THAN_SLA",
            {
                "edition": "enterprise",
                "storage_nodes": 8,
                "workload": "sequential_media",
                "required_any_failures": 2,
                "hot_replication": 0,
                "unified_sla": True,
            },
        ),
        (
            "E_STRIPE_TOO_LARGE",
            {
                "edition": "enterprise",
                "storage_nodes": 131072,
                "workload": "mixed",
                "force_single_cell": True,
                "allow_unqualified": True,
            },
        ),
        (
            "E_UNQUALIFIED_PROFILE",
            {
                "edition": "enterprise",
                "storage_nodes": 64,
                "workload": "mixed",
                "require_signed_qualification": True,
            },
        ),
        (
            "E_REPAIR_WINDOW_EXCEEDED",
            {
                "edition": "enterprise",
                "storage_nodes": 8,
                "workload": "mixed",
                "repair_window_sec": 0.001,
                "live_bytes_per_drive_tb": 8.0,
            },
        ),
        (
            "SLA_UNSATISFIABLE",
            {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "required_any_failures": 99},
        ),
    ]
    for expected_code, req in query_matrix:
        resp = _query_oracle(ctx, req, expected_rc=2)
        codes = {r["code"] for r in resp.get("rejections", [])}
        check(
            resp["status"] == "REJECTED" and expected_code in codes,
            f"Expected {expected_code}, got {resp}",
        )

    enospc = _plan_switch_oracle(
        ctx,
        {
            "from_sides": [8],
            "from_parities": [1],
            "to_sides": [8],
            "to_parities": [2],
            "logical_bytes": 10 * (1024**3),
            "free_target_bytes": 1024,
        },
        expected_rc=2,
    )
    check(enospc["status"] == "REJECTED", "enospc must reject")
    check(any(r["code"] == "E_MIGRATION_ENOSPC" for r in enospc["rejections"]), "Expected E_MIGRATION_ENOSPC")
    return 0


def test_f2_t2_06_signed_qualification_manifest_tamper_and_hfs_parity(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    _, pub_pem = ctx.keys.ed25519_keypair("m055-qual-signer")

    unsigned = {
        "schema": "harnessfs.w6.qualification_profiles.v1",
        "signer_key_id": "m055-ephemeral-test",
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
    sig_hex = ctx.keys.sign_ed25519("m055-qual-signer", unsigned_bytes).hex()

    valid_manifest = dict(
        unsigned,
        manifest_sha256=man_sha,
        ed25519_signature_hex=sig_hex,
    )
    valid_path = ctx.workdir / "qual_valid.json"
    valid_path.write_text(json.dumps(valid_manifest), encoding="utf-8")

    # Tampered signature (flip last hex char)
    bad_sig_hex = sig_hex[:-1] + ("0" if sig_hex[-1] != "0" else "1")
    tampered_manifest = dict(valid_manifest, ed25519_signature_hex=bad_sig_hex)
    tampered_path = ctx.workdir / "qual_tampered.json"
    tampered_path.write_text(json.dumps(tampered_manifest), encoding="utf-8")

    req_valid = {
        "edition": "enterprise",
        "storage_nodes": 64,
        "workload": "mixed",
        "requested_dimensions": 2,
        "requested_axis_parity": 2,
        "require_signed_qualification": True,
        "qualification_manifest": str(valid_path),
        "qualification_public_key_pem": str(pub_pem),
    }
    oracle_ok = _query_oracle(ctx, req_valid, expected_rc=0)
    check(oracle_ok["recommended"]["qualification_status"] == "QUALIFIED_SIGNED", "Expected QUALIFIED_SIGNED")

    req_bad = dict(req_valid, qualification_manifest=str(tampered_path))
    oracle_bad = _query_oracle(ctx, req_bad, expected_rc=2)
    check(
        any(r["code"] == "E_UNQUALIFIED_PROFILE" for r in oracle_bad["rejections"]),
        "Expected E_UNQUALIFIED_PROFILE on tampered manifest",
    )

    # Verify hfs topology recommend matches oracle on both signed and tampered manifests
    for label, req_obj, exp_rc in (
        ("valid", req_valid, 0),
        ("tampered", req_bad, 2),
    ):
        rfile = ctx.workdir / f"qual_req_{label}.json"
        rfile.write_text(json.dumps(req_obj), encoding="utf-8")
        cpp_res = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(rfile), "--json"],
            env=env,
        )
        check(
            cpp_res.returncode == exp_rc,
            f"hfs topology recommend ({label} manifest) returned {cpp_res.returncode} != {exp_rc}: {cpp_res.stderr}",
        )
        outer = json.loads(cpp_res.stdout)
        assert_cli_v21_envelope(
            outer,
            expected_cmd="topology.recommend",
            expected_ok=(exp_rc == 0),
            expected_exit_code=exp_rc,
        )
        if exp_rc == 0:
            check(
                outer["data"]["recommended"]["qualification_status"] == "QUALIFIED_SIGNED",
                "hfs must report QUALIFIED_SIGNED on valid manifest",
            )
        else:
            check(
                any(
                    r["code"] == "E_UNQUALIFIED_PROFILE"
                    for r in outer["data"].get("rejections", [])
                ),
                "hfs must report E_UNQUALIFIED_PROFILE on tampered manifest",
            )
    return 0


def test_f2_t2_07_hfs_topology_boundary_parity_suite(ctx: E2EContext) -> int:
    hfs = ctx.require_hfs()
    env = _state_env(ctx)
    edge_cases: List[tuple[str, Dict[str, Any], int]] = [
        ("needs_input", {"edition": "enterprise"}, 2),
        ("str_bool", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "unified_sla": "false"}, 2),
        ("empty_az", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "az_occupancy": [8, 8, 0, 0], "required_az_failures": 1}, 2),
        ("binpack_333322", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1}, 2),
        ("binpack_77774_r6", {"edition": "enterprise", "storage_nodes": 32, "workload": "mixed", "rack_occupancy": [7, 7, 7, 7, 4], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 2, "requested_max_axis_width": 4}, 0),
        ("sla_99", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "required_any_failures": 99}, 2),
    ]
    for name, req, exp_rc in edge_cases:
        rf = ctx.workdir / f"edge_{name}.json"
        rf.write_text(json.dumps(req), encoding="utf-8")
        oracle = _query_oracle(ctx, req, expected_rc=exp_rc)
        cpp_res = ctx.run_cmd(
            [hfs, "topology", "recommend", "--request-json", str(rf), "--json"],
            env=env,
        )
        check(
            cpp_res.returncode == exp_rc,
            f"hfs topology parity rc mismatch on {name}: {cpp_res.returncode} != {exp_rc}",
        )
        outer = json.loads(cpp_res.stdout)
        assert_cli_v21_envelope(
            outer,
            expected_cmd="topology.recommend",
            expected_ok=(exp_rc == 0),
            expected_exit_code=exp_rc,
        )
        check(
            outer["data"]["status"] == oracle["status"],
            f"Status mismatch on {name}: {outer['data']['status']} != {oracle['status']}",
        )
        if exp_rc == 0:
            check(
                outer["data"]["recommended"] == oracle["recommended"],
                f"Recommended mismatch on {name}",
            )
        else:
            got_codes = {r["code"] for r in outer["data"].get("rejections", [])}
            exp_codes = {r["code"] for r in oracle.get("rejections", [])}
            check(got_codes == exp_codes, f"Rejection mismatch on {name}: {got_codes} != {exp_codes}")
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F2_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="NEEDS_INPUT missing fields vs required_*_failures type precedence (exit 2)",
            fn=test_f2_t2_01_needs_input_and_type_precedence,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="Strict boolean, int, bg_share=0, NaN/Inf, shard_bytes & node_capacities_tb validation",
            fn=test_f2_t2_02_strict_boolean_int_nan_shard_bytes_validation,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="Empty domains [8,8,0,0] and bin-packing traps [3,3,3,3,2,2] / [7,7,7,7,4]",
            fn=test_f2_t2_03_empty_domains_and_bin_packing_traps,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_04",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="Multi-stripe DROP_Q and interior-axis APPEND_Q rejection -> RESTRIPE fallback",
            fn=test_f2_t2_04_multi_stripe_drop_q_and_interior_axis_append_q,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_05",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="Complete 14+3 mandatory rejection codes matrix",
            fn=test_f2_t2_05_all_remaining_rejection_codes_matrix,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_06",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="Cryptographic qualification manifest verify vs tamper -> E_UNQUALIFIED_PROFILE",
            fn=test_f2_t2_06_signed_qualification_manifest_tamper_and_hfs_parity,
        )
    )
    registry.register(
        E2ETestCase(
            id="F2_T2_07",
            tier=2,
            hw_tier="T0",
            feature="F2",
            title="C++ hfs topology vs advisor_query.py edge-case parity suite",
            fn=test_f2_t2_07_hfs_topology_boundary_parity_suite,
        )
    )
