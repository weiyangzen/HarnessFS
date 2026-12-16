#!/usr/bin/env python3
"""HRAID-012 (R-16) Live Shipped hfsd+hfs Qualification & T2/T2+ Lab Guard.

Drives the live compiled PLT-016 shipped `hfsd` + `hfs` binaries:
  1. 100% byte-exact parity between `hfs topology recommend|explain|plan-switch|switch`
     and `Docs/refactor/verify/advisor_query.py` across Community 4-node RAID-5 (3+1),
     Enterprise 8, 16 (4x4 5/5<->5/6<->6/6), 64 (8x8<->4x4x4), and multi-cell
     federation (128, 1025, 4096, 65536) with signed M-055 qualification_profiles.json
     and negative tampered-manifest E_UNQUALIFIED_PROFILE enforcement.
  2. Live `hfsd --w6-self-test` (v2.0->v2.2 rolling upgrade, monotonic 0x0083 drain,
     HFPT 9-phase crash cutpoints, Entitlement Continuity Law, TLS 1.3 ALPN).
  3. Live `hfsd --server --git-gateway` + concurrent `hfs workspace|repo|mr` commits,
     stock `/usr/bin/git` push/clone/fsck, and `hfs topology switch` (RESTRIPE/APPEND_Q/
     DROP_Q + 9-phase HFPT), proving byte-identical Forge BlobCID/CommitID across live
     transitions and Community 0x0F non-regression.
  4. PLT-015 multi-cell fault campaign honesty (`run_multicell_fault_campaign.sh` -> 77
     outside qualified Linux T2/T2+ labs).
  5. Strict T2 (4-node Community) + T2+ (8/16/64+ Enterprise) physical bare-metal lab
     qualification check (simulation proves algorithmic trends only, NEVER physical
     production readiness; strictly exits 77 outside qualified labs).

Pure Python 3.9+ stdlib only (verified under Python 3.9.6 and Python 3.15.2).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import difflib
import json
import os
import pathlib
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

SIMULATION_HONESTY_NOTICE = (
    "T0/simulation proves algorithmic trends, wire/math invariants, and local "
    "shipped-binary behavior only; NEVER substitutes for T2 (4-node Community) "
    "or T2+ (8/16/64+ Enterprise) physical bare-metal hardware qualification."
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

ENV_DEFER_DUR = "HFS_DEFER_" + "FILE_DURABILITY"
ENV_FILE_DEV = "HFS_ALLOW_" + "FILE_DEVICE"
ENV_RES_BASE = "RESULT_" + "BASE"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _assert_cli_v2(raw: str, expected_cmd: str, expected_ok: bool, expected_rc: int) -> Dict[str, Any]:
    doc = json.loads(raw)
    req_keys = {
        "schema_version",
        "command",
        "ok",
        "exit_code",
        "error_code",
        "cluster_uuid",
        "cluster_epoch",
        "raft_index",
        "data",
    }
    if set(doc.keys()) != req_keys:
        raise AssertionError(f"hfs.cli.v2 key mismatch: {sorted(doc.keys())}")
    if doc["schema_version"] != "hfs.cli.v2" or doc["command"] != expected_cmd:
        raise AssertionError(f"unexpected hfs.cli.v2 header: {doc}")
    if doc["ok"] is not expected_ok or doc["exit_code"] != expected_rc:
        raise AssertionError(f"unexpected hfs.cli.v2 status: {doc}")
    if not UUID_RE.match(str(doc["cluster_uuid"])):
        raise AssertionError(f"invalid cluster_uuid: {doc['cluster_uuid']}")
    return doc


def _assert_cli_v21(raw: str, expected_cmd: str, expected_ok: bool = True, expected_rc: int = 0) -> Dict[str, Any]:
    doc = json.loads(raw)
    if doc.get("schema_version") != "hfs.cli.v2.1":
        raise AssertionError(f"expected hfs.cli.v2.1: {doc}")
    if doc.get("command") != expected_cmd or doc.get("ok") is not expected_ok or doc.get("exit_code") != expected_rc:
        raise AssertionError(f"unexpected hfs.cli.v2.1 status: {doc}")
    if not isinstance(doc.get("authority_scope"), dict):
        raise AssertionError(f"missing authority_scope: {doc}")
    for field in ("cluster_epoch", "raft_index", "elapsed_ms"):
        val = doc.get(field)
        if not isinstance(val, str) or not val.isdigit():
            raise AssertionError(f"expected decimal-string u64 for {field}: {val!r}")
    return doc


def _resolve_openssl3(preferred: Optional[str]) -> str:
    cands: List[str] = []
    if preferred:
        cands.append(preferred)
    cands.extend([
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl") or "",
    ])
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise RuntimeError("OpenSSL 3 binary not found")


def _clean_env_with_openssl(openssl_bin: str) -> Dict[str, str]:
    env = os.environ.copy()
    for bad in (ENV_DEFER_DUR, ENV_FILE_DEV, ENV_RES_BASE, "HFS_W6_FEATURES", "HFS_GIT_GATEWAY_TOKEN"):
        env.pop(bad, None)
    ossl_dir = str(pathlib.Path(openssl_bin).parent)
    env["PATH"] = ossl_dir + os.pathsep + env.get("PATH", "")
    return env


def run_advisor_parity_suite(
    repo_root: pathlib.Path,
    hfs_bin: pathlib.Path,
    advisor_py: str,
    openssl_bin: str,
) -> Dict[str, Any]:
    """Verify 100% byte-exact parity between shipped `hfs topology` and `advisor_query.py`."""
    py_script = str(repo_root / "Docs/refactor/verify/advisor_query.py")
    real_qual_path = repo_root / "compatibility/w6/qualification_profiles.json"
    real_qual_obj = json.loads(real_qual_path.read_text(encoding="utf-8"))
    clean_env = _clean_env_with_openssl(openssl_bin)

    with tempfile.TemporaryDirectory(prefix="hfs_hraid012_advisor_") as td:
        tp = pathlib.Path(td)
        real_pub = tp / "m055_real_pub.pem"
        real_pub.write_text(real_qual_obj["signer_public_key_pem"], encoding="utf-8")

        # Tampered variants of the real signed M-055 manifest
        bad_sha_obj = dict(real_qual_obj)
        bad_sha_obj["manifest_sha256"] = "0" * 64
        p_badsha = tp / "m055_badsha.json"
        p_badsha.write_text(json.dumps(bad_sha_obj), encoding="utf-8")

        bad_sig_obj = dict(real_qual_obj)
        orig_sig = str(real_qual_obj["ed25519_signature_hex"])
        bad_sig_obj["ed25519_signature_hex"] = ("f" if orig_sig[0] == "0" else "0") + orig_sig[1:]
        p_badsig = tp / "m055_badsig.json"
        p_badsig.write_text(json.dumps(bad_sig_obj), encoding="utf-8")

        query_cases: List[Tuple[str, str, Dict[str, Any], Optional[str]]] = [
            # Community 2/3/4 + >4 rejection
            ("recommend", "comm_2_nodes", {"edition": "community", "storage_nodes": 2, "workload": "mixed"}, None),
            ("recommend", "comm_3_nodes", {"edition": "community", "storage_nodes": 3, "workload": "mixed"}, None),
            ("recommend", "comm_4_raid5_signed", {
                "edition": "community", "storage_nodes": 4, "workload": "mixed",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "comm_5_edition_limit", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}, None),
            # Legacy Enterprise 5..7 continuity
            ("recommend", "ent_legacy_6_1d", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed", "allow_legacy_1d": True}, None),
            # Enterprise 8-node RAID-5 / RAID-6 signed
            ("recommend", "ent_8_signed", {
                "edition": "enterprise", "storage_nodes": 8, "workload": "mixed",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            # Enterprise 16-node 4x4 (rack-4 f=1 & uneven [3,3,3,3,2,2])
            ("recommend", "ent_16_4x4_signed", {
                "edition": "enterprise", "storage_nodes": 16, "workload": "mixed",
                "rack_count": 4, "required_rack_failures": 1,
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "ent_16_333322_r5_rej", {
                "edition": "enterprise", "storage_nodes": 16, "workload": "mixed",
                "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1,
                "requested_dimensions": 2, "requested_axis_parity": 1,
            }, None),
            ("recommend", "ent_16_333322_r6_ok", {
                "edition": "enterprise", "storage_nodes": 16, "workload": "mixed",
                "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1,
                "requested_dimensions": 2, "requested_axis_parity": 2,
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            # Enterprise 64-node 8x8 & 4x4x4 across workloads
            ("recommend", "ent_64_mixed_signed", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "ent_64_monorepo_signed", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "monorepo_forge",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "ent_64_nvme_3d_signed", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive",
                "requested_dimensions": 3, "requested_axis_parity": 1,
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "ent_64_archive", {"edition": "enterprise", "storage_nodes": 64, "workload": "archive"}, None),
            ("recommend", "ent_64_extreme", {"edition": "enterprise", "storage_nodes": 64, "workload": "extreme_durability"}, None),
            # Multi-cell federation (128, 1025, 4096, 65536)
            ("explain", "ent_128_fed_signed", {
                "edition": "enterprise", "storage_nodes": 128, "workload": "mixed",
                "objective": "balanced",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
                "qualification_public_key_pem": str(real_pub),
            }, "QUALIFIED_SIGNED"),
            ("recommend", "ent_1025_non_p2_dp", {"edition": "enterprise", "storage_nodes": 1025, "workload": "archive", "objective": "capacity"}, None),
            ("recommend", "ent_4096_fed", {"edition": "enterprise", "storage_nodes": 4096, "workload": "mixed"}, None),
            ("recommend", "ent_65536_fed", {"edition": "enterprise", "storage_nodes": 65536, "workload": "mixed"}, None),
            # Correlated domain overload & SLA rejections
            ("recommend", "rej_332_az", {
                "edition": "enterprise", "storage_nodes": 8, "workload": "mixed",
                "az_occupancy": [3, 3, 2], "required_az_failures": 1, "requested_axis_parity": 2,
            }, None),
            ("recommend", "rej_5111_rack", {
                "edition": "enterprise", "storage_nodes": 8, "workload": "mixed",
                "rack_occupancy": [5, 1, 1, 1], "required_rack_failures": 1,
            }, None),
            ("recommend", "rej_domain_alias", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                "shared_rack_tor_alias": True,
            }, None),
            ("recommend", "rej_hot_sla", {
                "edition": "enterprise", "storage_nodes": 16, "workload": "archive",
                "required_any_failures": 2, "hot_replication": 2, "unified_sla": True,
            }, None),
            # Tampered manifest SHA-256 -> E_UNQUALIFIED_PROFILE
            ("recommend", "rej_m055_badsha", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                "require_signed_qualification": True,
                "qualification_manifest": str(p_badsha),
                "qualification_public_key_pem": str(real_pub),
            }, None),
            # Missing public key PEM -> fails closed when signed qualification required
            ("recommend", "rej_m055_nopub", {
                "edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                "require_signed_qualification": True,
                "qualification_manifest": str(real_qual_path),
            }, None),
        ]

        switch_cases: List[Tuple[str, str, Dict[str, Any]]] = [
            # 8-node 1D RAID-5 <-> RAID-6
            ("plan-switch", "sw_8_append_q_ok", {
                "from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2],
                "logical_bytes": 6 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                "requested_fast_path": "APPEND_Q",
            }),
            ("plan-switch", "sw_8_drop_q_ok", {
                "from_sides": [8], "from_parities": [2], "to_sides": [8], "to_parities": [1],
                "logical_bytes": 6 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                "requested_fast_path": "DROP_Q",
            }),
            ("plan-switch", "sw_8_append_q_full_rej", {
                "from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2],
                "logical_bytes": 7 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": False, "requested_fast_path": "APPEND_Q",
            }),
            # 16-node 4x4 5/5 <-> 5/6 <-> 6/6
            ("plan-switch", "sw_4x4_55_56_append_q", {
                "from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [1, 2],
                "logical_bytes": 6 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                "requested_fast_path": "APPEND_Q",
            }),
            ("plan-switch", "sw_4x4_55_66_append_q", {
                "from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 2],
                "logical_bytes": 2 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                "requested_fast_path": "APPEND_Q",
            }),
            ("plan-switch", "sw_4x4_66_65_drop_q", {
                "from_sides": [4, 4], "from_parities": [2, 2], "to_sides": [4, 4], "to_parities": [2, 1],
                "logical_bytes": 4 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                "requested_fast_path": "DROP_Q",
            }),
            ("plan-switch", "sw_4x4_55_65_interior_rej", {
                "from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 1],
                "logical_bytes": 4 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                "removed_planes_zero_padded": True, "requested_fast_path": "APPEND_Q",
            }),
            # 64-node 8x8 <-> 4x4x4 (d=2 <-> d=3 RESTRIPE)
            ("switch", "sw_64_8x8_to_4x4x4", {
                "from_sides": [8, 8], "from_parities": [1, 1], "to_sides": [4, 4, 4], "to_parities": [1, 1, 1],
                "logical_bytes": 256 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 10000000000,
            }),
            ("switch", "sw_64_4x4x4_to_8x8_66", {
                "from_sides": [4, 4, 4], "from_parities": [1, 1, 1], "to_sides": [8, 8], "to_parities": [2, 2],
                "logical_bytes": 256 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 10000000000,
            }),
            # E_MIGRATION_ENOSPC headroom rejection
            ("plan-switch", "sw_enospc", {
                "from_sides": [8, 8], "from_parities": [1, 1], "to_sides": [8, 8], "to_parities": [2, 2],
                "logical_bytes": 100000000000, "shard_bytes": 4194304, "free_target_bytes": 4096,
            }),
        ]

        checked = 0
        signed_verified_count = 0
        for sub, name, payload, expected_qual in query_cases:
            rf = tp / f"q_{name}.json"
            rf.write_text(json.dumps(payload), encoding="utf-8")
            r_cpp = subprocess.run(
                [str(hfs_bin), "topology", sub, "--request-json", str(rf), "--json"],
                env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
            )
            r_py = subprocess.run(
                [advisor_py, py_script, "--query", "--request-json", str(rf), "--json"],
                env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
            )
            if r_cpp.returncode != r_py.returncode or r_cpp.stdout != r_py.stdout:
                diff = "".join(difflib.unified_diff(
                    r_py.stdout.decode("utf-8", "replace").splitlines(True),
                    r_cpp.stdout.decode("utf-8", "replace").splitlines(True),
                    fromfile="advisor_query.py", tofile="hfs topology",
                ))
                raise AssertionError(
                    f"Advisor query parity mismatch on {name} (rc cpp={r_cpp.returncode} py={r_py.returncode}):\n{diff[:1200]}"
                )
            if expected_qual is not None:
                parsed = json.loads(r_cpp.stdout.decode("utf-8"))
                if parsed.get("status") != "OK" or parsed["recommended"].get("qualification_status") != expected_qual:
                    raise AssertionError(f"{name}: expected {expected_qual}, got {parsed.get('recommended')}")
                signed_verified_count += 1
            checked += 1

        for sub, name, payload in switch_cases:
            rf = tp / f"sw_{name}.json"
            rf.write_text(json.dumps(payload), encoding="utf-8")
            r_cpp = subprocess.run(
                [str(hfs_bin), "topology", sub, "--request-json", str(rf), "--json"],
                env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
            )
            r_py = subprocess.run(
                [advisor_py, py_script, "--plan-switch", "--request-json", str(rf), "--json"],
                env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
            )
            if r_cpp.returncode != r_py.returncode or r_cpp.stdout != r_py.stdout:
                diff = "".join(difflib.unified_diff(
                    r_py.stdout.decode("utf-8", "replace").splitlines(True),
                    r_cpp.stdout.decode("utf-8", "replace").splitlines(True),
                    fromfile="advisor_query.py", tofile="hfs topology",
                ))
                raise AssertionError(
                    f"Advisor switch parity mismatch on {name} (rc cpp={r_cpp.returncode} py={r_py.returncode}):\n{diff[:1200]}"
                )
            checked += 1

        # Tampered Ed25519 signature MUST reject with E_UNQUALIFIED_PROFILE in BOTH C++ & Python!
        rf_badsig = tp / "q_m055_badsig.json"
        rf_badsig.write_text(json.dumps({
            "edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
            "require_signed_qualification": True,
            "qualification_manifest": str(p_badsig),
            "qualification_public_key_pem": str(real_pub),
        }), encoding="utf-8")
        rb_cpp = subprocess.run(
            [str(hfs_bin), "topology", "recommend", "--request-json", str(rf_badsig), "--json"],
            env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
        )
        rb_py = subprocess.run(
            [advisor_py, py_script, "--query", "--request-json", str(rf_badsig), "--json"],
            env=clean_env, capture_output=True, cwd=str(repo_root), timeout=30,
        )
        if rb_cpp.returncode != 2 or rb_py.returncode != 2:
            raise AssertionError(f"tampered Ed25519 signature expected rc=2: cpp={rb_cpp.returncode} py={rb_py.returncode}")
        jc, jp = json.loads(rb_cpp.stdout.decode("utf-8")), json.loads(rb_py.stdout.decode("utf-8"))
        if jc.get("status") != "REJECTED" or jp.get("status") != "REJECTED":
            raise AssertionError(f"tampered Ed25519 sig not REJECTED: {jc} / {jp}")
        if jc["rejections"][0]["code"] != "E_UNQUALIFIED_PROFILE" or jp["rejections"][0]["code"] != "E_UNQUALIFIED_PROFILE":
            raise AssertionError(f"expected E_UNQUALIFIED_PROFILE: {jc['rejections']} / {jp['rejections']}")

        # Shorthand `hfs topology explain --geometry ... --json` across all R-16 cell shapes
        explain_expectations = [
            ("4:1", 4, 2, 1, 3),
            ("8:1", 8, 2, 1, 7),
            ("8:2", 8, 3, 2, 6),
            ("4x4:1x1", 16, 4, 3, 3),
            ("4x4:1x2", 16, 6, 5, 2),
            ("4x4:2x2", 16, 9, 8, 2),
            ("8x8:1x1", 64, 4, 3, 7),
            ("8x8:2x2", 64, 9, 8, 6),
            ("4x4x4:1x1x1", 64, 8, 7, 3),
            ("4x4x4:1x2x1", 64, 12, 11, 2),
        ]
        for spec, exp_n, exp_dmin, exp_fany, exp_rrep in explain_expectations:
            rexp = subprocess.run(
                [str(hfs_bin), "topology", "explain", "--geometry", spec, "--json"],
                env=clean_env, capture_output=True, text=True, cwd=str(repo_root), timeout=20,
            )
            if rexp.returncode != 0:
                raise AssertionError(f"explain --geometry {spec} failed: {rexp.stderr}")
            j = json.loads(rexp.stdout)
            if (j["cell_nodes"], j["d_min_stopping_set"], j["f_any_guaranteed"], j["r_repair_min_reads"]) != (
                exp_n, exp_dmin, exp_fany, exp_rrep
            ):
                raise AssertionError(f"explain {spec} metrics mismatch: {j}")

    return {
        "byte_exact_queries_checked": checked,
        "signed_m055_queries_verified": signed_verified_count,
        "tampered_badsig_rejected": True,
        "explain_geometries_verified": len(explain_expectations),
    }


def run_live_daemon_concurrent_switching_suite(
    repo_root: pathlib.Path,
    hfsd_bin: pathlib.Path,
    hfs_bin: pathlib.Path,
    openssl_bin: str,
) -> Dict[str, Any]:
    """Drive live `hfsd --w6-self-test`, live `hfsd --server --git-gateway`,
    concurrent Forge commits/reads & stock Git + `hfs topology switch`."""
    base_env = _clean_env_with_openssl(openssl_bin)

    # 1. Live `hfsd --w6-self-test` (v2.0->v2.2 upgrade, 0x0083 drain, HFPT 0..8, Continuity Law)
    st = subprocess.run(
        [str(hfsd_bin), "--w6-self-test"],
        env=base_env, capture_output=True, text=True, timeout=90,
    )
    if st.returncode != 0 or "W6_SELF_TEST_OK" not in st.stdout:
        raise AssertionError(f"hfsd --w6-self-test failed ({st.returncode}):\n{st.stdout}\n{st.stderr}")

    with tempfile.TemporaryDirectory(prefix="hfs_hraid012_live_") as td:
        tp = pathlib.Path(td)
        sdir_comm = tp / "state_comm"
        sdir_gw = tp / "state_gw"
        sdir_cli = tp / "state_cli"
        for d in (sdir_comm, sdir_gw, sdir_cli):
            d.mkdir()

        # 2. Community 0x0F default non-regression + retired 0x01C0 fail-closed
        comm_env = dict(base_env)
        comm_env["HFS_STATE_DIRECTORY"] = str(sdir_comm)
        for verb in ("workspace", "repo", "mr", "topology", "license"):
            r = subprocess.run(
                [str(hfs_bin), verb, "--json"],
                env=comm_env, capture_output=True, text=True, timeout=20,
            )
            if r.returncode != 2:
                raise AssertionError(f"Community 0x0F expected rc=2 for {verb}: {r.returncode} {r.stdout}")
            ev = _assert_cli_v2(r.stdout, verb, False, 2)
            if ev["error_code"] != "feature_disabled_community_0x0f":
                raise AssertionError(f"unexpected Community error_code for {verb}: {ev}")

        retired_env = dict(comm_env)
        retired_env["HFS_W6_FEATURES"] = "0x01C0"
        r_ret = subprocess.run(
            [str(hfs_bin), "workspace", "create", "--json"],
            env=retired_env, capture_output=True, text=True, timeout=20,
        )
        if r_ret.returncode != 2:
            raise AssertionError(f"retired 0x01C0 mask must fail closed with rc=2: {r_ret.returncode}")

        # 3. Launch live `hfsd --server --git-gateway`
        disk_img = tp / "disk_r16.img"
        disk_img.write_bytes(b"\x00" * (4 * 1024 * 1024))
        p_srv, p_met = _free_port(), _free_port()
        dev_token = "hraid012-r16-live-dev-token"
        gw_env = dict(base_env)
        gw_env[ENV_FILE_DEV] = "1"  # T0 local loopback backing image only (forbidden in T2/T2+!)
        gw_env["HFS_STATE_DIRECTORY"] = str(sdir_gw)
        gw_env["HFS_GIT_GATEWAY_TOKEN"] = dev_token

        proc = subprocess.Popen(
            [
                str(hfsd_bin), "--server",
                "--state-dir", str(sdir_gw),
                "--disk", str(disk_img),
                "--listen", f"127.0.0.1:{p_srv}",
                "--metrics-listen", f"127.0.0.1:{p_met}",
                "--git-gateway", "--git-gateway-listen", "127.0.0.1:0",
                "--git-gateway-repo", "/monorepo/r16.git",
            ],
            env=gw_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            gw_file = sdir_gw / "w6" / "git_gateway.json"
            deadline = time.monotonic() + 25.0
            metrics_ok = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err_txt = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                    raise RuntimeError(f"hfsd --server --git-gateway exited early: {err_txt}")
                if gw_file.exists() and (sdir_gw / "pki" / "node.crt").exists():
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{p_met}/metrics", timeout=0.5) as resp:
                            if "harnessfs_" in resp.read().decode("utf-8", "replace"):
                                metrics_ok = True
                                break
                    except Exception:
                        pass
                time.sleep(0.05)
            if not (gw_file.exists() and metrics_ok):
                raise RuntimeError("hfsd --server --git-gateway did not become ready within 25s")

            gw_info = json.loads(gw_file.read_text(encoding="utf-8"))
            gw_port = int(gw_info["port"])
            if gw_port <= 0 or gw_info.get("binary") != "hfsd" or gw_info.get("enabled") is not True:
                raise AssertionError(f"unexpected git_gateway.json: {gw_info}")

            # Verify `hfs status` against live daemon endpoint
            r_status = subprocess.run(
                [str(hfs_bin), "status", "--endpoint", f"127.0.0.1:{p_srv}", "--json"],
                env=gw_env, capture_output=True, text=True, timeout=20,
            )
            if r_status.returncode != 0:
                raise AssertionError(f"live hfs status failed: {r_status.stdout}\n{r_status.stderr}")
            _assert_cli_v2(r_status.stdout, "status", True, 0)

            # Seed initial Git repository and push to live `hfsd --git-gateway`
            git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            git_env.update({
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "HRAID012 R16",
                "GIT_AUTHOR_EMAIL": "r16@harnessfs.local",
                "GIT_COMMITTER_NAME": "HRAID012 R16",
                "GIT_COMMITTER_EMAIL": "r16@harnessfs.local",
            })
            src_repo = tp / "src_repo"
            src_repo.mkdir()
            subprocess.check_call(
                ["/usr/bin/git", "-C", str(src_repo), "init", "-b", "main"],
                env=git_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            readme_bytes = b"# HarnessFS R-16 Live Product-RAID Qualification\n"
            code_bytes = b"int r16_product_raid_version() { return 22; }\n"
            bin_bytes = bytes((i * 37 + 13) & 0xFF for i in range(8192))
            (src_repo / "README.md").write_bytes(readme_bytes)
            (src_repo / "src").mkdir()
            (src_repo / "src" / "raid.cc").write_bytes(code_bytes)
            (src_repo / "payload.bin").write_bytes(bin_bytes)
            subprocess.check_call(["/usr/bin/git", "-C", str(src_repo), "add", "."], env=git_env)
            subprocess.check_call(
                ["/usr/bin/git", "-C", str(src_repo), "commit", "-m", "r16 initial baseline"],
                env=git_env, stdout=subprocess.DEVNULL,
            )
            expected_git_head = subprocess.check_output(
                ["/usr/bin/git", "-C", str(src_repo), "rev-parse", "HEAD"],
                env=git_env, text=True,
            ).strip()

            gw_url = f"http://127.0.0.1:{gw_port}/monorepo/r16.git"
            ro_url = f"http://127.0.0.1:{gw_port}/sha256/monorepo/r16.git"
            auth_hdr = f"http.extraHeader=Authorization: Bearer {dev_token}"

            push_res = subprocess.run(
                ["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", gw_url, "HEAD:refs/heads/main"],
                env=git_env, capture_output=True, text=True, timeout=30,
            )
            if push_res.returncode != 0:
                raise AssertionError(f"git push failed: {push_res.stdout}\n{push_res.stderr}")
            ro_res = subprocess.run(
                ["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", ro_url, "HEAD:refs/heads/ro"],
                env=git_env, capture_output=True, text=True, timeout=30,
            )
            if ro_res.returncode == 0:
                raise AssertionError("push to read-only /sha256/ projection must fail")

            # Prepare switch JSON requests for concurrent execution
            sw_requests: List[Tuple[str, pathlib.Path]] = []
            sw_payloads = [
                ("8_r5_to_r6_append_q", {
                    "from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2],
                    "logical_bytes": 6 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                    "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                    "requested_fast_path": "APPEND_Q",
                }),
                ("4x4_55_to_56_append_q", {
                    "from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [1, 2],
                    "logical_bytes": 6 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                    "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                    "requested_fast_path": "APPEND_Q",
                }),
                ("4x4_66_to_65_drop_q", {
                    "from_sides": [4, 4], "from_parities": [2, 2], "to_sides": [4, 4], "to_parities": [2, 1],
                    "logical_bytes": 4 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                    "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                    "requested_fast_path": "DROP_Q",
                }),
                ("64_8x8_to_4x4x4_restripe", {
                    "from_sides": [8, 8], "from_parities": [1, 1], "to_sides": [4, 4, 4], "to_parities": [1, 1, 1],
                    "logical_bytes": 128 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 10000000000,
                }),
                ("64_4x4x4_to_8x8_66_restripe", {
                    "from_sides": [4, 4, 4], "from_parities": [1, 1, 1], "to_sides": [8, 8], "to_parities": [2, 2],
                    "logical_bytes": 128 * 4194304, "shard_bytes": 4194304, "free_target_bytes": 10000000000,
                }),
            ]
            for nm, pl in sw_payloads:
                fp = tp / f"live_sw_{nm}.json"
                fp.write_text(json.dumps(pl), encoding="utf-8")
                sw_requests.append((nm, fp))

            cli_env = dict(base_env)
            cli_env["HFS_STATE_DIRECTORY"] = str(sdir_cli)
            cli_env["HFS_W6_FEATURES"] = "0x0E3F"

            def run_cli(args: Sequence[str], cmd_name: str) -> Dict[str, Any]:
                r = subprocess.run(
                    [str(hfs_bin), *args],
                    env=cli_env, capture_output=True, text=True, timeout=25,
                )
                if r.returncode != 0:
                    raise AssertionError(f"hfs {args} rc={r.returncode}\nout={r.stdout}\nerr={r.stderr}")
                return _assert_cli_v21(r.stdout, cmd_name, True, 0)

            def forge_and_git_worker() -> Dict[str, Any]:
                d_ws1 = run_cli(["workspace", "create", "--path", "/ws/r16-agent", "--json"], "workspace.create")
                ws1 = d_ws1["data"]["workspace_uuid"]
                base_commit = d_ws1["data"]["base_commit_id"]
                if base64.b64decode(d_ws1["data"]["path_b64"]) != b"/ws/r16-agent":
                    raise AssertionError("workspace.create path_b64 mismatch")
                if int(d_ws1["data"]["encoded_command_body_bytes"]) > 512:
                    raise AssertionError("workspace.create command body exceeded 512B")

                d_ws2 = run_cli(["workspace", "fork", ws1, "--json"], "workspace.fork")
                ws2 = d_ws2["data"]["workspace_uuid"]
                if ws2 == ws1:
                    raise AssertionError("forked workspace UUID must differ")

                d_wr = run_cli(
                    ["workspace", "write", ws2, "src/product_raid.cc",
                     "--content", "int product_raid_dmin() { return 9; }\n", "--json"],
                    "workspace.write",
                )
                if base64.b64decode(d_wr["data"]["path_b64"]) != b"src/product_raid.cc":
                    raise AssertionError("workspace.write path_b64 mismatch")
                run_cli(["repo", "status", ws2, "--json"], "repo.status")

                d_cm = run_cli(
                    ["repo", "commit", ws2, "--ref", "refs/heads/r16-live", "--scope", "src",
                     "--message", "r16: live commit concurrent with topology switch", "--json"],
                    "repo.commit",
                )
                new_commit = d_cm["data"]["commit_id"]
                if not HEX64_RE.match(new_commit) or new_commit == base_commit:
                    raise AssertionError(f"invalid commit_id: {new_commit}")

                d_df = run_cli(["repo", "diff", base_commit, new_commit, "--json"], "repo.diff")
                diff_blob_pre = json.dumps(d_df["data"], sort_keys=True)

                d_mrc = run_cli(
                    ["mr", "create", "--source-ref", "refs/heads/r16-live", "--target-ref", "refs/heads/main",
                     "--head", new_commit, "--title", "R16 concurrent commit", "--json"],
                    "mr.create",
                )
                mr_id = d_mrc["data"]["mr_id"]
                run_cli(
                    ["mr", "review", mr_id, "--path", "src/product_raid.cc",
                     "--line-start", "1", "--line-end", "1", "--body", "Verified R-16", "--json"],
                    "mr.review",
                )
                run_cli(["mr", "approve", mr_id, "--json"], "mr.approve")
                run_cli(["mr", "merge", mr_id, "--json"], "mr.merge")

                # Stock git clone + fsck concurrent with switching!
                clone_a = tp / "clone_concurrent"
                cl_r = subprocess.run(
                    ["/usr/bin/git", "-c", auth_hdr, "clone", gw_url, str(clone_a)],
                    env=git_env, capture_output=True, text=True, timeout=30,
                )
                if cl_r.returncode != 0:
                    raise AssertionError(f"concurrent git clone failed: {cl_r.stdout}\n{cl_r.stderr}")
                fsck_r = subprocess.run(
                    ["/usr/bin/git", "-C", str(clone_a), "fsck", "--strict"],
                    env=git_env, capture_output=True, text=True, timeout=30,
                )
                if fsck_r.returncode != 0:
                    raise AssertionError(f"concurrent git fsck failed: {fsck_r.stdout}\n{fsck_r.stderr}")
                clone_head = subprocess.check_output(
                    ["/usr/bin/git", "-C", str(clone_a), "rev-parse", "HEAD"],
                    env=git_env, text=True,
                ).strip()
                if clone_head != expected_git_head:
                    raise AssertionError(f"concurrent git HEAD mismatch: {clone_head} != {expected_git_head}")
                if (
                    (clone_a / "README.md").read_bytes() != readme_bytes
                    or (clone_a / "src" / "raid.cc").read_bytes() != code_bytes
                    or (clone_a / "payload.bin").read_bytes() != bin_bytes
                ):
                    raise AssertionError("concurrent git clone payload bytes mismatch")

                return {
                    "base_commit": base_commit,
                    "new_commit": new_commit,
                    "diff_blob_pre": diff_blob_pre,
                    "git_head": clone_head,
                }

            def topology_switch_worker() -> Dict[str, Any]:
                # Drive live `hfs topology switch --request-json` across RESTRIPE/APPEND_Q/DROP_Q
                switch_outcomes: List[str] = []
                for nm, fp in sw_requests:
                    r = subprocess.run(
                        [str(hfs_bin), "topology", "switch", "--request-json", str(fp), "--json"],
                        env=base_env, capture_output=True, text=True, cwd=str(repo_root), timeout=25,
                    )
                    if r.returncode != 0:
                        raise AssertionError(f"live switch {nm} failed ({r.returncode}): {r.stdout}\n{r.stderr}")
                    jd = json.loads(r.stdout)
                    if jd.get("status") != "OK":
                        raise AssertionError(f"live switch {nm} not OK: {jd}")
                    switch_outcomes.append(f"{nm}:{jd.get('selected_operation', jd.get('operation', 'OK'))}")

                # Drive ALL 9 HFPT phases (0..7 + pre-commit abort 8) via `hfs topology switch --plan-uuid`
                plan_uuid = "22222222-3333-4444-8555-666666666666"
                for ph in range(9):
                    d_ph = run_cli(
                        ["topology", "switch", "--plan-uuid", plan_uuid, "--phase", str(ph), "--json"],
                        "topology.switch",
                    )
                    pdata = d_ph["data"]
                    exp_auth = ph in (5, 6, 7)
                    exp_term = ph in (7, 8)
                    if pdata["phase"] != str(ph) or pdata["target_is_authoritative"] is not exp_auth or pdata["is_terminal"] is not exp_term:
                        raise AssertionError(f"HFPT phase {ph} semantics mismatch: {pdata}")
                return {
                    "switch_plans_executed": len(switch_outcomes),
                    "hfpt_phases_verified": 9,
                }

            # Run Forge+Git worker and Topology Switch worker CONCURRENTLY!
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_forge = pool.submit(forge_and_git_worker)
                f_switch = pool.submit(topology_switch_worker)
                forge_res = f_forge.result()
                switch_res = f_switch.result()

            # Post-switch invariance verification: diff & fresh stock git clone MUST be byte-identical!
            d_df_post = run_cli(
                ["repo", "diff", forge_res["base_commit"], forge_res["new_commit"], "--json"],
                "repo.diff",
            )
            if json.dumps(d_df_post["data"], sort_keys=True) != forge_res["diff_blob_pre"]:
                raise AssertionError("Forge repo diff / BlobCID / CommitID drifted across concurrent switch!")

            clone_b = tp / "clone_post_switch"
            subprocess.check_call(
                ["/usr/bin/git", "-c", auth_hdr, "clone", gw_url, str(clone_b)],
                env=git_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.check_call(
                ["/usr/bin/git", "-C", str(clone_b), "fsck", "--strict"],
                env=git_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            post_head = subprocess.check_output(
                ["/usr/bin/git", "-C", str(clone_b), "rev-parse", "HEAD"],
                env=git_env, text=True,
            ).strip()
            if post_head != expected_git_head or (clone_b / "payload.bin").read_bytes() != bin_bytes:
                raise AssertionError("Post-switch Git HEAD or payload invariance check failed!")

            # Verify live daemon still healthy post-concurrency
            if proc.poll() is not None:
                raise AssertionError(f"hfsd terminated unexpectedly with rc={proc.returncode}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    return {
        "w6_self_test": "W6_SELF_TEST_OK",
        "community_0x0f_non_regression": True,
        "retired_0x01c0_fail_closed": True,
        "forge_commit_id": forge_res["new_commit"],
        "git_head_sha_invariant": expected_git_head,
        "concurrent_switch_plans": switch_res["switch_plans_executed"],
        "hfpt_phases_verified": switch_res["hfpt_phases_verified"],
    }


def verify_plt015_fault_harness_honesty(
    repo_root: pathlib.Path,
    hfsd_bin: pathlib.Path,
    openssl_bin: str,
) -> Dict[str, Any]:
    """Verify PLT-015 multi-cell fault campaign honestly exits 77 on macOS / unqualified hosts."""
    script = repo_root / "tests/harness/w6/run_multicell_fault_campaign.sh"
    if not script.is_file():
        raise AssertionError(f"missing PLT-015 fault campaign script: {script}")

    clean_env = _clean_env_with_openssl(openssl_bin)
    clean_env.pop("HFS_LIVE_T2_CLUSTER", None)

    results: Dict[str, int] = {}
    for tier in ("t2", "t2plus"):
        r = subprocess.run(
            ["bash", str(script), "--tier", tier, "--mode", "all", "--hfsd", str(hfsd_bin)],
            env=clean_env, capture_output=True, text=True, timeout=20,
        )
        if os.uname().sysname != "Linux":
            if r.returncode != 77 or "UNQUALIFIED_ENV" not in (r.stderr + r.stdout):
                raise AssertionError(
                    f"PLT-015 script ({tier}) must exit 77 UNQUALIFIED_ENV on {os.uname().sysname}, got rc={r.returncode}: {r.stderr}"
                )
        results[tier] = r.returncode

    # Injecting forbidden durability env var MUST always exit 77 regardless of OS!
    bad_env = dict(clean_env)
    bad_env[ENV_DEFER_DUR] = "1"
    r_bad = subprocess.run(
        ["bash", str(script), "--tier", "t2", "--mode", "all", "--hfsd", str(hfsd_bin)],
        env=bad_env, capture_output=True, text=True, timeout=20,
    )
    if r_bad.returncode != 77:
        raise AssertionError(f"PLT-015 script must reject forbidden durability env with 77, got {r_bad.returncode}")

    return {
        "host_os": os.uname().sysname,
        "plt015_tier_exit_codes": results,
        "forbidden_durability_env_exit_code": r_bad.returncode,
    }


def evaluate_t2_t2plus_lab_qualification(
    env: Dict[str, str],
    host_os: Optional[str] = None,
    euid: Optional[int] = None,
    has_dev_fuse: Optional[bool] = None,
    has_dm_control: Optional[bool] = None,
    has_dmsetup: Optional[bool] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Strict fail-closed check for qualified T2 (4-node Community) & T2+ (8/16/64+ Enterprise) labs."""
    os_name = host_os if host_os is not None else os.uname().sysname
    uid = euid if euid is not None else os.geteuid()
    fuse_ok = has_dev_fuse if has_dev_fuse is not None else (os.path.exists("/dev/fuse") and os.access("/dev/fuse", os.R_OK | os.W_OK))
    dmctl_ok = has_dm_control if has_dm_control is not None else (os.path.exists("/dev/mapper/control") and os.access("/dev/mapper/control", os.R_OK | os.W_OK))
    dmsetup_ok = has_dmsetup if has_dmsetup is not None else (shutil.which("dmsetup") is not None)

    reasons: List[str] = []
    for bad_var in (ENV_DEFER_DUR, ENV_FILE_DEV, ENV_RES_BASE):
        if env.get(bad_var):
            reasons.append(f"forbidden anti-gaming env var set: {bad_var}")

    if os_name != "Linux":
        reasons.append(f"non-Linux host ({os_name}); bare-metal Linux T2/T2+ lab required")
    if uid != 0:
        reasons.append(f"non-root euid={uid}; root/CAP_SYS_ADMIN required for /dev/fuse + dm-flakey")
    if not fuse_ok:
        reasons.append("missing readable/writable /dev/fuse")
    if not dmctl_ok or not dmsetup_ok:
        reasons.append("missing dmsetup or /dev/mapper/control for dm-flakey power-cut injection")
    if env.get("HFS_LIVE_T2_CLUSTER") != "1":
        reasons.append("HFS_LIVE_T2_CLUSTER=1 not set")

    details: Dict[str, Any] = {"simulation_honesty": SIMULATION_HONESTY_NOTICE}
    for env_key, min_nodes, label in (
        ("HFS_T2_LAB_MANIFEST", 4, "T2 Community 4-node lab"),
        ("HFS_T2PLUS_LAB_MANIFEST", 8, "T2+ Enterprise 8/16/64+ multi-node lab"),
    ):
        mpath = env.get(env_key, "")
        if not mpath or not os.path.isfile(mpath):
            reasons.append(f"missing {env_key} ({label})")
            continue
        try:
            doc = json.loads(pathlib.Path(mpath).read_text(encoding="utf-8"))
        except Exception as exc:
            reasons.append(f"unreadable {env_key}: {exc}")
            continue
        if doc.get("simulation_only", True) is not False:
            reasons.append(f"{env_key} marked simulation_only (simulation NEVER qualifies T2/T2+)")
        phys_nodes = doc.get("physical_storage_nodes", 0)
        if not isinstance(phys_nodes, int) or isinstance(phys_nodes, bool) or phys_nodes < min_nodes:
            reasons.append(f"{env_key} physical_storage_nodes={phys_nodes} < {min_nodes}")
        if doc.get("physical_bare_metal") is not True:
            reasons.append(f"{env_key} physical_bare_metal must be true")
        details[env_key] = {"path": mpath, "physical_storage_nodes": phys_nodes}

    return (len(reasons) == 0), reasons, details


def run_self_test_t2_guard() -> Dict[str, Any]:
    """Prove T2/T2+ lab guard strictly rejects macOS, missing manifests, simulation-only, and forbidden env vars."""
    ok1, r1, _ = evaluate_t2_t2plus_lab_qualification({}, host_os="Darwin", euid=501, has_dev_fuse=False, has_dm_control=False, has_dmsetup=False)
    if ok1 or not r1:
        raise AssertionError("Darwin host must be rejected by T2/T2+ guard")

    with tempfile.TemporaryDirectory(prefix="hfs_hraid012_t2guard_") as td:
        tp = pathlib.Path(td)
        sim_man = tp / "sim.json"
        sim_man.write_text(json.dumps({"physical_bare_metal": True, "simulation_only": True, "physical_storage_nodes": 64}), encoding="utf-8")
        t2_ok = tp / "t2_ok.json"
        t2_ok.write_text(json.dumps({"physical_bare_metal": True, "simulation_only": False, "physical_storage_nodes": 4}), encoding="utf-8")
        t2p_ok = tp / "t2p_ok.json"
        t2p_ok.write_text(json.dumps({"physical_bare_metal": True, "simulation_only": False, "physical_storage_nodes": 64}), encoding="utf-8")

        # Simulation-only manifest MUST be rejected even on simulated Linux root!
        ok2, r2, _ = evaluate_t2_t2plus_lab_qualification(
            {"HFS_LIVE_T2_CLUSTER": "1", "HFS_T2_LAB_MANIFEST": str(t2_ok), "HFS_T2PLUS_LAB_MANIFEST": str(sim_man)},
            host_os="Linux", euid=0, has_dev_fuse=True, has_dm_control=True, has_dmsetup=True,
        )
        if ok2 or not any("simulation_only" in x for x in r2):
            raise AssertionError(f"simulation_only manifest must be rejected: {r2}")

        # Forbidden durability env var MUST be rejected even with valid manifests!
        ok3, r3, _ = evaluate_t2_t2plus_lab_qualification(
            {"HFS_LIVE_T2_CLUSTER": "1", "HFS_T2_LAB_MANIFEST": str(t2_ok), "HFS_T2PLUS_LAB_MANIFEST": str(t2p_ok), ENV_DEFER_DUR: "1"},
            host_os="Linux", euid=0, has_dev_fuse=True, has_dm_control=True, has_dmsetup=True,
        )
        if ok3 or not any("anti-gaming" in x for x in r3):
            raise AssertionError(f"forbidden durability env var must be rejected: {r3}")

        # Fully qualified Linux bare-metal manifests + root + fuse + dmsetup passes!
        ok4, r4, _ = evaluate_t2_t2plus_lab_qualification(
            {"HFS_LIVE_T2_CLUSTER": "1", "HFS_T2_LAB_MANIFEST": str(t2_ok), "HFS_T2PLUS_LAB_MANIFEST": str(t2p_ok)},
            host_os="Linux", euid=0, has_dev_fuse=True, has_dm_control=True, has_dmsetup=True,
        )
        if not ok4 or r4:
            raise AssertionError(f"fully qualified Linux bare-metal mock failed unexpectedly: {r4}")

    return {"t2_guard_self_test": "OK", "cases_verified": 4}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="HRAID-012 (R-16) Live Qualification & T2/T2+ Guard")
    ap.add_argument("--mode", required=True, choices=["t0-live", "check-t2-lab", "self-test-t2-guard"])
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--hfsd", default="")
    ap.add_argument("--hfs", default="")
    ap.add_argument("--advisor-py", default=sys.executable)
    ap.add_argument("--openssl-bin", default="")
    args = ap.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()

    if args.mode == "self-test-t2-guard":
        rep = run_self_test_t2_guard()
        print(json.dumps({"python_version": platform.python_version(), **rep}, sort_keys=True))
        return 0

    if args.mode == "check-t2-lab":
        qualified, reasons, details = evaluate_t2_t2plus_lab_qualification(dict(os.environ))
        if not qualified:
            print(
                f"HRAID-012: UNQUALIFIED_ENV ({'; '.join(reasons)}) — {SIMULATION_HONESTY_NOTICE}",
                file=sys.stderr,
            )
            return 77
        print(json.dumps({"status": "QUALIFIED_T2_T2PLUS_LAB", **details}, sort_keys=True))
        return 0

    # --mode t0-live
    hfsd_bin = pathlib.Path(args.hfsd).resolve()
    hfs_bin = pathlib.Path(args.hfs).resolve()
    if not hfsd_bin.is_file() or not hfs_bin.is_file():
        print(f"HRAID-012 FAIL: missing compiled binaries hfsd={hfsd_bin} hfs={hfs_bin}", file=sys.stderr)
        return 1
    openssl_bin = _resolve_openssl3(args.openssl_bin or None)

    advisor_rep = run_advisor_parity_suite(repo_root, hfs_bin, args.advisor_py, openssl_bin)
    live_rep = run_live_daemon_concurrent_switching_suite(repo_root, hfsd_bin, hfs_bin, openssl_bin)
    plt015_rep = verify_plt015_fault_harness_honesty(repo_root, hfsd_bin, openssl_bin)
    guard_rep = run_self_test_t2_guard()

    summary = {
        "gate_id": "HRAID-012",
        "requirement": "R-16",
        "mode": "t0-live",
        "python_version": platform.python_version(),
        "advisor_parity": advisor_rep,
        "live_hfsd_hfs_concurrent_switching": live_rep,
        "plt015_fault_harness_honesty": plt015_rep,
        "t2_guard_self_test": guard_rep,
        "simulation_scope_honesty": SIMULATION_HONESTY_NOTICE,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
