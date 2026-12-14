#!/usr/bin/env python3
"""Campaign 2 (v2.1 Wave-6 Extension) Hardened Mechanical Oracle for HarnessFS.

Enforces:
1. Full non-regression of Campaign 1 frozen oracle (`verify_refactor_blueprint.py` in fast or full mode).
2. 8-blueprint / 7-layer (L0..L6) stack integrity, M-050 Community v2.0 preservation, M-055 successor gate,
   profile-specific closures:
   - M-060 (CFT-First Release Gate): covers ALL non-BFT nodes AND EXCLUDES all 5 optional BFT nodes!
   - M-061 (Optional BFT Gate): covers 100% of ALL nodes including M-060 + optional BFT profile!
3. Wave-6 item budget discipline (0 < est_loc <= budget < 5000, <= 8 owned_paths, concrete oracles, 0 placeholders).
4. Zero `leaf -> leaf` edges across all 6 leaves (ha, perf, sec, ver, git, mesh), zero `L0 -> L1` inversions,
   and mandatory causal edges (`MESH-013 -> MESH-014`, `PLT-010 -> SEC-001`, `PLT-014 -> SEC-010`,
   `PLT-018 -> PLT-016`, `PLT-018 -> MESH-015`, `MESH-010 -> PLT-017`, `PLT-016 -> PLT-017`).
5. Executable wire-layout byte-offset arithmetic verifier across `wire_and_ports_v2.md` & `monorepo_gitlab_v21.md`
   (`HFVR` 236 B, `HFGP` v2.0 192 B / v2.1 320 B, `HFWR` 264 B, `HFMX` 236 B, `HFRC` 272 B, `HFRE` 344 B,
   `HFSL` 312 B [no `'HFSS'` seal magic collision!], `EncodedHandle` 72 B, `CertifiedRootTxnV2` 312 B).
6. Standalone normative specs (`specs/monorepo_gitlab_v21.md`, `specs/decentralized_k_of_2k_v21.md`) and all
   mandatory Round-2 mathematical, cryptographic, security, and handoff anchors.
7. Anti-runtime-bloat invariant (no PostgreSQL/Redis/Sidekiq/external mandatory daemon fleet).
8. Optional `--require-clean` enforcement binding committed release receipts to a clean git working tree.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Set, Tuple

PYTHON_BIN = "/opt/homebrew/bin/python3"
ITEM_RE = re.compile(r"^- \[(.)\] \[([A-Za-z0-9._-]+)\] (.+)$")
FIELD_RE = re.compile(r"^  - ([a-z_]+): (.+)$")
PLACEHOLDER_RE = re.compile(r"\b(TBD|TODO|FIXME|XXX|PLACEHOLDER)\b")
RANGE_RE = re.compile(r"\[(\d+)\.\.(\d+)\)")

OPTIONAL_BFT_NODES: Set[str] = {
    "mesh#MESH-009",
    "mesh#MESH-010",
    "plt#PLT-017",
    "mesh#MESH-016",
    "top#M-061",
}


def run_cmd(argv: List[str], cwd: pathlib.Path, timeout: int = 300) -> Tuple[int, str, str]:
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def parse_items(path: pathlib.Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    cur: Dict[str, Any] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        im = ITEM_RE.match(line)
        if im:
            if cur is not None:
                items.append(cur)
            cur = {"mark": im.group(1), "id": im.group(2), "title": im.group(3).strip(), "fields": {}, "body": [line]}
        elif cur is not None:
            if line.startswith("#"):
                items.append(cur)
                cur = None
            else:
                cur["body"].append(line)
                fm = FIELD_RE.match(line)
                if fm:
                    cur["fields"][fm.group(1)] = fm.group(2).strip()
    if cur is not None:
        items.append(cur)
    return items


def check_required_anchors(blob: str, anchors: List[Tuple[str, str]]) -> List[str]:
    missing = []
    for label, pattern in anchors:
        if not re.search(pattern, blob, re.IGNORECASE | re.MULTILINE):
            missing.append(label)
    return missing


def verify_contiguous_ranges(line: str, expected_total: int, label: str) -> Tuple[bool, str]:
    pairs = [(int(a), int(b)) for a, b in RANGE_RE.findall(line)]
    if not pairs:
        return False, f"{label}: no [start..end) ranges found"
    pos = 0
    for a, b in pairs:
        if a != pos:
            return False, f"{label}: gap/overlap at [{a}..{b}), expected start {pos}"
        if b <= a:
            return False, f"{label}: non-positive range [{a}..{b})"
        pos = b
    if pos != expected_total:
        return False, f"{label}: contiguous ranges end at {pos} B, expected {expected_total} B"
    return True, f"{label}: contiguous [0..{pos}) = {pos} B verified ({len(pairs)} fields)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", default="")
    ap.add_argument("--require-clean", action="store_true", help="Fail unless git working tree is completely clean")
    args = ap.parse_args()

    t0 = time.monotonic()
    repo_root = pathlib.Path(args.repo_root).resolve()
    ref_dir = repo_root / "Docs" / "refactor"
    manifest_path = ref_dir / "blueprint_stack.json"
    ir_path = ref_dir / "stack_ir.json"

    checks: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []

    # 1. Mandatory Campaign 1 non-regression oracle
    rc1, out1, err1 = run_cmd(
        [PYTHON_BIN, str(ref_dir / "verify" / "verify_refactor_blueprint.py"), "--repo-root", str(repo_root), "--mode", args.mode],
        repo_root,
        timeout=300,
    )
    c1_receipt = {}
    try:
        c1_receipt = json.loads(out1)
    except Exception:
        c1_receipt = {"passed": False, "parse_error": out1[:200], "stderr": err1[:200]}
    c1_ok = rc1 == 0 and bool(c1_receipt.get("passed", False))
    checks["campaign1_non_regression"] = {
        "passed": c1_ok,
        "exit_code": rc1,
        "error_count": c1_receipt.get("error_count", -1),
        "errors": c1_receipt.get("errors", [])[:10],
        "item_count": c1_receipt.get("checks", {}).get("anti_placeholder_and_oracles", {}).get("item_count", 0),
        "rust_ok_suites": c1_receipt.get("checks", {}).get("baseline_rust_crates", {}).get("ok_suites", None),
    }
    if not c1_ok:
        errors.append(f"campaign1_non_regression failed: {c1_receipt.get('errors', [err1[:120]])}")

    # 2. Wave-6 Manifest Integrity
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bp_ids = [b["blueprint_id"] for b in manifest.get("blueprints", [])]
    layers = manifest.get("layers", [])
    promoted = set(manifest.get("promoted_capabilities", []))
    code_exts = set(manifest.get("boundaries", {}).get("code_extensions", []))
    leaf_roots = manifest.get("boundaries", {}).get("leaf_roots", {})

    m_errs: List[str] = []
    for req_bp in ("top", "plt", "ha", "perf", "sec", "ver", "git", "mesh"):
        if req_bp not in bp_ids:
            m_errs.append(f"missing blueprint '{req_bp}'")
    if layers != ["L0", "L1", "L2", "L3", "L4", "L5", "L6"]:
        m_errs.append(f"expected layers L0..L6, got {layers}")
    for req_cap in ("certified-root-txn", "authority-scopes"):
        if req_cap not in promoted:
            m_errs.append(f"missing promoted capability '{req_cap}'")
    for req_ext in (".cc", ".hpp", ".cmake"):
        if req_ext not in code_exts:
            m_errs.append(f"boundaries.code_extensions missing '{req_ext}'")
    for req_root in ("git", "mesh"):
        if req_root not in leaf_roots:
            m_errs.append(f"boundaries.leaf_roots missing '{req_root}'")
    checks["w6_manifest_integrity"] = {"passed": len(m_errs) == 0, "blueprints": bp_ids, "layers": layers, "errors": m_errs}
    if m_errs:
        errors.extend(m_errs)

    # 3. Inspect stack_ir.json: zero leaf->leaf, zero L0->L1, exact profile closures (CFT M-060 vs BFT M-061), required edges & budgets
    ir = json.loads(ir_path.read_text(encoding="utf-8")) if ir_path.is_file() else {}
    nodes = {f"{n['blueprint_id']}#{n['item_id']}": n for n in ir.get("nodes", [])}
    edges = ir.get("edges", [])
    edge_pairs: Set[Tuple[str, str]] = {(e["from"], e["to"]) for e in edges}
    layer_rank = {ly: i for i, ly in enumerate(layers)}

    leaf_to_leaf: List[str] = []
    l0_to_higher: List[str] = []
    oversized_prefixes: List[str] = []
    bad_budgets: List[str] = []

    for e in edges:
        src = nodes.get(e["from"])
        dst = nodes.get(e["to"])
        if not src or not dst:
            continue
        if src["role"] == "leaf" and dst["role"] == "leaf" and src["blueprint_id"] != dst["blueprint_id"]:
            leaf_to_leaf.append(f"{e['from']} -> {e['to']}")
        if dst["layer"] == "L0" and layer_rank.get(src["layer"], 99) > 0:
            l0_to_higher.append(f"{e['to']} (L0) depends on {e['from']} ({src['layer']})")

    for nid, n in nodes.items():
        op_count = len(n.get("owned_paths", []))
        if op_count > 8:
            oversized_prefixes.append(f"{nid} ({op_count})")
        est = n.get("est_loc")
        bud = n.get("budget_loc")
        if est is None or bud is None or est <= 0 or est > bud or bud > 5000:
            bad_budgets.append(f"{nid} (est={est}, bud={bud})")

    adj_rev: Dict[str, List[str]] = {}
    for e in edges:
        adj_rev.setdefault(e["to"], []).append(e["from"])

    def ancestors(start: str) -> Set[str]:
        seen: Set[str] = set()
        stack = [start]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for p in adj_rev.get(cur, []):
                if p not in seen:
                    stack.append(p)
        return seen

    m50_present = "top#M-050" in nodes
    m55_present = "top#M-055" in nodes
    m60_present = "top#M-060" in nodes
    m61_present = "top#M-061" in nodes
    m55_has_m50 = "top#M-050" in ancestors("top#M-055") if m55_present else False
    m60_anc = ancestors("top#M-060") if m60_present else set()
    m61_anc = ancestors("top#M-061") if m61_present else set()

    expected_cft_nodes = set(nodes.keys()) - OPTIONAL_BFT_NODES
    missing_from_m60 = sorted(expected_cft_nodes - m60_anc) if m60_present else ["top#M-060 missing"]
    bft_leaks_in_m60 = sorted(OPTIONAL_BFT_NODES & m60_anc) if m60_present else []
    missing_from_m61 = sorted(set(nodes.keys()) - m61_anc) if m61_present else ["top#M-061 missing"]

    required_edges = [
        ("mesh#MESH-013", "mesh#MESH-014"),
        ("plt#PLT-010", "sec#SEC-001"),
        ("plt#PLT-014", "sec#SEC-010"),
        ("plt#PLT-018", "plt#PLT-016"),
        ("plt#PLT-018", "mesh#MESH-015"),
        ("plt#PLT-016", "plt#PLT-017"),
        ("mesh#MESH-010", "plt#PLT-017"),
        ("plt#PLT-017", "mesh#MESH-016"),
        ("top#M-060", "top#M-061"),
    ]
    missing_required_edges = [f"{a} -> {b}" for a, b in required_edges if (a, b) not in edge_pairs]
    cft_bft_coupled = ("mesh#MESH-010", "mesh#MESH-012") in edge_pairs or len(bft_leaks_in_m60) > 0

    graph_errs: List[str] = []
    if leaf_to_leaf:
        graph_errs.append(f"leaf->leaf edges: {leaf_to_leaf[:5]}")
    if l0_to_higher:
        graph_errs.append(f"L0->higher inversions: {l0_to_higher[:5]}")
    if oversized_prefixes:
        graph_errs.append(f"owned_paths > 8: {oversized_prefixes[:5]}")
    if bad_budgets:
        graph_errs.append(f"budget violations: {bad_budgets[:5]}")
    if not (m50_present and m55_present and m60_present and m61_present and m55_has_m50):
        graph_errs.append(f"missing M-050/M-055/M-060/M-061 chain (m50={m50_present}, m55={m55_present}, m60={m60_present}, m61={m61_present})")
    if missing_from_m60:
        graph_errs.append(f"CFT nodes unreachable from M-060 ({len(missing_from_m60)}): {missing_from_m60[:10]}")
    if bft_leaks_in_m60:
        graph_errs.append(f"CFT/BFT violation: optional BFT nodes inside M-060 closure: {bft_leaks_in_m60}")
    if missing_from_m61:
        graph_errs.append(f"nodes unreachable from M-061 ({len(missing_from_m61)}): {missing_from_m61[:10]}")
    if missing_required_edges:
        graph_errs.append(f"missing mandatory causal edges: {missing_required_edges}")

    checks["w6_graph_and_budgets"] = {
        "passed": len(graph_errs) == 0,
        "total_nodes": len(nodes),
        "cft_profile_nodes": len(m60_anc),
        "optional_bft_nodes": sorted(OPTIONAL_BFT_NODES & set(nodes.keys())),
        "total_edges": len(edges),
        "git_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "git"),
        "mesh_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "mesh"),
        "cft_excludes_all_bft": not cft_bft_coupled,
        "m61_covers_all_nodes": len(missing_from_m61) == 0,
        "errors": graph_errs,
    }
    if graph_errs:
        errors.extend(graph_errs)

    # 4. Normative specs & executable wire-offset arithmetic audit
    wire_spec = ref_dir / "specs" / "wire_and_ports_v2.md"
    verif_spec = ref_dir / "specs" / "verification_and_handoff_v2.md"
    git_spec = ref_dir / "specs" / "monorepo_gitlab_v21.md"
    mesh_spec = ref_dir / "specs" / "decentralized_k_of_2k_v21.md"
    git_bp = ref_dir / "06_Monorepo_GitLab_Blueprint.md"
    mesh_bp = ref_dir / "07_Decentralized_Hypercube_Consensus_Blueprint.md"

    spec_errs: List[str] = []
    for sp in (wire_spec, verif_spec, git_spec, mesh_spec, git_bp, mesh_bp):
        if not sp.is_file() or sp.stat().st_size < 3000:
            spec_errs.append(f"missing or undersized file: {sp.relative_to(repo_root)}")
        else:
            txt = sp.read_text(encoding="utf-8")
            for ln_no, line in enumerate(txt.splitlines(), 1):
                if PLACEHOLDER_RE.search(line):
                    spec_errs.append(f"placeholder in {sp.relative_to(repo_root)}:{ln_no}")

    wire_txt = wire_spec.read_text(encoding="utf-8") if wire_spec.is_file() else ""
    verif_txt = verif_spec.read_text(encoding="utf-8") if verif_spec.is_file() else ""
    git_spec_txt = git_spec.read_text(encoding="utf-8") if git_spec.is_file() else ""
    mesh_spec_txt = mesh_spec.read_text(encoding="utf-8") if mesh_spec.is_file() else ""

    # Programmatic byte-offset arithmetic audit on every fixed binary schema table row
    wire_math_results: Dict[str, str] = {}
    wire_lines = wire_txt.splitlines()
    table_expectations = [
        ("HFVR_v20", r"^\|\s*`HFVR`\s*\|\s*2\.0\s*\|", 236),
        ("HFGP_v20", r"^\|\s*`HFGP`\s*\|\s*2\.0\s*\|", 192),
        ("HFGP_v21", r"^\|\s*\*\*`HFGP`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 320),
        ("HFWR_v21", r"^\|\s*\*\*`HFWR`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 264),
        ("HFMX_v21", r"^\|\s*\*\*`HFMX`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 236),
        ("HFRC_v21", r"^\|\s*\*\*`HFRC`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 272),
        ("HFRE_v21", r"^\|\s*\*\*`HFRE`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 344),
        ("HFSL_v21", r"^\|\s*\*\*`HFSL`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 312),
        ("EncodedHandle_v20", r"^\|\s*`EncodedHandle`\s*\|\s*2\.0\s*\|", 72),
    ]
    for label, row_pat, expected_bytes in table_expectations:
        matched = [ln for ln in wire_lines if re.search(row_pat, ln)]
        if not matched:
            spec_errs.append(f"wire_math missing table row for {label}")
            wire_math_results[label] = "MISSING"
        else:
            # For HFRC, check the unsigned body [0..272) BEFORE the appended fork_id/sig fields
            row = matched[0].split("Derived:")[0] if label == "HFRC_v21" else matched[0]
            ok, msg = verify_contiguous_ranges(row, expected_bytes, label)
            wire_math_results[label] = msg
            if not ok:
                spec_errs.append(msg)

    # Also verify CertifiedRootTxnV2 = 312 B in monorepo_gitlab_v21.md
    crt_lines = [ln for ln in git_spec_txt.splitlines() if "Exact `312 B` fixed payload:" in ln]
    if not crt_lines:
        spec_errs.append("wire_math missing CertifiedRootTxnV2 exact 312 B line")
        wire_math_results["CertifiedRootTxnV2"] = "MISSING"
    else:
        ok, msg = verify_contiguous_ranges(crt_lines[0], 312, "CertifiedRootTxnV2")
        wire_math_results["CertifiedRootTxnV2"] = msg
        if not ok:
            spec_errs.append(msg)

    # Ensure no `'HFSS'` magic is assigned to HFSovereignSealV21 anywhere in blueprints/specs
    all_docs_blob = wire_txt + "\n" + verif_txt + "\n" + git_spec_txt + "\n" + mesh_spec_txt
    if re.search(r"HFSovereignSealV21.*HFSS|HFSS.*HFSovereignSealV21", all_docs_blob):
        spec_errs.append("magic collision: HFSovereignSealV21 must use unique magic 'HFSL', not 'HFSS'")

    v20_fix_missing = check_required_anchors(
        wire_txt + "\n" + verif_txt,
        [
            ("HFVR_reserved_zero_28", r"reserved_zero\[28\]"),
            ("HFSC_range_10_27", r"10\.\.27"),
            ("overlay_injective_01_20_42", r"01.*overlay_slot:20.*lower_identity:42"),
            ("slot_generation_handle_binding", r"slot_generation"),
            ("HFGP_v2_1_QuorumCertV21", r"QuorumCertV21.*CFT_SINGLE.*BFT_QC|CFT_SINGLE.*CFT_JOINT_OLD_NEW.*BFT_QC"),
            ("feature_implication_lattice", r"kRepositoryDagFeature.*kByzantineAuthorityFeature|kWave6BftFullMask"),
            ("HFS_C_0060_two_stage_handoff", r"HFS-C-0060.*HFS-E-0001"),
            ("hfs_cli_v2_1_and_stdio_exemption", r"hfs\.cli\.v2\.1.*path_b64|path_b64.*git serve --stdio"),
            ("CLOCK_BOOTTIME_lease", r"CLOCK_BOOTTIME"),
            ("neutral_forge_mesh_dtos", r"RecoveryHead.*VerifiedImportClosure.*MergeProposal"),
            ("signed_qualification_profiles", r"qualification_profiles\.json"),
        ],
    )
    if v20_fix_missing:
        spec_errs.append(f"missing v2.0/v2.1 wire/verif spec anchors: {v20_fix_missing}")

    checks["w6_specs_and_wire_math"] = {
        "passed": len(spec_errs) == 0,
        "monorepo_spec_bytes": git_spec.stat().st_size if git_spec.is_file() else 0,
        "mesh_spec_bytes": mesh_spec.stat().st_size if mesh_spec.is_file() else 0,
        "wire_math": wire_math_results,
        "errors": spec_errs,
    }
    if spec_errs:
        errors.extend(spec_errs)

    # 5. Monorepo-GitLab Mandatory Technical & Security Anchors
    git_blob = (git_bp.read_text(encoding="utf-8") if git_bp.is_file() else "") + "\n" + git_spec_txt
    git_missing = check_required_anchors(
        git_blob,
        [
            ("BlobCID_sparse_holes", r"BlobCID.*sparse|sparse holes"),
            ("HFDT_MSB9_radix_trie", r"MSB-first 9-bit|MSB-9-bit"),
            ("HFCM_safe_subtree_rebase", r"replace\(T_current,\s*scope_path,\s*S1\)"),
            ("ApplyBundle_512KiB", r"ApplyBundle.*512\s*KiB|512\s*KiB.*ApplyBundle"),
            ("hardened_SHA1_collision", r"collision-detecting.*SHA-1|hardened SHA-1"),
            ("authorized_promisor_hydration", r"promisor closure"),
            ("separate_external_http_ssh_auth", r"SSH_ORIGINAL_COMMAND"),
            ("openat2_O_NOFOLLOW_containment", r"openat2.*O_NOFOLLOW"),
            ("HFEV_v2_1_signed_envelope", r"HFEV.*v2\.1|HFEV-SIG-v2\.1"),
            ("trusted_bytewise_CODEOWNERS", r"bytewise.*CODEOWNERS|CODEOWNERS.*trusted target"),
            ("scoped_CI_and_anti_starvation_train", r"train_generation.*lease_id|anti-starvation"),
            ("at_least_once_outbox", r"at-least-once"),
            ("HFGP_v21_anti_resurrection_barrier", r"apply-time.*barrier|Anti-Resurrection"),
            ("G01_G16_matrix", r"G-01.*G-16|G-16"),
        ],
    )
    checks["w6_monorepo_gitlab_anchors"] = {"passed": len(git_missing) == 0, "missing": git_missing}
    if git_missing:
        errors.append(f"monorepo_gitlab missing anchors: {git_missing}")

    # 6. Decentralized K-of-2^K Mandatory Mathematical, Crypto & Ops Anchors
    mesh_blob = (mesh_bp.read_text(encoding="utf-8") if mesh_bp.is_file() else "") + "\n" + mesh_spec_txt
    mesh_missing = check_required_anchors(
        mesh_blob,
        [
            ("pigeonhole_impossibility", r"2\^K\s*>=\s*2K|quorum intersection|pigeonhole"),
            ("cut_set_lower_bound", r"2\^K\s*/\s*K|cut-set"),
            ("three_state_seal_HFSL", r"SEAL_PREPARED.*BOOTSTRAP_DURABLE.*SEALED"),
            ("hypercube_Q_K_plus_roster_discovery", r"even-parity.*roster|Q_K.*Hypercube"),
            ("systematic_MDS_padding_formula", r"ceil\(logical_bytes\s*/\s*\("),
            ("leopard_rate_rejection", r"catid/leopard"),
            ("honest_CFT_vs_BFT_f_plus_1_EncodingCert", r">=\s*f\s*\+\s*1.*EncodingCert|EncodingCert.*>=\s*f\s*\+\s*1"),
            ("FROST_durable_before_use_nonces", r"NONCE_RESERVED.*NONCE_CONSUMED"),
            ("FROST_1_based_signer_ids", r"participant_id\s*=\s*(vertex_id|v)\s*\+\s*1"),
            ("refresh_vs_fresh_key_revocation", r"recovery_key_id"),
            ("HFRC_272B_fork_only", r"RecoveryEpochBodyV2.*272|272\s*B.*unsigned.*fork_id"),
            ("REHYDRATE_N_minus_retained_count", r"N\s*-\s*retained_count"),
            ("rational_downward_p_max", r"5\.45%.*1\.63%.*0\.49%|5\.45%"),
            ("D01_D18_matrix", r"D-01.*D-18|D-18"),
        ],
    )
    checks["w6_decentralized_k_of_2k_anchors"] = {"passed": len(mesh_missing) == 0, "missing": mesh_missing}
    if mesh_missing:
        errors.append(f"decentralized_k_of_2k missing anchors: {mesh_missing}")

    # 7. Security & Design-Spec Polish Anchors across 01/04/05
    sec_txt = (ref_dir / "04_Security_Hardening_Blueprint.md").read_text(encoding="utf-8")
    plt_txt = (ref_dir / "01_Platform_Foundation_Blueprint.md").read_text(encoding="utf-8")
    polish_missing = check_required_anchors(
        sec_txt + "\n" + plt_txt,
        [
            ("openssl3_no_tickets", r"SSL_CTX_set_num_tickets\(ctx,\s*0\)"),
            ("x32_seccomp_check", r"__X32_SYSCALL_BIT"),
            ("PLT010_inert_archive_under_600", r"inert.*archive|deactivation.*quarantine"),
            ("PLT018_kMaximumNodes_lift", r"kMaximumNodes"),
        ],
    )
    checks["w6_security_and_edition_polish"] = {"passed": len(polish_missing) == 0, "missing": polish_missing}
    if polish_missing:
        errors.append(f"security/edition polish missing anchors: {polish_missing}")

    # 8. Anti-bloat check
    bloat_hits: List[str] = []
    for bp in (git_bp, mesh_bp):
        if bp.is_file():
            for it in parse_items(bp):
                deliv = it["fields"].get("deliverables", "")
                if re.search(r"\b(deploy|add|install|ship|run)\s+(PostgreSQL|Postgres|Redis|Sidekiq|etcd|ZooKeeper|hfs-gitd)\b", deliv, re.IGNORECASE):
                    bloat_hits.append(f"{bp.name}#{it['id']}: {deliv[:80]}")
    checks["w6_no_runtime_bloat"] = {"passed": len(bloat_hits) == 0, "hits": bloat_hits}
    if bloat_hits:
        errors.append(f"runtime bloat detected: {bloat_hits}")

    rc_tree, tree_sha, _ = run_cmd(["git", "rev-parse", "HEAD^{tree}"], repo_root)
    rc_head, head_sha, _ = run_cmd(["git", "rev-parse", "HEAD"], repo_root)
    rc_dirty, dirty_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    is_clean = (rc_dirty == 0 and dirty_out.strip() == "")
    if args.require_clean and not is_clean:
        errors.append("working_tree_clean check failed (--require-clean passed on dirty tree)")

    receipt = {
        "schema": "harnessfs.v21_extension_oracle_receipt.v2",
        "mode": args.mode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "head_sha": head_sha.strip() if rc_head == 0 else "",
        "tree_sha": tree_sha.strip() if rc_tree == 0 else "",
        "working_tree_clean": is_clean,
        "passed": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "checks": checks,
    }
    payload = json.dumps(receipt, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(payload, encoding="utf-8")
    sys.stdout.write(payload)
    return 0 if len(errors) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
