#!/usr/bin/env python3
"""Frozen Campaign 2 (v2.1 Wave-6 Extension) Mechanical Oracle for HarnessFS.

Enforces:
1. Full non-regression of Campaign 1 frozen oracle (`verify_refactor_blueprint.py` in fast or full mode).
2. 8-blueprint / 7-layer (L0..L6) stack integrity, M-050 Community v2.0 preservation, M-055 -> L6 -> M-060 closure,
   and `boundaries.code_extensions` covering `.cc`, `.hpp`, `.cmake`.
3. Wave-6 item budget discipline (0 < est_loc <= budget < 5000, <= 8 owned_paths, concrete oracles, 0 placeholders).
4. Zero `leaf -> leaf` edges across all 6 leaves (ha, perf, sec, ver, git, mesh) and zero `L0 -> L1` layer inversions in `stack_ir.json`.
5. Pre-freeze v2.0 spec defect fixes (`HFVR` reserved_zero[28] = 236B, `HFSC` 10..27, `01:20:42` zero-write-on-read overlay inode, `HFGP` v2.1 +128B).
6. Standalone normative specs (`specs/monorepo_gitlab_v21.md`, `specs/decentralized_k_of_2k_v21.md`) and mandatory mathematical/protocol anchors.
7. Clean CFT-first vs optional BFT decoupling (`mesh#MESH-012` must NOT unconditionally depend on `mesh#MESH-010`).
8. Anti-runtime-bloat invariant (no PostgreSQL/Redis/Sidekiq/external mandatory daemon fleet).
"""
from __future__ import annotations

import argparse
import hashlib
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", default="")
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

    # 3. Inspect stack_ir.json for zero leaf->leaf, zero L0->L1, M-055/M-060 closure, CFT/BFT decoupling, item discipline
    ir = json.loads(ir_path.read_text(encoding="utf-8")) if ir_path.is_file() else {}
    nodes = {f"{n['blueprint_id']}#{n['item_id']}": n for n in ir.get("nodes", [])}
    edges = ir.get("edges", [])
    layer_rank = {ly: i for i, ly in enumerate(layers)}

    leaf_to_leaf: List[str] = []
    l0_to_higher: List[str] = []
    oversized_prefixes: List[str] = []
    bad_budgets: List[str] = []
    cft_bft_coupled = False

    for e in edges:
        src = nodes.get(e["from"])
        dst = nodes.get(e["to"])
        if not src or not dst:
            continue
        if src["role"] == "leaf" and dst["role"] == "leaf" and src["blueprint_id"] != dst["blueprint_id"]:
            leaf_to_leaf.append(f"{e['from']} -> {e['to']}")
        # Edge direction in stack_ir is prerequisite -> dependent (`from` is depended on by `to`)
        if dst["layer"] == "L0" and layer_rank.get(src["layer"], 99) > 0:
            l0_to_higher.append(f"{e['to']} (L0) depends on {e['from']} ({src['layer']})")
        if e["from"] == "mesh#MESH-010" and e["to"] == "mesh#MESH-012":
            cft_bft_coupled = True

    for nid, n in nodes.items():
        # Count distinct owned_paths entries (consistent with b3ehive validate stack <= 8 prefixes)
        op_count = len(n.get("owned_paths", []))
        if op_count > 8:
            oversized_prefixes.append(f"{nid} ({op_count})")
        est = n.get("est_loc")
        bud = n.get("budget_loc")
        if est is None or bud is None or est <= 0 or est > bud or bud > 5000:
            bad_budgets.append(f"{nid} (est={est}, bud={bud})")

    # Check M-050 -> M-055 -> M-060 chain & M-060 transitive closure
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
    m55_has_m50 = "top#M-050" in ancestors("top#M-055") if m55_present else False
    m60_anc = ancestors("top#M-060") if m60_present else set()
    # Check every non-optional node is covered by M-060 (allow optional BFT MESH-009/010 to be reachable via M-060 or explicitly qualified)
    uncovered_by_m60 = sorted(nid for nid in nodes if nid not in m60_anc) if m60_present else ["top#M-060 missing"]

    graph_errs: List[str] = []
    if leaf_to_leaf:
        graph_errs.append(f"leaf->leaf edges: {leaf_to_leaf[:5]}")
    if l0_to_higher:
        graph_errs.append(f"L0->higher inversions: {l0_to_higher[:5]}")
    if oversized_prefixes:
        graph_errs.append(f"owned_paths > 8: {oversized_prefixes[:5]}")
    if bad_budgets:
        graph_errs.append(f"budget violations: {bad_budgets[:5]}")
    if not (m50_present and m55_present and m60_present and m55_has_m50):
        graph_errs.append(f"missing M-050/M-055/M-060 chain (m50={m50_present}, m55={m55_present}, m60={m60_present}, m55_after_m50={m55_has_m50})")
    if uncovered_by_m60:
        graph_errs.append(f"nodes unreachable from M-060 ({len(uncovered_by_m60)}): {uncovered_by_m60[:10]}")
    if cft_bft_coupled:
        graph_errs.append("CFT/BFT coupling violation: mesh#MESH-012 unconditionally depends on mesh#MESH-010")

    checks["w6_graph_and_budgets"] = {
        "passed": len(graph_errs) == 0,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "git_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "git"),
        "mesh_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "mesh"),
        "cft_bft_decoupled": not cft_bft_coupled,
        "errors": graph_errs,
    }
    if graph_errs:
        errors.extend(graph_errs)

    # 4. Pre-freeze v2.0 spec fixes + new Wave-6 normative specs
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
    v20_fix_missing = check_required_anchors(
        wire_txt + "\n" + verif_txt,
        [
            ("HFVR_reserved_zero_28", r"reserved_zero\[28\]"),
            ("HFSC_range_10_27", r"10\.\.27"),
            ("overlay_injective_01_20_42", r"01.*20.*42|overlay_slot.*20|kOverlayTag"),
            ("HFGP_v2_1_128B", r"HFGP.*2\.1|128\s*B|320\s*B"),
            ("feature_bits_4_to_8", r"kRepositoryDagFeature.*kByzantineAuthorityFeature|0x0*1FF"),
            ("dynamic_module_checker", r"dynamic|git.*mesh"),
        ],
    )
    if v20_fix_missing:
        spec_errs.append(f"missing v2.0/v2.1 wire/verif spec fixes: {v20_fix_missing}")

    checks["w6_specs_and_wire_fixes"] = {
        "passed": len(spec_errs) == 0,
        "monorepo_spec_bytes": git_spec.stat().st_size if git_spec.is_file() else 0,
        "mesh_spec_bytes": mesh_spec.stat().st_size if mesh_spec.is_file() else 0,
        "errors": spec_errs,
    }
    if spec_errs:
        errors.extend(spec_errs)

    # 5. Monorepo-GitLab Mandatory Technical Anchors
    git_blob = (git_bp.read_text(encoding="utf-8") if git_bp.is_file() else "") + "\n" + (git_spec.read_text(encoding="utf-8") if git_spec.is_file() else "")
    git_missing = check_required_anchors(
        git_blob,
        [
            ("BlobCID", r"\bBlobCID\b"),
            ("HFDT_9bit_radix_trie", r"HFDT.*9-bit|9-bit.*radix|binary radix trie"),
            ("HFCM_commit", r"\bHFCM\b"),
            ("CertifiedRootTxn", r"CertifiedRootTxn"),
            ("GitObjectBinding_SHA1_SHA256", r"GitObjectBinding|SHA-1.*SHA-256"),
            ("git_upload_receive_pack", r"upload-pack|receive-pack|git-gateway"),
            ("partial_clone_filters", r"blob:none|tree:"),
            ("HFEventV2_MR", r"HFEventV2|MR_CREATED|REVIEW_COMMENT"),
            ("trusted_CODEOWNERS", r"CODEOWNERS"),
            ("Merkle_3way_merge", r"MergeConflict|three-way|3-way"),
            ("Merge_Train", r"Merge Train|TRAIN_ENQUEUED|speculative"),
            ("G01_G16_matrix", r"G-01.*G-16|G-16"),
        ],
    )
    checks["w6_monorepo_gitlab_anchors"] = {"passed": len(git_missing) == 0, "missing": git_missing}
    if git_missing:
        errors.append(f"monorepo_gitlab missing anchors: {git_missing}")

    # 6. Decentralized K-of-2^K Mandatory Mathematical & Cryptographic Anchors
    mesh_blob = (mesh_bp.read_text(encoding="utf-8") if mesh_bp.is_file() else "") + "\n" + (mesh_spec.read_text(encoding="utf-8") if mesh_spec.is_file() else "")
    mesh_missing = check_required_anchors(
        mesh_blob,
        [
            ("pigeonhole_impossibility", r"2\^K\s*>=\s*2K|quorum intersection|indistinguishab|pigeonhole"),
            ("cut_set_lower_bound", r"2\^K\s*/\s*K|N/K|cut-set|lower bound"),
            ("dissemination_W_eq_N", r"\|W\|\s*=\s*N|SOVEREIGN_SEALED"),
            ("hypercube_Q_K_plus_roster_discovery", r"Q_K|Hypercube|even-parity|roster"),
            ("systematic_MDS_GF8_GF16", r"GF\(2\^8\)|GF256.*GF\(2\^16\)|GF65536"),
            ("leopard_rate_rejection", r"leopard|recovery_count"),
            ("HFMX_verifiable_coding", r"HFMX|malformed codeword|EncodingCert|encoding correctness"),
            ("FROST_DKG_reshare", r"RFC\s*9591|FROST.*DKG|proactive resharing|nonce"),
            ("RecoveryEpochCert_fork_only", r"RecoveryEpochCert|RECOVERY_FORK_ONLY|refs/recovery/"),
            ("REHYDRATE_9_stages", r"REHYDRATE|R8.*SOVEREIGN_SEALED|HFReExpansion"),
            ("sweet_spot_K2_5_vs_K6_10", r"sovereign-strict.*sovereign-control|2\.667|6\.4|102\.4"),
            ("D01_D18_matrix", r"D-01.*D-18|D-18"),
        ],
    )
    checks["w6_decentralized_k_of_2k_anchors"] = {"passed": len(mesh_missing) == 0, "missing": mesh_missing}
    if mesh_missing:
        errors.append(f"decentralized_k_of_2k missing anchors: {mesh_missing}")

    # 7. Anti-bloat check (ensure no blueprint deliverable prescribes adding Postgres/Redis/Sidekiq/hfs-gitd daemon)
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

    receipt = {
        "schema": "harnessfs.v21_extension_oracle_receipt.v1",
        "mode": args.mode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "head_sha": head_sha.strip() if rc_head == 0 else "",
        "tree_sha": tree_sha.strip() if rc_tree == 0 else "",
        "working_tree_clean": (rc_dirty == 0 and dirty_out.strip() == ""),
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
