#!/usr/bin/env python3
"""Campaign 2 (v2.1 Wave-6 Extension) Hardened Mechanical Oracle for HarnessFS (v3).

Enforces (addressing V21-GRILL-R3-06 & V21-GRILL-R3-C42..C46):
1. Pre-run git working-tree cleanliness check (`--require-clean` BEFORE any tool runs) + out-of-tree
   `b3ehive export-ir` byte-comparison against tracked `stack_ir.json` (never silently repairing dirty IR!).
2. Full non-regression of Campaign 1 frozen oracle (`verify_refactor_blueprint.py` in fast or full mode).
3. Frozen `rubric_v21.json` canonical SHA-256 pin verification + Campaign 1 `Docs/refactor/optimization/` immutability.
4. 8-blueprint / 7-layer (L0..L6) stack integrity, strict `0 < est_loc <= budget < 5000` (rejects `>= 5000`),
   exact optional BFT membership (all 5 nodes verified present), exact 6 harvest roots verified,
   CFT `M-060` excludes ALL 5 optional BFT nodes, BFT `M-061` covers 100% of all nodes, and mandatory causal edges
   (`MESH-013 -> MESH-014`, `PLT-010 -> SEC-001`, `PLT-014 -> SEC-010`, `PLT-014 -> PLT-015`,
   `PLT-018 -> PLT-016`, `PLT-018 -> MESH-015`, `M-060 -> PLT-017`, `PLT-016 -> PLT-017`, `MESH-010 -> PLT-017`,
   `PLT-017 -> MESH-016`, `M-060 -> M-061`).
5. Typed field-width & contiguous byte-offset verification across all 13 fixed/bounded wire schemas
   (checking BOTH `[a..b)` contiguity AND exact declared type width `:u8=1`, `:LE16=2`, `:LE32=4`, `:LE64=8`,
   `:UUID16=16`, `:Digest32=32`, `:BytesN=N`!).
6. Programmatic checked-integer proof of `2*(1<<K)*S + 3*K*E <= 4*K*(S+E)` at `K=6,8,10` matching all 3 safe
   downward display limits (`5.45%`, `1.63%`, `0.49%`).
7. Global anti-drift scan across ALL 8 blueprints + ALL 4 specs + Dossier banning `'HFSS'` seal magic collision,
   stale `CLOCK_MONOTONIC`, and wrong `HFS-C-0060` filenames (`post_state_index.yaml`, `final_loc_reconciliation.yaml`).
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
import tempfile
import time
from typing import Any, Dict, List, Set, Tuple

PYTHON_BIN = "/opt/homebrew/bin/python3"
B3EHIVE_BIN = "/Users/mac/Github/b3ehive/bin/b3ehive"
ITEM_RE = re.compile(r"^- \[(.)\] \[([A-Za-z0-9._-]+)\] (.+)$")
FIELD_RE = re.compile(r"^  - ([a-z_]+): (.+)$")
PLACEHOLDER_RE = re.compile(r"\b(TBD|TODO|FIXME|XXX|PLACEHOLDER)\b")
TYPED_FIELD_RE = re.compile(r"\[(\d+)\.\.(\d+)\)\s+([A-Za-z0-9_]+):([A-Za-z0-9_]+)")

TYPE_WIDTHS: Dict[str, int] = {
    "u8": 1,
    "LE16": 2,
    "I16": 2,
    "LE32": 4,
    "LE64": 8,
    "I64": 8,
    "UUID16": 16,
    "Digest32": 32,
}

OPTIONAL_BFT_NODES: Set[str] = {
    "mesh#MESH-009",
    "mesh#MESH-010",
    "plt#PLT-017",
    "mesh#MESH-016",
    "top#M-061",
}

EXPECTED_HARVEST_ROOTS: Set[str] = {
    "plt#PLT-007",
    "plt#PLT-008",
    "plt#PLT-009",
    "plt#PLT-012",
    "plt#PLT-016",
    "plt#PLT-017",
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


def expected_type_width(type_name: str) -> int | None:
    if type_name in TYPE_WIDTHS:
        return TYPE_WIDTHS[type_name]
    bm = re.fullmatch(r"Bytes(\d+)", type_name)
    if bm:
        return int(bm.group(1))
    return None


def verify_typed_contiguous_ranges(text: str, start_offset: int, expected_end: int, label: str) -> Tuple[bool, str]:
    matches = TYPED_FIELD_RE.findall(text)
    if not matches:
        return False, f"{label}: no typed [start..end) name:Type fields found"
    pos = start_offset
    for a_s, b_s, fname, tname in matches:
        a, b = int(a_s), int(b_s)
        if a != pos:
            return False, f"{label}: gap/overlap at {fname}:{tname} [{a}..{b}), expected start {pos}"
        if b <= a:
            return False, f"{label}: non-positive range at {fname}:{tname} [{a}..{b})"
        tw = expected_type_width(tname)
        if tw is None:
            return False, f"{label}: unrecognized primitive type '{tname}' on field '{fname}'"
        if (b - a) != tw:
            return False, f"{label}: width mismatch on {fname}:{tname} — range [{a}..{b}) is {b - a} B, type requires {tw} B"
        pos = b
    if pos != expected_end:
        return False, f"{label}: typed fields end at {pos} B, expected {expected_end} B"
    return True, f"{label}: typed contiguous [{start_offset}..{pos}) = {pos - start_offset} B verified ({len(matches)} typed fields)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", default="")
    ap.add_argument("--require-clean", action="store_true", help="Fail unless git working tree is clean BEFORE and AFTER verification")
    args = ap.parse_args()

    t0 = time.monotonic()
    repo_root = pathlib.Path(args.repo_root).resolve()
    ref_dir = repo_root / "Docs" / "refactor"
    manifest_path = ref_dir / "blueprint_stack.json"
    ir_path = ref_dir / "stack_ir.json"

    checks: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []

    # 0. Pre-run git cleanliness & out-of-tree IR parity check (V21-GRILL-R3-C44)
    rc_dirty_pre, dirty_pre_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    clean_pre = (rc_dirty_pre == 0 and dirty_pre_out.strip() == "")
    ir_parity_ok = False
    ir_parity_err = ""
    with tempfile.TemporaryDirectory() as td:
        tmp_ir = pathlib.Path(td) / "stack_ir_out_of_tree.json"
        rc_ir, _, err_ir = run_cmd(
            [B3EHIVE_BIN, "validate", "export-ir", str(manifest_path), "--repo-root", str(repo_root), "--out", str(tmp_ir)],
            repo_root,
            timeout=120,
        )
        if rc_ir == 0 and tmp_ir.is_file() and ir_path.is_file():
            ir_parity_ok = (tmp_ir.read_bytes() == ir_path.read_bytes())
            if not ir_parity_ok:
                ir_parity_err = "tracked stack_ir.json differs from fresh out-of-tree b3ehive export-ir"
        else:
            ir_parity_err = f"out-of-tree export-ir failed (rc={rc_ir}): {err_ir[:120]}"

    pre_errs: List[str] = []
    if args.require_clean and not clean_pre:
        pre_errs.append("working_tree_clean_before_run failed (--require-clean)")
    if not ir_parity_ok:
        pre_errs.append(ir_parity_err)
    checks["pre_run_hygiene_and_ir_parity"] = {
        "passed": len(pre_errs) == 0,
        "working_tree_clean_before": clean_pre,
        "out_of_tree_ir_byte_equal": ir_parity_ok,
        "errors": pre_errs,
    }
    if pre_errs:
        errors.extend(pre_errs)

    # 1. Mandatory Campaign 1 non-regression oracle (structural fast check always; full baseline Python+Rust executed below)
    rc1, out1, err1 = run_cmd(
        [PYTHON_BIN, str(ref_dir / "verify" / "verify_refactor_blueprint.py"), "--repo-root", str(repo_root), "--mode", "fast"],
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
    }
    if not c1_ok:
        errors.append(f"campaign1_non_regression failed: {c1_receipt.get('errors', [err1[:120]])}")

    # 1b. Full-mode baseline product non-regression: untouched prod tree + Python 23/23 + 10 Rust crates (Docker or native rustup)
    if args.mode == "full":
        baseline_commit = "121acedafe7e9ba12a1429b96cac19245306708d"
        rc_diff, out_diff, _ = run_cmd(
            ["git", "diff", "--name-only", baseline_commit, "--", "src/", "include/", "model/", "tools/hfs_plan.py"],
            repo_root,
        )
        untouched_prod = (rc_diff == 0 and out_diff.strip() == "")
        checks["prod_tree_non_regression"] = {"passed": untouched_prod, "changed_prod_files": out_diff.splitlines()}
        if not untouched_prod:
            errors.append(f"unexpected edits in baseline product paths: {out_diff.splitlines()}")

        rc_py, _, err_py = run_cmd([PYTHON_BIN, "-m", "unittest", "tests/test_hfs_plan.py"], repo_root, timeout=120)
        py_ok = (rc_py == 0)
        checks["baseline_python_hfs_plan"] = {
            "passed": py_ok,
            "exit_code": rc_py,
            "summary": err_py.strip().splitlines()[-1] if err_py.strip() else "",
        }
        if not py_ok:
            errors.append("baseline test_hfs_plan.py failed")

        rust_crates = [
            "model/core",
            "model/namespace",
            "model/publication",
            "model/replay",
            "model/session",
            "tests/linearizability",
            "tools/benchmark_audit",
            "benchmarks/analysis",
            "benchmarks/scheduler",
            "benchmarks/runner/core",
        ]
        rc_dk, _, _ = run_cmd(["/opt/homebrew/bin/docker", "info"], repo_root, timeout=10)
        if rc_dk == 0:
            rust_runner = "docker:rust:1-slim-bookworm"
            rust_shell = " && ".join(
                f"(cd /repo/{c} && cargo test --locked --offline --target-dir /tmp/cargo-target -q)" for c in rust_crates
            )
            rc_rs, out_rs, err_rs = run_cmd(
                ["/opt/homebrew/bin/docker", "run", "--rm", "-v", f"{repo_root}:/repo:ro", "rust:1-slim-bookworm", "bash", "-c", rust_shell],
                repo_root,
                timeout=300,
            )
        else:
            rust_bin_dir = "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin"
            rust_runner = "native-rustup-stable-aarch64-apple-darwin"
            rust_shell = f'export PATH="{rust_bin_dir}:$PATH"; ' + " && ".join(
                f'(cd "{repo_root / c}" && cargo test --locked --offline --target-dir /tmp/hfs_cargo_target -q)' for c in rust_crates
            )
            rc_rs, out_rs, err_rs = run_cmd(["/bin/zsh", "-lc", rust_shell], repo_root, timeout=300)

        passed_lines = [ln for ln in out_rs.splitlines() if "test result: ok." in ln]
        tests_passed = sum(int(m.group(1)) for ln in passed_lines for m in [re.search(r"ok\.\s+(\d+)\s+passed", ln)] if m)
        rs_ok = (rc_rs == 0 and len(passed_lines) >= 10 and tests_passed >= 72)
        checks["baseline_rust_crates"] = {
            "passed": rs_ok,
            "runner": rust_runner,
            "exit_code": rc_rs,
            "crates_tested": len(rust_crates),
            "ok_suites": len(passed_lines),
            "tests_passed": tests_passed,
            "stderr_tail": err_rs.strip().splitlines()[-5:] if err_rs.strip() else [],
        }
        if not rs_ok:
            errors.append(f"baseline Rust test suites failed ({rust_runner}, rc={rc_rs}, suites={len(passed_lines)}, passed={tests_passed})")

    # 2. Rubric SHA-256 Pin & Campaign 1 Immutability Check (V21-GRILL-R3-06)
    rubric_path = ref_dir / "optimization_v21" / "rubric_v21.json"
    pin_path = ref_dir / "optimization_v21" / "rubric_v21_sha256.pin"
    pin_errs: List[str] = []
    canon_sha = ""
    expected_sha = pin_path.read_text(encoding="utf-8").strip() if pin_path.is_file() else ""
    if rubric_path.is_file() and expected_sha:
        rc_rv, out_rv, err_rv = run_cmd(
            [B3EHIVE_BIN, "optimize", "rubric-validate", "--rubric", str(rubric_path)],
            repo_root,
            timeout=60,
        )
        if rc_rv == 0:
            rv_obj = json.loads(out_rv)
            canon_sha = rv_obj.get("rubric_sha256", "")
            if canon_sha != expected_sha:
                pin_errs.append(f"rubric_v21 canonical SHA-256 mismatch: {canon_sha} != {expected_sha}")
        else:
            pin_errs.append(f"rubric-validate failed (rc={rc_rv}): {err_rv[:120]}")
    else:
        pin_errs.append("missing rubric_v21.json or rubric_v21_sha256.pin")
    rc_c1_diff, c1_diff_out, _ = run_cmd(["git", "diff", "--name-only", "a6ef632", "HEAD", "--", "Docs/refactor/optimization/"], repo_root)
    c1_unmodified = (rc_c1_diff == 0 and c1_diff_out.strip() == "")
    if not c1_unmodified:
        pin_errs.append(f"Campaign 1 Docs/refactor/optimization/ modified since a6ef632: {c1_diff_out.strip()}")
    checks["rubric_pin_and_campaign1_freeze"] = {
        "passed": len(pin_errs) == 0,
        "rubric_canonical_sha256": canon_sha,
        "rubric_pin_matches": (canon_sha == expected_sha and bool(expected_sha)),
        "campaign1_optimization_untouched": c1_unmodified,
        "errors": pin_errs,
    }
    if pin_errs:
        errors.extend(pin_errs)

    # 3. Wave-6 Manifest Integrity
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

    # 4. Graph, Strict Budgets (< 5000), Exact Optional BFT Existence, Harvest Flags & Profile Closures (V21-GRILL-R3-C43/C46)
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
        # Strict < 5000 (max planned 4999) per Design Spec §0 & V21-GRILL-R3-C46
        if est is None or bud is None or est <= 0 or est > bud or bud >= 5000:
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

    missing_optional_bft = sorted(OPTIONAL_BFT_NODES - set(nodes.keys()))
    actual_harvest_roots = {nid for nid, n in nodes.items() if n.get("harvest") is True}
    harvest_mismatch = actual_harvest_roots != EXPECTED_HARVEST_ROOTS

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
        ("plt#PLT-014", "plt#PLT-015"),
        ("plt#PLT-018", "plt#PLT-016"),
        ("plt#PLT-018", "mesh#MESH-015"),
        ("top#M-060", "plt#PLT-017"),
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
        graph_errs.append(f"budget violations (>=5000 or est>bud): {bad_budgets[:5]}")
    if missing_optional_bft:
        graph_errs.append(f"missing declared optional BFT nodes: {missing_optional_bft}")
    if harvest_mismatch:
        graph_errs.append(f"harvest roots mismatch: actual={sorted(actual_harvest_roots)} expected={sorted(EXPECTED_HARVEST_ROOTS)}")
    if not (m50_present and m55_present and m60_present and m61_present and m55_has_m50):
        graph_errs.append("missing M-050/M-055/M-060/M-061 chain")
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
        "harvest_roots": sorted(actual_harvest_roots),
        "total_edges": len(edges),
        "git_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "git"),
        "mesh_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "mesh"),
        "cft_excludes_all_bft": not cft_bft_coupled,
        "m61_covers_all_nodes": len(missing_from_m61) == 0,
        "errors": graph_errs,
    }
    if graph_errs:
        errors.extend(graph_errs)

    # 5. Typed Field-Width & Contiguous Wire-Offset Audit Across All 13 Schemas (V21-GRILL-R3-C42)
    wire_spec = ref_dir / "specs" / "wire_and_ports_v2.md"
    verif_spec = ref_dir / "specs" / "verification_and_handoff_v2.md"
    git_spec = ref_dir / "specs" / "monorepo_gitlab_v21.md"
    mesh_spec = ref_dir / "specs" / "decentralized_k_of_2k_v21.md"
    git_bp = ref_dir / "06_Monorepo_GitLab_Blueprint.md"
    mesh_bp = ref_dir / "07_Decentralized_Hypercube_Consensus_Blueprint.md"
    dossier_path = ref_dir / "Architecture_Optimization_Dossier.md"
    all_bps = [ref_dir / b["path"] for b in manifest.get("blueprints", [])]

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

    wire_math_results: Dict[str, str] = {}
    wire_lines = wire_txt.splitlines()
    table_expectations = [
        ("HFSP_v20", r"^\|\s*`HFSP`\s*\|\s*2\.0\s*\|", 0, 124),
        ("HFSR_v20", r"^\|\s*`HFSR`\s*\|\s*2\.0\s*\|", 0, 224),
        ("HFVR_v20", r"^\|\s*`HFVR`\s*\|\s*2\.0\s*\|", 0, 236),
        ("HFGP_v20", r"^\|\s*`HFGP`\s*\|\s*2\.0\s*\|", 0, 192),
        ("HFGP_v21", r"^\|\s*\*\*`HFGP`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 320),
        ("HFWR_v21", r"^\|\s*\*\*`HFWR`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 264),
        ("HFMX_v21", r"^\|\s*\*\*`HFMX`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 236),
        ("HFRC_v21_full_prefix", r"^\|\s*\*\*`HFRC`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 338),
        ("HFRE_v21", r"^\|\s*\*\*`HFRE`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 344),
        ("HFSL_v21", r"^\|\s*\*\*`HFSL`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 312),
        ("EncodedHandle_v20", r"^\|\s*`EncodedHandle`\s*\|\s*2\.0\s*\|", 0, 72),
    ]
    for label, row_pat, st_off, exp_end in table_expectations:
        matched = [ln for ln in wire_lines if re.search(row_pat, ln)]
        if not matched:
            spec_errs.append(f"wire_math missing table row for {label}")
            wire_math_results[label] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(matched[0], st_off, exp_end, label)
            wire_math_results[label] = msg
            if not ok:
                spec_errs.append(msg)

    # Check QuorumCertV21 header (80 B) & entry (81 B)
    qc_hdr = [ln for ln in wire_lines if "Fixed 80 B header:" in ln]
    qc_ent = [ln for ln in wire_lines if "Variable entries (`signer_count * 81 B`" in ln]
    for lbl, rows, exp_end in [("QuorumCertV21_header", qc_hdr, 80), ("QuorumCertV21_entry", qc_ent, 81)]:
        if not rows:
            spec_errs.append(f"wire_math missing {lbl}")
            wire_math_results[lbl] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], 0, exp_end, lbl)
            wire_math_results[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    # Check CertifiedRootTxnV2 (312 B), HFDT header (12 B) + BRANCH (78 B), HFCM prefix (58 B), HFEV prefix (100 B)
    git_lines = git_spec_txt.splitlines()
    git_schema_checks = [
        ("CertifiedRootTxnV2", "Exact `312 B` fixed header:", 0, 312),
        ("HFDT_header", "Common 12 B header:", 0, 12),
        ("HFDT_branch", "`BRANCH` (`78 B`):", 0, 78),
        ("HFCM_prefix", "Exact payload (`<= 64 KiB`):", 0, 58),
        ("HFEV_prefix", "Unsigned body (`213 B` or `245 B`):", 0, 100),
    ]
    for lbl, needle, st_off, exp_end in git_schema_checks:
        rows = [ln for ln in git_lines if needle in ln]
        if not rows:
            spec_errs.append(f"wire_math missing {lbl}")
            wire_math_results[lbl] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], st_off, exp_end, lbl)
            wire_math_results[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    # 6. Global Anti-Drift & Forbidden-Pattern Scan Across ALL 8 Blueprints + 4 Specs + Dossier (V21-GRILL-R3-C45)
    drift_errs: List[str] = []
    governed_files = all_bps + [wire_spec, verif_spec, git_spec, mesh_spec, dossier_path]
    for gf in governed_files:
        if not gf.is_file():
            continue
        gtxt = gf.read_text(encoding="utf-8")
        rel = str(gf.relative_to(repo_root))
        if re.search(r"HFSovereignSealV21.*HFSS|HFSS.*HFSovereignSealV21", gtxt):
            drift_errs.append(f"{rel}: HFSS magic collision with HFSovereignSealV21")
        if "CLOCK_MONOTONIC" in gtxt:
            drift_errs.append(f"{rel}: stale CLOCK_MONOTONIC lease reference (must be CLOCK_BOOTTIME)")
        if "post_state_index.yaml" in gtxt or "final_loc_reconciliation.yaml" in gtxt:
            drift_errs.append(f"{rel}: wrong HFS-C-0060 filename (must be post_state_commit.yaml & community.yaml)")

    # Programmatic checked-integer boundary verification of 2*(1<<K)*S + 3*K*E <= 4*K*(S+E) (V21-GRILL-R3-C28/C45)
    def u128_admit(k_val: int, s_bps: int) -> bool:
        e_bps = 10000 - s_bps
        return 2 * (1 << k_val) * s_bps + 3 * k_val * e_bps <= 4 * k_val * 10000

    math_proof = {
        "K6_545_pass": u128_admit(6, 545),
        "K6_546_reject": not u128_admit(6, 546),
        "K8_163_pass": u128_admit(8, 163),
        "K8_164_reject": not u128_admit(8, 164),
        "K10_49_pass": u128_admit(10, 49),
        "K10_50_reject": not u128_admit(10, 50),
    }
    if not all(math_proof.values()):
        drift_errs.append(f"u128 rational admission math proof failed: {math_proof}")

    v20_fix_missing = check_required_anchors(
        wire_txt + "\n" + verif_txt,
        [
            ("HFVR_reserved_zero_28", r"reserved_zero:Bytes28"),
            ("HFSC_range_10_27", r"10\.\.27"),
            ("overlay_injective_01_20_42", r"01.*overlay_slot:20.*lower_identity:42"),
            ("monotonic_exposed_generation", r"persisted,\s*checked,\s*strictly\s*monotonically\s*increasing\s*non-zero"),
            ("HFGP_v2_1_QuorumCertV21", r"CFT_SINGLE.*CFT_JOINT_OLD_NEW.*BFT_QC"),
            ("HFGP_v21_any_w6_bit", r"0x01F0ULL"),
            ("HFS_C_0060_exact_paths", r"Artifacts/execution/final_loc/community\.yaml.*Artifacts/evidence/HFS-C-0060/post_state_commit\.yaml"),
            ("frozen_hfs_cli_v2_error_code", r'"schema_version":\s*"hfs\.cli\.v2"[\s\S]{0,200}"error_code"'),
            ("hfs_cli_v2_1_and_stdio_exemption", r"hfs\.cli\.v2\.1[\s\S]{0,300}path_b64[\s\S]{0,300}git serve --stdio"),
            ("entitlement_continuity_law", r"Continuity Operations[\s\S]{0,250}previously committed membership"),
            ("scheduler_wave_barrier", r"Scheduler-Enforced Wave-Layer Barrier"),
            ("CLOCK_BOOTTIME_lease", r"CLOCK_BOOTTIME"),
            ("neutral_forge_mesh_dtos", r"RecoveryHead.*VerifiedImportClosure.*MergeProposal"),
            ("signed_qualification_profiles", r"compatibility/w6/qualification_profiles\.json"),
        ],
    )
    if v20_fix_missing:
        spec_errs.append(f"missing wire/verif spec anchors: {v20_fix_missing}")

    checks["w6_specs_wire_math_and_drift"] = {
        "passed": len(spec_errs) == 0 and len(drift_errs) == 0,
        "monorepo_spec_bytes": git_spec.stat().st_size if git_spec.is_file() else 0,
        "mesh_spec_bytes": mesh_spec.stat().st_size if mesh_spec.is_file() else 0,
        "wire_math": wire_math_results,
        "u128_admission_proof": math_proof,
        "errors": spec_errs + drift_errs,
    }
    if spec_errs or drift_errs:
        errors.extend(spec_errs + drift_errs)

    # 7. Monorepo-GitLab Mandatory Anchors (No single-token OR shortcuts!)
    git_blob = (git_bp.read_text(encoding="utf-8") if git_bp.is_file() else "") + "\n" + git_spec_txt
    git_missing = check_required_anchors(
        git_blob,
        [
            ("BlobCID_sparse_holes", r"sparse holes"),
            ("HFDT_MSB9_and_nonfile_exec0", r"MSB-first 9-bit[\s\S]{0,1200}non-`?FILE`?"),
            ("HFCM_guarded_subtree_rebase", r"subtree\(T_current,\s*scope_path\)\s*==\s*base_subtree"),
            ("Raft_embedded_ApplyBundle_512KiB", r"embedded directly inside the Raft.*`?0x0100`?"),
            ("RefUpdateV2_and_10_step", r"RefUpdateV2[\s\S]{0,800}10-Step"),
            ("five_key_idempotency_value", r"5-Element Idempotency Key"),
            ("pack_checksum_oid_closure", r"trailing pack.*checksum[\s\S]{0,300}transitive object-closure"),
            ("versioned_git_limits_v21", r"git_limits_v21"),
            ("hardened_SHA1_collision", r"collision-detecting hardened SHA-1"),
            ("authorized_promisor_hydration", r"promisor closure"),
            ("restricted_openssh_disable_forwarding", r"DisableForwarding yes[\s\S]{0,200}PermitTTY no"),
            ("aba_push_option", r"hfs-expected-gen"),
            ("openat2_O_NOFOLLOW_containment", r"openat2.*O_NOFOLLOW"),
            ("HFEV_sig_alg_and_SSHSIG", r"u8\(sig_alg\)[\s\S]{0,200}hfs-event-v2\.1"),
            ("trusted_bytewise_CODEOWNERS", r"bytewise"),
            ("scoped_CI_and_anti_starvation_train", r"train_generation.*lease_id"),
            ("at_least_once_outbox", r"at-least-once"),
            ("full_root_union_recursive_gc_barrier", r"R_refs.*R_open_MRs.*R_merge_trains.*R_workspaces"),
            ("G01_G16_matrix", r"G-01.*G-16"),
        ],
    )
    checks["w6_monorepo_gitlab_anchors"] = {"passed": len(git_missing) == 0, "missing": git_missing}
    if git_missing:
        errors.append(f"monorepo_gitlab missing anchors: {git_missing}")

    # 8. Decentralized K-of-2^K Mandatory Anchors (All 3 thresholds checked independently!)
    mesh_blob = (mesh_bp.read_text(encoding="utf-8") if mesh_bp.is_file() else "") + "\n" + mesh_spec_txt
    mesh_missing = check_required_anchors(
        mesh_blob,
        [
            ("pigeonhole_impossibility", r"2\^K\s*>=\s*2K"),
            ("cut_set_lower_bound", r"2\^K\s*/\s*K"),
            ("four_state_seal_and_SovereignSealCert", r"SEAL_PREPARED[\s\S]{0,120}BOOTSTRAP_DURABLE[\s\S]{0,120}SEAL_COMMITTED[\s\S]{0,200}SovereignSealCert"),
            ("hypercube_Q_K_plus_roster_discovery", r"even-parity"),
            ("systematic_MDS_padding_formula", r"ceil\(logical_bytes\s*/\s*\("),
            ("frozen_codec_registry", r"field_id=1[\s\S]{0,250}matrix_id=1"),
            ("membership_bound_layout_digest", r"HFMX-LAYOUT-v2\.1\\0.*membership_root"),
            ("leopard_rate_rejection", r"catid/leopard"),
            ("profile_split_D03_CFT_and_BFT", r"D-03-CFT[\s\S]{0,400}D-03-BFT"),
            ("FROST_durable_before_use_nonces", r"NONCE_RESERVED[\s\S]{0,200}NONCE_CONSUMED"),
            ("FROST_1_based_signer_ids", r"participant_id\s*=\s*(vertex_id|v)\s*\+\s*1"),
            ("refresh_vs_fresh_key_revocation", r"recovery_key_id"),
            ("HFRC_402B_binds_evidence_root", r"402\s*B[\s\S]{0,200}participant_evidence_root"),
            ("K2_2_to_1_write_fence", r"2\s*->\s*1"),
            ("REHYDRATE_N_minus_retained_and_migration_grants", r"N\s*-\s*retained_count[\s\S]{0,300}migration-scoped enrollment grants"),
            ("u128_exact_planning_formula", r"2\s*\*\s*\(1ULL\s*<<\s*K\)\s*\*\s*S\s*\+\s*3\s*\*\s*K\s*\*\s*E\s*<=\s*4\s*\*\s*K\s*\*\s*\(S\s*\+\s*E\)"),
            ("actual_padded_stripe_admission", r"actual padded stripe allocation"),
            ("display_threshold_5_45", r"5\.45%"),
            ("display_threshold_1_63", r"1\.63%"),
            ("display_threshold_0_49", r"0\.49%"),
            ("wide_committee_entitlement", r"wide-committee qualification"),
            ("D01_D18_matrix", r"D-01.*D-18"),
        ],
    )
    checks["w6_decentralized_k_of_2k_anchors"] = {"passed": len(mesh_missing) == 0, "missing": mesh_missing}
    if mesh_missing:
        errors.append(f"decentralized_k_of_2k missing anchors: {mesh_missing}")

    # 9. Security & Design-Spec Polish Anchors
    sec_txt = (ref_dir / "04_Security_Hardening_Blueprint.md").read_text(encoding="utf-8")
    plt_txt = (ref_dir / "01_Platform_Foundation_Blueprint.md").read_text(encoding="utf-8")
    polish_missing = check_required_anchors(
        sec_txt + "\n" + plt_txt,
        [
            ("openssl3_no_tickets", r"SSL_CTX_set_num_tickets\(ctx,\s*0\)"),
            ("x32_seccomp_check", r"__X32_SYSCALL_BIT"),
            ("PLT010_controller_disabled_and_sha256", r"harnessfs_execution_controller\.py[\s\S]{0,400}SHA-256"),
            ("PLT018_257_nodes_1025_devices", r"257 nodes.*1,025 devices"),
            ("PLT016_HFS_ENABLE_BFT_AUTHORITY", r"HFS_ENABLE_BFT_AUTHORITY"),
        ],
    )
    checks["w6_security_and_edition_polish"] = {"passed": len(polish_missing) == 0, "missing": polish_missing}
    if polish_missing:
        errors.append(f"security/edition polish missing anchors: {polish_missing}")

    # 10. Anti-bloat check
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
    rc_dirty_post, dirty_post_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    clean_post = (rc_dirty_post == 0 and dirty_post_out.strip() == "")
    if args.require_clean and not clean_post:
        errors.append("working_tree_clean_after_run failed (--require-clean)")

    receipt = {
        "schema": "harnessfs.v21_extension_oracle_receipt.v3",
        "mode": args.mode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "head_sha": head_sha.strip() if rc_head == 0 else "",
        "tree_sha": tree_sha.strip() if rc_tree == 0 else "",
        "working_tree_clean_before": clean_pre,
        "working_tree_clean_after": clean_post,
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
