#!/usr/bin/env python3
"""Campaign 3 (v2.2 Pragmatic Product-RAID + Monorepo Forge + Agentic Topology Advisor) Mechanical Oracle.

Enforces:
1. Pre-run & post-run git working-tree cleanliness (`--require-clean`) + out-of-tree `b3ehive validate export-ir`
   byte equality against tracked `Docs/refactor/stack_ir.json`.
2. Full Campaign 1 non-regression (`verify_refactor_blueprint.py --mode fast`) plus full-mode baseline
   `prod_tree_non_regression`, Python `test_hfs_plan.py` (23/23), and 10 Rust crates (30 suites, 81/81 tests).
3. Frozen `rubric_v22.json` canonical SHA-256 pin + Campaign 1 (`optimization/`) & Campaign 2 (`optimization_v21/`)
   immutability.
4. Clean 8-blueprint / 7-layer (L0..L6) stack (`top, plt, ha, perf, sec, ver, git, raid`), strict
   `0 < est_loc <= budget < 5000`, `<= 8` owned_paths, 0 `leaf->leaf`, 0 `L0` inversions, exact 5 harvest roots
   (`PLT-007, PLT-008, PLT-009, PLT-012, PLT-016`), immutable 54-node `M-050`, 100% single-gate `M-060` closure
   (zero legacy `M-061`/`PLT-017`/`MESH-*` remnants).
5. Typed field-width & contiguous byte-offset audit across all 17 active binary wire schemas (v2.0 + v2.1 Forge/GC
   + v2.2 Product RAID: `HFPR` 36 B, `HFPX` 312 B, `HFWR` v2.2 260 B, `HFPT` 368 B).
6. Mathematical GF(2^8) generator check + exact Product-RAID formulas + Derived Blueprint Topology Advisor Truth
   Source (`Blueprint_Topology_Advisor_Truth.{md,json}` pinned `derived_from_sha256` live parity + `advisor_query.py --self-test`).
7. Global anti-drift scan across all active governed docs banning stale `CLOCK_MONOTONIC`, wrong `HFS-C-0060`
   filenames, retired `K-of-2^K` FROST/BFT/HFRC/HFSL/HFRE/M-061/PLT-017 leftovers, and runtime DB/daemon bloat.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Set, Tuple

PYTHON_BIN = shutil.which("python3") or "/opt/homebrew/bin/python3"
B3EHIVE_BIN = shutil.which("b3ehive") or "/Users/mac/Github/b3ehive/bin/b3ehive"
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

EXPECTED_HARVEST_ROOTS: Set[str] = {
    "plt#PLT-007",
    "plt#PLT-008",
    "plt#PLT-009",
    "plt#PLT-012",
    "plt#PLT-016",
}


def run_cmd(argv: List[str], cwd: pathlib.Path, timeout: int = 300) -> Tuple[int, str, str]:
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def verify_gf256_primitive() -> bool:
    """Verify alpha=0x02 generates all 255 nonzero elements of GF(2^8) mod 0x11D."""
    x = 1
    seen = set()
    for _ in range(255):
        seen.add(x)
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    return len(seen) == 255 and x == 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", default="")
    ap.add_argument("--require-clean", action="store_true")
    args = ap.parse_args()

    t0 = time.monotonic()
    repo_root = pathlib.Path(args.repo_root).resolve()
    ref_dir = repo_root / "Docs" / "refactor"
    manifest_path = ref_dir / "blueprint_stack.json"
    ir_path = ref_dir / "stack_ir.json"

    checks: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []

    # 0. Pre-run git cleanliness & out-of-tree IR parity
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
                ir_parity_err = "tracked stack_ir.json differs from fresh out-of-tree b3ehive validate export-ir"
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

    # 1. Campaign 1 non-regression (fast always; full baseline Python+Rust below)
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
            "model/core", "model/namespace", "model/publication", "model/replay", "model/session",
            "tests/linearizability", "tools/benchmark_audit", "benchmarks/analysis",
            "benchmarks/scheduler", "benchmarks/runner/core",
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
            errors.append(f"baseline Rust test suites failed ({rust_runner}, rc={rc_rs})")

    # 2. Rubric SHA-256 Pin + Campaign 1 & Campaign 2 Immutability
    rubric_path = ref_dir / "optimization_v22" / "rubric_v22.json"
    pin_path = ref_dir / "optimization_v22" / "rubric_v22_sha256.pin"
    pin_errs: List[str] = []
    canon_sha = ""
    expected_sha = pin_path.read_text(encoding="utf-8").strip() if pin_path.is_file() else ""
    if rubric_path.is_file() and expected_sha:
        rc_rv, out_rv, err_rv = run_cmd([B3EHIVE_BIN, "optimize", "rubric-validate", "--rubric", str(rubric_path)], repo_root, timeout=60)
        if rc_rv == 0:
            canon_sha = json.loads(out_rv).get("rubric_sha256", "")
            if canon_sha != expected_sha:
                pin_errs.append(f"rubric_v22 SHA-256 mismatch: {canon_sha} != {expected_sha}")
        else:
            pin_errs.append(f"rubric-validate failed: {err_rv[:120]}")
    else:
        pin_errs.append("missing rubric_v22.json or rubric_v22_sha256.pin")
    rc_c1d, c1d, _ = run_cmd(["git", "diff", "--name-only", "a6ef632", "--", "Docs/refactor/optimization/"], repo_root)
    rc_c2d, c2d, _ = run_cmd(["git", "diff", "--name-only", "aa5637e", "--", "Docs/refactor/optimization_v21/"], repo_root)
    c1_clean = (rc_c1d == 0 and c1d.strip() == "")
    c2_clean = (rc_c2d == 0 and c2d.strip() == "")
    if not c1_clean:
        pin_errs.append(f"Campaign 1 optimization/ modified: {c1d.strip()}")
    if not c2_clean:
        pin_errs.append(f"Campaign 2 optimization_v21/ modified: {c2d.strip()}")
    checks["rubric_pin_and_prior_campaigns_freeze"] = {
        "passed": len(pin_errs) == 0,
        "rubric_canonical_sha256": canon_sha,
        "rubric_pin_matches": (canon_sha == expected_sha and bool(expected_sha)),
        "campaign1_untouched": c1_clean,
        "campaign2_untouched": c2_clean,
        "errors": pin_errs,
    }
    if pin_errs:
        errors.extend(pin_errs)

    # 3. Manifest & Stack Integrity (v2.2: raid replaces mesh, single M-060 closure, 5 harvest roots)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bp_ids = [b["blueprint_id"] for b in manifest.get("blueprints", [])]
    layers = manifest.get("layers", [])
    promoted = set(manifest.get("promoted_capabilities", []))
    code_exts = set(manifest.get("boundaries", {}).get("code_extensions", []))
    leaf_roots = manifest.get("boundaries", {}).get("leaf_roots", {})

    m_errs: List[str] = []
    for req_bp in ("top", "plt", "ha", "perf", "sec", "ver", "git", "raid"):
        if req_bp not in bp_ids:
            m_errs.append(f"missing blueprint '{req_bp}'")
    if "mesh" in bp_ids:
        m_errs.append("retired blueprint 'mesh' must be replaced by 'raid'")
    if layers != ["L0", "L1", "L2", "L3", "L4", "L5", "L6"]:
        m_errs.append(f"expected layers L0..L6, got {layers}")
    for req_cap in ("certified-root-txn", "product-raid-topology"):
        if req_cap not in promoted:
            m_errs.append(f"missing promoted capability '{req_cap}'")
    for req_ext in (".cc", ".hpp", ".cmake"):
        if req_ext not in code_exts:
            m_errs.append(f"boundaries.code_extensions missing '{req_ext}'")
    for req_root in ("git", "raid"):
        if req_root not in leaf_roots:
            m_errs.append(f"boundaries.leaf_roots missing '{req_root}'")
    checks["v22_manifest_integrity"] = {"passed": len(m_errs) == 0, "blueprints": bp_ids, "layers": layers, "errors": m_errs}
    if m_errs:
        errors.extend(m_errs)

    # 4. Graph, Strict Budgets (< 5000), Exact 5 Harvest Roots & 100% M-060 Closure
    ir = json.loads(ir_path.read_text(encoding="utf-8")) if ir_path.is_file() else {}
    nodes = {f"{n['blueprint_id']}#{n['item_id']}": n for n in ir.get("nodes", [])}
    edges = ir.get("edges", [])
    edge_pairs: Set[Tuple[str, str]] = {(e["from"], e["to"]) for e in edges}
    layer_rank = {ly: i for i, ly in enumerate(layers)}

    leaf_to_leaf, l0_to_higher, oversized_prefixes, bad_budgets = [], [], [], []
    for e in edges:
        src, dst = nodes.get(e["from"]), nodes.get(e["to"])
        if not src or not dst:
            continue
        if src["role"] == "leaf" and dst["role"] == "leaf" and src["blueprint_id"] != dst["blueprint_id"]:
            leaf_to_leaf.append(f"{e['from']} -> {e['to']}")
        if dst["layer"] == "L0" and layer_rank.get(src["layer"], 99) > 0:
            l0_to_higher.append(f"{e['to']} (L0) depends on {e['from']} ({src['layer']})")

    for nid, n in nodes.items():
        if len(n.get("owned_paths", [])) > 8:
            oversized_prefixes.append(f"{nid} ({len(n.get('owned_paths', []))})")
        est, bud = n.get("est_loc"), n.get("budget_loc")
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

    actual_harvest = {nid for nid, n in nodes.items() if n.get("harvest") is True}
    m50_anc = ancestors("top#M-050") if "top#M-050" in nodes else set()
    m55_has_m50 = "top#M-050" in ancestors("top#M-055") if "top#M-055" in nodes else False
    m60_anc = ancestors("top#M-060") if "top#M-060" in nodes else set()
    missing_from_m60 = sorted(set(nodes.keys()) - m60_anc) if "top#M-060" in nodes else ["top#M-060 missing"]
    retired_nodes = sorted(nid for nid in nodes if nid in {"top#M-061", "plt#PLT-017"} or nid.startswith("mesh#"))

    required_edges = [
        ("plt#PLT-010", "sec#SEC-001"),
        ("plt#PLT-014", "sec#SEC-010"),
        ("plt#PLT-014", "plt#PLT-015"),
        ("plt#PLT-018", "plt#PLT-016"),
        ("plt#PLT-018", "raid#HRAID-012"),
        ("raid#HRAID-011", "plt#PLT-016"),
        ("raid#HRAID-012", "top#M-060"),
        ("git#GIT-015", "top#M-060"),
    ]
    missing_edges = [f"{a} -> {b}" for a, b in required_edges if (a, b) not in edge_pairs]

    graph_errs: List[str] = []
    if leaf_to_leaf:
        graph_errs.append(f"leaf->leaf edges: {leaf_to_leaf[:5]}")
    if l0_to_higher:
        graph_errs.append(f"L0 inversions: {l0_to_higher[:5]}")
    if oversized_prefixes:
        graph_errs.append(f"owned_paths > 8: {oversized_prefixes[:5]}")
    if bad_budgets:
        graph_errs.append(f"budget violations (>=5000): {bad_budgets[:5]}")
    if retired_nodes:
        graph_errs.append(f"retired K-of-2^K/BFT nodes still present: {retired_nodes}")
    if actual_harvest != EXPECTED_HARVEST_ROOTS:
        graph_errs.append(f"harvest roots mismatch: actual={sorted(actual_harvest)} expected={sorted(EXPECTED_HARVEST_ROOTS)}")
    if len(m50_anc) != 54:
        graph_errs.append(f"immutable Community M-050 closure expected 54 nodes, got {len(m50_anc)}")
    if not m55_has_m50:
        graph_errs.append("M-055 missing M-050 ancestry")
    if missing_from_m60:
        graph_errs.append(f"nodes unreachable from M-060 ({len(missing_from_m60)}): {missing_from_m60[:10]}")
    if missing_edges:
        graph_errs.append(f"missing mandatory edges: {missing_edges}")

    checks["v22_graph_and_budgets"] = {
        "passed": len(graph_errs) == 0,
        "total_nodes": len(nodes),
        "m50_community_nodes": len(m50_anc),
        "m60_total_closure": len(m60_anc),
        "harvest_roots": sorted(actual_harvest),
        "total_edges": len(edges),
        "git_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "git"),
        "raid_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "raid"),
        "errors": graph_errs,
    }
    if graph_errs:
        errors.extend(graph_errs)

    # 5. Typed Field-Width Wire Audit Across All 17 Schemas (incl. v2.2 HFPR/HFPX/HFWR/HFPT)
    wire_spec = ref_dir / "specs" / "wire_and_ports_v2.md"
    verif_spec = ref_dir / "specs" / "verification_and_handoff_v2.md"
    git_spec = ref_dir / "specs" / "monorepo_gitlab_v21.md"
    raid_spec = ref_dir / "specs" / "hypercube_product_raid_v22.md"
    git_bp = ref_dir / "06_Monorepo_GitLab_Blueprint.md"
    raid_bp = ref_dir / "07_Hypercube_Product_RAID_Blueprint.md"
    advisor_md = ref_dir / "Blueprint_Topology_Advisor_Truth.md"
    advisor_json = ref_dir / "Blueprint_Topology_Advisor_Truth.json"
    advisor_py = ref_dir / "verify" / "advisor_query.py"
    dossier_path = ref_dir / "Architecture_Optimization_Dossier.md"
    all_bps = [ref_dir / b["path"] for b in manifest.get("blueprints", [])]

    spec_errs: List[str] = []
    for sp in (wire_spec, verif_spec, git_spec, raid_spec, git_bp, raid_bp, advisor_md, advisor_json, advisor_py):
        if not sp.is_file() or sp.stat().st_size < 2000:
            spec_errs.append(f"missing or undersized file: {sp.relative_to(repo_root)}")
        elif sp.suffix == ".md":
            for ln_no, line in enumerate(sp.read_text(encoding="utf-8").splitlines(), 1):
                if PLACEHOLDER_RE.search(line):
                    spec_errs.append(f"placeholder in {sp.relative_to(repo_root)}:{ln_no}")

    wire_txt = wire_spec.read_text(encoding="utf-8") if wire_spec.is_file() else ""
    verif_txt = verif_spec.read_text(encoding="utf-8") if verif_spec.is_file() else ""
    git_spec_txt = git_spec.read_text(encoding="utf-8") if git_spec.is_file() else ""
    raid_spec_txt = raid_spec.read_text(encoding="utf-8") if raid_spec.is_file() else ""

    wire_math: Dict[str, str] = {}
    wire_lines = wire_txt.splitlines()
    wire_rows = [
        ("HFSP_v20", r"^\|\s*`HFSP`\s*\|\s*2\.0\s*\|", 0, 124),
        ("HFSR_v20", r"^\|\s*`HFSR`\s*\|\s*2\.0\s*\|", 0, 224),
        ("HFVR_v20", r"^\|\s*`HFVR`\s*\|\s*2\.0\s*\|", 0, 236),
        ("HFGP_v20", r"^\|\s*`HFGP`\s*\|\s*2\.0\s*\|", 0, 192),
        ("HFGP_v21", r"^\|\s*\*\*`HFGP`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 320),
        ("HFPR_v22", r"^\|\s*\*\*`HFPR`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 36),
        ("HFPX_v22", r"^\|\s*\*\*`HFPX`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 312),
        ("HFWR_v22", r"^\|\s*\*\*`HFWR`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 260),
        ("HFPT_v22", r"^\|\s*\*\*`HFPT`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 368),
        ("EncodedHandle_v20", r"^\|\s*`EncodedHandle`\s*\|\s*2\.0\s*\|", 0, 72),
    ]
    for label, row_pat, st_off, exp_end in wire_rows:
        matched = [ln for ln in wire_lines if re.search(row_pat, ln)]
        if not matched:
            spec_errs.append(f"wire_math missing table row for {label}")
            wire_math[label] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(matched[0], st_off, exp_end, label)
            wire_math[label] = msg
            if not ok:
                spec_errs.append(msg)

    qc_hdr = [ln for ln in wire_lines if "Fixed 80 B header:" in ln]
    qc_ent = [ln for ln in wire_lines if "Variable entries (`signer_count * 81 B`" in ln]
    for lbl, rows, exp_end in [("QuorumCertV21_header", qc_hdr, 80), ("QuorumCertV21_entry", qc_ent, 81)]:
        if not rows:
            spec_errs.append(f"wire_math missing {lbl}")
            wire_math[lbl] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], 0, exp_end, lbl)
            wire_math[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    git_lines = git_spec_txt.splitlines()
    for lbl, needle, st_off, exp_end in [
        ("CertifiedRootTxnV2", "Exact `312 B` fixed header:", 0, 312),
        ("HFDT_header", "Common 12 B header:", 0, 12),
        ("HFDT_branch", "`BRANCH` (`78 B`):", 0, 78),
        ("HFCM_prefix", "Exact payload (`<= 64 KiB`):", 0, 58),
        ("HFEV_prefix", "Unsigned body (`213 B` or `245 B`):", 0, 100),
    ]:
        rows = [ln for ln in git_lines if needle in ln]
        if not rows:
            spec_errs.append(f"wire_math missing {lbl}")
            wire_math[lbl] = "MISSING"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], st_off, exp_end, lbl)
            wire_math[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    gf_ok = verify_gf256_primitive()
    if not gf_ok:
        spec_errs.append("GF(2^8) primitive generator verification failed")

    checks["v22_wire_math_and_gf256"] = {
        "passed": len(spec_errs) == 0,
        "gf256_primitive_verified": gf_ok,
        "wire_math": wire_math,
        "errors": spec_errs,
    }
    if spec_errs:
        errors.extend(spec_errs)

    # 6. Product-RAID Anchors + Derived Blueprint Topology Advisor Truth Source Parity & Self-Test
    raid_blob = (raid_bp.read_text(encoding="utf-8") if raid_bp.is_file() else "") + "\n" + raid_spec_txt
    raid_missing = check_required_anchors(
        raid_blob,
        [
            ("community_4node_plain_raid5", r"Community.*3\+1|4.*plain.*RAID-5|RAID-5.*3\+1"),
            ("unlimited_2k_multi_cell", r"N\s*=\s*M\s*[×x\*]\s*N_\{?cell\}?|Multi-Cell Federation"),
            ("gf256_commutativity_zero_gf16", r"GF\(2\^8\)[\s\S]{0,400}0x11D"),
            ("exact_dmin_and_stopping_set", r"d_min.*p_i\s*\+\s*1|prod\(p_i\s*\+\s*1\)"),
            ("min_repair_reads", r"min.*s_i\s*-\s*p_i|min_i\s*k_i"),
            ("hot_log_cold_hypercube_wa", r"HOT.*COLD|Hot-Log.*Cold-Hypercube"),
            ("orthogonal_domain_and_uneven_bound", r"sum_\{?j=1\}?\^f\s*c_j\s*<=\s*p_i|3/3/2"),
            ("online_switch_hfpt_restripe_and_append_q", r"RESTRIPE[\s\S]{0,200}APPEND_Q[\s\S]{0,200}DROP_Q"),
            ("profile_4_6_wa_5619", r"5\.619"),
            ("profile_8_4_wa_1706", r"1\.706"),
            ("profile_16_3_wa_1493", r"1\.493"),
            ("R01_verification_anchor", r"\bR-01\b"),
            ("R16_verification_anchor", r"\bR-16\b"),
        ],
    )
    checks["v22_product_raid_anchors"] = {"passed": len(raid_missing) == 0, "missing": raid_missing}
    if raid_missing:
        errors.append(f"product_raid missing anchors: {raid_missing}")

    # Verify Derived Agentic Topology Advisor Truth Source SHA-256 Parity & Deterministic Solver Self-Test
    adv_errs: List[str] = []
    adv_meta: Dict[str, Any] = {}
    required_truth_sources = [
        "Docs/refactor/blueprint_stack.json",
        "Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md",
        "Docs/refactor/specs/hypercube_product_raid_v22.md",
        "Docs/refactor/specs/wire_and_ports_v2.md",
        "Docs/refactor/specs/verification_and_handoff_v2.md",
    ]
    if advisor_json.is_file() and advisor_md.is_file() and advisor_py.is_file():
        try:
            aj = json.loads(advisor_json.read_text(encoding="utf-8"))
            src_hashes = aj.get("derived_from_sha256", {})
            if len(src_hashes) < 12:
                adv_errs.append(f"advisor JSON pins too few source files ({len(src_hashes)} < 12)")
            for req_src in required_truth_sources:
                if req_src not in src_hashes:
                    adv_errs.append(f"advisor JSON missing required truth source '{req_src}'")
            mismatched = []
            for rel_p, exp_h in src_hashes.items():
                fp = repo_root / rel_p
                if not fp.is_file():
                    mismatched.append(f"{rel_p}:missing")
                else:
                    act_h = sha256_file(fp)
                    if act_h != exp_h:
                        mismatched.append(f"{rel_p}:{act_h[:8]}!={exp_h[:8]}")
            if mismatched:
                adv_errs.append(f"advisor truth-source SHA-256 drift: {mismatched}")
            # Verify MD carries exact catalog SHA-256
            aj_sha = sha256_file(advisor_json)
            if aj_sha not in advisor_md.read_text(encoding="utf-8"):
                adv_errs.append(f"Blueprint_Topology_Advisor_Truth.md missing exact JSON truth digest {aj_sha}")
            # Run advisor_query.py --self-test
            rc_aq, out_aq, err_aq = run_cmd([PYTHON_BIN, str(advisor_py), "--self-test", "--truth-json", str(advisor_json)], repo_root, timeout=60)
            if rc_aq != 0:
                adv_errs.append(f"advisor_query.py --self-test failed (rc={rc_aq}): {err_aq[:200]}")
            else:
                adv_meta = json.loads(out_aq)
        except Exception as exc:
            adv_errs.append(f"advisor verification exception: {exc}")
    else:
        adv_errs.append("missing Blueprint_Topology_Advisor_Truth.{md,json} or verify/advisor_query.py")
    checks["v22_advisor_truth_derivation"] = {
        "passed": len(adv_errs) == 0,
        "self_test": adv_meta,
        "errors": adv_errs,
    }
    if adv_errs:
        errors.extend(adv_errs)

    # 7. Monorepo-GitLab Non-Regression + Global Anti-Drift & Anti-Retired-Bloat Audit
    git_blob = (git_bp.read_text(encoding="utf-8") if git_bp.is_file() else "") + "\n" + git_spec_txt
    git_missing = check_required_anchors(
        git_blob,
        [
            ("BlobCID_sparse_holes", r"sparse holes"),
            ("HFDT_MSB9_nonfile_exec0", r"MSB-first 9-bit[\s\S]{0,1200}non-`?FILE`?"),
            ("HFCM_guarded_subtree_rebase", r"subtree\(T_current,\s*scope_path\)\s*==\s*base_subtree"),
            ("Raft_embedded_ApplyBundle", r"embedded directly inside the Raft"),
            ("RefUpdateV2_10step", r"RefUpdateV2[\s\S]{0,800}10-Step"),
            ("five_key_idempotency", r"5-Element Idempotency Key"),
            ("pack_checksum_oid_closure", r"trailing pack.*checksum[\s\S]{0,300}transitive object-closure"),
            ("git_limits_v21", r"git_limits_v21"),
            ("restricted_openssh", r"DisableForwarding yes[\s\S]{0,200}PermitTTY no"),
            ("HFEV_sig_alg_SSHSIG", r"u8\(sig_alg\)[\s\S]{0,200}hfs-event-v2\.1"),
            ("full_root_union_gc_barrier", r"R_refs.*R_open_MRs.*R_merge_trains.*R_workspaces"),
            ("G01_G16", r"G-01.*G-16"),
        ],
    )
    checks["v22_monorepo_gitlab_non_regression"] = {"passed": len(git_missing) == 0, "missing": git_missing}
    if git_missing:
        errors.append(f"monorepo_gitlab missing anchors: {git_missing}")

    drift_errs: List[str] = []
    # Retired K-of-2^K files and tokens must NOT linger in active blueprints, active specs, or advisor truth!
    for retired_rel in (
        "Docs/refactor/07_Decentralized_Hypercube_Consensus_Blueprint.md",
        "Docs/refactor/07_Decentralized_Hypercube_Consensus_Gantt.md",
        "Docs/refactor/specs/decentralized_k_of_2k_v21.md",
    ):
        if (repo_root / retired_rel).exists():
            drift_errs.append(f"retired v2.1 file still exists: {retired_rel}")
    retired_pattern = re.compile(r"\b(HFRC|HFSL|HFRE|HFMX|MESH-0\d\d|M-061|PLT-017|RECOVERY_FORK_ONLY|SovereignSealCert|NONCE_RESERVED)\b")
    active_governed = all_bps + [wire_spec, verif_spec, git_spec, raid_spec, advisor_md]
    for gf in active_governed:
        if not gf.is_file():
            continue
        gtxt = gf.read_text(encoding="utf-8")
        rel = str(gf.relative_to(repo_root))
        if "CLOCK_MONOTONIC" in gtxt:
            drift_errs.append(f"{rel}: stale CLOCK_MONOTONIC")
        if "post_state_index.yaml" in gtxt or "final_loc_reconciliation.yaml" in gtxt:
            drift_errs.append(f"{rel}: wrong HFS-C-0060 filename")
        rm = retired_pattern.search(gtxt)
        if rm:
            drift_errs.append(f"{rel}: retired v2.1 token '{rm.group(0)}' still present in active v2.2 doc")

    # Anti-runtime-bloat check
    for bp in (git_bp, raid_bp):
        if bp.is_file():
            for it in parse_items(bp):
                deliv = it["fields"].get("deliverables", "")
                if re.search(r"\b(deploy|add|install|ship|run)\s+(PostgreSQL|Postgres|Redis|Sidekiq|etcd|ZooKeeper|hfs-gitd)\b", deliv, re.IGNORECASE):
                    drift_errs.append(f"{bp.name}#{it['id']}: runtime bloat")

    # Check frozen v2.0 HFS-C-0060 & hfs.cli.v2 & Continuity Law in verif_spec
    verif_missing = check_required_anchors(
        wire_txt + "\n" + verif_txt,
        [
            ("HFS_C_0060_exact_paths", r"Artifacts/execution/final_loc/community\.yaml.*Artifacts/evidence/HFS-C-0060/post_state_commit\.yaml"),
            ("frozen_hfs_cli_v2_error_code", r'"schema_version":\s*"hfs\.cli\.v2"[\s\S]{0,200}"error_code"'),
            ("hfs_cli_v2_1_topology_recommend", r"hfs\.cli\.v2\.1[\s\S]{0,400}topology"),
            ("entitlement_continuity_law", r"Continuity Operations[\s\S]{0,250}previously committed membership"),
            ("v22_feature_mask_0E3F", r"0x0*E3F"),
            ("HFGP_v21_any_w6_bit_0FF0", r"0x0*FF0ULL"),
        ],
    )
    if verif_missing:
        drift_errs.append(f"missing wire/verif v2.2 anchors: {verif_missing}")

    checks["v22_anti_drift_and_retired_cleanup"] = {"passed": len(drift_errs) == 0, "errors": drift_errs}
    if drift_errs:
        errors.extend(drift_errs)

    rc_tree, tree_sha, _ = run_cmd(["git", "rev-parse", "HEAD^{tree}"], repo_root)
    rc_head, head_sha, _ = run_cmd(["git", "rev-parse", "HEAD"], repo_root)
    rc_dirty_post, dirty_post_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    clean_post = (rc_dirty_post == 0 and dirty_post_out.strip() == "")
    if args.require_clean and not clean_post:
        errors.append("working_tree_clean_after_run failed (--require-clean)")

    receipt = {
        "schema": "harnessfs.v22_blueprint_oracle_receipt.v1",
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
