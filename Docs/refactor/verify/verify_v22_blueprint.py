#!/usr/bin/env python3
"""Campaign 3 (v2.2 Pragmatic Product-RAID + Monorepo Forge + Agentic Topology Advisor) Mechanical Oracle.

Hardened against V22-GRILL-R2-70..82:
1. Pre-run & post-run (HEAD, HEAD^{tree}, governed-file digest bundle) identity + `--require-clean` forbidding
   in-repo `--out` writes; zero working-tree mutation (Campaign 1 nested check executes in an isolated temp copy!).
2. Byte-exact out-of-tree `b3ehive validate export-ir` parity + Campaign 1 non-regression + full-mode baseline
   `prod_tree_non_regression`, Python `test_hfs_plan.py` (23/23), and 10 Rust crates (30 suites, 81/81 tests) with
   portable tool resolution.
3. Frozen `rubric_v22.json` canonical SHA-256 pin + Campaign 1 (`optimization/`) & Campaign 2 (`optimization_v21/`)
   immutability (checking working tree + committed diffs).
4. Clean 8-blueprint / 7-layer (L0..L6) stack (`top, plt, ha, perf, sec, ver, git, raid`), strict
   `0 < est_loc < budget_loc < 5000`, `<= 8` owned_paths, 0 `leaf->leaf`, 0 `L0` inversions, exact 5 harvest roots
   (`PLT-007, PLT-008, PLT-009, PLT-012, PLT-016`), exact pinned 54-node Community `M-050` lineage, 100% L6 `M-055`
   ancestry, 100% single-gate `M-060` closure, and post-harvest `PLT-016` ancestry for shipped-binary gates.
5. Unique-row ordered-field-name & contiguous typed-width wire audit across all 18 binary schemas (incl. v2.2
   `HFPR` 36 B, `HFPX` 368 B, `HFWR` v2.2 260 B, `HFPT` 400 B, `HFGP` v2.1 320 B + `PhysicalLayoutRetireExt` 56 B,
   self-contained `QuorumCertV21` 200+81 B, `HFEV` 116 B typed prefix) + programmatic 65,536-opcode sparse dispatch &
   feature-lattice audit (GC mask `0x0E30` strictly disjoint from retired bits `6..8`).
6. Byte-exact in-memory regeneration parity of `Blueprint_Topology_Advisor_Truth.{json,md}` against the exact 13
   normative truth sources + unconditional `advisor_query.py -O --self-test` + end-to-end CLI smoke tests.
7. Corrected `repo_root`-relative anti-drift & anti-retired-bloat scan across ALL 8 active blueprints, 4 specs,
   Dossier §6, both Truth artifacts, and `advisor_query.py` (failing closed on any missing file!).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

PYTHON_BIN = sys.executable or shutil.which("python3") or "/opt/homebrew/bin/python3"
B3EHIVE_BIN = os.environ.get("B3EHIVE_BIN") or shutil.which("b3ehive") or "/Users/mac/Github/b3ehive/bin/b3ehive"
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

# Exact pinned 54-node immutable Community v2.0 lineage (V22-GRILL-R2-77)
EXPECTED_M50_COMMUNITY_NODES: Set[str] = {
    "top#M-000", "top#M-010", "top#M-020", "top#M-030", "top#M-040", "top#M-050",
    "plt#PLT-000", "plt#PLT-001", "plt#PLT-002", "plt#PLT-003", "plt#PLT-004",
    "plt#PLT-005", "plt#PLT-006", "plt#PLT-007", "plt#PLT-008", "plt#PLT-009",
    "plt#PLT-010", "plt#PLT-011", "plt#PLT-012",
    "ha#HA-001", "ha#HA-002", "ha#HA-003", "ha#HA-004", "ha#HA-005",
    "ha#HA-006", "ha#HA-007", "ha#HA-008", "ha#HA-009", "ha#HA-010",
    "perf#PERF-000", "perf#PERF-001", "perf#PERF-002", "perf#PERF-003",
    "perf#PERF-004", "perf#PERF-005", "perf#PERF-006", "perf#PERF-007",
    "sec#SEC-001", "sec#SEC-002", "sec#SEC-003", "sec#SEC-004", "sec#SEC-005",
    "sec#SEC-006", "sec#SEC-007", "sec#SEC-008", "sec#SEC-009",
    "ver#VER-001", "ver#VER-002", "ver#VER-003", "ver#VER-004",
    "ver#VER-005", "ver#VER-006", "ver#VER-007", "ver#VER-008",
}


def run_cmd(argv: List[str], cwd: pathlib.Path, timeout: int = 300) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as exc:
        return 127, "", f"executable not found: {exc}"


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_items(path: pathlib.Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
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


def expected_type_width(type_name: str) -> Optional[int]:
    if type_name in TYPE_WIDTHS:
        return TYPE_WIDTHS[type_name]
    bm = re.fullmatch(r"Bytes(\d+)", type_name)
    if bm:
        return int(bm.group(1))
    return None


def verify_typed_contiguous_ranges(
    text: str,
    start_offset: int,
    expected_end: int,
    label: str,
    expected_field_names: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    matches = TYPED_FIELD_RE.findall(text)
    if not matches:
        return False, f"{label}: no typed [start..end) name:Type fields found"
    pos = start_offset
    actual_names: List[str] = []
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
        actual_names.append(fname)
    if pos != expected_end:
        return False, f"{label}: typed fields end at {pos} B, expected {expected_end} B"
    if expected_field_names is not None and tuple(actual_names) != tuple(expected_field_names):
        return False, f"{label}: ordered field names mismatch: actual={actual_names} expected={list(expected_field_names)}"
    return True, f"{label}: ordered typed contiguous [{start_offset}..{pos}) = {pos - start_offset} B verified ({len(matches)} fields)"


def verify_sparse_opcode_and_feature_lattice() -> Tuple[bool, Dict[str, Any]]:
    """Programmatically enumerate all 65,536 HFSC opcodes & v2.2 feature-bit lattice (V22-GRILL-R2-76)."""
    retired_bits = (1 << 6) | (1 << 7) | (1 << 8)
    full_v22_mask = 0x0E3F
    if (full_v22_mask & retired_bits) != 0:
        return False, {"error": "full_v22_mask overlaps retired bits 6..8"}

    # Exact sparse opcode -> required-feature-mask rule
    def classify_opcode(op: int) -> Tuple[str, int]:
        if 1 <= op <= 9:
            return "v11", 0x0001
        if (10 <= op <= 21) or (23 <= op <= 27):
            return "v20_ver", 0x0003
        if op == 22:
            return "v20_joint", 0x0005
        if 0x0080 <= op <= 0x0082:
            return "w6_gc_neutral", 0x0E30  # any active v2.2 Wave-6 bit (strictly disjoint from retired bits 6..8!)
        if op == 0x0083:
            return "w6_activation_cas", 0x0001
        if 0x0100 <= op <= 0x0105:
            return "w6_forge_dag", 0x001F
        if 0x0120 <= op <= 0x0125:
            return "w6_forge_collab", 0x003F
        if 0x0200 <= op <= 0x023F:
            return "retired_v21_fail_closed", -1
        if 0x0300 <= op <= 0x0301:
            return "w6_product_raid", 0x020F
        if 0x0302 <= op <= 0x0305:
            return "w6_transition", 0x060F
        if 0x0320 <= op <= 0x0322:
            return "w6_federation", 0x0A0F
        if op == 0x0323:
            return "w6_cell_move_commit", 0x0E0F  # requires {9,10,11}!
        return "unassigned_unknown", -2

    counts: Dict[str, int] = {}
    for op in range(65536):
        cat, _ = classify_opcode(op)
        counts[cat] = counts.get(cat, 0) + 1

    # Verify standalone Product-only 0x020F can execute 0x0080 GC barrier without Forge bit 4, AND mask_gc excludes retired bits 6..8!
    cat_gc, mask_gc = classify_opcode(0x0080)
    ok_prod_gc = (cat_gc == "w6_gc_neutral") and ((0x020F & mask_gc) != 0) and ((mask_gc & retired_bits) == 0)
    # Verify CELL_MOVE commit 0x0323 fails under 0x060F and 0x0A0F, passes ONLY under 0x0E0F+
    _, mask_cm = classify_opcode(0x0323)
    ok_cm_guard = ((0x060F & mask_cm) != mask_cm) and ((0x0A0F & mask_cm) != mask_cm) and ((0x0E0F & mask_cm) == mask_cm)
    ok_retired = counts.get("retired_v21_fail_closed", 0) == 64 and counts.get("unassigned_unknown", 0) == (65536 - 27 - 4 - 6 - 6 - 64 - 2 - 4 - 3 - 1)
    ok = ok_prod_gc and ok_cm_guard and ok_retired
    return ok, {"opcodes_enumerated": 65536, "gc_neutral_mask": f"0x{mask_gc:04X}", "gc_mask_disjoint_from_retired": ((mask_gc & retired_bits) == 0), "category_counts": counts, "product_only_gc_ok": ok_prod_gc, "cell_move_bits_9_10_11_ok": ok_cm_guard}


def run_isolated_campaign1_check(repo_root: pathlib.Path, tracked_ir_bytes: bytes) -> Tuple[bool, Dict[str, Any]]:
    """Run Campaign 1's immutable verify_refactor_blueprint.py inside an isolated temp copy (ZERO repo writes, V22-GRILL-R2-70!)."""
    with tempfile.TemporaryDirectory() as td:
        iso_root = pathlib.Path(td) / "repo"
        iso_root.mkdir()
        # Symlink all read-only top-level entries except Docs/ (copied so nested stack_ir.json write stays strictly in temp!)
        for entry in repo_root.iterdir():
            if entry.name == "Docs":
                shutil.copytree(entry, iso_root / "Docs")
            else:
                os.symlink(entry, iso_root / entry.name)
        rc1, out1, err1 = run_cmd(
            [PYTHON_BIN, str(iso_root / "Docs" / "refactor" / "verify" / "verify_refactor_blueprint.py"), "--repo-root", str(iso_root), "--mode", "fast"],
            iso_root,
            timeout=300,
        )
        iso_ir = iso_root / "Docs" / "refactor" / "stack_ir.json"
        iso_ir_match = iso_ir.is_file() and (iso_ir.read_bytes() == tracked_ir_bytes)
        try:
            c1_receipt = json.loads(out1)
        except Exception:
            c1_receipt = {"passed": False, "parse_error": out1[:200], "stderr": err1[:200]}
        c1_ok = rc1 == 0 and bool(c1_receipt.get("passed", False)) and iso_ir_match
        return c1_ok, {
            "passed": c1_ok,
            "isolated_execution": True,
            "nested_ir_byte_equal": iso_ir_match,
            "exit_code": rc1,
            "error_count": c1_receipt.get("error_count", -1),
            "errors": c1_receipt.get("errors", [])[:10],
            "item_count": c1_receipt.get("checks", {}).get("anti_placeholder_and_oracles", {}).get("item_count", 0),
        }


def compute_governed_bundle_digest(paths: List[pathlib.Path]) -> str:
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(str(p).encode("utf-8"))
        h.update(b"\0")
        if p.is_file():
            h.update(sha256_file(p).encode("utf-8"))
        else:
            h.update(b"MISSING")
        h.update(b"\n")
    return h.hexdigest()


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

    # Reject in-repo --out path under --require-clean (V22-GRILL-R2-81)
    if args.require_clean and args.out:
        out_abs = pathlib.Path(args.out).resolve()
        try:
            out_abs.relative_to(repo_root)
            errors.append(f"--require-clean forbids writing --out inside repo_root: {out_abs}")
        except ValueError:
            pass

    # 0. Pre-run git HEAD/tree/cleanliness + governed bundle digest + out-of-tree IR parity
    rc_h_pre, head_pre, _ = run_cmd(["git", "rev-parse", "HEAD"], repo_root)
    rc_t_pre, tree_pre, _ = run_cmd(["git", "rev-parse", "HEAD^{tree}"], repo_root)
    rc_dirty_pre, dirty_pre_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    clean_pre = (rc_dirty_pre == 0 and dirty_pre_out.strip() == "")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # V22-GRILL-R2-79: resolve manifest paths relative to repo_root (NEVER ref_dir!)
    all_bps = [repo_root / b["path"] for b in manifest.get("blueprints", [])]
    wire_spec = ref_dir / "specs" / "wire_and_ports_v2.md"
    verif_spec = ref_dir / "specs" / "verification_and_handoff_v2.md"
    git_spec = ref_dir / "specs" / "monorepo_gitlab_v21.md"
    raid_spec = ref_dir / "specs" / "hypercube_product_raid_v22.md"
    git_bp = ref_dir / "06_Monorepo_GitLab_Blueprint.md"
    raid_bp = ref_dir / "07_Hypercube_Product_RAID_Blueprint.md"
    advisor_md = ref_dir / "Blueprint_Topology_Advisor_Truth.md"
    advisor_json = ref_dir / "Blueprint_Topology_Advisor_Truth.json"
    advisor_py = ref_dir / "verify" / "advisor_query.py"
    governed_files = all_bps + [manifest_path, ir_path, wire_spec, verif_spec, git_spec, raid_spec, advisor_md, advisor_json, advisor_py]
    bundle_pre = compute_governed_bundle_digest(governed_files)

    ir_parity_ok = False
    ir_parity_err = ""
    tracked_ir_bytes = ir_path.read_bytes() if ir_path.is_file() else b""
    with tempfile.TemporaryDirectory() as td:
        tmp_ir = pathlib.Path(td) / "stack_ir_out_of_tree.json"
        rc_ir, _, err_ir = run_cmd(
            [B3EHIVE_BIN, "validate", "export-ir", str(manifest_path), "--repo-root", str(repo_root), "--out", str(tmp_ir)],
            repo_root,
            timeout=120,
        )
        if rc_ir == 0 and tmp_ir.is_file() and tracked_ir_bytes:
            ir_parity_ok = (tmp_ir.read_bytes() == tracked_ir_bytes)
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
        "governed_bundle_sha256_before": bundle_pre,
        "errors": pre_errs,
    }
    if pre_errs:
        errors.extend(pre_errs)

    # 1. Isolated Campaign 1 non-regression (ZERO writes to repo_root!)
    c1_ok, c1_info = run_isolated_campaign1_check(repo_root, tracked_ir_bytes)
    checks["campaign1_non_regression"] = c1_info
    if not c1_ok:
        errors.append(f"campaign1_non_regression failed: {c1_info.get('errors')}")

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
        m_py = re.search(r"Ran\s+(\d+)\s+tests?", err_py)
        py_tests_passed = int(m_py.group(1)) if m_py else 0
        py_ok = (rc_py == 0 and py_tests_passed >= 23)
        checks["baseline_python_hfs_plan"] = {
            "passed": py_ok,
            "exit_code": rc_py,
            "tests_passed": py_tests_passed,
            "summary": err_py.strip().splitlines()[-1] if err_py.strip() else "",
        }
        if not py_ok:
            errors.append(f"baseline test_hfs_plan.py failed (rc={rc_py}, tests_passed={py_tests_passed})")

        rust_crates = [
            "model/core", "model/namespace", "model/publication", "model/replay", "model/session",
            "tests/linearizability", "tools/benchmark_audit", "benchmarks/analysis",
            "benchmarks/scheduler", "benchmarks/runner/core",
        ]
        # Portable tool resolution (V22-GRILL-R2-80)
        docker_bin = shutil.which("docker")
        rc_dk = 1
        if docker_bin:
            rc_dk, _, _ = run_cmd([docker_bin, "info"], repo_root, timeout=10)
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            candidate_cargo = pathlib.Path.home() / ".rustup" / "toolchains" / "stable-aarch64-apple-darwin" / "bin" / "cargo"
            if candidate_cargo.is_file():
                cargo_bin = str(candidate_cargo)

        if docker_bin and rc_dk == 0:
            rust_runner = "docker:rust:1-slim-bookworm"
            rust_shell = " && ".join(
                f"(cd /repo/{c} && cargo test --locked --offline --target-dir /tmp/cargo-target -q)" for c in rust_crates
            )
            rc_rs, out_rs, err_rs = run_cmd(
                [docker_bin, "run", "--rm", "-v", f"{repo_root}:/repo:ro", "rust:1-slim-bookworm", "bash", "-c", rust_shell],
                repo_root,
                timeout=300,
            )
            rust_ver = "docker:rust:1-slim-bookworm"
        elif cargo_bin:
            cargo_dir = str(pathlib.Path(cargo_bin).parent)
            _, rv_out, _ = run_cmd([cargo_bin, "--version"], repo_root, timeout=10)
            rust_ver = rv_out.strip()
            rust_runner = f"native:{rust_ver}"
            rust_shell = f'export PATH="{cargo_dir}:$PATH"; ' + " && ".join(
                f'(cd "{repo_root / c}" && cargo test --locked --offline --target-dir /tmp/hfs_cargo_target -q)' for c in rust_crates
            )
            rc_rs, out_rs, err_rs = run_cmd(["/bin/zsh", "-lc", rust_shell], repo_root, timeout=300)
        else:
            rust_runner = "MISSING_TOOL"
            rust_ver = ""
            rc_rs, out_rs, err_rs = 127, "", "neither docker daemon nor cargo found"

        passed_lines = [ln for ln in out_rs.splitlines() if "test result: ok." in ln]
        tests_passed = sum(int(m.group(1)) for ln in passed_lines for m in [re.search(r"ok\.\s+(\d+)\s+passed", ln)] if m)
        rs_ok = (rc_rs == 0 and len(passed_lines) >= 10 and tests_passed >= 81)
        checks["baseline_rust_crates"] = {
            "passed": rs_ok,
            "runner": rust_runner,
            "toolchain_version": rust_ver,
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

    # 3. Manifest & Stack Integrity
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

    # 4. Graph, Strict Budgets (0 < est < budget < 5000), Pinned 54-Node Community Lineage, L6 M-055 Ancestry & M-060 Closure (V22-GRILL-R2-77/78)
    ir = json.loads(tracked_ir_bytes.decode("utf-8")) if tracked_ir_bytes else {}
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
        # Strict 0 < est_loc < budget_loc < 5000 (V22-GRILL-R2-78)
        if est is None or bud is None or est <= 0 or est >= bud or bud >= 5000:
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
    m60_anc = ancestors("top#M-060") if "top#M-060" in nodes else set()
    missing_from_m60 = sorted(set(nodes.keys()) - m60_anc) if "top#M-060" in nodes else ["top#M-060 missing"]
    retired_nodes = sorted(nid for nid in nodes if nid in {"top#M-061", "plt#PLT-017"} or nid.startswith("mesh#"))

    # Verify EVERY L6 node (other than M-055) descends from M-055, and live shipped gates descend from PLT-016!
    l6_missing_m55 = sorted(
        nid for nid, n in nodes.items()
        if n.get("layer") == "L6" and nid != "top#M-055" and "top#M-055" not in ancestors(nid)
    )
    live_gates_missing_harvest = [
        g for g in ("git#GIT-015", "raid#HRAID-012", "top#M-060")
        if g in nodes and "plt#PLT-016" not in ancestors(g)
    ]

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
        graph_errs.append(f"strict budget violations (0 < est < bud < 5000): {bad_budgets[:5]}")
    if retired_nodes:
        graph_errs.append(f"retired K-of-2^K/BFT nodes still present: {retired_nodes}")
    if actual_harvest != EXPECTED_HARVEST_ROOTS:
        graph_errs.append(f"harvest roots mismatch: actual={sorted(actual_harvest)} expected={sorted(EXPECTED_HARVEST_ROOTS)}")
    if m50_anc != EXPECTED_M50_COMMUNITY_NODES:
        graph_errs.append(f"immutable Community M-050 node-set mismatch: extra={sorted(m50_anc - EXPECTED_M50_COMMUNITY_NODES)} missing={sorted(EXPECTED_M50_COMMUNITY_NODES - m50_anc)}")
    if l6_missing_m55:
        graph_errs.append(f"L6 nodes missing M-055 ancestry: {l6_missing_m55[:8]}")
    if live_gates_missing_harvest:
        graph_errs.append(f"live gates missing PLT-016 harvest ancestry: {live_gates_missing_harvest}")
    if missing_from_m60:
        graph_errs.append(f"nodes unreachable from M-060 ({len(missing_from_m60)}): {missing_from_m60[:10]}")
    if missing_edges:
        graph_errs.append(f"missing mandatory edges: {missing_edges}")

    checks["v22_graph_and_budgets"] = {
        "passed": len(graph_errs) == 0,
        "total_nodes": len(nodes),
        "m50_community_nodes_exact_match": (m50_anc == EXPECTED_M50_COMMUNITY_NODES),
        "l6_all_descend_from_m55": (len(l6_missing_m55) == 0),
        "m60_total_closure": len(m60_anc),
        "harvest_roots": sorted(actual_harvest),
        "total_edges": len(edges),
        "git_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "git"),
        "raid_items": sum(1 for n in nodes.values() if n["blueprint_id"] == "raid"),
        "errors": graph_errs,
    }
    if graph_errs:
        errors.extend(graph_errs)

    # 5. Unique-Row Ordered-Field Typed Wire Audit (17 Schemas) + Sparse 65,536-Opcode Verification (V22-GRILL-R2-75/76)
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
    wire_rows: List[Tuple[str, str, int, int, Optional[Tuple[str, ...]]]] = [
        ("HFSP_v20", r"^\|\s*`HFSP`\s*\|\s*2\.0\s*\|", 0, 124, ("v1_body", "required_format_features")),
        ("HFSR_v20", r"^\|\s*`HFSR`\s*\|\s*2\.0\s*\|", 0, 224, ("v1_receipt", "signer_key_epoch", "ed25519_sig")),
        ("HFVR_v20", r"^\|\s*`HFVR`\s*\|\s*2\.0\s*\|", 0, 236, None),
        ("HFGP_v20", r"^\|\s*`HFGP`\s*\|\s*2\.0\s*\|", 0, 192, None),
        ("HFGP_v21", r"^\|\s*\*\*`HFGP`\*\*\s*\|\s*\*\*2\.1\*\*\s*\|", 0, 320, ("v20_prefix", "required_features", "cluster_uuid", "authority_scope_id", "tombstone_seq", "authority_config_digest", "typed_fence_root", "blake3_proof")),
        ("HFPR_v22", r"^\|\s*\*\*`HFPR`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 36, ("required_features", "dimensions", "field_id", "matrix_id", "order_id", "axis_bits", "axis_parity", "shard_bytes", "data_positions", "total_positions")),
        ("HFPX_v22", r"^\|\s*\*\*`HFPX`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 368, ("required_features", "cluster_uuid", "authority_scope_id", "cell_uuid", "container_kind", "reserved_zero", "object_or_container_id", "object_generation", "stripe_index", "logical_offset", "logical_bytes", "authority_epoch", "allocation_gen", "layout_epoch", "placement_epoch", "geometry_id", "logical_content_digest", "packed_index_root", "shard_merkle_root", "placement_root", "membership_root")),
        ("HFWR_v22", r"^\|\s*\*\*`HFWR`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 260, ("required_features", "cluster_uuid", "authority_scope_id", "cell_uuid", "layout_digest", "placement_epoch", "flat_index", "axis_coordinates", "shard_bytes", "shard_leaf_digest", "device_incarnation", "signer_node_id", "signer_key_epoch", "ed25519_signature")),
        ("HFPT_v22", r"^\|\s*\*\*`HFPT`\*\*\s*\|\s*\*\*2\.2\*\*\s*\|", 0, 400, ("required_features", "cluster_uuid", "authority_scope_id", "source_cell_uuid", "target_cell_uuid", "plan_uuid", "operation", "phase", "reserved_zero", "reservation_token", "directory_epoch", "source_layout_epoch", "target_layout_epoch", "base_seq_S0", "fenced_seq_S1", "revision", "reserved_bytes", "source_geometry_id", "target_geometry_id", "source_manifest_root", "target_manifest_root", "coverage_and_delta_root", "target_placement_root", "previous_plan_digest")),
        ("EncodedHandle_v20", r"^\|\s*`EncodedHandle`\s*\|\s*2\.0\s*\|", 0, 72, ("cluster_id", "key_epoch", "exposed_ino", "exposed_generation", "hmac_sha256")),
    ]
    for label, row_pat, st_off, exp_end, exp_fields in wire_rows:
        matched = [ln for ln in wire_lines if re.search(row_pat, ln)]
        if len(matched) != 1:
            spec_errs.append(f"wire_math expected unique row for {label}, found {len(matched)}")
            wire_math[label] = f"ROW_COUNT={len(matched)}"
        else:
            ok, msg = verify_typed_contiguous_ranges(matched[0], st_off, exp_end, label, exp_fields)
            wire_math[label] = msg
            if not ok:
                spec_errs.append(msg)

    qc_hdr = [ln for ln in wire_lines if "Fixed 200 B header:" in ln]
    qc_ent = [ln for ln in wire_lines if "Variable entries (`signer_count * 81 B`" in ln]
    qc_ext = [ln for ln in wire_lines if "Optional `PhysicalLayoutRetireExt` (`56 B`" in ln]
    for lbl, rows, exp_end, exp_f in [
        (
            "QuorumCertV21_header",
            qc_hdr,
            200,
            (
                "cert_kind", "purpose_tag", "old_quorum_min", "new_quorum_min", "signer_count",
                "cluster_uuid", "cell_uuid", "authority_scope_id", "authority_epoch",
                "raft_term", "committed_index", "config_epoch",
                "old_config_digest", "new_config_digest", "target_digest",
            ),
        ),
        ("QuorumCertV21_entry", qc_ent, 81, ("node_id", "key_epoch", "config_role_mask", "ed25519_sig")),
        ("PhysicalLayoutRetireExt", qc_ext, 56, ("layout_digest", "layout_epoch", "device_incarnation")),
    ]:
        if len(rows) != 1:
            spec_errs.append(f"wire_math expected unique row for {lbl}, found {len(rows)}")
            wire_math[lbl] = f"ROW_COUNT={len(rows)}"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], 0, exp_end, lbl, exp_f)
            wire_math[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    git_lines = git_spec_txt.splitlines()
    for lbl, needle, st_off, exp_end, exp_f in [
        ("CertifiedRootTxnV2", "Exact `312 B` fixed header:", 0, 312, None),
        ("HFDT_header", "Common 12 B header:", 0, 12, None),
        ("HFDT_branch", "`BRANCH` (`78 B`):", 0, 78, None),
        ("HFCM_prefix", "Exact payload (`<= 64 KiB`):", 0, 58, None),
        (
            "HFEV_prefix",
            "Unsigned body (`229 B` or `261 B`",
            0,
            116,
            ("event_kind", "schema_version", "origin_cluster_uuid", "repository_id", "authority_scope", "authority_epoch", "stream_id", "stream_sequence"),
        ),
    ]:
        rows = [ln for ln in git_lines if needle in ln]
        if len(rows) != 1:
            spec_errs.append(f"wire_math expected unique row for {lbl}, found {len(rows)}")
            wire_math[lbl] = f"ROW_COUNT={len(rows)}"
        else:
            ok, msg = verify_typed_contiguous_ranges(rows[0], st_off, exp_end, lbl, exp_f)
            wire_math[lbl] = msg
            if not ok:
                spec_errs.append(msg)

    op_ok, op_info = verify_sparse_opcode_and_feature_lattice()
    if not op_ok:
        spec_errs.append(f"sparse opcode/feature lattice audit failed: {op_info}")

    checks["v22_wire_math_and_opcode_lattice"] = {
        "passed": len(spec_errs) == 0,
        "opcode_lattice": op_info,
        "wire_math": wire_math,
        "errors": spec_errs,
    }
    if spec_errs:
        errors.extend(spec_errs)

    # 6. Product-RAID Anchors + Byte-Exact Derived Advisor Truth Regeneration Parity & Executable Math Self-Test (V22-GRILL-R2-71/73/74)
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

    adv_errs: List[str] = []
    adv_meta: Dict[str, Any] = {}
    regen_json_exact = False
    regen_md_exact = False
    if advisor_json.is_file() and advisor_md.is_file() and advisor_py.is_file():
        try:
            # Dynamically load advisor_query.py and regenerate BOTH JSON & MD in memory -> assert byte-for-byte equality! (V22-GRILL-R2-71)
            spec = importlib.util.spec_from_file_location("advisor_query_mod", str(advisor_py))
            assert spec and spec.loader
            aq_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(aq_mod)

            fresh_cat = aq_mod.build_truth_catalog(repo_root)
            fresh_json_bytes = (json.dumps(fresh_cat, indent=2, ensure_ascii=False, sort_keys=False) + "\n").encode("utf-8")
            fresh_json_sha = hashlib.sha256(fresh_json_bytes).hexdigest()
            fresh_md_bytes = aq_mod.render_truth_markdown(fresh_cat, fresh_json_sha).encode("utf-8")

            regen_json_exact = (advisor_json.read_bytes() == fresh_json_bytes)
            regen_md_exact = (advisor_md.read_bytes() == fresh_md_bytes)
            if not regen_json_exact:
                adv_errs.append("Blueprint_Topology_Advisor_Truth.json differs from fresh in-memory regeneration!")
            if not regen_md_exact:
                adv_errs.append("Blueprint_Topology_Advisor_Truth.md differs from fresh in-memory regeneration!")

            # Execute advisor_query.py --self-test with -O (proving zero reliance on Python assert statements, V22-GRILL-R2-73!)
            rc_aq, out_aq, err_aq = run_cmd([PYTHON_BIN, "-O", str(advisor_py), "--self-test", "--truth-json", str(advisor_json)], repo_root, timeout=120)
            if rc_aq != 0:
                adv_errs.append(f"advisor_query.py -O --self-test failed (rc={rc_aq}): {err_aq[:200]}")
            else:
                adv_meta = json.loads(out_aq)
                if adv_meta.get("passed") is not True:
                    adv_errs.append("advisor_query.py self_test did not return passed=true")
                if adv_meta.get("exhaustive_masks_checked") != 196860:
                    adv_errs.append(f"expected 196860 exhaustive masks, got {adv_meta.get('exhaustive_masks_checked')}")
                if adv_meta.get("commutativity_6d_permutations_checked") != 720:
                    adv_errs.append(f"expected 720 6D permutations, got {adv_meta.get('commutativity_6d_permutations_checked')}")
                if len(adv_meta.get("rejection_codes_verified", [])) != 14:
                    adv_errs.append(f"expected 14 rejection codes verified, got {len(adv_meta.get('rejection_codes_verified', []))}")

            # End-to-end CLI smoke tests (V22-GRILL-R3-12)
            cli_smoke: Dict[str, Any] = {}
            rc_q1, out_q1, err_q1 = run_cmd(
                [PYTHON_BIN, str(advisor_py), "--query", "--edition", "community", "--nodes", "4", "--workload", "mixed", "--objective", "balanced", "--json", "--truth-json", str(advisor_json)],
                repo_root,
                timeout=60,
            )
            if rc_q1 != 0:
                adv_errs.append(f"CLI smoke community 4-node failed (rc={rc_q1}): {err_q1[:120]}")
            else:
                q1 = json.loads(out_q1)
                rec1 = q1.get("recommended") or {}
                ok_q1 = (q1.get("status") == "OK" and rec1.get("sides") == [4] and rec1.get("parities") == [1] and rec1.get("cells") == 1)
                cli_smoke["community_4node"] = ok_q1
                if not ok_q1:
                    adv_errs.append(f"CLI smoke community 4-node unexpected result: status={q1.get('status')} rec={rec1.get('geometry_label')}")

            with tempfile.TemporaryDirectory() as td_cli:
                req_uneven = pathlib.Path(td_cli) / "uneven_16.json"
                req_uneven.write_text(
                    json.dumps({
                        "edition": "enterprise",
                        "storage_nodes": 16,
                        "workload": "mixed",
                        "objective": "balanced",
                        "rack_occupancy": [3, 3, 3, 3, 2, 2],
                        "required_rack_failures": 1,
                    }),
                    encoding="utf-8",
                )
                rc_q2, out_q2, err_q2 = run_cmd(
                    [PYTHON_BIN, str(advisor_py), "--query", "--request-json", str(req_uneven), "--json", "--truth-json", str(advisor_json)],
                    repo_root,
                    timeout=60,
                )
                if rc_q2 != 0:
                    adv_errs.append(f"CLI smoke 16-node uneven [3,3,3,3,2,2] failed (rc={rc_q2}): {err_q2[:120]}")
                else:
                    q2 = json.loads(out_q2)
                    cands2 = [c for c in ([q2.get("recommended")] + q2.get("alternatives", [])) if isinstance(c, dict)]
                    falsely_admitted = any(
                        c.get("sides") == [4, 4] and c.get("parities") == [1, 1] and c.get("cells") == 1
                        for c in cands2
                    )
                    ok_q2 = (q2.get("status") == "OK" and not falsely_admitted)
                    cli_smoke["binpack_16node_rejects_4x4_55"] = ok_q2
                    if not ok_q2:
                        adv_errs.append(f"CLI smoke 16-node [3,3,3,3,2,2] failed bin-packing check (status={q2.get('status')}, falsely_admitted={falsely_admitted})")

                req_bad = pathlib.Path(td_cli) / "malformed.json"
                req_bad.write_text("{malformed", encoding="utf-8")
                rc_b1, out_b1, _ = run_cmd(
                    [PYTHON_BIN, str(advisor_py), "--query", "--request-json", str(req_bad), "--json", "--truth-json", str(advisor_json)],
                    repo_root,
                    timeout=60,
                )
                ok_b1 = False
                if rc_b1 == 2:
                    try:
                        b1 = json.loads(out_b1)
                        ok_b1 = (b1.get("status") == "REJECTED" and any(r.get("code") == "E_INVALID_INPUT" for r in b1.get("rejections", [])))
                    except Exception:
                        ok_b1 = False
                cli_smoke["malformed_request_json_fails_closed"] = ok_b1
                if not ok_b1:
                    adv_errs.append(f"CLI smoke malformed --request-json failed to exit 2 with E_INVALID_INPUT (rc={rc_b1})")

                # Post-blind-review Codex findings CLI smoke tests:
                req_mc = pathlib.Path(td_cli) / "mc_77774.json"
                req_mc.write_text(
                    json.dumps({
                        "edition": "enterprise",
                        "storage_nodes": 32,
                        "workload": "mixed",
                        "rack_occupancy": [7, 7, 7, 7, 4],
                        "required_rack_failures": 1,
                        "requested_dimensions": 2,
                        "requested_axis_parity": 1,
                        "requested_max_axis_width": 4,
                    }),
                    encoding="utf-8",
                )
                rc_mc, out_mc, _ = run_cmd(
                    [PYTHON_BIN, str(advisor_py), "--query", "--request-json", str(req_mc), "--json", "--truth-json", str(advisor_json)],
                    repo_root,
                    timeout=60,
                )
                ok_mc = False
                if rc_mc == 2:
                    try:
                        mc_j = json.loads(out_mc)
                        ok_mc = (mc_j.get("status") == "REJECTED" and any(r.get("code") == "E_DOMAIN_OVERLOAD" for r in mc_j.get("rejections", [])))
                    except Exception:
                        ok_mc = False
                cli_smoke["multicell_77774_rejects_2x4x4_r5"] = ok_mc
                if not ok_mc:
                    adv_errs.append(f"CLI smoke multi-cell [7,7,7,7,4] 2x(4x4) R5 failed to reject E_DOMAIN_OVERLOAD (rc={rc_mc})")

                req_sb = pathlib.Path(td_cli) / "switch_str_bool.json"
                req_sb.write_text(
                    json.dumps({
                        "from_sides": [8], "from_parities": [1],
                        "to_sides": [8], "to_parities": [2],
                        "logical_bytes": 4 * 1024 * 1024,
                        "all_six_stripe_proofs_certified": "false",
                        "requested_fast_path": "APPEND_Q",
                    }),
                    encoding="utf-8",
                )
                rc_sb, out_sb, _ = run_cmd(
                    [PYTHON_BIN, str(advisor_py), "--plan-switch", "--request-json", str(req_sb), "--json", "--truth-json", str(advisor_json)],
                    repo_root,
                    timeout=60,
                )
                ok_sb = False
                if rc_sb == 2:
                    try:
                        sb_j = json.loads(out_sb)
                        ok_sb = (sb_j.get("status") == "REJECTED" and any(r.get("code") == "E_INVALID_INPUT" for r in sb_j.get("rejections", [])))
                    except Exception:
                        ok_sb = False
                cli_smoke["switch_string_bool_fails_closed"] = ok_sb
                if not ok_sb:
                    adv_errs.append(f"CLI smoke string-valued proof bool failed to exit 2 with E_INVALID_INPUT (rc={rc_sb})")

            rc_s1, out_s1, err_s1 = run_cmd(
                [
                    PYTHON_BIN, str(advisor_py), "--plan-switch",
                    "--from-sides", "8", "--from-parities", "2",
                    "--to-sides", "8", "--to-parities", "1",
                    "--logical-bytes", str(7 * 4 * 1024 * 1024),
                    "--free-target-bytes", str(100 * 1024 * 1024),
                    "--requested-fast-path", "DROP_Q",
                    "--json", "--truth-json", str(advisor_json),
                ],
                repo_root,
                timeout=60,
            )
            if rc_s1 not in (0, 2):
                adv_errs.append(f"CLI smoke multi-stripe DROP_Q failed (rc={rc_s1}): {err_s1[:120]}")
            else:
                s1 = json.loads(out_s1)
                ok_s1 = (
                    s1.get("status") == "REJECTED"
                    and s1.get("fallback_operation") == "RESTRIPE"
                    and any(r.get("code") == "E_APPEND_Q_INELIGIBLE" for r in s1.get("rejections", []))
                )
                cli_smoke["multistripe_drop_q_forces_restripe"] = ok_s1
                if not ok_s1:
                    adv_errs.append(f"CLI smoke multi-stripe DROP_Q returned unexpected result: {s1}")
            adv_meta["cli_smoke"] = cli_smoke
        except Exception as exc:
            adv_errs.append(f"advisor verification exception: {exc}")
    else:
        adv_errs.append("missing Blueprint_Topology_Advisor_Truth.{md,json} or verify/advisor_query.py")

    checks["v22_advisor_truth_derivation"] = {
        "passed": len(adv_errs) == 0,
        "byte_exact_json_regen": regen_json_exact,
        "byte_exact_md_regen": regen_md_exact,
        "python_O_self_test": adv_meta,
        "errors": adv_errs,
    }
    if adv_errs:
        errors.extend(adv_errs)

    # 7. Monorepo-GitLab Non-Regression + Corrected Active-Doc Anti-Drift & Anti-Retired-Bloat Audit (V22-GRILL-R2-79)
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
            ("pack_checksum_oid_closure", r"trailing pack.*checksum[\s\S]{0,400}transitive object-closure"),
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
    for retired_rel in (
        "Docs/refactor/07_Decentralized_Hypercube_Consensus_Blueprint.md",
        "Docs/refactor/07_Decentralized_Hypercube_Consensus_Gantt.md",
        "Docs/refactor/specs/decentralized_k_of_2k_v21.md",
    ):
        if (repo_root / retired_rel).exists():
            drift_errs.append(f"retired v2.1 file still exists: {retired_rel}")
    retired_pattern = re.compile(r"\b(HFRC|HFSL|HFRE|HFMX|MESH-0\d\d|M-061|PLT-017|RECOVERY_FORK_ONLY|SovereignSealCert|NONCE_RESERVED|10-phase|mesh)\b")
    active_governed = all_bps + [wire_spec, verif_spec, git_spec, raid_spec, advisor_md, advisor_json, advisor_py]
    scanned_count = 0
    for gf in active_governed:
        if not gf.is_file():
            drift_errs.append(f"governed file missing: {gf.relative_to(repo_root)}")
            continue
        scanned_count += 1
        gtxt = gf.read_text(encoding="utf-8")
        rel = str(gf.relative_to(repo_root))
        if "CLOCK_MONOTONIC" in gtxt:
            drift_errs.append(f"{rel}: stale CLOCK_MONOTONIC")
        if "post_state_index.yaml" in gtxt or "final_loc_reconciliation.yaml" in gtxt:
            drift_errs.append(f"{rel}: wrong HFS-C-0060 filename")
        rm = retired_pattern.search(gtxt)
        if rm:
            drift_errs.append(f"{rel}: retired/stale token '{rm.group(0)}' still present in active v2.2 doc")

    dossier_path = ref_dir / "Architecture_Optimization_Dossier.md"
    if dossier_path.is_file():
        d_txt = dossier_path.read_text(encoding="utf-8")
        idx6 = d_txt.find("## 6. Campaign 3")
        if idx6 < 0:
            drift_errs.append("Architecture_Optimization_Dossier.md missing '## 6. Campaign 3' section")
        else:
            s6 = d_txt[idx6:]
            scanned_count += 1
            rm6 = retired_pattern.search(s6)
            if rm6:
                drift_errs.append(f"Architecture_Optimization_Dossier.md §6: retired/stale token '{rm6.group(0)}'")
            if re.search(r"0x0*FF0", s6):
                drift_errs.append("Architecture_Optimization_Dossier.md §6: stale 0x0FF0 mask")
    else:
        drift_errs.append("missing Docs/refactor/Architecture_Optimization_Dossier.md")

    for bp in (git_bp, raid_bp):
        if bp.is_file():
            for it in parse_items(bp):
                deliv = it["fields"].get("deliverables", "")
                if re.search(r"\b(deploy|add|install|ship|run)\s+(PostgreSQL|Postgres|Redis|Sidekiq|etcd|ZooKeeper|hfs-gitd)\b", deliv, re.IGNORECASE):
                    drift_errs.append(f"{bp.name}#{it['id']}: runtime bloat")

    verif_missing = check_required_anchors(
        wire_txt + "\n" + verif_txt,
        [
            ("HFS_C_0060_exact_paths", r"Artifacts/execution/final_loc/community\.yaml[\s\S]{0,600}Artifacts/evidence/HFS-C-0060/post_state_commit\.yaml"),
            ("frozen_hfs_cli_v2_error_code", r'"schema_version":\s*"hfs\.cli\.v2"[\s\S]{0,200}"error_code"'),
            ("hfs_cli_v2_1_topology_recommend", r"hfs\.cli\.v2\.1[\s\S]{0,600}topology"),
            ("entitlement_continuity_law", r"Continuity Operations[\s\S]{0,250}previously committed membership"),
            ("v22_feature_mask_0E3F", r"0x0*E3F"),
            ("HFGP_v21_any_w6_bit_0E30", r"0x0*E30ULL"),
            ("disjoint_v22_opcodes_0x0300", r"0x0300.*0x0305[\s\S]{0,400}0x0320.*0x0323"),
            ("neutral_gc_opcodes_0x0080", r"0x0080.*0x0083"),
        ],
    )
    if verif_missing:
        drift_errs.append(f"missing wire/verif v2.2 anchors: {verif_missing}")

    checks["v22_anti_drift_and_retired_cleanup"] = {
        "passed": len(drift_errs) == 0,
        "governed_files_scanned": scanned_count,
        "errors": drift_errs,
    }
    if drift_errs:
        errors.extend(drift_errs)

    # 8. Post-run immutability check: HEAD, HEAD^{tree}, governed bundle digest & cleanliness MUST match pre-run! (V22-GRILL-R2-81)
    rc_h_post, head_post, _ = run_cmd(["git", "rev-parse", "HEAD"], repo_root)
    rc_t_post, tree_post, _ = run_cmd(["git", "rev-parse", "HEAD^{tree}"], repo_root)
    rc_dirty_post, dirty_post_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)
    clean_post = (rc_dirty_post == 0 and dirty_post_out.strip() == "")
    bundle_post = compute_governed_bundle_digest(governed_files)
    if head_pre != head_post or tree_pre != tree_post or bundle_pre != bundle_post:
        errors.append("repo state mutated during verification run!")
    if args.require_clean and not clean_post:
        errors.append("working_tree_clean_after_run failed (--require-clean)")

    receipt = {
        "schema": "harnessfs.v22_blueprint_oracle_receipt.v2",
        "mode": args.mode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "head_sha_before": head_pre.strip() if rc_h_pre == 0 else "",
        "head_sha_after": head_post.strip() if rc_h_post == 0 else "",
        "tree_sha_before": tree_pre.strip() if rc_t_pre == 0 else "",
        "tree_sha_after": tree_post.strip() if rc_t_post == 0 else "",
        "governed_bundle_sha256": bundle_post,
        "repo_immutable_during_run": (head_pre == head_post and tree_pre == tree_post and bundle_pre == bundle_post),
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
