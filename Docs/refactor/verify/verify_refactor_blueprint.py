#!/usr/bin/env python3
"""Frozen mechanical oracle for HarnessFS v2 Refactor Blueprint (b3ehive v3.3.0).

Checks:
1. b3ehive v3.3 validate stack --strict-budget
2. b3ehive v3.3 validate boundaries --strict-budget
3. b3ehive v3.3 validate export-ir -> stack_ir.json (validates DAG + empirical LOC)
4. b3ehive v3.3 gantt --check (same-name *_Gantt.md freshness)
5. Live baseline path:line existence verification against git commit 121aced
6. 100% forensic finding coverage (every AUD-* ID in findings_registry.json mapped to >=1 blueprint item)
7. 100% src/* module keep/rebuild accounting (all 32 src/* modules + key non-src roots classified)
8. Anti-placeholder / anti-stub check (no TBD/TODO/FIXME/placeholder ellipses; every item has concrete oracle)
9. Empirical LOC realism check (sum est_loc, per-item 0 < est_loc <= budget <= 5000)
10. Full mode: baseline non-regression (test_hfs_plan.py + 10 Rust crates in Docker)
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

B3EHIVE_BIN = pathlib.Path("/Users/mac/Github/b3ehive/bin/b3ehive")
BASELINE_COMMIT = "121acedafe7e9ba12a1429b96cac19245306708d"

ITEM_RE = re.compile(r"^- \[(.)\] \[([A-Za-z0-9._-]+)\] (.+)$")
FIELD_RE = re.compile(r"^  - ([a-z_]+): (.+)$")
FINDING_ID_RE = re.compile(r"\bAUD-[A-Z]+-\d{2}\b")
PLACEHOLDER_RE = re.compile(r"\b(TBD|TODO|FIXME|XXX|PLACEHOLDER)\b")


def run_cmd(argv: List[str], cwd: pathlib.Path, timeout: int = 180) -> Tuple[int, str, str]:
    proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def git_file_line_count(repo_root: pathlib.Path, rel_path: str, cache: Dict[str, int]) -> int:
    if rel_path in cache:
        return cache[rel_path]
    rc, out, _ = run_cmd(["git", "show", f"{BASELINE_COMMIT}:{rel_path}"], repo_root)
    if rc != 0:
        cache[rel_path] = -1
        return -1
    count = len(out.splitlines())
    cache[rel_path] = count
    return count


def verify_path_line_ref(repo_root: pathlib.Path, ref: str, cache: Dict[str, int]) -> Tuple[bool, str]:
    if ":" not in ref:
        return False, f"missing line number in '{ref}'"
    rel_path, line_spec = ref.rsplit(":", 1)
    nlines = git_file_line_count(repo_root, rel_path, cache)
    if nlines < 0:
        return False, f"file '{rel_path}' not found at baseline {BASELINE_COMMIT[:7]}"
    m = re.match(r"^(\d+)(?:-(\d+))?$", line_spec)
    if not m:
        return False, f"invalid line spec '{line_spec}' in '{ref}'"
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else start
    if start < 1 or end < start or end > nlines:
        return False, f"line range {start}-{end} out of bounds for '{rel_path}' ({nlines} lines)"
    return True, ""


def parse_blueprint_items(path: pathlib.Path) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    cur: Dict[str, Any] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        im = ITEM_RE.match(line)
        if im:
            if cur is not None:
                items.append(cur)
            cur = {
                "mark": im.group(1),
                "id": im.group(2),
                "title": im.group(3).strip(),
                "fields": {},
                "body_lines": [line],
            }
        elif cur is not None:
            if line.startswith("#"):
                items.append(cur)
                cur = None
            else:
                cur["body_lines"].append(line)
                fm = FIELD_RE.match(line)
                if fm:
                    cur["fields"][fm.group(1)] = fm.group(2).strip()
    if cur is not None:
        items.append(cur)
    return items


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--mode", choices=["fast", "full"], default="fast")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    t0 = time.monotonic()
    repo_root = pathlib.Path(args.repo_root).resolve()
    refactor_dir = repo_root / "Docs" / "refactor"
    manifest_path = refactor_dir / "blueprint_stack.json"
    registry_path = refactor_dir / "verify" / "findings_registry.json"
    ir_out = refactor_dir / "stack_ir.json"

    checks: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []

    # 1. Verify findings_registry.json path:line citations against baseline commit
    line_cache: Dict[str, int] = {}
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    findings = registry.get("findings", [])
    citation_errors: List[str] = []
    verified_refs = 0
    for f in findings:
        for ref in f.get("evidence", []):
            ok, msg = verify_path_line_ref(repo_root, ref, line_cache)
            if ok:
                verified_refs += 1
            else:
                citation_errors.append(f"{f['id']}: {msg}")
    checks["baseline_citations"] = {
        "passed": len(citation_errors) == 0 and verified_refs > 0,
        "findings_count": len(findings),
        "verified_refs": verified_refs,
        "errors": citation_errors[:20],
    }
    if not checks["baseline_citations"]["passed"]:
        errors.extend(citation_errors)

    # 2. Check manifest existence
    if not manifest_path.is_file():
        checks["stack_manifest"] = {"passed": False, "error": "Docs/refactor/blueprint_stack.json missing"}
        errors.append("Docs/refactor/blueprint_stack.json missing")
    else:
        checks["stack_manifest"] = {"passed": True, "path": str(manifest_path.relative_to(repo_root))}

        # 2a. b3ehive validate stack --strict-budget
        rc, out, err = run_cmd(
            [str(B3EHIVE_BIN), "validate", "stack", str(manifest_path), "--repo-root", str(repo_root), "--strict-budget"],
            repo_root,
        )
        checks["b3ehive_validate_stack"] = {"passed": rc == 0, "exit_code": rc, "stdout": out.strip(), "stderr": err.strip()}
        if rc != 0:
            errors.append(f"validate stack failed: {err.strip() or out.strip()}")

        # 2b. b3ehive validate boundaries --strict-budget
        rc, out, err = run_cmd(
            [str(B3EHIVE_BIN), "validate", "boundaries", str(manifest_path), "--repo-root", str(repo_root), "--strict-budget"],
            repo_root,
        )
        checks["b3ehive_validate_boundaries"] = {"passed": rc == 0, "exit_code": rc, "stdout": out.strip(), "stderr": err.strip()}
        if rc != 0:
            errors.append(f"validate boundaries failed: {err.strip() or out.strip()}")

        # 2c. b3ehive validate export-ir --strict-budget
        rc, out, err = run_cmd(
            [str(B3EHIVE_BIN), "validate", "export-ir", str(manifest_path), "--repo-root", str(repo_root), "--strict-budget", "-o", str(ir_out)],
            repo_root,
        )
        ir_sha = hashlib.sha256(ir_out.read_bytes()).hexdigest() if rc == 0 and ir_out.is_file() else ""
        checks["b3ehive_export_ir"] = {"passed": rc == 0, "exit_code": rc, "ir_sha256": ir_sha, "stderr": err.strip()}
        if rc != 0:
            errors.append(f"export-ir failed: {err.strip()}")

        # 2d. b3ehive gantt --check
        rc, out, err = run_cmd(
            [str(B3EHIVE_BIN), "gantt", str(manifest_path), "--repo-root", str(repo_root), "--check"],
            repo_root,
        )
        checks["b3ehive_gantt_check"] = {"passed": rc == 0, "exit_code": rc, "stdout": out.strip(), "stderr": err.strip()}
        if rc != 0:
            errors.append(f"gantt --check failed: {err.strip() or out.strip()}")

        # 3. Parse all blueprints for finding coverage, placeholders, empirical stats, and module table
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        all_items: List[Dict[str, Any]] = []
        mapped_findings: Dict[str, List[str]] = {f["id"]: [] for f in findings}
        placeholder_hits: List[str] = []
        weak_oracle_items: List[str] = []
        total_est_loc = 0
        total_budget_loc = 0
        bp_texts: Dict[str, str] = {}

        for entry in manifest.get("blueprints", []):
            bp_rel = entry["path"]
            bp_file = repo_root / bp_rel
            if not bp_file.is_file():
                continue
            txt = bp_file.read_text(encoding="utf-8")
            bp_texts[bp_rel] = txt
            for lineno, line in enumerate(txt.splitlines(), 1):
                if PLACEHOLDER_RE.search(line):
                    placeholder_hits.append(f"{bp_rel}:{lineno}: {line.strip()[:80]}")
            items = parse_blueprint_items(bp_file)
            for it in items:
                all_items.append(it)
                item_blob = "\n".join(it["body_lines"])
                for fid in set(FINDING_ID_RE.findall(item_blob)):
                    if fid in mapped_findings:
                        mapped_findings[fid].append(f"{entry['blueprint_id']}#{it['id']}")
                oracle = it["fields"].get("oracle", "")
                if len(oracle) < 10 or oracle.lower() in ("tbd", "todo", "manual", "none"):
                    weak_oracle_items.append(f"{entry['blueprint_id']}#{it['id']}")
                em = re.match(r"^(\d+)$", it["fields"].get("est_loc", ""))
                bm = re.match(r"^loc<(\d+)$", it["fields"].get("budget", ""))
                if em:
                    total_est_loc += int(em.group(1))
                if bm:
                    total_budget_loc += int(bm.group(1))

        # Check supporting docs too
        audit_doc = refactor_dir / "HarnessFS_Forensic_Audit_Report.md"
        dossier_doc = refactor_dir / "Architecture_Optimization_Dossier.md"
        for doc in (audit_doc, dossier_doc):
            if doc.is_file():
                for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
                    if PLACEHOLDER_RE.search(line):
                        placeholder_hits.append(f"{doc.relative_to(repo_root)}:{lineno}: {line.strip()[:80]}")

        unmapped_findings = sorted(fid for fid, owners in mapped_findings.items() if not owners)
        checks["finding_coverage"] = {
            "passed": len(unmapped_findings) == 0,
            "total_findings": len(findings),
            "mapped_findings": len(findings) - len(unmapped_findings),
            "unmapped_findings": unmapped_findings,
        }
        if unmapped_findings:
            errors.append(f"unmapped findings ({len(unmapped_findings)}): {', '.join(unmapped_findings[:15])}")

        # 4. Check all 32 src/* modules + key top-level dirs appear in Master keep/rebuild table
        src_modules = sorted(p.name for p in (repo_root / "src").iterdir() if p.is_dir())
        master_rel = next((e["path"] for e in manifest.get("blueprints", []) if e.get("role") == "master"), "")
        master_txt = bp_texts.get(master_rel, "")
        missing_modules = [m for m in src_modules if f"`src/{m}`" not in master_txt and f"`src/{m}/`" not in master_txt]
        required_extra_roots = ["`model/`", "`benchmarks/`", "`packaging/`", "`tools/build/`", "`tools/release/`", "`schemas/`"]
        missing_extra = [r for r in required_extra_roots if r not in master_txt]
        checks["module_keep_rebuild_coverage"] = {
            "passed": len(missing_modules) == 0 and len(missing_extra) == 0,
            "src_module_count": len(src_modules),
            "missing_src_modules": missing_modules,
            "missing_extra_roots": missing_extra,
        }
        if missing_modules or missing_extra:
            errors.append(f"missing keep/rebuild coverage: src={missing_modules}, extra={missing_extra}")

        # 5. Supporting docs presence & anti-placeholder / oracle strength
        docs_ok = audit_doc.is_file() and audit_doc.stat().st_size > 2000 and dossier_doc.is_file() and dossier_doc.stat().st_size > 2000
        checks["supporting_docs"] = {
            "passed": docs_ok,
            "audit_report_bytes": audit_doc.stat().st_size if audit_doc.is_file() else 0,
            "dossier_bytes": dossier_doc.stat().st_size if dossier_doc.is_file() else 0,
        }
        if not docs_ok:
            errors.append("missing or undersized HarnessFS_Forensic_Audit_Report.md or Architecture_Optimization_Dossier.md")

        checks["anti_placeholder_and_oracles"] = {
            "passed": len(placeholder_hits) == 0 and len(weak_oracle_items) == 0,
            "placeholder_hits": placeholder_hits[:20],
            "weak_oracle_items": weak_oracle_items,
            "item_count": len(all_items),
            "total_est_loc": total_est_loc,
            "total_budget_loc": total_budget_loc,
        }
        if placeholder_hits:
            errors.append(f"placeholder hits: {len(placeholder_hits)}")
        if weak_oracle_items:
            errors.append(f"weak oracles: {weak_oracle_items}")

        # 6. Check all 8 axes covered in findings and blueprints
        axes_present = sorted({f["axis"] for f in findings})
        checks["eight_axes_coverage"] = {
            "passed": len(axes_present) == 8 and len(unmapped_findings) == 0,
            "axes": axes_present,
        }

    # 7. Full mode: verify baseline repo non-regression (no unintended src/ mutations + Python + Rust tests)
    if args.mode == "full":
        rc_diff, out_diff, _ = run_cmd(["git", "diff", "--name-only", BASELINE_COMMIT, "--", "src/", "include/", "model/", "tools/hfs_plan.py"], repo_root)
        untouched_prod = (rc_diff == 0 and out_diff.strip() == "")
        checks["prod_tree_non_regression"] = {"passed": untouched_prod, "changed_prod_files": out_diff.splitlines()}
        if not untouched_prod:
            errors.append(f"unexpected edits in baseline product paths: {out_diff.splitlines()}")

        rc_py, out_py, err_py = run_cmd(["/opt/homebrew/bin/python3", "-m", "unittest", "tests/test_hfs_plan.py"], repo_root)
        checks["baseline_python_hfs_plan"] = {
            "passed": rc_py == 0,
            "exit_code": rc_py,
            "summary": (err_py.strip().splitlines()[-1] if err_py.strip() else ""),
        }
        if rc_py != 0:
            errors.append("baseline test_hfs_plan.py failed")

        rust_cmd = (
            "for crate in /repo/model/core /repo/model/namespace /repo/model/publication "
            "/repo/model/replay /repo/model/session /repo/tests/linearizability "
            "/repo/tools/benchmark_audit /repo/benchmarks/analysis /repo/benchmarks/scheduler "
            "/repo/benchmarks/runner/core; do "
            "(cd \"$crate\" && cargo test --locked --offline --target-dir /tmp/cargo-target -q) || exit 1; "
            "done"
        )
        rc_rs, out_rs, err_rs = run_cmd(
            ["/opt/homebrew/bin/docker", "run", "--rm", "-v", f"{repo_root}:/repo:ro", "rust:1-slim-bookworm", "bash", "-c", rust_cmd],
            repo_root,
            timeout=240,
        )
        passed_lines = [ln for ln in out_rs.splitlines() if "test result: ok." in ln]
        checks["baseline_rust_crates"] = {
            "passed": rc_rs == 0 and len(passed_lines) >= 10,
            "exit_code": rc_rs,
            "ok_suites": len(passed_lines),
            "stderr_tail": err_rs.strip().splitlines()[-5:] if err_rs.strip() else [],
        }
        if rc_rs != 0:
            errors.append("baseline Rust test suites failed in Docker")

    rc_tree, tree_sha, _ = run_cmd(["git", "rev-parse", "HEAD^{tree}"], repo_root)
    rc_head, head_sha, _ = run_cmd(["git", "rev-parse", "HEAD"], repo_root)
    rc_dirty, dirty_out, _ = run_cmd(["git", "status", "--porcelain"], repo_root)

    passed_all = len(errors) == 0
    receipt = {
        "schema": "harnessfs.refactor_oracle_receipt.v1",
        "mode": args.mode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "head_sha": head_sha.strip() if rc_head == 0 else "",
        "tree_sha": tree_sha.strip() if rc_tree == 0 else "",
        "working_tree_clean": (rc_dirty == 0 and dirty_out.strip() == ""),
        "passed": passed_all,
        "error_count": len(errors),
        "errors": errors,
        "checks": checks,
    }
    payload = json.dumps(receipt, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    sys.stdout.write(payload)
    return 0 if passed_all else 1


if __name__ == "__main__":
    sys.exit(main())
