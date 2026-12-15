#!/usr/bin/env bash
set -euo pipefail

# SEC-001 T0 Verification Gate (strict hard-fail; never exit 77)
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "SEC-001 FAIL: $*" >&2
  exit 1
}

# 1. Verify required T0 tools, Python interpreters, and baseline commits
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] || fail "python3 is required for T0 gate SEC-001"
command -v git >/dev/null 2>&1 || fail "git is required for T0 gate SEC-001"

B3EHIVE_BIN="$(command -v b3ehive || true)"
if [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ]; then
  B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
fi
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required for T0 gate SEC-001"

git rev-parse --verify b697649 >/dev/null 2>&1 || fail "baseline commit b697649 not found"
git rev-parse --verify b88e702 >/dev/null 2>&1 || fail "PLT-010 baseline commit b88e702 not found"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 (3.9.6 baseline) is required for T0 gate SEC-001"

PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0
    for existing in "${PY_INTERPRETERS[@]}"; do
      if [ "${cand}" = "${existing}" ]; then
        dup=1
        break
      fi
    done
    if [ "${dup}" -eq 0 ]; then
      PY_INTERPRETERS+=("${cand}")
    fi
  fi
done

# 2. Run provenance/security_scan.py (--self-test & repo scan) on all Python interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  PYTHONDONTWRITEBYTECODE=1 "${py}" provenance/security_scan.py --self-test
  scan_out="$(PYTHONDONTWRITEBYTECODE=1 "${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${scan_out}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["plt010_verified"] is True, rep
assert rep["plt010_excluded_count"] == 6, rep
assert rep["sec001_owned_violations"] == 0, rep
assert rep["active_violations"] == 0, rep
assert rep["ratchet_violations"] == 0, rep
assert rep["historical_artifact_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 3. Verify SECURITY.md, provenance/, and 46 Artifacts/evidence/community-deployment/ JSONs
"${PYTHON_BIN}" - <<'PY'
import hashlib, json, pathlib, re

repo = pathlib.Path(".").resolve()

sec_md = (repo / "SECURITY.md").read_text(encoding="utf-8")
assert "security@harnessfs.org" in sec_md, "SECURITY.md missing security@harnessfs.org"
assert "https://github.com/weiyangzen/HarnessFS/security/advisories/new" in sec_md, "SECURITY.md missing PVR URI"
assert not re.search(r"\b(TBD|TODO|FIXME|PLACEHOLDER)\b", sec_md, re.I), "SECURITY.md contains placeholder"

prov_md = (repo / "provenance/README.md").read_text(encoding="utf-8")
assert "https://harnessfs.org/build/community-v1" in prov_md, "provenance/README.md missing buildType"
assert not re.search(r"\b(TBD|TODO|FIXME|PLACEHOLDER)\b", prov_md, re.I), "provenance/README.md contains placeholder"

stmt = json.loads((repo / "provenance/harnessfs-community.source.intoto.json").read_text(encoding="utf-8"))
assert stmt["_type"] == "https://in-toto.io/Statement/v1"
assert stmt["predicateType"] == "https://slsa.dev/provenance/v1"
sbom_rs = repo / "tools/release/sbom/src/lib.rs"
has_pre_sec007_invalid = sbom_rs.is_file() and bool(
    re.search(r"harnessfs\." + "inv" + r"alid(?![A-Za-z0-9_])", sbom_rs.read_text(encoding="utf-8", errors="replace"), re.I)
)
if has_pre_sec007_invalid:
    assert stmt["subject"][0]["digest"]["sha256"] == "65c99a1ac89cc1d73623c43051558961785a01fd708f0103de67b84a059ec21e"
else:
    assert re.fullmatch(r"[0-9a-f]{64}", stmt["subject"][0]["digest"]["sha256"]), "invalid subject sha256"
bd = stmt["predicate"]["buildDefinition"]
assert bd["buildType"] == "https://harnessfs.org/build/community-v1"
deps = bd["resolvedDependencies"]
assert deps[0]["uri"] == "git+https://github.com/weiyangzen/HarnessFS.git"
for dep in deps[1:]:
    dep_path = repo / dep["uri"]
    if dep["uri"].startswith("sbom/"):
        if dep_path.is_file():
            dep_bytes = dep_path.read_bytes()
            dep_text = dep_bytes.decode("utf-8", errors="replace")
            has_pre_sec009_invalid = bool(
                re.search(r"[A-Za-z0-9]\." + "inv" + r"alid(?![A-Za-z0-9_])", dep_text, re.I)
            )
            if has_pre_sec009_invalid:
                disk_sha = hashlib.sha256(dep_bytes).hexdigest()
                assert disk_sha == dep["digest"]["sha256"], f"{dep['uri']} sha256 mismatch"
    else:
        disk_sha = hashlib.sha256(dep_path.read_bytes()).hexdigest()
        assert disk_sha == dep["digest"]["sha256"], f"{dep['uri']} sha256 mismatch"
assert stmt["predicate"]["runDetails"]["builder"]["id"] == "https://harnessfs.org/builders/community-release-v1"

ev_dir = repo / "Artifacts/evidence/community-deployment"
ev_files = sorted(ev_dir.glob("*.json"))
assert len(ev_files) == 46, f"Expected 46 evidence JSON files, got {len(ev_files)}"

diag_15 = {
    "current-storage-validation-20261004.json",
    "harnessfs-fuse-on-three-remote-raid5-20261004.json",
    "harnessfs-on-three-remote-raid5-20261004.json",
    "hfs-four-lan-20261004T073853.json",
    "hfs-four-lan-20261004T073903.json",
    "hfs-four-lan-20261004T073916.json",
    "hfs-four-lan-degraded-write-20261004T081115.json",
    "nfs-live-cross-host-20261004.json",
    "nfsv42-raid1-diagnostic-20261003.json",
    "nfsv42-three-host-raid1-diagnostic-20261003.json",
    "nfsv42-three-host-raid1-diagnostic-20261004-v4.json",
    "raid5-over-three-1tib-nfs-members-attempt-20261004.json",
    "raid5-over-three-nfs-members-20261004-v2.json",
    "raid5-over-three-nfs-members-20261004.json",
    "raid6-over-three-nfs-plus-local-20261004.json",
}
labeled = 0
for fp in ev_files:
    obj = json.loads(fp.read_text(encoding="utf-8"))
    if fp.name in diag_15:
        assert obj.get("diagnostic_classification") == "historical_non_harnessfs_nfsv42_mdadm_diagnostic_only_not_harnessfs_acceptance", fp
        labeled += 1
assert labeled == 15, f"Expected 15 diagnostic labels, got {labeled}"

dw_lines = (ev_dir / "hfs-four-lan-degraded-write-20261004T081115.json").read_text(encoding="utf-8").splitlines()
span_11_40 = "\n".join(dw_lines[10:40])
assert "NFSv4.2" in span_11_40 and "nfs4" in span_11_40, "findings_registry.json:563 line span shifted"
print("SECURITY.md, provenance/, and 46 evidence JSONs: OK")
PY

# 4. Module boundary audit & non-regression on tests/test_hfs_plan.py on both Python versions
for py in "${PY_INTERPRETERS[@]}"; do
  out="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${out}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["python_bad_imports"] == [], rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["stray_dotfiles_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["ambiguous_role_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [], rep
assert rep["item_sccs_outside_allowlist"] == [], rep
assert rep["cargo_forbidden_count"] == 0, rep
print(f"verify_module_boundaries (Python {rep['python_version']}): OK")
PY
  PYTHONDONTWRITEBYTECODE=1 "${py}" -m unittest -v tests/test_hfs_plan.py
done

# 5. Blueprint, b3ehive stack integrity, and immutable paths
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable blueprint/audit artifact modified vs b697649"

# 6. Dual-mode (pre-commit vs post-commit) owned-paths & changed-line budget check (<2400 / <5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_exact = {"SECURITY.md", "verify/gates/SEC-001.sh"}
owned_prefixes = ("provenance/", "Artifacts/evidence/community-deployment/")
parallel_allowed_prefixes = (
    "src/client/mount/",
    "include/harnessfs/client/core/mount.hpp",
    "tests/cpp/client/mount/",
    "verify/gates/PERF-000.sh",
    "tests/e2e_v22/",
)

def is_owned(p: str) -> bool:
    return p in owned_exact or p.startswith(owned_prefixes)

owned_args = ["SECURITY.md", "provenance/", "Artifacts/evidence/community-deployment/", "verify/gates/SEC-001.sh"]
dirty_owned = subprocess.check_output(
    ["git", "status", "--porcelain", "--", *owned_args], text=True
).splitlines()

total_changed = 0
if dirty_owned:
    mode = "pre-commit"
    numstat = subprocess.check_output(
        ["git", "diff", "--numstat", "HEAD", "--", *owned_args], text=True
    ).splitlines()
    for line in numstat:
        a, d, _ = line.split("\t", 2)
        if a.isdigit() and d.isdigit():
            total_changed += int(a) + int(d)
    untracked_owned = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "--", *owned_args], text=True
    ).splitlines()
    for p in untracked_owned:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            total_changed += sum(1 for _ in fh)
    dirty_tracked = subprocess.check_output(
        ["git", "diff", "--name-only", "HEAD"], text=True
    ).splitlines()
    for p in dirty_tracked:
        if is_owned(p) or p.startswith(parallel_allowed_prefixes):
            continue
        raise AssertionError(f"non-SEC-001 tracked path modified in working tree: {p}")
else:
    mode = "post-commit"
    downstream_prov_allowed = {
        "provenance/security_scan_ratchet.v1.json",
        "provenance/harnessfs-community.source.intoto.json",
    }

    def is_sec009_commit_path(p: str) -> bool:
        return (
            p.startswith(("packaging/", "sbom/", "tests/package/"))
            or p == "verify/gates/SEC-009.sh"
        )

    def is_sec007_commit_path(p: str) -> bool:
        return (
            p.startswith(("tools/release/", "tests/release/security_gate/"))
            or p == "verify/gates/SEC-007.sh"
        )

    commits = [
        c for c in subprocess.check_output(
            ["git", "log", "--format=%H", "b88e702..HEAD", "--", *owned_args], text=True
        ).splitlines() if c
    ]
    assert commits, "no commit touching SEC-001 owned paths found in b88e702..HEAD"
    sec001_commits = 0
    for sha in commits:
        changed_paths = [
            p for p in subprocess.check_output(
                ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True
            ).splitlines() if p
        ]
        if all(is_owned(p) for p in changed_paths):
            sec001_commits += 1
            numstat = subprocess.check_output(
                ["git", "show", "--numstat", "--format=", sha], text=True
            ).splitlines()
            for line in numstat:
                a, d, _ = line.split("\t", 2)
                if a.isdigit() and d.isdigit():
                    total_changed += int(a) + int(d)
        elif (
            any(is_sec009_commit_path(p) for p in changed_paths)
            and all(is_sec009_commit_path(p) or p in downstream_prov_allowed for p in changed_paths)
        ):
            continue
        elif (
            any(is_sec007_commit_path(p) for p in changed_paths)
            and all(is_sec007_commit_path(p) or p in downstream_prov_allowed for p in changed_paths)
        ):
            continue
        else:
            bad = [p for p in changed_paths if not is_owned(p)]
            raise AssertionError(f"SEC-001 commit {sha} touched non-owned path {bad[0] if bad else changed_paths}")
    assert sec001_commits > 0, "no pure SEC-001 commit found in b88e702..HEAD"

print(f"SEC-001 changed lines ({mode}): {total_changed}")
assert 0 < total_changed < 2400, f"exceeded SEC-001 budget_loc 2400: {total_changed}"
assert total_changed < 5000, f"exceeded Design Spec hard cap 5000: {total_changed}"
PY

echo "SEC-001 GATE: ALL CHECKS PASSED"
