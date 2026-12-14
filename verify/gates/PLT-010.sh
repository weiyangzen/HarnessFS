#!/usr/bin/env bash
set -euo pipefail

# PLT-010 T0 Verification Gate (strict hard-fail; never exit 77)
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-010 FAIL: $*" >&2
  exit 1
}

# 1. Verify required T0 tools, Python interpreters, and baseline commits
PYTHON_BIN="$(command -v python3 || true)"
if [ -z "${PYTHON_BIN}" ]; then
  fail "python3 is required for T0 gate PLT-010"
fi
if ! command -v git >/dev/null 2>&1; then
  fail "git is required for T0 gate PLT-010"
fi
B3EHIVE_BIN="$(command -v b3ehive || true)"
if [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ]; then
  B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
fi
if [ -z "${B3EHIVE_BIN}" ]; then
  fail "b3ehive binary is required for T0 gate PLT-010"
fi

if ! git rev-parse --verify b697649 >/dev/null 2>&1; then
  fail "baseline commit b697649 not found"
fi
if ! git rev-parse --verify b77e652 >/dev/null 2>&1; then
  fail "PLT-000 baseline commit b77e652 not found"
fi

PY_INTERPRETERS=("${PYTHON_BIN}")
for cand in "/usr/bin/python3" "/opt/homebrew/bin/python3"; do
  if [ -x "${cand}" ] && [ "${cand}" != "${PYTHON_BIN}" ]; then
    PY_INTERPRETERS+=("${cand}")
  fi
done
if [ ! -x "/usr/bin/python3" ]; then
  fail "/usr/bin/python3 (3.9.6 baseline) is required for T0 gate PLT-010"
fi

# 2. Fail-closed exit 2 deactivation checks
assert_exit_2() {
  local desc="$1"
  shift
  local rc=0
  local stderr_file
  stderr_file="$(mktemp /tmp/hfs_plt010_stderr.XXXXXX)"
  set +e
  "$@" >/dev/null 2>"${stderr_file}"
  rc=$?
  set -e
  if [ "${rc}" -ne 2 ]; then
    rm -f "${stderr_file}"
    fail "${desc}: expected exit code 2, got ${rc}"
  fi
  if [ ! -s "${stderr_file}" ]; then
    rm -f "${stderr_file}"
    fail "${desc}: expected non-empty stderr deactivation notice"
  fi
  rm -f "${stderr_file}"
}

[ -x "tools/harnessfs_execution_tick.sh" ] || fail "tools/harnessfs_execution_tick.sh must remain executable (100755)"
[ -x "tools/harnessfs_execution_controller.py" ] || fail "tools/harnessfs_execution_controller.py must remain executable (100755)"

if grep -qE "/home/sansha/|harnessfs_execution_controller\.py" tools/harnessfs_execution_tick.sh; then
  fail "tools/harnessfs_execution_tick.sh still contains /home/sansha/ or controller reference"
fi

assert_exit_2 "./tools/harnessfs_execution_tick.sh" ./tools/harnessfs_execution_tick.sh
assert_exit_2 "bash tools/harnessfs_execution_tick.sh tick" bash tools/harnessfs_execution_tick.sh tick
assert_exit_2 "bash tools/harnessfs_execution_tick.sh --help" bash tools/harnessfs_execution_tick.sh --help
assert_exit_2 "./tools/harnessfs_execution_controller.py" ./tools/harnessfs_execution_controller.py
assert_exit_2 "./tools/harnessfs_execution_controller.py --help" ./tools/harnessfs_execution_controller.py --help

for py in "${PY_INTERPRETERS[@]}"; do
  assert_exit_2 "${py} controller (no args)" env PYTHONDONTWRITEBYTECODE=1 "${py}" tools/harnessfs_execution_controller.py
  assert_exit_2 "${py} controller --help" env PYTHONDONTWRITEBYTECODE=1 "${py}" tools/harnessfs_execution_controller.py --help
  assert_exit_2 "${py} controller tick" env PYTHONDONTWRITEBYTECODE=1 "${py}" tools/harnessfs_execution_controller.py tick
  assert_exit_2 "${py} controller status" env PYTHONDONTWRITEBYTECODE=1 "${py}" tools/harnessfs_execution_controller.py status
  assert_exit_2 "${py} controller.main()" env PYTHONDONTWRITEBYTECODE=1 "${py}" -c "import tools.harnessfs_execution_controller as c; raise SystemExit(c.main(['--repo', '.', 'tick']))"
  "${py}" - <<'PY'
import ast, pathlib

src = pathlib.Path("tools/harnessfs_execution_controller.py").read_text(encoding="utf-8")
tree = ast.parse(src, filename="tools/harnessfs_execution_controller.py")
main_guards = [
    node for node in tree.body
    if isinstance(node, ast.If)
    and isinstance(node.test, ast.Compare)
    and isinstance(node.test.left, ast.Name)
    and node.test.left.id == "__name__"
]
assert len(main_guards) == 1, f"expected 1 __main__ guard, got {len(main_guards)}"
guard = main_guards[0]
for sub in ast.walk(guard):
    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "main":
        raise AssertionError("__main__ block must not invoke main()")
has_exit_2 = any(
    isinstance(sub, ast.Raise)
    and isinstance(sub.exc, ast.Call)
    and isinstance(sub.exc.func, ast.Name)
    and sub.exc.func.id == "SystemExit"
    and len(sub.exc.args) == 1
    and isinstance(sub.exc.args[0], ast.Constant)
    and sub.exc.args[0].value == 2
    for sub in ast.walk(guard)
)
assert has_exit_2, "__main__ block must raise SystemExit(2)"
PY
done
echo "PLT-010 fail-closed deactivation & AST __main__ checks: OK"

# 3. Inert-archive manifest, provenance, and active-path scan
[ -s "Docs/refactor/archive/inert_archive_manifest.json" ] || fail "missing inert_archive_manifest.json"
[ -s "Docs/refactor/archive/legacy_v01_harness_provenance.md" ] || fail "missing legacy_v01_harness_provenance.md"

"${PYTHON_BIN}" - <<'PY'
import hashlib, json, pathlib, re, subprocess

repo = pathlib.Path(".").resolve()
manifest = json.loads((repo / "Docs/refactor/archive/inert_archive_manifest.json").read_text(encoding="utf-8"))
assert manifest["schema_version"] == "harnessfs.inert_archive_manifest.v1"
assert manifest["item_id"] == "PLT-010"
assert manifest["git_object_format"] == "sha1"
qp = manifest["quarantine_policy"]
assert qp["exclude_from_cmake_builds"] is True
assert qp["exclude_from_deb_packaging"] is True
assert qp["exclude_from_active_pii_secret_scan"] is True
assert qp["require_blob_hash_verification_before_exclusion"] is True
assert qp["require_entry_point_deactivation_before_exclusion"] is True
assert qp["preserved_active_tools"] == ["tools/hfs_plan.py", "tests/test_hfs_plan.py"]

expected_paths = {
    "tools/harnessfs_execution_tick.sh": (True, 2),
    "tools/harnessfs_execution_controller.py": (True, 2),
    "tools/harnessfs_execution_authority.py": (False, None),
    "tools/harnessfs_loc_auditor.py": (False, None),
    "tools/harnessfs_task_finalize.py": (False, None),
    "tests/test_harnessfs_execution_controller.py": (False, None),
}
entries = manifest["archived_files"]
assert {e["path"] for e in entries} == set(expected_paths.keys())

for entry in entries:
    p = entry["path"]
    owned, exp_rc = expected_paths[p]
    assert entry["owned_by_plt010"] is owned, entry
    assert entry["direct_exec_expected_rc"] == exp_rc, entry
    data = (repo / p).read_bytes()
    header = f"blob {len(data)}\0".encode("ascii")
    assert len(data) == entry["byte_size"], f"{p} byte_size mismatch"
    assert len(data.splitlines()) == entry["line_count"], f"{p} line_count mismatch"
    assert hashlib.sha256(header + data).hexdigest() == entry["git_blob_sha256"], f"{p} git_blob_sha256 mismatch"
    assert hashlib.sha256(data).hexdigest() == entry["raw_sha256"], f"{p} raw_sha256 mismatch"
    git_sha1 = subprocess.check_output(["git", "hash-object", p], text=True).strip()
    assert git_sha1 == entry["git_blob_sha1"], f"{p} git_blob_sha1 mismatch"
    if owned:
        base_sha1 = subprocess.check_output(["git", "rev-parse", f"b77e652:{p}"], text=True).strip()
        assert git_sha1 != base_sha1, f"{p} hash must differ from pre-deactivation b77e652"

prov = (repo / "Docs/refactor/archive/legacy_v01_harness_provenance.md").read_text(encoding="utf-8")
assert not re.search(r"\b(TBD|TODO|FIXME|PLACEHOLDER)\b", prov, re.IGNORECASE), "placeholder token found in provenance"
for entry in entries:
    assert entry["path"] in prov, f"provenance missing {entry['path']}"
    assert entry["git_blob_sha256"] in prov, f"provenance missing sha256 for {entry['path']}"

hits = subprocess.run(
    ["git", "grep", "-nE", "harnessfs_execution_|harnessfs_loc_auditor|harnessfs_task_finalize",
     "--", "CMakeLists.txt", "tools/build/", "src/", "include/", "packaging/"],
    capture_output=True, text=True, check=False,
)
assert hits.returncode == 1 and hits.stdout == "", f"unexpected active references:\n{hits.stdout}"
print("PLT-010 manifest, hashes, provenance, and active-tree exclusion checks: OK")
PY

# 4. Non-regression on tools/hfs_plan.py & tests/test_hfs_plan.py (23/23)
git diff --quiet b697649 -- tools/hfs_plan.py tests/test_hfs_plan.py || fail "tools/hfs_plan.py or tests/test_hfs_plan.py modified vs b697649"
for py in "${PY_INTERPRETERS[@]}"; do
  PYTHONDONTWRITEBYTECODE=1 "${py}" -m unittest -v tests/test_hfs_plan.py
done

# 5. Module boundary & Python AST audit on both Python versions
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
done

# 6. Blueprint, b3ehive stack integrity, and immutable paths
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable blueprint/audit artifact modified vs b697649"

# 7. Dual-mode (pre-commit vs post-commit) owned-paths & changed-line budget check
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned = [
    "tools/harnessfs_execution_tick.sh",
    "tools/harnessfs_execution_controller.py",
    "Docs/refactor/archive/legacy_v01_harness_provenance.md",
    "Docs/refactor/archive/inert_archive_manifest.json",
    "verify/gates/PLT-010.sh",
]
owned_set = set(owned)
parallel_perf000_prefixes = (
    "src/client/mount/",
    "include/harnessfs/client/core/mount.hpp",
    "tests/cpp/client/mount/",
    "verify/gates/PERF-000.sh",
)

dirty_owned = subprocess.check_output(
    ["git", "status", "--porcelain", "--", *owned], text=True
).splitlines()

total_changed = 0
if dirty_owned:
    mode = "pre-commit"
    numstat = subprocess.check_output(
        ["git", "diff", "--numstat", "HEAD", "--", *owned], text=True
    ).splitlines()
    for line in numstat:
        a, d, _ = line.split("\t", 2)
        if a.isdigit() and d.isdigit():
            total_changed += int(a) + int(d)
    untracked_owned = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True
    ).splitlines()
    for p in untracked_owned:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            total_changed += sum(1 for _ in fh)
    dirty_tracked = subprocess.check_output(
        ["git", "diff", "--name-only", "HEAD"], text=True
    ).splitlines()
    for p in dirty_tracked:
        if p in owned_set or p.startswith(parallel_perf000_prefixes):
            continue
        raise AssertionError(f"non-PLT-010 tracked path modified in working tree: {p}")
else:
    mode = "post-commit"
    commits = [
        c for c in subprocess.check_output(
            ["git", "log", "--format=%H", "b697649..HEAD", "--", *owned], text=True
        ).splitlines() if c
    ]
    assert commits, "no commit touching PLT-010 owned paths found in b697649..HEAD"
    for sha in commits:
        changed_paths = [
            p for p in subprocess.check_output(
                ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True
            ).splitlines() if p
        ]
        for p in changed_paths:
            assert p in owned_set, f"PLT-010 commit {sha} touched non-owned path {p}"
        numstat = subprocess.check_output(
            ["git", "show", "--numstat", "--format=", sha], text=True
        ).splitlines()
        for line in numstat:
            a, d, _ = line.split("\t", 2)
            if a.isdigit() and d.isdigit():
                total_changed += int(a) + int(d)

print(f"PLT-010 changed lines ({mode}): {total_changed}")
assert 0 < total_changed < 600, f"PLT-010 changed lines {total_changed} out of (0, 600)"
assert total_changed < 1200, f"exceeded budget_loc 1200: {total_changed}"
assert total_changed < 5000, f"exceeded Design Spec hard cap 5000: {total_changed}"
PY

echo "PLT-010 GATE: ALL CHECKS PASSED"
