#!/usr/bin/env bash
set -euo pipefail

# M-000 T0 Verification Gate — Wave 0 Stop-Bleeding Closure Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
DEFER_DUR_TOK="HFS_DEFER_""FILE_DURABILITY"
unset "${DEFER_DUR_TOK}" HFS_ALLOW_FILE_DEVICE RESULT_BASE

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-000 FAIL: $*" >&2
  exit 1
}

TMP_DEP_DIR=""
TMP_BUILD_ROOT=""
TMP_CARGO_TARGET=""
TMP_CMAKE_BUILD=""
cleanup() {
  rm -rf "${TMP_DEP_DIR:-}" "${TMP_BUILD_ROOT:-}" "${TMP_CARGO_TARGET:-}" "${TMP_CMAKE_BUILD:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Wave 0 Ancestor Checks (strict hard-fail; never exit 77)
command -v git >/dev/null 2>&1 || fail "git is required for T0 gate M-000"

PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] || fail "python3 is required for T0 gate M-000"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 (3.9.6 baseline) is required for T0 gate M-000"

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

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler (clang++ or g++) is required for T0 gate M-000"

CARGO_BIN="$(command -v cargo || true)"
if [ -z "${CARGO_BIN}" ] && [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
  export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  CARGO_BIN="$(command -v cargo || true)"
fi
[ -n "${CARGO_BIN}" ] || fail "cargo is required for T0 gate M-000"
export CARGO_NET_OFFLINE=true

B3EHIVE_BIN="$(command -v b3ehive || true)"
if [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ]; then
  B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
fi
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required for T0 gate M-000"

for sha in b697649 b77e652 b88e702 525bbca a0d5cf1; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required Wave 0 ancestor ${sha} is not an ancestor of HEAD"
done
echo "M-000 tools & Wave 0 ancestors: OK"

# 2. Sub-Gates (PLT-010, PERF-000, SEC-001) & PLT-000 Commit/Functional Closure
bash verify/gates/PLT-010.sh
bash verify/gates/PERF-000.sh
bash verify/gates/SEC-001.sh

# Audit PLT-000 commit b77e652 (avoiding PLT-000.sh:209-221 tip-only diff on multi-commit HEAD)
"${PYTHON_BIN}" - <<'PY'
import json
import pathlib
import re
import subprocess

repo = pathlib.Path(".").resolve()

changed = [
    p for p in subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "b77e652"], text=True
    ).splitlines() if p
]
allowed_exact = {
    "CMakeLists.txt",
    "src/build_smoke.cc",
    "benchmarks/analysis/src/.lib.rs.gdtp68cb",
    "verify/gates/PLT-000.sh",
}
for p in changed:
    if p in allowed_exact or p.startswith("tools/build/"):
        continue
    raise AssertionError(f"PLT-000 commit b77e652 touched non-owned path: {p}")

numstat = subprocess.check_output(
    ["git", "diff", "--numstat", "b697649..b77e652"], text=True
).splitlines()
plt000_loc = 0
for line in numstat:
    parts = line.split("\t")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        plt000_loc += int(parts[0]) + int(parts[1])
assert 0 < plt000_loc < 3200, f"PLT-000 commit LOC {plt000_loc} out of (0, 3200)"

root_cmake = (repo / "CMakeLists.txt").read_text(encoding="utf-8")
tools_cmake = (repo / "tools/build/CMakeLists.txt").read_text(encoding="utf-8")
entry_cmake = (repo / "tools/build/cmake/HfsBuildEntry.cmake").read_text(encoding="utf-8")
assert "HfsBuildEntry.cmake" in root_cmake
assert "HfsBuildEntry.cmake" in tools_cmake
assert "build.module_boundaries" in entry_cmake
assert "enable_testing()" in entry_cmake

bootstrap_mod = (repo / "tools/build/modules/bootstrap/hfs-module.cmake").read_text(encoding="utf-8")
assert not re.search(r"\bNAME\s+build_smoke\b", bootstrap_mod)
assert re.search(r"\bNAME\s+build_smoke_unit\b", bootstrap_mod)

hfs_mod = (repo / "tools/build/cmake/HfsModule.cmake").read_text(encoding="utf-8")
assert hfs_mod.count('elseif(target_type STREQUAL "STATIC_LIBRARY")') >= 1
assert hfs_mod.count('elseif(MODULE_TYPE STREQUAL "STATIC_LIBRARY")') >= 1
assert hfs_mod.count('target_link_libraries("${target}" PUBLIC "${dependency_target}")') >= 2
assert "HFS_LEGACY_DEFER_ALLOWLIST" in hfs_mod
assert "TOLOWER" in hfs_mod and "manifest_stripped" in hfs_mod

hfs_deps = (repo / "tools/build/cmake/HfsDependencies.cmake").read_text(encoding="utf-8")
assert "upper_package" in hfs_deps and "_VERSION" in hfs_deps
assert "foreach(loc_item IN LISTS loc)" in hfs_deps

deps_doc = json.loads((repo / "tools/build/dependencies.v1.json").read_text(encoding="utf-8"))
assert deps_doc["schema_version"] == 1
assert deps_doc["policy"]["network_during_profiles"] is False
assert deps_doc["policy"]["rust_resolution"] == "local-lockfile-offline"
cpp_by_name = {e["name"]: e for e in deps_doc["cpp"]}
assert {"openssl", "rocksdb", "libfuse3", "libisal", "libblake3", "liburing"} <= set(cpp_by_name.keys())
assert cpp_by_name["openssl"]["provider"] == "cmake-module"
assert cpp_by_name["openssl"]["version_mode"] == "major"
assert cpp_by_name["libfuse3"]["version"] == "3.18.2"
assert cpp_by_name["libfuse3"]["link_mode"] == "static"
assert cpp_by_name["libfuse3"]["platform"] == "linux"
assert "runtime_kernel_probes" in cpp_by_name["libfuse3"]
assert cpp_by_name["rocksdb"]["link_mode"] == "static"
assert cpp_by_name["libblake3"]["link_mode"] == "static"
assert cpp_by_name["liburing"]["link_mode"] == "static"
assert cpp_by_name["liburing"]["platform"] == "linux"
inv_suf = "." + "inv" + "alid"
for name, entry in cpp_by_name.items():
    for field in ("name", "provider", "package", "version", "target", "sha256", "license", "source", "source_obligation"):
        assert entry.get(field), f"{name} missing {field}"
    assert inv_suf not in entry["source"], f"{name} source contains disallowed suffix"

reg_doc = json.loads((repo / "tools/build/validation_registry.v1.json").read_text(encoding="utf-8"))
assert [p["name"] for p in reg_doc["profiles"]] == [
    "cpp-build", "cpp-unit", "rust-build", "rust-unit", "community-production", "v2-refactor"
]
reg_test = (repo / "tools/build/tests/registry_contract_test.cmake").read_text(encoding="utf-8")
assert "NOT count EQUAL 6" in reg_test
assert "community-production" in reg_test and "v2-refactor" in reg_test
print(f"M-000 PLT-000 commit b77e652 ({plt000_loc} LOC) & CMake/JSON contracts: OK")
PY

if [ -e "src/build_smoke.cc" ] || git ls-files --error-unmatch src/build_smoke.cc >/dev/null 2>&1; then
  fail "src/build_smoke.cc must remain removed"
fi
if [ -e "benchmarks/analysis/src/.lib.rs.gdtp68cb" ] || git ls-files --error-unmatch benchmarks/analysis/src/.lib.rs.gdtp68cb >/dev/null 2>&1; then
  fail "benchmarks/analysis/src/.lib.rs.gdtp68cb must remain removed"
fi
[ -f "tests/cpp/build_smoke.cc" ] || fail "tests/cpp/build_smoke.cc must remain intact"

TMP_DEP_DIR="$(mktemp -d /tmp/hfs_m000_depcheck.XXXXXX)"
TMP_BUILD_ROOT="$(mktemp -d /tmp/hfs_m000_profiles.XXXXXX)"
TMP_CARGO_TARGET="$(mktemp -d /tmp/hfs_m000_cargo.XXXXXX)"

"${CXX_BIN}" -std=c++20 -Iinclude -MD -MF "${TMP_DEP_DIR}/cold.d" -c src/distributed/cold/cold.cc -o "${TMP_DEP_DIR}/cold.o"
REAL_DEP_JSON="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP_DIR}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${REAL_DEP_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
print(f"M-000 real -MD/-MF depfile check: OK (edges={rep['depfile_edges_checked']})")
PY

cat > "${TMP_DEP_DIR}/synthetic_violation.d" <<EOF
${TMP_DEP_DIR}/cold.o: src/distributed/cold/cold.cc \\
  include/harnessfs/raft/core/core.hpp \\
  include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP_DIR}" --skip-cargo >/dev/null 2>&1; then
  fail "verify_module_boundaries.py failed to reject relative-path synthetic forbidden -MD/-MF edge"
fi
echo "M-000 depfile fail-closed negative test: OK"

LIST_OUT="$(tools/build/run-profile --list)"
for prof in cpp-build cpp-unit rust-build rust-unit community-production v2-refactor; do
  echo "${LIST_OUT}" | grep -q "^${prof}[[:space:]]" || fail "run-profile --list missing ${prof}"
done

for prof in cpp-build cpp-unit rust-build rust-unit community-production v2-refactor; do
  tools/build/run-profile --build-root "${TMP_BUILD_ROOT}" "${prof}"
done

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE_BUILD="$(mktemp -d /tmp/hfs_m000_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE_BUILD}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=ON -DHFS_BUILD_TESTING=ON
  cmake --build "${TMP_CMAKE_BUILD}"
  ctest --test-dir "${TMP_CMAKE_BUILD}" --output-on-failure
fi

# 3. Static Anti-Backdoor & Durability-Bypass Ratchet
if grep -rnE '\b(system|popen)[[:space:]]*\(' src/ include/; then
  fail "forbidden system()/popen() call found in src/ or include/"
fi
if grep -rn "RESULT_BASE" src/ include/; then
  fail "forbidden RESULT_BASE reference found in src/ or include/"
fi

"${PYTHON_BIN}" - "${DEFER_DUR_TOK}" <<'PY'
import pathlib
import sys

repo = pathlib.Path(".").resolve()
defer_tok = sys.argv[1]

# Must be 0 matches in include/, verify/, and tests/harness/ (if present)
for sub in ("include", "verify", "tests/harness"):
    root = repo / sub
    if not root.exists():
        continue
    for p in sorted(root.rglob("*")):
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")
            if defer_tok in txt:
                raise AssertionError(f"forbidden durability-bypass token in {p.relative_to(repo)}")

# Must appear in src/ ONLY at src/one_host/assembly.cc:457 (exact 1 line, L2 HA-003 ratchet)
src_hits = []
for p in sorted((repo / "src").rglob("*")):
    if p.is_file():
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if defer_tok in line:
                src_hits.append((str(p.relative_to(repo)), idx))

assert src_hits == [("src/one_host/assembly.cc", 457)], (
    f"unexpected durability-bypass token locations in src/: {src_hits}"
)

# HFS_ALLOW_FILE_DEVICE in src/ and include/ must remain confined to legacy L2/L4 ratcheted files
allow_tok = "HFS_ALLOW_FILE_DEVICE"
allowed_legacy_files = {
    "src/one_host/assembly.cc",
    "src/control/control.cc",
    "include/harnessfs/control/control.hpp",
}
for sub in ("src", "include"):
    for p in sorted((repo / sub).rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(repo))
            txt = p.read_text(encoding="utf-8", errors="replace")
            if allow_tok in txt and rel not in allowed_legacy_files:
                raise AssertionError(f"unratcheted {allow_tok} in {rel}")

print("M-000 anti-backdoor & durability-bypass ratchet: OK")
PY

# 4. Boundaries & Security Scan across all available Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  for ms in L0 M-000; do
    bound_out="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --json)"
    "${py}" - "${bound_out}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["forbidden_includes_count"] == 32, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["retired_violation_includes_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 35, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["defer_count"] == 9, rep
assert rep["new_defer_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["ambiguous_role_count"] == 0, rep
assert rep["stray_dotfiles_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [], rep
assert rep["item_sccs_outside_allowlist"] == [], rep
assert rep["python_bad_imports"] == [], rep
print(f"verify_module_boundaries (--milestone {ms}, Python {rep['python_version']}): OK")
PY
  done

  "${py}" provenance/security_scan.py --self-test
  scan_out="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${scan_out}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["plt010_verified"] is True, rep
assert rep["plt010_excluded_count"] == 6, rep
assert rep["active_violations"] == 0, rep
assert rep["ratchet_violations"] == 0, rep
assert rep["historical_artifact_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 5. Baseline Python, Rust (11 crates --locked --offline), Oracles & Immutability
"${PYTHON_BIN}" -m unittest -v tests/test_hfs_plan.py

"${PYTHON_BIN}" - "${CARGO_BIN}" "${TMP_CARGO_TARGET}" <<'PY'
import os
import re
import subprocess
import sys

cargo_bin, target_dir = sys.argv[1], sys.argv[2]
crates = [
    "tools/build/rust_smoke",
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
env = os.environ.copy()
env["CARGO_NET_OFFLINE"] = "true"
total_passed = 0
for crate in crates:
    proc = subprocess.run(
        [cargo_bin, "test", "--manifest-path", f"{crate}/Cargo.toml", "--locked", "--offline", "--target-dir", target_dir],
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(f"cargo test failed for {crate}")
    crate_passed = sum(int(m.group(1)) for m in re.finditer(r"test result: ok\. (\d+) passed;", proc.stdout))
    total_passed += crate_passed
assert total_passed >= 83, f"expected >= 83 passed Rust tests across 11 crates, got {total_passed}"
print(f"M-000 baseline Rust crates (11 crates, --locked --offline): OK ({total_passed} passed)")
PY

V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)"
"${PYTHON_BIN}" - "${V22_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["error_count"] == 0, rep
print(f"verify_v22_blueprint (--mode fast): OK (elapsed={rep['elapsed_seconds']}s)")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable blueprint/audit artifact modified vs b697649"

# 6. W0_gate.md Verification & Dual-Mode (pre-commit / post-commit) M-000 Ownership & Budget Gate
"${PYTHON_BIN}" - <<'PY'
import pathlib
import re
import subprocess

repo = pathlib.Path(".").resolve()
w0_path = repo / "Docs/refactor/waves/W0_gate.md"
assert w0_path.is_file(), "missing Docs/refactor/waves/W0_gate.md"
w0_text = w0_path.read_text(encoding="utf-8")
assert len(w0_text.strip()) > 0, "Docs/refactor/waves/W0_gate.md is empty"

placeholder_words = (
    "TB" + "D",
    "TO" + "DO",
    "FIX" + "ME",
    "X" + "XX",
    "PLACE" + "HOLDER",
)
placeholder_re = re.compile(r"\b(" + "|".join(placeholder_words) + r")\b", re.IGNORECASE)
assert not placeholder_re.search(w0_text), "placeholder token found in W0_gate.md"

retired_tokens = (
    "HFR" + "C",
    "HFS" + "L",
    "HFR" + "E",
    "HFM" + "X",
    "ME" + r"SH-0\d\d",
    "M-06" + "1",
    "PLT-01" + "7",
    "RECOVERY_" + "FORK_ONLY",
    "Sovereign" + "SealCert",
    "NONCE_" + "RESERVED",
    "10-" + "phase",
    "me" + "sh",
)
retired_re = re.compile(r"\b(" + "|".join(retired_tokens) + r")\b")
rm = retired_re.search(w0_text)
assert not rm, f"retired v2.1 token '{rm.group(0)}' found in W0_gate.md"

for required in (
    "M-000", "PLT-000", "PLT-010", "PERF-000", "SEC-001",
    "b697649", "b77e652", "b88e702", "525bbca", "a0d5cf1",
    "32", "35", "9", "17",
    "PLT-001", "PLT-006", "PLT-011",
):
    assert required in w0_text, f"W0_gate.md missing required ledger item: {required}"

owned = ["Docs/refactor/waves/W0_gate.md", "verify/gates/M-000.sh"]
owned_set = set(owned)
parallel_untracked_ok = ("tests/e2e_v22/", ".hfs-build/")

dirty_owned = subprocess.check_output(
    ["git", "status", "--porcelain", "--", *owned], text=True
).splitlines()

total_changed = 0
if dirty_owned:
    mode = "pre-commit"
    dirty_tracked = [
        p for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines() if p
    ]
    for p in dirty_tracked:
        assert p in owned_set, f"non-M-000 tracked path modified in working tree: {p}"

    untracked_all = [
        p for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines() if p
    ]
    for p in untracked_all:
        if p in owned_set or p.startswith(parallel_untracked_ok):
            continue
        raise AssertionError(f"unexpected untracked file outside M-000 owned paths: {p}")

    numstat = subprocess.check_output(
        ["git", "diff", "--numstat", "HEAD", "--", *owned], text=True
    ).splitlines()
    for line in numstat:
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            total_changed += int(parts[0]) + int(parts[1])

    untracked_owned = [
        p for p in subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True
        ).splitlines() if p
    ]
    for p in untracked_owned:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            total_changed += sum(1 for _ in fh)
else:
    mode = "post-commit"
    commits = [
        c for c in subprocess.check_output(
            ["git", "log", "--format=%H", "a0d5cf1..HEAD", "--", *owned], text=True
        ).splitlines() if c
    ]
    assert commits, "no commit touching M-000 owned paths found in a0d5cf1..HEAD"
    for sha in commits:
        changed_paths = [
            p for p in subprocess.check_output(
                ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True
            ).splitlines() if p
        ]
        for p in changed_paths:
            assert p in owned_set, f"M-000 commit {sha} touched non-owned path {p}"
        numstat = subprocess.check_output(
            ["git", "show", "--numstat", "--format=", sha], text=True
        ).splitlines()
        for line in numstat:
            parts = line.split("\t", 2)
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                total_changed += int(parts[0]) + int(parts[1])

print(f"M-000 changed lines ({mode}): {total_changed}")
assert 0 < total_changed < 1200, f"exceeded M-000 budget_loc 1200: {total_changed}"
assert total_changed < 5000, f"exceeded Design Spec hard cap 5000: {total_changed}"
PY

echo "M-000 GATE: ALL CHECKS PASSED"
