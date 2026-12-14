#!/usr/bin/env bash
set -euo pipefail

# PLT-000 T0 Verification Gate (strict hard-fail; never exit 77)
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-000 FAIL: $*" >&2
  exit 1
}

# 1. Verify required T0 tools exist (never exit 77 on T0)
PYTHON_BIN="$(command -v python3 || true)"
if [ -z "${PYTHON_BIN}" ]; then
  fail "python3 is required for T0 gate PLT-000"
fi

CARGO_BIN="$(command -v cargo || true)"
if [ -z "${CARGO_BIN}" ] && [ -x "${HOME}/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
  export PATH="${HOME}/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  CARGO_BIN="$(command -v cargo || true)"
fi
if [ -z "${CARGO_BIN}" ]; then
  fail "cargo is required for T0 gate PLT-000"
fi

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
if [ -z "${CXX_BIN}" ]; then
  fail "C++20 compiler (clang++ or g++) is required for T0 gate PLT-000"
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
if [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ]; then
  B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
fi
if [ -z "${B3EHIVE_BIN}" ]; then
  fail "b3ehive binary is required for T0 gate PLT-000"
fi

# 2. Git branch & hygiene checks
if ! git rev-parse --verify b697649 >/dev/null 2>&1; then
  fail "baseline commit b697649 not found"
fi
if [ -e "src/build_smoke.cc" ] || git ls-files --error-unmatch src/build_smoke.cc >/dev/null 2>&1; then
  fail "src/build_smoke.cc must be removed via git rm"
fi
if [ -e "benchmarks/analysis/src/.lib.rs.gdtp68cb" ] || git ls-files --error-unmatch benchmarks/analysis/src/.lib.rs.gdtp68cb >/dev/null 2>&1; then
  fail "benchmarks/analysis/src/.lib.rs.gdtp68cb must be removed via git rm"
fi
if [ ! -f "tests/cpp/build_smoke.cc" ]; then
  fail "tests/cpp/build_smoke.cc must remain intact"
fi

# 3. Structural & contract checks via Python
"${PYTHON_BIN}" - <<'PY'
import json
import pathlib
import re

repo = pathlib.Path(".").resolve()

root_cmake = (repo / "CMakeLists.txt").read_text(encoding="utf-8")
tools_cmake = (repo / "tools/build/CMakeLists.txt").read_text(encoding="utf-8")
entry_cmake = (repo / "tools/build/cmake/HfsBuildEntry.cmake").read_text(encoding="utf-8")
assert "HfsBuildEntry.cmake" in root_cmake, "root CMakeLists.txt must include HfsBuildEntry.cmake"
assert "HfsBuildEntry.cmake" in tools_cmake, "tools/build/CMakeLists.txt must include HfsBuildEntry.cmake"
assert "build.module_boundaries" in entry_cmake, "HfsBuildEntry.cmake must register build.module_boundaries"
assert "enable_testing()" in entry_cmake, "HfsBuildEntry.cmake must invoke enable_testing()"

bootstrap_mod = (repo / "tools/build/modules/bootstrap/hfs-module.cmake").read_text(encoding="utf-8")
assert not re.search(r"\bNAME\s+build_smoke\b", bootstrap_mod), "build_smoke production target must be removed"
assert re.search(r"\bNAME\s+build_smoke_unit\b", bootstrap_mod), "build_smoke_unit TEST target must remain"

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
expected_deps = {"openssl", "rocksdb", "libfuse3", "libisal", "libblake3", "liburing"}
assert expected_deps <= set(cpp_by_name.keys()), f"missing deps: {expected_deps - set(cpp_by_name.keys())}"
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
for name, entry in cpp_by_name.items():
    for field in ("name", "provider", "package", "version", "target", "sha256", "license", "source", "source_obligation"):
        assert entry.get(field), f"{name} missing {field}"
    assert ".invalid" not in entry["source"], f"{name} uses .invalid source"

reg_doc = json.loads((repo / "tools/build/validation_registry.v1.json").read_text(encoding="utf-8"))
names = [p["name"] for p in reg_doc["profiles"]]
assert names == ["cpp-build", "cpp-unit", "rust-build", "rust-unit", "community-production", "v2-refactor"], names

reg_test = (repo / "tools/build/tests/registry_contract_test.cmake").read_text(encoding="utf-8")
assert "NOT count EQUAL 6" in reg_test
assert "community-production" in reg_test and "v2-refactor" in reg_test
print("PLT-000 structural & JSON/CMake contracts: OK")
PY

# 4. Module boundary audit on all available Python 3 interpreters (3.9 & 3.15 if present)
run_boundary_json() {
  local py="$1"
  local out
  out="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${out}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["ambiguous_role_count"] == 0, rep
assert rep["stray_dotfiles_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["forbidden_includes_count"] == 32, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 35, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["defer_count"] == 9, rep
assert rep["new_defer_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [], rep
assert rep["item_sccs_outside_allowlist"] == [], rep
assert rep["cargo_forbidden_count"] == 0, rep
assert rep["python_bad_imports"] == [], rep
print(f"verify_module_boundaries (Python {rep['python_version']}): OK")
PY
}

run_boundary_json "${PYTHON_BIN}"
if [ -x "/usr/bin/python3" ] && [ "${PYTHON_BIN}" != "/usr/bin/python3" ]; then
  run_boundary_json "/usr/bin/python3"
fi

# 5. Real clang++ -MD/-MF depfile check + relative-path synthetic negative test
TMP_DEP_DIR="$(mktemp -d /tmp/hfs_plt000_depcheck.XXXXXX)"
PROFILE_BUILD_ROOT="$(mktemp -d /tmp/hfs_plt000_gate_profiles.XXXXXX)"
CMAKE_ROOT_BUILD=""
cleanup() {
  rm -rf "${TMP_DEP_DIR}" "${PROFILE_BUILD_ROOT}" "${CMAKE_ROOT_BUILD:-}"
}
trap cleanup EXIT

"${CXX_BIN}" -std=c++20 -Iinclude -MD -MF "${TMP_DEP_DIR}/cold.d" -c src/distributed/cold/cold.cc -o "${TMP_DEP_DIR}/cold.o"
REAL_DEP_JSON="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --build-dir "${TMP_DEP_DIR}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${REAL_DEP_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
print(f"PLT-000 real -MD/-MF depfile check: OK (edges={rep['depfile_edges_checked']})")
PY

cat > "${TMP_DEP_DIR}/synthetic_violation.d" <<EOF
${TMP_DEP_DIR}/cold.o: src/distributed/cold/cold.cc \\
  include/harnessfs/raft/core/core.hpp \\
  include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --build-dir "${TMP_DEP_DIR}" --skip-cargo >/dev/null 2>&1; then
  fail "verify_module_boundaries.py failed to reject relative-path synthetic forbidden -MD/-MF depfile edge"
fi
echo "PLT-000 depfile fail-closed negative test (relative paths): OK"

# 6. Validation registry list + profiles (CMake when present, native macOS driver when absent)
LIST_OUT="$(tools/build/run-profile --list)"
for prof in cpp-build cpp-unit rust-build rust-unit community-production v2-refactor; do
  echo "${LIST_OUT}" | grep -q "^${prof}[[:space:]]" || fail "run-profile --list missing ${prof}"
done

for prof in cpp-build cpp-unit rust-build rust-unit community-production v2-refactor; do
  tools/build/run-profile --build-root "${PROFILE_BUILD_ROOT}" "${prof}"
done

if command -v cmake >/dev/null 2>&1; then
  CMAKE_ROOT_BUILD="$(mktemp -d /tmp/hfs_plt000_cmake_root.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_ROOT_BUILD}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=ON -DHFS_BUILD_TESTING=ON
  ctest --test-dir "${CMAKE_ROOT_BUILD}" -R '^build\.' --output-on-failure
fi

# 7. Python & Rust baseline non-regression
PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" -m unittest -v tests/test_hfs_plan.py
CARGO_NET_OFFLINE=true "${CARGO_BIN}" test --manifest-path tools/build/rust_smoke/Cargo.toml --locked --offline --target-dir "${PROFILE_BUILD_ROOT}/gate_cargo"
CARGO_NET_OFFLINE=true "${CARGO_BIN}" test --manifest-path benchmarks/analysis/Cargo.toml --locked --offline --target-dir "${PROFILE_BUILD_ROOT}/gate_cargo"

# 8. Blueprint & b3ehive stack integrity
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

# 9. Owned-paths & <5000 cumulative changed-lines check vs b697649
"${PYTHON_BIN}" - <<'PY'
import subprocess

changed = subprocess.check_output(
    ["git", "diff", "--name-only", "b697649"], text=True
).splitlines()
allowed_exact = {
    "CMakeLists.txt",
    "src/build_smoke.cc",
    "benchmarks/analysis/src/.lib.rs.gdtp68cb",
    "verify/gates/PLT-000.sh",
}
for path in changed:
    if path in allowed_exact or path.startswith("tools/build/"):
        continue
    raise AssertionError(f"non-PLT-000 owned file modified vs b697649: {path}")

numstat = subprocess.check_output(
    ["git", "diff", "--numstat", "b697649"], text=True
).splitlines()
total_changed = 0
for line in numstat:
    parts = line.split("\t")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        total_changed += int(parts[0]) + int(parts[1])

# Also count untracked files in PLT-000 owned paths
untracked = subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", "CMakeLists.txt", "tools/build", "verify/gates/PLT-000.sh"],
    text=True,
).splitlines()
for p in untracked:
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        total_changed += sum(1 for _ in fh)

print(f"PLT-000 cumulative changed lines (tracked diff + untracked owned): {total_changed}")
assert total_changed < 5000, f"exceeded hard cap 5000: {total_changed}"
assert total_changed < 3200, f"exceeded PLT-000 budget 3200: {total_changed}"
PY

echo "PLT-000 GATE: ALL CHECKS PASSED"
