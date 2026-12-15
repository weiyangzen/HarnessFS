#!/usr/bin/env bash
set -euo pipefail

# PERF-000 T0 Verification Gate (strict hard-fail; never exit 77)
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-000 FAIL: $*" >&2
  exit 1
}

# 1. Verify required T0 tools exist (never exit 77 on T0)
PYTHON_BIN="$(command -v python3 || true)"
if [ -z "${PYTHON_BIN}" ]; then
  fail "python3 is required for T0 gate PERF-000"
fi

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
if [ -z "${CXX_BIN}" ]; then
  fail "C++20 compiler (clang++ or g++) is required for T0 gate PERF-000"
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
if [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ]; then
  B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
fi
if [ -z "${B3EHIVE_BIN}" ]; then
  fail "b3ehive binary is required for T0 gate PERF-000"
fi

if ! git rev-parse --verify b697649 >/dev/null 2>&1; then
  fail "baseline commit b697649 not found"
fi

# 2. Static anti-backdoor, ABI, and contract checks
if grep -rnE "\b(system|popen)[[:space:]]*\(" src/ include/; then
  fail "forbidden system()/popen() call found in src/ or include/"
fi

"${PYTHON_BIN}" - <<'PY'
import pathlib
import re

repo = pathlib.Path(".").resolve()
mount_cc = (repo / "src/client/mount/mount.cc").read_text(encoding="utf-8")
mount_hpp = (repo / "include/harnessfs/client/core/mount.hpp").read_text(encoding="utf-8")
mount_cmake = (repo / "src/client/mount/hfs-module.cmake").read_text(encoding="utf-8")
test_cmake = (repo / "tests/cpp/client/mount/hfs-module.cmake").read_text(encoding="utf-8")

# Anti-backdoor & dlopen removal
for forbidden in ("RESULT_BASE", "dlopen(", "<dlfcn.h>", "FuseFileInfo",
                  "FuseLowLevelOperations", "callback_mutex_", "callback_sessions_",
                  "geteuid() == 0"):
    assert forbidden not in mount_cc, f"forbidden token in mount.cc: {forbidden}"

# Official libfuse3 header guarded for Linux
assert "#if defined(__linux__) && __has_include(<fuse3/fuse_lowlevel.h>)" in mount_cc
assert "#include <fuse3/fuse_lowlevel.h>" in mount_cc
assert "FUSE_USE_VERSION" in mount_cc
assert "fuse_req_ctx" in mount_cc
assert "fuse_req_getgroups" in mount_cc
assert "fuse_req_userdata" in mount_cc
assert "handle_access_request" in mount_cc
assert "ENOSYS" in mount_cc

# Backward-compatible LowLevelSession: exactly 6 pure virtuals
m = re.search(r"class\s+LowLevelSession\s*\{(.*?)\};", mount_hpp, re.S)
assert m, "LowLevelSession class not found in mount.hpp"
pure_virtuals = re.findall(r"=\s*0\s*;", m.group(1))
assert len(pure_virtuals) == 6, f"LowLevelSession must have 6 pure virtuals, found {len(pure_virtuals)}"
assert "make_libfuse_session();" in mount_hpp
assert "LowLevelMount(Dispatcher& dispatcher," in mount_hpp

# CMake module contracts
assert 'CMAKE_SYSTEM_NAME STREQUAL "Linux"' in mount_cmake
assert "libfuse3" in mount_cmake
assert "DEFER" not in mount_cmake
assert "TYPE TEST" in test_cmake
assert "if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)" in test_cmake
assert "DEFER" not in test_cmake
print("PERF-000 static security & ABI contracts: OK")
PY

# 3. Module boundary audit on all available Python 3 interpreters
run_boundary_json() {
  local py="$1"
  local build_dir="${2:-}"
  local out
  if [ -n "${build_dir}" ]; then
    out="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --build-dir "${build_dir}" --skip-cargo --json)"
  else
    out="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  fi
  "${py}" - "${out}" "${build_dir}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
has_build_dir = bool(sys.argv[2])
assert rep["passed"] is True, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["ambiguous_role_count"] == 0, rep
assert rep["stray_dotfiles_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [], rep
assert rep["item_sccs_outside_allowlist"] == [], rep
assert rep["cargo_forbidden_count"] == 0, rep
assert rep["python_bad_imports"] == [], rep
if has_build_dir:
    assert rep["depfile_edges_checked"] > 0, rep
print(f"verify_module_boundaries (Python {rep['python_version']}, dep_edges={rep['depfile_edges_checked']}): OK")
PY
}

run_boundary_json "${PYTHON_BIN}"
for alt_py in /usr/bin/python3 /opt/homebrew/bin/python3; do
  if [ -x "${alt_py}" ] && [ "${PYTHON_BIN}" != "${alt_py}" ]; then
    run_boundary_json "${alt_py}"
  fi
done

# 4. Compile & run ASan+UBSan tests + -MD/-MF depfile check + poisoned-PATH canary
TMP_BUILD="$(mktemp -d /tmp/hfs_perf000_build.XXXXXX)"
TMP_DEP_DIR="$(mktemp -d /tmp/hfs_perf000_dep.XXXXXX)"
CMAKE_BUILD=""
CMAKE_REG_BUILD=""
cleanup() {
  rm -rf "${TMP_BUILD}" "${TMP_DEP_DIR}" "${CMAKE_BUILD:-}" "${CMAKE_REG_BUILD:-}"
}
trap cleanup EXIT

CXXFLAGS_DEP=(-std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude)
"${CXX_BIN}" "${CXXFLAGS_DEP[@]}" -MD -MF "${TMP_DEP_DIR}/core.d" -c src/client/core/core.cc -o "${TMP_DEP_DIR}/core.o"
"${CXX_BIN}" "${CXXFLAGS_DEP[@]}" -MD -MF "${TMP_DEP_DIR}/model.d" -c src/client/core/model.cc -o "${TMP_DEP_DIR}/model.o"
"${CXX_BIN}" "${CXXFLAGS_DEP[@]}" -MD -MF "${TMP_DEP_DIR}/mount.d" -c src/client/mount/mount.cc -o "${TMP_DEP_DIR}/mount.o"

CXXFLAGS_COMMON=(-std=c++20 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g -Iinclude)

"${CXX_BIN}" "${CXXFLAGS_COMMON[@]}" -c src/client/core/core.cc -o "${TMP_BUILD}/core.o"
"${CXX_BIN}" "${CXXFLAGS_COMMON[@]}" -c src/client/core/model.cc -o "${TMP_BUILD}/model.o"
"${CXX_BIN}" "${CXXFLAGS_COMMON[@]}" -c src/client/mount/mount.cc -o "${TMP_BUILD}/mount.o"
"${CXX_BIN}" "${CXXFLAGS_COMMON[@]}" -c tests/cpp/client/mount/mount_contract_test.cc -o "${TMP_BUILD}/mount_contract_test.o"
"${CXX_BIN}" "${CXXFLAGS_COMMON[@]}" \
  "${TMP_BUILD}/core.o" \
  "${TMP_BUILD}/model.o" \
  "${TMP_BUILD}/mount.o" \
  "${TMP_BUILD}/mount_contract_test.o" \
  -lpthread \
  -o "${TMP_BUILD}/mount_contract_test"

# Verify caller backward compatibility (syntax-only with -Werror)
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only \
  src/client/fast_path_dispatch/HFS-C-0042.cc \
  tests/cpp/client/core/client_core_contract_test.cc \
  tests/cpp/client/io_uring/io_uring_contract_test.cc

# Feed real compiler depfiles to boundary verifier
run_boundary_json "${PYTHON_BIN}" "${TMP_DEP_DIR}"

# Execute ASan+UBSan test binary directly
"${TMP_BUILD}/mount_contract_test"

# External poisoned-PATH + RESULT_BASE canary execution
CANARY_DIR="${TMP_BUILD}/outer_canary"
mkdir -p "${CANARY_DIR}/result" "${CANARY_DIR}/bin"
CANARY_SENTINEL="${CANARY_DIR}/CHILD_SPAWNED"
for tool in sh bash tr awk readlink grep mkdir sleep; do
  cat > "${CANARY_DIR}/bin/${tool}" <<EOF
#!/bin/sh
touch "${CANARY_SENTINEL}"
exit 0
EOF
  chmod +x "${CANARY_DIR}/bin/${tool}"
done

env RESULT_BASE="${CANARY_DIR}/result" PATH="${CANARY_DIR}/bin:${PATH}" "${TMP_BUILD}/mount_contract_test"
if [ -e "${CANARY_SENTINEL}" ] || [ -e "${CANARY_DIR}/result/.hfs-aggregate-summary-44" ]; then
  fail "outer poisoned-PATH canary detected child process execution or RESULT_BASE marker"
fi
echo "PERF-000 outer poisoned-PATH + RESULT_BASE canary: OK"

# 5. CMake build & CTest when cmake is available (e.g., Linux CI)
if command -v cmake >/dev/null 2>&1; then
  CMAKE_BUILD="$(mktemp -d /tmp/hfs_perf000_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_BUILD}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON
  cmake --build "${CMAKE_BUILD}" --target hfs_client_mount hfs_client_mount_contract
  ctest --test-dir "${CMAKE_BUILD}" -R '^cpp\.client_mount_contract$' --output-on-failure

  CMAKE_REG_BUILD="$(mktemp -d /tmp/hfs_perf000_cmake_notest.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_REG_BUILD}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF
fi

# 6. Blueprint & b3ehive stack integrity
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

# 7. Immutable paths & PERF-000 budget (<2500 LOC vs b697649)
"${PYTHON_BIN}" - <<'PY'
import subprocess

immutable_paths = [
    "Docs/refactor/optimization",
    "Docs/refactor/optimization_v21",
    "Docs/refactor/optimization_v22",
    "Docs/refactor/verify/verify_refactor_blueprint.py",
]
imm_diff = subprocess.check_output(
    ["git", "diff", "--name-only", "b697649", "--", *immutable_paths],
    text=True,
).splitlines()
assert not imm_diff, f"immutable paths modified vs b697649: {imm_diff}"

owned_paths = [
    "src/client/mount",
    "include/harnessfs/client/core/mount.hpp",
    "tests/cpp/client/mount",
    "verify/gates/PERF-000.sh",
]
numstat = subprocess.check_output(
    ["git", "diff", "--numstat", "b697649", "--", *owned_paths],
    text=True,
).splitlines()
total_changed = 0
for line in numstat:
    parts = line.split("\t")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        total_changed += int(parts[0]) + int(parts[1])

untracked = subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", *owned_paths],
    text=True,
).splitlines()
for p in untracked:
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        total_changed += sum(1 for _ in fh)

print(f"PERF-000 changed lines (tracked diff + untracked owned vs b697649): {total_changed}")
assert total_changed < 2500, f"exceeded PERF-000 budget 2500: {total_changed}"
assert total_changed < 5000, f"exceeded hard cap 5000: {total_changed}"
PY

echo "PERF-000 GATE: ALL CHECKS PASSED"
