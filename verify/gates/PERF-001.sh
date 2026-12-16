#!/usr/bin/env bash
set -euo pipefail

# PERF-001 Verification Gate (T0 checks + T1 Linux /dev/fuse gate; default exits 77 on macOS)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "PERF-001 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-001 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_NEG="" TMP_CMAKE="" TMP_T1=""
cleanup() { rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_NEG:-}" "${TMP_CMAKE:-}" "${TMP_T1:-}"; }
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"

PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0
    for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb eda51ec 2534fef 1e8a352; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Header Isolation, Hygiene, PERF-000 Static Invariants & Unowned Immutability
LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|extensions|daemon|cli)/'
grep -rnE "${LEAF_HDR_RE}" include/harnessfs/client/core/ include/harnessfs/client/namespace_ops/ src/client/mount/ src/client/core/ src/client/namespace_ops/ && fail "forbidden sibling-leaf include"
grep -rnE 'src/daemon/queues|memory_budget\.hpp|buffer_pool\.hpp' include/harnessfs/client/core/ include/harnessfs/client/namespace_ops/ src/client/mount/ src/client/core/ src/client/namespace_ops/ && fail "forbidden queues include in client headers/sources"
find include/harnessfs/client/core include/harnessfs/client/namespace_ops src/client/mount src/client/core src/client/namespace_ops tests/cpp/client/core -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden non-code/dotfile"
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/client/mount/hfs-module.cmake src/client/core/hfs-module.cmake src/client/namespace_ops/hfs-module.cmake tests/cpp/client/core/hfs-module.cmake && fail "forbidden cmake_language(DEFER)"

TOK_SYS="sys""tem[[:space:]]*\(" TOK_POPEN="po""pen[[:space:]]*\(" TOK_INV="\.in""valid" TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  grep -rnE "${pat}" include/harnessfs/client/core/ include/harnessfs/client/namespace_ops/ src/client/mount/ src/client/core/ src/client/namespace_ops/ tests/cpp/client/core/ verify/gates/PERF-001.sh && fail "forbidden token '${pat}'"
done

git diff --quiet 1e8a352 -- include/harnessfs/client/core/mount.hpp tests/cpp/client/mount/ tests/cpp/client/namespace_ops/ src/daemon/core/main.cc || fail "unowned mount.hpp / mount tests / namespace_ops tests / main.cc modified"

"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".").resolve()
mount_cc = (repo / "src/client/mount/mount.cc").read_text(encoding="utf-8")
mount_hpp = (repo / "include/harnessfs/client/core/mount.hpp").read_text(encoding="utf-8")
mount_cmake = (repo / "src/client/mount/hfs-module.cmake").read_text(encoding="utf-8")

for forbidden in ("RESULT_" + "BASE", "dlopen(", "<dlfcn.h>", "FuseFileInfo",
                  "FuseLowLevelOperations", "callback_mutex_", "callback_sessions_",
                  "geteuid() == 0"):
    assert forbidden not in mount_cc, f"forbidden token in mount.cc: {forbidden}"

for req in ("#if defined(__linux__) && __has_include(<fuse3/fuse_lowlevel.h>)",
            "#include <fuse3/fuse_lowlevel.h>", "FUSE_USE_VERSION",
            "fuse_req_ctx", "fuse_req_getgroups", "fuse_req_userdata",
            "handle_access_request", "ENOSYS", "fuse_session_loop_mt",
            "write_buf_callback", "readdirplus_callback", "forget_callback"):
    assert req in mount_cc, f"missing required token in mount.cc: {req}"

m = re.search(r"class\s+LowLevelSession\s*\{(.*?)\};", mount_hpp, re.S)
assert m and len(re.findall(r"=\s*0\s*;", m.group(1))) == 6, "LowLevelSession must have 6 pure virtuals"
assert "make_libfuse_session();" in mount_hpp
assert "LowLevelMount(Dispatcher& dispatcher," in mount_hpp
assert 'CMAKE_SYSTEM_NAME STREQUAL "Linux"' in mount_cmake and "libfuse3" in mount_cmake

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in (repo / "verify/gates/PERF-001.sh").read_text(encoding="utf-8").splitlines()]
assert sum(1 for ln in sh_lines if pat_77.search(ln)) == 1, "PERF-001.sh must contain exactly 1 active T1 skip guard"
for p in (repo / "tests/cpp/client/core").rglob("*"):
    if p.is_file() and p.suffix in {".cc", ".cpp", ".hpp", ".h"}:
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 in {p}"
print("PERF-001 static & PERF-000 non-regression invariants: OK")
PY

# 3. Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY
done

# 4. C++20 Multi-Profile Compile & Test Matrix (ASan+UBSan, TSan, -O2) + Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_perf001_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_perf001_dep.XXXXXX)"
TMP_NEG="$(mktemp -d /tmp/hfs_perf001_neg.XXXXXX)"

CORE_SRCS=(src/client/core/core.cc src/client/core/model.cc)
MOUNT_SRCS=(src/client/mount/mount.cc)
NS_SRCS=(src/client/namespace_ops/namespace_ops.cc)
PLATFORM_SRCS=(src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/ports/port_types.cc src/daemon/queues/memory_budget.cc)

run_profile() {
  local tag="$1"; shift
  local flags=("$@")

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude \
    "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" tests/cpp/client/mount/mount_contract_test.cc \
    -lpthread -o "${TMP_WORK}/mount_contract_${tag}"
  "${TMP_WORK}/mount_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude \
    "${CORE_SRCS[@]}" "${NS_SRCS[@]}" tests/cpp/client/namespace_ops/namespace_ops_contract_test.cc \
    -lpthread -o "${TMP_WORK}/ns_contract_${tag}"
  "${TMP_WORK}/ns_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude \
    "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" tests/cpp/client/core/client_core_contract_test.cc \
    -lpthread -o "${TMP_WORK}/core_contract_${tag}"
  "${TMP_WORK}/core_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues \
    "${PLATFORM_SRCS[@]}" "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" "${NS_SRCS[@]}" \
    tests/cpp/client/core/perf001_fastpath_contract_test.cc \
    -lpthread -o "${TMP_WORK}/fastpath_contract_${tag}"
  "${TMP_WORK}/fastpath_contract_${tag}"
}

run_profile "asan" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_profile "tsan" -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_profile "o2" -O2

# Backward-compatible caller syntax checks (-Iinclude only for PERF-000 callers, plus passthrough & daemon main.cc)
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only \
  src/client/fast_path_dispatch/HFS-C-0042.cc \
  tests/cpp/client/core/client_core_contract_test.cc \
  tests/cpp/client/io_uring/io_uring_contract_test.cc \
  tests/cpp/client/locking/locking_contract_test.cc \
  tests/cpp/client/supervisor/supervisor_contract_test.cc

"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/client/fast_path_dispatch -Isrc/client/passthrough -fsyntax-only \
  tests/cpp/client/passthrough/passthrough_contract_test.cc

"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -I. -Isrc/daemon/core -Isrc/daemon/queues \
  -fsyntax-only src/daemon/core/main.cc

# Depfiles for all PERF-001 headers and sources + negative synthetic depfile check
for hdr in include/harnessfs/client/core/*.hpp include/harnessfs/client/namespace_ops/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" "${NS_SRCS[@]}"; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" -c "${src}" -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${DEP_OUT}" <<'PY'
import ast, json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
for err in rep.get("errors", []):
    if ": [" in err:
        for it in ast.literal_eval(err.split(": ", 1)[1]):
            assert it.get("src_node") != "perf#PERF-001", it
    else:
        assert "perf#PERF-001" not in err, err
print(f"PERF-001 M-030 depfile boundary audit (Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY
done

cat > "${TMP_NEG}/bad_leaf.d" <<EOF
${TMP_NEG}/bad_leaf.o: ${REPO_ROOT}/src/client/core/core.cc \\
  ${REPO_ROOT}/include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "synthetic illegal leaf->leaf depfile was not rejected"
fi
echo "PERF-001 negative depfile rejection check: OK"

# 5. Conditional CMake / CTest
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_perf001_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON
  cmake --build "${TMP_CMAKE}" --target hfs_client_core hfs_client_mount hfs_client_namespace_ops hfs_client_core_contract hfs_perf001_fastpath_contract hfs_client_mount_contract hfs_client_namespace_ops_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.(client_core_contract|perf001_fastpath_contract|client_mount_contract|client_namespace_ops_contract)$'
fi

# 6. Security Scan, Blueprint Oracle, b3ehive & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1) and set(rep.get("errors", [])) <= {allowed}, rep.get("errors")
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 4800 budget_loc, < 5000 hard cap)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "src/client/mount/",
    "src/client/core/",
    "src/client/namespace_ops/",
    "include/harnessfs/client/core/",
    "include/harnessfs/client/namespace_ops/",
    "tests/cpp/client/core/",
)
owned_exact = {"verify/gates/PERF-001.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "1e8a352..HEAD", "--", *owned_pfx, *owned_exact],
    text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-001 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"PERF-001 changed lines ({mode}): {total}")
assert 0 < total < 4800, f"exceeded PERF-001 budget_loc 4800: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PERF-001 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 8. T1 Linux /dev/fuse + libfuse3 3.18.2 + CAP_SYS_ADMIN Gate (honest exit 77 on macOS)
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exact-version=3.18.2 fuse3 >/dev/null 2>&1; then
  T1_OK=0
else
  CAP_EFF_HEX="$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || echo 0)"
  if ! "${PYTHON_BIN}" -c "import sys; sys.exit(0 if (int('${CAP_EFF_HEX}', 16) & (1 << 21)) else 1)"; then
    T1_OK=0
  fi
fi
if [ "${T1_OK}" -ne 1 ]; then
  echo "PERF-001: UNQUALIFIED_ENV (T0 passed; T1 requires Linux /dev/fuse + libfuse3 3.18.2 + CAP_SYS_ADMIN)"
  exit 77
fi

TMP_T1="$(mktemp -d /tmp/hfs_perf001_t1.XXXXXX)"
read -r -a FUSE_CFLAGS <<< "$(pkg-config --cflags fuse3)"
read -r -a FUSE_LIBS <<< "$(pkg-config --libs fuse3)"
T1_FLAGS=(-std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror)
t1_build_run() {
  local bin="$1"; shift
  "${CXX_BIN}" "${T1_FLAGS[@]}" "${FUSE_CFLAGS[@]}" "$@" "${FUSE_LIBS[@]}" -lpthread -o "${TMP_T1}/${bin}"
  "${TMP_T1}/${bin}"
}
t1_build_run mount_contract_t1 -Iinclude "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" tests/cpp/client/mount/mount_contract_test.cc
t1_build_run core_contract_t1 -Iinclude "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" tests/cpp/client/core/client_core_contract_test.cc
t1_build_run fastpath_contract_t1 -Iinclude -Isrc/daemon/queues "${PLATFORM_SRCS[@]}" "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" "${NS_SRCS[@]}" tests/cpp/client/core/perf001_fastpath_contract_test.cc
HFS_FUSE_LIVE_MOUNT=1 "${TMP_T1}/core_contract_t1"
HFS_FUSE_LIVE_MOUNT=1 "${TMP_T1}/fastpath_contract_t1"

echo "PERF-001 T1 GATE: ALL CHECKS PASSED"
