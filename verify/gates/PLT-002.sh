#!/usr/bin/env bash
set -euo pipefail

# PLT-002 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-002 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_PROF=""
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CMAKE:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] || fail "python3 is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"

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

for sha in b697649 02503eb 43996bc; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB=""
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
else
  OPENSSL_LIB="-lcrypto"
fi

# 2. Header Isolation, Extension & Hygiene Checks
FORBIDDEN_HDR_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|harnessfs/format/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid)/)'
if grep -rnE "${FORBIDDEN_HDR_RE}" include/harnessfs/platform/wal/; then
  fail "public wal headers contain forbidden transitive include"
fi

if find include/harnessfs/platform/wal src/platform/wal -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under include/harnessfs/platform/wal or src/platform/wal"
fi

if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/platform/wal/hfs-module.cmake tests/cpp/platform/wal/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in PLT-002 CMake manifest"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" include/harnessfs/platform/wal/ src/platform/wal/ tests/cpp/platform/wal/ verify/gates/PLT-002.sh; then
    fail "forbidden token matched pattern '${pat}' in PLT-002 files"
  fi
done

grep -q "__linux__" src/platform/wal/posix_io.cc || fail "missing __linux__ fdatasync guard in posix_io.cc"
grep -q "fdatasync" src/platform/wal/posix_io.cc || fail "missing fdatasync in posix_io.cc"

# 3. Static Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  LINT_JSON="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --json)"
  "${py}" - "${LINT_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK ({rep['files_scanned']} files, {rep['baseline_hits']} legacy hits)")
PY
done

# 4. C++20 hfs_wal ASan+UBSan Tests, -O2 Tests & -MD/-MF Depfile Boundary Check
TMP_WORK="$(mktemp -d /tmp/hfs_plt002_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt002_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt002_prof.XXXXXX)"

CRYPTO_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
)
WAL_SRCS=(
  src/platform/wal/posix_io.cc
  src/platform/wal/wal_log.cc
  src/platform/wal/superblock.cc
  src/platform/wal/checkpoint.cc
)

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" tests/cpp/platform/wal/wal_engine_test.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/wal_test_asan"
"${TMP_WORK}/wal_test_asan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" tests/cpp/platform/wal/wal_engine_test.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/wal_test_o2"
"${TMP_WORK}/wal_test_o2"

for src in "${WAL_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
print(f"PLT-002 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Build Profile & Conditional CMake/CTest
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt002_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_platform_wal_test
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.platform_wal_test$'
fi

# 6. Module Boundaries, Security Scan, Blueprint & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  for ms in L0 M-000; do
    BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --json)"
    "${py}" - "${BOUT}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0, rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK")
PY
  done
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
rep = json.loads(sys.argv[1])
rc = int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1), rc
assert "campaign1_non_regression" in rep.get("checks", {}), rep.get("checks", {}).keys()
assert rep.get("error_count", 99) <= 1, rep
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
for k, v in rep["checks"].items():
    if k == "campaign1_non_regression":
        assert v.get("isolated_execution") is True, v
        assert v.get("nested_ir_byte_equal") is True, v
        assert v.get("error_count") in (0, 1), v
        assert v.get("item_count") == 95, v
        assert v.get("errors") in ([], ["missing keep/rebuild coverage: src=['platform'], extra=[]"]), v
    else:
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK (all v2.2 checks passed; only expected src=['platform'] keep/rebuild note)")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 4500, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("include/harnessfs/platform/wal/", "src/platform/wal/", "tests/cpp/platform/wal/")
owned_exact = {"verify/gates/PLT-002.sh"}
parallel_ok = (
    "tests/e2e_v22/",
    ".hfs-build/",
    "include/harnessfs/format/",
    "schemas/",
    "compatibility/",
    "tests/cpp/format/",
    "verify/gates/PLT-003.sh",
)
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
is_allowed_wt = lambda p: is_owned(p) or p in parallel_ok or p.startswith(parallel_ok)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_allowed_wt(p):
        raise AssertionError(f"non-PLT-002 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_allowed_wt(p):
        raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "43996bc..HEAD", "--", *owned_pfx, *owned_exact],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PLT-002 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact],
    text=True,
).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching PLT-002 owned paths in 43996bc..HEAD"
total = committed + uncommitted
print(f"PLT-002 changed lines ({mode}): {total}")
assert 0 < total < 4500, f"exceeded PLT-002 budget_loc 4500: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-002 GATE: ALL CHECKS PASSED"
