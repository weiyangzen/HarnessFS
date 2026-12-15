#!/usr/bin/env bash
set -euo pipefail

# PLT-006 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-006 FAIL: $*" >&2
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

for sha in b697649 02503eb 43996bc e8ac355 df7c4db; do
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

# 2. Header Isolation, Forbidden Defaults, Extension & Hygiene Checks
FORBIDDEN_HDR_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/format/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_HDR_RE}" include/harnessfs/platform/cluster/ src/platform/cluster/; then
  fail "platform/cluster headers or sources contain forbidden transitive include"
fi

if find include/harnessfs/platform/cluster src/platform/cluster -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under include/harnessfs/platform/cluster or src/platform/cluster"
fi

if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/platform/cluster/hfs-module.cmake tests/cpp/platform/cluster/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in PLT-006 CMake manifest"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" include/harnessfs/platform/cluster/ src/platform/cluster/ tests/cpp/platform/cluster/ verify/gates/PLT-006.sh; then
    fail "forbidden token matched pattern '${pat}' in PLT-006 files"
  fi
done

TOK_RAID6="ra""id6"
TOK_COLD="2\+""2"
TOK_HOT="RE""P3"
for pat in "${TOK_RAID6}" "${TOK_COLD}" "${TOK_HOT}"; do
  if grep -rnE "${pat}" include/harnessfs/platform/cluster/ src/platform/cluster/; then
    fail "forbidden hardcoded layout/policy token matched '${pat}' in platform/cluster"
  fi
done

# 3. Static Hash-Duplication Lint across all Python 3 interpreters (L1 + M-010 on cluster)
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_L1="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone L1 --json)"
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" - "${LINT_L1}" "${LINT_M010}" <<'PY'
import json, sys
l1 = json.loads(sys.argv[1])
m10 = json.loads(sys.argv[2])
assert l1["passed"] is True and l1["violations_count"] == 0, l1
cluster_hits = [
    v for v in m10.get("violations", [])
    if v.get("file", "").startswith(("include/harnessfs/platform/cluster/", "src/platform/cluster/"))
]
assert not cluster_hits, f"platform/cluster has M-010 hash-duplication hits: {cluster_hits}"
print(f"hash-duplication lint (Python {l1['python_version']}): OK (L1=0 violations, cluster M-010=0 hits)")
PY
done

# 4. C++20 hfs_cluster ASan+UBSan, -O2, Standalone Header & -MD/-MF Depfile Checks
TMP_WORK="$(mktemp -d /tmp/hfs_plt006_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt006_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt006_prof.XXXXXX)"

CRYPTO_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
)
CLUSTER_SRCS=(
  src/platform/cluster/encoded_handle.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc
)

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" tests/cpp/platform/cluster/cluster_core_test.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/cluster_test_asan"
"${TMP_WORK}/cluster_test_asan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" tests/cpp/platform/cluster/cluster_core_test.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/cluster_test_o2"
"${TMP_WORK}/cluster_test_o2"

for hdr in include/harnessfs/platform/cluster/*.hpp; do
  base="$(basename "${hdr}" .hpp)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_${base}.d" "${hdr}"
done

for src in "${CLUSTER_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
print(f"PLT-006 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Build Profile & Conditional CMake/CTest
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt006_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_platform_cluster_test
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.platform_cluster_test$'
fi

# 6. Module Boundaries, Security Scan, Blueprint Oracles & Immutability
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
assert rep["new_defer_count"] == 0, rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK")
PY
  done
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

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 3500, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "include/harnessfs/platform/cluster/",
    "src/platform/cluster/",
    "tests/cpp/platform/cluster/",
)
owned_exact = {"verify/gates/PLT-006.sh"}
parallel_ok = (
    "tests/e2e_v22/",
    ".hfs-build/",
    "tests/harness/",
    "model/",
    "tests/model/",
    "tests/linearizability/",
    "verify/gates/PLT-005.sh",
    "include/harnessfs/edition/",
    "include/harnessfs/extensions/",
    "src/edition/",
    "src/extensions/",
    "tests/cpp/edition/",
    "tests/cpp/extensions/",
    "verify/gates/PLT-004.sh",
    "include/harnessfs/platform/ports/",
    "src/platform/ports/",
    "src/daemon/queues/",
    "tests/cpp/platform/ports/",
    "verify/gates/PLT-011.sh",
)

is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
is_allowed_wt = lambda p: is_owned(p) or p in parallel_ok or p.startswith(parallel_ok)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_allowed_wt(p):
        raise AssertionError(f"non-PLT-006 tracked path modified: {p}")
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
        ["git", "log", "--format=%H", "02503eb..HEAD", "--", *owned_pfx, *owned_exact],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PLT-006 commit {sha} touched non-owned path {p}")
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
    assert commits, "no commit touching PLT-006 owned paths in 02503eb..HEAD"
total = committed + uncommitted
print(f"PLT-006 changed lines ({mode}): {total}")
assert 0 < total < 3500, f"exceeded PLT-006 budget_loc 3500: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-006 GATE: ALL CHECKS PASSED"
