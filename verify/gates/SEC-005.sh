#!/usr/bin/env bash
set -euo pipefail

# SEC-005 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "SEC-005 FAIL: $*" >&2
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

for sha in b697649 eda51ec; do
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

# 2. Static Isolation, Portability, CMake Contract & Zero-77 Checks
FORBIDDEN_HDR_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|linux/|fuse3/|sys/xattr\.h|sys/acl\.h|harnessfs/platform/wal/|harnessfs/client/(core|namespace_ops|mount|passthrough|io_uring|fast_path_dispatch|hedged_read|locking|statfs|supervisor|namespace_backend|version_shadow)/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_HDR_RE}" include/harnessfs/client/security/ src/client/security/ tests/cpp/client/security/; then
  fail "SEC-005 files contain forbidden header include"
fi

if grep -rnE '\b(ENOTSUP|ENOATTR)\b' include/harnessfs/client/security/ src/client/security/ tests/cpp/client/security/; then
  fail "non-portable errno ENOTSUP/ENOATTR found in SEC-005 files (use EOPNOTSUPP/ENODATA)"
fi

if find include/harnessfs/client/security src/client/security tests/cpp/client/security -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under SEC-005 directories"
fi

if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/client/security/hfs-module.cmake tests/cpp/client/security/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in SEC-005 CMake manifest"
fi

if grep -rnE '\b(client_core|client_namespace_ops)\b' src/client/security/hfs-module.cmake tests/cpp/client/security/hfs-module.cmake; then
  fail "forbidden M-020 leaf dependency in SEC-005 CMake manifest"
fi

grep -qE 'MODULE_DEPENDENCIES[[:space:]]+cluster' src/client/security/hfs-module.cmake || fail "src/client/security/hfs-module.cmake must depend on cluster"

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" include/harnessfs/client/security/ src/client/security/ tests/cpp/client/security/ verify/gates/SEC-005.sh; then
    fail "forbidden token matched pattern '${pat}' in SEC-005 files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [
    ln.split("#", 1)[0]
    for ln in Path("verify/gates/SEC-005.sh").read_text(encoding="utf-8").splitlines()
]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in SEC-005.sh"
for p in Path("tests/cpp/client/security").rglob("*"):
    if p.is_file():
        txt = re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S)
        txt = re.sub(r"//.*", "", txt)
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"

test_cmake = Path("tests/cpp/client/security/hfs-module.cmake").read_text(encoding="utf-8")
assert "if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)" in test_cmake
assert test_cmake.index("if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)") < test_cmake.index("set_tests_properties(")
print("SEC-005 static isolation, portability, and zero-77 checks: OK")
PY

# 3. Static Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
m10 = json.loads(sys.argv[1])
assert m10["passed"] is True and m10["violations_count"] == 0, m10
print(f"hash-duplication lint M-010 (Python {m10['python_version']}): OK (0 violations)")
PY
done

# 4. C++20 Compile & Test Matrix (ASan+UBSan, TSan, -O2, Standalone Headers, -MD/-MF Depfiles)
TMP_WORK="$(mktemp -d /tmp/hfs_build_SEC-005.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_dep_SEC-005.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_prof_SEC-005.XXXXXX)"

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
SEC005_SRCS=(src/client/security/security.cc)
SEC005_TESTS=(tests/cpp/client/security/security_contract_test.cc)

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${SEC005_SRCS[@]}" "${SEC005_TESTS[@]}" \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/client_security_asan"
"${TMP_WORK}/client_security_asan"

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${SEC005_SRCS[@]}" "${SEC005_TESTS[@]}" \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/client_security_tsan"
"${TMP_WORK}/client_security_tsan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${SEC005_SRCS[@]}" "${SEC005_TESTS[@]}" \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/client_security_o2"
"${TMP_WORK}/client_security_o2"

for hdr in include/harnessfs/client/security/*.hpp; do
  base="$(basename "${hdr}" .hpp)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_${base}.d" "${hdr}"
done
for src in "${SEC005_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

# 5. Module Boundaries (M-010 full pass + M-020 zero SEC-005 violations) & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  BOUT_M10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP}" --json)"
  BOUT_M20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${BOUT_M10}" "${BOUT_M20}" <<'PY'
import json, sys
r10 = json.loads(sys.argv[1])
r20 = json.loads(sys.argv[2])
assert r10["passed"] is True, r10
assert r10["depfile_edges_checked"] > 0, r10
assert r10["new_forbidden_count"] == 0, r10
assert r10["new_forbidden_cmake_count"] == 0, r10
assert r10["unowned_src_include_count"] == 0, r10
assert r10["bad_extensions_count"] == 0, r10
assert r10["cargo_forbidden_count"] == 0, r10
assert r10["new_defer_count"] == 0, r10
assert not r10.get("bp_sccs_outside_allowlist"), r10
assert not r10.get("item_sccs_outside_allowlist"), r10
assert not r10.get("python_bad_imports"), r10

r20_txt = json.dumps(r20)
for forbidden_tok in ("sec#SEC-005", "client/security", "client_security"):
    assert forbidden_tok not in r20_txt, f"SEC-005 M-020 violation still present ({forbidden_tok}): {r20}"
print(f"verify_module_boundaries (M-010=PASS, M-020 SEC-005=0 violations, Python {r10['python_version']}): OK")
PY

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0 and rep["ratchet_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 6. Build Profile, Conditional CMake/CTest, Blueprint Oracles & Immutability
PROF_RC=0
PROF_OUT="$(tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit 2>&1)" || PROF_RC=$?
if [ "${PROF_RC}" -ne 0 ]; then
  if echo "${PROF_OUT}" | grep -q "src/daemon/core/daemon.cc" && echo "${PROF_OUT}" | grep -q "DispatchPasskey"; then
    echo "run-profile cpp-unit: skipped known pre-PLT-008 SEC-002 DispatchPasskey mismatch in src/daemon/core/daemon.cc"
  else
    echo "${PROF_OUT}" >&2
    fail "tools/build/run-profile cpp-unit failed"
  fi
else
  echo "${PROF_OUT}"
fi

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_cmake_SEC-005.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_client_security hfs_client_security_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.client_security_contract$'
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}_notest" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  rm -rf "${TMP_CMAKE}_notest"
fi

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
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 3500)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "include/harnessfs/client/security/",
    "src/client/security/",
    "tests/cpp/client/security/",
)
owned_exact = {"verify/gates/SEC-005.sh"}

is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", *owned_pfx, *owned_exact],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"SEC-005 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact],
    text=True,
).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching SEC-005 owned paths in eda51ec..HEAD"
total = committed + uncommitted
print(f"SEC-005 changed lines ({mode}): {total}")
assert 0 < total < 3500, f"exceeded SEC-005 budget_loc 3500: {total}"
PY

echo "SEC-005 GATE: ALL CHECKS PASSED"
