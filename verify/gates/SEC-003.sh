#!/usr/bin/env bash
set -euo pipefail

# SEC-003 Verification Gate (Tier T0: strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "SEC-003 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_SEC-003"
TMP_DEP=""
TMP_PROF=""
TMP_CMAKE=""
TMP_CMAKE_NOTEST=""
cleanup() {
  rm -rf "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CMAKE:-}" "${TMP_CMAKE_NOTEST:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Ancestor Lineage Checks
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
OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/ssl.h" ] || fail "OpenSSL 3 ssl.h missing"
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/x509v3.h" ] || fail "OpenSSL 3 x509v3.h missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
fi

# 2. Static Isolation, Encapsulation, CMake Contract & Zero-77 Checks
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]openssl/' include/harnessfs/security/; then
  fail "include/harnessfs/security/ must never expose <openssl/*.h>"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]harnessfs/raft/' include/harnessfs/security/ src/security/ tests/cpp/security/; then
  fail "SEC-003 must not include harnessfs/raft/ headers"
fi
if grep -rnE '\braft_core\b' src/security/*/hfs-module.cmake tests/cpp/security/*/hfs-module.cmake; then
  fail "SEC-003 CMake manifests must not depend on raft_core"
fi
if find include/harnessfs/security src/security tests/cpp/security -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under SEC-003 paths"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/security/*/hfs-module.cmake tests/cpp/security/*/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in SEC-003 CMake manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_CTRL="SSL_CTX_""ctrl"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_CTRL}"; do
  if grep -rnE "${pat}" include/harnessfs/security/ src/security/ tests/cpp/security/ verify/gates/SEC-003.sh; then
    fail "forbidden token matched pattern '${pat}' in SEC-003 files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [
    ln.split("#", 1)[0]
    for ln in Path("verify/gates/SEC-003.sh").read_text(encoding="utf-8").splitlines()
]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in SEC-003.sh"
for p in Path("tests/cpp/security").rglob("*"):
    if p.is_file():
        txt = re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S)
        txt = re.sub(r"//.*", "", txt)
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"

ca_hpp = Path("include/harnessfs/security/ca/ca.hpp").read_text(encoding="utf-8")
assert "chain_verified" not in ca_hpp, "boolean chain_verified bypass must be removed from ca.hpp"

ca_cc = Path("src/security/ca/ca.cc").read_text(encoding="utf-8")
for req in (
    "X509_STORE_CTX_new",
    "X509_verify_cert",
    "X509_V_FLAG_CRL_CHECK",
    "X509_V_FLAG_CRL_CHECK_ALL",
    "X509_VERIFY_PARAM_set_time",
    "X509_digest",
    "XKU_SSL_CLIENT",
    "XKU_SSL_SERVER",
    "constant_time_equal",
    "active_issuer_fingerprint",
    "revoked_issuers",
    "revoked_serials",
    "close_connections_for_issuer",
):
    assert req in ca_cc, f"missing required implementation token '{req}' in ca.cc"

for cmake_path in (
    Path("tests/cpp/security/ca/hfs-module.cmake"),
    Path("tests/cpp/security/identity/hfs-module.cmake"),
):
    txt = cmake_path.read_text(encoding="utf-8")
    assert "if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)" in txt, cmake_path
    assert txt.index("if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)") < txt.index("set_tests_properties("), cmake_path
print("SEC-003 static isolation, API, and zero-77 checks: OK")
PY

# 3. Hash-Duplication Lint & Security Scan across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (M-010=0 violations)")
PY

  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0 and rep["ratchet_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. C++20 Test Matrix (ASan+UBSan, TSan, -O2) in /tmp/hfs_build_SEC-003
mkdir -p "${BUILD_DIR}"
TMP_DEP="$(mktemp -d /tmp/hfs_sec003_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_sec003_prof.XXXXXX)"

COMMON_SRCS=(
  src/platform/crypto/blake3.cc
  src/platform/crypto/crc32c.cc
  src/platform/crypto/openssl_evp.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/control_client.cc
  src/platform/cluster/encoded_handle.cc
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/ports/port_types.cc
  src/platform/ports/port_validators.cc
  src/daemon/queues/bounded_budget.cc
  src/rpc/version/version.cc
  src/rpc/frame/frame.cc
  src/rpc/service/service.cc
  src/rpc/tls/tls.cc
  src/rpc/tls/mtls_socket.cc
  src/rpc/transport/transport.cc
  src/rpc/transport/rpc_transport_port.cc
  src/security/ca/ca.cc
  src/security/identity/identity.cc
)

run_suite() {
  local tag="$1"
  shift
  local flags=("$@")
  local obj_dir="${BUILD_DIR}/obj_${tag}"
  mkdir -p "${obj_dir}"
  local objs=()
  for src in "${COMMON_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/.' '__').o"
    "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
      -c "${src}" -o "${obj}"
    objs+=("${obj}")
  done
  for pair in \
    "security_ca_contract:tests/cpp/security/ca/ca_contract_test.cc" \
    "security_x509_ca:tests/cpp/security/ca/x509_ca_security_test.cc" \
    "security_identity_contract:tests/cpp/security/identity/identity_contract_test.cc"; do
    local name="${pair%%:*}"
    local tsrc="${pair#*:}"
    "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
      "${objs[@]}" "${tsrc}" ${OPENSSL_LIB} -pthread -o "${BUILD_DIR}/${name}_${tag}"
    "${BUILD_DIR}/${name}_${tag}"
  done
}

run_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_suite tsan -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_suite o2 -std=c++20 -O2

# Downstream SEC-004 compatibility check (capability/token/token.cc)
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
  -c src/capability/token/token.cc -o "${BUILD_DIR}/capability_token_compat.o"
echo "SEC-003 downstream capability_token compile compatibility: OK"

# 5. Depfile Extraction (-MD -MF) & Module Boundary Checks (M-010 PASS + M-020 0 SEC-003 violations)
for hdr in include/harnessfs/security/*/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/${slug}.d" "${hdr}"
done
for src in src/security/*/*.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${slug}.d" -c "${src}" -o "${TMP_DEP}/${slug}.o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP}" --skip-cargo --json)"
  "${py}" - "${BM10}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
print(f"verify_module_boundaries (M-010, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY

  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${BM20}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
sec3_inc = [v for v in rep.get("forbidden_includes", []) if v.get("src_node") == "sec#SEC-003" or v.get("source", "").startswith(("src/security/", "include/harnessfs/security/"))]
sec3_cmk = [v for v in rep.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "sec#SEC-003" or v.get("manifest", "").startswith("src/security/")]
assert not sec3_inc, f"SEC-003 M-020 forbidden includes: {sec3_inc}"
assert not sec3_cmk, f"SEC-003 M-020 forbidden cmake deps: {sec3_cmk}"
assert rep.get("new_forbidden_count", 0) == 0, rep.get("new_forbidden_includes")
assert rep.get("new_forbidden_cmake_count", 0) == 0, rep.get("new_forbidden_cmake_src_deps")
assert rep.get("new_defer_count", 0) == 0, rep
print(f"verify_module_boundaries (M-020 SEC-003 slice, Python {rep['python_version']}): OK (0 SEC-003 violations)")
PY
done

# 6. Build Profile, Guarded CMake/CTest, Blueprint Oracles & Immutability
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
  TMP_CMAKE="$(mktemp -d /tmp/hfs_sec003_cmake.XXXXXX)"
  TMP_CMAKE_NOTEST="$(mktemp -d /tmp/hfs_sec003_cmake_notest.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target \
    hfs_security_ca hfs_security_identity \
    hfs_security_ca_contract hfs_security_x509_ca hfs_security_identity_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.security_(ca_contract|x509_ca|identity_contract)$'
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE_NOTEST}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
fi

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
rc = int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1), rc
assert "campaign1_non_regression" in rep.get("checks", {}), rep
assert rep.get("error_count", 99) <= 1, rep
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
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

# 7. Dual-Mode Owned-Paths & < 3600 Changed-LOC Budget Check
"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("src/security/", "include/harnessfs/security/", "tests/cpp/security/")
owned_exact = {"verify/gates/SEC-003.sh"}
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
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", "src/security", "include/harnessfs/security", "tests/cpp/security", "verify/gates/SEC-003.sh"],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"SEC-003 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat([
    "git", "diff", "--no-renames", "--numstat", "HEAD", "--",
    "src/security", "include/harnessfs/security", "tests/cpp/security", "verify/gates/SEC-003.sh"
])
for p in subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", "src/security", "include/harnessfs/security", "tests/cpp/security", "verify/gates/SEC-003.sh"],
    text=True,
).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching SEC-003 owned paths in eda51ec..HEAD"
total = committed + uncommitted
print(f"SEC-003 changed LOC ({mode}): {total}")
assert 0 < total < 3600, f"SEC-003 changed LOC {total} exceeds budget 3600"
PY

echo "SEC-003 GATE: ALL T0 CHECKS PASSED"
exit 0
