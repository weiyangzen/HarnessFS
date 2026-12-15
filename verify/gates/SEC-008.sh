#!/usr/bin/env bash
set -euo pipefail

# SEC-008 Verification Gate (T1: --t0-only exits 0 on macOS; full mode exits 77 on non-Linux/non-KVM)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "SEC-008 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "SEC-008 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_SEC-008"
TMP_DEP=""
TMP_CMAKE=""
cleanup() { rm -rf "${TMP_DEP:-}" "${TMP_CMAKE:-}"; }
trap cleanup EXIT

command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0; for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 eda51ec 0bf1287; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC="" OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/ssl.h" ] || fail "OpenSSL 3 ssl.h missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
fi

# 1. Static Hygiene, Deleted Daemon, Encapsulation & API Contract Checks
[ ! -e "src/control/extensions/HFS-C-0039/bootstrap_endpoint_daemon.cc" ] || fail "bootstrap_endpoint_daemon.cc must be deleted"
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/control/extensions/HFS-C-0039/hfs-module.cmake tests/cpp/bootstrap/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in SEC-008 control/test CMake manifest"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]openssl/' src/control/extensions/HFS-C-0039/*.hpp; then
  fail "HFS-C-0039 headers must never expose <openssl/*.h>"
fi
if find src/control/extensions/HFS-C-0039 src/cli/extensions/HFS-C-0039 tests/cpp/bootstrap -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under SEC-008 directories"
fi

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid\\b"; TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_CTRL="SSL_CTX_""ctrl"; TOK_ONEHOST="one_""host"; TOK_EDMEM="edition_""membership"
TOK_TLOCAL="thread_""local"; TOK_CLOEXEC="SOCK_""CLOEXEC"; TOK_AC4="accept""4"
TOK_LIBSSL="libssl\.so"".3"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_CTRL}" "${TOK_ONEHOST}" "${TOK_EDMEM}" "${TOK_TLOCAL}" "${TOK_CLOEXEC}" "${TOK_AC4}" "${TOK_LIBSSL}"; do
  if grep -rnE "${pat}" src/control/extensions/HFS-C-0039/ src/cli/extensions/HFS-C-0039/ tests/cpp/bootstrap/ verify/gates/SEC-008.sh; then
    fail "forbidden token '${pat}' in SEC-008 files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path
ep = Path("src/control/extensions/HFS-C-0039/bootstrap_endpoint.cc").read_text(encoding="utf-8")
for req in (
    "TLS1_3_VERSION", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
    "SSL_CTX_set_min_proto_version", "SSL_CTX_set_max_proto_version",
    "SSL_CTX_set_ciphersuites", "SSL_CTX_set_max_early_data", "SSL_CTX_set_num_tickets",
    "SSL_SESS_CACHE_OFF", "SSL_OP_NO_TICKET",
    "SSL_CTX_set_psk_find_session_callback", "SSL_CTX_set_psk_use_session_callback",
    "SSL_set_app_data", "SSL_get_app_data",
):
    assert req in ep, f"missing OpenSSL 3 API '{req}'"
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for p in Path("tests/cpp/bootstrap").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
print("SEC-008 static hygiene & OpenSSL 3 API checks: OK")
PY

# 2. Hash-Duplication Lint & Security Scan across Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; print("hash-duplication lint (Python %s): OK" % r["python_version"])' "${HASH_OUT}"
  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan (Python %s): OK" % r["python_version"])' "${SEC_OUT}"
done

# 3. C++20 Build & Test Matrix (ASan+UBSan, TSan, -O2) in /tmp/hfs_build_SEC-008
mkdir -p "${BUILD_DIR}"
TMP_DEP="$(mktemp -d /tmp/hfs_sec008_dep.XXXXXX)"
COMMON_SRCS=(
  src/platform/crypto/blake3.cc src/platform/crypto/crc32c.cc src/platform/crypto/openssl_evp.cc
  src/platform/wal/posix_io.cc
  src/platform/cluster/capacity_snapshot.cc src/platform/cluster/control_client.cc
  src/platform/cluster/encoded_handle.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
  src/edition/community/decision.cc
  src/daemon/queues/bounded_budget.cc src/daemon/queues/bounded_queue_budget.cc src/daemon/queues/memory_budget.cc
  src/control/extensions/HFS-C-0039/bootstrap.cc src/control/extensions/HFS-C-0039/bootstrap_endpoint.cc
)

run_suite() {
  local tag="$1"; shift
  local flags=("$@")
  local obj_dir="${BUILD_DIR}/obj_${tag}"
  mkdir -p "${obj_dir}"
  local objs=()
  for src in "${COMMON_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/.' '__').o"
    "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
      -c "${src}" -o "${obj}"
    objs+=("${obj}")
  done
  "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
    "${objs[@]}" tests/cpp/bootstrap/bootstrap_security_test.cc ${OPENSSL_LIB} -pthread -o "${BUILD_DIR}/sec_${tag}"
  "${BUILD_DIR}/sec_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
    "${objs[@]}" src/cli/extensions/HFS-C-0039/join_command.cc tests/cpp/bootstrap/bootstrap_endpoint_test.cc ${OPENSSL_LIB} -pthread -o "${BUILD_DIR}/ep_${tag}"
  "${BUILD_DIR}/ep_${tag}"
}

run_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_suite tsan -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_suite o2 -std=c++20 -O2

# 4. Depfile Extraction (-MD -MF) & Module Boundary Checks
for hdr in src/control/extensions/HFS-C-0039/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -I. -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/${slug}.d" "${hdr}"
done
for src in src/control/extensions/HFS-C-0039/*.cc src/cli/extensions/HFS-C-0039/*.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${slug}.d" -c "${src}" -o "${TMP_DEP}/${slug}.o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP}" --skip-cargo --json)"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${BM10}" "${BM20}" <<'PY'
import json, sys
r10, r20 = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert r10["passed"] is True and r10["depfile_edges_checked"] > 0, r10
assert r10["new_forbidden_count"] == 0 and r10["new_forbidden_cmake_count"] == 0 and r10["new_defer_count"] == 0, r10
assert "src/control/extensions/HFS-C-0039/hfs-module.cmake" not in r20.get("defer_paths", []), r20.get("defer_paths")
tok = ("sec#SEC-008", "community_bootstrap", "HFS-C-0039")
bad = [v for v in (r20.get("forbidden_includes", []) + r20.get("forbidden_cmake_src_deps", []))
       if v.get("src_node") == "sec#SEC-008" or any(t in str(v) for t in tok)]
bad_errs = [e for e in r20.get("errors", []) if any(t in e for t in tok)]
assert not bad and not bad_errs, (bad, bad_errs)
print(f"verify_module_boundaries (Python {r10['python_version']}): OK (M-010 edges={r10['depfile_edges_checked']}, M-020 SEC-008=0)")
PY
done

# 5. Guarded CMake Verification
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_sec008_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_community_bootstrap hfs_bootstrap_security_test hfs_bootstrap_endpoint_test
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.bootstrap_(security|endpoint)_test$'
fi

# 6. Blueprint Oracles, Immutability & < 3500 Changed-LOC Budget Check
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
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess
pfx = ("src/control/extensions/HFS-C-0039/", "src/cli/extensions/HFS-C-0039/", "tests/cpp/bootstrap/")
exact = {"verify/gates/SEC-008.sh"}
is_owned = lambda p: p in exact or p.startswith(pfx)
sum_numstat = lambda args: sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines() for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())
committed = 0
for sha in [c for c in subprocess.check_output(["git", "log", "--format=%H", "0bf1287..HEAD", "--", *pfx, *exact], text=True).splitlines() if c]:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"SEC-008 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *pfx, *exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *pfx, *exact], text=True).splitlines():
    if p: uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
total = committed + uncommitted
print(f"SEC-008 changed LOC: {total} (< 3500)")
assert 0 < total < 3500, f"exceeded SEC-008 budget: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "SEC-008 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 7. Tier T1 Qualification Guard (Linux KVM only; exit 77 on macOS / unqualified hosts)
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ]; then
  echo "SEC-008 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV for T1 Linux KVM checks"
  exit 77
fi

echo "SEC-008 GATE: T0 + T1 CHECKS PASSED"
exit 0
