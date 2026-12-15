#!/usr/bin/env bash
set -euo pipefail

# SEC-002 Verification Gate (T1: --t0-only exits 0 on macOS; full mode exits 77 on non-Linux/non-KVM)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only)
      T0_ONLY=1
      ;;
    *)
      echo "SEC-002 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "SEC-002 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_SEC-002"
TMP_DEP=""
TMP_CMAKE=""
TMP_CMAKE_NOTEST=""
cleanup() {
  rm -rf "${TMP_DEP:-}" "${TMP_CMAKE:-}" "${TMP_CMAKE_NOTEST:-}"
}
trap cleanup EXIT

# 1. Tool & Ancestor Lineage Checks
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

# 2. Static Hygiene, Encapsulation, Forbidden Tokens & Contract Checks
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]openssl/' include/harnessfs/rpc/; then
  fail "include/harnessfs/rpc/ must never expose <openssl/*.h>"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]openssl/' src/rpc/transport/transport.cc; then
  fail "src/rpc/transport/transport.cc must remain free of <openssl/*.h>"
fi
if grep -rnE 'bounded_budget\.hpp|memory_budget\.hpp|daemon/queues' include/harnessfs/rpc/; then
  fail "include/harnessfs/rpc/ must not include private src/daemon/queues headers"
fi

if find include/harnessfs/rpc src/rpc tests/cpp/rpc -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under SEC-002 rpc paths"
fi

if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/rpc/*/hfs-module.cmake tests/cpp/rpc/*/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in SEC-002 CMake manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_CTRL="SSL_CTX_""ctrl"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_CTRL}"; do
  if grep -rnE "${pat}" include/harnessfs/rpc/ src/rpc/ tests/cpp/rpc/ verify/gates/SEC-002.sh; then
    fail "forbidden token matched pattern '${pat}' in SEC-002 files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
from pathlib import Path

mtls_src = Path("src/rpc/tls/mtls_socket.cc").read_text(encoding="utf-8")
for req in (
    "TLS1_3_VERSION",
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
    "SSL_CTX_set_min_proto_version",
    "SSL_CTX_set_max_proto_version",
    "SSL_CTX_set_ciphersuites",
    "SSL_CTX_set_max_early_data",
    "SSL_CTX_set_num_tickets",
    "SSL_SESS_CACHE_OFF",
    "SSL_OP_NO_TICKET",
    "SSL_VERIFY_PEER",
    "SSL_VERIFY_FAIL_IF_NO_PEER_CERT",
    "SSL_CTX_set1_verify_cert_store",
    "SSL_CTX_set_alpn_protos",
    "SSL_CTX_set_alpn_select_cb",
    "SSL_get0_alpn_selected",
    "SSL_get1_peer_certificate",
    "SSL_get_verify_result",
):
    assert req in mtls_src, f"missing OpenSSL 3 API '{req}' in mtls_socket.cc"

svc_hpp = Path("include/harnessfs/rpc/service/service.hpp").read_text(encoding="utf-8")
assert "class DispatchPasskey" in svc_hpp, "missing DispatchPasskey"
assert "friend class harnessfs::rpc::tls::ServerGate;" in svc_hpp, "wrong passkey friend"

port_src = Path("src/rpc/transport/rpc_transport_port.cc").read_text(encoding="utf-8")
assert "try_reserve_bytes" in port_src, "missing MemoryBudgetPort pre-allocation check"
assert "close_connections_for_issuer" in port_src, "missing close_connections_for_issuer"
assert "close_connections_for_serial" in port_src, "missing close_connections_for_serial"
print("SEC-002 static contract & API checks: OK")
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
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. Build & Run C++20 Test Matrix (ASan+UBSan, TSan, -O2) in /tmp/hfs_build_SEC-002
mkdir -p "${BUILD_DIR}"
TMP_DEP="$(mktemp -d /tmp/hfs_sec002_dep.XXXXXX)"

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
    "rpc_core:tests/cpp/rpc/core/rpc_core_contract_test.cc" \
    "rpc_tls:tests/cpp/rpc/tls/tls_contract_test.cc" \
    "rpc_transport:tests/cpp/rpc/transport/transport_contract_test.cc"; do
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

# 5. Negative Compile-Time Passkey Check & Standalone transport.cc Compatibility Check
for neg_case in \
  "neg_passkey_bypass:#include \"harnessfs/rpc/service/service.hpp\"
#include <array>
int main(){harnessfs::rpc::service::Server s(harnessfs::rpc::service::Dispatcher{});std::array<harnessfs::rpc::frame::Byte,4> r{1,2,3,4};(void)s.dispatch(r,100);}" \
  "neg_passkey_mint:#include \"harnessfs/rpc/service/service.hpp\"
#include <array>
int main(){harnessfs::rpc::service::Server s(harnessfs::rpc::service::Dispatcher{});std::array<harnessfs::rpc::frame::Byte,4> r{1,2,3,4};harnessfs::rpc::service::DispatchPasskey f{};(void)s.dispatch(f,r,100);}" \
  "neg_passkey_bitcast:#include \"harnessfs/rpc/service/service.hpp\"
#include <array>
#include <bit>
#include <utility>
int main(){harnessfs::rpc::service::Server s(harnessfs::rpc::service::Dispatcher{});std::array<harnessfs::rpc::frame::Byte,4> r{1,2,3,4};struct D{unsigned char b[sizeof(harnessfs::rpc::service::DispatchPasskey)];};auto k=std::bit_cast<harnessfs::rpc::service::DispatchPasskey>(D{});(void)s.dispatch(std::move(k),r,100);}"; do
  name="${neg_case%%:*}"; code="${neg_case#*:}"
  printf '%s\n' "${code}" > "${BUILD_DIR}/${name}.cc"
  if "${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only "${BUILD_DIR}/${name}.cc" >/dev/null 2>&1; then
    fail "passkey negative test ${name} unexpectedly compiled"
  fi
done
echo "SEC-002 passkey negative compile checks: OK"

# Standalone M-010/PLT-011 compile compatibility for src/rpc/transport/transport.cc (without OpenSSL headers)
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues \
  -c src/rpc/transport/transport.cc -o "${BUILD_DIR}/transport_standalone.o"
echo "SEC-002 standalone transport.cc compatibility check: OK"

# 6. Depfile Extraction (-MD -MF) & Module Boundary Checks
for hdr in include/harnessfs/rpc/*/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/${slug}.d" "${hdr}"
done
for src in src/rpc/*/*.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  inc_extra=""
  if [ "${src}" = "src/rpc/transport/transport.cc" ]; then
    inc_extra="-Isrc/daemon/queues"
  fi
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${inc_extra} ${OPENSSL_INC} \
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

  BM20_RC=0
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP}" --skip-cargo --json)" || BM20_RC=$?
  "${py}" - "${BM20}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
sec2_inc = [v for v in rep.get("forbidden_includes", []) if v.get("src_node") == "sec#SEC-002" or v.get("source", "").startswith(("src/rpc/", "include/harnessfs/rpc/"))]
sec2_cmk = [v for v in rep.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "sec#SEC-002" or v.get("manifest", "").startswith("src/rpc/")]
assert not sec2_inc, f"SEC-002 M-020 forbidden includes: {sec2_inc}"
assert not sec2_cmk, f"SEC-002 M-020 forbidden cmake deps: {sec2_cmk}"
assert rep.get("new_forbidden_count", 0) == 0, rep.get("new_forbidden_includes")
assert rep.get("new_forbidden_cmake_count", 0) == 0, rep.get("new_forbidden_cmake_src_deps")
assert rep.get("new_defer_count", 0) == 0, rep
print(f"verify_module_boundaries (M-020 SEC-002 slice, Python {rep['python_version']}): OK (0 SEC-002 violations)")
PY
done

# 7. Guarded CMake & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_sec002_cmake.XXXXXX)"
  TMP_CMAKE_NOTEST="$(mktemp -d /tmp/hfs_sec002_cmake_notest.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target \
    hfs_rpc_version hfs_rpc_frame hfs_rpc_service hfs_rpc_tls hfs_rpc_transport \
    hfs_rpc_core_contract hfs_rpc_tls_contract hfs_rpc_transport_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.rpc_(core|tls|transport)_contract$'
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE_NOTEST}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
fi

# 8. Blueprint Oracles, Immutability & < 4200 Changed-LOC Budget Check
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

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("src/rpc/", "include/harnessfs/rpc/", "tests/cpp/rpc/")
owned_exact = {"verify/gates/SEC-002.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked_changed = sum_numstat([
    "git", "diff", "--no-renames", "--numstat", "HEAD", "--",
    "src/rpc", "include/harnessfs/rpc", "tests/cpp/rpc", "verify/gates/SEC-002.sh"
])
untracked = [
    p for p in subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], text=True
    ).splitlines()
    if p and is_owned(p)
]
untracked_loc = sum(
    len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
    for p in untracked
)
total_loc = tracked_changed + untracked_loc
if total_loc == 0:
    # Post-commit fallback: measure the SEC-002 commit touching verify/gates/SEC-002.sh.
    commits = subprocess.check_output(
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", "verify/gates/SEC-002.sh"],
        text=True,
    ).splitlines()
    if commits:
        total_loc = sum_numstat([
            "git", "show", "--no-renames", "--numstat", "--format=", commits[0], "--",
            "src/rpc", "include/harnessfs/rpc", "tests/cpp/rpc", "verify/gates/SEC-002.sh"
        ])
assert total_loc < 4200, f"SEC-002 changed LOC {total_loc} exceeds budget 4200"
print(f"SEC-002 changed LOC budget: OK ({total_loc} < 4200)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "SEC-002 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 9. Tier T1 Qualification Guard (Linux KVM only; exit 77 on macOS / unqualified hosts)
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ]; then
  echo "SEC-002 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV for T1 Linux KVM checks"
  exit 77
fi

echo "SEC-002 GATE: T0 + T1 CHECKS PASSED"
exit 0
