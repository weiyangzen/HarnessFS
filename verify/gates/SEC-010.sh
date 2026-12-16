#!/usr/bin/env bash
set -euo pipefail

# SEC-010 Verification Gate — Wave-6 Cell/Epoch-Bound Credentials, Strict 5-Way Key-Role Isolation & HFWR v2.2 / QuorumCertV21 Replay Fencing (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "SEC-010 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "SEC-010 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_w6_ed_sec"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/sec010/bin" "${BUILD_DIR}/sec010/dep" "${BUILD_DIR}/sec010/cmake" "${BUILD_DIR}/sec010/cmake_notest"

command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"
PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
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
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC_ARGS=(); OPENSSL_LIB_ARGS=(-lssl -lcrypto); CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lssl -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

# 1. Static Isolation, Zero-Sibling-Leaf, Zero-OpenSSL-Leak & Hygiene Checks
grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h)' include/harnessfs/capability/w6/ src/capability/w6/ src/session/w6/ tests/cpp/security/w6/ && fail "SEC-010 must use PLT-001 crypto headers, never raw openssl/blake3.h" || true
FORBIDDEN_SIBLING_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli|client)/'
grep -rnE "${FORBIDDEN_SIBLING_LEAF_RE}" include/harnessfs/capability/w6/ src/capability/w6/ src/session/w6/ tests/cpp/security/w6/ && fail "SEC-010 contains forbidden sibling-leaf include" || true
grep -rnE '\braft_core\b' src/capability/w6/hfs-module.cmake src/session/w6/hfs-module.cmake tests/cpp/security/w6/hfs-module.cmake && fail "SEC-010 CMake manifests must not depend on raft_core" || true
find include/harnessfs/capability/w6 src/capability/w6 src/session/w6 tests/cpp/security/w6 -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden .md/.txt/.json or dotfile" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/capability/w6/hfs-module.cmake src/session/w6/hfs-module.cmake tests/cpp/security/w6/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"; TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_PH}"; do
  grep -rnE "${pat}" include/harnessfs/capability/w6/ src/capability/w6/ src/session/w6/ tests/cpp/security/w6/ verify/gates/SEC-010.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/SEC-010.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in SEC-010.sh"
for p in pathlib.Path("tests/cpp/security/w6").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
cmk = pathlib.Path("tests/cpp/security/w6/hfs-module.cmake").read_text(encoding="utf-8")
assert "if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)" in cmk and cmk.index("if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)") < cmk.index("set_tests_properties(")
PY

# 2. Pure -Iinclude Depfile & Encapsulation Compile Check (Zero OPENSSL_INC required)
for hdr in include/harnessfs/capability/w6/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/sec010/dep/${slug}.d" "${hdr}"
done
for src in src/session/w6/*.cc src/capability/w6/*.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -MD -MF "${BUILD_DIR}/sec010/dep/${slug}.d" -c "${src}" -o "${BUILD_DIR}/sec010/dep/${slug}.o"
done

# 3. C++20 Adversarial Security Matrix (ASan+UBSan, TSan, -O2)
SEC010_SRCS=(
  src/platform/crypto/blake3.cc src/platform/crypto/crc32c.cc src/platform/crypto/openssl_evp.cc
  src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc
  src/platform/cluster/capacity_snapshot.cc src/platform/cluster/control_client.cc src/platform/cluster/encoded_handle.cc
  src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc src/daemon/queues/bounded_budget.cc
  src/rpc/version/version.cc src/rpc/frame/frame.cc src/rpc/service/service.cc src/rpc/tls/tls.cc
  src/rpc/tls/mtls_socket.cc src/rpc/transport/transport.cc src/rpc/transport/rpc_transport_port.cc
  src/security/ca/ca.cc src/session/session.cc src/capability/token/token.cc
  src/capability/authorization/authorization.cc
  src/session/w6/scoped_session_security.cc src/capability/w6/wave6_security.cc
  tests/cpp/security/w6/wave6_security_adversarial_test.cc
)
run_sec_suite() {
  local tag="$1"; shift
  local obj_dir="${BUILD_DIR}/sec010/obj_${tag}"; mkdir -p "${obj_dir}"; local objs=()
  for src in "${SEC010_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/.' '__').o"
    "${CXX_BIN}" "$@" -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues "${OPENSSL_INC_ARGS[@]}" -c "${src}" -o "${obj}"
    objs+=("${obj}")
  done
  "${CXX_BIN}" "$@" -Wall -Wextra -Wpedantic -Werror "${objs[@]}" "${OPENSSL_LIB_ARGS[@]}" -pthread \
    -o "${BUILD_DIR}/sec010/bin/security_w6_test_${tag}"
  "${BUILD_DIR}/sec010/bin/security_w6_test_${tag}"
}
run_sec_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_sec_suite tsan -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_sec_suite o2   -std=c++20 -O2

DISASM_CMD=""
if command -v otool >/dev/null 2>&1; then DISASM_CMD="otool -tv"; elif command -v objdump >/dev/null 2>&1; then DISASM_CMD="objdump -d"; fi
if [ -n "${DISASM_CMD}" ]; then
  "${PYTHON_BIN}" - "${DISASM_CMD}" "${BUILD_DIR}/sec010/bin/security_w6_test_o2" <<'PY'
import subprocess, sys
out = subprocess.check_output(sys.argv[1].split() + [sys.argv[2]], text=True)
assert "CRYPTO_memcmp" in out and "constant_time_equal" in out, "missing constant-time CRYPTO_memcmp in -O2 binary"
PY
fi

# 4. CMake Build & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/sec010/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/sec010/cmake" --target hfs_session_w6 hfs_capability_w6 hfs_security_w6_test
  ctest --test-dir "${BUILD_DIR}/sec010/cmake" --output-on-failure -R '^cpp\.security_w6_test$'
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/sec010/cmake_notest" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
fi

# 5. Hash-Duplication (M-010 == 0), Module Boundaries, Security Scan & Blueprint Validation
CARGO_FLAG=""
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c "import json,sys; r=json.loads(sys.argv[1]); assert r['passed'] is True and r['violations_count']==0, r; print('check_no_hash_duplication M-010:', r['python_version'], 'OK')" "${HASH_M010}"

  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/sec010/dep" --skip-cargo --json)"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/sec010/dep" --skip-cargo --json)" || true
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 ${CARGO_FLAG} --json)"
  CARGO_FLAG="--skip-cargo"
  "${py}" - "${DEP_OUT}" "${BM20}" "${BOUT}" <<'PY'
import json, sys
dep_rep, m20_rep, rep = json.loads(sys.argv[1]), json.loads(sys.argv[2]), json.loads(sys.argv[3])
for r in (dep_rep, rep):
    assert r["passed"] is True and r["new_forbidden_count"] == 0 and r["new_forbidden_cmake_count"] == 0 and r["unowned_src_include_count"] == 0 and r["bad_extensions_count"] == 0 and r["new_defer_count"] == 0, r
for r in (dep_rep, m20_rep, rep):
    assert not [v for v in r.get("forbidden_includes", []) if v.get("src_node") == "sec#SEC-010" or v.get("source", "").startswith(("include/harnessfs/capability/w6/", "src/capability/w6/", "src/session/w6/"))]
    assert not [v for v in r.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "sec#SEC-010" or v.get("manifest", "").startswith(("src/capability/w6/", "src/session/w6/"))]
assert dep_rep["depfile_edges_checked"] > 0, dep_rep
print(f"verify_module_boundaries ({rep['python_version']}): OK (0 SEC-010 violations, depfile_edges={dep_rep['depfile_edges_checked']})")
PY

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c "import json,sys; r=json.loads(sys.argv[1]); assert r['passed'] is True and r['active_violations']==0, r; print('security_scan:', r['python_version'], 'OK')" "${SOUT}"
done

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

# 6. Dual-Mode Owned-Paths & Changed-LOC Budget (< 4100)
"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("src/capability/w6/", "include/harnessfs/capability/w6/", "src/session/w6/", "tests/cpp/security/w6/")
owned_exact = {"verify/gates/SEC-010.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-SEC-010 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"unexpected untracked path: {p}")
sum_numstat = lambda args: sum(int(p[0]) + int(p[1]) for ln in subprocess.check_output(args, text=True).splitlines() if len(p := ln.split("\t", 2)) >= 2 and p[0].isdigit() and p[1].isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"SEC-010 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh: uncommitted += sum(1 for _ in fh)
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching SEC-010 owned paths"
total = committed + uncommitted
print(f"SEC-010 changed lines ({mode}): {total}")
assert 0 < total < 4100, f"exceeded SEC-010 budget_loc 4100: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "SEC-010 GATE: ALL CHECKS PASSED"
