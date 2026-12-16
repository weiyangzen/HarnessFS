#!/usr/bin/env bash
set -euo pipefail

# PLT-018 Verification Gate — Wave-6 uint64_t Paged Scale-Admission, Legacy 5..7-Node Enterprise Continuity & Entitlement Continuity Adapter (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "PLT-018 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "PLT-018 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_w6_ed_sec"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/plt018/bin" "${BUILD_DIR}/plt018/dep" "${BUILD_DIR}/plt018/cmake" "${BUILD_DIR}/plt018/cmake_notest"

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
CC_BIN="$(command -v clang || command -v gcc || command -v cc || true)"
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CC_BIN}" ] && [ -n "${CXX_BIN}" ] || fail "C11 and C++20 compilers are required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC_ARGS=(); OPENSSL_LIB_ARGS=(-lcrypto); CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|harnessfs/platform/wal/|harnessfs/(placement|metrics|repair|codec|manifest|raft|store|locator|distributed|one_host|gc|rebalance|backup|restore|upgrade|client|coldifier|rpc|security|capability|session|plan|topology|namespace|file|versioning|snapshot|quota|git|raid|control|daemon|cli)/)'
grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/edition/w6/ src/edition/w6/ tests/cpp/edition/w6/ && fail "forbidden leaf/openssl/wal include" || true
find include/harnessfs/edition/w6 src/edition/w6 tests/cpp/edition/w6 -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden .md/.txt/.json or dotfile" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/edition/w6/hfs-module.cmake tests/cpp/edition/w6/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true
grep -rnE 'catch[[:space:]]*\([[:space:]]*\.\.\.[[:space:]]*\)' src/edition/w6/ && fail "forbidden catch(...)" || true
grep -rnE 'struct_size[[:space:]]*<' src/edition/w6/ tests/cpp/edition/w6/ && fail "non-exact struct_size <" || true
grep -rnE '\bgetenv[[:space:]]*\(' include/harnessfs/edition/w6/ src/edition/w6/ && fail "forbidden getenv lookup" || true

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"; TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_PH}"; do
  grep -rnE "${pat}" include/harnessfs/edition/w6/ src/edition/w6/ tests/cpp/edition/w6/ verify/gates/PLT-018.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/PLT-018.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in PLT-018.sh"
for p in pathlib.Path("tests/cpp/edition/w6").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
PY

"${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude -x c -fsyntax-only include/harnessfs/edition/w6/extension_v22.h
"${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude tests/cpp/edition/w6/abi_v22_c11_contract.c -o "${BUILD_DIR}/plt018/bin/abi_v22_c11_contract"
"${BUILD_DIR}/plt018/bin/abi_v22_c11_contract"

PLT018_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
  src/edition/community/decision.cc src/edition/w6/paged_scale_roster.cc src/edition/w6/scale_admission.cc
  tests/cpp/edition/w6/scale_admission_w6_test.cc
)
run_cpp_suite() {
  local tag="$1"; shift
  "${CXX_BIN}" "$@" -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC_ARGS[@]}" \
    "${PLT018_SRCS[@]}" "${OPENSSL_LIB_ARGS[@]}" -pthread -o "${BUILD_DIR}/plt018/bin/edition_w6_test_${tag}"
  "${BUILD_DIR}/plt018/bin/edition_w6_test_${tag}"
}
run_cpp_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_cpp_suite tsan -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_cpp_suite o2   -std=c++20 -O2

for hdr in include/harnessfs/edition/w6/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/plt018/dep/${slug}.d" "${hdr}"
done
for src in src/edition/w6/*.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -MD -MF "${BUILD_DIR}/plt018/dep/${slug}.d" -c "${src}" -o "${BUILD_DIR}/plt018/dep/${slug}.o"
done

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/plt018/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/plt018/cmake" --target hfs_edition_w6 hfs_edition_w6_test
  ctest --test-dir "${BUILD_DIR}/plt018/cmake" --output-on-failure -R '^(cpp\.edition_w6_test|edition\.abi_v22_c11_contract)$'
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/plt018/cmake_notest" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
fi

CARGO_FLAG=""
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c "import json,sys; r=json.loads(sys.argv[1]); assert r['passed'] is True and r['violations_count']==0, r; print('check_no_hash_duplication M-010:', r['python_version'], 'OK')" "${HASH_M010}"

  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/plt018/dep" --skip-cargo --json)"
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 ${CARGO_FLAG} --json)"
  CARGO_FLAG="--skip-cargo"
  "${py}" - "${DEP_OUT}" "${BOUT}" <<'PY'
import json, sys
dep_rep, rep = json.loads(sys.argv[1]), json.loads(sys.argv[2])
for r in (dep_rep, rep):
    assert r["passed"] is True and r["new_forbidden_count"] == 0 and r["new_forbidden_cmake_count"] == 0 and r["unowned_src_include_count"] == 0 and r["bad_extensions_count"] == 0 and r["new_defer_count"] == 0, r
    assert not [v for v in r.get("forbidden_includes", []) if v.get("src_node") == "plt#PLT-018" or v.get("source", "").startswith(("include/harnessfs/edition/w6/", "src/edition/w6/"))]
    assert not [v for v in r.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "plt#PLT-018" or v.get("manifest", "").startswith("src/edition/w6/")]
assert dep_rep["depfile_edges_checked"] > 0, dep_rep
print(f"verify_module_boundaries ({rep['python_version']}): OK (depfile_edges={dep_rep['depfile_edges_checked']})")
PY

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c "import json,sys; r=json.loads(sys.argv[1]); assert r['passed'] is True and r['active_violations']==0, r; print('security_scan:', r['python_version'], 'OK')" "${SOUT}"
done

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("include/harnessfs/edition/w6/", "src/edition/w6/", "tests/cpp/edition/w6/")
owned_exact = {"verify/gates/PLT-018.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-PLT-018 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"unexpected untracked path: {p}")
sum_numstat = lambda args: sum(int(p[0]) + int(p[1]) for ln in subprocess.check_output(args, text=True).splitlines() if len(p := ln.split("\t", 2)) >= 2 and p[0].isdigit() and p[1].isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"PLT-018 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh: uncommitted += sum(1 for _ in fh)
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching PLT-018 owned paths"
total = committed + uncommitted
print(f"PLT-018 changed lines ({mode}): {total}")
assert 0 < total < 3800, f"exceeded PLT-018 budget_loc 3800: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-018 GATE: ALL CHECKS PASSED"
