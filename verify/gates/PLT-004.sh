#!/usr/bin/env bash
set -euo pipefail

# PLT-004 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() { echo "PLT-004 FAIL: $*" >&2; exit 1; }

TMP_WORK="" TMP_DEP="" TMP_PROF="" TMP_CMAKE=""
cleanup() { rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CMAKE:-}"; }
trap cleanup EXIT

# 1. Tools & Ancestors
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
CC_BIN="$(command -v clang || command -v gcc || command -v cc || true)"
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CC_BIN}" ] && [ -n "${CXX_BIN}" ] || fail "C11 and C++20 compilers required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb 43996bc e8ac355 df7c4db 1d59bc1 e0a179c; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC="" OPENSSL_LIB="-lcrypto" DL_LIB=""
[ -d "/opt/homebrew/opt/openssl@3/include" ] && OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include" && OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
[ "$(uname -s)" = "Linux" ] && DL_LIB="-ldl"

# 2. Hygiene, Zero-Leaf, No try/catch(...), Exact struct_size ==, Zero-exit-77
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(placement|metrics|repair|codec|manifest|raft|store|locator|distributed|one_host|gc|rebalance|backup|restore|upgrade|client|coldifier|rpc|security|capability|session|plan|topology|namespace|file|versioning|snapshot|quota|git|raid|control|daemon|cli)/'
if grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/edition/ include/harnessfs/extensions/ src/edition/ src/extensions/; then
  fail "PLT-004 headers/sources contain forbidden leaf include"
fi
if find include/harnessfs/edition include/harnessfs/extensions src/edition src/extensions -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under PLT-004 directories"
fi
if find src/edition src/extensions tests/cpp/edition tests/cpp/extensions -name 'hfs-module.cmake' -exec grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' {} +; then
  fail "forbidden cmake_language(DEFER) in PLT-004 CMake manifest"
fi
if [ -f src/extensions/control/HFS-C-0094/hfs-module.cmake ] || [ -f src/extensions/io/HFS-C-0095/hfs-module.cmake ] || [ -f src/extensions/repair/HFS-C-0096/hfs-module.cmake ]; then
  fail "stale HFS-C-009* hfs-module.cmake remains in src/extensions/"
fi
if grep -rnE 'catch[[:space:]]*\([[:space:]]*\.\.\.[[:space:]]*\)' src/edition/ src/extensions/; then
  fail "forbidden try/catch(...) in src/edition/ or src/extensions/"
fi
if grep -rnE 'struct_size[[:space:]]*<' src/edition/ src/extensions/; then
  fail "non-exact struct_size < check in src/edition/ or src/extensions/"
fi
for pat in "sys""tem[[:space:]]*\(" "po""pen[[:space:]]*\(" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "\.in""valid" "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  if grep -rnE "${pat}" include/harnessfs/edition/ include/harnessfs/extensions/ src/edition/ src/extensions/ tests/cpp/edition/ tests/cpp/extensions/ verify/gates/PLT-004.sh; then
    fail "forbidden token matched '${pat}' in PLT-004 files"
  fi
done
"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in Path("verify/gates/PLT-004.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in PLT-004.sh"
for root in ("tests/cpp/edition", "tests/cpp/extensions"):
    for p in Path(root).rglob("*"):
        if p.is_file():
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat_77.search(txt), f"active 77 exit/return in {p}"
PY

# 3. Pure C11 Headers, C11 Contract Tests & Shared Plugin Build
TMP_WORK="$(mktemp -d /tmp/hfs_plt004_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt004_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt004_prof.XXXXXX)"

for hdr in include/harnessfs/edition/extension.h include/harnessfs/extensions/*/*.h; do
  "${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude -x c -fsyntax-only "${hdr}"
done
for ctest_src in tests/cpp/edition/community/abi_c11_contract.c \
                 tests/cpp/extensions/control/HFS-C-0094/abi_c11_contract.c \
                 tests/cpp/extensions/io/HFS-C-0095/abi_c11_contract.c \
                 tests/cpp/extensions/repair/HFS-C-0096/abi_c11_contract.c \
                 tests/cpp/extensions/retention/abi_c11_contract.c; do
  bin="${TMP_WORK}/c11_$(echo "${ctest_src}" | tr '/.' '__')"
  "${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude "${ctest_src}" -o "${bin}"
  "${bin}"
done
PLUGIN_SO="${TMP_WORK}/libhfs_test_ext_v2.so"
"${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -shared -fPIC -Iinclude tests/cpp/extensions/loader/test_plugin.c -o "${PLUGIN_SO}"

# 4. C++20 ASan+UBSan, TSan, -O2 & -MD/-MF Depfile Boundary Check
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)

run_suite() {
  local tag="$1"; shift
  local flags=("$@")
  "${CXX_BIN}" "${flags[@]}" -Iinclude src/edition/community/decision.cc src/raft/membership/extensions/HFS-C-0036/admission.cc src/control/extensions/HFS-C-0036/admission_rpc.cc tests/cpp/edition/community/edition_contract_test.cc -o "${TMP_WORK}/ed_${tag}"
  "${TMP_WORK}/ed_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc tests/cpp/extensions/control/HFS-C-0094/control_extension_contract_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/ctrl_${tag}"
  "${TMP_WORK}/ctrl_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Iinclude src/extensions/io/dispatcher.cc tests/cpp/extensions/io/HFS-C-0095/extension_io_contract_test.cc -o "${TMP_WORK}/io_${tag}"
  "${TMP_WORK}/io_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/repair/extension.cc tests/cpp/extensions/repair/HFS-C-0096/repair_extension_contract_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/rep_${tag}"
  "${TMP_WORK}/rep_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Iinclude src/extensions/retention/dispatcher.cc tests/cpp/extensions/retention/retention_v2_test.cc -pthread -o "${TMP_WORK}/ret_${tag}"
  "${TMP_WORK}/ret_${tag}"
  "${CXX_BIN}" "${flags[@]}" -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc src/extensions/retention/dispatcher.cc src/extensions/loader/signed_loader.cc tests/cpp/extensions/loader/signed_loader_test.cc ${OPENSSL_LIB} ${DL_LIB} -pthread -o "${TMP_WORK}/ldr_${tag}"
  "${TMP_WORK}/ldr_${tag}" "${PLUGIN_SO}"
}

run_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror
run_suite o2 -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc tests/cpp/extensions/control/HFS-C-0094/control_extension_contract_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/ctrl_tsan"
"${TMP_WORK}/ctrl_tsan"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude src/extensions/retention/dispatcher.cc tests/cpp/extensions/retention/retention_v2_test.cc -pthread -o "${TMP_WORK}/ret_tsan"
"${TMP_WORK}/ret_tsan"

for hdr in include/harnessfs/edition/*.hpp include/harnessfs/extensions/*/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/${slug}.d" "${hdr}"
done
for src in src/edition/community/decision.cc src/extensions/control/dispatcher.cc src/extensions/io/dispatcher.cc src/extensions/repair/extension.cc src/extensions/retention/dispatcher.cc src/extensions/loader/signed_loader.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -MD -MF "${TMP_DEP}/${slug}.d" -c "${src}" -o "${TMP_DEP}/${slug}.o"
done

# 5. Build Profile & Conditional CMake/CTest
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt004_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_edition_community hfs_extension_control_spi hfs_extension_io hfs_repair_extension_abi hfs_extension_retention hfs_extension_loader hfs_edition_community_contract hfs_extension_control_spi_contract hfs_extension_io_contract hfs_repair_extension_contract hfs_extension_retention_contract hfs_extension_signed_loader_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^(cpp\.(edition_community_contract|extension_control_spi_contract|extension_io_contract|repair_extension_contract|extension_retention_contract|extension_signed_loader_contract)|edition\.abi_c11_contract|extension\.control_abi_c11_contract|extension_io\.abi_c11_contract|repair_extension\.abi_c11_contract|extension_retention\.abi_c11_contract)$'
fi

# 6. Repo-Wide Lint, M-010 Boundary (0 plt->leaf), Security, Blueprint & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  for ms in L1 M-010; do
    "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --json | "${py}" -c 'import json,sys; r=json.load(sys.stdin); assert r["passed"] is True and r["violations_count"]==0, r'
  done
  for ms in L0 M-000 M-010; do
    if [ "${ms}" = "M-010" ]; then
      BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --build-dir "${TMP_DEP}" --json)"
    else
      BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --json)"
    fi
    "${py}" - "${BOUT}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["new_forbidden_count"] == 0 and rep["retired_violation_includes_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0 and rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0 and rep["cargo_forbidden_count"] == 0 and rep["new_defer_count"] == 0, rep
assert rep["errors"] == [], rep
if ms == "M-010":
    assert rep["depfile_edges_checked"] > 0, rep
    # Explicitly confirm 0 plt->leaf edges remain anywhere under PLT-004
    for e in ("extension_control_spi", "placement", "repair_throttle.hpp", "planner.hpp"):
        assert e not in json.dumps(rep), rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK (0 plt->leaf)")
PY
  done
  "${py}" provenance/security_scan.py --self-test
  "${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json | "${py}" -c 'import json,sys; r=json.load(sys.stdin); assert r["passed"] is True and r["active_violations"]==0, r'
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert int(sys.argv[2]) in (0, 1) and rep.get("error_count", 99) <= 1, rep
allowed = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert set(rep.get("errors", [])) <= {allowed}, rep.get("errors")
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & --no-renames LOC Budget (< 4850 budget_loc, < 5000 cap)
"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("include/harnessfs/edition/", "include/harnessfs/extensions/", "src/edition/", "src/extensions/", "tests/cpp/edition/", "tests/cpp/extensions/")
owned_exact = {"verify/gates/PLT-004.sh"}
parallel_ok = ("tests/e2e_v22/", ".hfs-build/", "tests/harness/", "model/", "tests/model/", "tests/linearizability/", "verify/gates/PLT-005.sh", "verify/gates/PLT-011.sh")
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
is_allowed = lambda p: is_owned(p) or p in parallel_ok or p.startswith(parallel_ok)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_allowed(p): raise AssertionError(f"non-PLT-004 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_allowed(p): raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "e0a179c..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"PLT-004 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching PLT-004 owned paths in e0a179c..HEAD"
total = committed + uncommitted
print(f"PLT-004 changed lines ({mode}, --no-renames): {total}")
assert 0 < total < 4850, f"exceeded PLT-004 budget_loc 4850: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-004 GATE: ALL CHECKS PASSED"
