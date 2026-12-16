#!/usr/bin/env bash
set -euo pipefail

# HRAID-006 Verification Gate — Hot-Log to Cold-Hypercube Batching, HFPC Packed Container Liveness & 3-Layer Durability Honesty (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HRAID-006 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HRAID-006 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_hraid0608"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/bin" "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg" "${BUILD_DIR}/cmake"

command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"
PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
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
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC_ARGS=(); OPENSSL_LIB_ARGS=(-lcrypto); CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

ISAL_CXXFLAGS=(); ISAL_LDFLAGS=()
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists "libisal >= 2.31.0" "libisal < 3.0"; then
  # shellcheck disable=SC2206
  ISAL_CXXFLAGS=(-DHFS_HAS_LIBISAL=1 $(pkg-config --cflags libisal))
  # shellcheck disable=SC2206
  ISAL_LDFLAGS=($(pkg-config --libs libisal))
fi

# 1. Static Hygiene, Module Boundary & Zero-77 Audit
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/platform/wal/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/raid/coldify/ src/raid/coldify/ tests/cpp/raid/coldify/; then
  fail "forbidden sibling-leaf or private system/crypto include in HRAID-006"
fi
if find include/harnessfs/raid/coldify src/raid/coldify tests/cpp/raid/coldify -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under HRAID-006 directories"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/raid/coldify/hfs-module.cmake tests/cpp/raid/coldify/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in HRAID-006 CMake manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"; TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" include/harnessfs/raid/coldify/ src/raid/coldify/ tests/cpp/raid/coldify/ verify/gates/HRAID-006.sh; then
    fail "forbidden token matched '${pat}' in HRAID-006 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/HRAID-006.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in HRAID-006.sh"
for p in pathlib.Path("tests/cpp/raid/coldify").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
PY

# 2. C++20 Sanitizer & Optimization Matrix (ASan+UBSan, TSan, -O2)
PLATFORM_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
)
RAID_PREREQ_SRCS=(
  src/raid/geometry/product_geometry.cc
  src/raid/geometry/edition_policy.cc
  src/raid/codec/axis_matrix_v22.cc
  src/raid/codec/product_erasure_codec.cc
  src/raid/repair/peeling_and_residual_decoder.cc
  src/raid/repair/repair_scheduler.cc
  src/raid/layout/merkle_trees.cc
  src/raid/layout/packed_container.cc
  src/raid/layout/stripe_layout_and_receipts.cc
  src/raid/placement/domain_occupancy_verifier.cc
  src/raid/placement/orthogonal_placement_resolver.cc
)
HRAID006_SRCS=(
  src/raid/coldify/durability_and_wa_telemetry.cc
  src/raid/coldify/hfpc_liveness_tracker.cc
  src/raid/coldify/hot_to_cold_coalescer.cc
)

DL_ARGS=()
if [ "$(uname -s)" = "Linux" ]; then
  DL_ARGS=(-ldl)
fi

run_hraid006_bin() {
  local tag="$1"; shift
  "${CXX_BIN}" -std=c++20 "$@" -Wall -Wextra -Wpedantic -Werror -Iinclude \
    ${OPENSSL_INC_ARGS[@]+"${OPENSSL_INC_ARGS[@]}"} ${ISAL_CXXFLAGS[@]+"${ISAL_CXXFLAGS[@]}"} \
    "${PLATFORM_SRCS[@]}" "${RAID_PREREQ_SRCS[@]}" "${HRAID006_SRCS[@]}" \
    tests/cpp/raid/coldify/coldify_and_durability_test.cc \
    "${OPENSSL_LIB_ARGS[@]}" ${ISAL_LDFLAGS[@]+"${ISAL_LDFLAGS[@]}"} ${DL_ARGS[@]+"${DL_ARGS[@]}"} -pthread \
    -o "${BUILD_DIR}/bin/hraid006_${tag}"
  "${BUILD_DIR}/bin/hraid006_${tag}"
}

run_hraid006_bin asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_hraid006_bin tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_hraid006_bin o2 -O2

# 3. Compiler Depfiles, Boundary Audit (+ Negative Sibling-Leaf Test) & CMake Build
for hdr in include/harnessfs/raid/coldify/*.hpp; do
  tag="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/${tag}.d" "${hdr}"
done
for src in "${HRAID006_SRCS[@]}"; do
  tag="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    ${OPENSSL_INC_ARGS[@]+"${OPENSSL_INC_ARGS[@]}"} \
    -MD -MF "${BUILD_DIR}/dep/${tag}.d" -c "${src}" -o "${BUILD_DIR}/dep/${tag}.o"
done

cat > "${BUILD_DIR}/dep_neg/forbidden_legacy_codec.d" <<'EOF'
src/raid/coldify/hot_to_cold_coalescer.o: src/raid/coldify/hot_to_cold_coalescer.cc include/harnessfs/codec/codec.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${BUILD_DIR}/dep_neg" --skip-cargo --json >/dev/null 2>&1; then
  fail "negative boundary test failed to reject forbidden include/harnessfs/codec/codec.hpp edge"
fi

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}
  cmake --build "${BUILD_DIR}/cmake" --target hfs_raid_coldify hfs_raid_coldify_test
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.raid_coldify_test$'
fi

# 4. Hash-Duplication Lint, Module Boundaries & Security Scan across Python Interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
hits = [v for v in rep.get("violations", []) if v.get("file", "").startswith(("include/harnessfs/raid/coldify/", "src/raid/coldify/"))]
assert not hits, f"HRAID-006 hash-duplication violations: {hits}"
print(f"check_no_hash_duplication --milestone M-010 (Python {rep['python_version']}): OK (HRAID-006 hits=0)")
PY

  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${DEP_OUT}" "${BOUT}" <<'PY'
import json, sys
dep_rep, rep = json.loads(sys.argv[1]), json.loads(sys.argv[2])
for r in (dep_rep, rep):
    assert r["passed"] is True and r["new_forbidden_count"] == 0 and r["new_forbidden_cmake_count"] == 0 and r["unowned_src_include_count"] == 0 and r["bad_extensions_count"] == 0, r
assert dep_rep["depfile_edges_checked"] > 0, dep_rep
print(f"verify_module_boundaries (Python {rep['python_version']}): OK (depfile_edges={dep_rep['depfile_edges_checked']})")
PY

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 5. b3ehive Blueprint & Budget Validation
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("include/harnessfs/raid/coldify/", "src/raid/coldify/", "tests/cpp/raid/coldify/")
owned_exact = {"verify/gates/HRAID-006.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"HRAID-006 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching HRAID-006 owned paths"
total = committed + uncommitted
print(f"HRAID-006 changed lines ({mode}): {total}")
assert 0 < total < 3800, f"exceeded HRAID-006 budget_loc 3800: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "HRAID-006 GATE: ALL CHECKS PASSED"
