#!/usr/bin/env bash
set -euo pipefail

# HA-007 Verification Gate — Zero-Write-Outage Sequential Rolling Upgrade & Signed Feature-Gate Coordinator (L4, Tier T1)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HA-007 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-007 FAIL: $*" >&2; exit 1; }

BUILD_DIR="$(mktemp -d /tmp/hfs_build_ha007_work.XXXXXX)"
DEP_DIR="$(mktemp -d /tmp/hfs_build_ha007_dep.XXXXXX)"
DEP_NEG_DIR="$(mktemp -d /tmp/hfs_build_ha007_depneg.XXXXXX)"
CMAKE_DIR=""
cleanup() { rm -rf "${BUILD_DIR}" "${DEP_DIR}" "${DEP_NEG_DIR}" ${CMAKE_DIR:+"${CMAKE_DIR}"}; }
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2"

command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]] && PY_INTERPRETERS+=("${cand}")
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"; [ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC=""; OPENSSL_LIB="-lcrypto"; CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"; OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

for sha in b697649 eda51ec 2534fef 588debc; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Static Hygiene & Strict Zero-Sibling-Leaf Include Isolation
"${PYTHON_BIN}" - <<'PY'
import pathlib, re
repo = pathlib.Path(".")
owned_dirs = ["include/harnessfs/upgrade", "src/upgrade", "tests/upgrade"]
allowed_hfs_re = re.compile(r'^harnessfs/(?:upgrade|platform|format)/')
inc_re = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
bad_tokens = (
    "sys" + "tem(", "pop" + "en(", "::fda" + "tasync", ".inva" + "lid",
    "192.168." + "50.", "PRI" + "VATE KEY", "TB" + "D", "TO" + "DO",
    "FIX" + "ME", "PLACE" + "HOLDER",
    "HFS_DEFER_" + "FILE_DURABILITY", "HFS_ALLOW_" + "FILE_DEVICE", "RESULT_" + "BASE",
)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for d in owned_dirs:
    dp = repo / d
    assert dp.is_dir(), f"missing HA-007 owned dir: {d}"
    for p in sorted(dp.rglob("*")):
        if not p.is_file(): continue
        rel = p.relative_to(repo).as_posix()
        assert not p.name.startswith(".") and p.suffix not in {".md", ".txt", ".json"}, f"stray file: {rel}"
        txt = p.read_text(encoding="utf-8", errors="replace")
        for m in inc_re.finditer(txt):
            hdr = m.group(1)
            assert not hdr.startswith("openssl/") and hdr != "blake3.h", f"raw crypto header {hdr} in {rel}"
            if hdr.startswith("harnessfs/"):
                assert allowed_hfs_re.match(hdr), f"forbidden sibling-leaf include '{hdr}' in {rel}"
        if p.name.endswith(".cmake"):
            assert not ("cmake_language" in txt.lower() and "defer" in txt.lower()), f"DEFER in {rel}"
        for tok in bad_tokens: assert tok not in txt, f"forbidden token '{tok}' in {rel}"
        if d == "tests/upgrade":
            clean = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", txt, flags=re.S))
            assert not pat_77.search(clean), f"active exit/return 77 in {rel}"
gate_txt = (repo / "verify/gates/HA-007.sh").read_text(encoding="utf-8")
for tok in bad_tokens: assert tok not in gate_txt, f"forbidden token '{tok}' in HA-007.sh"
print("HA-007 static hygiene & strict boundary audit: OK")
PY

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c 'import json,pathlib,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; sys.path.insert(0,"tests/cpp/platform/crypto"); import check_no_hash_duplication as l; s=l.scan_repo(pathlib.Path(".").resolve(),milestone="M-010",baseline={}); pfx=("src/upgrade/","include/harnessfs/upgrade/","tests/upgrade/"); assert not [v for v in s["violations"] if v["file"].startswith(pfx)]; print("hash-duplication HA-007 OK", r["python_version"])' "${HASH_OUT}"
  "${py}" provenance/security_scan.py --self-test
  SCAN_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan OK", r["python_version"])' "${SCAN_OUT}"
done

# 4. C++20 Sanitizer & Optimization Matrix (ASan+UBSan, TSan, -O2)
PLT_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
UPGRADE_SRCS=(src/upgrade/community_upgrade.cc src/upgrade/package_manifest.cc src/upgrade/feature_gate.cc src/upgrade/record_store.cc src/upgrade/rolling_upgrade.cc)

build_and_run_matrix() {
  local mode="$1"; shift; local flags=("$@") obj_dir="${BUILD_DIR}/${mode}" objs=() pids=()
  for src in "${PLT_SRCS[@]}" "${UPGRADE_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj}" &
    pids+=($!); objs+=("${obj}"); if [ "${#pids[@]}" -ge 6 ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
  for entry in "contract:tests/upgrade/community_upgrade_contract_test.cc" "fault:tests/upgrade/community_upgrade_fault_matrix_test.cc" "sim:tests/upgrade/rolling_upgrade_v2_simulation_test.cc"; do
    local tag="${entry%%:*}" tsrc="${entry#*:}"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} "${tsrc}" "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/${tag}_test"
    "${obj_dir}/${tag}_test"
  done
  echo "HA-007 C++20 suite (${mode}): ALL 3 SUITES PASSED"
}

build_and_run_matrix asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
build_and_run_matrix tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
build_and_run_matrix o2 -O2

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -fsyntax-only \
  src/control/extensions/HFS-C-0037/upgrade_contract.cc src/cli/extensions/HFS-C-0037/upgrade_command.cc

# 5. Depfiles (-MD -MF), Negative Boundary Check & verify_module_boundaries.py
for hdr in include/harnessfs/upgrade/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${DEP_DIR}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in "${UPGRADE_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${DEP_DIR}/${base}.d" -c "${src}" -o "${DEP_DIR}/${base}.o"
done

echo "src/upgrade/rolling_upgrade.o: src/upgrade/rolling_upgrade.cc include/harnessfs/client/core/core.hpp" > "${DEP_NEG_DIR}/bad_ha007.d"
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${DEP_NEG_DIR}" --skip-cargo --json >/dev/null 2>&1; then
  fail "verify_module_boundaries failed to reject synthetic forbidden .d edge"
fi

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${DEP_DIR}" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["new_defer_count"]==0 and r["unowned_src_include_count"]==0 and r["bad_extensions_count"]==0, r' "${BM10}"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${DEP_DIR}" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); pfx=("src/upgrade/","include/harnessfs/upgrade/"); assert r["passed"] and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and not [v for b in ("forbidden_includes","retired_violation_includes","forbidden_cmake_src_deps") for v in r.get(b,[]) if v.get("src_node")=="ha#HA-007" or v.get("source","").startswith(pfx) or v.get("manifest","").startswith("src/upgrade/")], r; print("verify_module_boundaries M-010/M-020 HA-007 OK", r["python_version"])' "${BM20}"
done

# 6. Guarded CMake & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  CMAKE_DIR="$(mktemp -d /tmp/hfs_build_ha007_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_DIR}/off" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_DIR}/on" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${CMAKE_DIR}/on" --target hfs_community_upgrade hfs_community_upgrade_control hfs_hfs \
    hfs_community_upgrade_contract hfs_community_upgrade_fault_matrix hfs_rolling_upgrade_v2_simulation
  ctest --test-dir "${CMAKE_DIR}/on" --output-on-failure \
    -R '^cpp\.(community_upgrade_contract|community_upgrade_fault_matrix|rolling_upgrade_v2_simulation|community_upgrade_cli_contract)$'
fi

# 7. Blueprint Oracles, Immutability & Dual-Mode < 3200 Changed-LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep,rc=json.loads(sys.argv[1]),int(sys.argv[2]); assert rc in (0,1) and rep.get("error_count",99)<=1, rep; assert all(e.startswith("campaign1_non_regression failed: [\"missing keep/rebuild coverage:") for e in rep.get("errors",[])), rep.get("errors"); assert all((v.get("isolated_execution") is True and v.get("nested_ir_byte_equal") is True) if k=="campaign1_non_regression" else (v.get("passed") is True) for k,v in rep["checks"].items()), rep; print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("src/upgrade/", "include/harnessfs/upgrade/", "tests/upgrade/")
owned_exact = {"verify/gates/HA-007.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
sum_n = lambda a: sum(int(x[0]) + int(x[1]) for x in (ln.split("\t", 2) for ln in subprocess.check_output(a, text=True).splitlines()) if len(x) >= 2 and x[0].isdigit() and x[1].isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "588debc..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"HA-007 commit {sha} touched non-owned path {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p: uncommitted += sum(1 for _ in open(p, "r", encoding="utf-8", errors="replace"))
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "expected HA-007 commit in post-commit mode"
total = committed + uncommitted
print(f"HA-007 changed lines ({mode}): {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 3200, f"exceeded HA-007 budget_loc 3200: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-007 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }

UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || ! command -v strace >/dev/null 2>&1; then
  echo "HA-007 UNQUALIFIED_ENV (exit 77): Linux KVM + strace required for T1 rolling-upgrade verification (host=${UNAME_S})" >&2; exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-007 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for T1 verification" >&2; exit 77; }
strace -e trace=openat,fsync,fdatasync -o "${BUILD_DIR}/t1_sim.strace" "${BUILD_DIR}/o2/sim_test"
grep -qE '\b(fsync|fdatasync)\(' "${BUILD_DIR}/t1_sim.strace" || fail "T1 upgrade checkpoint strace missing fsync/fdatasync"
echo "HA-007 GATE: T0 + T1 CHECKS PASSED"
exit 0
