#!/usr/bin/env bash
set -euo pipefail
T0_ONLY=0
for arg in "$@"; do case "${arg}" in --t0-only) T0_ONLY=1 ;; *) echo "HA-006 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;; esac; done
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-006 FAIL: $*" >&2; exit 1; }
BUILD_DIR="/tmp/hfs_build_HA-006"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"; mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep" "${BUILD_DIR}/depneg"

command -v git >/dev/null 2>&1 || fail "git required"
PYTHON_BIN="$(command -v python3 || true)"; [ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]] && PY_INTERPRETERS+=("${cand}"); done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"; [ -n "${CXX_BIN}" ] || fail "C++20 compiler required"
B3EHIVE_BIN="$(command -v b3ehive || true)"; [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"; [ -n "${B3EHIVE_BIN}" ] || fail "b3ehive required"
for sha in b697649 eda51ec 588debc; do git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} not ancestor"; done
OPENSSL_INC=""; OPENSSL_LIB="-lcrypto"
[ -d "/opt/homebrew/opt/openssl@3/include" ] && { OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"; }

OWNED_ALL=(include/harnessfs/restore/backup_restore.hpp src/restore/backup_restore tools/disaster_recovery tests/disaster_recovery/restore)
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(backup|raft|store|locator|distributed|one_host|gc|rebalance|repair|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${FORBIDDEN_LEAF_RE}" "${OWNED_ALL[@]}" && fail "forbidden sibling-leaf include (including backup)" || true
grep -rnE "::""fdatasync" "${OWNED_ALL[@]}" && fail "unportable ::fdatasync" || true
find src/restore/backup_restore tools/disaster_recovery tests/disaster_recovery/restore -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden doc/json/dotfile" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/restore/backup_restore/hfs-module.cmake tools/disaster_recovery/hfs-module.cmake tests/disaster_recovery/restore/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true
for pat in "sys""tem[[:space:]]*\(" "po""pen[[:space:]]*\(" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "\.in""valid\b" "192\.168\.50\." "BEGIN[[:space:]A-Z]*PRIVATE KEY" "\bT""BD\b" "\bTO""DO\b" "\bFIX""ME\b" "\bPLACE""HOLDER\b"; do
  grep -rnE "${pat}" "${OWNED_ALL[@]}" verify/gates/HA-006.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import re; from pathlib import Path
pat = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for p in Path("tests/disaster_recovery/restore").rglob("*"):
    if p.is_file(): assert not pat.search(re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))), f"active 77 in {p}"
PY

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c 'import json,pathlib,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; sys.path.insert(0,"tests/cpp/platform/crypto"); import check_no_hash_duplication as l; raw=l.scan_repo(pathlib.Path(".").resolve(),milestone="M-010",baseline={}); pfx=("src/restore/backup_restore/","include/harnessfs/restore/backup_restore.hpp","tools/disaster_recovery/","tests/disaster_recovery/restore/"); assert not [v for v in raw["violations"] if v["file"].startswith(pfx) or v["file"] in pfx]; print("hash-duplication HA-006 OK",r["python_version"])' "${LINT_M010}"
done

PLT_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/checkpoint.cc src/platform/wal/superblock.cc src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
HA006_SRCS=(src/restore/backup_restore/backup_restore.cc)

build_and_run_suite() {
  local mode="$1" extra_flags="$2" obj_dir="${BUILD_DIR}/${1}" objs=() pids=()
  for src in "${PLT_SRCS[@]}" "${HA006_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj}" &
    pids+=($!); objs+=("${obj}"); if [ "${#pids[@]}" -ge 6 ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} tests/disaster_recovery/restore/restore_contract_test.cc "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/restore_test"
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} tools/disaster_recovery/runner.cc "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/dr_runner"
  local silent_out
  silent_out="$("${obj_dir}/restore_test")"
  [ -z "${silent_out}" ] || fail "restore_test emitted unexpected stdout without --verbose"
  "${obj_dir}/restore_test" --verbose
  "${obj_dir}/dr_runner" --backup-completed 1000 --disaster-declared 4600 --restore-started 4700 --serving 5000 --maximum-schedule-gap 86400 >/dev/null
  "${obj_dir}/dr_runner" --backup-completed 1000 --disaster-declared 87401 --restore-started 87500 --serving 88000 --maximum-schedule-gap 86401 --acknowledge-rpo-breach >/dev/null
  local fx_meta src_hex sig_id pub_hex
  fx_meta="$("${obj_dir}/restore_test" --write-fixture "${obj_dir}/fx_repo")"
  read -r src_hex sig_id pub_hex <<< "${fx_meta}"
  "${obj_dir}/dr_runner" --execute-restore --repository "${obj_dir}/fx_repo" --target-dir "${obj_dir}/fx_target" --topology 3 --source-cluster "${src_hex}" --trust-signer "${sig_id}" --trust-pubkey "${pub_hex}" --acknowledge-rpo-breach >/dev/null
  echo "HA-006 suite (${mode}): PASSED"
}

build_and_run_suite asan "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
build_and_run_suite tsan "-O1 -g -fsanitize=thread -fno-omit-frame-pointer"
build_and_run_suite o2 "-O2"

# shellcheck disable=SC2086
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude ${OPENSSL_INC} -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/backup_restore_hpp.d" include/harnessfs/restore/backup_restore.hpp
# shellcheck disable=SC2086
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -MD -MF "${BUILD_DIR}/dep/backup_restore_cc.d" -c src/restore/backup_restore/backup_restore.cc -o "${BUILD_DIR}/dep/backup_restore.o"

echo "src/restore/backup_restore/backup_restore.o: src/restore/backup_restore/backup_restore.cc include/harnessfs/client/core/core.hpp" > "${BUILD_DIR}/depneg/bad_ha006.d"
"${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1 && fail "failed to reject synthetic forbidden .d edge" || true

if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=(); [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_restore_backup hfs_disaster_recovery_runner hfs_disaster_restore_contract hfs_hfs
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.(disaster_restore_contract|disaster_restore_cli_contract)$'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["bad_extensions_count"]==0, r' "${BM10}"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0, r' "${BM20}"
  BM40="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-040 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); pfx=("src/restore/backup_restore/","include/harnessfs/restore/backup_restore.hpp","tools/disaster_recovery/"); mods={"restore_backup","disaster_recovery_runner","disaster_restore_contract"}; assert r.get("depfile_edges_checked",0)>0 and r.get("new_forbidden_count",0)==0 and r.get("new_forbidden_cmake_count",0)==0 and r.get("unowned_src_include_count",0)==0, r; [(_ for _ in ()).throw(AssertionError((b,v))) for b in ("forbidden_includes","retired_violation_includes","forbidden_cmake_src_deps") for v in r.get(b,[]) if v.get("src_node")=="ha#HA-006" or v.get("source","").startswith(pfx) or v.get("source","") in pfx or v.get("manifest","").startswith(pfx) or v.get("module") in mods]; assert not [e for e in r.get("errors",[]) if any(t in e for t in ("ha#HA-006","src/restore/backup_restore/","backup_restore.hpp","restore_backup"))], r.get("errors"); print("verify_module_boundaries M-010/M-020/M-040 HA-006 OK", r["python_version"])' "${BM40}"
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone M-020 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan M-020 OK", r["python_version"])' "${SOUT}"
done

V22_RC=0; V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep=json.loads(sys.argv[1]); rc=int(sys.argv[2]); allowed={"campaign1_non_regression failed: [\"missing keep/rebuild coverage: src=[\x27platform\x27], extra=[]\"]","campaign1_non_regression failed: [\"missing keep/rebuild coverage: src=[\x27platform\x27, \x27versioning\x27], extra=[]\"]"}; assert rc in (0,1) and set(rep.get("errors",[]))<=allowed, rep.get("errors"); assert all(v.get("passed") is True for k,v in rep["checks"].items() if k!="campaign1_non_regression"); print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
base_sha = "588debcd532bc12f64e521267bb2cf3a6c2cd8d9"
pfx = ("src/restore/backup_restore/", "tools/disaster_recovery/", "tests/disaster_recovery/restore/")
exact = {"include/harnessfs/restore/backup_restore.hpp", "verify/gates/HA-006.sh"}
is_owned = lambda p: p in exact or p.startswith(pfx)
sum_n = lambda a: sum(int(x.split("\t")[0]) + int(x.split("\t")[1]) for x in subprocess.check_output(a, text=True).splitlines() if len(x.split("\t")) >= 2 and x.split("\t")[0].isdigit())
shas = [c for c in subprocess.check_output(["git", "log", "--format=%H", f"{base_sha}..HEAD", "--", *pfx, *exact], text=True).splitlines() if c]
for sha in shas:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"HA-006 commit {sha} touched non-owned path {p}")
committed = sum(sum_n(["git", "show", "--no-renames", "--numstat", "--format=", s, "--", *pfx, *exact]) for s in shas)
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *pfx, *exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *pfx, *exact], text=True).splitlines():
    if is_owned(p): uncommitted += sum(1 for _ in open(p, encoding="utf-8", errors="replace"))
total = committed + uncommitted
print(f"HA-006 changed lines: {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 3500, f"exceeded HA-006 budget_loc 3500: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-006 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }
UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || ! command -v dmsetup >/dev/null 2>&1 || ! command -v strace >/dev/null 2>&1; then
  echo "HA-006 UNQUALIFIED_ENV (exit 77): Linux KVM + dmsetup + strace required for T1 verification (host=${UNAME_S})" >&2; exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-006 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for T1 verification" >&2; exit 77; }
dmsetup version >/dev/null
strace -e trace=openat,rename,fsync,fdatasync -o "${BUILD_DIR}/t1_restore.strace" "${BUILD_DIR}/o2/restore_test"
grep -qE '\b(fsync|fdatasync)\(' "${BUILD_DIR}/t1_restore.strace" || fail "T1 restore strace missing fsync/fdatasync"
echo "HA-006 GATE: T0 + T1 CHECKS PASSED"
exit 0
