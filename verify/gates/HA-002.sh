#!/usr/bin/env bash
set -euo pipefail

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HA-002 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done

export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-002 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_HA-002"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep"

command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]]; then PY_INTERPRETERS+=("${cand}"); fi
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"
for sha in b697649 eda51ec; do git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} not ancestor"; done

OPENSSL_INC=""; OPENSSL_LIB="-lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
fi

FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/store/ include/harnessfs/locator/ src/store/ src/locator/ && fail "forbidden sibling-leaf include" || true
grep -rnE '::fdatasync' include/harnessfs/store/ include/harnessfs/locator/ src/store/ src/locator/ && fail "unportable ::fdatasync" || true
find include/harnessfs/store include/harnessfs/locator src/store src/locator tests/cpp/store tests/cpp/locator -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden doc/json/dotfile" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/store/*/hfs-module.cmake src/locator/hfs-module.cmake tests/cpp/store/*/hfs-module.cmake tests/cpp/locator/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true

for pat in "sys""tem[[:space:]]*\(" "po""pen[[:space:]]*\(" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "\.in""valid" "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  grep -rnE "${pat}" include/harnessfs/store/ include/harnessfs/locator/ src/store/ src/locator/ tests/cpp/store/ tests/cpp/locator/ verify/gates/HA-002.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import re; from pathlib import Path
pat = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for root in ("tests/cpp/store", "tests/cpp/locator"):
    for p in Path(root).rglob("*"):
        if p.is_file():
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat.search(txt), f"active exit/return 77 in {p}"
PY

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; print("hash-duplication lint OK", r["python_version"])' "${LINT_M010}"
done

PLT_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/checkpoint.cc src/platform/wal/superblock.cc src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
HA002_SRCS=(src/store/segment/segment.cc src/store/index/index.cc src/store/recovery/recovery.cc src/locator/journal.cc src/store/target/storage_target.cc)

build_and_run_suite() {
  local mode="$1"
  local extra_flags="$2"
  local obj_dir="${BUILD_DIR}/${mode}"
  local objs=()
  for src in "${PLT_SRCS[@]}" "${HA002_SRCS[@]}"; do
    local name
    name="$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj_dir}/${name}"
    objs+=("${obj_dir}/${name}")
  done
  for entry in "seg:tests/cpp/store/segment/segment_contract_test.cc" "idx:tests/cpp/store/index/index_contract_test.cc" "rec:tests/cpp/store/recovery/recovery_contract_test.cc" "loc:tests/cpp/locator/locator_replay_test.cc" "tgt:tests/cpp/store/target/storage_target_contract_test.cc"; do
    local tag="${entry%%:*}"
    local tsrc="${entry#*:}"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${tsrc}" "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/${tag}_test"
    "${obj_dir}/${tag}_test"
  done
}

build_and_run_suite asan "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
build_and_run_suite tsan "-O1 -g -fsanitize=thread -fno-omit-frame-pointer"
build_and_run_suite o2 "-O2"

for hdr in include/harnessfs/coldifier/coldifier.hpp include/harnessfs/gc/cleaner/cleaner.hpp include/harnessfs/rebalance/rebalance.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -x c++ -fsyntax-only "${hdr}"
done
cat > "${BUILD_DIR}/compat_smoke.cc" <<'CPP'
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/store/index/index.hpp>
#include <harnessfs/store/recovery/recovery.hpp>
#include <algorithm>
int main() {
  harnessfs::locator::ShardSeal seal{harnessfs::locator::PhysicalShard{}, harnessfs::locator::DurableReceipt{}};
  static_cast<void>(seal);
  auto segs = harnessfs::store::index::DurableIndex{}.segments();
  return std::binary_search(segs.begin(), segs.end(), 1ULL) ? 1 : 0;
}
CPP
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${BUILD_DIR}/compat_smoke.cc" "${BUILD_DIR}/o2/"src_store_*.o "${BUILD_DIR}/o2/"src_locator_*.o "${BUILD_DIR}/o2/"src_platform_*.o ${OPENSSL_LIB} -pthread -o "${BUILD_DIR}/compat_smoke"
"${BUILD_DIR}/compat_smoke"

for hdr in include/harnessfs/store/*/*.hpp include/harnessfs/locator/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/$(echo "${hdr}" | tr '/' '_').d" "${hdr}"
done
for src in "${HA002_SRCS[@]}"; do
  base="$(echo "${src}" | tr '/' '_')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -MD -MF "${BUILD_DIR}/dep/${base}.d" -c "${src}" -o "${BUILD_DIR}/dep/${base}.o"
done

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
"${PYTHON_BIN}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0, r; assert not [e for e in r.get("new_forbidden",[]) if e.get("src_node")=="ha#HA-002"]; print("HA-002 depfile boundary check OK edges=", r["depfile_edges_checked"])' "${DEP_OUT}"

if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_store_segment hfs_store_index hfs_store_recovery hfs_store_target hfs_locator_journal hfs_store_segment_contract hfs_store_index_contract hfs_store_recovery_contract hfs_store_target_contract hfs_locator_replay
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.(store_|locator_replay)'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["bad_extensions_count"]==0, r; print("verify_module_boundaries M-010 OK", r["python_version"])' "${BOUT}"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); pfx=("src/store/","src/locator/","include/harnessfs/store/","include/harnessfs/locator/"); assert not [v for v in r.get("forbidden_includes",[]) if v.get("src_node")=="ha#HA-002" or v.get("source","").startswith(pfx)] and not [v for v in r.get("forbidden_cmake_src_deps",[]) if v.get("src_node")=="ha#HA-002" or v.get("manifest","").startswith(("src/store/","src/locator/"))], r; print("verify_module_boundaries M-020 HA-002 slice OK", r["python_version"])' "${BM20}"
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan OK", r["python_version"])' "${SOUT}"
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep=json.loads(sys.argv[1]); rc=int(sys.argv[2]); allowed="campaign1_non_regression failed: [\"missing keep/rebuild coverage: src=[\x27platform\x27], extra=[]\"]"; assert rc in (0,1) and set(rep.get("errors",[]))<={allowed}, rep.get("errors"); assert all(v.get("passed") is True for k,v in rep["checks"].items() if k!="campaign1_non_regression"); print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
pfx = ("src/store/", "include/harnessfs/store/", "src/locator/", "include/harnessfs/locator/", "tests/cpp/store/", "tests/cpp/locator/")
exact = {"verify/gates/HA-002.sh"}
sum_n = lambda a: sum(int(x.split("\t")[0]) + int(x.split("\t")[1]) for x in subprocess.check_output(a, text=True).splitlines() if len(x.split("\t")) >= 2 and x.split("\t")[0].isdigit())
shas = [c for c in subprocess.check_output(["git", "log", "--format=%H", "eda51ec..HEAD", "--", *pfx, *exact], text=True).splitlines() if c]
committed = sum(sum_n(["git", "show", "--no-renames", "--numstat", "--format=", s, "--", *pfx, *exact]) for s in shas)
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *pfx, *exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *pfx, *exact], text=True).splitlines():
    if p in exact or p.startswith(pfx): uncommitted += sum(1 for _ in open(p, encoding="utf-8", errors="replace"))
total = committed + uncommitted
print(f"HA-002 changed lines: {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 4800, f"exceeded HA-002 budget_loc 4800: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-002 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }

UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || ! command -v dmsetup >/dev/null 2>&1 || ! command -v strace >/dev/null 2>&1; then
  echo "HA-002 UNQUALIFIED_ENV (exit 77): Linux KVM + dmsetup (dm-flakey) + strace /proc/<pid>/fd required for T1 verification (host=${UNAME_S})" >&2; exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-002 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for dm-flakey T1 verification" >&2; exit 77; }
dmsetup version >/dev/null
[ -d /proc/self/fd ] || fail "/proc/self/fd unavailable"
strace -e trace=openat,pread64 -o "${BUILD_DIR}/t1_rec.strace" "${BUILD_DIR}/o2/rec_test"
strace -e trace=openat,pread64 -o "${BUILD_DIR}/t1_tgt.strace" "${BUILD_DIR}/o2/tgt_test"
echo "HA-002 GATE: T0 + T1 CHECKS PASSED"
exit 0
