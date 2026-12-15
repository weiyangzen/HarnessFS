#!/usr/bin/env bash
set -euo pipefail
T0_ONLY=0
for arg in "$@"; do case "${arg}" in --t0-only) T0_ONLY=1 ;; *) echo "HA-003 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;; esac; done
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-003 FAIL: $*" >&2; exit 1; }
BUILD_DIR="/tmp/hfs_build_HA-003"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"; mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep"

command -v git >/dev/null 2>&1 || fail "git required"
PYTHON_BIN="$(command -v python3 || true)"; [ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]] && PY_INTERPRETERS+=("${cand}"); done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"; [ -n "${CXX_BIN}" ] || fail "C++20 compiler required"
B3EHIVE_BIN="$(command -v b3ehive || true)"; [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"; [ -n "${B3EHIVE_BIN}" ] || fail "b3ehive required"
for sha in b697649 eda51ec 5c18eea 7370f91; do git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} not ancestor"; done
OPENSSL_INC=""; OPENSSL_LIB="-lssl -lcrypto"
[ -d "/opt/homebrew/opt/openssl@3/include" ] && { OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"; }

OWNED_CODE=(include/harnessfs/distributed include/harnessfs/one_host src/distributed src/one_host); OWNED_ALL=("${OWNED_CODE[@]}" tests/cpp/distributed tests/cpp/one_host)
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${FORBIDDEN_LEAF_RE}" "${OWNED_CODE[@]}" && fail "forbidden sibling-leaf include" || true
grep -rn "${TOK_DEFER}" include/ src/ tests/ tools/ && fail "forbidden ${TOK_DEFER}" || true
grep -rnE "::""fdatasync" "${OWNED_ALL[@]}" && fail "unportable raw fdatasync" || true
find "${OWNED_ALL[@]}" -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden doc/json/dotfile" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/distributed/*/hfs-module.cmake src/one_host/hfs-module.cmake tests/cpp/distributed/*/hfs-module.cmake tests/cpp/one_host/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true
for pat in "sys""tem[[:space:]]*\(" "po""pen[[:space:]]*\(" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "\.in""valid" "192\.168\.50\." "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  grep -rnE "${pat}" "${OWNED_ALL[@]}" verify/gates/HA-003.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import re; from pathlib import Path
pat = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for root in ("tests/cpp/distributed", "tests/cpp/one_host"):
    for p in Path(root).rglob("*"):
        if p.is_file(): assert not pat.search(re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))), f"active 77 in {p}"
for p in [*Path("src/distributed").rglob("*"), *Path("src/one_host").rglob("*"), *Path("include/harnessfs/distributed").rglob("*"), *Path("include/harnessfs/one_host").rglob("*")]:
    if p.is_file() and "linux/fs.h" in p.read_text(encoding="utf-8", errors="replace"):
        ls = p.read_text(encoding="utf-8").splitlines()
        for i, l in enumerate(ls):
            if "linux/fs.h" in l: assert i > 0 and "__linux__" in ls[i - 1], f"unguarded linux/fs.h in {p}:{i+1}"
PY

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r' "${LINT_M010}"
  "${py}" -c 'import pathlib,sys; sys.path.insert(0,"tests/cpp/platform/crypto"); import check_no_hash_duplication as l; r=l.scan_repo(pathlib.Path(".").resolve(),milestone="M-010",baseline={}); pfx=("src/distributed/","include/harnessfs/distributed/","src/one_host/","include/harnessfs/one_host/","tests/cpp/distributed/","tests/cpp/one_host/"); assert not [v for v in r["violations"] if v["file"].startswith(pfx)]; print("hash-duplication HA-003 lint OK",r["python_version"])'
done

SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/checkpoint.cc src/platform/wal/superblock.cc src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc src/codec/codec.cc src/codec/isa_l.cc src/codec/portable.cc src/codec/erasure_codec_port.cc src/placement/planner.cc src/placement/resolver.cc src/metrics/observability.cc src/security/ca/ca.cc src/session/session.cc src/capability/token/token.cc src/capability/authorization/authorization.cc src/rpc/version/version.cc src/rpc/frame/frame.cc src/rpc/service/service.cc src/rpc/tls/tls.cc src/rpc/tls/mtls_socket.cc src/rpc/transport/rpc_transport_port.cc src/store/segment/segment.cc src/store/index/index.cc src/store/recovery/recovery.cc src/locator/journal.cc src/store/target/storage_target.cc src/distributed/cold/cold.cc src/distributed/hot/hot.cc src/one_host/assembly.cc src/one_host/importer.cc)

build_and_run_suite() {
  local mode="$1" extra_flags="$2" obj_dir="${BUILD_DIR}/${1}" objs=() pids=()
  for src in "${SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj}" &
    pids+=($!); objs+=("${obj}"); if [ "${#pids[@]}" -ge 6 ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
  for entry in "cold:tests/cpp/distributed/cold/cold_contract_test.cc" "hot:tests/cpp/distributed/hot/hot_contract_test.cc" "one:tests/cpp/one_host/one_host_contract_test.cc"; do
    local tag="${entry%%:*}" tsrc="${entry#*:}"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${tsrc}" "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/${tag}_test"
    "${obj_dir}/${tag}_test"
  done
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} src/one_host/migrate_v01_to_v2_main.cc "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/migrate-v01-to-v2"
  "${obj_dir}/migrate-v01-to-v2" --help >/dev/null
  echo "HA-003 suite (${mode}): PASSED"
}

build_and_run_suite asan "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
build_and_run_suite tsan "-O1 -g -fsanitize=thread -fno-omit-frame-pointer"
build_and_run_suite o2 "-O2"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only src/distributed/cold/cold.cc src/distributed/hot/hot.cc
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -x c++ -fsyntax-only - <<'CPP'
#include <harnessfs/one_host/assembly.hpp>
int compat_check(harnessfs::one_host::Errc e) {
  (void)harnessfs::one_host::initialize("/tmp/n", "c"); (void)harnessfs::one_host::promote_serving("/tmp/n", "c");
  (void)harnessfs::one_host::inspect("/tmp/n", "c"); (void)harnessfs::one_host::open_model("/tmp/n", "c"); (void)harnessfs::one_host::to_string(e);
  switch (e) { case harnessfs::one_host::Errc::none: case harnessfs::one_host::Errc::invalid_argument: case harnessfs::one_host::Errc::not_found:
    case harnessfs::one_host::Errc::already_initialized: case harnessfs::one_host::Errc::not_serving: case harnessfs::one_host::Errc::busy:
    case harnessfs::one_host::Errc::corrupt: case harnessfs::one_host::Errc::resource_limit: case harnessfs::one_host::Errc::io_error: return 0; }
}
CPP
[ "$(uname -s)" != "Linux" ] || "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -fsyntax-only src/control/control.cc src/daemon/core/main.cc

for hdr in include/harnessfs/distributed/cold/*.hpp include/harnessfs/distributed/hot/*.hpp include/harnessfs/one_host/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/$(echo "${hdr}" | tr '/' '_').d" "${hdr}"
done
for src in src/distributed/cold/cold.cc src/distributed/hot/hot.cc src/one_host/assembly.cc src/one_host/importer.cc src/one_host/migrate_v01_to_v2_main.cc; do
  base="$(echo "${src}" | tr '/' '_')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -MD -MF "${BUILD_DIR}/dep/${base}.d" -c "${src}" -o "${BUILD_DIR}/dep/${base}.o"
done

if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=(); [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_distributed_cold hfs_distributed_hot hfs_one_host hfs_migrate_v01_to_v2 hfs_distributed_cold_contract hfs_distributed_hot_contract hfs_one_host_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.(distributed_cold_contract|distributed_hot_contract|one_host_contract)$'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0, r' "${BM10}"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); pfx=("src/distributed/","include/harnessfs/distributed/","src/one_host/","include/harnessfs/one_host/"); assert r["passed"] and not [v for v in r.get("forbidden_includes",[]) if v.get("src_node")=="ha#HA-003" or v.get("source","").startswith(pfx)] and not [v for v in r.get("forbidden_cmake_src_deps",[]) if v.get("src_node")=="ha#HA-003" or v.get("manifest","").startswith(("src/distributed/","src/one_host/"))], r; print("verify_module_boundaries M-010/M-020 HA-003 OK", r["python_version"])' "${BM20}"
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan OK", r["python_version"])' "${SOUT}"
done

V22_RC=0; V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep=json.loads(sys.argv[1]); rc=int(sys.argv[2]); allowed="campaign1_non_regression failed: [\"missing keep/rebuild coverage: src=[\x27platform\x27], extra=[]\"]"; assert rc in (0,1) and set(rep.get("errors",[]))<={allowed}, rep.get("errors"); assert all(v.get("passed") is True for k,v in rep["checks"].items() if k!="campaign1_non_regression"); print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
pfx = ("src/distributed/", "include/harnessfs/distributed/", "src/one_host/", "include/harnessfs/one_host/", "tests/cpp/distributed/", "tests/cpp/one_host/")
exact = {"verify/gates/HA-003.sh"}
is_owned = lambda p: p in exact or p.startswith(pfx)
sum_n = lambda a: sum(int(x.split("\t")[0]) + int(x.split("\t")[1]) for x in subprocess.check_output(a, text=True).splitlines() if len(x.split("\t")) >= 2 and x.split("\t")[0].isdigit())
shas = [c for c in subprocess.check_output(["git", "log", "--format=%H", "eda51ec..HEAD", "--", *pfx, *exact], text=True).splitlines() if c]
for sha in shas:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"HA-003 commit {sha} touched non-owned path {p}")
committed = sum(sum_n(["git", "show", "--no-renames", "--numstat", "--format=", s, "--", *pfx, *exact]) for s in shas)
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *pfx, *exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *pfx, *exact], text=True).splitlines():
    if p in exact or p.startswith(pfx): uncommitted += sum(1 for _ in open(p, encoding="utf-8", errors="replace"))
total = committed + uncommitted
print(f"HA-003 changed lines: {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 4600, f"exceeded HA-003 budget_loc 4600: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-003 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }
UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || ! command -v dmsetup >/dev/null 2>&1 || ! command -v strace >/dev/null 2>&1; then
  echo "HA-003 UNQUALIFIED_ENV (exit 77): Linux KVM + dmsetup + strace required for T1 verification (host=${UNAME_S})" >&2; exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-003 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for T1 verification" >&2; exit 77; }
dmsetup version >/dev/null
strace -e trace=openat,fsync,fdatasync -o "${BUILD_DIR}/t1_cold.strace" "${BUILD_DIR}/o2/cold_test"
strace -e trace=openat,fsync,fdatasync -o "${BUILD_DIR}/t1_one.strace" "${BUILD_DIR}/o2/one_test"
grep -qE '\bfdatasync\(' "${BUILD_DIR}/t1_cold.strace" || fail "T1 cold strace missing fdatasync"
grep -qE '\bfdatasync\(' "${BUILD_DIR}/t1_one.strace" || fail "T1 one_host strace missing fdatasync"
echo "HA-003 GATE: T0 + T1 CHECKS PASSED"
exit 0
