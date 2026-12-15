#!/usr/bin/env bash
set -euo pipefail

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HA-009 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done

export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-009 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_HA-009"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep"

command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]]; then
    PY_INTERPRETERS+=("${cand}")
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

OPENSSL_INC_ARGS=()
OPENSSL_LIB_ARGS=(-lcrypto)
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
fi

[ ! -e "src/repair/scheduler_extensions/HFS-C-0096" ] || fail "legacy src/repair/scheduler_extensions/HFS-C-0096 still exists"

FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/repair/ src/repair/ && fail "forbidden sibling-leaf include in repair/" || true
grep -rnE '::fdatasync' include/harnessfs/repair/ src/repair/ && fail "unportable ::fdatasync in repair/" || true
find include/harnessfs/repair src/repair tests/cpp/repair -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden doc/json/dotfile in repair/" || true
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/repair/*/hfs-module.cmake src/repair/hfs-module.cmake tests/cpp/repair/*/hfs-module.cmake && fail "forbidden cmake_language(DEFER)" || true

for pat in "sys""tem[[:space:]]*\(" "po""pen[[:space:]]*\(" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "\.in""valid" "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  grep -rnE "${pat}" include/harnessfs/repair/ src/repair/ tests/cpp/repair/ verify/gates/HA-009.sh && fail "forbidden token '${pat}'" || true
done

"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path
pat = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for p in Path("tests/cpp/repair").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat.search(txt), f"active exit/return 77 in {p}"
PY

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; print("hash-duplication lint OK", r["python_version"])' "${LINT_M010}"
done

PLT_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
  src/platform/wal/posix_io.cc
  src/platform/wal/wal_log.cc
  src/platform/wal/checkpoint.cc
  src/platform/wal/superblock.cc
  src/platform/cluster/encoded_handle.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc
  src/platform/ports/port_types.cc
  src/platform/ports/port_validators.cc
)
CODEC_TEST_SRCS=(
  src/codec/codec.cc
  src/codec/erasure_codec_port.cc
  src/codec/isa_l.cc
  src/codec/portable.cc
)
HA009_SRCS=(
  src/repair/analyzer.cc
  src/repair/verify/verify.cc
  src/repair/reconstruction/reconstruction.cc
  src/repair/replacement/replacement.cc
  src/repair/scheduler/scheduler.cc
  src/repair/scrub/scrub.cc
  src/repair/throttle/throttle.cc
)

build_and_run_suite() {
  local mode="$1"
  shift
  local extra_flags=("$@")
  local obj_dir="${BUILD_DIR}/${mode}"
  local objs=()
  for src in "${PLT_SRCS[@]}" "${CODEC_TEST_SRCS[@]}" "${HA009_SRCS[@]}"; do
    local name
    name="$(echo "${src}" | tr '/' '_').o"
    "${CXX_BIN}" -std=c++20 "${extra_flags[@]}" -Wall -Wextra -Wpedantic -Werror \
      -Iinclude "${OPENSSL_INC_ARGS[@]}" -c "${src}" -o "${obj_dir}/${name}"
    objs+=("${obj_dir}/${name}")
  done
  for entry in \
    "ver:tests/cpp/repair/verify/verify_contract_test.cc" \
    "rec:tests/cpp/repair/reconstruction/reconstruction_contract_test.cc" \
    "rep:tests/cpp/repair/replacement/replacement_contract_test.cc" \
    "sch:tests/cpp/repair/scheduler/scheduler_contract_test.cc" \
    "scr:tests/cpp/repair/scrub/scrub_contract_test.cc" \
    "thr:tests/cpp/repair/throttle/throttle_contract_test.cc" \
    "prp:tests/property/repair/repair_flow_property_test.cc"; do
    local tag="${entry%%:*}"
    local tsrc="${entry#*:}"
    "${CXX_BIN}" -std=c++20 "${extra_flags[@]}" -Wall -Wextra -Wpedantic -Werror \
      -Iinclude "${OPENSSL_INC_ARGS[@]}" "${tsrc}" "${objs[@]}" "${OPENSSL_LIB_ARGS[@]}" -pthread \
      -o "${obj_dir}/${tag}_test"
    "${obj_dir}/${tag}_test"
  done
  echo "HA-009 suite (${mode}): ALL 7 TESTS PASSED"
}

build_and_run_suite asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
build_and_run_suite tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
build_and_run_suite o2 -O2

while IFS= read -r hdr; do
  base="$(echo "${hdr}" | tr '/' '_')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/${base}.d" "${hdr}"
done < <(find include/harnessfs/repair -type f -name '*.hpp' | sort)

for src in "${HA009_SRCS[@]}"; do
  base="$(echo "${src}" | tr '/' '_')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC_ARGS[@]}" \
    -MD -MF "${BUILD_DIR}/dep/${base}.d" -c "${src}" -o "${BUILD_DIR}/dep/${base}.o"
done

if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target \
    hfs_repair_flow hfs_repair_verify hfs_repair_reconstruction hfs_repair_replacement \
    hfs_repair_scheduler hfs_repair_scrub hfs_repair_throttle \
    hfs_repair_verify_contract hfs_repair_reconstruction_contract hfs_repair_replacement_contract \
    hfs_repair_scheduler_contract hfs_repair_scrub_contract hfs_repair_throttle_contract hfs_repair_flow_property
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.repair_'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["bad_extensions_count"]==0, r; print("verify_module_boundaries M-010 + depfiles OK", r["python_version"], "edges=", r["depfile_edges_checked"])' "${BOUT}"

  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); toks=("ha#HA-009","src/repair/","include/harnessfs/repair/","repair_"); assert r.get("depfile_edges_checked",0)>0, r; assert r.get("bad_extensions_count",0)==0 and r.get("stray_dotfiles_count",0)==0 and r.get("unowned_src_include_count",0)==0 and r.get("new_forbidden_count",0)==0 and r.get("new_forbidden_cmake_count",0)==0, r; hits=[e for e in r.get("errors",[]) if any(t in e for t in toks)]; assert not hits, hits; print("verify_module_boundaries M-020 HA-009 slice OK", r["python_version"], "edges=", r["depfile_edges_checked"])' "${BM20}"

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone M-020 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan M-020 OK", r["python_version"])' "${SOUT}"
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep=json.loads(sys.argv[1]); rc=int(sys.argv[2]); allowed="campaign1_non_regression failed: [\"missing keep/rebuild coverage: src=[\x27platform\x27], extra=[]\"]"; assert rc in (0,1) and set(rep.get("errors",[]))<={allowed}, rep.get("errors"); assert all(v.get("passed") is True for k,v in rep["checks"].items() if k!="campaign1_non_regression"); print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
pfx = ("src/repair/", "include/harnessfs/repair/", "tests/cpp/repair/")
exact = {"verify/gates/HA-009.sh"}
sum_n = lambda a: sum(
    int(x.split("\t")[0]) + int(x.split("\t")[1])
    for x in subprocess.check_output(a, text=True).splitlines()
    if len(x.split("\t")) >= 2 and x.split("\t")[0].isdigit()
)
shas = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", *pfx, *exact],
        text=True,
    ).splitlines() if c
]
committed = sum(
    sum_n(["git", "show", "--no-renames", "--numstat", "--format=", s, "--", *pfx, *exact])
    for s in shas
)
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *pfx, *exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *pfx, *exact], text=True).splitlines():
    if p in exact or p.startswith(pfx):
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)
total = committed + uncommitted
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
print(f"HA-009 changed lines ({mode}): {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 4600, f"exceeded HA-009 budget_loc 4600: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-009 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }

UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || ! command -v dmsetup >/dev/null 2>&1 || ! command -v strace >/dev/null 2>&1; then
  echo "HA-009 UNQUALIFIED_ENV (exit 77): Linux KVM + dmsetup + strace required for T1 verification (host=${UNAME_S})" >&2
  exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-009 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for T1 verification" >&2; exit 77; }
dmsetup version >/dev/null
strace -e trace=openat,fsync,fdatasync -o "${BUILD_DIR}/t1_rec.strace" "${BUILD_DIR}/o2/rec_test"
strace -e trace=openat,fsync,fdatasync -o "${BUILD_DIR}/t1_rep.strace" "${BUILD_DIR}/o2/rep_test"
"${BUILD_DIR}/o2/scr_test"
echo "HA-009 GATE: T0 + T1 CHECKS PASSED"
exit 0
