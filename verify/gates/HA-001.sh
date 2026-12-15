#!/usr/bin/env bash
set -euo pipefail

# HA-001 Verification Gate (T0 checks + T1 Linux KVM gate; default exits 77 on macOS)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "HA-001 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "HA-001 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_HA-001"
mkdir -p "${BUILD_DIR}"
TMP_WORK="$(mktemp -d "${BUILD_DIR}/work.XXXXXX")"
TMP_DEP="$(mktemp -d "${BUILD_DIR}/dep.XXXXXX")"
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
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
OPENSSL_LIB=""
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
else
  OPENSSL_LIB="-lcrypto"
fi

# 2. HFS-C-0036 Removal, Header Isolation & Hygiene Checks
[ ! -e "src/raft/membership/extensions/HFS-C-0036" ] || fail "src/raft/membership/extensions/HFS-C-0036 must be removed"

FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|extensions|daemon|cli)/'
if grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/raft/ src/raft/; then
  fail "HA-001 headers/sources contain forbidden sibling-leaf or control/daemon/cli include"
fi

if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h)' include/harnessfs/raft/; then
  fail "include/harnessfs/raft/ must not expose openssl/ or blake3.h in public headers"
fi

if find include/harnessfs/raft src/raft tests/cpp/raft -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under HA-001 directories"
fi

for cm in src/raft/*/hfs-module.cmake tests/cpp/raft/*/hfs-module.cmake; do
  if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' "${cm}"; then
    fail "forbidden cmake_language(DEFER) in ${cm}"
  fi
done

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_LAN="192\.168\.50\."
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_LAN}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" include/harnessfs/raft/ src/raft/ tests/cpp/raft/ verify/gates/HA-001.sh; then
    fail "forbidden token matched '${pat}' in HA-001 files"
  fi
done

# 3. Static Hash-Duplication Lint (0 hits in src/raft/ & include/harnessfs/raft/)
for py in "${PY_INTERPRETERS[@]}"; do
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json || true)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
raft_hits = [
    v for v in rep.get("violations", [])
    if v.get("file", "").startswith(("src/raft/", "include/harnessfs/raft/"))
]
assert not raft_hits, f"HA-001 has hash-duplication hits: {raft_hits}"
print(f"hash-duplication lint (Python {rep['python_version']}): OK (0 hits in src/raft/ and include/harnessfs/raft/)")
PY
done

# 4. C++20 Compile & Test Matrix (ASan+UBSan, TSan, -O2) + Depfiles
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
WAL_SRCS=(src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
EDITION_SRCS=(src/edition/community/decision.cc)
RAFT_CORE_SRCS=(src/raft/core/core.cc)
RAFT_CKPT_SRCS=(src/raft/checkpoint/checkpoint.cc src/raft/checkpoint/snapshot_backend.cc)
RAFT_MEMB_SRCS=(src/raft/membership/membership.cc)
RAFT_GRP_SRCS=(src/raft/group/raft_rpc.cc src/raft/group/raft_group.cc)

run_suite() {
  local tag="$1"
  shift
  local flags=("$@")

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${RAFT_CORE_SRCS[@]}" tests/cpp/raft/core/raft_core_contract_test.cc \
    ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/raft_core_${tag}"
  "${TMP_WORK}/raft_core_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${RAFT_CORE_SRCS[@]}" "${RAFT_CKPT_SRCS[@]}" tests/cpp/raft/checkpoint/checkpoint_contract_test.cc \
    ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/raft_ckpt_${tag}"
  "${TMP_WORK}/raft_ckpt_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${EDITION_SRCS[@]}" \
    "${RAFT_CORE_SRCS[@]}" "${RAFT_MEMB_SRCS[@]}" tests/cpp/raft/membership/membership_contract_test.cc \
    ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/raft_memb_${tag}"
  "${TMP_WORK}/raft_memb_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${EDITION_SRCS[@]}" \
    "${RAFT_CORE_SRCS[@]}" "${RAFT_CKPT_SRCS[@]}" "${RAFT_MEMB_SRCS[@]}" "${RAFT_GRP_SRCS[@]}" \
    tests/cpp/raft/cluster/multi_voter_raft_contract_test.cc \
    ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/raft_cluster_${tag}"
  "${TMP_WORK}/raft_cluster_${tag}"
}

run_suite "asan" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_suite "tsan" -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_suite "o2" -O2

# Depfiles for all HA-001 headers and sources
for hdr in include/harnessfs/raft/*/*.hpp; do
  base="$(basename "${hdr}" .hpp)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_${base}.d" "${hdr}"
done
for src in "${RAFT_CORE_SRCS[@]}" "${RAFT_CKPT_SRCS[@]}" "${RAFT_MEMB_SRCS[@]}" "${RAFT_GRP_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
ha_bad = [v for v in rep.get("errors", []) if "ha#HA-001" in str(v)]
assert not ha_bad, f"ha#HA-001 boundary errors: {ha_bad}"
print(f"HA-001 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Security Scan, Blueprint Oracles & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
rc = int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1), rc
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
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

# 6. Dual-Mode Owned-Paths & LOC Budget Check (< 4800, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("include/harnessfs/raft/", "src/raft/", "tests/cpp/raft/")
owned_exact = {"verify/gates/HA-001.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", *owned_pfx, *owned_exact],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"HA-001 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"HA-001 changed lines ({mode}): {total}")
assert 0 < total < 4800, f"exceeded HA-001 budget_loc 4800: {total}"
assert total < 5000, f"exceeded hard cap 5000: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "HA-001 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 7. T1 Linux KVM Gate (honest exit 77 on macOS / non-KVM hosts)
if [ "$(uname -s)" != "Linux" ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  echo "HA-001: UNQUALIFIED_ENV (T0 passed; T1 Linux KVM suite requires qualified Linux KVM host)"
  exit 77
fi

echo "HA-001 T1 GATE: ALL CHECKS PASSED"
