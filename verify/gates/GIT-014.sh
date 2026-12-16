#!/usr/bin/env bash
set -euo pipefail

# GIT-014 Verification Gate — Repository Workspace Orchestration, Symlink-Contained Views & Storage-Transition Logical Identity Invariance (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "GIT-014 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "GIT-014 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_git014"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep" "${BUILD_DIR}/depneg" "${BUILD_DIR}/cmake"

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

OPENSSL_INC_ARGS=()
OPENSSL_LIB_ARGS=(-lssl -lcrypto)
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lssl -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

OWNED_CODE_DIRS=(src/git/views include/harnessfs/git/views tests/cpp/git/views)
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|raid|control|edition|extensions|daemon|cli)/'
if grep -rnE "${FORBIDDEN_LEAF_RE}" "${OWNED_CODE_DIRS[@]}"; then
  fail "forbidden sibling-leaf or downstream include in GIT-014"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|zlib\.h)' include/harnessfs/git/views/; then
  fail "public GIT-014 headers must not expose raw openssl/ or zlib.h headers"
fi
if find "${OWNED_CODE_DIRS[@]}" -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under GIT-014 directories"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/git/views/hfs-module.cmake tests/cpp/git/views/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in GIT-014 module manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid\b"
TOK_LAN="192\.168\.""50\."
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_LAN}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" "${OWNED_CODE_DIRS[@]}" verify/gates/GIT-014.sh; then
    fail "forbidden token matched '${pat}' in GIT-014 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/GIT-014.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in GIT-014.sh"
for p in pathlib.Path("tests/cpp/git/views").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
PY

UPSTREAM_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
  src/platform/cluster/encoded_handle.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc
  src/platform/ports/port_types.cc
  src/platform/ports/port_validators.cc
  src/git/tree/blob_cid.cc
  src/git/tree/hfdt_trie.cc
  src/git/tree/hfcm_dag.cc
  src/git/oid/sha1dc.cc
  src/git/oid/object_binding.cc
  src/git/oid/git_projection.cc
  src/git/ingest/pack_limits.cc
  src/git/ingest/pack_quarantine.cc
  src/git/publication/idempotency_and_refs.cc
  src/git/publication/publication_coordinator.cc
  src/git/review/sshsig_and_hfev.cc
  src/git/review/review_anchor.cc
  src/git/policy/codeowners_engine.cc
  src/git/policy/protected_branch_and_approvals.cc
  src/git/pack/reachability_bitmap.cc
  src/git/pack/streaming_pack_generator.cc
  src/git/fetch/pkt_line.cc
  src/git/fetch/upload_pack_session.cc
  src/git/receive/ref_validation.cc
  src/git/receive/receive_pack_service.cc
  src/git/gateway/sshd_and_stdio_adapter.cc
  src/git/gateway/smart_http_gateway.cc
  src/git/merge/diff3_text_merger.cc
  src/git/merge/merkle_tree_merge.cc
  src/git/checks/ci_receipts_and_leases.cc
  src/git/checks/transactional_outbox.cc
  src/git/train/merge_train_coordinator.cc
)
GIT014_SRCS=(
  src/git/views/cli_v21_and_containment.cc
  src/git/views/repository_workspace_v2.cc
)

build_and_run_mode() {
  local mode="$1"
  shift
  local mode_flags=("$@")
  local obj_dir="${BUILD_DIR}/${mode}"
  local objs=()
  local pids=()
  for src in "${UPSTREAM_SRCS[@]}" "${GIT014_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    "${CXX_BIN}" -std=c++20 "${mode_flags[@]}" -Wall -Wextra -Wpedantic -Werror \
      -Iinclude "${OPENSSL_INC_ARGS[@]}" -c "${src}" -o "${obj}" &
    pids+=($!)
    objs+=("${obj}")
    if [ "${#pids[@]}" -ge 6 ]; then
      wait "${pids[0]}"
      pids=("${pids[@]:1}")
    fi
  done
  for p in "${pids[@]}"; do wait "${p}"; done

  "${CXX_BIN}" -std=c++20 "${mode_flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude "${OPENSSL_INC_ARGS[@]}" tests/cpp/git/views/git_views_test.cc \
    "${objs[@]}" "${OPENSSL_LIB_ARGS[@]}" -lz -pthread -o "${obj_dir}/git_views_test"

  local quiet_out
  quiet_out="$("${obj_dir}/git_views_test")"
  [ -z "${quiet_out}" ] || fail "git_views_test emitted unexpected stdout without --verbose"
  "${obj_dir}/git_views_test" --verbose
  if "${obj_dir}/git_views_test" --unknown-flag >/dev/null 2>&1; then
    fail "git_views_test failed to reject unknown CLI flag"
  fi
  echo "GIT-014 test suite (${mode}): PASSED"
}

build_and_run_mode asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
build_and_run_mode tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
build_and_run_mode o2 -O2

for hdr in include/harnessfs/git/views/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude "${OPENSSL_INC_ARGS[@]}" -x c++ -fsyntax-only \
    -MD -MF "${BUILD_DIR}/dep/$(basename "${hdr}" .hpp)_hpp.d" "${hdr}"
done
for src in "${GIT014_SRCS[@]}"; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -Iinclude "${OPENSSL_INC_ARGS[@]}" \
    -MD -MF "${BUILD_DIR}/dep/$(basename "${src}" .cc)_cc.d" \
    -c "${src}" -o "${BUILD_DIR}/dep/$(basename "${src}" .cc).o"
done

echo "src/git/views/repository_workspace_v2.o: src/git/views/repository_workspace_v2.cc include/harnessfs/client/core/core.hpp" > "${BUILD_DIR}/depneg/bad_git014.d"
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1; then
  fail "verify_module_boundaries failed to reject synthetic forbidden .d edge"
fi

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_git_views hfs_git_views_test
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.git_views_test$'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"check_no_hash_duplication --milestone M-010 (Python {rep['python_version']}): OK (violations=0)")
PY

  DEP_M10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  BOUT_L0="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${DEP_M10}" "${BOUT_L0}" <<'PY'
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

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("src/git/views/", "include/harnessfs/git/views/", "tests/cpp/git/views/")
owned_exact = {"verify/gates/GIT-014.sh"}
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
            raise AssertionError(f"GIT-014 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha, "--", *owned_pfx, *owned_exact])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p and is_owned(p):
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

if uncommitted > 0:
    for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"non-GIT-014 tracked path modified while uncommitted: {p}")
    for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"unexpected untracked path outside GIT-014: {p}")

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching GIT-014 owned paths"
total = committed + uncommitted
print(f"GIT-014 changed lines ({mode}): {total}")
assert 0 < total < 4550, f"exceeded GIT-014 budget_loc 4550: {total}"
PY

echo "GIT-014 GATE: ALL T0 CHECKS PASSED"
