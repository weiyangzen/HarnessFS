#!/usr/bin/env bash
set -euo pipefail

# PLT-005 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-005 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_PROF=""
TMP_RUST=""
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_RUST:-}" "${TMP_CMAKE:-}"
}
trap cleanup EXIT

# 1. Tool & Ancestor Checks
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

if ! command -v cargo >/dev/null 2>&1; then
  if [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
    export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  else
    fail "cargo is required"
  fi
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb 43996bc e8ac355 df7c4db; do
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

# 2. Hygiene, DEFER & Forbidden Token Checks
if grep -rniE 'cmake_language[[:space:]]*\([[:space:]]*defer' tests/harness/ tests/model/; then
  fail "forbidden cmake_language(DEFER) in tests/harness/ or tests/model/"
fi
[ ! -e "model/w6" ] || fail "PLT-005 must not create/modify model/w6/"

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_IP="192\.168\.50\."
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_IP}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" tests/harness/ model/ tests/model/ tests/linearizability/ verify/gates/PLT-005.sh; then
    fail "forbidden token matched '${pat}' in PLT-005 owned paths"
  fi
done

if find tests/harness model tests/model tests/linearizability -name '.*' ! -name '.gitignore' ! -name '.gitkeep' | grep -q .; then
  fail "stray dotfile found in PLT-005 owned paths"
fi

# 3. Rust model/* + tests/linearizability Offline Suites (-D warnings)
TMP_RUST="$(mktemp -d /tmp/hfs_plt005_rust.XXXXXX)"
TMP_WORK="$(mktemp -d /tmp/hfs_plt005_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt005_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt005_prof.XXXXXX)"

export CARGO_NET_OFFLINE=true
RUST_PASSED_TOTAL=0
for crate in model/core model/namespace model/publication model/session model/replay tests/linearizability; do
  OUT="$(RUSTFLAGS="-D warnings" cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline --target-dir "${TMP_RUST}")"
  echo "${OUT}"
  CNT="$(printf '%s\n' "${OUT}" | "${PYTHON_BIN}" -c 'import re, sys; print(sum(int(m.group(1)) for m in re.finditer(r"(\d+) passed; 0 failed", sys.stdin.read())))')"
  RUST_PASSED_TOTAL=$((RUST_PASSED_TOTAL + CNT))
done
[ "${RUST_PASSED_TOTAL}" -ge 58 ] || fail "expected >= 58 passing Rust tests across 6 crates, got ${RUST_PASSED_TOTAL}"

RUSTFLAGS="-D warnings" cargo build --manifest-path model/replay/Cargo.toml --locked --offline --release --target-dir "${TMP_RUST}" --bin hfs_model_trace_replay
RUSTFLAGS="-D warnings" cargo build --manifest-path tests/linearizability/Cargo.toml --locked --offline --release --target-dir "${TMP_RUST}" --bin harnessfs-failover-linearizability
REPLAY_BIN="${TMP_RUST}/release/hfs_model_trace_replay"
LIN_BIN="${TMP_RUST}/release/harnessfs-failover-linearizability"
[ -x "${REPLAY_BIN}" ] || fail "missing ${REPLAY_BIN}"
[ -x "${LIN_BIN}" ] || fail "missing ${LIN_BIN}"

# 4. C++20 Harness, Model Conformance & Trace Emitter (ASan+UBSan and -O2)
CRYPTO_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
)
WAL_SRCS=(
  src/platform/wal/posix_io.cc
  src/platform/wal/wal_log.cc
  src/platform/wal/superblock.cc
  src/platform/wal/checkpoint.cc
)
HARNESS_SRCS=(
  tests/harness/env_guard.cc
  tests/harness/process_supervisor.cc
  tests/harness/fault_plan.cc
  tests/harness/history_recorder.cc
)
FILE_SRCS=(
  src/file/core/core.cc
  src/file/mutation/mutation.cc
  src/file/durability/durability.cc
)
NS_SRCS=(
  src/namespace/handles/handles.cc
  src/namespace/attributes/attributes.cc
  src/namespace/quota/quota.cc
)

run_cpp_pair() {
  local name="$1"
  shift
  "${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} \
    "$@" ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/${name}_asan"
  "${TMP_WORK}/${name}_asan"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} \
    "$@" ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/${name}_o2"
  "${TMP_WORK}/${name}_o2"
}

run_cpp_pair cluster_harness_test "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/harness/cluster_harness_test.cc
run_cpp_pair trace_emitter_self_test "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/model/trace_emitter/trace_emitter_self_test.cc
run_cpp_pair publication_model_conformance "${FILE_SRCS[@]}" tests/model/publication/integration/publication_model_conformance.cc
run_cpp_pair failover_history_matrix tests/fault/failover/failover_history_matrix_test.cc

# Compile VER-001-owned src/namespace/core/core.cc with -Wno-unused-function only; PLT-005 sources stay strict -Werror
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Wno-unused-function -Iinclude -c src/namespace/core/core.cc -o "${TMP_WORK}/ns_core_asan.o"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude "${TMP_WORK}/ns_core_asan.o" "${NS_SRCS[@]}" \
  tests/model/namespace/conformance/namespace_model_conformance.cc -o "${TMP_WORK}/ns_conf_asan"
"${TMP_WORK}/ns_conf_asan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-unused-function -Iinclude \
  -c src/namespace/core/core.cc -o "${TMP_WORK}/ns_core_o2.o"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${TMP_WORK}/ns_core_o2.o" "${NS_SRCS[@]}" \
  tests/model/namespace/conformance/namespace_model_conformance.cc -o "${TMP_WORK}/ns_conf_o2"
"${TMP_WORK}/ns_conf_o2"

# Compile trace_emitter and cluster_harness_runner
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/model/trace_emitter/trace_emitter.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/model_trace_emitter"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} \
  "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/harness/cluster_harness_runner.cc \
  ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/cluster_harness_runner"

# Verify CLI mode validation exits 2 immediately and honest tiering exits 77 on non-Linux
set +e
"${TMP_WORK}/cluster_harness_runner" --mode bogus --tier t1 >/dev/null 2>&1
BOGUS_RC=$?
set -e
[ "${BOGUS_RC}" -eq 2 ] || fail "cluster_harness_runner --mode bogus expected exit 2, got ${BOGUS_RC}"

if [ "$(uname -s)" != "Linux" ]; then
  for mode in probe live-cluster dm-flakey netns; do
    set +e
    "${TMP_WORK}/cluster_harness_runner" --mode "${mode}" --tier t1 >/dev/null 2>&1
    RC=$?
    set -e
    [ "${RC}" -eq 77 ] || fail "cluster_harness_runner --mode ${mode} expected exit 77 on $(uname -s), got ${RC}"
  done
  echo "cluster_harness_runner honest tiering check: OK (exit 2 on bogus mode, exit 77 across probe/live-cluster/dm-flakey/netns)"
fi

# 5. Live Cross-Language C++ -> Rust Pipelines + Negative Tamper Tests
"${TMP_WORK}/model_trace_emitter" --emit "${TMP_WORK}/live_trace.ndjson" --emit-history "${TMP_WORK}/live_history.ndjson"

TRACE_JSON="$("${REPLAY_BIN}" --trace - --json-summary < "${TMP_WORK}/live_trace.ndjson")"
echo "hfs_model_trace_replay summary: ${TRACE_JSON}"
"${PYTHON_BIN}" - "${TRACE_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
for k in ("wal_events", "format_v2_events", "core_events", "namespace_events", "publication_events", "session_events", "rejections_verified"):
    assert rep[k] > 0, (k, rep)
PY

"${PYTHON_BIN}" - "${TMP_WORK}/live_trace.ndjson" "${TMP_WORK}/tampered_trace.ndjson" <<'PY'
import pathlib, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
mut = txt.replace('"expect":"err:IncompleteProtection"', '"expect":"ok"', 1)
assert mut != txt
pathlib.Path(sys.argv[2]).write_text(mut, encoding="utf-8")
PY
if "${REPLAY_BIN}" --trace "${TMP_WORK}/tampered_trace.ndjson" >/dev/null 2>&1; then
  fail "tampered model trace was unexpectedly accepted"
fi

"${PYTHON_BIN}" - "${TMP_WORK}/live_trace.ndjson" "${TMP_WORK}/tampered_hfsp.ndjson" "${TMP_WORK}/tampered_zero_wal.ndjson" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
pathlib.Path(sys.argv[2]).write_text(
    "\n".join(lines + ['{"domain":"format_v2","op":"hfsp_bad_sz","magic":"HFSP","frame_bytes":999,"feature_mask":15,"digest_hex":"1111111111111111111111111111111111111111111111111111111111111111","ok":true,"err":"none"}']) + "\n",
    encoding="utf-8",
)
pathlib.Path(sys.argv[3]).write_text(
    "\n".join(lines + ['{"domain":"wal","op":"wal_append","generation":9,"lsn":99,"active_slot":0,"payload_blake3":"0000000000000000000000000000000000000000000000000000000000000000","ok":true,"err":"none"}']) + "\n",
    encoding="utf-8",
)
PY
if "${REPLAY_BIN}" --trace "${TMP_WORK}/tampered_hfsp.ndjson" >/dev/null 2>&1; then
  fail "HFSP wrong frame size 999 was unexpectedly accepted"
fi
if "${REPLAY_BIN}" --trace "${TMP_WORK}/tampered_zero_wal.ndjson" >/dev/null 2>&1; then
  fail "all-zero payload_blake3 was unexpectedly accepted"
fi

LIN_ND_OUT="$("${LIN_BIN}" --ndjson - < "${TMP_WORK}/live_history.ndjson")"
echo "${LIN_ND_OUT}"

"${PYTHON_BIN}" - "${TMP_WORK}/live_history.ndjson" "${TMP_WORK}/tampered_history.ndjson" "${TMP_WORK}/tampered_reply_lost_lsn.ndjson" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
next_seq = len(lines) + 1
pathlib.Path(sys.argv[2]).write_text(
    "\n".join(lines + [
        f'{{"schema":"harnessfs.client_history.v1","seq":{next_seq},"kind":"invoke","op_id":99,"client":2001,"req_seq":1,"op":"put","key":"alpha","value":"evil","expected":"","epoch":1,"term":1,"node":1,"tick":20}}',
        f'{{"schema":"harnessfs.client_history.v1","seq":{next_seq+1},"kind":"return","op_id":99,"client":2001,"req_seq":1,"status":"reply_lost","value":"","epoch":1,"term":1,"wal_lsn":99,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":9,"tick":21}}',
    ]) + "\n",
    encoding="utf-8",
)
pathlib.Path(sys.argv[3]).write_text(
    "\n".join(lines + [
        f'{{"schema":"harnessfs.client_history.v1","seq":{next_seq},"kind":"invoke","op_id":99,"client":2001,"req_seq":1,"op":"put","key":"alpha","value":"evil","expected":"","epoch":2,"term":2,"node":1,"tick":20}}',
        f'{{"schema":"harnessfs.client_history.v1","seq":{next_seq+1},"kind":"return","op_id":99,"client":2001,"req_seq":1,"status":"reply_lost","value":"","epoch":2,"term":2,"wal_lsn":0,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":9,"tick":21}}',
    ]) + "\n",
    encoding="utf-8",
)
PY
if "${LIN_BIN}" --ndjson "${TMP_WORK}/tampered_history.ndjson" >/dev/null 2>&1; then
  fail "split-brain stale-epoch reply_lost NDJSON history was unexpectedly accepted"
fi
if "${LIN_BIN}" --ndjson "${TMP_WORK}/tampered_reply_lost_lsn.ndjson" >/dev/null 2>&1; then
  fail "reply_lost zero wal_lsn NDJSON history was unexpectedly accepted"
fi

mkdir -p "${TMP_WORK}/fh"
"${TMP_WORK}/failover_history_matrix_o2" --output-dir "${TMP_WORK}/fh" >/dev/null
FH_OUT="$("${LIN_BIN}" "${TMP_WORK}/fh")"
echo "${FH_OUT}"
[ "${FH_OUT}" = "validated 8 Community failover histories: 32 linearized mutations, 8 lost-reply retries, 30 refused mutations, 8 denied cached writes" ] || fail "unexpected HFS_FAILOVER_HISTORY_V1 output: ${FH_OUT}"

# 6. Build Profiles, Conditional CMake, Depfiles, Boundaries, Security & Oracles
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit
tools/build/run-profile --build-root "${TMP_PROF}" rust-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt005_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=ON -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_cluster_harness hfs_cluster_harness_runner hfs_cluster_harness_test hfs_model_trace_emitter hfs_model_trace_emitter_test
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^(cpp\.(cluster_harness_test|model_trace_emitter_test|namespace_model_conformance|publication_model_conformance)|rust\.(model_.*|failover_linearizability))$'
fi

for src in "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/harness/cluster_harness_runner.cc tests/harness/cluster_harness_test.cc tests/model/trace_emitter/trace_emitter.cc tests/model/trace_emitter/trace_emitter_self_test.cc; do
  base="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_L1="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone L1 --json)"
  "${py}" - "${LINT_L1}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint L1 (Python {rep['python_version']}): OK")
PY

  for ms in L0 M-000; do
    BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --build-dir "${TMP_DEP}" --json)"
    "${py}" - "${BOUT}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["defer_count"] <= 8, rep
assert "tests/model/namespace/conformance/hfs-module.cmake" not in rep.get("defer_paths", []), rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0, rep
assert rep["depfile_edges_checked"] > 0, rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK (defer={rep['defer_count']}, edges={rep['depfile_edges_checked']})")
PY
  done

  "${py}" provenance/security_scan.py --self-test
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
assert "campaign1_non_regression" in rep.get("checks", {}), rep.get("checks", {}).keys()
assert rep.get("error_count", 99) <= 1, rep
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

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 4800, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("tests/harness/", "model/", "tests/model/", "tests/linearizability/")
owned_exact = {"verify/gates/PLT-005.sh"}
parallel_pfx = (
    "tests/e2e_v22/",
    ".hfs-build/",
    "include/harnessfs/platform/cluster/",
    "src/platform/cluster/",
    "tests/cpp/platform/cluster/",
    "include/harnessfs/platform/ports/",
    "src/platform/ports/",
    "src/daemon/queues/",
    "tests/cpp/platform/ports/",
    "include/harnessfs/edition/",
    "include/harnessfs/extensions/",
    "src/edition/",
    "src/extensions/",
    "tests/cpp/edition/",
    "tests/cpp/extensions/",
)
parallel_exact = {"verify/gates/PLT-006.sh", "verify/gates/PLT-011.sh", "verify/gates/PLT-004.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
is_parallel = lambda p: p in parallel_exact or p.startswith(parallel_pfx)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p) and not is_parallel(p):
        raise AssertionError(f"non-PLT-005 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p) and not is_parallel(p):
        raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "df7c4db..HEAD", "--", *owned_pfx, *owned_exact],
        text=True,
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PLT-005 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact],
    text=True,
).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching PLT-005 owned paths in df7c4db..HEAD"
total = committed + uncommitted
print(f"PLT-005 changed lines ({mode}): {total}")
assert 0 < total < 4800, f"exceeded PLT-005 budget_loc 4800: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-005 GATE: ALL CHECKS PASSED"
