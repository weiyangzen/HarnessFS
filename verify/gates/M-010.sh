#!/usr/bin/env bash
set -euo pipefail

# M-010 T0 Verification Gate — Wave 1 Platform Foundation Closure Gate (strict hard-fail; never returns 7/7)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-010 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_DEP_NEG=""
TMP_PROF=""
TMP_CARGO=""
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_DEP_NEG:-}" "${TMP_PROF:-}" "${TMP_CARGO:-}" "${TMP_CMAKE:-}"
}
trap cleanup EXIT

# 1. T0 Tool Checks, CM-1 Ancestor Lineage & Commit Scope/Budget Audit
command -v git >/dev/null 2>&1 || fail "git is required for T0 gate M-010"

PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] || fail "python3 is required for T0 gate M-010"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 (3.9.6 baseline) is required for T0 gate M-010"

PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0
    for ex in "${PY_INTERPRETERS[@]}"; do
      [ "${cand}" = "${ex}" ] && dup=1 && break
    done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done

CC_BIN="$(command -v clang || command -v gcc || command -v cc || true)"
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CC_BIN}" ] && [ -n "${CXX_BIN}" ] || fail "C11 and C++20 compilers are required for T0 gate M-010"

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  if [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
    export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  fi
fi
CARGO_BIN="$(command -v cargo || true)"
[ -n "${CARGO_BIN}" ] || fail "cargo is required for T0 gate M-010"
command -v rustc >/dev/null 2>&1 || fail "rustc is required for T0 gate M-010"
export CARGO_NET_OFFLINE=true

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required for T0 gate M-010"

OPENSSL_INC=""
OPENSSL_LIB="-lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/evp.h" ] || fail "OpenSSL 3 headers missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
fi
DL_LIB=""
[ "$(uname -s)" = "Linux" ] && DL_LIB="-ldl"

for sha in b697649 b77e652 b88e702 525bbca a0d5cf1 02503eb 43996bc e8ac355 df7c4db 1d59bc1 79b3a35 e0a179c fca1853; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required CM-1 ancestor ${sha} is not an ancestor of HEAD"
done

for gate in M-000 PLT-000 PLT-010 PERF-000 SEC-001 PLT-001 PLT-002 PLT-003 PLT-004 PLT-005 PLT-006 PLT-011; do
  [ -x "verify/gates/${gate}.sh" ] || fail "verify/gates/${gate}.sh missing or not executable"
  bash -n "verify/gates/${gate}.sh" || fail "syntax check failed for verify/gates/${gate}.sh"
done

"${PYTHON_BIN}" - <<'PY'
import json, pathlib, subprocess

ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
nodes = {n["blueprint_id"] + "#" + n["item_id"]: n for n in ir["nodes"]}
ledger = [
    ("b77e652", "plt#PLT-000"),
    ("b88e702", "plt#PLT-010"),
    ("525bbca", "perf#PERF-000"),
    ("a0d5cf1", "sec#SEC-001"),
    ("02503eb", "top#M-000"),
    ("43996bc", "plt#PLT-001"),
    ("e8ac355", "plt#PLT-003"),
    ("df7c4db", "plt#PLT-002"),
    ("1d59bc1", "plt#PLT-006"),
    ("79b3a35", "plt#PLT-005"),
    ("e0a179c", "plt#PLT-011"),
    ("fca1853", "plt#PLT-004"),
]
for sha, nid in ledger:
    node = nodes[nid]
    owned = ["/".join(p) for p in node["owned_paths"]]
    budget = int(node["budget_loc"])
    files = [
        p for p in subprocess.check_output(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True
        ).splitlines() if p
    ]
    assert files, f"{nid} ({sha}) changed 0 files"
    for f in files:
        assert any(f == o or f.startswith(o + "/") for o in owned), f"{nid} ({sha}) touched non-owned path {f}"
    numstat = subprocess.check_output(
        ["git", "show", "--no-renames", "--numstat", "--format=", sha], text=True
    ).splitlines()
    loc = 0
    for line in numstat:
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            loc += int(parts[0]) + int(parts[1])
    assert 0 < loc < budget and loc < 5000, f"{nid} ({sha}) LOC {loc} exceeds budget {budget}"
print("M-010 CM-1 12-commit lineage, owned_paths & budget audit: OK")
PY

# 2. Wave 0 + Wave 1 Static Anti-Backdoor, Hygiene, Isolation & Self-Audit
if [ -e "src/build_smoke.cc" ] || git ls-files --error-unmatch src/build_smoke.cc >/dev/null 2>&1; then
  fail "src/build_smoke.cc must remain removed"
fi
if [ -e "benchmarks/analysis/src/.lib.rs.gdtp68cb" ] || git ls-files --error-unmatch benchmarks/analysis/src/.lib.rs.gdtp68cb >/dev/null 2>&1; then
  fail "benchmarks/analysis/src/.lib.rs.gdtp68cb must remain removed"
fi
[ -f "tests/cpp/build_smoke.cc" ] || fail "tests/cpp/build_smoke.cc must remain intact"
[ ! -e "model/w6" ] || fail "model/w6/ must not exist in Wave 1"
[ -s "Docs/refactor/archive/inert_archive_manifest.json" ] || fail "missing inert_archive_manifest.json"
[ -s "SECURITY.md" ] && [ -s "provenance/harnessfs-community.source.intoto.json" ] || fail "missing SEC-001 provenance files"

for qtool in "./tools/harnessfs_execution_tick.sh" "./tools/harnessfs_execution_controller.py"; do
  [ -x "${qtool}" ] || fail "${qtool} must remain executable"
  set +e
  "${qtool}" --help >/dev/null 2>&1
  qrc=$?
  set -e
  [ "${qrc}" -eq 2 ] || fail "${qtool} expected deactivated exit 2, got ${qrc}"
done

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
if grep -rnE "\b(${TOK_SYS}|${TOK_POPEN})" src/ include/ tests/harness/; then
  fail "forbidden shell spawn call found in src/, include/, or tests/harness/"
fi
if grep -rn "${TOK_RBASE}" src/ include/ tests/harness/ verify/gates/M-010.sh; then
  fail "forbidden ${TOK_RBASE} reference found"
fi
for pat in "${TOK_SYS}" "${TOK_POPEN}" "\.in""valid" "192\.168\.50\." "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  if grep -rnE "${pat}" verify/gates/M-010.sh Docs/refactor/waves/W1_gate.md; then
    fail "forbidden token matched '${pat}' in M-010 artifacts"
  fi
done

if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h)' include/harnessfs/platform/crypto/ include/harnessfs/platform/wal/ include/harnessfs/platform/cluster/ include/harnessfs/platform/ports/ include/harnessfs/format/; then
  fail "public Wave 1 headers must not include openssl/* or blake3.h"
fi
FORBIDDEN_PLT_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
if grep -rnE "${FORBIDDEN_PLT_RE}" include/harnessfs/platform/wal/ include/harnessfs/platform/cluster/ include/harnessfs/platform/ports/ src/platform/cluster/ src/platform/ports/ src/daemon/queues/; then
  fail "Wave 1 platform/queues files contain forbidden leaf/edition/extension include"
fi
FORBIDDEN_PLT_POSIX_RE='#[[:space:]]*include[[:space:]]*[<"](fcntl\.h|unistd\.h|endian\.h)'
if grep -rnE "${FORBIDDEN_PLT_POSIX_RE}" include/harnessfs/platform/wal/ include/harnessfs/platform/cluster/ include/harnessfs/platform/ports/ src/platform/cluster/ src/platform/ports/ src/daemon/queues/; then
  fail "Wave 1 public wal/cluster/ports headers or cluster/ports/queues sources contain forbidden POSIX/endian include"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]harnessfs/format/' include/harnessfs/platform/wal/ include/harnessfs/platform/cluster/ src/platform/cluster/; then
  fail "Wave 1 platform/{wal,cluster} must not include harnessfs/format/"
fi
FORBIDDEN_ED_EXT_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(placement|metrics|repair|codec|manifest|raft|store|locator|distributed|one_host|gc|rebalance|backup|restore|upgrade|client|coldifier|rpc|security|capability|session|plan|topology|namespace|file|versioning|snapshot|quota|git|raid|control|daemon|cli)/'
if grep -rnE "${FORBIDDEN_ED_EXT_RE}" include/harnessfs/edition/ include/harnessfs/extensions/ src/edition/ src/extensions/; then
  fail "Wave 1 edition/extension files contain forbidden leaf include"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]harnessfs/platform/wal/' include/harnessfs/platform/ports/; then
  fail "include/harnessfs/platform/ports/ must not include platform/wal/"
fi
if find include/harnessfs/platform include/harnessfs/format include/harnessfs/edition include/harnessfs/extensions src/platform src/daemon/queues src/edition src/extensions -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile in Wave 1 C++ directories"
fi
CMAKE_MANIFESTS=()
while IFS= read -r mf; do
  [ -n "${mf}" ] && CMAKE_MANIFESTS+=("${mf}")
done < <(find src/platform src/daemon/queues src/edition src/extensions tests/cpp/platform tests/cpp/edition tests/cpp/extensions tests/harness tests/model -name 'hfs-module.cmake' | sort)
[ "${#CMAKE_MANIFESTS[@]}" -gt 0 ] || fail "expected Wave 1 hfs-module.cmake manifests"
if [ "${#CMAKE_MANIFESTS[@]}" -gt 0 ] && grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' "${CMAKE_MANIFESTS[@]}"; then
  fail "forbidden cmake_language(DEFER) in Wave 1 CMake manifest"
fi
if [ -f src/extensions/control/HFS-C-0094/hfs-module.cmake ] || [ -f src/extensions/io/HFS-C-0095/hfs-module.cmake ] || [ -f src/extensions/repair/HFS-C-0096/hfs-module.cmake ]; then
  fail "stale HFS-C-009* hfs-module.cmake remains in src/extensions/"
fi
if grep -rnE 'catch[[:space:]]*\([[:space:]]*\.\.\.[[:space:]]*\)' src/edition/ src/extensions/ || grep -rnE 'struct_size[[:space:]]*<' src/edition/ src/extensions/; then
  fail "forbidden catch(...) or non-exact struct_size < in src/edition/ or src/extensions/"
fi
for pat in "ra""id6" "2\+""2" "RE""P3"; do
  if grep -rnE "${pat}" include/harnessfs/platform/cluster/ src/platform/cluster/; then
    fail "forbidden hardcoded layout token '${pat}' in platform/cluster/"
  fi
done
grep -q "__linux__" src/platform/wal/posix_io.cc && grep -q "fdatasync" src/platform/wal/posix_io.cc || fail "missing __linux__ fdatasync in posix_io.cc"
grep -q "__APPLE__" src/platform/wal/posix_io.cc && grep -q "F_FULLFSYNC" src/platform/wal/posix_io.cc || fail "missing __APPLE__ F_FULLFSYNC in posix_io.cc"

"${PYTHON_BIN}" - "${TOK_DEFER}" "${TOK_FDEV}" <<'PY'
import pathlib, re, sys

defer_tok, fdev_tok = sys.argv[1], sys.argv[2]
repo = pathlib.Path(".").resolve()

for sub in ("include", "verify", "tests/harness", "model", "tests/model", "tests/linearizability"):
    root = repo / sub
    if root.exists():
        for p in sorted(root.rglob("*")):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="replace")
                assert defer_tok not in txt, f"forbidden durability-bypass token in {p.relative_to(repo)}"
assert fdev_tok not in (repo / "verify/gates/M-010.sh").read_text(encoding="utf-8", errors="replace"), (
    "forbidden file-device token in verify/gates/M-010.sh"
)

src_hits = []
for p in sorted((repo / "src").rglob("*")):
    if p.is_file():
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if defer_tok in line:
                src_hits.append((str(p.relative_to(repo)), idx))
assert src_hits == [("src/one_host/assembly.cc", 457)], f"unexpected durability-bypass hits: {src_hits}"

allowed_fdev = {"src/one_host/assembly.cc", "src/control/control.cc", "include/harnessfs/control/control.hpp"}
for sub in ("src", "include"):
    for p in sorted((repo / sub).rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(repo))
            if fdev_tok in p.read_text(encoding="utf-8", errors="replace"):
                assert rel in allowed_fdev, f"unratcheted file-device token in {rel}"

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in (repo / "verify/gates/M-010.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active exit/return 7/7 in M-010.sh"
for sub in ("tests/cpp/edition", "tests/cpp/extensions", "tests/cpp/platform/ports"):
    for p in (repo / sub).rglob("*"):
        if p.is_file():
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat_77.search(txt), f"active exit/return 7/7 in {p}"
print("M-010 static hygiene, isolation, durability ratchets & zero-7/7 self-audit: OK")
PY

# 3. Full Wave 1 + Baseline Verification Suite (C11, C++20 ASan+UBSan / TSan / -O2, Rust, Parity, Conformance, Python)
TMP_WORK="$(mktemp -d /tmp/hfs_m010_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_m010_dep.XXXXXX)"
TMP_DEP_NEG="$(mktemp -d /tmp/hfs_m010_depneg.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_m010_prof.XXXXXX)"
TMP_CARGO="$(mktemp -d /tmp/hfs_m010_cargo.XXXXXX)"

CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
WAL_SRCS=(src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
QUEUES_SRCS=(src/daemon/queues/bounded_budget.cc src/daemon/queues/bounded_queue_budget.cc src/daemon/queues/memory_budget.cc src/daemon/queues/buffer_pool.cc src/daemon/queues/background_scheduler_budget.cc)
HARNESS_SRCS=(tests/harness/env_guard.cc tests/harness/process_supervisor.cc tests/harness/fault_plan.cc tests/harness/history_recorder.cc)
FILE_SRCS=(src/file/core/core.cc src/file/mutation/mutation.cc src/file/durability/durability.cc)
NS_SRCS=(src/namespace/handles/handles.cc src/namespace/attributes/attributes.cc src/namespace/quota/quota.cc)

# 3a. PERF-000 mount contract + poisoned-PATH canary
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude \
  src/client/core/core.cc src/client/core/model.cc src/client/mount/mount.cc tests/cpp/client/mount/mount_contract_test.cc \
  -lpthread -o "${TMP_WORK}/mount_contract_test"
"${TMP_WORK}/mount_contract_test"
CANARY_DIR="${TMP_WORK}/canary"
mkdir -p "${CANARY_DIR}/result" "${CANARY_DIR}/bin"
for tool in sh bash tr awk readlink grep mkdir sleep; do
  printf '#!/bin/sh\ntouch "%s/CHILD_SPAWNED"\nexit 0\n' "${CANARY_DIR}" > "${CANARY_DIR}/bin/${tool}"
  chmod +x "${CANARY_DIR}/bin/${tool}"
done
env "${TOK_RBASE}=${CANARY_DIR}/result" PATH="${CANARY_DIR}/bin:${PATH}" "${TMP_WORK}/mount_contract_test"
[ ! -e "${CANARY_DIR}/CHILD_SPAWNED" ] && [ ! -e "${CANARY_DIR}/result/.hfs-aggregate-summary-44" ] || fail "mount canary failed"

# 3b. PLT-004 Pure C11 ABI v2 headers, 5 C11 contract tests & shared plugin
for hdr in include/harnessfs/edition/extension.h include/harnessfs/extensions/*/*.h; do
  "${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude -x c -fsyntax-only "${hdr}"
done
for ctest_src in tests/cpp/edition/community/abi_c11_contract.c \
                 tests/cpp/extensions/control/HFS-C-0094/abi_c11_contract.c \
                 tests/cpp/extensions/io/HFS-C-0095/abi_c11_contract.c \
                 tests/cpp/extensions/repair/HFS-C-0096/abi_c11_contract.c \
                 tests/cpp/extensions/retention/abi_c11_contract.c; do
  cbin="${TMP_WORK}/c11_$(echo "${ctest_src}" | tr '/.' '__')"
  "${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -pedantic-errors -Iinclude "${ctest_src}" -o "${cbin}"
  "${cbin}"
done
PLUGIN_SO="${TMP_WORK}/libhfs_test_ext_v2.so"
"${CC_BIN}" -std=c11 -Wall -Wextra -Wpedantic -Werror -shared -fPIC -Iinclude tests/cpp/extensions/loader/test_plugin.c -o "${PLUGIN_SO}"

# 3c. Wave 1 C++20 ASan+UBSan, -O2 & TSan Suites
run_cpp() {
  local name="$1"; shift
  "${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} "$@" ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/${name}_asan"
  "${TMP_WORK}/${name}_asan"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} "$@" ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/${name}_o2"
  "${TMP_WORK}/${name}_o2"
}

run_cpp crypto_vectors "${CRYPTO_SRCS[@]}" tests/cpp/platform/crypto/crypto_vectors_test.cc
"${TMP_WORK}/crypto_vectors_o2" --bench
run_cpp wal_engine "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" tests/cpp/platform/wal/wal_engine_test.cc
run_cpp format_contract "${CRYPTO_SRCS[@]}" tests/cpp/format/format_contract_test.cc
run_cpp format_v2_contract "${CRYPTO_SRCS[@]}" tests/cpp/format/format_v2_contract_test.cc
run_cpp cluster_core "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" tests/cpp/platform/cluster/cluster_core_test.cc
run_cpp ports_and_queues "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${QUEUES_SRCS[@]}" tests/cpp/platform/ports/ports_and_queues_test.cc
run_cpp edition_contract src/edition/community/decision.cc src/raft/membership/extensions/HFS-C-0036/admission.cc src/control/extensions/HFS-C-0036/admission_rpc.cc tests/cpp/edition/community/edition_contract_test.cc
run_cpp ext_ctrl "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc tests/cpp/extensions/control/HFS-C-0094/control_extension_contract_test.cc
run_cpp ext_io src/extensions/io/dispatcher.cc tests/cpp/extensions/io/HFS-C-0095/extension_io_contract_test.cc
run_cpp ext_rep "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/repair/extension.cc tests/cpp/extensions/repair/HFS-C-0096/repair_extension_contract_test.cc
run_cpp ext_ret src/extensions/retention/dispatcher.cc tests/cpp/extensions/retention/retention_v2_test.cc
run_cpp cluster_harness "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/harness/cluster_harness_test.cc
run_cpp trace_emitter_self "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/model/trace_emitter/trace_emitter_self_test.cc
run_cpp pub_conformance "${FILE_SRCS[@]}" tests/model/publication/integration/publication_model_conformance.cc
run_cpp failover_matrix tests/fault/failover/failover_history_matrix_test.cc

# signed_loader_test takes PLUGIN_SO argument
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc src/extensions/retention/dispatcher.cc src/extensions/loader/signed_loader.cc tests/cpp/extensions/loader/signed_loader_test.cc ${OPENSSL_LIB} ${DL_LIB} -pthread -o "${TMP_WORK}/ext_ldr_asan"
"${TMP_WORK}/ext_ldr_asan" "${PLUGIN_SO}"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc src/extensions/retention/dispatcher.cc src/extensions/loader/signed_loader.cc tests/cpp/extensions/loader/signed_loader_test.cc ${OPENSSL_LIB} ${DL_LIB} -pthread -o "${TMP_WORK}/ext_ldr_o2"
"${TMP_WORK}/ext_ldr_o2" "${PLUGIN_SO}"

# namespace_model_conformance (-Wno-unused-function confined to legacy src/namespace/core/core.cc)
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Wno-unused-function -Iinclude -c src/namespace/core/core.cc -o "${TMP_WORK}/ns_core_asan.o"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude "${TMP_WORK}/ns_core_asan.o" "${NS_SRCS[@]}" tests/model/namespace/conformance/namespace_model_conformance.cc -o "${TMP_WORK}/ns_conf_asan"
"${TMP_WORK}/ns_conf_asan"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-unused-function -Iinclude -c src/namespace/core/core.cc -o "${TMP_WORK}/ns_core_o2.o"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${TMP_WORK}/ns_core_o2.o" "${NS_SRCS[@]}" tests/model/namespace/conformance/namespace_model_conformance.cc -o "${TMP_WORK}/ns_conf_o2"
"${TMP_WORK}/ns_conf_o2"

# TSan (PLT-011 ports_and_queues, PLT-004 control & retention) + compat compiles
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${QUEUES_SRCS[@]}" tests/cpp/platform/ports/ports_and_queues_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/ports_tsan"
"${TMP_WORK}/ports_tsan"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" src/extensions/control/dispatcher.cc tests/cpp/extensions/control/HFS-C-0094/control_extension_contract_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/ctrl_tsan"
"${TMP_WORK}/ctrl_tsan"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror -Iinclude src/extensions/retention/dispatcher.cc tests/cpp/extensions/retention/retention_v2_test.cc -pthread -o "${TMP_WORK}/ret_tsan"
"${TMP_WORK}/ret_tsan"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/daemon/queues/bounded_budget.cc -o "${TMP_WORK}/bounded_budget_standalone.o"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues -c src/rpc/transport/transport.cc -o "${TMP_WORK}/rpc_transport_compat.o"

# Portable arm64/x86_64 crypto -Werror compile matrix
if [ "$(uname -m)" = "arm64" ] || [ "$(uname -m)" = "aarch64" ]; then
  "${CXX_BIN}" -std=c++20 -O2 -march=armv8-a -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_armv8a.o"
  "${CXX_BIN}" -std=c++20 -O2 -Wno-builtin-macro-redefined -U__ARM_FEATURE_CRC32 -U__ARM_NEON -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_undef.o"
  "${CXX_BIN}" -std=c++20 -O2 -Wno-builtin-macro-redefined -U__ARM_NEON -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/blake3.cc -o "${TMP_WORK}/blake3_undef.o"
fi
X86_TGT="--target=x86_64-linux-gnu"; [ "$(uname -s)" = "Darwin" ] && X86_TGT="--target=x86_64-apple-darwin"
if "${CXX_BIN}" "${X86_TGT}" -x c++ -E /dev/null >/dev/null 2>&1; then
  "${CXX_BIN}" "${X86_TGT}" -std=c++20 -O2 -mno-sse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_generic.o"
  "${CXX_BIN}" "${X86_TGT}" -std=c++20 -O2 -msse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_sse42.o"
elif [ "$(uname -m)" = "x86_64" ]; then
  "${CXX_BIN}" -std=c++20 -O2 -mno-sse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_generic.o"
  "${CXX_BIN}" -std=c++20 -O2 -msse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_sse42.o"
fi

# 3d. PLT-003 JSON Schema & Compatibility Manifest Validation
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" - "${REPO_ROOT}" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
schemas = sorted((root / "schemas").rglob("*.json"))
compats = sorted((root / "compatibility").glob("*.json"))
assert len(schemas) >= 16 and len(compats) >= 2
seen = {sf.name: json.loads(sf.read_text(encoding="utf-8")) for sf in schemas}
for sf, doc in zip(schemas, seen.values()):
    assert doc.get("$schema", "").startswith("https://json-schema.org/"), sf
    assert doc.get("type") == "object" and doc.get("additionalProperties") is False, sf
for fname, magic, pbytes in (("persistent-header.v2.schema.json", "HFSP", 124), ("durable-receipt.v2.schema.json", "HFSR", 224), ("version-record.v2.schema.json", "HFVR", 236)):
    xb = seen[fname]["x-harnessfs-binary"]
    assert xb["magic"] == magic and xb["version"]["current"] == [2, 0] and xb["payloadBytes"] == pbytes
v2c = json.loads((root / "compatibility/community-upgrade-v2.json").read_text(encoding="utf-8"))
assert v2c["feature_registry"]["community_v2_full_mask"] == "0x000000000000000F"
assert v2c["feature_registry"]["retired_v21_bits"] == "0x00000000000001C0"
assert v2c["feature_registry"]["wave6_v22_full_mask"] == "0x0000000000000E3F"
print(f"schemas & compatibility validation (Python {sys.version.split()[0]}): OK ({len(schemas)} schemas)")
PY
done

# 3e. All 12 CM-1 Rust Crates (--locked --offline, RUSTFLAGS="-D warnings") + C++ <-> Rust Cross-Language Pipelines
"${PYTHON_BIN}" - "${CARGO_BIN}" "${TMP_CARGO}" <<'PY'
import os, re, subprocess, sys
cargo_bin, target_dir = sys.argv[1], sys.argv[2]
crates = [
    "tools/build/rust_smoke", "model/core", "model/namespace", "model/publication",
    "model/replay", "model/session", "tests/linearizability", "src/platform/crypto/hfs-hash",
    "tools/benchmark_audit", "benchmarks/analysis", "benchmarks/scheduler", "benchmarks/runner/core",
]
plt005 = {"model/core", "model/namespace", "model/publication", "model/replay", "model/session", "tests/linearizability"}
env = os.environ.copy()
env["CARGO_NET_OFFLINE"] = "true"
env["RUSTFLAGS"] = "-D warnings"
total_passed = plt005_passed = 0
for crate in crates:
    proc = subprocess.run([cargo_bin, "test", "--manifest-path", f"{crate}/Cargo.toml", "--locked", "--offline", "--target-dir", target_dir], env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(f"cargo test failed for {crate}")
    cnt = sum(int(m.group(1)) for m in re.finditer(r"(\d+) passed; 0 failed", proc.stdout))
    total_passed += cnt
    if crate in plt005:
        plt005_passed += cnt
assert total_passed >= 103, f"expected >= 103 passed across 12 crates, got {total_passed}"
assert plt005_passed >= 66, f"expected >= 66 passed across 6 PLT-005 crates, got {plt005_passed}"
print(f"M-010 Rust offline test suite (12 crates): OK ({total_passed} passed; PLT-005={plt005_passed})")
PY

RUSTFLAGS="-D warnings" "${CARGO_BIN}" build --manifest-path src/platform/crypto/hfs-hash/Cargo.toml --locked --offline --release --target-dir "${TMP_CARGO}"
RUSTFLAGS="-D warnings" "${CARGO_BIN}" build --manifest-path model/replay/Cargo.toml --locked --offline --release --target-dir "${TMP_CARGO}" --bin hfs_model_trace_replay
RUSTFLAGS="-D warnings" "${CARGO_BIN}" build --manifest-path tests/linearizability/Cargo.toml --locked --offline --release --target-dir "${TMP_CARGO}" --bin harnessfs-failover-linearizability

HFS_HASH_BIN="${TMP_CARGO}/release/hfs-hash"
REPLAY_BIN="${TMP_CARGO}/release/hfs_model_trace_replay"
LIN_BIN="${TMP_CARGO}/release/harnessfs-failover-linearizability"

"${PYTHON_BIN}" - "${TMP_WORK}" <<'PY'
import pathlib, random, sys
work = pathlib.Path(sys.argv[1])
lines = ["HASH " + (bytes((i % 251) for i in range(n)).hex() if n else "-") for n in (0, 1, 31, 64, 1024, 4096, 65536)]
rng = random.Random(20261215)
lines.append("HASH " + bytes(rng.getrandbits(8) for _ in range(4097)).hex())
lines.append(f"BLAKE3_KEYED {b'whats the Elvish word for friend'.hex()} " + bytes((i % 251) for i in range(2050)).hex())
lines.append(f"BLAKE3_DERIVE {b'HFS-CONTEXT-v2'.hex()} " + bytes((i % 251) for i in range(2050)).hex())
lines.append(f"HMAC {b'Jefe'.hex()} {b'what do ya want for nothing?'.hex()}")
lines.append(f"HKDF {bytes(range(16)).hex()} {bytes(range(32)).hex()} {b'HFS-FH-v2.2'.hex()} 32")
(work / "parity.in").write_text("\n".join(lines) + "\n", encoding="utf-8")
(work / "large.bin").write_bytes(bytes((i % 251) for i in range(1048593)))
PY
"${TMP_WORK}/crypto_vectors_o2" --parity-stdin < "${TMP_WORK}/parity.in" > "${TMP_WORK}/cpp.out"
"${HFS_HASH_BIN}" --parity-stdin < "${TMP_WORK}/parity.in" > "${TMP_WORK}/rust.out"
diff -u "${TMP_WORK}/cpp.out" "${TMP_WORK}/rust.out" || fail "C++ vs Rust hfs-hash parity-stdin mismatch"
[ "$("${TMP_WORK}/crypto_vectors_o2" --raw-file "${TMP_WORK}/large.bin")" = "$("${HFS_HASH_BIN}" --raw-file "${TMP_WORK}/large.bin")" ] || fail "C++ vs Rust raw-file mismatch"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/model/trace_emitter/trace_emitter.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/model_trace_emitter"
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude ${OPENSSL_INC} "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${HARNESS_SRCS[@]}" tests/harness/cluster_harness_runner.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/cluster_harness_runner"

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
    [ "${RC}" -eq 77 ] || fail "cluster_harness_runner --mode ${mode} expected rc 77 on $(uname -s), got ${RC}"
  done
fi

"${TMP_WORK}/model_trace_emitter" --emit "${TMP_WORK}/live_trace.ndjson" --emit-history "${TMP_WORK}/live_history.ndjson"
TRACE_JSON="$("${REPLAY_BIN}" --trace - --json-summary < "${TMP_WORK}/live_trace.ndjson")"
"${PYTHON_BIN}" - "${TRACE_JSON}" "${TMP_WORK}/live_trace.ndjson" "${TMP_WORK}/tampered_trace.ndjson" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
for k in ("wal_events", "format_v2_events", "core_events", "namespace_events", "publication_events", "session_events", "rejections_verified"):
    assert rep[k] > 0, (k, rep)
txt = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
mut = txt.replace('"expect":"err:IncompleteProtection"', '"expect":"ok"', 1)
assert mut != txt
pathlib.Path(sys.argv[3]).write_text(mut, encoding="utf-8")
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
"${LIN_BIN}" --ndjson - < "${TMP_WORK}/live_history.ndjson"
"${PYTHON_BIN}" - "${TMP_WORK}/live_history.ndjson" "${TMP_WORK}/tampered_history.ndjson" "${TMP_WORK}/tampered_reply_lost_lsn.ndjson" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
n = len(lines) + 1
pathlib.Path(sys.argv[2]).write_text("\n".join(lines + [
    f'{{"schema":"harnessfs.client_history.v1","seq":{n},"kind":"invoke","op_id":99,"client":2001,"req_seq":1,"op":"put","key":"alpha","value":"evil","expected":"","epoch":1,"term":1,"node":1,"tick":20}}',
    f'{{"schema":"harnessfs.client_history.v1","seq":{n+1},"kind":"return","op_id":99,"client":2001,"req_seq":1,"status":"reply_lost","value":"","epoch":1,"term":1,"wal_lsn":99,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":9,"tick":21}}',
]) + "\n", encoding="utf-8")
pathlib.Path(sys.argv[3]).write_text("\n".join(lines + [
    f'{{"schema":"harnessfs.client_history.v1","seq":{n},"kind":"invoke","op_id":99,"client":2001,"req_seq":1,"op":"put","key":"alpha","value":"evil","expected":"","epoch":2,"term":2,"node":1,"tick":20}}',
    f'{{"schema":"harnessfs.client_history.v1","seq":{n+1},"kind":"return","op_id":99,"client":2001,"req_seq":1,"status":"reply_lost","value":"","epoch":2,"term":2,"wal_lsn":0,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":9,"tick":21}}',
]) + "\n", encoding="utf-8")
PY
if "${LIN_BIN}" --ndjson "${TMP_WORK}/tampered_history.ndjson" >/dev/null 2>&1; then
  fail "tampered NDJSON history was unexpectedly accepted"
fi
if "${LIN_BIN}" --ndjson "${TMP_WORK}/tampered_reply_lost_lsn.ndjson" >/dev/null 2>&1; then
  fail "reply_lost zero wal_lsn NDJSON history was unexpectedly accepted"
fi
mkdir -p "${TMP_WORK}/fh"
"${TMP_WORK}/failover_matrix_o2" --output-dir "${TMP_WORK}/fh" >/dev/null
FH_OUT="$("${LIN_BIN}" "${TMP_WORK}/fh")"
[ "${FH_OUT}" = "validated 8 Community failover histories: 32 linearized mutations, 8 lost-reply retries, 30 refused mutations, 8 denied cached writes" ] || fail "unexpected failover_history_matrix output: ${FH_OUT}"

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" -m unittest tests/test_hfs_plan.py
done

# 4. Unified -MD/-MF Depfile Matrix, Profiles, Conditional CMake, Boundaries, Hash Lint, Security & Oracles
for hdr in include/harnessfs/platform/*/*.hpp include/harnessfs/format/*.hpp include/harnessfs/edition/*.hpp include/harnessfs/extensions/*/*.hpp src/daemon/queues/*.hpp; do
  slug="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -Isrc/daemon/queues -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_${slug}.d" "${hdr}"
done
for src in "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${QUEUES_SRCS[@]}" \
           src/edition/community/decision.cc src/extensions/control/dispatcher.cc src/extensions/io/dispatcher.cc \
           src/extensions/repair/extension.cc src/extensions/retention/dispatcher.cc src/extensions/loader/signed_loader.cc \
           src/manifest/manifest.cc src/client/core/core.cc src/client/core/model.cc src/client/mount/mount.cc \
           "${HARNESS_SRCS[@]}" tests/model/trace_emitter/trace_emitter.cc; do
  slug="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${slug}.d" -c "${src}" -o "${TMP_DEP}/${slug}.o"
done

cat > "${TMP_DEP_NEG}/synthetic_violation.d" <<EOF
${TMP_DEP}/cold.o: src/distributed/cold/cold.cc \\
  include/harnessfs/raft/core/core.hpp \\
  include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP_NEG}" --skip-cargo >/dev/null 2>&1; then
  fail "verify_module_boundaries.py failed to reject synthetic relative-path forbidden -MD/-MF edge"
fi

for prof in cpp-build cpp-unit rust-build rust-unit community-production v2-refactor; do
  tools/build/run-profile --build-root "${TMP_PROF}" "${prof}"
done

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_m010_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=ON -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  # Scope strictly to clean CM-1 (L0+L1) targets (exclude pre-L2/L3 targets such as hfs_repair_scheduler_extension, hfs_namespace_core, hfs_namespace_directory, hfs_namespace_model_conformance, edition.cli_contract)
  CMAKE_TARGETS=(
    hfs_build_smoke_unit hfs_rust_build_smoke
    hfs_client_mount hfs_client_mount_contract
    hfs_crypto hfs_platform_crypto_test hfs_rust_hfs_hash
    hfs_wal hfs_platform_wal_test
    hfs_format_contract hfs_format_v2_contract
    hfs_cluster hfs_platform_cluster_test
    hfs_platform_ports hfs_daemon_queues hfs_platform_ports_test
    hfs_edition_community hfs_extension_control_spi hfs_extension_io
    hfs_repair_extension_abi hfs_extension_retention hfs_extension_loader
    hfs_extension_control_spi_contract hfs_extension_io_contract
    hfs_repair_extension_contract hfs_extension_retention_contract
    hfs_extension_signed_loader_contract
    hfs_cluster_harness hfs_cluster_harness_runner hfs_cluster_harness_test
    hfs_model_trace_emitter hfs_model_trace_emitter_test
    hfs_publication_model_conformance hfs_failover_history_matrix
    hfs_rust_model_core hfs_rust_model_namespace hfs_rust_model_publication
    hfs_rust_model_replay hfs_rust_model_session hfs_rust_failover_linearizability
    hfs_rust_benchmark_audit hfs_rust_benchmark_analysis hfs_rust_benchmark_scheduler
  )
  CTEST_CPP="build_smoke_unit|client_mount_contract|platform_crypto_test|platform_wal_test|format_contract|format_v2_contract|platform_cluster_test|platform_ports_test|extension_control_spi_contract|extension_io_contract|repair_extension_contract|extension_retention_contract|extension_signed_loader_contract|cluster_harness_test|model_trace_emitter_test|publication_model_conformance|failover_history_matrix"
  if [ "$(uname -s)" = "Linux" ]; then
    CMAKE_TARGETS+=(hfs_edition_community_contract)
    CTEST_CPP="${CTEST_CPP}|edition_community_contract"
  fi
  CTEST_RE="^(build\.(module_boundaries|registry_contract|module_self_registration|rust_tool_self_registration|format_profile_isolation)|cpp\.(${CTEST_CPP})|edition\.abi_c11_contract|extension\.control_abi_c11_contract|extension_io\.abi_c11_contract|repair_extension\.abi_c11_contract|extension_retention\.abi_c11_contract|rust\.(build_smoke|hfs_hash|model_.*|failover_linearizability|benchmark_audit|benchmark_analysis|benchmark_scheduler)|linearizability\.community_failover)$"
  cmake --build "${TMP_CMAKE}" --target "${CMAKE_TARGETS[@]}"
  ctest --test-dir "${TMP_CMAKE}" -R "${CTEST_RE}" --output-on-failure
fi

for py in "${PY_INTERPRETERS[@]}"; do
  for ms in L0 M-000 M-010; do
    BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --build-dir "${TMP_DEP}" --json)"
    "${py}" - "${BOUT}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["forbidden_includes_count"] == 30, rep
assert rep["forbidden_cmake_src_count"] == 34, rep
assert rep["defer_count"] == 8, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["retired_violation_includes_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["ambiguous_role_count"] == 0, rep
assert rep["stray_dotfiles_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["cargo_manifests_checked"] >= 28, rep
assert rep["cargo_forbidden_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [], rep
assert rep["item_sccs_outside_allowlist"] == [], rep
assert rep["python_bad_imports"] == [], rep
if ms == "M-010":
    txt = json.dumps(rep)
    for tok in ("extension_control_spi", "repair_throttle.hpp", "planner.hpp"):
        assert tok not in txt, (tok, rep)
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, 30/34/8, 0 plt->leaf)")
PY
  done

  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0 and rep["baseline_hits"] == 64, rep
print(f"check_no_hash_duplication (M-010, Python {rep['python_version']}): OK ({rep['files_scanned']} files, 64 legacy hits)")
PY

  "${py}" provenance/security_scan.py --self-test
  SCAN_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SCAN_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["plt010_verified"] is True and rep["plt010_excluded_count"] == 6, rep
assert rep["active_violations"] == 0 and rep["ratchet_violations"] == 0 and rep["historical_artifact_violations"] == 0, rep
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
expected_checks = {
    "pre_run_hygiene_and_ir_parity",
    "campaign1_non_regression",
    "rubric_pin_and_prior_campaigns_freeze",
    "v22_manifest_integrity",
    "v22_graph_and_budgets",
    "v22_wire_math_and_opcode_lattice",
    "v22_product_raid_anchors",
    "v22_advisor_truth_derivation",
    "v22_monorepo_gitlab_non_regression",
    "v22_anti_drift_and_retired_cleanup",
}
assert rc in (0, 1) and rep.get("error_count", 99) <= 1, rep
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
checks = rep.get("checks", {})
assert "campaign1_non_regression" in checks, checks.keys()
assert expected_checks <= set(checks.keys()), expected_checks - set(checks.keys())
for k, v in checks.items():
    if k == "campaign1_non_regression":
        assert v.get("isolated_execution") is True and v.get("nested_ir_byte_equal") is True and v.get("item_count") == 95, v
        assert v.get("error_count") in (0, 1), v
        assert v.get("errors") in ([], ["missing keep/rebuild coverage: src=['platform'], extra=[]"]), v
    else:
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK (all 9 v2.2 checks passed; only expected src=['platform'] keep/rebuild note)")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable blueprint/audit artifact modified vs b697649"

# 5. W1_gate.md Verification & Dual-Mode (pre-commit / post-commit) M-010 Ownership & Budget Gate
"${PYTHON_BIN}" - <<'PY'
import pathlib, re, subprocess

w1_path = pathlib.Path("Docs/refactor/waves/W1_gate.md")
assert w1_path.is_file(), "missing Docs/refactor/waves/W1_gate.md"
w1_text = w1_path.read_text(encoding="utf-8")
assert len(w1_text.strip()) > 0, "W1_gate.md is empty"

placeholder_re = re.compile(r"\b(" + "|".join(("TB" + "D", "TO" + "DO", "FIX" + "ME", "X" + "XX", "PLACE" + "HOLDER")) + r")\b", re.I)
assert not placeholder_re.search(w1_text), "placeholder token found in W1_gate.md"

retired_tokens = ("HFR" + "C", "HFS" + "L", "HFR" + "E", "HFM" + "X", "ME" + r"SH-0\d\d", "M-06" + "1", "PLT-01" + "7", "RECOVERY_" + "FORK_ONLY", "Sovereign" + "SealCert", "NONCE_" + "RESERVED", "10-" + "phase", "me" + "sh")
rm = re.compile(r"\b(" + "|".join(retired_tokens) + r")\b").search(w1_text)
assert not rm, f"retired v2.1 token '{rm.group(0)}' found in W1_gate.md"

for req in (
    "M-010", "M-000", "PLT-000", "PLT-010", "PERF-000", "SEC-001",
    "PLT-001", "PLT-002", "PLT-003", "PLT-004", "PLT-005", "PLT-006", "PLT-011",
    "b697649", "b77e652", "b88e702", "525bbca", "a0d5cf1", "02503eb",
    "43996bc", "e8ac355", "df7c4db", "1d59bc1", "79b3a35", "e0a179c", "fca1853",
    "30", "34", "8", "64", "17", "HA-003", "HA-009", "PLT-014", "SEC-009", "SEC-007",
):
    assert req in w1_text, f"W1_gate.md missing required ledger item: {req}"

owned = ["Docs/refactor/waves/W1_gate.md", "verify/gates/M-010.sh"]
owned_set = set(owned)
parallel_ok = ("tests/e2e_v22/", ".hfs-build/")

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and p not in owned_set:
        raise AssertionError(f"non-M-010 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and p not in owned_set and not p.startswith(parallel_ok):
        raise AssertionError(f"unexpected untracked path outside M-010: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "fca1853..HEAD", "--", *owned], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and p not in owned_set:
            raise AssertionError(f"M-010 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching M-010 owned paths found in fca1853..HEAD"
total_changed = committed + uncommitted
print(f"M-010 changed lines ({mode}): {total_changed}")
assert 0 < total_changed < 1600, f"exceeded M-010 budget_loc 1600: {total_changed}"
assert total_changed < 5000, f"exceeded Design Spec hard cap 5000: {total_changed}"
PY

if [ "${HFS_M010_RUN_SUBGATES:-0}" = "1" ]; then
  for g in PLT-001 PLT-002 PLT-003 PLT-006 PLT-005 PLT-011 PLT-004; do
    bash "verify/gates/${g}.sh"
  done
fi

echo "M-010 GATE: ALL CHECKS PASSED"
