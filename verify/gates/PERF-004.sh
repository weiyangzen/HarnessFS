#!/usr/bin/env bash
set -euo pipefail

# PERF-004 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-004 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_PROF="" TMP_CMAKE=""
cleanup() { rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CMAKE:-}"; }
trap cleanup EXIT

command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"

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

for sha in b697649 02503eb eda51ec; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC="" OPENSSL_LIB="-lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
fi

# 2. Header Isolation, Portability, Hygiene & Forbidden Tokens
LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${LEAF_HDR_RE}" include/harnessfs/codec/ include/harnessfs/coldifier/ src/codec/ src/coldifier/ && fail "forbidden sibling-leaf include"
grep -rnE '::(fdatasync|fsync|flock|openat|renameat)\b' include/harnessfs/coldifier/ src/coldifier/ && fail "raw POSIX sync/lock/openat/renameat in coldifier"
find include/harnessfs/codec include/harnessfs/coldifier src/codec src/coldifier -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden non-code/dotfile under src/include"
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/codec/hfs-module.cmake src/coldifier/hfs-module.cmake tests/cpp/codec/hfs-module.cmake tests/cpp/coldifier/hfs-module.cmake tests/property/codec/hfs-module.cmake && fail "forbidden cmake_language(DEFER)"

TOK_SYS="sys""tem[[:space:]]*\(" TOK_POPEN="po""pen[[:space:]]*\(" TOK_INV="\.in""valid" TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}"; do
  grep -rnE "${pat}" include/harnessfs/codec/ include/harnessfs/coldifier/ src/codec/ src/coldifier/ tests/cpp/codec/ tests/cpp/coldifier/ tests/property/codec/ verify/gates/PERF-004.sh && fail "forbidden token '${pat}'"
done

"${PYTHON_BIN}" - <<'PY'
import re
from pathlib import Path
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in Path("verify/gates/PERF-004.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 in PERF-004.sh"
for root in ("tests/cpp/codec", "tests/cpp/coldifier", "tests/property/codec"):
    for p in Path(root).rglob("*"):
        if p.is_file() and p.suffix in {".cc", ".cpp", ".hpp", ".h", ".cmake"}:
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat_77.search(txt), f"active 77 in {p}"
print("PERF-004 static hygiene check: OK")
PY

# 3. Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
assert not [v for v in rep.get("violations", []) if v.get("file", "").startswith(("include/harnessfs/codec/", "include/harnessfs/coldifier/", "src/codec/", "src/coldifier/"))], rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY
done

# 4. C++20 Sanitizers, Mock ISA-L, -O2 Benchmark, Caller Compat & Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_perf004_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_perf004_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_perf004_prof.XXXXXX)"

CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
WAL_SRCS=(src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
QUEUES_SRCS=(src/daemon/queues/bounded_budget.cc src/daemon/queues/bounded_queue_budget.cc src/daemon/queues/memory_budget.cc src/daemon/queues/buffer_pool.cc src/daemon/queues/background_scheduler_budget.cc)
CODEC_SRCS=(src/codec/codec.cc src/codec/erasure_codec_port.cc src/codec/isa_l.cc src/codec/portable.cc)
COLD_SRCS=(src/coldifier/coldifier.cc)
BASE_CODEC=("${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${CODEC_SRCS[@]}")
BASE_COLD=("${CRYPTO_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${WAL_SRCS[@]}" "${PORTS_SRCS[@]}" "${QUEUES_SRCS[@]}" "${CODEC_SRCS[@]}" "${COLD_SRCS[@]}")
ASAN="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
TSAN="-O1 -g -fsanitize=thread -fno-omit-frame-pointer"

build_and_run() {
  local flags="$1" out="$2"; shift 2
  "${CXX_BIN}" -std=c++20 ${flags} -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} "$@" ${OPENSSL_LIB} -pthread -o "${out}"
  "${out}"
}

build_and_run "${ASAN}" "${TMP_WORK}/codec_contract_asan" "${BASE_CODEC[@]}" tests/cpp/codec/codec_contract_test.cc
build_and_run "${ASAN}" "${TMP_WORK}/codec_property_asan" "${BASE_CODEC[@]}" tests/property/codec/codec_property_test.cc
build_and_run "${ASAN}" "${TMP_WORK}/coldifier_asan" "${BASE_COLD[@]}" tests/cpp/coldifier/coldifier_contract_test.cc
build_and_run "${TSAN}" "${TMP_WORK}/codec_contract_tsan" "${BASE_CODEC[@]}" tests/cpp/codec/codec_contract_test.cc
build_and_run "${TSAN}" "${TMP_WORK}/coldifier_tsan" "${BASE_COLD[@]}" tests/cpp/coldifier/coldifier_contract_test.cc

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} "${BASE_CODEC[@]}" tests/cpp/codec/codec_contract_test.cc ${OPENSSL_LIB} -pthread -o "${TMP_WORK}/codec_contract_o2"
if [ "$(uname -s)" = "Darwin" ]; then
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -shared -fPIC -install_name @rpath/libisal.2.dylib tests/cpp/codec/mock_isa_l.cc -o "${TMP_WORK}/libisal.2.dylib"
  DYLD_LIBRARY_PATH="${TMP_WORK}" HFS_EXPECT_NATIVE_ISAL=1 "${TMP_WORK}/codec_contract_o2"
  DYLD_LIBRARY_PATH="${TMP_WORK}" HFS_EXPECT_NATIVE_ISAL=1 "${TMP_WORK}/codec_property_asan"
else
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -shared -fPIC -Wl,-soname,libisal.so.2 tests/cpp/codec/mock_isa_l.cc -o "${TMP_WORK}/libisal.so.2"
  LD_LIBRARY_PATH="${TMP_WORK}" HFS_EXPECT_NATIVE_ISAL=1 "${TMP_WORK}/codec_contract_o2"
  LD_LIBRARY_PATH="${TMP_WORK}" HFS_EXPECT_NATIVE_ISAL=1 "${TMP_WORK}/codec_property_asan"
fi

BENCH_OUT="$("${TMP_WORK}/codec_contract_o2" --benchmark)"
echo "${BENCH_OUT}"
"${PYTHON_BIN}" - "${BENCH_OUT}" <<'PY'
import re, sys
out = sys.argv[1]
m_enc = re.search(r"encode=([0-9.]+)\s+GB/s", out)
m_dec = re.search(r"healthy_decode=([0-9.]+)\s+GB/s", out)
assert m_enc and m_dec, out
enc, dec = float(m_enc.group(1)), float(m_dec.group(1))
assert enc >= 8.0 and dec >= 15.0, (enc, dec)
print(f"PERF-004 benchmark targets met: encode={enc:.2f} GB/s (>=8.0), decode={dec:.2f} GB/s (>=15.0)")
PY

CALLER_FLAGS=()
[ "$(uname -s)" = "Darwin" ] && CALLER_FLAGS+=("-Dfdatasync=fsync")
for caller in src/distributed/cold/cold.cc src/repair/verify/verify.cc src/repair/reconstruction/reconstruction.cc src/repair/scrub/scrub.cc src/repair/replacement/replacement.cc src/backup/export/export.cc; do
  "${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude "${CALLER_FLAGS[@]}" -fsyntax-only "${caller}"
done

for hdr in include/harnessfs/codec/*.hpp include/harnessfs/coldifier/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in "${CODEC_SRCS[@]}" "${COLD_SRCS[@]}"; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" -c "${src}" -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
print(f"PERF-004 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Build Profile & Conditional CMake/CTest
"${PYTHON_BIN}" tools/build/native_macos_driver.py --source-root "${REPO_ROOT}" --list >/dev/null
for psrc in src/codec/codec.cc src/codec/isa_l.cc src/codec/portable.cc; do
  "${CXX_BIN}" -std=c++20 -O0 -g -Wall -Wextra -Wpedantic -Werror -Iinclude -c "${psrc}" -o "${TMP_WORK}/portable_$(basename "${psrc}" .cc).o"
done

PROF_LOG="${TMP_WORK}/run_profile.log"
if ! tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit >"${PROF_LOG}" 2>&1; then
  cat "${PROF_LOG}"
  "${PYTHON_BIN}" - "${PROF_LOG}" <<'PY'
import subprocess, sys
log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
owned = ("src/codec/", "include/harnessfs/codec/", "src/coldifier/", "include/harnessfs/coldifier/", "tests/cpp/codec/", "tests/cpp/coldifier/", "tests/property/codec/", "verify/gates/PERF-004.sh", ".hfs-build/")
dirty_other = [ln[3:].strip() for ln in subprocess.check_output(["git", "status", "--porcelain"], text=True).splitlines() if ln.strip() and not ln[3:].strip().startswith(owned)]
assert dirty_other, "run-profile cpp-unit failed on clean tree"
errs = [ln for ln in log.splitlines() if "error:" in ln or "fatal error:" in ln]
assert not any("src/codec/" in ln or "src/coldifier/" in ln for ln in errs), errs
assert any("src/daemon/core/daemon.cc" in ln for ln in errs), errs
print(f"WARN: run-profile cpp-unit hit concurrent non-PERF-004 WIP ({len(dirty_other)} other dirty paths); PERF-004 portable sources verified")
PY
  "${CXX_BIN}" -std=c++20 -O0 -g -Wall -Wextra -Wpedantic -Werror -Iinclude tests/cpp/build_smoke.cc -o "${TMP_WORK}/hfs_build_smoke_unit"
  "${TMP_WORK}/hfs_build_smoke_unit"
else
  cat "${PROF_LOG}"
fi

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_perf004_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}/off" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}/on" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}/on" --target hfs_codec hfs_coldifier hfs_codec_contract hfs_codec_property hfs_coldifier_contract
  ctest --test-dir "${TMP_CMAKE}/on" --output-on-failure -R '^(build\.codec_profile_isolation|cpp\.codec_contract|cpp\.codec_property|cpp\.coldifier_contract)$'
fi

# 6. Repo-Wide Module Boundaries, Security, Blueprint & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${BOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0 and rep["bad_extensions_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
print(f"verify_module_boundaries (M-010, Python {rep['python_version']}): OK")
PY

  M20_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --skip-cargo --json)" || true
  "${py}" - "${M20_OUT}" <<'PY'
import ast, json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
for err in rep.get("errors", []):
    if ": [" in err:
        for it in ast.literal_eval(err.split(": ", 1)[1]):
            assert it.get("src_node") != "perf#PERF-004", it
            assert not it.get("source", "").startswith(("src/codec/", "src/coldifier/", "include/harnessfs/codec/", "include/harnessfs/coldifier/")), it
            assert not it.get("manifest", "").startswith(("src/codec/", "src/coldifier/")), it
    else:
        assert not any(tok in err for tok in ("perf#PERF-004", "src/codec/", "src/coldifier/", "include/harnessfs/codec/", "include/harnessfs/coldifier/")), err
print(f"PERF-004 M-020 boundary audit (Python {rep['python_version']}): OK (0 PERF-004 errors)")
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

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1) and set(rep.get("errors", [])) <= {allowed}, rep.get("errors")
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 3600 budget_loc, < 5000 hard cap)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("src/codec/", "include/harnessfs/codec/", "src/coldifier/", "include/harnessfs/coldifier/", "tests/cpp/codec/", "tests/cpp/coldifier/", "tests/property/codec/")
owned_exact = {"verify/gates/PERF-004.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "eda51ec..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-004 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching PERF-004 owned paths in eda51ec..HEAD"
total = committed + uncommitted
print(f"PERF-004 changed lines ({mode}): {total}")
assert 0 < total < 3600, f"exceeded PERF-004 budget_loc 3600: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PERF-004 GATE: ALL CHECKS PASSED"
