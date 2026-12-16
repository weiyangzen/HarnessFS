#!/usr/bin/env bash
set -euo pipefail

# HA-012 Verification Gate — Wave-6 Repository-Aware & Cell-Scoped Backup/Restore COMPLETE/DEGRADED/UNAVAILABLE/UNVERIFIED Adapter (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HA-012 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-012 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_w6_ha"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep" "${BUILD_DIR}/depneg"

command -v git >/dev/null 2>&1 || fail "git required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]]; then PY_INTERPRETERS+=("${cand}"); fi
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary required"

OPENSSL_INC=""; OPENSSL_LIB="-lcrypto"; CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

# 1. Static Hygiene, Zero-Sibling-Leaf & Zero-Active-77 Audit
"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".")
owned_dirs = [
    repo / "include/harnessfs/restore/w6",
    repo / "src/backup/w6",
    repo / "src/restore/w6",
    repo / "tests/disaster_recovery/w6",
]
allowed_backup_hfs = re.compile(r"^harnessfs/(?:backup|platform|format)/")
allowed_restore_hfs = re.compile(r"^harnessfs/(?:restore|backup|platform|format)/")
inc_re = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
bad_toks = (
    "sys" + "tem(", "pop" + "en(", "::fda" + "tasync", "192.168." + "50.",
    "PRI" + "VATE KEY", "TB" + "D", "TO" + "DO", "FIX" + "ME", "PLACE" + "HOLDER",
    "HFS_DEFER_" + "FILE_DURABILITY", "HFS_ALLOW_" + "FILE_DEVICE", "RESULT_" + "BASE",
)
pat_inv = re.compile(r"\.inva" + r"lid(?![A-Za-z0-9_])", re.I)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")

files = []
for d in owned_dirs:
    assert d.is_dir(), f"missing directory {d}"
    ds = [p for p in sorted(d.rglob("*")) if p.is_file()]
    assert ds, f"empty directory {d}"
    files.extend(ds)

for p in files:
    rel = p.relative_to(repo).as_posix()
    assert not p.name.startswith(".") and p.suffix not in {".md", ".txt", ".json"}, f"stray file {rel}"
    txt = p.read_text(encoding="utf-8", errors="replace")
    for m in inc_re.finditer(txt):
        h = m.group(1)
        if rel.startswith("include/harnessfs/restore/w6/"):
            assert not h.startswith("openssl/") and h != "blake3.h", f"raw crypto header {h} in {rel}"
        if h.startswith("harnessfs/") and not rel.startswith("tests/"):
            if rel.startswith("src/backup/w6/"):
                assert allowed_backup_hfs.match(h), f"forbidden include {h} in backup leaf {rel}"
            else:
                assert allowed_restore_hfs.match(h), f"forbidden sibling-leaf include {h} in {rel}"
    if p.name.endswith(".cmake"):
        assert not ("cmake_language" in txt.lower() and "defer" in txt.lower()), f"DEFER in {rel}"
    for tok in bad_toks:
        assert tok not in txt, f"forbidden token {tok} in {rel}"
    assert not pat_inv.search(txt), f"forbidden placeholder TLD in {rel}"
    stripped = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", txt, flags=re.S))
    assert not pat_77.search(stripped), f"active 77 exit/return in {rel}"

gate_txt = (repo / "verify/gates/HA-012.sh").read_text(encoding="utf-8")
for tok in ("sys" + "tem(", "pop" + "en(", "192.168." + "50.", "TB" + "D", "TO" + "DO", "FIX" + "ME", "PLACE" + "HOLDER"):
    assert tok not in gate_txt, f"forbidden token {tok} in HA-012.sh"
assert not pat_inv.search(gate_txt), "forbidden placeholder TLD in HA-012.sh"
gate_lines = [ln.split("#", 1)[0] for ln in gate_txt.splitlines()]
assert not any(pat_77.search(ln) for ln in gate_lines), "active 77 exit/return in HA-012.sh"
print("HA-012 static hygiene & zero-sibling-leaf audit: OK")
PY

# 2. Hash-Duplication & Security Scans
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; print("check_no_hash_duplication M-010 OK", r["python_version"])' "${LINT_M010}"
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone M-020 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan M-020 OK", r["python_version"])' "${SOUT}"
done

# 3. C++20 Compile & Test Matrix (ASan+UBSan, TSan, -O2)
LIB_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc
  src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
  src/store/segment/segment.cc src/store/index/index.cc src/store/recovery/recovery.cc
  src/locator/journal.cc src/store/target/storage_target.cc
  src/locator/w6/product_locator_journal.cc src/store/w6/product_layout_store.cc
  src/restore/backup_restore/backup_restore.cc
  src/backup/w6/cell_dag_backup.cc src/restore/w6/cell_scoped_restore.cc
)

build_and_run_suite() {
  local mode="$1" extra_flags="$2" obj_dir="${BUILD_DIR}/${1}" objs=() pids=()
  for src in "${LIB_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj}" &
    pids+=($!); objs+=("${obj}")
    if [ "${#pids[@]}" -ge 8 ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    tests/disaster_recovery/w6/cell_scoped_dr_contract_test.cc "${objs[@]}" ${OPENSSL_LIB} -pthread \
    -o "${obj_dir}/disaster_w6_contract_test"
  local silent_out
  silent_out="$("${obj_dir}/disaster_w6_contract_test")"
  [ -z "${silent_out}" ] || fail "unexpected stdout without --verbose"
  "${obj_dir}/disaster_w6_contract_test" --verbose
  echo "HA-012 contract suite (${mode}): PASSED"
}

build_and_run_suite asan "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
build_and_run_suite tsan "-O1 -g -fsanitize=thread -fno-omit-frame-pointer"
build_and_run_suite o2 "-O2"

# 4. Header Standalone Syntax, Depfiles & Module Boundary Audit
for hdr in include/harnessfs/restore/w6/*.hpp src/backup/w6/*.hpp; do
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude ${OPENSSL_INC} -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/$(basename "${hdr}" .hpp)_hpp.d" "${hdr}"
done
for src in src/backup/w6/*.cc src/restore/w6/*.cc; do
  base="$(basename "${src}" .cc)"
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${BUILD_DIR}/dep/${base}_cc.d" -c "${src}" -o "${BUILD_DIR}/dep/${base}.o"
done

echo "src/restore/w6/cell_scoped_restore.o: src/restore/w6/cell_scoped_restore.cc include/harnessfs/client/core/core.hpp" > "${BUILD_DIR}/depneg/bad_ha012.d"
"${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1 && fail "failed to reject synthetic forbidden .d edge" || true

for py in "${PY_INTERPRETERS[@]}"; do
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["unowned_src_include_count"]==0 and r["bad_extensions_count"]==0, r; print("verify_module_boundaries M-020 OK", r["python_version"], "edges=", r["depfile_edges_checked"])' "${BM20}"
done

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_backup_w6 hfs_restore_w6 hfs_disaster_w6_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.disaster_w6_contract$'
fi

# 5. Stack, Boundary & Owned-Paths / LOC Budget Validation (< 4500)
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "include/harnessfs/restore/w6/",
    "src/backup/w6/",
    "src/restore/w6/",
    "tests/disaster_recovery/w6/",
)
owned_exact = {"verify/gates/HA-012.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-HA-012 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for ln in subprocess.check_output(args, text=True).splitlines():
        parts = ln.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"HA-012 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p and is_owned(p):
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching HA-012 owned paths"
total = committed + uncommitted
print(f"HA-012 changed lines ({mode}): {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 4500, f"exceeded HA-012 budget_loc 4500: {total}"
assert total < 5000, f"exceeded hard cap 5000: {total}"
PY

echo "HA-012 GATE: ALL CHECKS PASSED"
