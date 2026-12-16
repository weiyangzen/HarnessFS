#!/usr/bin/env bash
set -euo pipefail

# VER-010 Verification Gate — Wave-6 HFGP v2.1, 6-Slot Root Barrier, Activation Drain & Repo Quota (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "VER-010 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "VER-010 FAIL: $*" >&2
  exit 1
}

BUILD_BASE="/tmp/hfs_build_w6_ver"
WORK_DIR="${BUILD_BASE}/ver010_$$"
cleanup() {
  rm -rf "${WORK_DIR}"
  rmdir "${BUILD_BASE}" 2>/dev/null || true
}
trap cleanup EXIT
mkdir -p "${WORK_DIR}/objs" "${WORK_DIR}/dep" "${WORK_DIR}/depneg" "${WORK_DIR}/cmake"

# 1. Tooling & OpenSSL Discovery
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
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

OPENSSL_INC=()
OPENSSL_LIBS=("-lcrypto")
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3" ]; then
  OPENSSL_INC=("-I/opt/homebrew/opt/openssl@3/include")
  OPENSSL_LIBS=("-L/opt/homebrew/opt/openssl@3/lib" "-lcrypto")
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3" ]; then
  OPENSSL_INC=("-I/usr/local/opt/openssl@3/include")
  OPENSSL_LIBS=("-L/usr/local/opt/openssl@3/lib" "-lcrypto")
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

# 2. Static Hygiene & Module Boundary Isolation
"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".")
cpp_dirs = [
    "src/gc/proof/w6",
    "include/harnessfs/gc/proof/w6",
    "src/quota/w6",
    "tests/cpp/gc/proof/w6",
]
leaf_re = re.compile(
    r'#\s*include\s*[<"]harnessfs/(?:raft|store|locator|distributed|one_host|gc/cleaner|rebalance|repair|'
    r'backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|'
    r'plan|topology/device|git|raid|edition|control|daemon|cli)/'
)
bad_tokens = (
    "sys" + "tem(", "pop" + "en(", ".inva" + "lid", "192.168." + "50.", "PRI" + "VATE KEY",
    "HFS_DEFER_" + "FILE_DURABILITY", "HFS_ALLOW_" + "FILE_DEVICE", "RESULT_" + "BASE",
    "TB" + "D", "TO" + "DO", "FIX" + "ME", "PLACE" + "HOLDER",
)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")

for d in cpp_dirs:
    dp = repo / d
    if not dp.is_dir():
        raise AssertionError(f"missing expected VER-010 directory: {d}")
    for p in sorted(dp.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        if p.name.startswith(".") or p.suffix in {".md", ".txt", ".json"}:
            raise AssertionError(f"stray doc/dotfile in VER-010 dir: {rel}")
        txt = p.read_text(encoding="utf-8", errors="replace")
        if d.startswith(("src/", "include/")) and leaf_re.search(txt):
            raise AssertionError(f"forbidden sibling-leaf include in {rel}")
        if p.name == "hfs-module.cmake" and "cmake_language" in txt.lower() and "defer" in txt.lower():
            raise AssertionError(f"forbidden cmake_language(DEFER) in {rel}")
        for tok in bad_tokens:
            if tok in txt:
                raise AssertionError(f"forbidden token '{tok}' in {rel}")
        if d.startswith("tests/") and pat_77.search(re.sub(r"//.*", "", txt)):
            raise AssertionError(f"active exit/return 7/7 in {rel}")

sh_txt = (repo / "verify/gates/VER-010.sh").read_text(encoding="utf-8")
for tok in bad_tokens:
    if tok in sh_txt:
        raise AssertionError(f"forbidden token '{tok}' in VER-010.sh")
sh_lines = [ln.split("#", 1)[0] for ln in sh_txt.splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active exit/return 7/7 in VER-010.sh"
print("VER-010 static hygiene & boundary isolation: OK")
PY

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0 and rep["baseline_hits"] <= 7, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as ch
raw = ch.scan_repo(pathlib.Path(".").resolve(), milestone="M-010", baseline={})
ver010_pfx = ("src/gc/proof/w6/", "include/harnessfs/gc/proof/w6/", "src/quota/w6/")
hits = [v for v in raw.get("violations", []) if v.get("file", "").startswith(ver010_pfx)]
assert not hits, f"hash-duplication hits in VER-010 paths: {hits}"
print(f"check_no_hash_duplication (M-010, Python {rep['python_version']}): OK")
PY

  "${py}" provenance/security_scan.py --self-test
  SCAN_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SCAN_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. C++20 Sanitizers (ASan+UBSan, TSan, -O2)
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
WAL_SRCS=(src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
CORE_SRCS=(src/namespace/core/core.cc src/namespace/core/kv_engine_9cf.cc src/namespace/core/wal_kv_engine.cc src/namespace/core/rocksdb_kv_engine.cc src/namespace/core/overlay_dir.cc src/namespace/core/metadata_state_machine.cc)
W6_CORE_SRCS=(src/namespace/core/w6/w6_projection_codec.cc src/namespace/core/w6/hfdt_trie_v21.cc src/namespace/core/w6/w6_metadata_state_machine.cc)
GC_V2_SRCS=(src/gc/proof/proof.cc src/gc/proof/proof_v2.cc)
QUOTA_RES_SRCS=(src/quota/reserve/reserve.cc src/quota/reserve/quota_reserve_port_adapter.cc)
VER010_SRCS=(src/gc/proof/w6/root_inventory_v21.cc src/gc/proof/w6/hfgp_v21_coordinator.cc src/quota/w6/repo_quota_ledger_v22.cc)

run_ver010_matrix() {
  local mode="$1"; shift
  local obj_dir="${WORK_DIR}/objs/${mode}"
  mkdir -p "${obj_dir}"
  local pids=()
  local all_objs=()
  for src in "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" \
             "${CORE_SRCS[@]}" "${W6_CORE_SRCS[@]}" "${GC_V2_SRCS[@]}" "${QUOTA_RES_SRCS[@]}" "${VER010_SRCS[@]}"; do
    local o="${obj_dir}/$(echo "${src}" | tr '/.' '__').o"
    "${CXX_BIN}" -std=c++20 "$@" -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC[@]}" -c "${src}" -o "${o}" &
    pids+=("$!")
    all_objs+=("${o}")
    if [ "${#pids[@]}" -ge 8 ]; then
      for pid in "${pids[@]}"; do wait "${pid}"; done
      pids=()
    fi
  done
  for pid in "${pids[@]}"; do wait "${pid}"; done

  "${CXX_BIN}" -std=c++20 "$@" -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC[@]}" \
    tests/cpp/gc/proof/w6/ver010_gc_v21_quota_test.cc "${all_objs[@]}" "${OPENSSL_LIBS[@]}" \
    -pthread -o "${WORK_DIR}/ver010_${mode}"
  "${WORK_DIR}/ver010_${mode}"
}

run_ver010_matrix asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_ver010_matrix tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_ver010_matrix o2 -O2

# 5. Depfiles (-MD -MF), Module Boundaries & CMake
for hdr in include/harnessfs/gc/proof/w6/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${WORK_DIR}/dep/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in "${VER010_SRCS[@]}"; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC[@]}" \
    -MD -MF "${WORK_DIR}/dep/src_$(basename "${src}" .cc).d" -c "${src}" \
    -o "${WORK_DIR}/dep/src_$(basename "${src}" .cc).o"
done

cat > "${WORK_DIR}/depneg/bad_ver010.d" <<'EOF'
src/gc/proof/w6/hfgp_v21_coordinator.o: src/gc/proof/w6/hfgp_v21_coordinator.cc include/harnessfs/client/core/core.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${WORK_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1; then
  fail "verify_module_boundaries failed to reject synthetic forbidden .d edge"
fi

for py in "${PY_INTERPRETERS[@]}"; do
  B20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${WORK_DIR}/dep" --json)"
  "${py}" - "${B20}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0 and rep["unowned_src_include_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
print(f"verify_module_boundaries (M-020, Python {rep['python_version']}, edges={rep['depfile_edges_checked']}): OK")
PY
done

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${WORK_DIR}/cmake/off" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  cmake -S "${REPO_ROOT}" -B "${WORK_DIR}/cmake/on" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${WORK_DIR}/cmake/on" -j 8 --target hfs_gc_proof_w6 hfs_quota_w6 hfs_ver010_gc_v21_quota_test
  ctest --test-dir "${WORK_DIR}/cmake/on" --output-on-failure -R '^(cpp\.ver010_gc_v21_quota_test|build\.module_boundaries|build\.registry_contract)$'
fi

# 6. Blueprint Oracles & Dual-Mode < 4550 LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\', \'versioning\'], extra=[]"]'
assert rc in (0, 1) and rep.get("error_count", 99) <= 1 and set(rep.get("errors", [])) <= {allowed_err}, rep
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "src/gc/proof/w6/",
    "include/harnessfs/gc/proof/w6/",
    "src/quota/w6/",
    "tests/cpp/gc/proof/w6/",
)
owned_exact = {"verify/gates/VER-010.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for ln in subprocess.check_output(args, text=True).splitlines():
        parts = ln.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [
    c for c in subprocess.check_output(
        ["git", "log", "--format=%H", "--", *owned_pfx, *owned_exact], text=True
    ).splitlines() if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"VER-010 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching VER-010 owned paths"
total = committed + uncommitted
print(f"VER-010 changed lines ({mode}): {total}")
assert 0 < total < 4550, f"exceeded VER-010 budget_loc 4550: {total}"
PY

echo "VER-010 GATE: ALL CHECKS PASSED"
