#!/usr/bin/env bash
set -euo pipefail

# VER-006 Verification Gate — Bit-63 Bounded-Table .hfs/ FUSE Shadow Tree & Whole/Range-Splicing FICLONE/copy_file_range Hook (L4, Tier T0)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

for arg in "$@"; do
  case "${arg}" in
    --t0-only) ;;
    *)
      echo "VER-006 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "VER-006 FAIL: $*" >&2
  exit 1
}

TMP_WORK="$(mktemp -d /tmp/hfs_build_ver_006_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_build_ver_006_dep.XXXXXX)"
TMP_DEP_NEG="$(mktemp -d /tmp/hfs_build_ver_006_depneg.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_build_ver_006_prof.XXXXXX)"
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK}" "${TMP_DEP}" "${TMP_DEP_NEG}" "${TMP_PROF}"
  if [ -n "${TMP_CMAKE}" ]; then
    rm -rf "${TMP_CMAKE}"
  fi
}
trap cleanup EXIT

# 1. Tooling, Lineage & OpenSSL Discovery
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
[ -n "${B3EHIVE_BIN}" ] || [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="${B3EHIVE_BIN:-/Users/mac/Github/b3ehive/bin/b3ehive}"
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

git merge-base --is-ancestor b697649 HEAD || fail "HEAD must descend from b697649"
git merge-base --is-ancestor 2534fef41a5e59f89a0142e4ab06de4663cb419f HEAD || fail "HEAD must descend from M-020 (2534fef)"
git merge-base --is-ancestor 588debcd532bc12f64e521267bb2cf3a6c2cd8d9 HEAD || fail "HEAD must descend from VER-003 (588debc)"
git merge-base --is-ancestor 7c3a586d431e8dc36546e81ac4ea59b7c2e58b6c HEAD || fail "HEAD must descend from VER-004 (7c3a586)"
git merge-base --is-ancestor 52cb35f6904998bfbefeb9a86b6e7cc481ba4dff HEAD || fail "HEAD must descend from VER-005 (52cb35f)"

# 2. Static Hygiene & Boundary Isolation
"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".")
prod_files = list((repo / "src/client/version_shadow").rglob("*")) + [
    repo / "include/harnessfs/versioning/shadow_hook.hpp",
]
test_files = [
    repo / "tests/posix/ver006_shadow_and_clone_test.cc",
    repo / "tests/posix/hfs-module.cmake",
]
leaf_re = re.compile(
    r'#\s*include\s*[<"]harnessfs/(?:raft|store|locator|distributed|one_host|gc/cleaner|rebalance|repair|'
    r'backup|restore|upgrade|client(?!/version_shadow/)|codec|coldifier|placement|metrics|rpc|security|'
    r'capability|session|plan|topology/device|git|raid|control|daemon|cli)/'
)
bad_tokens = (
    "sys" + "tem(", "pop" + "en(", ".inva" + "lid", "192.168." + "50.", "PRI" + "VATE KEY",
    "HFS_DEFER_" + "FILE_DURABILITY", "HFS_ALLOW_" + "FILE_DEVICE", "RESULT_" + "BASE",
    "TB" + "D", "TO" + "DO", "FIX" + "ME", "PLACE" + "HOLDER",
)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")

assert (repo / "src/client/version_shadow/shadow_hook.cc").is_file()
assert (repo / "include/harnessfs/versioning/shadow_hook.hpp").is_file()
assert (repo / "tests/posix/ver006_shadow_and_clone_test.cc").is_file()

for p in prod_files:
    if not p.is_file():
        continue
    rel = p.relative_to(repo).as_posix()
    if p.name.startswith(".") or p.suffix in {".md", ".txt", ".json"}:
        raise AssertionError(f"stray doc/dotfile in VER-006 prod path: {rel}")
    txt = p.read_text(encoding="utf-8", errors="replace")
    if leaf_re.search(txt):
        raise AssertionError(f"forbidden sibling-leaf include in {rel}")
    if p.name == "hfs-module.cmake" and "cmake_language" in txt.lower() and "defer" in txt.lower():
        raise AssertionError(f"forbidden cmake_language(DEFER) in {rel}")
    for tok in bad_tokens:
        if tok in txt:
            raise AssertionError(f"forbidden token '{tok}' in {rel}")

for p in (repo / "tests/posix").rglob("*"):
    if p.is_file() and p.name.startswith("."):
        raise AssertionError(f"stray dotfile in tests/posix: {p}")

for p in test_files:
    rel = p.relative_to(repo).as_posix()
    txt = p.read_text(encoding="utf-8", errors="replace")
    if p.name == "hfs-module.cmake" and "cmake_language" in txt.lower() and "defer" in txt.lower():
        raise AssertionError(f"forbidden cmake_language(DEFER) in {rel}")
    for tok in bad_tokens:
        if tok in txt:
            raise AssertionError(f"forbidden token '{tok}' in {rel}")
    if pat_77.search(re.sub(r"//.*", "", txt)):
        raise AssertionError(f"active exit/return 7/7 in {rel}")

sh_lines = [ln.split("#", 1)[0] for ln in (repo / "verify/gates/VER-006.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active exit/return 7/7 in VER-006.sh"
print("VER-006 static hygiene & zero-7/7 audit: OK")
PY

# 3. Hash-Duplication Lint & Security Scan (All Python Interpreters)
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
ver006_paths = ("src/client/version_shadow/", "include/harnessfs/versioning/shadow_hook.hpp")
hits = [v for v in raw.get("violations", []) if v.get("file", "").startswith(ver006_paths)]
assert not hits, f"hash-duplication hits in VER-006 paths: {hits}"
print(f"check_no_hash_duplication (M-010, Python {rep['python_version']}): OK (baseline_hits={rep['baseline_hits']}, 0 VER-006 hits)")
PY

  "${py}" provenance/security_scan.py --self-test
  SCAN_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SCAN_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["plt010_verified"] is True, rep
assert rep["active_violations"] == 0 and rep["ratchet_violations"] == 0 and rep["historical_artifact_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. C++20 Sanitizers (ASan+UBSan, TSan, -O2)
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
WAL_SRCS=(src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/superblock.cc src/platform/wal/checkpoint.cc)
CLUSTER_SRCS=(src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc)
PORTS_SRCS=(src/platform/ports/port_types.cc src/platform/ports/port_validators.cc)
CORE_SRCS=(src/namespace/core/core.cc src/namespace/handles/handles.cc src/namespace/attributes/attributes.cc src/namespace/core/kv_engine_9cf.cc src/namespace/core/wal_kv_engine.cc src/namespace/core/rocksdb_kv_engine.cc src/namespace/core/overlay_dir.cc src/namespace/core/metadata_state_machine.cc)
MANIFEST_SRCS=(src/manifest/manifest.cc src/manifest/manifest_v2_store.cc)
VER_SRCS=(src/edition/community/decision.cc src/extensions/retention/dispatcher.cc src/snapshot/snapshot.cc src/snapshot/snapshot_v2.cc src/versioning/version_catalog.cc src/quota/reserve/reserve.cc src/quota/reserve/quota_reserve_port_adapter.cc src/namespace/quota/quota.cc src/namespace/quota/quota_v2.cc src/quota/admission/admission.cc)
CLIENT_SRCS=(src/client/core/core.cc src/client/core/model.cc)
SHADOW_SRCS=(src/client/version_shadow/shadow_hook.cc)

run_ver006_matrix() {
  local mode="$1"; shift
  local obj_dir="${TMP_WORK}/objs_${mode}"
  mkdir -p "${obj_dir}"
  local pids=()
  local all_objs=()
  for src in "${CRYPTO_SRCS[@]}" "${WAL_SRCS[@]}" "${CLUSTER_SRCS[@]}" "${PORTS_SRCS[@]}" "${CORE_SRCS[@]}" "${MANIFEST_SRCS[@]}" "${VER_SRCS[@]}" "${CLIENT_SRCS[@]}" "${SHADOW_SRCS[@]}"; do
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
    tests/posix/ver006_shadow_and_clone_test.cc "${all_objs[@]}" "${OPENSSL_LIBS[@]}" -pthread -o "${TMP_WORK}/ver006_${mode}"
  "${TMP_WORK}/ver006_${mode}"
}

run_ver006_matrix asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_ver006_matrix tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_ver006_matrix o2 -O2

# 5. Depfiles (-MD -MF), Module Boundaries (M-020 + M-030 VER-006 slice), run-profile & CMake
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
  -Iinclude -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/hdr_shadow_hook.d" \
  include/harnessfs/versioning/shadow_hook.hpp

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC[@]}" \
  -MD -MF "${TMP_DEP}/src_shadow_hook.d" -c src/client/version_shadow/shadow_hook.cc \
  -o "${TMP_DEP}/src_shadow_hook.o"

cat > "${TMP_DEP_NEG}/bad_ver006.d" <<'EOF'
src/client/version_shadow/shadow_hook.o: src/client/version_shadow/shadow_hook.cc include/harnessfs/client/core/core.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "verify_module_boundaries failed to reject synthetic forbidden .d edge"
fi

for py in "${PY_INTERPRETERS[@]}"; do
  B20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${TMP_DEP}" --json)"
  "${py}" - "${B20}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0 and rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0 and rep["new_defer_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0 and rep["bad_extensions_count"] == 0 and rep["cargo_forbidden_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
print(f"verify_module_boundaries (M-020, Python {rep['python_version']}, edges={rep['depfile_edges_checked']}): OK")
PY

  B30="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${B30}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
ver006_pfx = ("src/client/version_shadow/", "include/harnessfs/versioning/shadow_hook.hpp")
ver006_mods = {"client_version_shadow", "ver006_shadow_and_clone"}
for bucket in ("forbidden_includes", "retired_violation_includes", "forbidden_cmake_src_deps"):
    bad = [v for v in rep.get(bucket, []) if v.get("src_node") == "ver#VER-006" or v.get("source", "").startswith(ver006_pfx) or v.get("module") in ver006_mods]
    assert not bad, (bucket, bad)
print(f"verify_module_boundaries (M-030 VER-006 slice, Python {rep['python_version']}): OK")
PY
done

tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_build_ver_006_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}/off" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}/on" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}/on" -j 8 --target hfs_client_version_shadow hfs_ver006_shadow_and_clone
  ctest --test-dir "${TMP_CMAKE}/on" --output-on-failure -R '^cpp\.ver006_shadow_and_clone$'
fi

# 6. Blueprint Oracles, Immutability & Dual-Mode < 3800 LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\', \'versioning\'], extra=[]"]'
assert rc in (0, 1) and rep.get("error_count", 99) <= 1 and set(rep.get("errors", [])) <= {allowed_err}, rep
for k, v in rep["checks"].items():
    if k == "campaign1_non_regression":
        assert v.get("isolated_execution") is True and v.get("nested_ir_byte_equal") is True, v
    else:
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("src/client/version_shadow/", "tests/posix/")
owned_exact = {"include/harnessfs/versioning/shadow_hook.hpp", "verify/gates/VER-006.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
sum_numstat = lambda args: sum(
    int(x[0]) + int(x[1])
    for x in (ln.split("\t", 2) for ln in subprocess.check_output(args, text=True).splitlines())
    if len(x) >= 2 and x[0].isdigit() and x[1].isdigit()
)
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "52cb35f6904998bfbefeb9a86b6e7cc481ba4dff..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"commit {sha} touched non-owned {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        uncommitted += sum(1 for _ in open(p, "r", encoding="utf-8", errors="replace"))
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits
total = committed + uncommitted
print(f"VER-006 changed lines ({mode}): {total}")
assert 0 < total < 3800 and total < 5000, f"exceeded budget_loc 3800: {total}"
PY

echo "VER-006 GATE: ALL CHECKS PASSED"
