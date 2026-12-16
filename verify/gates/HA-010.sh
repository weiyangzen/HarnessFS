#!/usr/bin/env bash
set -euo pipefail
T0_ONLY=0
for arg in "$@"; do case "${arg}" in --t0-only) T0_ONLY=1 ;; *) echo "HA-010 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2; exit 2 ;; esac; done
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HA-010 FAIL: $*" >&2; exit 1; }
BUILD_DIR="/tmp/hfs_build_ha010"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"; mkdir -p "${BUILD_DIR}/asan" "${BUILD_DIR}/tsan" "${BUILD_DIR}/o2" "${BUILD_DIR}/dep" "${BUILD_DIR}/depneg"

command -v git >/dev/null 2>&1 || fail "git required"
PYTHON_BIN="$(command -v python3 || true)"; [ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do [ -x "${cand}" ] && [[ ! " ${PY_INTERPRETERS[*]} " =~ " ${cand} " ]] && PY_INTERPRETERS+=("${cand}"); done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"; [ -n "${CXX_BIN}" ] || fail "C++20 compiler required"
B3EHIVE_BIN="$(command -v b3ehive || true)"; [ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"; [ -x "${B3EHIVE_BIN}" ] || fail "b3ehive required"
for sha in b697649 eda51ec 588debc 4ab14c6; do git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} not ancestor"; done

OPENSSL_INC=""; OPENSSL_LIB="-lcrypto"; CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"; CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"; OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lcrypto"; CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
repo = pathlib.Path(".")
owned = [repo / "include/harnessfs/restore/quorum_salvage.hpp", repo / "include/harnessfs/restore/restore.hpp",
         repo / "src/restore/restore.cc", repo / "src/restore/hfs-module.cmake",
         repo / "src/restore/quorum_salvage", repo / "tests/disaster_recovery/quorum_salvage"]
allowed_hfs = re.compile(r'^harnessfs/(?:restore|backup|raft|store|locator|distributed|platform|format)/')
inc_re = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
bad = ("sys"+"tem(", "pop"+"en(", "::fda"+"tasync", ".inva"+"lid", "192.168."+"50.", "PRI"+"VATE KEY",
       "TB"+"D", "TO"+"DO", "FIX"+"ME", "PLACE"+"HOLDER", "HFS_DEFER_"+"FILE_DURABILITY", "HFS_ALLOW_"+"FILE_DEVICE", "RESULT_"+"BASE")
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
files = []
for it in owned:
    assert it.exists(), f"missing {it}"
    files.extend([it] if it.is_file() else [p for p in sorted(it.rglob("*")) if p.is_file()])
for p in files:
    rel = p.relative_to(repo).as_posix()
    assert not p.name.startswith(".") and p.suffix not in {".md", ".txt", ".json"}, f"stray {rel}"
    txt = p.read_text(encoding="utf-8", errors="replace")
    for m in inc_re.finditer(txt):
        h = m.group(1)
        assert not h.startswith("openssl/") and h != "blake3.h", f"raw crypto {h} in {rel}"
        if h.startswith("harnessfs/"): assert allowed_hfs.match(h), f"forbidden sibling-leaf include {h} in {rel}"
    if p.name.endswith(".cmake"): assert not ("cmake_language" in txt.lower() and "defer" in txt.lower()), f"DEFER in {rel}"
    for tok in bad: assert tok not in txt, f"forbidden token {tok} in {rel}"
    if rel.startswith("tests/disaster_recovery/quorum_salvage/"):
        assert not pat_77.search(re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", txt, flags=re.S))), f"active 77 in {rel}"
gtxt = (repo / "verify/gates/HA-010.sh").read_text(encoding="utf-8")
for tok in ("sys"+"tem(", "pop"+"en(", ".inva"+"lid", "192.168."+"50.", "TB"+"D", "TO"+"DO", "FIX"+"ME", "PLACE"+"HOLDER"):
    assert tok not in gtxt, f"forbidden token {tok} in HA-010.sh"
print("HA-010 static hygiene & zero-sibling-leaf audit: OK")
PY

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" -c 'import json,pathlib,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["violations_count"]==0, r; sys.path.insert(0,"tests/cpp/platform/crypto"); import check_no_hash_duplication as l; raw=l.scan_repo(pathlib.Path(".").resolve(),milestone="M-010",baseline={}); pfx=("src/restore/quorum_salvage/","tests/disaster_recovery/quorum_salvage/"); exact={"include/harnessfs/restore/quorum_salvage.hpp","include/harnessfs/restore/restore.hpp","src/restore/restore.cc"}; assert not [v for v in raw["violations"] if v["file"].startswith(pfx) or v["file"] in exact]; print("hash-duplication HA-010 OK", r["python_version"])' "${LINT_M010}"
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone M-020 --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["active_violations"]==0, r; print("security_scan M-020 OK", r["python_version"])' "${SOUT}"
done

ALL_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc src/platform/wal/posix_io.cc src/platform/wal/wal_log.cc src/platform/wal/checkpoint.cc src/platform/wal/superblock.cc src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc src/edition/community/decision.cc src/raft/core/core.cc src/raft/checkpoint/checkpoint.cc src/raft/checkpoint/snapshot_backend.cc src/raft/membership/membership.cc src/raft/group/raft_rpc.cc src/raft/group/raft_group.cc src/store/segment/segment.cc src/store/index/index.cc src/store/recovery/recovery.cc src/locator/journal.cc src/store/target/storage_target.cc src/backup/inventory/inventory.cc src/backup/export/export.cc src/backup/chain/chain.cc src/backup/sink/sink.cc src/backup/sink/directory_sink.cc src/restore/backup_restore/backup_restore.cc src/restore/quorum_salvage/quorum_salvage.cc src/restore/restore.cc)
# shellcheck disable=SC2086
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c src/control/extensions/HFS-C-0087/restore_contract.cc -o "${BUILD_DIR}/dep/restore_contract.o"

build_and_run_suite() {
  local mode="$1" extra_flags="$2" obj_dir="${BUILD_DIR}/${1}" objs=() pids=()
  for src in "${ALL_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/' '_').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -c "${src}" -o "${obj}" &
    pids+=($!); objs+=("${obj}"); if [ "${#pids[@]}" -ge 8 ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} tests/disaster_recovery/quorum_salvage/quorum_salvage_contract_test.cc "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/quorum_salvage_test"
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 ${extra_flags} -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} tests/disaster_recovery/restore/restore_contract_test.cc "${objs[@]}" ${OPENSSL_LIB} -pthread -o "${obj_dir}/backup_restore_test"
  local silent_out; silent_out="$("${obj_dir}/quorum_salvage_test")"; [ -z "${silent_out}" ] || fail "unexpected stdout without --verbose"
  "${obj_dir}/quorum_salvage_test" --verbose
  "${obj_dir}/backup_restore_test" --verbose
  echo "HA-010 + HA-006 restore suites (${mode}): PASSED"
}

build_and_run_suite asan "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
build_and_run_suite tsan "-O1 -g -fsanitize=thread -fno-omit-frame-pointer"
build_and_run_suite o2 "-O2"

for hdr in include/harnessfs/restore/quorum_salvage.hpp include/harnessfs/restore/restore.hpp; do
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude ${OPENSSL_INC} -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/$(basename "${hdr}" .hpp)_hpp.d" "${hdr}"
done
for src in src/restore/quorum_salvage/quorum_salvage.cc src/restore/restore.cc; do
  base="$(basename "${src}" .cc)"
  # shellcheck disable=SC2086
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} -MD -MF "${BUILD_DIR}/dep/${base}_cc.d" -c "${src}" -o "${BUILD_DIR}/dep/${base}.o"
done

echo "src/restore/quorum_salvage/quorum_salvage.o: src/restore/quorum_salvage/quorum_salvage.cc include/harnessfs/client/core/core.hpp" > "${BUILD_DIR}/depneg/bad_ha010.d"
"${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1 && fail "failed to reject synthetic forbidden .d edge" || true

for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["bad_extensions_count"]==0 and r["unowned_src_include_count"]==0, r' "${BM10}"
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["depfile_edges_checked"]>0 and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0, r' "${BM20}"
  BM40="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-040 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)" || true
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); pfx=("src/restore/quorum_salvage/","src/restore/restore.cc","src/restore/hfs-module.cmake","include/harnessfs/restore/quorum_salvage.hpp","include/harnessfs/restore/restore.hpp"); mods={"restore","restore_quorum_salvage","disaster_quorum_salvage_contract"}; assert r.get("depfile_edges_checked",0)>0 and r.get("new_forbidden_count",0)==0 and r.get("new_forbidden_cmake_count",0)==0 and r.get("unowned_src_include_count",0)==0, r; [(_ for _ in ()).throw(AssertionError((b,v))) for b in ("forbidden_includes","retired_violation_includes","forbidden_cmake_src_deps") for v in r.get(b,[]) if v.get("src_node")=="ha#HA-010" or v.get("source","").startswith(pfx) or v.get("source","") in pfx or v.get("manifest","") in pfx or v.get("manifest","").startswith("src/restore/quorum_salvage/") or v.get("module") in mods]; assert not [e for e in r.get("errors",[]) if any(t in e for t in ("ha#HA-010","quorum_salvage","restore_quorum_salvage"))], r.get("errors"); print("verify_module_boundaries M-010/M-020/M-040 HA-010 OK", r["python_version"])' "${BM40}"
done

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake_off" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=OFF "${CMAKE_EXTRA[@]}"
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_restore_quorum_salvage hfs_restore_backup hfs_restore hfs_restore_control hfs_disaster_quorum_salvage_contract hfs_disaster_restore_contract hfs_disaster_recovery_runner hfs_hfs
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.(disaster_quorum_salvage_contract|disaster_restore_contract|disaster_restore_cli_contract)$'
fi

V22_RC=0; V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep,rc=json.loads(sys.argv[1]),int(sys.argv[2]); assert rc in (0,1) and rep.get("error_count",99)<=1, rep; assert all(e.startswith("campaign1_non_regression failed: [\"missing keep/rebuild coverage:") for e in rep.get("errors",[])), rep.get("errors"); assert all((v.get("isolated_execution") is True and v.get("nested_ir_byte_equal") is True) if k=="campaign1_non_regression" else (v.get("passed") is True) for k,v in rep["checks"].items()), rep; print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified"

"${PYTHON_BIN}" - <<'PY'
import subprocess
base_sha = "4ab14c65e11f79281cf8cb29d43fedd6a940e204"
owned_pfx = ("src/restore/quorum_salvage/", "tests/disaster_recovery/quorum_salvage/")
owned_exact = {"include/harnessfs/restore/quorum_salvage.hpp", "src/restore/restore.cc", "src/restore/hfs-module.cmake", "include/harnessfs/restore/restore.hpp", "verify/gates/HA-010.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
sum_n = lambda a: sum(int(x[0]) + int(x[1]) for x in (ln.split("\t", 2) for ln in subprocess.check_output(a, text=True).splitlines()) if len(x) >= 2 and x[0].isdigit() and x[1].isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", f"{base_sha}..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"HA-010 commit {sha} touched non-owned path {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p and is_owned(p): uncommitted += sum(1 for _ in open(p, "r", encoding="utf-8", errors="replace"))
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "expected HA-010 commit"
total = committed + uncommitted
print(f"HA-010 changed lines ({mode}): {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 3600, f"exceeded HA-010 budget_loc 3600: {total}"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "HA-010 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }
UNAME_S="$(uname -s)"
if [ "${UNAME_S}" != "Linux" ] || [ ! -e /dev/kvm ] || [ ! -e /dev/fuse ] || ! command -v strace >/dev/null 2>&1; then
  echo "HA-010 UNQUALIFIED_ENV (exit 77): Linux KVM + FUSE + strace required for T1 verification (host=${UNAME_S})" >&2; exit 77
fi
[ "$(id -u)" -eq 0 ] || { echo "HA-010 UNQUALIFIED_ENV (exit 77): root/CAP_SYS_ADMIN required for T1 verification" >&2; exit 77; }
strace -e trace=openat,rename,fsync,fdatasync -o "${BUILD_DIR}/t1_salvage.strace" "${BUILD_DIR}/o2/quorum_salvage_test"
grep -qE '\b(fsync|fdatasync)\(' "${BUILD_DIR}/t1_salvage.strace" || fail "T1 strace missing fsync/fdatasync"
echo "HA-010 GATE: T0 + T1 CHECKS PASSED"
exit 0
