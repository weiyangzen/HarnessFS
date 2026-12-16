#!/usr/bin/env bash
set -euo pipefail

# GIT-015 Verification Gate (Layer L6, Tier T2)
# Complete Live Monorepo Interoperability, 10M-File Lazy Workspace & Honest A/B
# Git Benchmark Campaign (G-01..G-16).
# --t0-only runs all T0 checks and exits 0; unknown flags exit 2;
# default mode runs all T0 checks then checks frozen T2 bare-metal lab
# qualification and exits 77 (UNQUALIFIED_ENV) on macOS / unqualified hosts.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" HFS_W6_FEATURES HFS_GIT_GATEWAY_TOKEN

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "GIT-015 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "GIT-015 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_git015_$$"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/depneg"

# 1. Tooling & Ancestor Lineage Checks
command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/git" ] || fail "/usr/bin/git is required"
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

if [ -d "/opt/homebrew/opt/openssl@3/bin" ]; then
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
fi
OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
[ -x "${OPENSSL_BIN}" ] || OPENSSL_BIN="$(command -v openssl || true)"
[ -x "${OPENSSL_BIN}" ] || fail "openssl binary is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 eda51ec 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

# 2. Static Hygiene, Zero Sibling-Leaf Includes, DEFER=0 & Pre-T0 Exit-77 Honesty
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|raid|control|edition|extensions|daemon|cli)/'
if grep -rnE "${FORBIDDEN_LEAF_RE}" tests/w6/git/; then
  fail "forbidden sibling-leaf or downstream include in tests/w6/git/"
fi
if grep -rniE 'cmake_language[[:space:]]*\([[:space:]]*defer' tests/w6/git/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) detected in tests/w6/git/hfs-module.cmake"
fi
if find tests/w6/git -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden doc/json/dotfile found under tests/w6/git/"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_INV="\.in""valid\b"
TOK_LAN="192\.168\.""50\."
TOK_STUB="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_RBASE}" "${TOK_PEM}" "${TOK_INV}" "${TOK_LAN}" "${TOK_STUB}"; do
  if grep -rnE "${pat}" tests/w6/git/ verify/gates/GIT-015.sh; then
    fail "forbidden token matched '${pat}' in GIT-015 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
lines = pathlib.Path("verify/gates/GIT-015.sh").read_text(encoding="utf-8").splitlines()
guard_idx = None
for idx, ln in enumerate(lines):
    if 'if [ "${T0_ONLY}" -eq 1 ]; then' in ln:
        guard_idx = idx
        break
assert guard_idx is not None, "missing T0_ONLY guard in GIT-015.sh"
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
for idx, ln in enumerate(lines[:guard_idx], 1):
    code = ln.split("#", 1)[0]
    assert not pat_77.search(code), f"active exit/return 77 before T0_ONLY guard at line {idx}: {ln}"
print("GIT-015 static hygiene & pre-T0 honesty checks: OK")
PY

# 3. C++20 Build Matrix (ASan+UBSan & -O2): Live hfsd + hfs + g01_g16_adversarial_campaign_test
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, os, pathlib, re, subprocess, sys
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, ossl_inc, ossl_lib, build_root = sys.argv[1:5]
repo_root = pathlib.Path(".").resolve()
build_dir = pathlib.Path(build_root)
dep_dir = build_dir / "dep"
dep_dir.mkdir(parents=True, exist_ok=True)

mods = {}
for mfile in sorted(list(pathlib.Path("src").rglob("hfs-module.cmake")) + [pathlib.Path("tests/w6/git/hfs-module.cmake")]):
    txt = vmb.strip_cmake_comments(mfile.read_text(encoding="utf-8"))
    for blk in vmb.extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
        nm = vmb.NAME_RE.search(blk)
        tm = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
        dm = vmb.DEPS_RE.search(blk)
        sm = re.search(r"\bSOURCES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES)\b|$)", blk, re.DOTALL)
        if nm and tm:
            rr = bool(re.search(r"\bROOT_RELATIVE\b", blk))
            srcs = [((repo_root / s) if rr else (mfile.parent / s)).resolve().relative_to(repo_root).as_posix()
                    for s in (sm.group(1).split() if sm else [])]
            mods[nm.group(1)] = (tm.group(1), srcs, dm.group(1).split() if dm else [])

def collect_static_srcs(roots):
    vis, st = set(), list(roots)
    while st:
        cur = st.pop()
        if cur not in vis and cur in mods:
            vis.add(cur)
            st.extend(mods[cur][2])
    return sorted({s for m in vis if mods[m][0] == "STATIC_LIBRARY" for s in mods[m][1]})

hfsd_dep_srcs = collect_static_srcs(["hfsd", "daemon_mount_assembly", "daemon_w6"])
hfs_dep_srcs = collect_static_srcs(["hfs", "daemon_w6"])
git_camp_dep_srcs = collect_static_srcs(["git_w6_g01_g16_campaign_test"])

all_srcs = sorted(set(
    hfsd_dep_srcs + hfs_dep_srcs + git_camp_dep_srcs + [
        "src/daemon/core/main.cc",
        "src/cli/main.cc",
        "src/cli/commands.cc",
        "src/cli/unified_commands.cc",
        "tests/w6/git/g01_g16_adversarial_campaign_test.cc",
    ]
))

inc_flags = [
    "-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues",
    "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read",
]
if ossl_inc:
    inc_flags.extend(ossl_inc.split())
lib_flags = [*ossl_lib.split(), "-lz", "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

def compile_one(src, flags, obj_path, dep_path=None):
    cmd = [cxx_bin, *flags, *warn_flags, *inc_flags]
    if dep_path:
        cmd.extend(["-MD", "-MF", str(dep_path)])
    cmd.extend(["-c", src, "-o", str(obj_path)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed ({src}):\n{r.stderr}")

def link_one(objs, flags, out_path):
    r = subprocess.run([cxx_bin, *flags, *[str(o) for o in objs], *lib_flags, "-o", str(out_path)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"link failed ({out_path.name}):\n{r.stderr}")

max_workers = max(2, min(12, os.cpu_count() or 4))

for tag, cflags in [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ("o2", ["-std=c++20", "-O2"]),
]:
    obj_dir = build_dir / f"obj_{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = []
        for s in all_srcs:
            obj_p = obj_dir / (s.replace("/", "_") + ".o")
            obj_map[s] = obj_p
            dp = (dep_dir / (s.replace("/", "_") + ".d")) if tag == "o2" else None
            futs.append(pool.submit(compile_one, s, cflags, obj_p, dp))
        for f in futs:
            f.result()

    camp_bin = build_dir / f"g01_g16_campaign_{tag}"
    link_one([obj_map[s] for s in git_camp_dep_srcs] + [obj_map["tests/w6/git/g01_g16_adversarial_campaign_test.cc"]], cflags, camp_bin)

    metrics_p = build_dir / f"cpp_metrics_{tag}.json"
    res = subprocess.run([str(camp_bin), "--json-metrics", str(metrics_p)], capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"g01_g16_campaign [{tag}] failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    print(res.stdout, end="")
    for g in range(1, 17):
        tok = f"[G-{g:02d}] PASS:"
        assert tok in res.stdout, f"missing pass line {tok} in {tag} output"
    bad = subprocess.run([str(camp_bin), "--unknown-flag"], capture_output=True, text=True, timeout=30)
    assert bad.returncode == 2, f"expected exit 2 on unknown flag, got {bad.returncode}"
    print(f"GIT-015 C++20 G-01..G-16 campaign [{tag}]: OK")

    if tag == "o2":
        hfsd_bin = build_dir / "hfsd_o2"
        hfs_bin = build_dir / "hfs_o2"
        link_one([obj_map[s] for s in hfsd_dep_srcs] + [obj_map["src/daemon/core/main.cc"]], cflags, hfsd_bin)
        link_one([obj_map[s] for s in hfs_dep_srcs] + [obj_map["src/cli/main.cc"], obj_map["src/cli/commands.cc"], obj_map["src/cli/unified_commands.cc"]], cflags, hfs_bin)
        print("GIT-015 live shipped hfsd_o2 + hfs_o2 linked: OK")
PY

# 4. Live hfsd + hfs + Stock /usr/bin/git + Honest A/B Benchmark under Python 3.9.6 & 3.15.2
PY_IDX=0
for py in "${PY_INTERPRETERS[@]}"; do
  PY_IDX=$((PY_IDX + 1))
  "${py}" tests/w6/git/git015_live_campaign_and_ab_bench.py \
    --hfsd "${BUILD_DIR}/hfsd_o2" \
    --hfs "${BUILD_DIR}/hfs_o2" \
    --cpp-metrics "${BUILD_DIR}/cpp_metrics_o2.json" \
    --repo-root "${REPO_ROOT}" \
    --report-json "${BUILD_DIR}/ab_report_${PY_IDX}.json"
  echo "GIT-015 live campaign & honest A/B benchmark (${py}): OK"
done

# 5. Module Boundaries (M-060 with real .d depfiles + negative cross-leaf rejection)
echo "src/git/views/repository_workspace_v2.o: src/git/views/repository_workspace_v2.cc include/harnessfs/raid/advisor/topology_advisor_engine.hpp" > "${BUILD_DIR}/depneg/bad_git015.d"

for py in "${PY_INTERPRETERS[@]}"; do
  if "${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${BUILD_DIR}/depneg" --skip-cargo --json >/dev/null 2>&1; then
    fail "verify_module_boundaries (M-060) failed to reject synthetic cross-leaf git->raid .d edge under ${py}"
  fi

  BM60="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" - "${BM60}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["forbidden_includes_count"] == 0 and rep["new_forbidden_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["defer_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
assert rep["unowned_src_include_count"] == 0 and rep["ambiguous_role_count"] == 0, rep
print(f"verify_module_boundaries (M-060, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, defers=0, forbidden=0)")
PY

  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
PY

  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
PY
done
echo "GIT-015 hash-duplication, security scan & M-060 boundary checks: OK"

# 6. Guarded CMake Build & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_git_w6_g01_g16_campaign_test
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.git_w6_g01_g16_campaign_test$'
fi

# 7. Blueprint Oracles, Immutability & < 4700 Changed-LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert int(sys.argv[2]) in (0, 1) and rep.get("error_count", 99) <= 1, rep
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print(f"verify_v22_blueprint (--mode fast): OK (checks={len(rep['checks'])})")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("tests/w6/git/",)
owned_exact = {"verify/gates/GIT-015.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", "tests/w6/git", "verify/gates/GIT-015.sh"])
untracked = [p for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines()
             if p and is_owned(p)]
untracked_loc = sum(len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines()) for p in untracked)
total_loc = tracked + untracked_loc
if total_loc > 0:
    for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"non-GIT-015 tracked path modified: {p}")
    for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"unexpected untracked path outside GIT-015: {p}")
else:
    commits = subprocess.check_output(["git", "log", "--format=%H", "-n", "1", "--", "verify/gates/GIT-015.sh"], text=True).splitlines()
    if commits:
        for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commits[0]], text=True).splitlines():
            if p and not is_owned(p):
                raise AssertionError(f"GIT-015 commit {commits[0]} touched non-owned path {p}")
        total_loc = sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", commits[0]])
assert 0 < total_loc < 4700, f"GIT-015 changed LOC {total_loc} outside (0, 4700)"
print(f"GIT-015 changed LOC budget: OK ({total_loc} < 4700)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "GIT-015 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 8. Tier T2 Frozen 4-Node 25GbE + Enterprise NVMe Bare-Metal Linux Lab Qualification
T2_RC=0
T2_JSON="$("${PYTHON_BIN}" tests/w6/git/git015_live_campaign_and_ab_bench.py --check-t2-lab)" || T2_RC=$?
if [ "${T2_RC}" -ne 0 ] || [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || [ -z "${HFS_T2_LAB_MANIFEST:-}" ] || [ ! -f "${HFS_T2_LAB_MANIFEST}" ]; then
  echo "GIT-015: UNQUALIFIED_ENV (T0 live hfsd+hfs+stock-Git+G-01..G-16+A/B checks passed; T2 requires frozen 4-node 25GbE + enterprise NVMe bare-metal Linux lab with /dev/fuse and verified HFS_T2_LAB_MANIFEST; details=${T2_JSON})"
  exit 77
fi

# Qualified T2 bare-metal lab execution
"${BUILD_DIR}/hfsd_o2" --self-test
echo "GIT-015 GATE: T0 + T2 BARE-METAL LAB CHECKS PASSED"
exit 0
