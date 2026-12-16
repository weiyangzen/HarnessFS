#!/usr/bin/env bash
set -euo pipefail

# HRAID-012 Verification Gate (Layer L6, Tier T2)
# Post-Harvest Live Bare-Metal Product-RAID Scale, Online Switching, Multi-Cell
# & T2/T2+ Qualification Suite (R-16).
#   --t0-only  : runs ALL T0 live hfsd+hfs+R-16 checks and exits 0.
#   unknown    : exits 2.
#   default    : runs ALL T0 checks, then checks qualified T2/T2+ bare-metal
#                multi-node Linux hardware lab and exits 77 (UNQUALIFIED_ENV)
#                outside qualified labs (NEVER 0).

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
      echo "HRAID-012 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "HRAID-012 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_hraid012.XXXXXX)"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg" "${BUILD_DIR}/bin"

# 1. Tooling, OpenSSL 3 & Ancestor Lineage Checks
command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/git" ] || fail "/usr/bin/git is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"
PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
[ -x "/opt/homebrew/bin/python3" ] && PYTHON_BIN="/opt/homebrew/bin/python3"
ADVISOR_PY="${PYTHON_BIN}"

PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "$(command -v python3 || true)"; do
  if [ -n "${cand}" ] && [ -x "${cand}" ]; then
    dup=0
    for ex in "${PY_INTERPRETERS[@]}"; do
      [ "${cand}" = "${ex}" ] && dup=1 && break
    done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
OPENSSL_BIN=""
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
  OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
  OPENSSL_BIN="/usr/local/opt/openssl@3/bin/openssl"
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
  export PATH="/usr/local/opt/openssl@3/bin:${PATH}"
fi
[ -x "${OPENSSL_BIN}" ] || OPENSSL_BIN="$(command -v openssl || true)"
[ -x "${OPENSSL_BIN}" ] || fail "OpenSSL 3 binary is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 eda51ec 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Static Hygiene, Zero Sibling-Leaf Include/Link Audit, DEFER=0 & Pre-T0 Exit-77 Honesty
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/platform/wal/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|control|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_LEAF_RE}" tests/w6/raid/live/; then
  fail "forbidden sibling-leaf or private system/crypto include in HRAID-012"
fi
if find tests/w6/raid/live -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "stray .md/.txt/.json or dotfile found under tests/w6/raid/live"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' tests/w6/raid/live/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in tests/w6/raid/live/hfs-module.cmake"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid\b"
TOK_IP="192\.168\.50\."
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_IP}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" tests/w6/raid/live/ verify/gates/HRAID-012.sh; then
    fail "forbidden token matched '${pat}' in HRAID-012 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re

# Pre-T0 guard honesty: zero active exit/return 77 before T0_ONLY guard!
gate_txt = pathlib.Path("verify/gates/HRAID-012.sh").read_text(encoding="utf-8")
guard_pos = gate_txt.find('if [ "${T0_ONLY}" -eq 1 ]')
assert guard_pos > 0, "missing T0_ONLY guard in verify/gates/HRAID-012.sh"
pre_guard = "\n".join(ln.split("#", 1)[0] for ln in gate_txt[:guard_pos].splitlines())
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
assert not pat_77.search(pre_guard), "active exit/return 77 found before T0_ONLY guard"

# Verify tests/w6/raid/live/hfs-module.cmake depends strictly on raid + plt modules
cm = pathlib.Path("tests/w6/raid/live/hfs-module.cmake").read_text(encoding="utf-8")
m = re.search(r"MODULE_DEPENDENCIES\s+(.*?)\)", cm, re.S)
assert m, "missing MODULE_DEPENDENCIES in tests/w6/raid/live/hfs-module.cmake"
allowed = {
    "raid_advisor", "raid_append_q", "raid_transition", "raid_federation",
    "raid_coldify", "raid_placement", "raid_layout", "raid_repair",
    "raid_codec", "raid_geometry", "edition_w6", "edition_community",
    "cluster", "platform_ports", "crypto",
}
deps = m.group(1).split()
bad = [d for d in deps if d not in allowed]
assert not bad, f"forbidden sibling-leaf MODULE_DEPENDENCIES: {bad}"
print(f"HRAID-012 static hygiene, pre-T0 exit-77 honesty & leaf-isolation audit: OK ({len(deps)} raid+plt deps)")
PY

# 3. Compile Live Shipped `hfsd` + `hfs` (-O2) AND `r16_live_product_raid_suite_test`
#    (ASan+UBSan & -O2, -std=c++20 -Wall -Wextra -Wpedantic -Werror) + Audit Depfiles
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" "${REPO_ROOT}" <<'PY'
import concurrent.futures, os, pathlib, re, subprocess, sys
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, ossl_inc, ossl_lib, build_root, repo_str = sys.argv[1:6]
repo_root = pathlib.Path(repo_str).resolve()
build_dir = pathlib.Path(build_root)
dep_dir = build_dir / "dep"
bin_dir = build_dir / "bin"
dep_dir.mkdir(parents=True, exist_ok=True)
bin_dir.mkdir(parents=True, exist_ok=True)

mods = {}
mfiles = sorted(
    list(pathlib.Path("src").rglob("hfs-module.cmake"))
    + list(pathlib.Path("tests/w6/raid/live").rglob("hfs-module.cmake"))
)
for mfile in mfiles:
    txt = vmb.strip_cmake_comments(mfile.read_text(encoding="utf-8"))
    for blk in vmb.extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
        nm = vmb.NAME_RE.search(blk)
        tm = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
        dm = vmb.DEPS_RE.search(blk)
        sm = re.search(
            r"\bSOURCES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES)\b|$)",
            blk, re.DOTALL,
        )
        if nm and tm:
            rr = bool(re.search(r"\bROOT_RELATIVE\b", blk))
            srcs = [
                ((repo_root / s) if rr else (mfile.parent / s)).resolve().relative_to(repo_root).as_posix()
                for s in (sm.group(1).split() if sm else [])
            ]
            mods[nm.group(1)] = (tm.group(1), srcs, dm.group(1).split() if dm else [])

def collect_srcs(roots, static_only=True):
    vis, st = set(), list(roots)
    while st:
        cur = st.pop()
        if cur not in vis and cur in mods:
            vis.add(cur)
            st.extend(mods[cur][2])
    return sorted({
        s for m in vis
        if (not static_only or mods[m][0] == "STATIC_LIBRARY")
        for s in mods[m][1]
    })

hfsd_dep_srcs = collect_srcs(["hfsd", "daemon_mount_assembly", "daemon_w6"], static_only=True)
hfs_dep_srcs = collect_srcs(["hfs", "daemon_w6"], static_only=True)
r16_all_srcs = collect_srcs(["r16_live_product_raid_suite_test"], static_only=False)

o2_all_srcs = sorted(set(
    hfsd_dep_srcs + hfs_dep_srcs + r16_all_srcs + [
        "src/daemon/core/main.cc",
        "src/cli/main.cc",
        "src/cli/commands.cc",
        "src/cli/unified_commands.cc",
    ]
))

inc_flags = [
    "-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues",
    "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read",
]
if ossl_inc:
    inc_flags.extend(ossl_inc.split())
r16_inc_flags = ["-Iinclude"] + (ossl_inc.split() if ossl_inc else [])

lib_flags_full = [*ossl_lib.split(), "-lz", "-pthread"]
lib_flags_r16 = [*ossl_lib.split(), "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]
max_workers = max(2, min(12, os.cpu_count() or 4))

def compile_one(src, flags, incs, obj_path, dep_path=None):
    cmd = [cxx_bin, *flags, *warn_flags, *incs]
    if dep_path:
        cmd.extend(["-MD", "-MF", str(dep_path)])
    cmd.extend(["-c", src, "-o", str(obj_path)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed ({src}):\n{r.stderr}")

def link_one(objs, flags, libs, out_path):
    r = subprocess.run(
        [cxx_bin, *flags, *[str(o) for o in objs], *libs, "-o", str(out_path)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"link failed ({out_path.name}):\n{r.stderr}")

# Build -O2 objects + depfiles (shared across hfsd_o2, hfs_o2, r16_o2)
o2_dir = build_dir / "obj_o2"
o2_dir.mkdir(parents=True, exist_ok=True)
o2_map = {}
o2_flags = ["-std=c++20", "-O2"]
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    futs = []
    for s in o2_all_srcs:
        op = o2_dir / (s.replace("/", "_") + ".o")
        o2_map[s] = op
        dp = dep_dir / (s.replace("/", "__").replace(".", "_") + ".d")
        incs = r16_inc_flags if s.startswith("tests/w6/raid/live/") else inc_flags
        futs.append(pool.submit(compile_one, s, o2_flags, incs, op, dp))
    for f in futs:
        f.result()

hfsd_o2 = bin_dir / "hfsd_o2"
hfs_o2 = bin_dir / "hfs_o2"
r16_o2 = bin_dir / "r16_o2"
link_one([o2_map[s] for s in hfsd_dep_srcs] + [o2_map["src/daemon/core/main.cc"]], o2_flags, lib_flags_full, hfsd_o2)
link_one([o2_map[s] for s in hfs_dep_srcs] + [o2_map["src/cli/main.cc"], o2_map["src/cli/commands.cc"], o2_map["src/cli/unified_commands.cc"]], o2_flags, lib_flags_full, hfs_o2)
link_one([o2_map[s] for s in r16_all_srcs], o2_flags, lib_flags_r16, r16_o2)

# Build ASan+UBSan r16_asan
asan_dir = build_dir / "obj_asan"
asan_dir.mkdir(parents=True, exist_ok=True)
asan_map = {}
asan_flags = ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    futs = []
    for s in r16_all_srcs:
        op = asan_dir / (s.replace("/", "_") + ".o")
        asan_map[s] = op
        futs.append(pool.submit(compile_one, s, asan_flags, r16_inc_flags, op, None))
    for f in futs:
        f.result()

r16_asan = bin_dir / "r16_asan"
link_one([asan_map[s] for s in r16_all_srcs], asan_flags, lib_flags_r16, r16_asan)

# Audit r16_live_product_raid_suite_test depfile: ZERO transitive sibling-leaf headers!
r16_dep = dep_dir / "tests__w6__raid__live__r16_live_product_raid_suite_test_cc.d"
assert r16_dep.is_file(), f"missing depfile {r16_dep}"
raw_dep = r16_dep.read_text(encoding="utf-8").replace("\\\n", " ")
allowed_inc_pfx = (
    "include/harnessfs/raid/",
    "include/harnessfs/edition/",
    "include/harnessfs/extensions/",
    "include/harnessfs/format/",
    "include/harnessfs/platform/",
)
for tok in raw_dep.split():
    if "include/harnessfs/" in tok:
        rel = tok[tok.index("include/harnessfs/"):]
        assert rel.startswith(allowed_inc_pfx), f"forbidden transitive sibling-leaf header in r16 test: {rel}"
        assert not rel.startswith("include/harnessfs/platform/wal/"), f"forbidden private wal header: {rel}"
print(f"Compiled hfsd_o2, hfs_o2, r16_asan & r16_o2 (depfiles={len(list(dep_dir.glob('*.d')))}, 0 sibling-leaf headers): OK")
PY

echo "=== Running R-16 C++20 suite (ASan+UBSan) ==="
"${BUILD_DIR}/bin/r16_asan" --repo-root "${REPO_ROOT}"
echo "=== Running R-16 C++20 suite (-O2) ==="
"${BUILD_DIR}/bin/r16_o2" --repo-root "${REPO_ROOT}"

# 4. Run Live Shipped `hfsd` + `hfs` Qualification Suite across Python 3.9.6 & 3.15.2
for py in "${PY_INTERPRETERS[@]}"; do
  echo "=== Running hraid012_live_qualification.py --mode t0-live (${py}) ==="
  "${py}" tests/w6/raid/live/hraid012_live_qualification.py \
    --mode t0-live \
    --repo-root "${REPO_ROOT}" \
    --hfsd "${BUILD_DIR}/bin/hfsd_o2" \
    --hfs "${BUILD_DIR}/bin/hfs_o2" \
    --advisor-py "${ADVISOR_PY}" \
    --openssl-bin "${OPENSSL_BIN}"
done

# 5. Validate M-055 Qualification Profiles & R-14 Bounded Formal Certificate
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tools/build/w6/validate_qualification_profiles.py --self-test --openssl-bin "${OPENSSL_BIN}"
  QP_OUT="$("${py}" tools/build/w6/validate_qualification_profiles.py --repo-root "${REPO_ROOT}" --openssl-bin "${OPENSSL_BIN}" --json)"
  "${py}" - "${QP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["profiles_count"] == 154 and rep["signature_verified"] is True and rep["advisor_crosscheck_passed"] is True, rep
print(f"validate_qualification_profiles.py (Python {rep.get('python_version', sys.version.split()[0])}): OK (154 profiles)")
PY
done

"${PYTHON_BIN}" - <<'PY'
import json, pathlib
cert = json.loads(pathlib.Path("model/w6/model_w6_certificate.json").read_text(encoding="utf-8"))
assert cert["schema_version"] == "harnessfs.model_w6_certificate.v1", cert["schema_version"]
assert cert["verification_kind"] == "bounded_model_check" and cert["is_unbounded_proof"] is False, cert
assert cert["summary"]["status"] == "PASS" and cert["summary"]["total_violations"] == 0, cert["summary"]
invs = cert["invariants"]
assert len(invs) == 12 and all(i["status"] == "PASS" and i["violations"] == 0 for i in invs), invs
print("model/w6/model_w6_certificate.json (12/12 bounded invariants PASS, 0 violations): OK")
PY

# 6. Module Boundaries (M-060, Real Depfiles + Negative Cross-Leaf Rejection),
#    Hash-Duplication Lint & Security Scan across Python Interpreters
cat > "${BUILD_DIR}/dep_neg/neg_cross_leaf.d" <<'NEGDEP'
neg_cross_leaf.o: src/raid/advisor/topology_advisor_engine.cc include/harnessfs/git/fetch/fetch.hpp
NEGDEP
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${BUILD_DIR}/dep_neg" --skip-cargo --json >/dev/null 2>&1; then
  fail "negative cross-leaf boundary check failed to reject src/raid -> include/harnessfs/git/fetch/fetch.hpp"
fi
echo "Negative cross-leaf depfile rejection (M-060): OK"

for py in "${PY_INTERPRETERS[@]}"; do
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
print(f"verify_module_boundaries (M-060, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, forbidden=0, defers=0)")
PY

  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"check_no_hash_duplication (M-010, Python {rep['python_version']}): OK")
PY

  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (L0, Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 7. Guarded CMake/CTest Check (when cmake is installed)
if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}
  cmake --build "${BUILD_DIR}/cmake" --target hfs_r16_live_product_raid_suite_test -j 8
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.r16_live_product_raid_suite_test$'
fi

# 8. Blueprint v2.2 Fast Verifier, b3ehive Stack/Boundaries, Immutability & < 3900 LOC Budget
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast > "${BUILD_DIR}/v22_fast.json" || true
"${PYTHON_BIN}" - "${BUILD_DIR}/v22_fast.json" <<'PY'
import json, sys
rep = json.loads(open(sys.argv[1], encoding="utf-8").read())
req_checks = (
    "pre_run_hygiene_and_ir_parity",
    "rubric_pin_and_prior_campaigns_freeze",
    "v22_manifest_integrity",
    "v22_graph_and_budgets",
    "v22_wire_math_and_opcode_lattice",
    "v22_product_raid_anchors",
    "v22_advisor_truth_derivation",
    "v22_monorepo_gitlab_non_regression",
    "v22_anti_drift_and_retired_cleanup",
)
for ck in req_checks:
    assert rep["checks"][ck]["passed"] is True, f"verify_v22_blueprint {ck} failed: {rep['checks'][ck]}"
assert rep["repo_immutable_during_run"] is True, rep
print(f"verify_v22_blueprint (--mode fast, all 9 v2.2 checks): OK (elapsed={rep['elapsed_seconds']}s)")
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
owned_pfx = ("tests/w6/raid/live/",)
owned_exact = {"verify/gates/HRAID-012.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"tracked modification outside HRAID-012 owned_paths: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"untracked file outside HRAID-012 owned_paths: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True
).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"HRAID-012 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"HRAID-012 changed LOC ({mode}): {total} (budget < 3900)")
assert 0 < total < 3900, f"HRAID-012 changed LOC {total} outside (0, 3900)"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "HRAID-012 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 9. Tier T2 / T2+ Bare-Metal Multi-Node Hardware Lab Qualification Gate
#    Strictly requires Linux + root + /dev/fuse + dmsetup + HFS_T2_LAB_MANIFEST
#    (4-node Community) + HFS_T2PLUS_LAB_MANIFEST (8/16/64+ Enterprise).
#    NEVER returns 0 outside a qualified physical bare-metal lab!
T2_RC=0
"${PYTHON_BIN}" tests/w6/raid/live/hraid012_live_qualification.py --mode check-t2-lab --repo-root "${REPO_ROOT}" || T2_RC=$?
if [ "${T2_RC}" -ne 0 ] || [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || ! command -v dmsetup >/dev/null 2>&1 || [ -z "${HFS_T2_LAB_MANIFEST:-}" ] || [ -z "${HFS_T2PLUS_LAB_MANIFEST:-}" ]; then
  echo "HRAID-012: UNQUALIFIED_ENV (T0 checks passed; T2/T2+ requires qualified bare-metal Linux multi-node hardware lab with /dev/fuse, dmsetup, HFS_T2_LAB_MANIFEST & HFS_T2PLUS_LAB_MANIFEST)"
  exit 77
fi

# Qualified Bare-Metal Linux T2/T2+ Physical Lab Execution
bash tests/harness/w6/run_multicell_fault_campaign.sh --tier t2 --mode all --hfsd "${BUILD_DIR}/bin/hfsd_o2"
bash tests/harness/w6/run_multicell_fault_campaign.sh --tier t2plus --mode all --hfsd "${BUILD_DIR}/bin/hfsd_o2"
echo "HRAID-012 GATE (T0 + T2 + T2+): ALL QUALIFIED BARE-METAL CHECKS PASSED"
exit 0
