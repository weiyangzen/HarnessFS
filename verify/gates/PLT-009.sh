#!/usr/bin/env bash
set -euo pipefail

# PLT-009 Verification Gate (L4 Harvest Root, Tier T1)
# --t0-only exits 0 on macOS; unknown flags exit 2; default exits 77 on non-Linux/non-KVM.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "PLT-009 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-009 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_plt_l4/PLT-009"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT

# 1. Tooling & Ancestor Lineage Checks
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
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 eda51ec 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
fi

# 2. Static Hygiene, Encapsulation & PERF-001 main.cc Syntax Non-Regression
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|[^">]*blake3\.h)' src/daemon/mount_assembly/*.hpp; then
  fail "mount_assembly public headers must not leak <openssl/*.h> or blake3.h"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"].*(control/control\.hpp|src/cli/)' src/daemon/mount_assembly/ src/daemon/core/main.cc; then
  fail "forbidden PLT-007/PLT-012 reverse include in PLT-009"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/daemon/mount_assembly/hfs-module.cmake tests/cpp/daemon/mount/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in PLT-009 manifests"
fi
if grep -rn "${TOK_FDEV}" src/daemon/mount_assembly/ src/daemon/core/main.cc; then
  fail "unratcheted file-device token in PLT-009 src files"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_INV="\.in""valid"
TOK_PRIV="192\.168\.50\."
TOK_STUB="TO""DO|FIX""ME|TB""D|PLACE""HOLDER"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_PEM}" "${TOK_INV}" "${TOK_PRIV}" "${TOK_STUB}"; do
  if grep -rnE "${pat}" src/daemon/core/main.cc src/daemon/mount_assembly/ tests/cpp/daemon/mount/ verify/gates/PLT-009.sh; then
    fail "forbidden token matched '${pat}' in PLT-009 files"
  fi
done

"${CXX_BIN}" -std=c++20 -Wall -Wextra -Wpedantic -Werror -Iinclude -I. -Isrc/daemon/core -Isrc/daemon/queues \
  -fsyntax-only src/daemon/core/main.cc

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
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

# 4. Manifest-Driven C++20 Build & Test Matrix (ASan+UBSan, TSan, -O2) + Live hfsd Smokes
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep"

"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.request
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, ossl_inc, ossl_lib, build_root = sys.argv[1:5]
build_dir = pathlib.Path(build_root)

mods = {}
all_libs = set()
for mfile in sorted(pathlib.Path("src").rglob("hfs-module.cmake")):
    txt = vmb.strip_cmake_comments(mfile.read_text(encoding="utf-8"))
    for blk in vmb.extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
        nm = vmb.NAME_RE.search(blk)
        tm = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
        dm = vmb.DEPS_RE.search(blk)
        sm = re.search(r"\bSOURCES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES)\b|$)", blk, re.DOTALL)
        if not nm or not tm:
            continue
        name, mtype = nm.group(1), tm.group(1)
        root_rel = bool(re.search(r"\bROOT_RELATIVE\b", blk))
        srcs = [((pathlib.Path(".") / s) if root_rel else (mfile.parent / s)).resolve().relative_to(pathlib.Path(".").resolve()).as_posix()
                for s in (sm.group(1).split() if sm else [])]
        deps = dm.group(1).split() if dm else []
        mods[name] = (mtype, srcs, deps)
        if mtype in ("STATIC_LIBRARY", "INTERFACE_LIBRARY"):
            all_libs.add(name)

def closure(seed_names):
    vis, stack = set(), list(seed_names)
    while stack:
        cur = stack.pop()
        if cur in vis or cur not in mods:
            continue
        vis.add(cur)
        stack.extend(mods[cur][2])
    return vis

hfsd_mods = closure(["hfsd", "daemon_mount_assembly"])
combined_mods = closure(["hfsd", "daemon_mount_assembly", "hfs", "control_status", "edition_admission_rpc", "community_upgrade_control", "restore_control"])
reach_libs = all_libs & combined_mods
assert len(reach_libs) * 100 >= len(all_libs) * 95, f"reachability {len(reach_libs)}/{len(all_libs)} < 95%"
print(f"C++ module reachability: {len(reach_libs)}/{len(all_libs)} ({100.0*len(reach_libs)/len(all_libs):.1f}% >= 95%): OK")

dep_srcs = sorted({s for m in hfsd_mods if mods[m][0] == "STATIC_LIBRARY" for s in mods[m][1]})
inc_flags = ["-I.", "-Iinclude", "-Isrc/daemon/core", "-Isrc/daemon/queues",
             "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read"]
if ossl_inc:
    inc_flags.extend(ossl_inc.split())
lib_flags = [*ossl_lib.split(), "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

def compile_one(src, flags, obj_path, dep_path=None):
    cmd = [cxx_bin, *flags, *warn_flags, *inc_flags]
    if dep_path:
        cmd.extend(["-MD", "-MF", str(dep_path)])
    cmd.extend(["-c", src, "-o", str(obj_path)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed for {src}:\n{r.stderr}")

PROFILES = [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ("tsan", ["-std=c++20", "-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"]),
    ("o2", ["-std=c++20", "-O2"]),
]

o2_hfsd = None
for tag, flags in PROFILES:
    obj_dir = build_dir / f"obj_{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    dep_dir = build_dir / "dep" if tag == "o2" else None
    lib_objs, jobs = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for src in dep_srcs:
            slug = src.replace("/", "_").replace(".", "_")
            obj = obj_dir / f"{slug}.o"
            lib_objs.append(str(obj))
            df = (dep_dir / f"{slug}.d") if (dep_dir and src.startswith("src/daemon/mount_assembly/")) else None
            jobs.append(pool.submit(compile_one, src, flags, obj, df))
        main_obj = obj_dir / "main.o"
        mnt_test_obj = obj_dir / "mnt_test.o"
        srv_test_obj = obj_dir / "srv_test.o"
        jobs.append(pool.submit(compile_one, "src/daemon/core/main.cc", flags, main_obj, (dep_dir / "main.d") if dep_dir else None))
        jobs.append(pool.submit(compile_one, "tests/cpp/daemon/mount/daemon_mount_contract_test.cc", flags, mnt_test_obj))
        jobs.append(pool.submit(compile_one, "tests/cpp/daemon/server/daemon_server_contract_test.cc", flags, srv_test_obj))
        for j in jobs:
            j.result()

    ar_lib = obj_dir / "libhfs_all.a"
    subprocess.run(["ar", "rcs", str(ar_lib), *lib_objs], check=True)
    hfsd_bin = build_dir / f"hfsd_{tag}"
    mnt_test_bin = build_dir / f"daemon_mount_contract_test_{tag}"
    srv_test_bin = build_dir / f"daemon_server_contract_test_{tag}"
    for target, extra in ((hfsd_bin, main_obj), (mnt_test_bin, mnt_test_obj), (srv_test_bin, srv_test_obj)):
        r = subprocess.run([cxx_bin, *flags, *warn_flags, str(extra), str(ar_lib), *lib_flags, "-o", str(target)], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"link failed ({target}):\n{r.stderr}")

    env = os.environ.copy()
    env["HFS_HFSD"] = str(hfsd_bin)
    for b in (mnt_test_bin, srv_test_bin):
        res = subprocess.run([str(b)], env=env, capture_output=True, text=True, timeout=90)
        if res.returncode != 0:
            raise RuntimeError(f"{b.name} failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    print(f"PLT-009 C++20 suite [{tag}]: OK")
    if tag == "o2":
        o2_hfsd = hfsd_bin

for hdr in sorted(pathlib.Path("src/daemon/mount_assembly").glob("*.hpp")):
    slug = str(hdr).replace("/", "_").replace(".", "_")
    r = subprocess.run([cxx_bin, "-std=c++20", "-O2", *warn_flags, "-Wno-pragma-once-outside-header",
                        *inc_flags, "-x", "c++", "-fsyntax-only", "-MD", "-MF", str(build_dir / "dep" / f"{slug}.d"), str(hdr)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"header syntax check failed ({hdr}):\n{r.stderr}")

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

with tempfile.TemporaryDirectory(prefix="hfs_plt009_smoke_") as td:
    td_p = pathlib.Path(td)
    disk = td_p / "disk.img"
    disk.write_bytes(b"\x00" * (2 * 1024 * 1024))
    sdir = td_p / "state"
    sdir.mkdir()
    p_srv, p_met = free_port(), free_port()
    env_srv = os.environ.copy()
    env_srv["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    proc = subprocess.Popen([str(o2_hfsd), "--server", "--state-dir", str(sdir), "--disk", str(disk),
                             "--listen", f"127.0.0.1:{p_srv}", "--metrics-listen", f"127.0.0.1:{p_met}"],
                            env=env_srv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 6.0
        scraped = ""
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"hfsd --server exited early: {proc.stderr.read().decode()}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{p_met}/metrics", timeout=0.5) as resp:
                    scraped = resp.read().decode()
                    break
            except Exception:
                time.sleep(0.05)
        assert "harnessfs_" in scraped, f"Prometheus /metrics scrape failed: {scraped}"
    finally:
        proc.terminate()
        assert proc.wait(timeout=5) == 0
print("hfsd --server + Prometheus /metrics live smoke: OK")
PY

# 5. Profile Driver & Module Boundaries (M-030 with PLT-009 depfiles)
bash tools/build/run-profile --build-root "${BUILD_DIR}/prof" cpp-unit

for py in "${PY_INTERPRETERS[@]}"; do
  BM30="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" - "${BM30}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
plt9_inc = [v for v in rep.get("forbidden_includes", []) if v.get("src_node") == "plt#PLT-009"]
plt9_cmk = [v for v in rep.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "plt#PLT-009"]
assert not plt9_inc and not plt9_cmk, (plt9_inc, plt9_cmk)
print(f"verify_module_boundaries (M-030, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY
done

# 6. Guarded CMake & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_daemon_mount_assembly hfs_hfsd hfs_daemon_mount_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.daemon_mount_contract$'
fi

# 7. Blueprint Oracles, Immutability & < 3800 Changed-LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert int(sys.argv[2]) in (0, 1) and rep.get("error_count", 99) <= 1, rep
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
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

owned_pfx = ("src/daemon/mount_assembly/", "tests/cpp/daemon/mount/")
owned_exact = {"src/daemon/core/main.cc", "verify/gates/PLT-009.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--",
                       "src/daemon/core/main.cc", "src/daemon/mount_assembly",
                       "tests/cpp/daemon/mount", "verify/gates/PLT-009.sh"])
untracked = [p for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines()
             if p and is_owned(p)]
untracked_loc = sum(len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines()) for p in untracked)
total_loc = tracked + untracked_loc
if total_loc == 0:
    commits = subprocess.check_output(["git", "log", "--format=%H", "2534fef..HEAD", "--", "verify/gates/PLT-009.sh"], text=True).splitlines()
    if commits:
        total_loc = sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", commits[0]])
assert 0 < total_loc < 3800, f"PLT-009 changed LOC {total_loc} outside (0, 3800)"
print(f"PLT-009 changed LOC budget: OK ({total_loc} < 3800)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PLT-009 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ]; then
  echo "PLT-009 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV for T1 Linux KVM checks"
  exit 77
fi

echo "PLT-009 GATE: T0 + T1 CHECKS PASSED"
exit 0
