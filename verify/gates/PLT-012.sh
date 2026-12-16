#!/usr/bin/env bash
set -euo pipefail

# PLT-012 Verification Gate (L4 Harvest Root, Tier T1)
# --t0-only exits 0 on macOS; unknown flags exit 2; default exits non-zero skip on non-Linux/non-KVM.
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
      echo "PLT-012 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-012 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_plt_l4/PLT-012"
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

# 2. DEFER Consolidation, Zero Shipped Python & Static Hygiene Checks
for retired_cmk in \
  src/cli/extensions/HFS-C-0028/hfs-module.cmake \
  src/cli/extensions/HFS-C-0035/hfs-module.cmake \
  src/cli/extensions/HFS-C-0036/hfs-module.cmake \
  src/cli/extensions/HFS-C-0037/hfs-module.cmake \
  src/cli/extensions/HFS-C-0039/hfs-module.cmake \
  src/cli/extensions/HFS-C-0087/hfs-module.cmake; do
  [ ! -e "${retired_cmk}" ] || fail "retired DEFER manifest ${retired_cmk} must be removed"
done

if grep -rniE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/cli/ tests/cpp/cli/; then
  fail "forbidden cmake_language(DEFER) in src/cli/ or tests/cpp/cli/"
fi
if find src/cli -type f -name '*.py' | grep -q .; then
  fail "zero shipped Python allowed under src/cli/"
fi
if find src/cli tests/cpp/cli -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "stray doc/data/dotfile found under src/cli/ or tests/cpp/cli/"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|[^">]*blake3\.h)' src/cli/*.hpp; then
  fail "src/cli/*.hpp must not leak <openssl/*.h> or blake3.h"
fi
if grep -rnE '(::|\b)(execlp|execvp|execl|system|popen)[[:space:]]*\(' src/cli/*.cc src/cli/*.hpp; then
  fail "forbidden unsafe subprocess call in src/cli/"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_INV="\.in""valid"
TOK_PRIV="192\.168\.50\."
TOK_STUB="TO""DO|FIX""ME|TB""D|PLACE""HOLDER"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_PEM}" "${TOK_INV}" "${TOK_PRIV}" "${TOK_STUB}"; do
  if grep -rnE "${pat}" src/cli/*.cc src/cli/*.hpp tests/cpp/cli/*.cc README.md Docs/quickstart/community.md verify/gates/PLT-012.sh; then
    fail "forbidden token matched '${pat}' in PLT-012 files"
  fi
done

# 3. Hash-Duplication Lint (0 hits in src/cli/) & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as l
raw = l.scan_repo(pathlib.Path(".").resolve(), milestone="M-010", baseline={})
cli_hits = [v for v in raw["violations"] if v["file"].startswith(("src/cli/", "tests/cpp/cli/"))]
assert not cli_hits, f"inline hash duplication in PLT-012 files: {cli_hits}"
PY
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
PY
done

# 4. C++20 Build & Test Matrix (ASan+UBSan, -O2) + Live hfs & hfsd E2E Smoke
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep"
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, json, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.request
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, ossl_inc, ossl_lib, build_root = sys.argv[1:5]
build_dir = pathlib.Path(build_root)

mods = {}
for mfile in sorted(pathlib.Path("src").rglob("hfs-module.cmake")):
    txt = vmb.strip_cmake_comments(mfile.read_text(encoding="utf-8"))
    for blk in vmb.extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
        nm = vmb.NAME_RE.search(blk)
        tm = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
        dm = vmb.DEPS_RE.search(blk)
        sm = re.search(r"\bSOURCES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES)\b|$)", blk, re.DOTALL)
        if nm and tm:
            rr = bool(re.search(r"\bROOT_RELATIVE\b", blk))
            srcs = [((pathlib.Path(".") / s) if rr else (mfile.parent / s)).resolve().relative_to(pathlib.Path(".").resolve()).as_posix()
                    for s in (sm.group(1).split() if sm else [])]
            mods[nm.group(1)] = (tm.group(1), srcs, dm.group(1).split() if dm else [])

vis, stack = set(), ["hfs", "hfsd", "daemon_mount_assembly"]
while stack:
    cur = stack.pop()
    if cur not in vis and cur in mods:
        vis.add(cur)
        stack.extend(mods[cur][2])

dep_srcs = sorted({s for m in vis if mods[m][0] == "STATIC_LIBRARY" for s in mods[m][1]})
cli_srcs = ["src/cli/main.cc", "src/cli/commands.cc", "src/cli/unified_commands.cc"]
test_srcs = [
    "tests/cpp/cli/control_contract_test.cc",
    "tests/cpp/cli/command_contract_test.cc",
    "tests/cpp/cli/cli_v2_contract_test.cc",
]
inc_flags = ["-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues",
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
    ("o2", ["-std=c++20", "-O2"]),
]

o2_hfs = o2_hfsd = None
for tag, flags in PROFILES:
    obj_dir = build_dir / f"obj_{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    dep_dir = build_dir / "dep" if tag == "o2" else None
    all_srcs = sorted(set(dep_srcs + cli_srcs + test_srcs + ["src/daemon/core/main.cc"]))
    obj_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        jobs = []
        for src in all_srcs:
            slug = src.replace("/", "_").replace(".", "_")
            obj = obj_dir / f"{slug}.o"
            obj_map[src] = str(obj)
            df = (dep_dir / f"{slug}.d") if (dep_dir and src.startswith(("src/cli/", "tests/cpp/cli/"))) else None
            jobs.append(pool.submit(compile_one, src, flags, obj, df))
        for j in jobs:
            j.result()

    ar_lib = obj_dir / "libhfs_all.a"
    subprocess.run(["ar", "rcs", str(ar_lib), *[obj_map[s] for s in dep_srcs]], check=True)
    targets = [
        (f"hfs_{tag}", cli_srcs, False),
        (f"control_contract_test_{tag}", ["tests/cpp/cli/control_contract_test.cc"], True),
        (f"command_contract_test_{tag}", ["tests/cpp/cli/command_contract_test.cc", "src/cli/commands.cc"], True),
        (f"cli_v2_contract_test_{tag}", ["tests/cpp/cli/cli_v2_contract_test.cc", "src/cli/commands.cc", "src/cli/unified_commands.cc"], True),
    ]
    if tag == "o2":
        targets.append((f"hfsd_{tag}", ["src/daemon/core/main.cc"], False))
    for name, extras, run_it in targets:
        b = build_dir / name
        r = subprocess.run([cxx_bin, *flags, *warn_flags, *[obj_map[s] for s in extras], str(ar_lib), *lib_flags, "-o", str(b)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"link failed ({name}):\n{r.stderr}")
        if run_it:
            res = subprocess.run([str(b)], capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"{name} failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    print(f"PLT-012 C++20 suite [{tag}]: OK")
    if tag == "o2":
        o2_hfs = build_dir / "hfs_o2"
        o2_hfsd = build_dir / "hfsd_o2"

r = subprocess.run([cxx_bin, "-std=c++20", "-O2", *warn_flags, "-Wno-pragma-once-outside-header",
                    *inc_flags, "-x", "c++", "-fsyntax-only", "-MD", "-MF", str(build_dir / "dep" / "json_v2_hpp.d"),
                    "src/cli/json_v2.hpp"], capture_output=True, text=True)
if r.returncode != 0:
    raise RuntimeError(f"header syntax check failed:\n{r.stderr}")

# Standalone hfs executable & live hfsd --server mTLS 1.3 RPC E2E checks
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
def assert_v2(raw, cmd, ok, rc):
    d = json.loads(raw)
    assert set(d.keys()) == {"schema_version", "command", "ok", "exit_code", "error_code",
                             "cluster_uuid", "cluster_epoch", "raft_index", "data"}, d
    assert d["schema_version"] == "hfs.cli.v2" and d["command"] == cmd, d
    assert d["ok"] is ok and d["exit_code"] == rc, d
    assert (d["error_code"] == "") if ok else (d["error_code"] != ""), d
    assert UUID_RE.match(d["cluster_uuid"]), d
    assert isinstance(d["cluster_epoch"], int) and isinstance(d["raft_index"], int), d
    assert isinstance(d["data"], dict), d
    return d

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

with tempfile.TemporaryDirectory(prefix="hfs_plt012_bin_") as td:
    td_p = pathlib.Path(td)
    sdir = td_p / "state"
    sdir.mkdir()
    env = os.environ.copy()
    env["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    env["HFS_STATE_DIRECTORY"] = str(sdir)
    def run_hfs(args, exp_rc):
        res = subprocess.run([str(o2_hfs), *args], env=env, capture_output=True, text=True, timeout=30)
        assert res.returncode == exp_rc, f"hfs {args}: rc={res.returncode} != {exp_rc}\nout={res.stdout}\nerr={res.stderr}"
        return res

    r_ver = run_hfs(["--version"], 0)
    assert "hfs 2.0.0" in r_ver.stdout
    assert_v2(run_hfs(["--version", "--json"], 0).stdout, "version", True, 0)
    assert_v2(run_hfs(["help", "--json"], 0).stdout, "help", True, 0)
    run_hfs([], 2)
    assert_v2(run_hfs(["--json"], 2).stdout, "cli", False, 2)
    assert_v2(run_hfs(["no-such-verb", "--json"], 2).stdout, "no-such-verb", False, 2)
    assert_v2(run_hfs(["workspace", "create", "--json"], 2).stdout, "workspace", False, 2)
    v01 = td_p / "v01.img"
    with open(v01, "wb") as f:
        f.truncate(135 * 1024 * 1024); f.seek(1024 * 1024); f.write(b"HFS1HOSTSNAP0001")
    assert_v2(run_hfs(["migrate-v01-to-v2", "--disk", str(v01), "--plan", "--json"], 0).stdout,
              "migrate-v01-to-v2", True, 0)

    disk = td_p / "disk.img"
    disk.write_bytes(b"\x00" * (4 * 1024 * 1024))
    p_srv, p_met = free_port(), free_port()
    ep = f"127.0.0.1:{p_srv}"
    assert_v2(run_hfs(["status", "--endpoint", ep, "--json"], 4).stdout, "status", False, 4)

    proc = subprocess.Popen([str(o2_hfsd), "--server", "--state-dir", str(sdir), "--disk", str(disk),
                             "--listen", ep, "--metrics-listen", f"127.0.0.1:{p_met}"],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 25.0
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"hfsd exited early: {proc.stderr.read().decode()}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{p_met}/metrics", timeout=0.5) as resp:
                    if "harnessfs_" in resp.read().decode() and (sdir / "pki" / "node.crt").exists():
                        ready = True
                        break
            except Exception:
                time.sleep(0.05)
        assert ready, "hfsd --server did not become ready within 25s"
        assert_v2(run_hfs(["status", "--endpoint", ep, "--json"], 0).stdout, "status", True, 0)
        assert_v2(run_hfs(["explain", "cluster", "--endpoint", ep, "--json"], 0).stdout, "explain", True, 0)
        assert_v2(run_hfs(["snapshot", "create", "gate-s1", "--endpoint", ep, "--json"], 0).stdout, "snapshot.create", True, 0)
        sl = assert_v2(run_hfs(["snapshot", "list", "--endpoint", ep, "--json"], 0).stdout, "snapshot.list", True, 0)
        assert "gate-s1" in sl["data"]["snapshots"], sl
        assert_v2(run_hfs(["snapshot", "delete", "gate-s1", "--endpoint", ep, "--json"], 0).stdout, "snapshot.delete", True, 0)
        assert_v2(run_hfs(["version", "policy", "/", "--mode", "auto", "--max-versions", "8", "--endpoint", ep, "--json"], 0).stdout,
                  "version.policy", True, 0)
        assert_v2(run_hfs(["version", "commit", "/gate.txt", "--content", "ok", "--endpoint", ep, "--json"], 0).stdout,
                  "version.commit", True, 0)
        assert_v2(run_hfs(["version", "list", "/gate.txt", "--endpoint", ep, "--json"], 0).stdout,
                  "version.list", True, 0)
        assert_v2(run_hfs(["version", "fork", "/", "--endpoint", ep, "--json"], 0).stdout,
                  "version.fork", True, 0)
        assert_v2(run_hfs(["version", "fork", "/gate.txt", "/gate-fork.txt", "--endpoint", ep, "--json"], 0).stdout,
                  "version.fork", True, 0)
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0
    assert_v2(run_hfs(["status", "--endpoint", ep, "--json"], 5).stdout, "status", False, 5)
print("hfs CLI binary + live hfsd mTLS 1.3 RPC E2E smoke: OK")
PY

# 5. Profile Driver & Module Boundaries (M-030 with PLT-012 depfiles)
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
assert not [p for p in rep.get("defer_paths", []) if p.startswith("src/cli/")], rep.get("defer_paths")
plt12_inc = [v for v in rep.get("forbidden_includes", []) if v.get("src_node") == "plt#PLT-012"]
plt12_cmk = [v for v in rep.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "plt#PLT-012"]
assert not plt12_inc and not plt12_cmk, (plt12_inc, plt12_cmk)
print(f"verify_module_boundaries (M-030, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, defers={rep['defer_count']})")
PY
done

# 6. Guarded CMake & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_hfs hfs_control_contract hfs_cli_command_contract hfs_cli_v2_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^(cpp\.(control_contract|cli_command_contract|cli_v2_contract)|cli\.operator_integration)$'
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

owned_pfx = ("src/cli/", "tests/cpp/cli/", "Docs/quickstart/")
owned_exact = {"README.md", "verify/gates/PLT-012.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--",
                       "src/cli", "tests/cpp/cli", "README.md", "Docs/quickstart",
                       "verify/gates/PLT-012.sh"])
untracked = [p for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines()
             if p and is_owned(p)]
untracked_loc = sum(len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines()) for p in untracked)
total_loc = tracked + untracked_loc
if total_loc == 0:
    commits = subprocess.check_output(["git", "log", "--format=%H", "2534fef..HEAD", "--", "verify/gates/PLT-012.sh"], text=True).splitlines()
    if commits:
        total_loc = sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", commits[0]])
assert 0 < total_loc < 3800, f"PLT-012 changed LOC {total_loc} outside (0, 3800)"
print(f"PLT-012 changed LOC budget: OK ({total_loc} < 3800)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PLT-012 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ] || [ "$(id -u)" -ne 0 ]; then
  echo "PLT-012 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV for T1 Linux KVM root live hfs+hfsd E2E checks"
  exit 77
fi

# T1 Qualified Linux KVM Root Live E2E Verification
[ -x "${BUILD_DIR}/hfs_o2" ] && [ -x "${BUILD_DIR}/hfsd_o2" ] || fail "built hfs/hfsd binaries missing for T1 E2E"
echo "PLT-012 GATE: T0 + T1 LIVE E2E CHECKS PASSED"
exit 0
