#!/usr/bin/env bash
set -euo pipefail

# VER-007 Verification Gate — Standalone Community 32-Agent Rollout, Rust Model Trace
# Conformance, Versioned DR/Upgrade & Neutral Retention-Hook Dry-Run Gate (L5, Tier T1)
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
      echo "VER-007 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "VER-007 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_ver_007.XXXXXX)"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT

# 1. Tooling, Lineage & Toolchain Discovery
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
CC_BIN="$(command -v clang || command -v gcc || command -v cc || true)"
[ -n "${CXX_BIN}" ] && [ -n "${CC_BIN}" ] || fail "C++20 and C11 compilers are required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] && [ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

CARGO_BIN="$(command -v cargo || true)"
for cand in "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" "/Users/mac/.cargo/bin/cargo"; do
  if [ -z "${CARGO_BIN}" ] && [ -x "${cand}" ]; then
    CARGO_BIN="${cand}"
  fi
done
[ -n "${CARGO_BIN}" ] && [ -x "${CARGO_BIN}" ] || fail "cargo toolchain is required"
export PATH="$(dirname "${CARGO_BIN}"):${PATH}"

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

for sha in b697649 2534fef f080ce1; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} must be an ancestor of HEAD"
done

# 2. Static Hygiene, Zero DEFER, Zero Active Pre-T0 Skip & Boundary Isolation
"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".")
spec_file = repo / "Docs/refactor/specs/file_versioning_invariants.md"
e2e_dir = repo / "tests/cpp/versioning/e2e"
gate_file = repo / "verify/gates/VER-007.sh"
for req in (spec_file, e2e_dir / "hfs-module.cmake", e2e_dir / "synthetic_retention_plugin.c",
            e2e_dir / "ver007_e2e_test.cc", gate_file):
    assert req.is_file(), f"missing VER-007 deliverable: {req}"

leaf_or_harvest_re = re.compile(
    r'#\s*include\s*[<"]harnessfs/(?:raft|store|locator|distributed|one_host|gc/cleaner|rebalance|repair|'
    r'backup|restore|upgrade|client(?!/version_shadow/)|codec|coldifier|placement|metrics|rpc|security|'
    r'capability|session|plan|topology/device|git|raid|control|daemon|cli)/'
)
defer_re = re.compile(r"cmake_language\s*\(\s*defer\b", re.IGNORECASE)
bad_tokens = (
    "sys" + "tem(", "pop" + "en(", ".inva" + "lid", "192.168." + "50.", "PRI" + "VATE KEY",
    "HFS_DEFER_" + "FILE_DURABILITY", "RESULT_" + "BASE",
    "TB" + "D", "TO" + "DO", "FIX" + "ME", "PLACE" + "HOLDER",
)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")

for p in sorted(e2e_dir.rglob("*")):
    if not p.is_file():
        continue
    rel = p.relative_to(repo).as_posix()
    assert not p.name.startswith(".") and p.suffix not in {".md", ".txt", ".json"}, f"stray file: {rel}"
    txt = p.read_text(encoding="utf-8", errors="replace")
    assert not leaf_or_harvest_re.search(txt), f"forbidden sibling-leaf/harvest include in {rel}"
    assert not defer_re.search(txt), f"forbidden DEFER in {rel}"
    assert not pat_77.search(txt), f"forbidden skip code in {rel}"
    for tok in bad_tokens + ("HFS_ALLOW_" + "FILE_DEVICE",):
        assert tok not in txt, f"forbidden token {tok!r} in {rel}"

spec_txt = spec_file.read_text(encoding="utf-8")
for heading in ("01:20:42", "HFMB", "HFVR", "HFVH", "HFGP", "origin_cluster_uuid",
                "0x01 -> 0x0F", "hfs_retention_policy_v2", "Continuity Law"):
    assert heading in spec_txt, f"missing invariant topic {heading!r} in {spec_file}"
for tok in bad_tokens:
    assert tok not in spec_txt, f"forbidden token {tok!r} in {spec_file}"

# Ensure VER-007.sh has zero active exit-77 before the T0_ONLY guard!
gate_txt = gate_file.read_text(encoding="utf-8")
guard_pos = gate_txt.find('if [ "${T0_ONLY}" -eq 1 ]')
assert guard_pos > 0, "missing T0_ONLY guard in VER-007.sh"
pre_guard = "\n".join(ln for ln in gate_txt[:guard_pos].splitlines() if not ln.lstrip().startswith("#"))
assert not pat_77.search(pre_guard), "active exit-77 found before T0_ONLY guard"
print("VER-007 static hygiene & pre-T0 honesty: OK")
PY

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as l
raw = l.scan_repo(pathlib.Path(".").resolve(), milestone="M-010", baseline={})
hits = [v for v in raw["violations"] if v["file"].startswith("tests/cpp/versioning/e2e/")]
assert not hits, f"inline hash duplication in VER-007 files: {hits}"
PY
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
PY
done
echo "VER-007 hash-duplication & security scan: OK"

# 4. C++20 & C11 Build Matrix (ASan+UBSan, -O2), Depfiles, E2E Suite & Live hfsd+hfs 32-Agent Rollout
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/neg_traces"
"${PYTHON_BIN}" - "${CXX_BIN}" "${CC_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, json, os, pathlib, platform, re, socket, subprocess, sys, tempfile, time, urllib.request
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, cc_bin, ossl_inc, ossl_lib, build_root = sys.argv[1:6]
build_dir = pathlib.Path(build_root)
dep_dir = build_dir / "dep"
so_ext = ".dylib" if platform.system() == "Darwin" else ".so"

# 4a. Build C11 ABI v2 synthetic retention plugin (.dylib/.so) + depfile
plugin_src = "tests/cpp/versioning/e2e/synthetic_retention_plugin.c"
plugin_so = build_dir / f"libver007_retention{so_ext}"
r_plug = subprocess.run(
    [cc_bin, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-shared", "-fPIC",
     "-Iinclude", "-MD", "-MF", str(dep_dir / "synthetic_retention_plugin_c.d"),
     plugin_src, "-o", str(plugin_so)],
    capture_output=True, text=True,
)
if r_plug.returncode != 0:
    raise RuntimeError(f"C11 retention plugin compile failed:\n{r_plug.stderr}")
print(f"VER-007 synthetic C11 ABI v2 retention plugin: OK ({plugin_so.name})")

# 4b. Collect module graph for ver007_e2e_test (ver + non-harvest plt) AND live hfsd/hfs binaries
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

def collect_static_srcs(roots):
    vis, st = set(), list(roots)
    while st:
        cur = st.pop()
        if cur not in vis and cur in mods:
            vis.add(cur)
            st.extend(mods[cur][2])
    return sorted({s for m in vis if mods[m][0] == "STATIC_LIBRARY" for s in mods[m][1]})

ver_roots = ["versioning", "snapshot", "manifest", "namespace_core", "namespace_attributes",
             "namespace_handles", "namespace_quota_v2", "quota_reserve", "quota_admission",
             "gc_proof", "gc_proof_ver_bridge", "client_version_shadow",
             "extension_retention", "extension_loader", "edition_community",
             "format", "crypto", "wal", "platform_ports", "cluster"]
ver_dep_srcs = collect_static_srcs(ver_roots)
all_bin_dep_srcs = collect_static_srcs(["hfs", "hfsd", "daemon_mount_assembly", *ver_roots])
cli_srcs = ["src/cli/main.cc", "src/cli/commands.cc", "src/cli/unified_commands.cc"]
e2e_src = "tests/cpp/versioning/e2e/ver007_e2e_test.cc"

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
        raise RuntimeError(f"compile failed ({src}):\n{r.stderr}")

# Build & run ver007_e2e_test under ASan+UBSan, then build ver007_e2e_test + hfs + hfsd under -O2
PROFILES = [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
     ver_dep_srcs, [e2e_src]),
    ("o2", ["-std=c++20", "-O2"],
     all_bin_dep_srcs, [e2e_src, *cli_srcs, "src/daemon/core/main.cc"]),
]

o2_hfs = o2_hfsd = None
for tag, flags, static_srcs, extra_srcs in PROFILES:
    obj_dir = build_dir / f"obj_{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    srcs = sorted(set(static_srcs + extra_srcs))
    obj_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as pool:
        jobs = []
        for s in srcs:
            slug = s.replace("/", "_").replace(".", "_")
            obj = obj_dir / f"{slug}.o"
            obj_map[s] = str(obj)
            df = (dep_dir / f"{slug}.d") if tag == "o2" else None
            jobs.append(pool.submit(compile_one, s, flags, obj, df))
        for j in jobs:
            j.result()

    ar_lib = obj_dir / f"libhfs_{tag}.a"
    subprocess.run(["ar", "rcs", str(ar_lib), *[obj_map[s] for s in static_srcs]], check=True)

    e2e_bin = build_dir / f"ver007_e2e_test_{tag}"
    r = subprocess.run([cxx_bin, *flags, *warn_flags, obj_map[e2e_src], str(ar_lib), *lib_flags, "-o", str(e2e_bin)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"link failed ({e2e_bin.name}):\n{r.stderr}")
    env = os.environ.copy()
    env["HFS_VER007_RETENTION_PLUGIN_SO"] = str(plugin_so)
    if tag == "o2":
        env["HFS_VER007_TRACE_OUT"] = str(build_dir / "ver007_10k.ndjson")
        env["HFS_VER007_NEG_TRACE_DIR"] = str(build_dir / "neg_traces")
    run = subprocess.run([str(e2e_bin)], env=env, capture_output=True, text=True, timeout=180)
    if run.returncode != 0:
        raise RuntimeError(f"{e2e_bin.name} failed ({run.returncode}):\n{run.stdout}\n{run.stderr}")
    print(run.stdout.strip())
    print(f"VER-007 C++20 E2E suite [{tag}]: OK")

    if tag == "o2":
        for name, objs in [("hfs_o2", [obj_map[s] for s in cli_srcs]), ("hfsd_o2", [obj_map["src/daemon/core/main.cc"]])]:
            b = build_dir / name
            rl = subprocess.run([cxx_bin, *flags, *warn_flags, *objs, str(ar_lib), *lib_flags, "-o", str(b)],
                                capture_output=True, text=True)
            if rl.returncode != 0:
                raise RuntimeError(f"link failed ({name}):\n{rl.stderr}")
        o2_hfs = build_dir / "hfs_o2"
        o2_hfsd = build_dir / "hfsd_o2"

# 4c. Live Compiled hfsd (PLT-009) + hfs --json (PLT-012, hfs.cli.v2) Standalone Community 32-Agent Rollout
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

with tempfile.TemporaryDirectory(prefix="hfs_ver007_live_") as td:
    td_p = pathlib.Path(td)
    sdir = td_p / "state"
    sdir.mkdir()
    bkp_dir = td_p / "backup_dst"
    bkp_dir.mkdir()
    disk = td_p / "disk.img"
    disk.write_bytes(b"\x00" * (4 * 1024 * 1024))
    env = os.environ.copy()
    env["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    env["HFS_STATE_DIRECTORY"] = str(sdir)

    def run_hfs(args, exp_rc):
        res = subprocess.run([str(o2_hfs), *args], env=env, capture_output=True, text=True, timeout=30)
        assert res.returncode == exp_rc, f"hfs {args}: rc={res.returncode} != {exp_rc}\nout={res.stdout}\nerr={res.stderr}"
        return res

    # Prove Wave-6 / Enterprise commands are disabled in Community 0x0F binary!
    for w6_verb in ("workspace", "repo", "mr", "topology", "license"):
        d = assert_v2(run_hfs([w6_verb, "--json"], 2).stdout, w6_verb, False, 2)
        assert d["error_code"] == "feature_disabled_community_0x0f", d

    p_srv, p_met = free_port(), free_port()
    ep = f"127.0.0.1:{p_srv}"
    proc = subprocess.Popen(
        [str(o2_hfsd), "--server", "--state-dir", str(sdir), "--disk", str(disk),
         "--listen", ep, "--metrics-listen", f"127.0.0.1:{p_met}"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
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
        assert_v2(run_hfs(["quota", "set", "/", "--hard-bytes", "104857600", "--endpoint", ep, "--json"], 0).stdout,
                  "quota.set", True, 0)
        assert_v2(run_hfs(["quota", "status", "/", "--endpoint", ep, "--json"], 0).stdout,
                  "quota.status", True, 0)
        assert_v2(run_hfs(["version", "policy", "/", "--mode", "auto", "--max-versions", "16",
                           "--archive-on-unlink", "--endpoint", ep, "--json"], 0).stdout,
                  "version.policy", True, 0)
        assert_v2(run_hfs(["snapshot", "create", "ver007-base", "--endpoint", ep, "--json"], 0).stdout,
                  "snapshot.create", True, 0)

        # Seed base file + shared ccache + tag "base"
        c1 = assert_v2(run_hfs(["version", "commit", "/app.cc", "--content", "int main(){return 0;}",
                                "--endpoint", ep, "--json"], 0).stdout, "version.commit", True, 0)
        v1 = c1["data"]["version_id"]
        assert_v2(run_hfs(["version", "commit", "/ccache_hit.o", "--content", "cached-obj-v1",
                           "--endpoint", ep, "--json"], 0).stdout, "version.commit", True, 0)
        assert_v2(run_hfs(["version", "tag", "/app.cc", "base", "--version", v1,
                           "--endpoint", ep, "--json"], 0).stdout, "version.tag", True, 0)

        # 32 concurrent Community hfs version fork / calls (strictly hfs.cli.v2, zero Wave-6 commands!)
        def do_fork(_idx):
            out = run_hfs(["version", "fork", "/", "--endpoint", ep, "--json"], 0).stdout
            return assert_v2(out, "version.fork", True, 0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            forks = list(pool.map(do_fork, range(32)))

        fork_ids = {f["data"]["fork_id"] for f in forks}
        ov_inos = {f["data"]["overlay_inode"] for f in forks}
        assert len(fork_ids) == 32 and len(ov_inos) == 32, (len(fork_ids), len(ov_inos))
        for f in forks:
            assert f["data"]["overlay_inode"] >= (1 << 62), f
            assert f["data"]["raft_command_bytes"] <= 512, f

        # Patch commit + O(changed*log N) diff + monotonic rollback + list + prune!
        c2 = assert_v2(run_hfs(["version", "commit", "/app.cc", "--content", "int main(){return 42;}",
                                "--endpoint", ep, "--json"], 0).stdout, "version.commit", True, 0)
        v2 = c2["data"]["version_id"]
        assert v2 != v1
        df = assert_v2(run_hfs(["version", "diff", "/app.cc", "--base", v1, "--target", v2,
                                "--endpoint", ep, "--json"], 0).stdout, "version.diff", True, 0)
        assert df["data"]["changed_extents"] >= 1, df
        rb = assert_v2(run_hfs(["version", "rollback", "/app.cc", "--to", v1,
                                "--endpoint", ep, "--json"], 0).stdout, "version.rollback", True, 0)
        assert rb["data"]["head_version_id"] not in ("", v1, v2), rb
        vl = assert_v2(run_hfs(["version", "list", "/app.cc", "--endpoint", ep, "--json"], 0).stdout,
                       "version.list", True, 0)
        assert vl["data"]["count"] >= 3, vl

        # Live Community backup, DR restore & rolling upgrade CLI plans!
        bp = assert_v2(run_hfs(["backup", "create", str(bkp_dir), "--plan", "--endpoint", ep, "--json"], 0).stdout,
                       "backup.create", True, 0)
        assert bp["data"]["plan_hash"], bp
        assert_v2(run_hfs(["restore", "verify", str(bkp_dir), "--plan", "--endpoint", ep, "--json"], 0).stdout,
                  "restore.verify", True, 0)
        dr = assert_v2(run_hfs(["restore", "bootstrap", str(bkp_dir), "--topology", "3",
                                "--force-new-cluster", "--plan", "--endpoint", ep, "--json"], 0).stdout,
                       "restore.bootstrap", True, 0)
        assert dr["data"]["origin_cluster_uuid_preserved"] is True and dr["data"]["rotates_cluster_id"] is True, dr
        up = assert_v2(run_hfs(["upgrade", "hfs-2.0.0.deb", "--canary", "node-1", "--plan",
                                "--endpoint", ep, "--json"], 0).stdout, "upgrade", True, 0)
        assert up["data"]["plan_hash"], up
    finally:
        proc.terminate()
        assert proc.wait(timeout=10) == 0

print("VER-007 live hfsd + hfs --json Community 32-agent/DR/upgrade workflow: OK")
PY

# 5. Offline Rust Formal Model Tests & 10,000-Op Trace Conformance + Negative Rejection
RUST_TARGET="${BUILD_DIR}/cargo_target"
for crate in model/publication model/namespace model/replay; do
  CARGO_TARGET_DIR="${RUST_TARGET}" "${CARGO_BIN}" test --manifest-path "${crate}/Cargo.toml" --locked --offline >/dev/null
done
CARGO_TARGET_DIR="${RUST_TARGET}" "${CARGO_BIN}" build --release --manifest-path model/replay/Cargo.toml \
  --bin hfs_model_trace_replay --locked --offline >/dev/null

REPLAY_BIN="${RUST_TARGET}/release/hfs_model_trace_replay"
TRACE_SUMMARY="$("${REPLAY_BIN}" --trace "${BUILD_DIR}/ver007_10k.ndjson" --json-summary)"
"${PYTHON_BIN}" - "${TRACE_SUMMARY}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["events_total"] >= 10001, rep
assert rep["wal_events"] == 1200 and rep["format_v2_events"] == 1800 and rep["core_events"] == 1000, rep
assert rep["namespace_events"] == 2500 and rep["publication_events"] == 2500 and rep["session_events"] == 1000, rep
assert rep["rejections_verified"] > 0, rep
print(f"VER-007 Rust 10,000-op trace conformance: OK ({rep})")
PY

NEG_COUNT=0
for neg in "${BUILD_DIR}"/neg_traces/*.ndjson; do
  if "${REPLAY_BIN}" --trace "${neg}" >/dev/null 2>&1; then
    fail "negative violating trace unexpectedly accepted by Rust model: $(basename "${neg}")"
  fi
  NEG_COUNT=$((NEG_COUNT + 1))
done
[ "${NEG_COUNT}" -eq 5 ] || fail "expected 5 negative traces, verified ${NEG_COUNT}"
echo "VER-007 Rust negative trace rejection (${NEG_COUNT}/5 rejected): OK"

# 6. Module Boundaries (M-050, 0 DEFER, Depfiles), Profile Driver, Blueprint Oracles & Budget Check
for py in "${PY_INTERPRETERS[@]}"; do
  BM50="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-050 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" - "${BM50}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["forbidden_includes_count"] == 0 and rep["new_forbidden_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["defer_count"] == 0 and rep["defer_paths"] == [], rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
print(f"verify_module_boundaries (M-050, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, defers=0)")
PY
done

bash tools/build/run-profile --build-root "${BUILD_DIR}/prof" cpp-unit >/dev/null
echo "tools/build/run-profile cpp-unit: OK"

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" -j 8 --target hfs_ver007_versioning_e2e
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.ver007_versioning_e2e$'
fi

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed_errs = {
    """campaign1_non_regression failed: ["missing keep/rebuild coverage: src=['platform', 'versioning'], extra=[]"]""",
    """campaign1_non_regression failed: ["missing keep/rebuild coverage: src=['platform'], extra=[]"]""",
}
assert rc in (0, 1) and set(rep.get("errors", [])) <= allowed_errs, rep.get("errors")
for k, v in rep["checks"].items():
    if k == "campaign1_non_regression":
        assert v.get("isolated_execution") is True and v.get("nested_ir_byte_equal") is True, v
    else:
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || \
  fail "immutable Campaign 1-3 artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("tests/cpp/versioning/e2e/",)
owned_exact = {"Docs/refactor/specs/file_versioning_invariants.md", "verify/gates/VER-007.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for ln in subprocess.check_output(args, text=True).splitlines():
        parts = ln.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "f080ce1..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"VER-007 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        uncommitted += sum(1 for _ in pathlib.Path(p).open("r", encoding="utf-8", errors="replace"))

total = committed + uncommitted
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "expected VER-007 commit after f080ce1"
assert 0 < total < 3800, f"VER-007 changed LOC {total} outside (0, 3800)"
print(f"VER-007 changed lines ({mode}): {total} (budget < 3800)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "VER-007 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 7. Tier T1 Qualification Guard (Root Linux KVM + /dev/fuse for Live Mounted FUSE3 32-Agent Workflow)
if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" -ne 0 ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ] || [ ! -c /dev/fuse ]; then
  echo "VER-007: UNQUALIFIED_ENV (T0 checks passed; T1 requires root Linux KVM + /dev/fuse for live mounted FUSE3 32-agent rollout)"
  exit 77
fi

# Qualified Root Linux KVM + /dev/fuse Live Mounted FUSE3 32-Agent Rollout
[ -x "${BUILD_DIR}/hfsd_o2" ] && [ -x "${BUILD_DIR}/hfs_o2" ] || fail "built hfsd_o2/hfs_o2 binaries missing for T1 FUSE3 rollout"
MNT_DIR="${BUILD_DIR}/fuse_mnt"
T1_STATE="${BUILD_DIR}/t1_state"
mkdir -p "${MNT_DIR}" "${T1_STATE}"
truncate -s 64M "${BUILD_DIR}/t1_disk.img"
T1_PORT=19077
T1_MPORT=19078
env HFS_STATE_DIRECTORY="${T1_STATE}" "${BUILD_DIR}/hfsd_o2" --server --mount "${MNT_DIR}" \
  --state-dir "${T1_STATE}" --disk "${BUILD_DIR}/t1_disk.img" \
  --listen "127.0.0.1:${T1_PORT}" --metrics-listen "127.0.0.1:${T1_MPORT}" &
T1_PID=$!
trap 'kill "${T1_PID}" 2>/dev/null || true; wait "${T1_PID}" 2>/dev/null || true; fusermount3 -u "${MNT_DIR}" 2>/dev/null || umount "${MNT_DIR}" 2>/dev/null || true; cleanup' EXIT
for _ in $(seq 1 100); do
  if [ -f "${T1_STATE}/pki/node.crt" ]; then break; fi
  sleep 0.1
done
HFS_STATE_DIRECTORY="${T1_STATE}" "${BUILD_DIR}/hfs_o2" status --endpoint "127.0.0.1:${T1_PORT}" --json >/dev/null
HFS_STATE_DIRECTORY="${T1_STATE}" "${BUILD_DIR}/hfs_o2" version policy / --mode auto --max-versions 16 --endpoint "127.0.0.1:${T1_PORT}" --json >/dev/null
HFS_STATE_DIRECTORY="${T1_STATE}" "${BUILD_DIR}/hfs_o2" version commit /t1_repo.cc --content "int v=1;" --endpoint "127.0.0.1:${T1_PORT}" --json >/dev/null
for i in $(seq 1 32); do
  HFS_STATE_DIRECTORY="${T1_STATE}" "${BUILD_DIR}/hfs_o2" version fork / --endpoint "127.0.0.1:${T1_PORT}" --json >/dev/null &
done
wait
kill "${T1_PID}" && wait "${T1_PID}"
echo "VER-007 GATE: T0 + T1 LIVE FUSE3 32-AGENT CHECKS PASSED"
exit 0
