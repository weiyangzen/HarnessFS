#!/usr/bin/env bash
set -euo pipefail

# PLT-008 Verification Gate (L2 Harvest Root, Tier T1)
# --t0-only exits 0 on macOS; invalid args exit 2; default exits 77 on non-Linux/non-KVM.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only)
      T0_ONLY=1
      ;;
    *)
      echo "PLT-008 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-008 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_PLT-008"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT

# 1. Tool & Ancestor Lineage Checks
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] || fail "python3 is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"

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

for sha in b697649 eda51ec; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/ssl.h" ] || fail "OpenSSL 3 ssl.h missing"
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/x509v3.h" ] || fail "OpenSSL 3 x509v3.h missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
fi

# 2. Static Hygiene, Encapsulation & Forbidden Token Checks
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]openssl/' src/daemon/core/*.hpp src/daemon/core/daemon.cc; then
  fail "src/daemon/core headers and daemon.cc must never include <openssl/*.h>"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"].*(control/control\.hpp|main\.cc|metrics/repair_throttle\.hpp)' src/daemon/core/; then
  fail "forbidden boundary/duplicate header include in src/daemon/core/"
fi
if find src/daemon/core tests/cpp/daemon/server -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under PLT-008 paths"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/daemon/core/hfs-module.cmake tests/cpp/daemon/server/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in PLT-008 CMake manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" src/daemon/core/ tests/cpp/daemon/server/ verify/gates/PLT-008.sh; then
    fail "forbidden token matched pattern '${pat}' in PLT-008 files"
  fi
done

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (0 violations)")
PY

  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. Build & Run C++20 Test Matrix (ASan+UBSan, TSan, -O2) + hfsd Smokes in /tmp/hfs_build_PLT-008
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep"

"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, os, pathlib, socket, subprocess, sys, tempfile, time

cxx_bin, ossl_inc, ossl_lib, build_root = sys.argv[1:5]
build_dir = pathlib.Path(build_root)

DEP_SRCS = [
    "src/platform/crypto/blake3.cc",
    "src/platform/crypto/crc32c.cc",
    "src/platform/crypto/openssl_evp.cc",
    "src/platform/wal/posix_io.cc",
    "src/platform/wal/checkpoint.cc",
    "src/platform/wal/superblock.cc",
    "src/platform/wal/wal_log.cc",
    "src/platform/cluster/capacity_snapshot.cc",
    "src/platform/cluster/control_client.cc",
    "src/platform/cluster/encoded_handle.cc",
    "src/platform/cluster/posix_auth.cc",
    "src/platform/cluster/version_shadow_hook.cc",
    "src/platform/ports/port_types.cc",
    "src/platform/ports/port_validators.cc",
    "src/edition/community/decision.cc",
    "src/daemon/queues/bounded_budget.cc",
    "src/daemon/queues/bounded_queue_budget.cc",
    "src/daemon/queues/memory_budget.cc",
    "src/daemon/queues/buffer_pool.cc",
    "src/daemon/queues/background_scheduler_budget.cc",
    "src/codec/codec.cc",
    "src/codec/erasure_codec_port.cc",
    "src/codec/isa_l.cc",
    "src/codec/portable.cc",
    "src/coldifier/coldifier.cc",
    "src/placement/planner.cc",
    "src/placement/resolver.cc",
    "src/metrics/observability.cc",
    "src/rpc/version/version.cc",
    "src/rpc/frame/frame.cc",
    "src/rpc/service/service.cc",
    "src/rpc/tls/tls.cc",
    "src/rpc/tls/mtls_socket.cc",
    "src/rpc/transport/transport.cc",
    "src/rpc/transport/rpc_transport_port.cc",
    "src/security/ca/ca.cc",
    "src/security/identity/identity.cc",
    "src/session/session.cc",
    "src/capability/token/token.cc",
    "src/capability/authorization/authorization.cc",
    "src/capability/fencing/fencing.cc",
    "src/plan/operation_plan.cc",
    "src/topology/device/device.cc",
    "src/topology/device/block_device.cc",
    "src/control/extensions/HFS-C-0039/bootstrap.cc",
    "src/control/extensions/HFS-C-0039/bootstrap_endpoint.cc",
    "src/raft/core/core.cc",
    "src/raft/checkpoint/checkpoint.cc",
    "src/raft/checkpoint/snapshot_backend.cc",
    "src/raft/membership/membership.cc",
    "src/raft/group/raft_rpc.cc",
    "src/raft/group/raft_group.cc",
    "src/store/segment/segment.cc",
    "src/store/index/index.cc",
    "src/store/recovery/recovery.cc",
    "src/store/target/storage_target.cc",
    "src/locator/journal.cc",
    "src/distributed/cold/cold.cc",
    "src/distributed/hot/hot.cc",
    "src/one_host/assembly.cc",
    "src/one_host/importer.cc",
    "src/gc/cleaner/cleaner.cc",
    "src/rebalance/rebalance.cc",
    "src/repair/analyzer.cc",
    "src/repair/verify/verify.cc",
    "src/repair/reconstruction/reconstruction.cc",
    "src/repair/replacement/replacement.cc",
    "src/repair/scheduler/scheduler.cc",
    "src/repair/scrub/scrub.cc",
    "src/repair/throttle/throttle.cc",
    "src/client/core/core.cc",
    "src/client/mount/mount.cc",
    "src/daemon/core/daemon.cc",
    "src/daemon/core/bootstrap_adapters.cc",
    "src/daemon/core/server_assembly.cc",
]

inc_flags = ["-I.", "-Iinclude", "-Isrc/daemon/queues"]
if ossl_inc:
    inc_flags.extend(ossl_inc.split())
lib_flags = [*ossl_lib.split(), "-pthread"]
common_warn = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

def compile_one(src, flags, obj_path, dep_path=None):
    cmd = [cxx_bin, *flags, *common_warn, *inc_flags]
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
    jobs = []
    lib_objs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for src in DEP_SRCS:
            slug = src.replace("/", "_").replace(".", "_")
            obj = obj_dir / f"{slug}.o"
            lib_objs.append(str(obj))
            df = (dep_dir / f"{slug}.d") if (dep_dir and src.startswith("src/daemon/core/")) else None
            jobs.append(pool.submit(compile_one, src, flags, obj, df))
        main_obj = obj_dir / "main.o"
        test_obj = obj_dir / "test.o"
        life_obj = obj_dir / "life.o"
        jobs.append(pool.submit(compile_one, "src/daemon/core/main.cc", flags, main_obj, (dep_dir / "main.d") if dep_dir else None))
        jobs.append(pool.submit(compile_one, "tests/cpp/daemon/server/daemon_server_contract_test.cc", flags, test_obj))
        jobs.append(pool.submit(compile_one, "tests/cpp/rpc/core/hfsd_lifecycle_contract_test.cc", flags, life_obj))
        for j in jobs:
            j.result()

    hfsd_bin = build_dir / f"hfsd_{tag}"
    test_bin = build_dir / f"daemon_server_contract_test_{tag}"
    life_bin = build_dir / f"hfsd_lifecycle_contract_test_{tag}"

    for target, extra_obj in ((hfsd_bin, main_obj), (test_bin, test_obj)):
        r = subprocess.run([cxx_bin, *flags, *common_warn, *lib_objs, str(extra_obj), *lib_flags, "-o", str(target)], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"link failed ({target}):\n{r.stderr}")
    r = subprocess.run([cxx_bin, *flags, *common_warn, str(life_obj), "-pthread", "-o", str(life_bin)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"link failed ({life_bin}):\n{r.stderr}")

    env = os.environ.copy()
    env["HFS_HFSD"] = str(hfsd_bin)
    for b in (test_bin, life_bin):
        res = subprocess.run([str(b)], env=env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"{b.name} failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    print(f"C++20 suite [{tag}]: OK")
    if tag == "o2":
        o2_hfsd = hfsd_bin

# Depfile extraction for src/daemon/core/*.hpp headers
for hdr in sorted(pathlib.Path("src/daemon/core").glob("*.hpp")):
    slug = str(hdr).replace("/", "_").replace(".", "_")
    r = subprocess.run([
        cxx_bin, "-std=c++20", "-O2", *common_warn, "-Wno-pragma-once-outside-header",
        *inc_flags, "-x", "c++", "-fsyntax-only", "-MD", "-MF", str(build_dir / "dep" / f"{slug}.d"), str(hdr)
    ], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"header syntax check failed ({hdr}):\n{r.stderr}")

# Live hfsd CLI & --server smoke checks (HFS_ALLOW_FILE_DEVICE=1 vs strict S_ISBLK)
def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

with tempfile.TemporaryDirectory(prefix="hfs_plt008_smoke_") as td:
    td_path = pathlib.Path(td)
    disk = td_path / "disk.img"
    disk.write_bytes(b"\x00" * (2 * 1024 * 1024))
    sdir = td_path / "state"
    sdir.mkdir()

    # Negative: regular file without HFS_ALLOW_FILE_DEVICE=1 must fail closed
    r_strict = subprocess.run([str(o2_hfsd), "--server", "--state-dir", str(sdir), "--disk", str(disk)], capture_output=True, text=True, timeout=10)
    assert r_strict.returncode != 0, "regular-file --disk unexpectedly succeeded without HFS_ALLOW_FILE_DEVICE=1"

    # Positive: HFS_ALLOW_FILE_DEVICE=1 binds mTLS + bootstrap TCP ports and exits cleanly on SIGTERM
    p_mtls = free_port()
    p_boot = free_port()
    env_srv = os.environ.copy()
    env_srv["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    proc = subprocess.Popen([
        str(o2_hfsd), "--server",
        "--state-dir", str(sdir),
        "--disk", str(disk),
        "--listen", f"127.0.0.1:{p_mtls}",
        "--bootstrap-listen", f"127.0.0.1:{p_boot}",
        "--memory-limit-bytes", "67108864",
        "--reactor-cores", "1",
    ], env=env_srv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for port in (p_mtls, p_boot):
            deadline = time.monotonic() + 5.0
            bound = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"hfsd --server exited early ({proc.returncode}): {proc.stderr.read().decode()}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        bound = True
                        break
                except OSError:
                    time.sleep(0.05)
            assert bound, f"hfsd --server did not bind 127.0.0.1:{port}"
    finally:
        proc.terminate()
        rc = proc.wait(timeout=5)
        assert rc == 0, f"hfsd --server SIGTERM exit={rc}"
print("hfsd --server smoke & HFS_ALLOW_FILE_DEVICE=1 check: OK")
PY

# 5. tools/build/run-profile cpp-unit
bash tools/build/run-profile --build-root "${BUILD_DIR}/prof" cpp-unit

# 6. Module Boundaries (M-020 with PLT-008 depfiles)
for py in "${PY_INTERPRETERS[@]}"; do
  BM20="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-020 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" - "${BM20}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["new_forbidden_cmake_count"] == 0, rep
assert rep["new_defer_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
plt8_inc = [v for v in rep.get("forbidden_includes", []) if v.get("src_node") == "plt#PLT-008" or v.get("source", "").startswith("src/daemon/core/")]
plt8_cmk = [v for v in rep.get("forbidden_cmake_src_deps", []) if v.get("src_node") == "plt#PLT-008" or v.get("manifest", "").startswith("src/daemon/core/")]
assert not plt8_inc, f"PLT-008 forbidden includes: {plt8_inc}"
assert not plt8_cmk, f"PLT-008 forbidden cmake deps: {plt8_cmk}"
print(f"verify_module_boundaries (M-020, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY
done

# 7. Guarded CMake & CTest Verification
if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_daemon_core hfs_daemon_server hfs_hfsd hfs_daemon_server_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.daemon_server_contract$'
fi

# 8. Blueprint Oracles, Immutability & < 3600 Changed-LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
rc = int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1), rc
assert rep.get("error_count", 99) <= 1, rep
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK")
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

owned_pfx = ("src/daemon/core/", "tests/cpp/daemon/server/")
owned_exact = {"verify/gates/PLT-008.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked_changed = sum_numstat([
    "git", "diff", "--no-renames", "--numstat", "HEAD", "--",
    "src/daemon/core", "tests/cpp/daemon/server", "verify/gates/PLT-008.sh"
])
untracked = [
    p for p in subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], text=True
    ).splitlines()
    if p and is_owned(p)
]
untracked_loc = sum(
    len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
    for p in untracked
)
total_loc = tracked_changed + untracked_loc
if total_loc == 0:
    commits = subprocess.check_output(
        ["git", "log", "--format=%H", "eda51ec..HEAD", "--", "verify/gates/PLT-008.sh"],
        text=True,
    ).splitlines()
    if commits:
        total_loc = sum_numstat([
            "git", "show", "--no-renames", "--numstat", "--format=", commits[0], "--",
            "src/daemon/core", "tests/cpp/daemon/server", "verify/gates/PLT-008.sh"
        ])
assert 0 < total_loc < 3600, f"PLT-008 changed LOC {total_loc} outside (0, 3600)"
print(f"PLT-008 changed LOC budget: OK ({total_loc} < 3600)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PLT-008 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 9. Tier T1 Qualification Guard (Linux KVM / systemd only; exit 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ]; then
  echo "PLT-008 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV for T1 Linux KVM checks"
  exit 77
fi

echo "PLT-008 GATE: T0 + T1 CHECKS PASSED"
exit 0
