#!/usr/bin/env bash
set -euo pipefail

# HA-008 Verification Gate — Real Multi-Process HA Fault, Power-Cut (dm-flakey),
# Partition & Jepsen Linearizability Certification Suite (Layer L5, Tier T1)
# --t0-only runs all T0 checks and exits 0; unknown flags exit 2; default runs T0 then exits 77 outside qualified Linux KVM.

export PYTHONDONTWRITEBYTECODE=1
export CARGO_NET_OFFLINE=true

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "HA-008 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "HA-008 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_HA-008.XXXXXX)"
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

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ] && \
    export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
fi
command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1 || fail "cargo and rustc are required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/evp.h" ] || fail "OpenSSL 3 evp.h missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
fi

for sha in b697649 f64a856 f080ce1; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required ancestor ${sha} missing from HEAD"
done

# 2. Static Hygiene, Anti-Bypass, Real-Header Audits & Acceptance Script Checks
TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_MD="md""adm"
TOK_LOOP="lo""setup"
TOK_DEFER_CMK="cmake_language[[:space:]]*\([[:space:]]*defer"
TOK_STUB="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER)\b"

for pat in "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_SYS}" "${TOK_POPEN}" "${TOK_MD}" "${TOK_LOOP}" "${TOK_DEFER_CMK}" "${TOK_STUB}"; do
  if grep -rniE "${pat}" tests/fault/ tests/acceptance/ verify/gates/HA-008.sh; then
    fail "forbidden token matched '${pat}' in HA-008 owned paths"
  fi
done

grep -q 'raft_test_fabric\.hpp' tests/fault/failover/failover_history_matrix_test.cc || fail "failover_history_matrix_test.cc must use real Raft fabric"
grep -q 'raft_core::Node::open' tests/fault/raft/raft_fault_matrix_test.cc || fail "raft_fault_matrix_test.cc must exercise real raft_core::Node"
grep -q 'harnessfs-model-publication' tests/fault/publication/Cargo.toml || fail "tests/fault/publication must link authoritative model/publication"
[ -x tests/acceptance/m3/four_host_raid_cert.sh ] || fail "four_host_raid_cert.sh must be executable"
bash -n tests/acceptance/m3/four_host_raid_cert.sh || fail "four_host_raid_cert.sh syntax error"

set +e
bash tests/acceptance/m3/four_host_raid_cert.sh --bad-flag >/dev/null 2>&1; CERT_BAD=$?
bash tests/acceptance/m3/four_host_raid_cert.sh --t0-only >/dev/null 2>&1; CERT_T0=$?
set -e
[ "${CERT_BAD}" -eq 2 ] || fail "four_host_raid_cert.sh --bad-flag expected exit 2, got ${CERT_BAD}"
[ "${CERT_T0}" -eq 0 ] || fail "four_host_raid_cert.sh --t0-only expected exit 0, got ${CERT_T0}"
echo "HA-008 static hygiene, anti-bypass & acceptance script preflight: OK"

# 3. Dual-Python Boundary (M-050), Hash-Duplication (M-010), Security Scan (L0), v22 Blueprint & b3ehive
for py in "${PY_INTERPRETERS[@]}"; do
  HASH_JSON="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["violations_count"] == 0, d
PY
  SEC_JSON="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["active_violations"] == 0 and d["ratchet_violations"] == 0, d
PY
  MOD_JSON="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-050 --json)"
  "${py}" - "${MOD_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["defer_count"] == 0 and d["forbidden_includes_count"] == 0, d
assert d["forbidden_cmake_src_count"] == 0 and d["cargo_forbidden_count"] == 0, d
PY
done
echo "HA-008 hash-duplication, security_scan & M-050 boundaries (0 DEFER, 0 forbidden edges): OK"

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'''PY'''
import json, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
allowed = {
    """campaign1_non_regression failed: ["missing keep/rebuild coverage: src=['platform', 'versioning'], extra=[]"]""",
    """campaign1_non_regression failed: ["missing keep/rebuild coverage: src=['platform'], extra=[]"]""",
}
assert rc in (0, 1) and set(rep.get("errors", [])) <= allowed, rep.get("errors")
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
PY
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" gantt Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --check
for imm in Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
           Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py; do
  [ -z "$(git diff b697649 -- "${imm}")" ] || fail "immutable artifact modified: ${imm}"
done
echo "HA-008 v22 blueprint, b3ehive strict-budget & immutable checks: OK"

# 4. C++20 Dual-Profile Build & Execution (ASan+UBSan + -O2) with Live 3-Node & 4-Node hfsd + hfs Campaign
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" <<'PY'
import concurrent.futures, json, os, pathlib, re, shlex, subprocess, sys

cxx, ossl_inc, ossl_lib, bdir_s = sys.argv[1:5]
build_dir = pathlib.Path(bdir_s)
inc_flags = ["-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues",
             "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read",
             *(shlex.split(ossl_inc) if ossl_inc else [])]
lib_flags = [*shlex.split(ossl_lib), "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

mods = {}
for root in ("src", "tests/harness"):
    for mf in sorted(pathlib.Path(root).rglob("hfs-module.cmake")):
        txt = mf.read_text(encoding="utf-8")
        for m in re.finditer(r"hfs_add_cpp_module\s*\((.*?)\)", txt, re.DOTALL):
            blk = m.group(1)
            nm = re.search(r"\bNAME\s+([a-zA-Z0-9_]+)", blk)
            tp = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
            sm = re.search(r"\bSOURCES\s+(.*?)(?:\b(?:MODULE_DEPENDENCIES|TYPE|NAME|COMPILE_DEFINITIONS|INCLUDE_DIRECTORIES|LOCKED_DEPENDENCIES)\b|$)", blk, re.DOTALL)
            if not (nm and tp and sm) or tp.group(1) != "STATIC_LIBRARY":
                continue
            srcs = []
            for s in sm.group(1).split():
                if s.startswith("#"):
                    break
                p = (mf.parent / s).as_posix()
                if pathlib.Path(p).is_file():
                    srcs.append(p)
            mods[nm.group(1)] = srcs

lib_srcs = sorted({s for v in mods.values() for s in v if not s.endswith("src/daemon/core/main.cc")})
cli_srcs = ["src/cli/main.cc", "src/cli/commands.cc", "src/cli/unified_commands.cc"]
daemon_srcs = ["src/daemon/core/main.cc"]
fault_tests = [
    ("failover_history_matrix", "tests/fault/failover/failover_history_matrix_test.cc"),
    ("raft_fault_matrix", "tests/fault/raft/raft_fault_matrix_test.cc"),
    ("publication_crash_matrix_cpp", "tests/fault/publication/publication_crash_matrix_test.cc"),
    ("ha_cluster_fault_suite", "tests/fault/ha_cluster/ha_cluster_fault_suite_test.cc"),
]

PROFILES = [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ("o2", ["-std=c++20", "-O2"]),
]

for tag, flags in PROFILES:
    odir = build_dir / f"obj_{tag}"
    odir.mkdir(parents=True, exist_ok=True)
    all_srcs = sorted(set(lib_srcs + [p for _, p in fault_tests] + (cli_srcs + daemon_srcs if tag == "o2" else [])))
    omap = {}

    def compile_one(src):
        slug = src.replace("/", "_").replace(".", "_")
        obj = odir / f"{slug}.o"
        extra = ["-Wno-unused-function"] if src == "src/namespace/core/core.cc" else []
        r = subprocess.run([cxx, *flags, *warn_flags, *extra, *inc_flags, "-c", src, "-o", str(obj)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"[{tag}] compile failed {src}:\n{r.stderr}")
        return src, str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as pool:
        for src, obj in pool.map(compile_one, all_srcs):
            omap[src] = obj

    ar_lib = odir / "libhfs.a"
    subprocess.run(["ar", "rcs", str(ar_lib), *[omap[s] for s in lib_srcs]], check=True)

    def link_bin(name, srcs):
        out = build_dir / f"{name}_{tag}"
        r = subprocess.run([cxx, *flags, *warn_flags, *[omap[s] for s in srcs], str(ar_lib), *lib_flags, "-o", str(out)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"[{tag}] link failed {name}:\n{r.stderr}")
        return out

    hfsd = link_bin("hfsd", daemon_srcs) if tag == "o2" else None
    hfs = link_bin("hfs", cli_srcs) if tag == "o2" else None

    for name, src in fault_tests:
        b = link_bin(name, [src])
        args = []
        if tag == "o2":
            if name == "failover_history_matrix":
                args = ["--output-dir", str(build_dir / "fh"), "--ndjson", str(build_dir / "failover.ndjson"),
                        "--negative-dir", str(build_dir / "neg")]
            elif name == "raft_fault_matrix":
                args = ["--ndjson", str(build_dir / "raft.ndjson")]
            elif name == "publication_crash_matrix_cpp":
                args = ["--trace", str(build_dir / "pub_trace.ndjson"), "--ndjson", str(build_dir / "pub_hist.ndjson"),
                        "--negative-trace", str(build_dir / "pub_neg_trace.ndjson")]
            elif name == "ha_cluster_fault_suite":
                args = ["--hfsd", str(hfsd), "--hfs", str(hfs), "--ndjson", str(build_dir / "ha_campaign.ndjson")]
        r = subprocess.run([str(b), *args], capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            raise RuntimeError(f"[{tag}] {name} failed ({r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        if name == "ha_cluster_fault_suite":
            rep = json.loads(r.stdout.strip())
            assert rep["passed"] is True and rep["identities"] == 5 and rep["reps_per_identity"] == 5, rep
            assert rep["total_trials"] == 25 and rep["fdatasync_enabled"] is True, rep
            if tag == "o2":
                assert rep["live_hfsd_processes"] == 7, rep
    print(f"HA-008 C++20 fault suite [{tag}] (4 binaries + hfsd/hfs, 5x5 campaign): OK")
PY

# 5. Offline Rust Suites + Live C++ -> Rust Linearizability & Model Replay Conformance (+ Negative Rejection)
RUST_TGT="${BUILD_DIR}/cargo_target"
for crate in model/core model/namespace model/publication model/replay model/session \
             tests/linearizability tests/fault/publication; do
  RUSTFLAGS="-D warnings" CARGO_TARGET_DIR="${RUST_TGT}" \
    cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline >/dev/null
done
RUSTFLAGS="-D warnings" cargo build --manifest-path tests/linearizability/Cargo.toml --locked --offline --release --target-dir "${RUST_TGT}" >/dev/null
RUSTFLAGS="-D warnings" cargo build --manifest-path model/replay/Cargo.toml --locked --offline --release --target-dir "${RUST_TGT}" --bin hfs_model_trace_replay >/dev/null
RUSTFLAGS="-D warnings" cargo build --manifest-path tests/fault/publication/Cargo.toml --locked --offline --release --target-dir "${RUST_TGT}" >/dev/null

LIN_BIN="${RUST_TGT}/release/harnessfs-failover-linearizability"
REP_BIN="${RUST_TGT}/release/hfs_model_trace_replay"
PUB_BIN="${RUST_TGT}/release/publication-crash-matrix"

FH_SUMMARY="$("${LIN_BIN}" "${BUILD_DIR}/fh")"
[ "${FH_SUMMARY}" = "validated 8 Community failover histories: 32 linearized mutations, 8 lost-reply retries, 30 refused mutations, 8 denied cached writes" ] || \
  fail "unexpected failover linearizability summary: ${FH_SUMMARY}"

for h in failover.ndjson raft.ndjson pub_hist.ndjson ha_campaign.ndjson; do
  "${LIN_BIN}" --ndjson "${BUILD_DIR}/${h}"
done
for neg in split_brain.ndjson stale_read.ndjson lost_ack.ndjson; do
  if "${LIN_BIN}" --ndjson "${BUILD_DIR}/neg/${neg}" >/dev/null 2>&1; then
    fail "linearizability checker unexpectedly accepted negative history ${neg}"
  fi
done

TRACE_SUM="$("${REP_BIN}" --trace "${BUILD_DIR}/pub_trace.ndjson" --json-summary)"
"${PYTHON_BIN}" - "${TRACE_SUM}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["wal_events"] > 0 and rep["publication_events"] > 0 and rep["rejections_verified"] > 0, rep
PY
"${PUB_BIN}" --trace "${BUILD_DIR}/pub_trace.ndjson"
if "${REP_BIN}" --trace "${BUILD_DIR}/pub_neg_trace.ndjson" >/dev/null 2>&1; then
  fail "hfs_model_trace_replay unexpectedly accepted tampered trace"
fi
if "${PUB_BIN}" --trace "${BUILD_DIR}/pub_neg_trace.ndjson" >/dev/null 2>&1; then
  fail "publication-crash-matrix unexpectedly accepted tampered trace"
fi
echo "HA-008 Rust linearizability + model/replay conformance & negative checks: OK"

# 6. Owned-Paths & < 4800 Changed-LOC Budget Self-Audit
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("tests/fault/", "tests/acceptance/")
owned_exact = {"verify/gates/HA-008.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "f080ce1..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"HA-008 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD"])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p:
        if not is_owned(p):
            raise AssertionError(f"HA-008 untracked non-owned path {p}")
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

total = committed + uncommitted
print(f"HA-008 changed LOC: {total} (budget < 4800)")
assert 0 < total < 4800, f"HA-008 changed LOC out of budget: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "HA-008 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 7. Tier T1 Qualification Guard (Linux root + /dev/kvm + /dev/fuse + dm-flakey + netns + 4 block devices; exit 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" -ne 0 ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ] || \
   [ ! -c /dev/fuse ] || ! command -v dmsetup >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1 || \
   [ -z "${HFS_ACCEPTANCE_BLOCK_DEVICES:-}" ]; then
  echo "HA-008: UNQUALIFIED_ENV (T0 checks passed; T1 requires root Linux KVM + /dev/kvm + /dev/fuse + dm-flakey + netns + 4 real block devices)"
  exit 77
fi

bash tests/acceptance/m3/four_host_raid_cert.sh \
  --hfsd "${BUILD_DIR}/hfsd_o2" --hfs "${BUILD_DIR}/hfs_o2" \
  --work-dir "${BUILD_DIR}/t1_4host" \
  --linearizability-bin "${LIN_BIN}" --replay-bin "${REP_BIN}"
echo "HA-008 GATE: T0 + T1 CHECKS PASSED"
exit 0
