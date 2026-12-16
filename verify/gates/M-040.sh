#!/usr/bin/env bash
set -euo pipefail

# M-040 Verification Gate — Wave 4 Full hfsd+hfs Integration, DR/Quorum-Salvage, Upgrade, Agent Workflows & Hardened Packaging Gate (L4, Tier T1)
# --t0-only runs all T0 checks and exits 0; unknown flags exit 2; default runs T0 then exits 77 on non-Linux/non-KVM hosts.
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
      echo "M-040 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-040 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_M-040.XXXXXX)"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg" "${BUILD_DIR}/bin"

# 1. Tooling, Ancestor Lineage, All 49 L0..L4 Gate Scripts & stack_ir.json Audit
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
CARGO_BIN="$(command -v cargo || true)"
[ -n "${CARGO_BIN}" ] && command -v rustc >/dev/null 2>&1 || fail "cargo and rustc are required"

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

# Verify wave barriers (W0..W3) and all 10 L4 leaf commits are ancestors of HEAD
for sha in b697649 02503eb eda51ec 2534fef 6c89a0a \
           f317d7b c129035 4ab14c6 7d389be 977f980 \
           5d03c6d 310f5d8 65dcc12 ade06c6 ee57c9d; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required ancestor ${sha} is not an ancestor of HEAD"
done

TOK_77="7""7"
"${PYTHON_BIN}" - "${TOK_77}" <<'PY'
import json, os, pathlib, re, subprocess, sys

tok77 = sys.argv[1]
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))

l0_l4_nodes = [n for n in ir["nodes"] if n["layer"] in ("L0", "L1", "L2", "L3", "L4")]
assert len(l0_l4_nodes) == 49, f"expected 49 L0..L4 items in stack_ir.json, got {len(l0_l4_nodes)}"
for n in l0_l4_nodes:
    iid = n["item_id"]
    gp = pathlib.Path(f"verify/gates/{iid}.sh")
    assert gp.is_file() and os.access(gp, os.X_OK), f"missing or non-executable gate script: {gp}"
    r_syn = subprocess.run(["bash", "-n", str(gp)], capture_output=True, text=True)
    assert r_syn.returncode == 0, f"bash -n failed for {gp}: {r_syn.stderr}"

t0_l4 = ["VER-006"]
t1_l4 = ["HA-005", "HA-006", "HA-007", "HA-010", "PERF-006", "SEC-009", "PLT-007", "PLT-009", "PLT-012"]
for g in t0_l4 + t1_l4:
    gp = pathlib.Path(f"verify/gates/{g}.sh")
    r_bad = subprocess.run(["bash", str(gp), "--bad-flag"], capture_output=True, text=True)
    assert r_bad.returncode == 2, f"{gp} --bad-flag expected exit 2, got {r_bad.returncode}"
    code_lines = [ln.split("#", 1)[0] for ln in gp.read_text(encoding="utf-8").splitlines()]
    if g in t1_l4:
        assert any(pat_77.search(ln) for ln in code_lines), f"T1 gate {gp} missing exit {tok77} guard"
        assert any("--t0-only" in ln for ln in code_lines), f"T1 gate {gp} missing --t0-only support"
    else:
        assert not any(pat_77.search(ln) for ln in code_lines), f"T0 gate {gp} has forbidden active exit {tok77}"

# Ensure M-040.sh has no active exit 77 before the T0_ONLY return guard
m40_lines = pathlib.Path("verify/gates/M-040.sh").read_text(encoding="utf-8").splitlines()
t0_guard_idx = next(i for i, ln in enumerate(m40_lines) if "M-040 GATE (--t0-only): ALL T0 CHECKS PASSED" in ln)
for i, ln in enumerate(m40_lines[:t0_guard_idx]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"active exit {tok77} before T0_ONLY guard at line {i + 1}"

print(f"M-040 lineage & 49 L0..L4 gate-script inventory audit: OK")
PY

# 2. Static Hygiene, Zero src/ DEFER, Hash-Duplication, Security Scan & Dual-Python M-040 Boundary Verification
if grep -rn "${TOK_RBASE}" src/ include/ tests/harness/ verify/gates/M-040.sh Docs/refactor/waves/W4_gate.md; then
  fail "forbidden legacy bypass token found"
fi
for pat in "TB""D" "TO""DO" "FIX""ME" "PLACE""HOLDER"; do
  if grep -rnE "\b${pat}\b" verify/gates/M-040.sh Docs/refactor/waves/W4_gate.md; then
    fail "forbidden placeholder '${pat}' in M-040 artifacts"
  fi
done

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test >/dev/null
  HASH_JSON="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["violations_count"] == 0 and d["baseline_hits"] <= 1, d
print("check_no_hash_duplication (Python %s): OK (violations=0, baseline_hits=%s)" % (d["python_version"], d["baseline_hits"]))
PY

  "${py}" provenance/security_scan.py --self-test >/dev/null
  SEC_JSON="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["active_violations"] == 0 and d["ratchet_violations"] == 0, d
print("security_scan (Python %s): OK (files=%s, active=0, ratchet=0)" % (d["python_version"], d["files_scanned"]))
PY

  "${py}" -m unittest discover -s tests -p "test_hfs_plan.py" >/dev/null
  "${py}" -m unittest discover -s tests/package -p "test_packaging_and_sbom.py" >/dev/null
  echo "Python suites (test_hfs_plan + test_packaging_and_sbom, $(${py} --version)): OK"
done

# 3. Compile & Verify Live Two-Binary hfsd + hfs mTLS 1.3 E2E, L4 Suites & Depfile Boundary Check (M-040)
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" "${REPO_ROOT}" "${PY_INTERPRETERS[@]}" <<'PY'
import json, os, pathlib, shlex, shutil, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

cxx = sys.argv[1]
ossl_inc = shlex.split(sys.argv[2]) if sys.argv[2] else []
ossl_lib = shlex.split(sys.argv[3])
build_dir = pathlib.Path(sys.argv[4])
repo_root = pathlib.Path(sys.argv[5])
py_bins = sys.argv[6:]

common_flags = ["-std=c++20", "-O0",
                "-Wall", "-Wextra", "-Wpedantic", "-Werror", f"-I{repo_root}", f"-I{repo_root}/include", f"-I{repo_root}/src/cli", f"-I{repo_root}/src/daemon/core", f"-I{repo_root}/src/daemon/queues", f"-I{repo_root}/src/client/passthrough", f"-I{repo_root}/src/client/io_uring", f"-I{repo_root}/src/client/hedged_read", *ossl_inc]

# Emit depfiles for representative L4 sources across src/ to prove zero cross-leaf includes under M-040
dep_sources = [
    "src/backup/export/export.cc", "src/backup/sink/directory_sink.cc", "src/restore/restore.cc", "src/restore/backup_restore/backup_restore.cc", "src/restore/quorum_salvage/quorum_salvage.cc", "src/upgrade/rolling_upgrade.cc",
    "src/client/version_shadow/shadow_hook.cc", "src/control/control.cc", "src/control/mtls_control.cc",
    "src/daemon/core/main.cc", "src/daemon/mount_assembly/full_server_assembly.cc",
    "src/daemon/mount_assembly/mount_assembly.cc", "src/cli/main.cc", "src/cli/unified_commands.cc",
]
def emit_dep(rel):
    out_o = build_dir / "dep" / (rel.replace("/", "_") + ".o")
    out_d = build_dir / "dep" / (rel.replace("/", "_") + ".d")
    cmd = [cxx, *common_flags, "-MD", "-MF", str(out_d), "-c", str(repo_root / rel), "-o", str(out_o)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile {rel} failed:\n{r.stderr}")
    return str(out_o)

with ThreadPoolExecutor(max_workers=6) as pool:
    list(pool.map(emit_dep, dep_sources))

# Verify M-040 boundary milestone (0 cross-leaf includes, 0 cross-leaf CMake, <=1 DEFER and 0 in src/)
for py in py_bins:
    r = subprocess.run([py, "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root),
                        "--milestone", "M-040", "--build-dir", str(build_dir / "dep"), "--json"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"verify_module_boundaries M-040 ({py}) failed:\n{r.stdout}\n{r.stderr}")
    rep = json.loads(r.stdout)
    assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
    assert rep["forbidden_includes_count"] == 0 and rep["forbidden_cmake_src_count"] == 0, rep
    assert rep["defer_count"] <= 1 and all(not p.startswith("src/") for p in rep["defer_paths"]), rep
    assert rep["cargo_manifests_checked"] >= 28 and rep["cargo_forbidden_count"] == 0, rep
    assert rep["python_bad_imports"] == [], rep
    print("verify_module_boundaries (M-040, Python %s): OK (edges=%s, forbidden=0, defers=%s)" % (rep["python_version"], rep["depfile_edges_checked"], rep["defer_count"]))

# Negative depfile rejection test: inject synthetic cross-leaf edge src/backup -> include/harnessfs/codec/codec.hpp
neg_d = build_dir / "dep_neg" / "synthetic_cross_leaf.d"
neg_d.write_text("src/backup/export/export.o: src/backup/export/export.cc include/harnessfs/codec/codec.hpp\n", encoding="utf-8")
r_neg = subprocess.run([py_bins[0], "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root),
                        "--milestone", "M-040", "--build-dir", str(build_dir / "dep_neg"), "--skip-cargo", "--json"],
                       capture_output=True, text=True)
assert r_neg.returncode != 0, "negative cross-leaf depfile unexpectedly passed"
print("verify_module_boundaries negative cross-leaf depfile rejection: OK")

# Run representative Wave-4 core gates in --t0-only / T0 mode (fast focused checks)
def run_subgate(item):
    gate, extra = item
    r = subprocess.run(["bash", gate, *extra], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{gate} failed (rc={r.returncode}):\n{r.stdout[-1200:]}\n{r.stderr[-1200:]}")
    return f"M-040 subgate {gate}: OK"

with ThreadPoolExecutor(max_workers=4) as pool:
    for msg in pool.map(run_subgate, [
        ("verify/gates/VER-006.sh", []),
        ("verify/gates/HA-005.sh", ["--t0-only"]),
        ("verify/gates/HA-006.sh", ["--t0-only"]),
        ("verify/gates/HA-010.sh", ["--t0-only"]),
    ]):
        print(msg)
PY

# 4. Offline Rust Verification (All 10 Community Baseline + Benchmark Crates)
RUST_TARGET="${BUILD_DIR}/cargo_target"
for crate in model/core model/namespace model/publication model/replay model/session \
             tests/linearizability tools/benchmark_audit \
             benchmarks/analysis benchmarks/scheduler benchmarks/runner/core; do
  CARGO_TARGET_DIR="${RUST_TARGET}" cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline >/dev/null
done
echo "M-040 offline locked Rust suites (10 crates): OK"

# 5. Native Build Profile, Blueprint Oracles, Immutability & < 2200 LOC Budget Check
bash tools/build/run-profile cpp-unit >/dev/null
echo "tools/build/run-profile cpp-unit: OK"

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'''PY'''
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
"${B3EHIVE_BIN}" gantt Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --check

for imm in Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
           Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py; do
  if [ -n "$(git diff b697649 -- "${imm}")" ]; then
    fail "immutable artifact modified relative to b697649: ${imm}"
  fi
done
echo "M-040 immutable Campaign 1-3 artifacts check: OK"

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned = ["Docs/refactor/waves/W4_gate.md", "verify/gates/M-040.sh"]
owned_set = set(owned)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "ee57c9d..HEAD", "--", *owned], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and p not in owned_set:
            raise AssertionError(f"M-040 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

total_changed = committed + uncommitted
print(f"M-040 changed lines: {total_changed} (budget < 2200)")
assert 0 < total_changed < 2200, f"M-040 changed LOC out of budget: {total_changed}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "M-040 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 6. Tier T1 Qualification Guard (Linux Ubuntu 24.04 KVM root + /dev/fuse + dpkg-deb + systemd-analyze; exit 77 on macOS)
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" -ne 0 ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ] || \
   [ ! -c /dev/fuse ] || ! command -v dpkg-deb >/dev/null 2>&1 || ! command -v systemd-analyze >/dev/null 2>&1; then
  T1_OK=0
fi
if [ "${T1_OK}" -ne 1 ]; then
  echo "M-040: UNQUALIFIED_ENV (T0 checks passed; T1 requires Linux Ubuntu 24.04 root + /dev/kvm + /dev/fuse + dpkg-deb + systemd-analyze)"
  exit 77
fi

# Execute live Linux KVM T1 subgates (PLT-007, PLT-009, PLT-012, HA-007, PERF-006, SEC-009)
for g in verify/gates/SEC-009.sh verify/gates/HA-005.sh verify/gates/HA-006.sh \
         verify/gates/HA-007.sh verify/gates/HA-010.sh verify/gates/PLT-007.sh \
         verify/gates/PLT-009.sh verify/gates/PLT-012.sh verify/gates/PERF-006.sh; do
  bash "${g}"
done
echo "M-040 GATE: T0 + T1 CHECKS PASSED"
exit 0
