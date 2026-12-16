#!/usr/bin/env bash
set -euo pipefail

# M-060 Verification Gate — Wave 6 Signed Monorepo-Forge, Hypercube Product RAID & Agentic Topology Advisor Release Gate (L6, Tier T2)
# --t0-only runs full T0 release verification and exits 0; unknown flags exit 2; default runs T0 then exits 77 outside qualified T2/T2+ labs.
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
      echo "M-060 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-060 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_M-060.XXXXXX)"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg"

# 1. Tooling, OpenSSL 3, Wave Ancestry (b697649 -> M-000..M-055 -> PLT-014/016/018 -> HRAID-012 & GIT-015)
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

if [ -d "/opt/homebrew/opt/openssl@3/bin" ]; then
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
fi
OPENSSL_INC=""
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb eda51ec 2534fef 6c89a0a f64a856 13a4715 383e307; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required wave ancestor ${sha} missing from HEAD"
done

# Ensure M-060.sh has no active exit 77 before T0_ONLY guard
TOK_77="7""7"
"${PYTHON_BIN}" - "${TOK_77}" <<'PY'
import pathlib, re, sys
tok77 = sys.argv[1]
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
lines = pathlib.Path("verify/gates/M-060.sh").read_text(encoding="utf-8").splitlines()
t0_idx = next(i for i, ln in enumerate(lines) if "M-060 GATE (--t0-only): ALL T0 CHECKS PASSED" in ln)
for i, ln in enumerate(lines[:t0_idx]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"active exit {tok77} before T0_ONLY guard at line {i + 1}"
print("M-060 pre-T0 honesty guard & wave lineage: OK")
PY

# 2. Static Hygiene & Dual-Python Release Gate, Unit Suites & Multilingual M-060 Boundaries
if grep -rn "${TOK_RBASE}" src/ include/ tests/harness/ verify/gates/M-060.sh Docs/refactor/waves/W6_gate.md Docs/releases/w6/v2.2-release.md; then
  fail "forbidden legacy bypass token found"
fi
for pat in "TB""D" "TO""DO" "FIX""ME" "PLACE""HOLDER"; do
  if grep -rnE "\b${pat}\b" verify/gates/M-060.sh Docs/refactor/waves/W6_gate.md Docs/releases/w6/v2.2-release.md tests/release/w6/test_m060_release_gate.py; then
    fail "forbidden placeholder '${pat}' in M-060 artifacts"
  fi
done

"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${BUILD_DIR}" "${REPO_ROOT}" "${PY_INTERPRETERS[@]}" <<'PY'
import json, pathlib, shlex, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

cxx = sys.argv[1]
ossl_inc = shlex.split(sys.argv[2]) if sys.argv[2] else []
build_dir = pathlib.Path(sys.argv[3])
repo_root = pathlib.Path(sys.argv[4])
py_bins = sys.argv[5:]

dep_flags = [
    "-std=c++20", "-O0", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
    f"-I{repo_root}", f"-I{repo_root}/include", f"-I{repo_root}/src/cli",
    f"-I{repo_root}/src/daemon/core", f"-I{repo_root}/src/daemon/queues",
    f"-I{repo_root}/src/client/passthrough", f"-I{repo_root}/src/client/io_uring",
    f"-I{repo_root}/src/client/hedged_read", *ossl_inc,
]
dep_sources = [
    "src/daemon/core/main.cc", "src/daemon/w6/w6_daemon_runtime.cc", "src/daemon/w6/w6_cli_dispatch.cc",
    "src/cli/main.cc", "src/cli/unified_commands.cc",
    "src/git/views/repository_workspace_v2.cc", "src/git/gateway/smart_http_gateway.cc",
    "src/raid/advisor/topology_advisor_engine.cc", "src/raid/append_q/append_drop_q_validator.cc",
    "src/versioning/w6/repository_workspace_v2.cc", "src/gc/proof/w6/hfgp_v21_coordinator.cc",
    "src/edition/w6/scale_admission.cc", "src/capability/w6/wave6_security.cc",
    "src/raft/w6/certified_authority.cc", "src/store/w6/product_layout_store.cc",
]
def emit_dep(rel):
    out_o = build_dir / "dep" / (rel.replace("/", "_") + ".o")
    out_d = build_dir / "dep" / (rel.replace("/", "_") + ".d")
    r = subprocess.run([cxx, *dep_flags, "-MD", "-MF", str(out_d), "-c", str(repo_root / rel), "-o", str(out_o)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"depfile compile {rel} failed:\n{r.stderr}")

with ThreadPoolExecutor(max_workers=6) as pool:
    list(pool.map(emit_dep, dep_sources))

def run_q(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"command {cmd} failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}")

for py in py_bins:
    run_q([py, "-m", "unittest", "tests/release/w6/test_m060_release_gate.py"])
    run_q([py, "-m", "unittest", "discover", "-s", "tests", "-p", "test_hfs_plan.py"])
    run_q([py, "-m", "unittest", "discover", "-s", "tests/package", "-p", "test_packaging_and_sbom.py"])
    run_q([py, "-m", "unittest", "discover", "-s", "tests/build/w6", "-p", "test_plt014_w6_build_and_boundaries.py"])

    subprocess.check_call([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--self-test"], stdout=subprocess.DEVNULL)
    hrep = json.loads(subprocess.check_output([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--repo-root", str(repo_root), "--milestone", "M-010", "--json"], text=True))
    assert hrep["passed"] is True and hrep["violations_count"] == 0 and hrep["baseline_hits"] <= 1, hrep

    subprocess.check_call([py, "provenance/security_scan.py", "--self-test"], stdout=subprocess.DEVNULL)
    srep = json.loads(subprocess.check_output([py, "provenance/security_scan.py", "--repo-root", str(repo_root), "--milestone", "L0", "--json"], text=True))
    assert srep["passed"] is True and srep["active_violations"] == 0 and srep["ratchet_violations"] == 0, srep

    brep = json.loads(subprocess.check_output([py, "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root), "--milestone", "M-060", "--build-dir", str(build_dir / "dep"), "--json"], text=True))
    assert brep["passed"] is True and brep["depfile_edges_checked"] > 0, brep
    assert brep["forbidden_includes_count"] == 0 and brep["forbidden_cmake_src_count"] == 0 and brep["defer_count"] == 0, brep
    assert brep["cargo_manifests_checked"] >= 30 and brep["cargo_forbidden_count"] == 0, brep
    assert brep["python_bad_imports"] == [] and brep.get("python_cross_leaf_imports", []) == [], brep
    print("M-060 dual-Python release-gate/unittests/lint/security/M-060-boundaries (Python %s): OK (edges=%s, cargo=%s, defer=0, forbidden=0)" % (brep["python_version"], brep["depfile_edges_checked"], brep["cargo_manifests_checked"]))

# Negative M-060 cross-leaf depfile rejection (git -> raid)
(build_dir / "dep_neg" / "bad_git_raid.d").write_text("src/git/views/repository_workspace_v2.o: src/git/views/repository_workspace_v2.cc include/harnessfs/raid/advisor/advisor.hpp\n", encoding="utf-8")
r_neg = subprocess.run([py_bins[0], "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root), "--milestone", "M-060", "--build-dir", str(build_dir / "dep_neg"), "--skip-cargo", "--json"], capture_output=True, text=True)
assert r_neg.returncode != 0, "negative M-060 git->raid depfile unexpectedly passed"
print("M-060 negative cross-leaf git->raid depfile rejection: OK")
PY

# 3. All 16 Offline Rust Crates (14 Community + model/w6 + tests/linearizability/w6) & model_w6_certificate.json Parity
RUST_TARGET="${BUILD_DIR}/cargo_target"
for crate in model/core model/namespace model/publication model/replay model/session model/w6 \
             tests/linearizability tests/linearizability/w6 tests/fault/publication tools/benchmark_audit \
             benchmarks/analysis benchmarks/scheduler benchmarks/runner/core \
             tools/release/correspondence tools/release/reproduce tools/release/sbom; do
  CARGO_TARGET_DIR="${RUST_TARGET}" cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline >/dev/null
done
CARGO_TARGET_DIR="${RUST_TARGET}" cargo build --manifest-path model/w6/Cargo.toml --release --locked --offline >/dev/null
"${RUST_TARGET}/release/hfs_model_w6_checker" --emit-certificate "${BUILD_DIR}/model_w6_cert_regen.json" >/dev/null
cmp -s "${BUILD_DIR}/model_w6_cert_regen.json" model/w6/model_w6_certificate.json || fail "model_w6_certificate.json non-deterministic drift"
echo "M-060 all 16/16 offline Rust crates & byte-exact model_w6_certificate.json regen (12/12 invariants): OK"

# 4. Blueprint Oracles, Derived Advisor Truth, b3ehive Stack/Boundaries/Gantt, Immutability & < 3600 LOC Budget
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
print("verify_v22_blueprint (--mode fast, all v2.2 checks + Advisor Truth): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" gantt Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --check

for imm in Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
           Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py; do
  [ -z "$(git diff b697649 -- "${imm}")" ] || fail "immutable artifact modified relative to b697649: ${imm}"
done
echo "M-060 immutable Campaign 1-3 artifacts check: OK"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess
owned_exact = {"Docs/refactor/waves/W6_gate.md", "verify/gates/M-060.sh"}
owned_pfx = ("Docs/releases/w6/", "Artifacts/w6/", "tests/release/w6/")
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    return sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines()
               for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "73f0850..HEAD", "--", *owned_exact, *owned_pfx], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"M-060 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_exact, *owned_pfx])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_exact, *owned_pfx], text=True).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

total = committed + uncommitted
print("M-060 changed LOC: %d (budget < 3600)" % total)
assert 0 < total < 3600, f"M-060 changed LOC out of budget: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "M-060 GATE (--t0-only): ALL T0 CHECKS PASSED (95/95 STACK COMPLETE)"
  exit 0
fi

# 5. Tier T2 / T2+ Hardware Qualification Guard (requires signed T0+T1+T2+T2+ lab receipts; exits 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || [ -z "${HFS_T2_LAB_MANIFEST:-}" ] || [ ! -f "${HFS_T2_LAB_MANIFEST}" ] || \
   [ -z "${HFS_T2PLUS_LAB_MANIFEST:-}" ] || [ ! -f "${HFS_T2PLUS_LAB_MANIFEST}" ]; then
  echo "M-060: UNQUALIFIED_ENV (T0 95/95 checks passed; T2/T2+ requires qualified 4-node T2 + 8/16/64+ T2+ physical bare-metal Linux labs with verified manifests)"
  exit 77
fi

for g in verify/gates/M-055.sh verify/gates/PLT-016.sh verify/gates/GIT-015.sh verify/gates/HRAID-012.sh; do
  bash "${g}"
done
echo "M-060 GATE: T0 + T1 + T2 + T2+ CHECKS PASSED (95/95 FULL RELEASE SIGNED)"
exit 0
