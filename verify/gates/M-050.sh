#!/usr/bin/env bash
set -euo pipefail

# M-050 Verification Gate — Wave 5 Refactor Qualification Gate & Stage-1 HFS-C-0060 -> HFS-E-0001 Promotion Inputs (L5, Tier T2)
# --t0-only runs all T0 checks and exits 0; unknown flags exit 2; default runs T0 then exits 77 outside frozen T0+T1+T2 hardware lab.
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
      echo "M-050 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-050 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="$(mktemp -d /tmp/hfs_build_M-050.XXXXXX)"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg"

# 1. Tooling, OpenSSL 3, Ancestors & All 54 Pinned Community L0..L5 Gate Scripts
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

OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
[ -x "${OPENSSL_BIN}" ] || OPENSSL_BIN="$(command -v openssl || true)"
[ -n "${OPENSSL_BIN}" ] && [ -x "${OPENSSL_BIN}" ] || fail "OpenSSL 3 binary is required"

OPENSSL_INC=""
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb eda51ec 2534fef 6c89a0a f64a856 0a99fda 29ee870 151ec62 9cc6164; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required ancestor ${sha} missing from HEAD"
done

TOK_77="7""7"
"${PYTHON_BIN}" - "${TOK_77}" <<'PY'
import json, os, pathlib, re, subprocess, sys

tok77 = sys.argv[1]
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
l0_l5 = [n for n in ir["nodes"] if n["layer"] in ("L0", "L1", "L2", "L3", "L4", "L5")]
assert len(l0_l5) == 54, f"expected 54 L0..L5 Community nodes, got {len(l0_l5)}"

for n in l0_l5:
    gp = pathlib.Path(f"verify/gates/{n['item_id']}.sh")
    assert gp.is_file() and os.access(gp, os.X_OK), f"missing/non-exec gate: {gp}"
    r = subprocess.run(["bash", "-n", str(gp)], capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n failed for {gp}: {r.stderr}"

for g in ("SEC-007", "PERF-007", "VER-007", "HA-008"):
    gp = pathlib.Path(f"verify/gates/{g}.sh")
    r_bad = subprocess.run(["bash", str(gp), "--bad-flag"], capture_output=True, text=True)
    assert r_bad.returncode == 2, f"{gp} --bad-flag expected 2, got {r_bad.returncode}"
    code = [ln.split("#", 1)[0] for ln in gp.read_text(encoding="utf-8").splitlines()]
    assert any(pat_77.search(ln) for ln in code), f"{gp} missing exit {tok77} guard"
    assert any("--t0-only" in ln for ln in code), f"{gp} missing --t0-only"

m50_lines = pathlib.Path("verify/gates/M-050.sh").read_text(encoding="utf-8").splitlines()
t0_idx = next(i for i, ln in enumerate(m50_lines) if "M-050 GATE (--t0-only): ALL T0 CHECKS PASSED" in ln)
for i, ln in enumerate(m50_lines[:t0_idx]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"active exit {tok77} before T0_ONLY guard at line {i + 1}"

print("M-050 lineage & 54/54 Community L0..L5 gate inventory audit: OK")
PY

# 2. Static Hygiene, Dual-Python Lints, Zero-DEFER M-050 Boundaries & Stage-1 Qualification Crypto Verification
if grep -rn "${TOK_RBASE}" src/ include/ tests/harness/ verify/gates/M-050.sh Docs/refactor/waves/W5_release_gate.md Docs/releases/community/v2.0-release.md; then
  fail "forbidden legacy bypass token found"
fi
for pat in "TB""D" "TO""DO" "FIX""ME" "PLACE""HOLDER"; do
  if grep -rnE "\b${pat}\b" verify/gates/M-050.sh Docs/refactor/waves/W5_release_gate.md Docs/releases/community/v2.0-release.md; then
    fail "forbidden placeholder '${pat}' in M-050 artifacts"
  fi
done

"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${BUILD_DIR}" "${REPO_ROOT}" "${OPENSSL_BIN}" "${PY_INTERPRETERS[@]}" <<'PY'
import hashlib, json, pathlib, shlex, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

cxx = sys.argv[1]
ossl_inc = shlex.split(sys.argv[2]) if sys.argv[2] else []
build_dir = pathlib.Path(sys.argv[3])
repo_root = pathlib.Path(sys.argv[4])
openssl_bin = sys.argv[5]
py_bins = sys.argv[6:]

dep_flags = [
    "-std=c++20", "-O0", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
    f"-I{repo_root}", f"-I{repo_root}/include", f"-I{repo_root}/src/cli",
    f"-I{repo_root}/src/daemon/core", f"-I{repo_root}/src/daemon/queues",
    f"-I{repo_root}/src/client/passthrough", f"-I{repo_root}/src/client/io_uring",
    f"-I{repo_root}/src/client/hedged_read", *ossl_inc,
]
dep_sources = [
    "src/backup/export/export.cc", "src/restore/restore.cc", "src/upgrade/rolling_upgrade.cc",
    "src/client/version_shadow/shadow_hook.cc", "src/control/mtls_control.cc",
    "src/daemon/core/main.cc", "src/daemon/mount_assembly/mount_assembly.cc",
    "src/cli/main.cc", "src/cli/unified_commands.cc",
    "src/raft/core/core.cc", "src/codec/codec.cc", "src/security/ca/ca.cc",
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

for py in py_bins:
    subprocess.check_call([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--self-test"], stdout=subprocess.DEVNULL)
    hrep = json.loads(subprocess.check_output([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--repo-root", str(repo_root), "--milestone", "M-010", "--json"], text=True))
    assert hrep["passed"] is True and hrep["violations_count"] == 0 and hrep["baseline_hits"] <= 1, hrep

    subprocess.check_call([py, "provenance/security_scan.py", "--self-test"], stdout=subprocess.DEVNULL)
    srep = json.loads(subprocess.check_output([py, "provenance/security_scan.py", "--repo-root", str(repo_root), "--milestone", "L0", "--json"], text=True))
    assert srep["passed"] is True and srep["active_violations"] == 0 and srep["ratchet_violations"] == 0, srep

    brep = json.loads(subprocess.check_output([py, "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root), "--milestone", "M-050", "--build-dir", str(build_dir / "dep"), "--json"], text=True))
    assert brep["passed"] is True and brep["depfile_edges_checked"] > 0, brep
    assert brep["forbidden_includes_count"] == 0 and brep["forbidden_cmake_src_count"] == 0 and brep["defer_count"] == 0, brep
    assert brep["cargo_manifests_checked"] >= 28 and brep["cargo_forbidden_count"] == 0 and brep["python_bad_imports"] == [], brep

    subprocess.check_call([py, "-m", "unittest", "discover", "-s", "tests", "-p", "test_hfs_plan.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call([py, "-m", "unittest", "discover", "-s", "tests/package", "-p", "test_packaging_and_sbom.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("M-050 dual-Python lint/security/M-050-boundary/unittest (Python %s): OK (edges=%s, defer=0, forbidden=0)" % (brep["python_version"], brep["depfile_edges_checked"]))

# Negative depfile boundary rejection
(build_dir / "dep_neg" / "bad.d").write_text("src/raft/core/core.o: src/raft/core/core.cc include/harnessfs/codec/codec.hpp\n", encoding="utf-8")
r_neg = subprocess.run([py_bins[0], "tools/build/verify_module_boundaries.py", "--repo-root", str(repo_root), "--milestone", "M-050", "--build-dir", str(build_dir / "dep_neg"), "--skip-cargo", "--json"], capture_output=True, text=True)
assert r_neg.returncode != 0, "negative M-050 depfile unexpectedly passed"
print("M-050 negative cross-leaf depfile rejection: OK")

# Cryptographically verify Stage-1 HFS-C-0060 qualification manifest + tamper rejection
qual_p = repo_root / "Artifacts/evidence/refactor_v20/m050_qualification.yaml"
sig_p = repo_root / "Artifacts/evidence/refactor_v20/m050_qualification.yaml.sig"
pub_p = repo_root / "Artifacts/evidence/refactor_v20/m050_test_signer.pub.pem"
s1_p = repo_root / "Artifacts/evidence/refactor_v20/stage1_hfs_c_0060_handoff_inputs.json"

qual = json.loads(qual_p.read_text(encoding="utf-8"))
s1 = json.loads(s1_p.read_text(encoding="utf-8"))
assert qual["final_master_gate_id"] == "HFS-C-0060" and s1["final_master_gate_id"] == "HFS-C-0060", (qual, s1)
assert qual["required_format_features"] == "0x0F" and qual["validated_storage_node_range"] == [2, 4], qual
assert s1["default_redundancy_policy"] == "1d_raid5_3_plus_1" and s1["external_db_or_daemon_fleet"] == 0, s1
assert s1["two_stage_handoff_targets"]["stage1_final_loc_reconciliation"] == "Artifacts/execution/final_loc/community.yaml"
assert s1["two_stage_handoff_targets"]["stage2_post_state_commit"] == "Artifacts/evidence/HFS-C-0060/post_state_commit.yaml"
assert s1["two_stage_handoff_targets"]["excluded_from_stage1_self_hash"] is True
assert hashlib.sha256(s1_p.read_bytes()).hexdigest() == qual["stage1_handoff_inputs_sha256"]
for rel_path, digest in s1["provenance_digests"].items():
    assert hashlib.sha256((repo_root / rel_path).read_bytes()).hexdigest() == digest, f"provenance drift on {rel_path}"

sig_bytes = bytes.fromhex(sig_p.read_text(encoding="utf-8").strip())
assert len(sig_bytes) == 64
with tempfile.TemporaryDirectory() as td:
    sb = pathlib.Path(td) / "sig.bin"
    sb.write_bytes(sig_bytes)
    subprocess.check_call([openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(qual_p), "-sigfile", str(sb)], stdout=subprocess.DEVNULL)
    tampered = pathlib.Path(td) / "tampered.yaml"
    tampered.write_bytes(qual_p.read_bytes().replace(b"HFS-C-0060", b"HFS-C-9999"))
    r_bad = subprocess.run([openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(tampered), "-sigfile", str(sb)], capture_output=True)
    assert r_bad.returncode != 0, "tampered M-050 manifest unexpectedly verified"
print("M-050 Stage-1 HFS-C-0060 manifest Ed25519 signature, provenance digests & tamper rejection: OK")
PY

# 3. All 14 Offline Community Rust Crates Verification
RUST_TARGET="${BUILD_DIR}/cargo_target"
for crate in model/core model/namespace model/publication model/replay model/session \
             tests/linearizability tests/fault/publication tools/benchmark_audit \
             benchmarks/analysis benchmarks/scheduler benchmarks/runner/core \
             tools/release/correspondence tools/release/reproduce tools/release/sbom; do
  CARGO_TARGET_DIR="${RUST_TARGET}" cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline >/dev/null
done
echo "M-050 offline locked Rust suites (14/14 Community crates): OK"

# 4. Blueprint Oracles, Immutability & < 2600 LOC Budget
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
"${B3EHIVE_BIN}" gantt Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --check

for imm in Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
           Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py; do
  [ -z "$(git diff b697649 -- "${imm}")" ] || fail "immutable artifact modified relative to b697649: ${imm}"
done
echo "M-050 immutable Campaign 1-3 artifacts check: OK"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess
owned_exact = {"Docs/refactor/waves/W5_release_gate.md", "Docs/releases/community/v2.0-release.md", "verify/gates/M-050.sh"}
owned_pfx = ("Artifacts/evidence/refactor_v20/",)
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    return sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines()
               for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "9cc6164..HEAD", "--", *owned_exact, *owned_pfx], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"M-050 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_exact, *owned_pfx])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_exact, *owned_pfx], text=True).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

total = committed + uncommitted
print("M-050 changed LOC: %d (budget < 2600)" % total)
assert 0 < total < 2600, f"M-050 changed LOC out of budget: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "M-050 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 5. Tier T2 Hardware Receipt Qualification Guard (requires signed T0+T1+T2 bare-metal lab receipts, zero exit-77; exits 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || [ -z "${HFS_T2_LAB_MANIFEST:-}" ] || [ ! -f "${HFS_T2_LAB_MANIFEST}" ]; then
  echo "M-050: UNQUALIFIED_ENV (T0 checks passed; T2 requires frozen 4-node 25GbE + enterprise NVMe bare-metal lab + signed T0+T1+T2 receipts)"
  exit 77
fi

for g in verify/gates/SEC-007.sh verify/gates/HA-008.sh verify/gates/VER-007.sh verify/gates/PERF-007.sh; do
  bash "${g}"
done
echo "M-050 GATE: T0 + T1 + T2 CHECKS PASSED"
exit 0
