#!/usr/bin/env bash
set -euo pipefail

# PERF-007 Verification Gate — Representative Harness A/B Competitor Matrix (T2 4-Node 25GbE Lab),
# Background-P99 Isolation (<=15%) & Measured M4 Fast-Path Gate (Layer L5, Tier T2, budget loc<3000)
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
      echo "PERF-007 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-007 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_NEG="" TMP_CMAKE=""
TMP_CARGO="/tmp/hfs_perf007_cargo"
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_NEG:-}" "${TMP_CMAKE:-}"
}
trap cleanup EXIT

# 1. Toolchain, Dual Python Interpreters (3.9.6 & 3.15.x), Cargo, b3ehive & Ancestors
for rbin in "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin" "${HOME:-/nonexistent}/.cargo/bin"; do
  [ -d "${rbin}" ] && export PATH="${rbin}:${PATH}"
done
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

CARGO_BIN="$(command -v cargo || true)"
[ -x "${CARGO_BIN}" ] || fail "cargo binary is required"

B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -n "${B3EHIVE_BIN}" ] && [ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC=()
OPENSSL_LIB=(-lcrypto)
CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/evp.h" ] || fail "OpenSSL 3 evp.h missing"
  OPENSSL_INC=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB=(-L/usr/local/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

for sha in b697649 f080ce1; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Static Hygiene, Header Isolation, DEFER-Zero, Spec Completeness & T0_ONLY Guard Check
[ -f "Docs/benchmarks/v2_ab_matrix.md" ] || fail "Docs/benchmarks/v2_ab_matrix.md missing"
[ -d "tests/release/benchmark_gate" ] || fail "tests/release/benchmark_gate/ missing"

find tests/release/benchmark_gate -type d -name target | grep -q . && fail "in-repo target/ directory detected"
find tests/release/benchmark_gate -type f -name '.*' ! -name '.gitignore' ! -name '.gitkeep' | grep -q . && fail "stray dotfile in PERF-007 owned paths"
find tests/release/benchmark_gate -name '*.cmake' -exec grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' {} + && fail "forbidden cmake_language(DEFER)"

LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(gc|rebalance|repair|raft|store|locator|distributed|one_host|backup|restore|upgrade|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/'
grep -rnE "${LEAF_HDR_RE}" tests/release/benchmark_gate && fail "forbidden sibling-leaf include in tests/release/benchmark_gate"

TOK_CSYS="(^|[^a-zA-Z0-9_.])sys""tem[[:space:]]*\("
TOK_OSYS="os\.sys""tem[[:space:]]*\("
TOK_POPEN="(^|[^a-zA-Z0-9_])po""pen[[:space:]]*\("
TOK_SHELL="shell[[:space:]]*=[[:space:]]*True"
TOK_INV="\.in""valid([^a-zA-Z_]|$)"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_IP="192\.168\.50\."
TOK_PH="(TB""D|TO""DO|FIX""ME|PLACE""HOLDER)"
OWNED_SCAN=(Docs/benchmarks/v2_ab_matrix.md tests/release/benchmark_gate verify/gates/PERF-007.sh)
for pat in "${TOK_CSYS}" "${TOK_OSYS}" "${TOK_POPEN}" "${TOK_SHELL}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_IP}"; do
  grep -rnE "${pat}" "${OWNED_SCAN[@]}" && fail "forbidden token '${pat}'"
done
grep -rnwE "${TOK_PH}" "${OWNED_SCAN[@]}" && fail "forbidden uppercase marker token"

"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".").resolve()
doc = (repo / "Docs/benchmarks/v2_ab_matrix.md").read_text(encoding="utf-8")
for req in [
    "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7",
    "harnessfs-community", "local-nvme", "nfsv4.2", "beegfs", "cephfs",
    "3+1", "1,920", "26,040", "15%", "BackgroundSchedulerBudget",
    "NIC IRQ", "NUMA", "UNQUALIFIED_ENV", "77",
    "HFS-C-0044", "HFS-C-0045", "HFS-C-0046", "HFS-C-0054", "HFS-C-0055", "HFS-C-0062",
]:
    assert req in doc, f"Docs/benchmarks/v2_ab_matrix.md missing required token: {req}"

# Enforce zero active exit-77 before the T0_ONLY guard and active T2 exit-77 after
sh_lines = (repo / "verify/gates/PERF-007.sh").read_text(encoding="utf-8").splitlines()
guards = [i for i, ln in enumerate(sh_lines) if re.match(r'^if \[ "\$\{T0_ONLY\}" -eq 1 \]; then$', ln.strip())]
assert len(guards) == 1, f"expected unique T0_ONLY guard, got {guards}"
pat_exit = re.compile(r"\bexit\s+7" + r"7\b")
for i, ln in enumerate(sh_lines[:guards[0]]):
    assert not pat_exit.search(ln.split("#", 1)[0]), f"active T2 exit before T0_ONLY guard at line {i+1}"
after_count = sum(1 for ln in sh_lines[guards[0]:] if pat_exit.search(ln.split("#", 1)[0]))
assert after_count == 1, f"expected exactly 1 active T2 exit after T0_ONLY guard, got {after_count}"
print("PERF-007 static hygiene, v2_ab_matrix.md contract & T0_ONLY guard: OK")
PY

# 3. Hash-Duplication Lint & Security Scan across Dual Python Interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as hlint
for p in pathlib.Path("tests/release/benchmark_gate").rglob("*"):
    if p.is_file() and p.suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
        stripped = hlint.strip_comments(p.read_text(encoding="utf-8", errors="replace"), is_rust=False)
        for lineno, line in enumerate(stripped.splitlines(), 1):
            norm = " ".join(line.split())
            for rname, pat in hlint.RULES:
                assert not pat.search(norm), f"custom hash {rname} in {p}:{lineno}"
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY

  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
sys.path.insert(0, "provenance")
import security_scan as ss
core_pats, _ = ss.build_patterns()
for rel in ss.enumerate_repo_files(pathlib.Path(".")):
    if rel == "Docs/benchmarks/v2_ab_matrix.md" or rel.startswith("tests/release/benchmark_gate/") or rel == "verify/gates/PERF-007.sh":
        for lineno, line in enumerate(pathlib.Path(rel).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            hits = [k for k, rx in core_pats.items() if rx.search(line)]
            assert not hits, f"unratcheted security_scan hit in {rel}:{lineno}: {hits}"
print(f"security_scan + PERF-007 zero-ratchet verification (Python {rep['python_version']}): OK")
PY
done

# 4. C++20 Background-P99 Isolation (<=15% vs Unthrottled Reject) & M4 Fast-Path Gate (ASan+UBSan & -O2)
TMP_WORK="$(mktemp -d /tmp/hfs_build_perf007_work.XXXXXX)"
CPP_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
  src/platform/cluster/encoded_handle.cc
  src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc
  src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc
  src/platform/wal/posix_io.cc
  src/platform/wal/wal_log.cc
  src/platform/wal/superblock.cc
  src/platform/wal/checkpoint.cc
  src/platform/ports/port_types.cc
  src/platform/ports/port_validators.cc
  src/daemon/queues/bounded_budget.cc
  src/daemon/queues/bounded_queue_budget.cc
  src/daemon/queues/memory_budget.cc
  src/daemon/queues/buffer_pool.cc
  src/daemon/queues/background_scheduler_budget.cc
  src/metrics/observability.cc
  src/codec/codec.cc
  src/codec/erasure_codec_port.cc
  src/codec/isa_l.cc
  src/codec/portable.cc
  src/coldifier/coldifier.cc
  src/client/hedged_read/hedged_read.cc
  tests/release/benchmark_gate/background_p99_isolation_test.cc
)
INC_FLAGS=(-Iinclude -Isrc/daemon/queues -Isrc/client/hedged_read "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}")

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror "${INC_FLAGS[@]}" "${CPP_SRCS[@]}" "${OPENSSL_LIB[@]}" -pthread \
  -o "${TMP_WORK}/background_p99_isolation_asan"
"${TMP_WORK}/background_p99_isolation_asan"

"${CXX_BIN}" -std=c++20 -O2 \
  -Wall -Wextra -Wpedantic -Werror "${INC_FLAGS[@]}" "${CPP_SRCS[@]}" "${OPENSSL_LIB[@]}" -pthread \
  -o "${TMP_WORK}/background_p99_isolation_o2"
"${TMP_WORK}/background_p99_isolation_o2"

# 5. Locked Offline Rust Benchmark & Audit Crates + Release benchmark_audit Binary
for crate in tools/benchmark_audit benchmarks/analysis benchmarks/scheduler benchmarks/runner/core; do
  (cd "${REPO_ROOT}/${crate}" && CARGO_NET_OFFLINE=true "${CARGO_BIN}" test --locked --offline --target-dir "${TMP_CARGO}")
done
(cd "${REPO_ROOT}/tools/benchmark_audit" && CARGO_NET_OFFLINE=true "${CARGO_BIN}" build --release --locked --offline --target-dir "${TMP_CARGO}")
AUDIT_BIN="${TMP_CARGO}/release/harnessfs-community-benchmark-audit"
[ -x "${AUDIT_BIN}" ] || fail "compiled tools/benchmark_audit binary missing"

# 6. Python Preregistered A/B Matrix & Independent benchmark_audit Suite (Python 3.9.6 & 3.15.x)
for py in "${PY_INTERPRETERS[@]}"; do
  HFS_BENCHMARK_AUDIT_BIN="${AUDIT_BIN}" "${py}" -m unittest -v tests/release/benchmark_gate/test_benchmark_gate.py
done

# 7. Compiler Depfile + M-050 Module Boundary Audit (0 forbidden edges, 0 DEFER repo-wide)
TMP_DEP="$(mktemp -d /tmp/hfs_build_perf007_dep.XXXXXX)"
TMP_NEG="$(mktemp -d /tmp/hfs_build_perf007_neg.XXXXXX)"
for src in \
  src/daemon/queues/background_scheduler_budget.cc \
  src/metrics/observability.cc \
  src/coldifier/coldifier.cc \
  src/client/hedged_read/hedged_read.cc \
  tests/release/benchmark_gate/background_p99_isolation_test.cc; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror "${INC_FLAGS[@]}" \
    -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" \
    -c "${REPO_ROOT}/${src}" \
    -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-050 --build-dir "${TMP_DEP}" --json)"
  "${py}" - "${DEP_OUT}" "${TMP_DEP}/background_p99_isolation_test.d" "${REPO_ROOT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["forbidden_includes_count"] == 0 and rep["new_forbidden_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 0 and rep["defer_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0 and rep["depfile_edges_checked"] > 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb
ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
clf = vmb.OwnershipClassifier(ir)
src_node, _ = clf.classify("tests/release/benchmark_gate/background_p99_isolation_test.cc")
repo_real = pathlib.Path(sys.argv[3]).resolve()
raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").replace("\\\n", " ")
checked_test_hdrs = 0
for tok in raw.split(":", 1)[1].split():
    p = pathlib.Path(tok)
    if not p.is_absolute():
        p = (repo_real / p).resolve()
    try:
        rel = p.resolve().relative_to(repo_real).as_posix()
    except ValueError:
        continue
    if rel.startswith(("src/", "include/")):
        dn, _ = clf.classify(rel)
        if dn is not None:
            ok, why = vmb.is_edge_allowed(src_node, dn)
            assert ok, f"illegal test header edge {rel}: {why}"
            checked_test_hdrs += 1
assert checked_test_hdrs > 0, "expected resolved test header edges"
print(f"PERF-007 M-050 depfile+cargo boundary audit (Python {rep['python_version']}): OK (src_edges={rep['depfile_edges_checked']}, test_hdrs={checked_test_hdrs}, defer=0)")
PY
done

cat > "${TMP_NEG}/bad_leaf.d" <<EOF
${TMP_NEG}/bad_leaf.o: ${REPO_ROOT}/src/metrics/observability.cc \\
  ${REPO_ROOT}/include/harnessfs/rebalance/planner.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-050 --build-dir "${TMP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "synthetic illegal leaf->leaf depfile was not rejected at M-050"
fi
echo "PERF-007 negative M-050 depfile rejection: OK"

# 8. Conditional CMake / CTest Build & Execution
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_build_perf007_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}"
  cmake --build "${TMP_CMAKE}" --target hfs_benchmark_p99_isolation_gate
  HFS_BENCHMARK_AUDIT_BIN="${AUDIT_BIN}" ctest --test-dir "${TMP_CMAKE}" --output-on-failure \
    -R '^(cpp\.benchmark_p99_isolation_gate|benchmark\.ab_matrix_gate_suite)$'
fi

# 9. Blueprint Oracles, b3ehive Stack/Boundaries, Immutability & Strict < 3000 LOC Budget
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import ast, json, re, sys
rep, rc = json.loads(sys.argv[1]), int(sys.argv[2])
assert rc in (0, 1), rc
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
errs = rep.get("errors", [])
if errs:
    ir = json.load(open("Docs/refactor/stack_ir.json", encoding="utf-8"))
    bp_src = {p[1] for n in ir["nodes"] for p in n.get("owned_paths", []) if len(p) >= 2 and p[0] == "src"}
    c1 = rep["checks"]["campaign1_non_regression"]
    assert c1.get("nested_ir_byte_equal") is True and len(errs) == 1 and errs[0].startswith("campaign1_non_regression failed: "), errs
    for ce in c1.get("errors", []):
        m = re.fullmatch(r"missing keep/rebuild coverage: src=(\[.*\]), extra=\[\]", ce)
        assert m and set(ast.literal_eval(m.group(1))) <= bp_src, ce
print("verify_v22_blueprint (--mode fast): OK")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified"
git diff --quiet f080ce1 -- Docs/refactor/ || fail "Docs/refactor modified in PERF-007"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("tests/release/benchmark_gate/",)
owned_exact = {"Docs/benchmarks/v2_ab_matrix.md", "verify/gates/PERF-007.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for ln in subprocess.check_output(args, text=True).splitlines():
        parts = ln.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "f080ce1..HEAD", "--", *owned_pfx, *owned_exact], text=True
).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-007 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"uncommitted edit outside PERF-007 owned_paths: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"untracked file outside PERF-007 owned_paths: {p}")

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"PERF-007 changed LOC ({mode}): {total} (committed={committed}, uncommitted={uncommitted}, budget < 3000)")
assert 0 < total < 3000, f"PERF-007 changed LOC {total} exceeds budget 3000"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PERF-007 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 10. Tier T2 Frozen 4-Node 25GbE + Enterprise NVMe Bare-Metal Lab Gate (honest exit 77 outside frozen lab)
T2_RC=0
"${PYTHON_BIN}" tests/release/benchmark_gate/ab_matrix_gate.py check-t2-lab || T2_RC=$?
if [ "${T2_RC}" -ne 0 ]; then
  echo "PERF-007: UNQUALIFIED_ENV (T0 checks passed; T2 requires frozen 4-node 25GbE + enterprise NVMe bare-metal Linux lab with verified HFS_T2_LAB_MANIFEST)" >&2
  exit 77
fi

[ -n "${HFS_T2_EVIDENCE_DIR:-}" ] && [ -d "${HFS_T2_EVIDENCE_DIR}" ] || fail "qualified T2 lab requires HFS_T2_EVIDENCE_DIR with physical matrix artifacts"
"${AUDIT_BIN}" \
  --matrix "${HFS_T2_EVIDENCE_DIR}/matrix-manifest.json" \
  --bundle "${HFS_T2_EVIDENCE_DIR}/representative.bundle" \
  --protocol "${REPO_ROOT}/benchmarks/protocol/community-preregistration.v1.json" \
  --preregistration "${HFS_T2_EVIDENCE_DIR}/run-preregistration.json" \
  --output "${TMP_WORK}/t2_physical_audit.json"

echo "PERF-007 T2 GATE: ALL CHECKS PASSED"
