#!/usr/bin/env bash
set -euo pipefail

# PERF-006 Verification Gate (T0 checks + T1 Linux mounted hfsd/hfs + fio E2E gate; default exits 77 on macOS)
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
      echo "PERF-006 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-006 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_NEG="" TMP_CMAKE="" TMP_T1=""
TMP_CARGO="/tmp/hfs_perf006_cargo"
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_NEG:-}" "${TMP_CMAKE:-}" "${TMP_T1:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks (never hardcode unmerged PLT-009/PLT-012 SHAs)
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 required"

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
[ -z "${CARGO_BIN}" ] && [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ] && CARGO_BIN="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo"
[ -x "${CARGO_BIN}" ] || fail "cargo binary is required"
CARGO_DIR="$(dirname "${CARGO_BIN}")"
export PATH="${CARGO_DIR}:${PATH}"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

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

for sha in b697649 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Static Hygiene, Header Isolation, Manifest Digests & Unowned Immutability
OWNED_DIRS=(benchmarks tools/benchmark_audit tests/benchmark)
find "${OWNED_DIRS[@]}" -type d -name target | grep -q . && fail "in-repo Rust target/ directory detected"
find "${OWNED_DIRS[@]}" -type f -name '.*' ! -name '.gitignore' ! -name '.gitkeep' | grep -q . && fail "stray dotfile in PERF-006 owned paths"

LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(client|raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|extensions|daemon|cli)/'
grep -rnE "${LEAF_HDR_RE}" benchmarks tests/benchmark && fail "forbidden sibling-leaf include in PERF-006"

find tests/benchmark tools/benchmark_audit -name '*.cmake' -exec grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' {} + && fail "forbidden cmake_language(DEFER)"

TOK_SYS="(^|[^a-zA-Z0-9_])sys""tem[[:space:]]*\("
TOK_POPEN="(^|[^a-zA-Z0-9_])po""pen[[:space:]]*\("
TOK_INV="\.in""valid([^a-zA-Z_]|$)"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_IP="192\.168\.50\."
TOK_PH="(TB""D|TO""DO|FIX""ME|PLACE""HOLDER)"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_IP}"; do
  grep -rnE "${pat}" "${OWNED_DIRS[@]}" verify/gates/PERF-006.sh && fail "forbidden token '${pat}'"
done
grep -rnwE "${TOK_PH}" "${OWNED_DIRS[@]}" verify/gates/PERF-006.sh && fail "forbidden uppercase marker token"

"${PYTHON_BIN}" - <<'PY'
import hashlib, json, pathlib, re

repo = pathlib.Path(".").resolve()

# Protocol seal immutability
proto_bytes = (repo / "benchmarks/protocol/community-preregistration.v1.json").read_bytes()
assert hashlib.sha256(proto_bytes).hexdigest() == "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7"

# Workload placeholder elimination
wl_rs = (repo / "benchmarks/workloads/src/lib.rs").read_text(encoding="utf-8")
for stale in ("{adapter}", "{io-tool}", "{metadata-tool}"):
    assert stale not in wl_rs, f"unresolved workload tool token {stale} in workloads/src/lib.rs"
assert "/usr/bin/fio" in wl_rs and "hfs_benchmark_adapter_runner" in wl_rs

# Adapter manifest digests & verbatim live hfs CLI alignment
sys_cc = (repo / "benchmarks/adapters/system_adapter.cc").read_text(encoding="utf-8")
cmake_contract = (repo / "tests/benchmark/adapters/adapter_manifest_contract.cmake").read_text(encoding="utf-8")
hfs_json = json.loads((repo / "benchmarks/adapters/harnessfs-community.v1.json").read_bytes())
for cmd in hfs_json["command_plan"]:
    for stale_arg in ("--config", "debug", "inspect", "--options"):
        assert stale_arg not in cmd, f"nonexistent hfs CLI token {stale_arg} in {cmd}"

for name in ("harnessfs-community", "local-nvme", "nfsv4.2", "beegfs", "cephfs"):
    p = repo / f"benchmarks/adapters/{name}.v1.json"
    raw = p.read_bytes()
    cfg_sha = hashlib.sha256(raw).hexdigest()
    obj = json.loads(raw)
    plan_canon = (json.dumps(obj["command_plan"], separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    plan_sha = hashlib.sha256(plan_canon).hexdigest()
    assert cfg_sha in sys_cc and cfg_sha in cmake_contract, f"{name} cfg_sha mismatch: {cfg_sha}"
    assert plan_sha in sys_cc and plan_sha in cmake_contract, f"{name} plan_sha mismatch: {plan_sha}"

# Single T1 exit-77 guard check
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = (repo / "verify/gates/PERF-006.sh").read_text(encoding="utf-8").splitlines()
guards = [i for i, ln in enumerate(sh_lines) if ln.strip() == 'if [ "${T0_ONLY}" -eq 1 ]; then']
assert len(guards) == 1, f"expected unique T0_ONLY guard, got {guards}"
for i, ln in enumerate(sh_lines[:guards[0]]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"active 77 before T0_ONLY guard at line {i+1}"
assert sum(1 for ln in sh_lines if pat_77.search(ln.split("#", 1)[0])) == 1, "expected exactly 1 active T1 exit 77"

for p in (repo / "tests/benchmark").rglob("*"):
    if p.is_file() and p.suffix in {".cc", ".cpp", ".hpp", ".h", ".rs"}:
        clean = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(clean), f"active 77 in {p}"
print("PERF-006 static, manifest-digest & CLI-alignment invariants: OK")
PY

# 3. Hash-Duplication Lint (including C++ benchmark files) & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as hlint
for root in ("benchmarks", "tests/benchmark"):
    for p in pathlib.Path(root).rglob("*"):
        if p.is_file() and p.suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
            stripped = hlint.strip_comments(p.read_text(encoding="utf-8", errors="replace"), is_rust=False)
            for lineno, line in enumerate(stripped.splitlines(), 1):
                norm = " ".join(line.split())
                for rname, pat in hlint.RULES:
                    assert not pat.search(norm), f"custom hash {rname} in {p}:{lineno}"
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY

  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

# 4. Locked Offline Rust Test Matrix + Structural Audit CLI Check
TMP_WORK="$(mktemp -d /tmp/hfs_build_perf006_work.XXXXXX)"
for crate in tools/benchmark_audit benchmarks/analysis benchmarks/scheduler benchmarks/runner/core; do
  (cd "${REPO_ROOT}/${crate}" && CARGO_NET_OFFLINE=true "${CARGO_BIN}" test --locked --offline --target-dir "${TMP_CARGO}")
done
(cd "${REPO_ROOT}/tools/benchmark_audit" && CARGO_NET_OFFLINE=true "${CARGO_BIN}" build --locked --offline --target-dir "${TMP_CARGO}")
AUDIT_RC=0
"${TMP_CARGO}/debug/harnessfs-community-benchmark-audit" \
  --matrix "${REPO_ROOT}/Artifacts/evidence/HFS-C-0054/matrix-manifest.json" \
  --bundle "${REPO_ROOT}/Artifacts/evidence/HFS-C-0054/representative.bundle" \
  --protocol "${REPO_ROOT}/benchmarks/protocol/community-preregistration.v1.json" \
  --preregistration "${REPO_ROOT}/Artifacts/evidence/HFS-C-0054/run-preregistration.json" \
  --output "${TMP_WORK}/audit_diag.json" || AUDIT_RC=$?
[ "${AUDIT_RC}" -eq 3 ] || fail "expected fail-closed exit 3 on incomplete HFS-C-0054 matrix, got ${AUDIT_RC}"
"${PYTHON_BIN}" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["audit_pass"] is False and d["matrix_cells"]==1920 and d["enumerated_planned_runs"]==26040, d' "${TMP_WORK}/audit_diag.json"
echo "PERF-006 offline locked Rust suites + benchmark_audit CLI: OK"

# 5. C++20 Multi-Profile Compile & Test Matrix (ASan+UBSan, TSan, -O2) + Live hfs CLI Check
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
BENCH_SRCS=(benchmarks/adapters/system_adapter.cc benchmarks/runner/adapters/workload_runner.cc)

run_profile() {
  local tag="$1"; shift
  local flags=("$@")

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}" \
    -Iinclude "${CRYPTO_SRCS[@]}" "${BENCH_SRCS[@]}" \
    tests/benchmark/adapters/system_adapters_contract_test.cc \
    "${OPENSSL_LIB[@]}" -lpthread -o "${TMP_WORK}/benchmark_adapters_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}" \
    -Iinclude "${CRYPTO_SRCS[@]}" "${BENCH_SRCS[@]}" \
    benchmarks/runner/adapters/main.cc \
    "${OPENSSL_LIB[@]}" -lpthread -o "${TMP_WORK}/hfs_benchmark_adapter_runner"

  "${TMP_WORK}/benchmark_adapters_contract_${tag}"
}

run_profile "asan" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_profile "tsan" -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_profile "o2" -O2

"${TMP_WORK}/hfs_benchmark_adapter_runner" list >/dev/null
for sys in harnessfs-community local-nvme nfsv4.2 beegfs cephfs; do
  "${TMP_WORK}/hfs_benchmark_adapter_runner" plan "${sys}" >/dev/null
  "${TMP_WORK}/hfs_benchmark_adapter_runner" plan "${sys}" --expand \
    --server 10.88.0.11:7420 --device0 /dev/disk/by-id/d0 --device1 /dev/disk/by-id/d1 \
    --mount "${TMP_WORK}/mnt" --config "${TMP_WORK}/cfg" --fixture "${TMP_WORK}/fix" \
    --capture "${TMP_WORK}/cap" --cache-proof "${TMP_WORK}/gen" \
    --plan-sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    --monitors 10.88.0.11:6789 --storage-identity c2-storage-0 > "${TMP_WORK}/exp_${sys}.txt"
  if grep -qE '[{}]' "${TMP_WORK}/exp_${sys}.txt"; then
    fail "unresolved token remained in expanded plan for ${sys}"
  fi
done

RUN_JSON="$("${TMP_WORK}/hfs_benchmark_adapter_runner" run --io-mode both --condition repair --json)"
"${PYTHON_BIN}" - "${RUN_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["ok"] is True, rep
assert rep["cli_error_count"] == 0 and rep["unresolved_token_count"] == 0, rep
assert len(rep["workloads"]) >= 8, rep
assert all(w["ok"] is True and w["content_verified"] is True for w in rep["workloads"]), rep
modes = {w["io_mode"] for w in rep["workloads"] if w["id"] in ("sequential-write", "random-4k-read")}
assert modes == {"direct", "buffered"}, modes
print(f"PERF-006 hfs_benchmark_adapter_runner E2E JSON check: OK ({len(rep['workloads'])} workloads, fg_p99_deg={rep['foreground_p99_degradation_pct']}%)")
PY

# 6. Depfiles (-MD -MF), Negative Boundary Check & verify_module_boundaries.py
TMP_DEP="$(mktemp -d /tmp/hfs_build_perf006_dep.XXXXXX)"
TMP_NEG="$(mktemp -d /tmp/hfs_build_perf006_neg.XXXXXX)"

for hdr in benchmarks/adapters/system_adapter.hpp benchmarks/runner/adapters/workload_runner.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -I"$(dirname "${hdr}")" -x c++ -fsyntax-only \
    -MD -MF "${TMP_DEP}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in "${CRYPTO_SRCS[@]}" "${BENCH_SRCS[@]}" benchmarks/runner/adapters/main.cc; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}" \
    -Iinclude -I"$(dirname "${src}")" \
    -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" \
    -c "${src}" -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_DEP}" --json)" || true
  "${py}" - "${DEP_OUT}" <<'PY'
import ast, json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0 and rep["cargo_manifests_checked"] >= 4, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
for err in rep.get("errors", []):
    if ": [" in err:
        for it in ast.literal_eval(err.split(": ", 1)[1]):
            assert it.get("src_node") != "perf#PERF-006", it
    else:
        assert "perf#PERF-006" not in err, err
print(f"PERF-006 M-030 depfile+cargo boundary audit (Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, cargo={rep['cargo_manifests_checked']})")
PY
done

cat > "${TMP_NEG}/bad_leaf.d" <<EOF
${TMP_NEG}/bad_leaf.o: ${REPO_ROOT}/src/placement/placement.cc \\
  ${REPO_ROOT}/include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "synthetic illegal leaf->leaf depfile was not rejected"
fi
echo "PERF-006 negative depfile rejection check: OK"

# 7. Conditional CMake / CTest (+ live hfs CLI verification when built)
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_build_perf006_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}"
  cmake --build "${TMP_CMAKE}" --target hfs_benchmark_adapters hfs_benchmark_adapter_runner hfs_benchmark_adapters_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^(cpp\.benchmark_adapters_contract|benchmark\.adapter_manifest_contract)$'
  if cmake --build "${TMP_CMAKE}" --target hfs_hfs >/dev/null 2>&1; then
    HFS_CLI_BIN="$(find "${TMP_CMAKE}" -type f \( -name hfs_hfs -o -name hfs \) -perm -111 | head -n 1 || true)"
    if [ -n "${HFS_CLI_BIN}" ]; then
      "${TMP_WORK}/hfs_benchmark_adapter_runner" run --state-dir "${TMP_WORK}/cli_state" --hfs-bin "${HFS_CLI_BIN}" \
        --workloads metadata-lookup,archive-extract --json >/dev/null
    fi
  fi
fi

# 8. Blueprint Oracle, b3ehive & Dual-Mode Owned-Paths / LOC Budget (< 4800)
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
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "benchmarks/",
    "tools/benchmark_audit/",
    "tests/benchmark/",
)
owned_exact = {"verify/gates/PERF-006.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "2534fef..HEAD", "--", *owned_pfx, *owned_exact],
    text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-006 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"uncommitted edit outside PERF-006 owned_paths: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p):
        raise AssertionError(f"untracked file outside PERF-006 owned_paths: {p}")

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"PERF-006 changed lines ({mode}): {total} (committed={committed}, uncommitted={uncommitted})")
assert 0 < total < 4800, f"exceeded PERF-006 budget_loc 4800: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PERF-006 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 9. T1 Linux Mounted hfsd (PLT-009) + hfs (PLT-012) + fio E2E Benchmark Gate (honest exit 77 on macOS / unqualified host)
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || ! command -v fio >/dev/null 2>&1 || ! command -v cmake >/dev/null 2>&1; then
  T1_OK=0
elif [ "$(id -u)" -ne 0 ] && ! command -v fusermount3 >/dev/null 2>&1; then
  T1_OK=0
fi
if [ "${T1_OK}" -ne 1 ]; then
  echo "PERF-006: UNQUALIFIED_ENV (T0 passed; T1 requires Linux /dev/fuse + fio + cmake for live mounted hfsd/hfs benchmark)"
  exit 77
fi

TMP_T1="$(mktemp -d /tmp/hfs_build_perf006_t1.XXXXXX)"
cmake -S "${REPO_ROOT}" -B "${TMP_T1}/build" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}"
cmake --build "${TMP_T1}/build" --target hfs_daemon_core hfs_hfs hfs_benchmark_adapter_runner

HFSD_BIN="$(find "${TMP_T1}/build" -type f \( -name hfs_daemon_core -o -name hfsd \) -perm -111 | head -n 1)"
HFS_BIN="$(find "${TMP_T1}/build" -type f \( -name hfs_hfs -o -name hfs \) -perm -111 | head -n 1)"
RUNNER_BIN="$(find "${TMP_T1}/build" -type f -name hfs_benchmark_adapter_runner -perm -111 | head -n 1)"
[ -x "${HFSD_BIN}" ] && [ -x "${HFS_BIN}" ] && [ -x "${RUNNER_BIN}" ] || fail "missing built T1 binaries"

mkdir -p "${TMP_T1}/state" "${TMP_T1}/mnt" "${TMP_T1}/scratch"
HFS_STATE_DIRECTORY="${TMP_T1}/state" "${RUNNER_BIN}" run \
  --system harnessfs-community \
  --mount "${TMP_T1}/mnt" \
  --scratch "${TMP_T1}/scratch" \
  --state-dir "${TMP_T1}/state" \
  --hfs-bin "${HFS_BIN}" \
  --fio-bin "$(command -v fio)" \
  --strict-fio \
  --io-mode both \
  --condition repair \
  --workloads metadata-lookup,metadata-create-unlink,git-clone,archive-extract,tree-walk,artifact-publication,sequential-write,random-4k-read \
  --json > "${TMP_T1}/t1_report.json"

"${PYTHON_BIN}" -c '
import json, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
assert rep["ok"] is True and rep["cli_error_count"] == 0 and rep["unresolved_token_count"] == 0, rep
assert any(w["used_fio"] is True for w in rep["workloads"]), rep
print("PERF-006 T1 Linux E2E benchmark run: OK")
' "${TMP_T1}/t1_report.json"

echo "PERF-006 T1 GATE: ALL CHECKS PASSED"
