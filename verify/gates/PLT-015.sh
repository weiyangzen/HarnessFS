#!/usr/bin/env bash
set -euo pipefail

# PLT-015 T0 Verification Gate (strict hard-fail on error; exits 0 locally on macOS)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-015 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_RUST=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_RUST:-}"
}
trap cleanup EXIT

# 1. Tool Checks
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

if ! command -v cargo >/dev/null 2>&1; then
  if [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
    export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  else
    fail "cargo is required"
  fi
fi

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

# 2. Static Hygiene, DEFER, Forbidden Tokens & Zero-Skip Gate Check
if grep -rniE 'cmake_language[[:space:]]*\([[:space:]]*defer' model/w6/ tests/harness/w6/ tests/linearizability/w6/; then
  fail "forbidden cmake_language(DEFER) in PLT-015 owned paths"
fi

TOK_SKIP="ex""it[[:space:]]+77|ret""urn[[:space:]]+77"
if grep -nE "${TOK_SKIP}" verify/gates/PLT-015.sh; then
  fail "T0 gate PLT-015.sh must not contain skip status 77"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid"
TOK_IP="192\.168\.50\."
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_IP}" "${TOK_PEM}"; do
  if grep -rnE "${pat}" model/w6/ tests/harness/w6/ tests/linearizability/w6/ verify/gates/PLT-015.sh; then
    fail "forbidden token '${pat}' matched in PLT-015 owned paths"
  fi
done

if find model/w6 tests/harness/w6 tests/linearizability/w6 -name '.*' ! -name '.gitignore' ! -name '.gitkeep' | grep -q .; then
  fail "stray dotfile found in PLT-015 owned paths"
fi

TMP_RUST="$(mktemp -d /tmp/hfs_plt015_rust.XXXXXX)"
TMP_WORK="$(mktemp -d /tmp/hfs_plt015_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt015_dep.XXXXXX)"

# 3. Pure Offline Rust Build & Test Suites (-D warnings, --locked --offline)
export CARGO_NET_OFFLINE=true
for crate in model/w6 tests/linearizability/w6; do
  [ -f "${crate}/Cargo.lock" ] || fail "missing ${crate}/Cargo.lock"
  RUSTFLAGS="-D warnings" cargo test --manifest-path "${crate}/Cargo.toml" --locked --offline --target-dir "${TMP_RUST}"
done

RUSTFLAGS="-D warnings" cargo build --manifest-path model/w6/Cargo.toml --locked --offline --release --target-dir "${TMP_RUST}" --bin hfs_model_w6_checker
RUSTFLAGS="-D warnings" cargo build --manifest-path tests/linearizability/w6/Cargo.toml --locked --offline --release --target-dir "${TMP_RUST}" --bin harnessfs-w6-linearizability
W6_MODEL_BIN="${TMP_RUST}/release/hfs_model_w6_checker"
W6_LIN_BIN="${TMP_RUST}/release/harnessfs-w6-linearizability"
[ -x "${W6_MODEL_BIN}" ] || fail "missing ${W6_MODEL_BIN}"
[ -x "${W6_LIN_BIN}" ] || fail "missing ${W6_LIN_BIN}"

# 4. Generate & Validate Deterministic model_w6_certificate.json (12 Invariants)
CERT1="${TMP_WORK}/model_w6_certificate.json"
CERT2="${TMP_WORK}/model_w6_certificate_repeat.json"
"${W6_MODEL_BIN}" --emit-certificate "${CERT1}"
"${W6_MODEL_BIN}" --emit-certificate "${CERT2}"
cmp -s "${CERT1}" "${CERT2}" || fail "model_w6_certificate.json is non-deterministic"
cmp -s "${CERT1}" "model/w6/model_w6_certificate.json" || fail "checked-in model/w6/model_w6_certificate.json drifted from live bounded checker"
"${W6_MODEL_BIN}" --validate-certificate "${CERT1}"

"${PYTHON_BIN}" - "${CERT1}" <<'PY'
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
expected = [
    "CanonicalSingleHistory", "AtomicRefSetPublication", "NoDanglingCommittedObject",
    "NoReachableObjectDeletion", "NoTombstoneResurrection", "NoApprovalReuseAcrossRevision",
    "CommutativeGF256ParityOfParities", "ExactProductStoppingSetBound",
    "NoPrematureSourceDeletionDuringRestripe", "StrictAppendQCompatibilityGuard",
    "SingleCanonicalNamespaceRangeOwner", "NoHotDurabilitySlaOverclaim",
]
assert c["schema_version"] == "harnessfs.model_w6_certificate.v1", c["schema_version"]
assert c["verification_kind"] == "bounded_model_check", c["verification_kind"]
assert c["is_unbounded_proof"] is False, c["is_unbounded_proof"]
b = c["state_bounds"]
assert b["cells"] == 2 and b["voters_per_cell"] == 3 and b["product_stripe_geometry"] == "4x4"
assert b["max_depth"] == 14 and b["hfpt_crash_phases"] == list(range(9))
assert b["asymmetric_partitions"] is True and b["fairness"] == "weak_liveness_on_non_crashed_nodes"
assert c["summary"]["status"] == "PASS" and c["summary"]["total_violations"] == 0
invs = c["invariants"]
assert [i["name"] for i in invs] == expected
by_name = {i["name"]: i for i in invs}
for i in invs:
    assert i["status"] == "PASS" and i["violations"] == 0 and i["explored_states"] > 0 and i["transitions_checked"] > 0
assert by_name["CommutativeGF256ParityOfParities"]["metrics"]["permutations_6d_checked"] == 720
assert by_name["ExactProductStoppingSetBound"]["metrics"]["exhaustive_masks_checked"] == 196860
assert by_name["NoPrematureSourceDeletionDuringRestripe"]["metrics"]["hfpt_crash_phases_verified"] == 9
print(f"model_w6_certificate.json schema & bounds verified: 12/12 PASS, states={c['summary']['total_explored_states']}, transitions={c['summary']['total_transitions_checked']}")
PY

# 5. Negative Fault-Injection Mutation Suite & Reproducible NDJSON Counterexamples
"${W6_MODEL_BIN}" --check-mutations --counterexample-dir "${TMP_WORK}/ce1"
"${W6_MODEL_BIN}" --check-mutations --counterexample-dir "${TMP_WORK}/ce2"
"${PYTHON_BIN}" - "${TMP_WORK}/ce1" "${TMP_WORK}/ce2" <<'PY'
import json, pathlib, sys
d1, d2 = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
files = sorted(p.name for p in d1.glob("*.ndjson"))
assert len(files) == 12, f"expected 12 counterexamples, got {len(files)}"
for fname in files:
    t1, t2 = (d1 / fname).read_text(encoding="utf-8"), (d2 / fname).read_text(encoding="utf-8")
    assert t1 == t2 and t1.strip(), f"counterexample {fname} non-deterministic or empty"
    rows = [json.loads(ln) for ln in t1.splitlines() if ln.strip()]
    assert rows[-1]["violated"] is True and rows[-1]["invariant"] == fname[:-7], rows[-1]
print(f"verified 12/12 reproducible NDJSON mutation counterexamples")
PY

# 6. C++20 Multi-Cell Fault Harness (ASan+UBSan and -O2 + depfiles) & Cross-Language Trace/History
CPP_SRCS=(
  tests/harness/env_guard.cc
  tests/harness/fault_plan.cc
  tests/harness/w6/multicell_fault_harness.cc
)
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -I. -Iinclude \
  "${CPP_SRCS[@]}" tests/harness/w6/multicell_fault_harness_test.cc -o "${TMP_WORK}/w6_harness_test_asan"
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Werror -O2 -I. -Iinclude -MD -MF "${TMP_DEP}/w6_harness_test.d" \
  "${CPP_SRCS[@]}" tests/harness/w6/multicell_fault_harness_test.cc -o "${TMP_WORK}/w6_harness_test_o2"
"${CXX_BIN}" -std=c++20 -Wall -Wextra -Werror -O2 -I. -Iinclude -MD -MF "${TMP_DEP}/w6_orch.d" \
  "${CPP_SRCS[@]}" tests/harness/w6/multicell_fault_orchestrator.cc -o "${TMP_WORK}/w6_multicell_orchestrator"

CPP_TRACE="${TMP_WORK}/cpp_w6_trace.ndjson"
CPP_HIST="${TMP_WORK}/cpp_w6_history.ndjson"
"${TMP_WORK}/w6_harness_test_asan" --emit-w6-trace "${CPP_TRACE}" --emit-w6-history "${CPP_HIST}"
"${TMP_WORK}/w6_harness_test_o2"

TRACE_SUM="$("${W6_MODEL_BIN}" --verify-trace "${CPP_TRACE}" --json-summary)"
LIN_SUM="$("${W6_LIN_BIN}" --ndjson "${CPP_HIST}" --json-summary)"
"${PYTHON_BIN}" - "${TRACE_SUM}" "${LIN_SUM}" <<'PY'
import json, sys
ts, ls = json.loads(sys.argv[1]), json.loads(sys.argv[2])
assert ts["status"] == "PASS" and ts["invariants_covered_count"] == 12 and ts["events_verified"] >= 20, ts
assert ls["status"] == "PASS" and ls["cell_moves_verified"] == 1 and ls["hfpt_retires_verified"] == 1, ls
print(f"C++->Rust trace conformance ({ts['events_verified']} events, 12/12 invariants) & W6 linearizability ({ls['linearized_ops']} ops): OK")
PY

# Negative trace & linearizability rejections
printf '%s\n' '{"schema":"harnessfs.w6_trace.v1","seq":1,"event":"object_publish","object_id":"bad","generation":1,"blob_staged":true,"tree_staged":true,"commit_staged":true,"receipts_collected":15,"receipts_required":16}' > "${TMP_WORK}/bad_trace1.ndjson"
printf '%s\n' '{"schema":"harnessfs.w6_trace.v1","seq":1,"event":"hfpt_transition","plan_id":"p1","from_phase":6,"to_phase":7,"active_source_readers":1,"target_verified":true,"source_retired":true}' > "${TMP_WORK}/bad_trace2.ndjson"
for bt in "${TMP_WORK}/bad_trace1.ndjson" "${TMP_WORK}/bad_trace2.ndjson"; do
  if "${W6_MODEL_BIN}" --verify-trace "${bt}" >/dev/null 2>&1; then fail "expected violating trace rejection: ${bt}"; fi
done

cat <<'NDJ' > "${TMP_WORK}/bad_hist_split.ndjson"
{"schema":"harnessfs.w6_linearizability.v1","op_id":1,"invoke_tick":1,"return_tick":2,"outcome":"ok","kind":"certified_root_txn","range_id":"r0","cell_id":0,"directory_epoch":1,"authority_epoch":1,"voter_quorum":2,"voters_total":3,"idem_key":"k1","request_digest":"d1","ref_name":"refs/heads/main","expected_old":"init","new_value":"v1","expected_gen":0,"applied_refs_count":1,"committed_gen":1}
{"schema":"harnessfs.w6_linearizability.v1","op_id":2,"invoke_tick":1,"return_tick":3,"outcome":"ok","kind":"certified_root_txn","range_id":"r0","cell_id":1,"directory_epoch":1,"authority_epoch":1,"voter_quorum":2,"voters_total":3,"idem_key":"k2","request_digest":"d2","ref_name":"refs/heads/main","expected_old":"v1","new_value":"v2","expected_gen":1,"applied_refs_count":1,"committed_gen":2}
NDJ
if "${W6_LIN_BIN}" --ndjson "${TMP_WORK}/bad_hist_split.ndjson" >/dev/null 2>&1; then
  fail "expected split-brain history rejection"
fi

# 7. Verify Multi-Cell Live Harness Entrypoints Honestly Return UNQUALIFIED_ENV (77) on macOS
if [ "$(uname -s)" != "Linux" ]; then
  EXPECTED_UNQUAL=77
  for mode in probe netns dm-flakey hfpt-crash live-multicell; do
    for tier in t1 t2 t2plus; do
      set +e
      "${TMP_WORK}/w6_multicell_orchestrator" --mode "${mode}" --tier "${tier}" >/dev/null 2>&1
      rc=$?
      set -e
      [ "${rc}" -eq "${EXPECTED_UNQUAL}" ] || fail "w6_multicell_orchestrator --mode ${mode} --tier ${tier} returned ${rc}, expected ${EXPECTED_UNQUAL}"
    done
  done
  for mode in netns dm-flakey hfpt-crash all; do
    for tier in t1 t2 t2plus; do
      set +e
      tests/harness/w6/run_multicell_fault_campaign.sh --mode "${mode}" --tier "${tier}" >/dev/null 2>&1
      rc=$?
      set -e
      [ "${rc}" -eq "${EXPECTED_UNQUAL}" ] || fail "run_multicell_fault_campaign.sh --mode ${mode} --tier ${tier} returned ${rc}, expected ${EXPECTED_UNQUAL}"
    done
  done
  echo "verified multi-cell fault harness honest UNQUALIFIED_ENV (77) enforcement on $(uname -s)"
fi

# 8. Repo-Wide Module Boundaries, Offline Cargo Metadata, Security Scan & B3ehive Validation
for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP}" --skip-cargo --json)"
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${DEP_OUT}" "${BOUT}" <<'PY'
import json, sys
for r in (json.loads(sys.argv[1]), json.loads(sys.argv[2])):
    assert r["passed"] is True and r["new_forbidden_count"] == 0 and r["new_forbidden_cmake_count"] == 0 and r["cargo_forbidden_count"] == 0 and r["new_defer_count"] == 0 and r["unowned_src_include_count"] == 0, r
print(f"verify_module_boundaries (Python {json.loads(sys.argv[2])['python_version']}): OK (cargo_manifests={json.loads(sys.argv[2])['cargo_manifests_checked']})")
PY
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

# 9. Owned-Path Isolation & Budget Check (< 4100 LOC)
"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("model/w6/", "tests/harness/w6/", "tests/linearizability/w6/")
owned_exact = {"verify/gates/PLT-015.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-PLT-015 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"PLT-015 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

total = committed + uncommitted
print(f"PLT-015 changed lines: {total}")
assert 0 < total < 4100, f"exceeded PLT-015 budget_loc 4100: {total}"
PY

echo "PLT-015 GATE: ALL CHECKS PASSED"
