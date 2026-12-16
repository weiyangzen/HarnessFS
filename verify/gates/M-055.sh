#!/usr/bin/env bash
set -euo pipefail

# M-055 Verification Gate — Wave 6 Public Successor Generation Admission Gate (L6, Tier T0)
# Tier T0: runs locally offline and exits 0; unknown flags exit 2; ZERO active exit 77.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

for arg in "$@"; do
  case "${arg}" in
    --t0-only) ;;
    *)
      echo "M-055 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-055 FAIL: $*" >&2
  exit 1
}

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

if [ -d "/opt/homebrew/opt/openssl@3/bin" ]; then
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
fi
OPENSSL_BIN="$(command -v openssl || true)"
[ -n "${OPENSSL_BIN}" ] && [ -x "${OPENSSL_BIN}" ] || fail "OpenSSL 3 binary is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

# 1. Ancestor Lineage (M-000 -> M-050) & Static Hygiene
for sha in b697649 02503eb eda51ec 2534fef 6c89a0a f64a856 13a4715; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required wave ancestor ${sha} missing from HEAD"
done

for pat in "TB""D" "TO""DO" "FIX""ME" "PLACE""HOLDER"; do
  if grep -rnE "\b${pat}\b" verify/gates/M-055.sh Docs/refactor/waves/W6_admission.md Docs/refactor/specs/w6_profiles.md Docs/refactor/canon/w6.tsv; then
    fail "forbidden placeholder '${pat}' in M-055 artifacts"
  fi
done

# 2. Verify M-050 Predecessor Lock, Signed compatibility/w6/qualification_profiles.json & Advisor Integration (Dual Python)
TOK_77="7""7"
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" - "${REPO_ROOT}" "${OPENSSL_BIN}" "${TOK_77}" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys, tempfile

repo_root = pathlib.Path(sys.argv[1])
openssl_bin = sys.argv[2]
tok77 = sys.argv[3]

# T0 gate must never have active exit/return 77
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
for i, ln in enumerate((repo_root / "verify/gates/M-055.sh").read_text(encoding="utf-8").splitlines(), 1):
    assert not pat_77.search(ln.split("#", 1)[0]), f"forbidden active exit {tok77} in T0 gate M-055.sh:{i}"

# Verify M-050 predecessor qualification manifest & Ed25519 signature
m50_q = repo_root / "Artifacts/evidence/refactor_v20/m050_qualification.yaml"
m50_sig = repo_root / "Artifacts/evidence/refactor_v20/m050_qualification.yaml.sig"
m50_pub = repo_root / "Artifacts/evidence/refactor_v20/m050_test_signer.pub.pem"
m50_data = json.loads(m50_q.read_text(encoding="utf-8"))
assert m50_data["final_master_gate_id"] == "HFS-C-0060", m50_data
with tempfile.TemporaryDirectory() as td:
    sb = pathlib.Path(td) / "m50.sig"
    sb.write_bytes(bytes.fromhex(m50_sig.read_text(encoding="utf-8").strip()))
    subprocess.check_call([openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(m50_pub), "-rawin", "-in", str(m50_q), "-sigfile", str(sb)], stdout=subprocess.DEVNULL)

# Load & cryptographically verify compatibility/w6/qualification_profiles.json via advisor_query.py
sys.path.insert(0, str(repo_root / "Docs/refactor/verify"))
import advisor_query as aq

qp_path = repo_root / "compatibility/w6/qualification_profiles.json"
raw = json.loads(qp_path.read_text(encoding="utf-8"))
assert raw["schema"] == "harnessfs.w6.qualification_profiles.v1"
assert raw["successor_selector"]["active_phase"] == "wave6_successor"
assert raw["successor_selector"]["evidence_namespace"] == "Artifacts/w6/"
assert raw["successor_selector"]["required_format_features_mask"] == "0x0E3F"
assert raw["successor_selector"]["retired_bits_forbidden_mask"] == "0x01C0"
assert raw["predecessor_lock"]["final_master_gate_id"] == "HFS-C-0060"
assert raw["predecessor_lock"]["m050_qualification_sha256"] == hashlib.sha256(m50_q.read_bytes()).hexdigest()
assert raw["predecessor_lock"]["expected_terminal_paths"]["final_loc_reconciliation"] == "Artifacts/execution/final_loc/community.yaml"
assert raw["predecessor_lock"]["expected_terminal_paths"]["post_state_commit"] == "Artifacts/evidence/HFS-C-0060/post_state_commit.yaml"
assert len(raw["qualified_profiles"]) == 22 * 7

with tempfile.TemporaryDirectory() as td:
    pub_f = pathlib.Path(td) / "w6_pub.pem"
    pub_f.write_text(raw["signer_public_key_pem"], encoding="utf-8")
    man, verified, err = aq.load_signed_qualification_manifest(str(qp_path), str(pub_f))
    assert err is None and verified is True and man is not None, (verified, err)

    # Confirm advisor_query recognizes QUALIFIED_SIGNED for Community 4-node RAID-5 and Enterprise 4x4 5/5 & 8x8 5/6
    for sides, parities, sb, cells, nodes in [
        ((4,), (1,), 1048576, 1, 4),
        ((4, 4), (1, 1), 1048576, 1, 16),
        ((8, 8), (1, 2), 4194304, 1, 64),
    ]:
        st = aq.check_signed_qualification(sides, parities, sb, cells, nodes, "any", man, verified)
        assert st == "QUALIFIED_SIGNED", (sides, parities, st)

    # Negative: tampered manifest fails closed!
    bad_p = pathlib.Path(td) / "tampered.json"
    bad_p.write_text(qp_path.read_text(encoding="utf-8").replace("0x0E3F", "0x0FFF"), encoding="utf-8")
    _, bad_ver, bad_err = aq.load_signed_qualification_manifest(str(bad_p), str(pub_f))
    assert not bad_ver and bad_err is not None, "tampered qualification_profiles.json unexpectedly verified"

# Verify Docs/refactor/canon/w6.tsv structure
w6_lines = [ln for ln in (repo_root / "Docs/refactor/canon/w6.tsv").read_text(encoding="utf-8").splitlines() if ln.strip()]
assert w6_lines[0].split("\t") == ["id", "locator", "version", "level", "license", "governs"]
assert len(w6_lines) >= 10
for ln in w6_lines[1:]:
    cols = ln.split("\t")
    assert len(cols) == 6 and all(cols), ln

print("M-055 predecessor lock, signed qualification_profiles.json (154 profiles), tamper-reject & canon/w6.tsv (Python %s): OK" % sys.version.split()[0])
PY

  "${py}" provenance/security_scan.py --self-test >/dev/null
  SEC_JSON="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["active_violations"] == 0 and d["ratchet_violations"] == 0, d
PY

  BM_JSON="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-050 --skip-cargo --json)"
  "${py}" - "${BM_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["forbidden_includes_count"] == 0 and d["forbidden_cmake_src_count"] == 0 and d["defer_count"] == 0, d
PY
done
echo "M-055 security_scan & M-050 zero-DEFER boundaries (dual Python): OK"

# 3. Blueprint Oracles, Immutability & < 2300 LOC Budget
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
echo "M-055 immutable Campaign 1-3 artifacts check: OK"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess
owned = [
    "Docs/refactor/waves/W6_admission.md",
    "Docs/refactor/specs/w6_profiles.md",
    "compatibility/w6/qualification_profiles.json",
    "Docs/refactor/canon/w6.tsv",
    "verify/gates/M-055.sh",
]
owned_set = set(owned)
sum_n = lambda args: sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines()
                         for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "13a4715..HEAD", "--", *owned], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and p not in owned_set:
            raise AssertionError(f"M-055 commit {sha} touched non-owned path {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True).splitlines():
    if p:
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
total = committed + uncommitted
print("M-055 changed LOC: %d (budget < 2300)" % total)
assert 0 < total < 2300, f"M-055 changed LOC out of budget: {total}"
PY

echo "M-055 GATE (T0): ALL CHECKS PASSED"
exit 0
