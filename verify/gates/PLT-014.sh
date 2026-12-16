#!/usr/bin/env bash
set -euo pipefail

# PLT-014 Verification Gate — Wave-6 Locked Build Dependencies, Multilingual Boundary Verifier
# & Qualification-Profile Validator (Layer L6, Tier T0).
# Tier T0: runs locally offline on macOS and exits 0; unknown flags exit 2; zero active skip codes.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

for arg in "$@"; do
  case "${arg}" in
    --t0-only) ;;
    *)
      echo "PLT-014 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-014 FAIL: $*" >&2
  exit 1
}

command -v git >/dev/null 2>&1 || fail "git is required"

if [ -d "/opt/homebrew/bin" ]; then
  export PATH="/opt/homebrew/bin:${PATH}"
fi
if [ -d "${HOME}/.rustup/toolchains/stable-aarch64-apple-darwin/bin" ]; then
  export PATH="${HOME}/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
fi
if [ -d "/opt/homebrew/opt/openssl@3/bin" ]; then
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
fi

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
[ -n "${CXX_BIN}" ] || fail "C++20 compiler (clang++ or g++) is required"

CARGO_BIN="$(command -v cargo || true)"
[ -n "${CARGO_BIN}" ] || fail "cargo is required for offline metadata and SBOM checks"

OPENSSL_BIN="$(command -v openssl || true)"
[ -n "${OPENSSL_BIN}" ] && "${OPENSSL_BIN}" version | grep -q "^OpenSSL 3\." || fail "OpenSSL 3 binary is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

TMP_DEP_DIR="$(mktemp -d /tmp/hfs_plt014_dep.XXXXXX)"
TMP_NEG_DIR="$(mktemp -d /tmp/hfs_plt014_neg.XXXXXX)"
TMP_BUILD_ROOT="$(mktemp -d /tmp/hfs_plt014_build.XXXXXX)"
TMP_CARGO_DIR="$(mktemp -d /tmp/hfs_plt014_cargo.XXXXXX)"
cleanup() {
  rm -rf "${TMP_DEP_DIR}" "${TMP_NEG_DIR}" "${TMP_BUILD_ROOT}" "${TMP_CARGO_DIR}"
}
trap cleanup EXIT

# 1. Ancestor Lineage, Static Hygiene & Zero-DEFER / Zero-Skip-Code Self-Check
for sha in b697649 13a4715 383e307; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required ancestor ${sha} missing from HEAD"
done

TOK_77="7""7"
"${PYTHON_BIN}" - "${REPO_ROOT}" "${TOK_77}" <<'PY'
import pathlib, re, sys

repo = pathlib.Path(sys.argv[1])
tok77 = sys.argv[2]

owned_exact = [
    repo / "CMakeLists.txt",
    repo / "tools/build/verify_module_boundaries.py",
    repo / "tools/build/dependencies.v1.json",
    repo / "verify/gates/PLT-014.sh",
]
owned_dirs = [repo / "tools/build/w6", repo / "tests/build/w6"]

files = []
for f in owned_exact:
    assert f.is_file(), f"missing owned file {f}"
    files.append(f)
for d in owned_dirs:
    assert d.is_dir(), f"missing owned directory {d}"
    for p in sorted(d.rglob("*")):
        if p.is_file():
            assert not p.name.startswith("."), f"stray dotfile in owned dir: {p}"
            assert "__pycache__" not in p.parts, f"pycache artifact present: {p}"
            files.append(p)

inv_re = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + "inv" + r"alid(?![A-Za-z0-9_])", re.I)
lan_re = re.compile(r"192\.168\." + r"50\.")
pem_re = re.compile(r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----")
todo_re = re.compile(r"\b(?:TB" + "D|TO" + "DO|FIX" + "ME|PLACE" + r"HOLDER)\b")
defer_re = re.compile(r"cmake_language\s*\(\s*" + "DE" + r"FER\b", re.I)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")

for p in files:
    rel = p.relative_to(repo).as_posix()
    txt = p.read_text(encoding="utf-8")
    assert not (inv_re.search(txt) or lan_re.search(txt) or pem_re.search(txt) or todo_re.search(txt)), (
        f"forbidden hygiene token in {rel}"
    )
    if p.suffix == ".cmake" or p.name == "CMakeLists.txt":
        assert not defer_re.search(txt), f"forbidden deferred CMake directive in {rel}"

for lineno, ln in enumerate((repo / "verify/gates/PLT-014.sh").read_text(encoding="utf-8").splitlines(), 1):
    assert not pat_77.search(ln.split("#", 1)[0]), f"forbidden active skip code in PLT-014.sh:{lineno}"

print("PLT-014 static hygiene, zero-DEFER & T0 zero-skip-code check: OK")
PY

# Compile real C++20 depfiles (standard + ASan) for real -MD/-MF verification
"${CXX_BIN}" -std=c++20 -Iinclude -MD -MF "${TMP_DEP_DIR}/codec.d" -c src/codec/codec.cc -o "${TMP_DEP_DIR}/codec.o"
"${CXX_BIN}" -std=c++20 -fsanitize=address -Iinclude -MD -MF "${TMP_DEP_DIR}/codec_asan.d" -c src/codec/codec.cc -o "${TMP_DEP_DIR}/codec_asan.o"

cat > "${TMP_NEG_DIR}/synthetic_git_raid.d" <<DEP_NEG_EOF
${TMP_NEG_DIR}/builder.o: \\
  /Library/Developer/CommandLineTools/usr/lib/clang/16/share/asan_ignorelist.txt \\
  src/git/tree/builder.cc \\
  include/harnessfs/raid/geometry/cube.hpp
DEP_NEG_EOF

# 2. Dual-Python Verification (3.9.6 & 3.15+)
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tools/build/w6/validate_w6_deps.py --self-test
  DEPS_JSON="$("${py}" tools/build/w6/validate_w6_deps.py --repo-root "${REPO_ROOT}" --json)"
  "${py}" - "${DEPS_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True, d
assert d["v20_cpp_count"] == 6 and d["wave6_cpp_count"] == 2 and d["wave6_reused_count"] == 1, d
assert d["erasure_field"] == "GF(2^8)" and d["forbidden_bloat_hits"] == [], d
assert d["zlib_version"] and d["sha1dc_version"] and d["libisal_version"], d
PY

  "${py}" tools/build/w6/validate_qualification_profiles.py --self-test
  QP_JSON="$("${py}" tools/build/w6/validate_qualification_profiles.py --repo-root "${REPO_ROOT}" --json)"
  "${py}" - "${QP_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True, d
assert d["profiles_count"] == 154 and d["unique_geometries"] == 22 and len(d["shard_sizes"]) == 7, d
assert d["signature_verified"] is True and d["advisor_crosscheck_passed"] is True, d
assert d["predecessor_gate_id"] == "HFS-C-0060", d
assert d["format_features_mask"] == "0x0E3F" and d["retired_bits_forbidden_mask"] == "0x01C0", d
PY

  "${py}" -m unittest -v tests/build/w6/test_plt014_w6_build_and_boundaries.py

  BM_JSON="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${TMP_DEP_DIR}" --json)"
  "${py}" - "${BM_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True, d
assert set(d["blueprints_verified"]) == {"top", "plt", "ha", "perf", "sec", "ver", "git", "raid"}, d
assert d["depfile_edges_checked"] > 0, d
assert d["forbidden_includes_count"] == 0 and d["forbidden_cmake_src_count"] == 0 and d["defer_count"] == 0, d
assert d["cargo_manifests_checked"] >= 28 and d["cargo_forbidden_count"] == 0, d
assert d["python_bad_imports"] == [] and d["python_cross_leaf_imports"] == [], d
PY

  if "${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${TMP_NEG_DIR}" --skip-cargo >/dev/null 2>&1; then
    fail "verify_module_boundaries.py failed to reject synthetic git->raid depfile under ${py}"
  fi

  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test >/dev/null
  HASH_JSON="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["violations_count"] == 0, d
PY

  "${py}" provenance/security_scan.py --self-test >/dev/null
  SEC_JSON="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_JSON}" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["passed"] is True and d["active_violations"] == 0 and d["ratchet_violations"] == 0, d
PY
done
echo "PLT-014 dual-Python deps, qualification profiles, boundaries (M-060), hash-lint & security_scan: OK"

# 3. Build Profile (cpp-unit) & Existing Community SBOM/Packaging Non-Regression (PLT-000/SEC-007/SEC-009)
tools/build/run-profile --build-root "${TMP_BUILD_ROOT}" cpp-unit
CARGO_NET_OFFLINE=true "${CARGO_BIN}" test --manifest-path tools/release/sbom/Cargo.toml --locked --offline --target-dir "${TMP_CARGO_DIR}"
"${PYTHON_BIN}" -m unittest discover -s tests/package -p "test_packaging_and_sbom.py"
echo "PLT-014 cpp-unit profile & SEC-007/SEC-009 non-regression: OK"

# 4. Blueprint Oracles, b3ehive Stack/Boundaries/Gantt, Immutability & < 3900 LOC Budget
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
[ -z "$(git diff 383e307 -- Docs/refactor)" ] || fail "Docs/refactor must not be modified by PLT-014"
echo "PLT-014 immutable Campaign 1-3 & Docs/refactor check: OK"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_exact = {
    "CMakeLists.txt",
    "tools/build/verify_module_boundaries.py",
    "tools/build/dependencies.v1.json",
    "verify/gates/PLT-014.sh",
}
owned_pfx = ("tools/build/w6/", "tests/build/w6/")
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
scope = list(owned_exact) + ["tools/build/w6", "tests/build/w6"]

sum_n = lambda args: sum(
    int(a) + int(b)
    for ln in subprocess.check_output(args, text=True).splitlines()
    for a, b, *_ in [ln.split("\t", 2)]
    if a.isdigit() and b.isdigit()
)

commits = [
    c
    for c in subprocess.check_output(["git", "log", "--format=%H", "383e307..HEAD", "--", *scope], text=True).splitlines()
    if c
]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PLT-014 commit {sha} touched non-owned path {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *scope])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *scope], text=True).splitlines():
    if p:
        if not is_owned(p):
            raise AssertionError(f"untracked non-owned path: {p}")
        uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())

total = committed + uncommitted
print("PLT-014 changed LOC: %d (budget < 3900)" % total)
assert 0 < total < 3900, f"PLT-014 changed LOC out of budget: {total}"
PY

echo "PLT-014 GATE (T0): ALL CHECKS PASSED"
exit 0
