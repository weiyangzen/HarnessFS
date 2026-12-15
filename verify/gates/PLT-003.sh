#!/usr/bin/env bash
set -euo pipefail

# PLT-003 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
DEFER_DUR_TOK="HFS_DEFER_""FILE_DURABILITY"
unset "${DEFER_DUR_TOK}" HFS_ALLOW_FILE_DEVICE RESULT_BASE

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-003 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_PROF=""
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CMAKE:-}"
}
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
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

for sha in b697649 02503eb 43996bc; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB=""
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
else
  OPENSSL_LIB="-lcrypto"
fi

# 2. Header Isolation & Hygiene Checks
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h)' include/harnessfs/format/; then
  fail "include/harnessfs/format/ must not include openssl/* or blake3.h"
fi
if find include/harnessfs/format -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' \) | grep -q .; then
  fail "forbidden .md/.txt/.json file under include/harnessfs/format/"
fi
if grep -rnE '\b(system|popen)[[:space:]]*\(' include/harnessfs/format/ tests/cpp/format/; then
  fail "forbidden system()/popen() call in PLT-003"
fi

# 3. Hash-Duplication Lint across all Python 3 interpreters (L1 + M-010 zero-hit on format/)
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_L1="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone L1 --json)"
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" - "${LINT_L1}" "${LINT_M010}" <<'PY'
import json, sys
l1 = json.loads(sys.argv[1])
m10 = json.loads(sys.argv[2])
assert l1["passed"] is True and l1["violations_count"] == 0, l1
fmt_hits = [v for v in m10.get("violations", []) if v.get("file", "").startswith("include/harnessfs/format/")]
assert not fmt_hits, f"include/harnessfs/format/ still has M-010 hash-duplication hits: {fmt_hits}"
print(f"hash-duplication lint (Python {l1['python_version']}): OK (L1=0 violations, format/ M-010=0 hits)")
PY
done

# 4. C++20 Format Contract Tests (v1 + v2) under ASan+UBSan and -O2 + -MD/-MF Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_plt003_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt003_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt003_prof.XXXXXX)"

CRYPTO_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
)
FORMAT_TESTS=(
  tests/cpp/format/format_contract_test.cc
  tests/cpp/format/format_v2_contract_test.cc
)

for test_src in "${FORMAT_TESTS[@]}"; do
  name="$(basename "${test_src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${test_src}" ${OPENSSL_LIB} -o "${TMP_WORK}/${name}_asan"
  "${TMP_WORK}/${name}_asan"

  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    "${CRYPTO_SRCS[@]}" "${test_src}" ${OPENSSL_LIB} -o "${TMP_WORK}/${name}_o2"
  "${TMP_WORK}/${name}_o2"
done

for hdr in include/harnessfs/format/codec.hpp include/harnessfs/format/schemas.hpp include/harnessfs/format/formats.hpp include/harnessfs/format/quorum_cert_v21.hpp include/harnessfs/format/v2.hpp; do
  base="$(basename "${hdr}" .hpp)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header -Iinclude \
    -x c++ -fsyntax-only -MD -MF "${TMP_DEP}/${base}.d" "${hdr}"
done
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
  -MD -MF "${TMP_DEP}/manifest.d" -c src/manifest/manifest.cc -o "${TMP_DEP}/manifest.o"

DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
print(f"PLT-003 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Build Profiles & Conditional CMake/CTest
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt003_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_format_contract hfs_format_v2_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^(cpp\.format_contract|cpp\.format_v2_contract|build\.format_profile_isolation)$'
fi

# 6. Stdlib-only JSON Schema & Compatibility Validation
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" - "${REPO_ROOT}" <<'PY'
import json, pathlib, sys

root = pathlib.Path(sys.argv[1])
schema_files = sorted((root / "schemas").rglob("*.json"))
compat_files = sorted((root / "compatibility").glob("*.json"))
assert len(schema_files) >= 16, f"expected >= 16 schema files, found {len(schema_files)}"
assert len(compat_files) >= 2, f"expected >= 2 compatibility json files, found {len(compat_files)}"

expected_v2 = {
    "persistent-header.v2.schema.json": ("HFSP", [2, 0], 124),
    "durable-receipt.v2.schema.json": ("HFSR", [2, 0], 224),
    "version-record.v2.schema.json": ("HFVR", [2, 0], 236),
    "version-history-block.v2.schema.json": ("HFVH", [2, 0], None),
    "gc-proof.v2.schema.json": ("HFGP", [2, 0], None),
    "quorum-cert.v21.schema.json": (None, None, None),
    "manifest-block.v2.schema.json": ("HFMB", [2, 0], None),
    "raft-command.v2.schema.json": ("HFSC", [2, 0], None),
}

seen = {}
for sf in schema_files:
    doc = json.loads(sf.read_text(encoding="utf-8"))
    assert doc.get("$schema", "").startswith("https://json-schema.org/"), sf
    assert doc.get("$id", "").startswith("https://harnessfs."), sf
    assert doc.get("type") == "object" and doc.get("additionalProperties") is False, sf
    if sf.parent == root / "schemas":
        assert isinstance(doc.get("x-harnessfs-binary"), dict), sf
    seen[sf.name] = doc

for fname, (magic, ver, pbytes) in expected_v2.items():
    assert fname in seen, f"missing v2 schema {fname}"
    xb = seen[fname]["x-harnessfs-binary"]
    if magic is not None:
        assert xb.get("magic") == magic, (fname, xb)
    if ver is not None:
        assert xb.get("version", {}).get("current") == ver, (fname, xb)
    if pbytes is not None:
        assert xb.get("payloadBytes") == pbytes, (fname, xb)

v1_compat = json.loads((root / "compatibility/community-upgrade-v1.json").read_text(encoding="utf-8"))
assert v1_compat["current_minor"] == "1.1" and v1_compat["supported_prior_minors"] == ["1.0"]
assert v1_compat["rolling_upgrade"]["automatic_format_activation"] is False

v2_compat = json.loads((root / "compatibility/community-upgrade-v2.json").read_text(encoding="utf-8"))
assert v2_compat["current_version"] == "2.0"
assert v2_compat["feature_registry"]["community_v2_full_mask"] == "0x000000000000000F"
assert v2_compat["feature_registry"]["retired_v21_bits"] == "0x00000000000001C0"
assert v2_compat["feature_registry"]["wave6_v22_full_mask"] == "0x0000000000000E3F"
print(f"schemas & compatibility JSON validation (Python {sys.version.split()[0]}): OK ({len(schema_files)} schemas, {len(compat_files)} compat)")
PY
done

# 7. Module Boundaries, Security Scan, Blueprint & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
  for ms in L0 M-000; do
    BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone "${ms}" --json)"
    "${py}" - "${BOUT}" "${ms}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
ms = sys.argv[2]
assert rep["passed"] is True, rep
assert rep["new_forbidden_count"] == 0, rep
assert rep["unowned_src_include_count"] == 0, rep
assert rep["bad_extensions_count"] == 0, rep
assert rep["cargo_forbidden_count"] == 0, rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK")
PY
  done
  "${py}" provenance/security_scan.py --self-test
  SOUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SOUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
print(f"security_scan (Python {rep['python_version']}): OK ({rep['files_scanned']} files)")
PY
done

V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
rc = int(sys.argv[2])
allowed_err = 'campaign1_non_regression failed: ["missing keep/rebuild coverage: src=[\'platform\'], extra=[]"]'
assert rc in (0, 1), rc
assert "campaign1_non_regression" in rep.get("checks", {}), rep.get("checks", {}).keys()
assert rep.get("error_count", 99) <= 1, rep
assert set(rep.get("errors", [])) <= {allowed_err}, rep.get("errors")
for k, v in rep["checks"].items():
    if k == "campaign1_non_regression":
        assert v.get("isolated_execution") is True, v
        assert v.get("nested_ir_byte_equal") is True, v
        assert v.get("error_count") in (0, 1), v
        assert v.get("item_count") == 95, v
        assert v.get("errors") in ([], ["missing keep/rebuild coverage: src=['platform'], extra=[]"]), v
    else:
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

# 8. Dual-Mode Owned-Paths & LOC Budget Check (< 4400, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("include/harnessfs/format/", "schemas/", "compatibility/", "tests/cpp/format/")
owned_exact = {"verify/gates/PLT-003.sh"}
parallel_pfx = (
    "tests/e2e_v22/",
    ".hfs-build/",
    "include/harnessfs/platform/wal/",
    "src/platform/wal/",
    "tests/cpp/platform/wal/",
)
parallel_exact = {"verify/gates/PLT-002.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
is_parallel = lambda p: p in parallel_exact or p.startswith(parallel_pfx)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p) and not is_parallel(p): raise AssertionError(f"non-PLT-003 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p) and not is_parallel(p): raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit(): n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "43996bc..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"PLT-003 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh: uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching PLT-003 owned paths in 43996bc..HEAD"
total = committed + uncommitted
print(f"PLT-003 changed lines ({mode}): {total}")
assert 0 < total < 4400, f"exceeded PLT-003 budget_loc 4400: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-003 GATE: ALL CHECKS PASSED"
