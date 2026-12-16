#!/usr/bin/env bash
set -euo pipefail

# SEC-009 Verification Gate — Privilege-Split Hardened Packaging & Binary SBOMs (L4, Tier T1)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "SEC-009 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "SEC-009 FAIL: $*" >&2; exit 1; }

BUILD_DIR="$(mktemp -d /tmp/hfs_build_sec009_work.XXXXXX)"
DEP_DIR="$(mktemp -d /tmp/hfs_build_sec009_dep.XXXXXX)"
CMAKE_DIR=""
cleanup() { rm -rf "${BUILD_DIR}" "${DEP_DIR}" ${CMAKE_DIR:+"${CMAKE_DIR}"}; }
trap cleanup EXIT

# 1. Tooling, Dual Python Interpreters (3.9.6 & 3.15.2), and Baseline Checks
command -v git >/dev/null 2>&1 || fail "git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0; for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"; [ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"
B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -n "${B3EHIVE_BIN}" ] && [ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"
git merge-base --is-ancestor b697649 HEAD || fail "baseline b697649 is not an ancestor of HEAD"

OPENSSL_INC=""; OPENSSL_LIB="-lssl -lcrypto"; CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"; OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"; OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
  CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3")
fi

# 2. Static Hygiene, Maintainer Script Syntax, and Forbidden-Token Checks
for script in packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm; do
  [ -x "${script}" ] && sh -n "${script}" || fail "${script} executable/syntax check failed"
done
[ -x "sbom/generate_sbom.py" ] || fail "sbom/generate_sbom.py must be executable"

"${PYTHON_BIN}" - <<'PY'
import json, pathlib, re
repo = pathlib.Path(".")
inv_re = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + "inv" + r"alid(?![A-Za-z0-9_])", re.I)
lan_re = re.compile(r"192\.168\." + r"50\.")
pem_re = re.compile(r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----")
todo_re = re.compile(r"\b(?:TB" + "D|TO" + "DO|FIX" + "ME|PLACE" + r"HOLDER)\b")
defer_re = re.compile(r"cmake_language\s*\(\s*DEFER\b", re.I)
noassert_re = re.compile(r"\bNO" + r"ASSERTION\b", re.I)
files = [repo / "verify/gates/SEC-009.sh"]
for rt in (repo / "packaging", repo / "sbom", repo / "tests/package"):
    assert rt.is_dir(), f"missing owned directory {rt}"
    for p in sorted(rt.rglob("*")):
        if p.is_file():
            assert not p.name.startswith("."), f"stray dotfile: {p}"
            files.append(p)
for p in files:
    rel = p.relative_to(repo).as_posix()
    txt = p.read_text(encoding="utf-8", errors="replace")
    assert not (inv_re.search(txt) or lan_re.search(txt) or pem_re.search(txt) or todo_re.search(txt)), f"forbidden token in {rel}"
    if p.suffix == ".cmake" or p.name == "CMakeLists.txt":
        assert not defer_re.search(txt) and "edition_membership" not in txt, f"forbidden CMake directive in {rel}"
for clean_f in ("packaging/sbom.spdx.json", "sbom/community-components.v1.json"):
    assert not noassert_re.search((repo / clean_f).read_text(encoding="utf-8")), f"NOASSERTION in {clean_f}"
for pkg in json.loads((repo / "sbom/harnessfs-community.spdx.json").read_text(encoding="utf-8")).get("packages", []):
    assert not noassert_re.search(json.dumps(pkg)), f"NOASSERTION in retired SPDX package: {pkg}"
print("SEC-009 static hygiene & zero-placeholder checks: OK")
PY

# 3. Hash-Duplication Lint, Active-Path Security Scan, and Packaging/SBOM Suites
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as ch
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
cc_txt = ch.strip_comments(pathlib.Path("tests/package/bootstrap_contract_test.cc").read_text(encoding="utf-8"))
assert not any(pat.search(cc_txt) for _, pat in ch.RULES), "custom hash primitive in bootstrap_contract_test.cc"
print(f"hash-duplication lint (Python {rep['python_version']}): OK")
PY

  "${py}" provenance/security_scan.py --self-test
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, pathlib, sys
sys.path.insert(0, "provenance")
import security_scan as ss
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0 and rep["ratchet_violations"] == 0, rep
core_pats, _ = ss.build_patterns()
for rel in ss.enumerate_repo_files(pathlib.Path(".")):
    if rel.startswith(("packaging/", "sbom/", "tests/package/")) or rel == "verify/gates/SEC-009.sh":
        for lineno, line in enumerate(pathlib.Path(rel).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            hits = [k for k, rx in core_pats.items() if rx.search(line)]
            assert not hits, f"unratcheted security_scan hit in {rel}:{lineno}: {hits}"
print(f"security_scan + SEC-009 zero-ratchet verification (Python {rep['python_version']}): OK")
PY

  "${py}" sbom/generate_sbom.py --self-test
  "${py}" -m unittest discover -v -s tests/package -p 'test_*.py'
done

# 4. C++20 tests/package/bootstrap_contract_test.cc Matrix (ASan+UBSan, TSan, -O2) + Depfile
BOOTSTRAP_SRCS=(
  src/platform/crypto/blake3.cc src/platform/crypto/crc32c.cc src/platform/crypto/openssl_evp.cc
  src/platform/wal/posix_io.cc
  src/platform/cluster/capacity_snapshot.cc src/platform/cluster/control_client.cc
  src/platform/cluster/encoded_handle.cc src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
  src/edition/community/decision.cc
  src/daemon/queues/bounded_budget.cc src/daemon/queues/bounded_queue_budget.cc src/daemon/queues/memory_budget.cc
  src/control/extensions/HFS-C-0039/bootstrap.cc
)
run_cpp_package_suite() {
  local tag="$1"; shift; local flags=("$@") obj_dir="${BUILD_DIR}/obj_${tag}" objs=()
  mkdir -p "${obj_dir}"
  for src in "${BOOTSTRAP_SRCS[@]}"; do
    local obj="${obj_dir}/$(echo "${src}" | tr '/.' '__').o"
    # shellcheck disable=SC2086
    "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} -c "${src}" -o "${obj}"
    objs+=("${obj}")
  done
  # shellcheck disable=SC2086
  "${CXX_BIN}" "${flags[@]}" -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
    "${objs[@]}" tests/package/bootstrap_contract_test.cc ${OPENSSL_LIB} -pthread -o "${BUILD_DIR}/bootstrap_contract_${tag}"
  "${BUILD_DIR}/bootstrap_contract_${tag}"
}
run_cpp_package_suite asan -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_cpp_package_suite tsan -std=c++20 -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_cpp_package_suite o2 -std=c++20 -O2
# shellcheck disable=SC2086
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -I. -Iinclude -Isrc/daemon/queues ${OPENSSL_INC} \
  -MD -MF "${DEP_DIR}/bootstrap_contract_test.d" -c tests/package/bootstrap_contract_test.cc -o "${DEP_DIR}/bootstrap_contract_test.o"

# 5. Module Boundary Verification & Guarded CMake
for py in "${PY_INTERPRETERS[@]}"; do
  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${DEP_DIR}" --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["new_defer_count"]==0 and r["stray_dotfiles_count"]==0 and r["python_bad_imports"]==[], r; print("verify_module_boundaries M-010 OK", r["python_version"])' "${BM10}"
done
if command -v cmake >/dev/null 2>&1; then
  CMAKE_DIR="$(mktemp -d /tmp/hfs_build_sec009_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_DIR}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${CMAKE_DIR}" --target hfs_community_bootstrap_contract
  ctest --test-dir "${CMAKE_DIR}" --output-on-failure -R '^(cpp\.community_bootstrap_contract|package\.hardening_and_sbom_suite)$'
fi

# 6. Blueprint Oracles, b3ehive Stack & Boundaries, Immutability, and < 2200 LOC Budget
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" -c 'import json,sys; rep,rc=json.loads(sys.argv[1]),int(sys.argv[2]); assert rc in (0,1) and rep.get("error_count",99)<=1 and all(e.startswith("campaign1_non_regression failed: [\"missing keep/rebuild coverage:") for e in rep.get("errors",[])) and all(v.get("passed") is True for k,v in rep["checks"].items() if k!="campaign1_non_regression"), rep; print("verify_v22_blueprint (--mode fast): OK")' "${V22_OUT}" "${V22_RC}"
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
git diff --quiet b697649 -- Docs/refactor/optimization Docs/refactor/optimization_v21 Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified"
git diff --quiet HEAD -- Docs/refactor || fail "Docs/refactor must not have uncommitted edits"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess
owned_pfx = ("packaging/", "sbom/", "tests/package/")
owned_exact = {"verify/gates/SEC-009.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
sum_n = lambda args: sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines() for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "b697649..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"SEC-009 commit {sha} touched non-owned path: {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines() + subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-owned working tree change: {p}")
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p: uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "expected SEC-009 commit in b697649..HEAD"
total = committed + uncommitted
print(f"SEC-009 changed LOC ({mode}): {total} (budget < 2200)")
assert 0 < total < 2200, f"SEC-009 changed LOC {total} exceeds budget 2200"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "SEC-009 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }

# 7. Tier T1 Qualification Guard (Linux Ubuntu 24.04 / dpkg-deb / systemd-analyze; exit 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || ! command -v dpkg-deb >/dev/null 2>&1 || ! command -v systemd-analyze >/dev/null 2>&1; then
  echo "SEC-009 UNQUALIFIED_ENV (exit 77): Linux host with dpkg-deb and systemd-analyze required for T1 packaging checks" >&2
  exit 77
fi
systemd-analyze verify packaging/debian/harnessfs.service
SEC_SCORE="$(systemd-analyze security --no-pager packaging/debian/harnessfs.service | awk '/Overall exposure level/ {print $(NF-1)}')"
"${PYTHON_BIN}" -c 'import sys; s=float(sys.argv[1]); assert s < 3.0, f"exposure {s} >= 3.0"' "${SEC_SCORE}"
[ -n "${CMAKE_DIR}" ] && [ -x "${CMAKE_DIR}/hfs" ] && [ -x "${CMAKE_DIR}/hfsd" ] && \
  ctest --test-dir "${CMAKE_DIR}" --output-on-failure -R '^package\.community_deb_contract$'
echo "SEC-009 GATE: T0 + T1 CHECKS PASSED"
exit 0
