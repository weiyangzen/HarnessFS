#!/usr/bin/env bash
set -euo pipefail

# PLT-013 Verification Gate — Wave-6 0x0E3F Feature Lattice, v2.2 Binary Codecs & W6 DI Ports (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "PLT-013 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "PLT-013 FAIL: $*" >&2; exit 1; }

BUILD_DIR="/tmp/hfs_build_plt013"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/bin" "${BUILD_DIR}/dep" "${BUILD_DIR}/cmake"

command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"
PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "${PYTHON_BIN}"; do
  if [ -x "${cand}" ]; then
    dup=0; for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done
CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"
B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC_ARGS=(); OPENSSL_LIB_ARGS=(-lcrypto); CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
fi

FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/platform/wal/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/format/w6/ include/harnessfs/platform/ports/w6/; then
  fail "forbidden leaf/private/openssl/wal include in PLT-013 headers"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"]harnessfs/platform/ports/' include/harnessfs/format/w6/; then
  fail "include/harnessfs/format/w6/ must not include platform/ports/"
fi
if find include/harnessfs/format/w6 include/harnessfs/platform/ports/w6 tests/cpp/platform/w6_wire -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under format/w6, ports/w6, or w6_wire"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' tests/cpp/platform/w6_wire/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in PLT-013 module manifest"
fi

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"; TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" include/harnessfs/format/w6/ include/harnessfs/platform/ports/w6/ schemas/w6/ tests/cpp/platform/w6_wire/ verify/gates/PLT-013.sh; then
    fail "forbidden token matched '${pat}' in PLT-013 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/PLT-013.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in PLT-013.sh"
for p in pathlib.Path("tests/cpp/platform/w6_wire").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
assert pathlib.Path("schemas/w6/golden-vectors.v22.schema.json").is_file()
PY

PLATFORM_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/cluster/encoded_handle.cc src/platform/cluster/capacity_snapshot.cc
  src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc
  src/platform/cluster/control_client.cc src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
)
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC_ARGS[@]}" -DHFS_REPO_ROOT_DIR="\"${REPO_ROOT}\"" \
  "${PLATFORM_SRCS[@]}" tests/cpp/platform/w6_wire/w6_wire_and_ports_test.cc \
  "${OPENSSL_LIB_ARGS[@]}" -pthread -o "${BUILD_DIR}/bin/w6_wire_test_asan"
"${BUILD_DIR}/bin/w6_wire_test_asan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude "${OPENSSL_INC_ARGS[@]}" \
  -DHFS_REPO_ROOT_DIR="\"${REPO_ROOT}\"" "${PLATFORM_SRCS[@]}" tests/cpp/platform/w6_wire/w6_wire_and_ports_test.cc \
  "${OPENSSL_LIB_ARGS[@]}" -pthread -o "${BUILD_DIR}/bin/w6_wire_test_o2"
"${BUILD_DIR}/bin/w6_wire_test_o2"
GOLDEN_LIVE="$("${BUILD_DIR}/bin/w6_wire_test_o2" --print-golden)"

for hdr in include/harnessfs/format/w6/*.hpp include/harnessfs/platform/ports/w6/*.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/$(basename "${hdr}" .hpp).d" "${hdr}"
done

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_w6_wire_test
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.w6_wire_test$'
fi

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" - "${REPO_ROOT}" "${GOLDEN_LIVE}" <<'PY'
import json, pathlib, sys
root, live = pathlib.Path(sys.argv[1]), json.loads(sys.argv[2])
w6_schemas = sorted((root / "schemas/w6").glob("*.json"))
assert len(w6_schemas) == 10, f"expected 10 schemas/w6/*.json files, found {len(w6_schemas)}"
by_name = {}
for sf in sorted((root / "schemas").rglob("*.json")):
    doc = json.loads(sf.read_text(encoding="utf-8"))
    assert doc.get("$schema", "").startswith("https://json-schema.org/") and doc.get("$id", "").startswith("https://harnessfs."), sf
    assert doc.get("type") == "object" and doc.get("additionalProperties") is False, sf
    if sf.parent == root / "schemas/w6":
        assert isinstance(doc.get("x-harnessfs-binary"), dict), sf
        by_name[sf.name] = doc
assert by_name["hfgp.v21.schema.json"]["x-harnessfs-binary"]["fixedBaseBytes"] == 320
assert by_name["hfgp.v21.schema.json"]["x-harnessfs-binary"]["physicalLayoutRetireExtBytes"] == 56
assert by_name["hfgp.v21.schema.json"]["x-harnessfs-binary"]["quorumCertHeaderBytes"] == 200
assert by_name["hfgp.v21.schema.json"]["x-harnessfs-binary"]["quorumCertEntryBytes"] == 81
assert by_name["hfpr.v22.schema.json"]["x-harnessfs-binary"]["payloadBytes"] == 36
assert by_name["hfpx.v22.schema.json"]["x-harnessfs-binary"]["payloadBytes"] == 368
assert by_name["hfwr.v22.schema.json"]["x-harnessfs-binary"]["payloadBytes"] == 260
assert by_name["hfwr.v22.schema.json"]["x-harnessfs-binary"]["version"]["current"] == [2, 2]
assert by_name["hfpt.v22.schema.json"]["x-harnessfs-binary"]["payloadBytes"] == 400
assert by_name["certified-root-txn.v22.schema.json"]["x-harnessfs-binary"]["headerBytes"] == 312
assert by_name["hfev.v21.schema.json"]["x-harnessfs-binary"]["unsignedSeq0Bytes"] == 229
assert by_name["hfev.v21.schema.json"]["x-harnessfs-binary"]["unsignedSeqNBytes"] == 261
assert by_name["hfev.v21.schema.json"]["x-harnessfs-binary"]["originClusterUuidOffset"] == [4, 20]
assert by_name["golden-vectors.v22.schema.json"]["x-harnessfs-golden-vectors"] == live
print(f"schemas/w6 JSON & golden-vector parity (Python {sys.version.split()[0]}): OK ({len(w6_schemas)} w6 schemas)")
PY
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)" || true
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
m10 = json.loads(sys.argv[1])
w6_hits = [v for v in m10.get("violations", []) if v.get("file", "").startswith(("include/harnessfs/format/w6/", "include/harnessfs/platform/ports/w6/"))]
assert not w6_hits, f"PLT-013 hash-duplication violations: {w6_hits}"
print(f"check_no_hash_duplication --milestone M-010 (Python {m10['python_version']}): OK (PLT-013 hits=0, total={m10['violations_count']})")
PY
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  BOUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${DEP_OUT}" "${BOUT}" <<'PY'
import json, sys
dep_rep, rep = json.loads(sys.argv[1]), json.loads(sys.argv[2])
for r in (dep_rep, rep):
    assert r["passed"] is True and r["new_forbidden_count"] == 0 and r["new_forbidden_cmake_count"] == 0 and r["unowned_src_include_count"] == 0 and r["bad_extensions_count"] == 0, r
assert dep_rep["depfile_edges_checked"] > 0, dep_rep
print(f"verify_module_boundaries (Python {rep['python_version']}): OK (depfile_edges={dep_rep['depfile_edges_checked']})")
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

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("include/harnessfs/format/w6/", "include/harnessfs/platform/ports/w6/", "schemas/w6/", "tests/cpp/platform/w6_wire/")
owned_exact = {"verify/gates/PLT-013.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-PLT-013 tracked path modified: {p}")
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
        if p and not is_owned(p): raise AssertionError(f"PLT-013 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching PLT-013 owned paths"
total = committed + uncommitted
print(f"PLT-013 changed lines ({mode}): {total}")
assert 0 < total < 4300, f"exceeded PLT-013 budget_loc 4300: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-013 GATE: ALL CHECKS PASSED"
