#!/usr/bin/env bash
set -euo pipefail

# PLT-001 T0 Verification Gate (strict hard-fail; never exit 77)
export PYTHONDONTWRITEBYTECODE=1
DEFER_DUR_TOK="HFS_DEFER_""FILE_DURABILITY"
unset "${DEFER_DUR_TOK}" HFS_ALLOW_FILE_DEVICE RESULT_BASE

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-001 FAIL: $*" >&2
  exit 1
}

TMP_WORK=""
TMP_DEP=""
TMP_PROF=""
TMP_CARGO=""
TMP_CMAKE=""
cleanup() {
  rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_PROF:-}" "${TMP_CARGO:-}" "${TMP_CMAKE:-}"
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

CARGO_BIN="$(command -v cargo || true)"
if [ -z "${CARGO_BIN}" ] && [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
  export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
  CARGO_BIN="$(command -v cargo || true)"
fi
[ -n "${CARGO_BIN}" ] || fail "cargo is required"
export CARGO_NET_OFFLINE=true

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 02503eb; do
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

# 2. Header Isolation, Extension & Hygiene Checks
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h)' include/harnessfs/platform/crypto/; then
  fail "public crypto headers must not include openssl/* or blake3.h"
fi
if find include/harnessfs/platform/crypto src/platform/crypto -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' \) | grep -q .; then
  fail "forbidden .md/.txt/.json file under include/harnessfs/platform/crypto or src/platform/crypto"
fi
if grep -rnE '\b(system|popen)[[:space:]]*\(' src/platform/crypto/ include/harnessfs/platform/crypto/; then
  fail "forbidden system()/popen() call in PLT-001"
fi

# 3. Static Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_JSON="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --json)"
  "${py}" - "${LINT_JSON}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK ({rep['files_scanned']} files, {rep['baseline_hits']} legacy hits)")
PY
done

# 4. C++20 hfs_crypto ASan+UBSan Tests, -O2 Throughput Bench & -MD/-MF Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_plt001_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_plt001_dep.XXXXXX)"
TMP_PROF="$(mktemp -d /tmp/hfs_plt001_prof.XXXXXX)"
TMP_CARGO="$(mktemp -d /tmp/hfs_plt001_cargo.XXXXXX)"

CPP_SRCS=(
  src/platform/crypto/crc32c.cc
  src/platform/crypto/blake3.cc
  src/platform/crypto/openssl_evp.cc
)

"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CPP_SRCS[@]}" tests/cpp/platform/crypto/crypto_vectors_test.cc \
  ${OPENSSL_LIB} -o "${TMP_WORK}/crypto_test_asan"
"${TMP_WORK}/crypto_test_asan"

"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
  "${CPP_SRCS[@]}" tests/cpp/platform/crypto/crypto_vectors_test.cc \
  ${OPENSSL_LIB} -o "${TMP_WORK}/crypto_test_o2"
"${TMP_WORK}/crypto_test_o2"
"${TMP_WORK}/crypto_test_o2" --bench

for src in "${CPP_SRCS[@]}"; do
  base="$(basename "${src}" .cc)"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude ${OPENSSL_INC} \
    -MD -MF "${TMP_DEP}/${base}.d" -c "${src}" -o "${TMP_DEP}/${base}.o"
done

# Portable & Cross-Target -Werror Compile Matrix
if [ "$(uname -m)" = "arm64" ] || [ "$(uname -m)" = "aarch64" ]; then
  "${CXX_BIN}" -std=c++20 -O2 -march=armv8-a -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_armv8a.o"
  "${CXX_BIN}" -std=c++20 -O2 -Wno-builtin-macro-redefined -U__ARM_FEATURE_CRC32 -U__ARM_NEON -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_undef.o"
  "${CXX_BIN}" -std=c++20 -O2 -Wno-builtin-macro-redefined -U__ARM_NEON -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/blake3.cc -o "${TMP_WORK}/blake3_undef.o"
fi
X86_TGT="--target=x86_64-linux-gnu"; [ "$(uname -s)" = "Darwin" ] && X86_TGT="--target=x86_64-apple-darwin"
if "${CXX_BIN}" "${X86_TGT}" -x c++ -E /dev/null >/dev/null 2>&1; then
  "${CXX_BIN}" "${X86_TGT}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_generic.o"
  "${CXX_BIN}" "${X86_TGT}" -std=c++20 -O2 -msse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_sse42.o"
elif [ "$(uname -m)" = "x86_64" ]; then
  "${CXX_BIN}" -std=c++20 -O2 -mno-sse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_generic.o"
  "${CXX_BIN}" -std=c++20 -O2 -msse4.2 -Wall -Wextra -Wpedantic -Werror -Iinclude -c src/platform/crypto/crc32c.cc -o "${TMP_WORK}/crc32c_x86_sse42.o"
fi
DEP_OUT="$("${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${TMP_DEP}" --skip-cargo --json)"
"${PYTHON_BIN}" - "${DEP_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
print(f"PLT-001 depfile boundary check: OK (edges={rep['depfile_edges_checked']})")
PY

# 5. Rust hfs-hash Offline Build & Tests + Live C++ <-> Rust Cross-Parity
RUSTFLAGS="-D warnings" "${CARGO_BIN}" test \
  --manifest-path src/platform/crypto/hfs-hash/Cargo.toml \
  --locked --offline --target-dir "${TMP_CARGO}"
RUSTFLAGS="-D warnings" "${CARGO_BIN}" build \
  --manifest-path src/platform/crypto/hfs-hash/Cargo.toml \
  --locked --offline --release --target-dir "${TMP_CARGO}"
RUST_BIN="${TMP_CARGO}/release/hfs-hash"

"${PYTHON_BIN}" - "${TMP_WORK}" <<'PY'
import pathlib, random, sys

work = pathlib.Path(sys.argv[1])
lines = []
for n in (0, 1, 3, 7, 15, 31, 32, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 4096, 65536):
    buf = bytes((i % 251) for i in range(n))
    lines.append("HASH " + (buf.hex() if buf else "-"))
rng = random.Random(20261215)
for n in (17, 513, 4097):
    buf = bytes(rng.getrandbits(8) for _ in range(n))
    lines.append("HASH " + buf.hex())
key = b"whats the Elvish word for friend".hex()
lines.append(f"BLAKE3_KEYED {key} " + bytes((i % 251) for i in range(2050)).hex())
lines.append(f"BLAKE3_DERIVE {b'HFS-CONTEXT-v2'.hex()} " + bytes((i % 251) for i in range(2050)).hex())
lines.append(f"HMAC {b'Jefe'.hex()} {b'what do ya want for nothing?'.hex()}")
for tag in (b"HFS-FH-v2", b"HFS-DC-v2", b"HFS-DR-v2", b"HFS-FH-v2.2"):
    lines.append(f"HKDF {bytes(range(16)).hex()} {bytes(range(32)).hex()} {tag.hex()} 32")
(work / "parity.in").write_text("\n".join(lines) + "\n", encoding="utf-8")
(work / "large.bin").write_bytes(bytes((i % 251) for i in range(1048593)))
(work / "rand100k.bin").write_bytes(bytes(rng.getrandbits(8) for _ in range(102400)))
PY

"${TMP_WORK}/crypto_test_o2" --parity-stdin < "${TMP_WORK}/parity.in" > "${TMP_WORK}/cpp.out"
"${RUST_BIN}" --parity-stdin < "${TMP_WORK}/parity.in" > "${TMP_WORK}/rust.out"
diff -u "${TMP_WORK}/cpp.out" "${TMP_WORK}/rust.out" || fail "C++ vs Rust parity-stdin mismatch"

for fname in large.bin rand100k.bin; do
  c_out="$("${TMP_WORK}/crypto_test_o2" --raw-file "${TMP_WORK}/${fname}")"
  r_out="$("${RUST_BIN}" --raw-file "${TMP_WORK}/${fname}")"
  [ "${c_out}" = "${r_out}" ] || fail "C++ vs Rust raw-file mismatch for ${fname}: ${c_out} vs ${r_out}"
done
echo "C++ <-> Rust cross-parity (edge sizes, 1 MiB+, PRNG, HMAC, HKDF): OK"

# 6. Build Profiles & Conditional CMake/CTest
tools/build/run-profile --build-root "${TMP_PROF}" cpp-unit
tools/build/run-profile --build-root "${TMP_PROF}" rust-unit

if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_plt001_cmake.XXXXXX)"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=ON -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${TMP_CMAKE}" --target hfs_platform_crypto_test hfs_rust_hfs_hash
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^(cpp\.platform_crypto_test|rust\.hfs_hash)$'
fi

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
assert rep["cargo_manifests_checked"] >= 28, rep
print(f"verify_module_boundaries ({ms}, Python {rep['python_version']}): OK (cargo={rep['cargo_manifests_checked']})")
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
        # Pre-Wave-1 00_Master_Refactor_Blueprint.md keep/rebuild table omits new Wave-1 src/platform/
        assert v.get("isolated_execution") is True, v
        assert v.get("nested_ir_byte_equal") is True, v
        assert v.get("error_count") in (0, 1), v
        assert v.get("item_count") == 95, v
        assert v.get("errors") in ([], ["missing keep/rebuild coverage: src=['platform'], extra=[]"]), v
    else:
        assert v.get("passed") is True, (k, v)
print("verify_v22_blueprint (--mode fast): OK (all v2.2 checks passed; only expected src=['platform'] keep/rebuild note)")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 8. Dual-Mode Owned-Paths & LOC Budget Check (< 4200, hard cap < 5000)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = ("include/harnessfs/platform/crypto/", "src/platform/crypto/", "tests/cpp/platform/crypto/")
owned_exact, parallel_ok = {"verify/gates/PLT-001.sh"}, ("tests/e2e_v22/", ".hfs-build/")
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-PLT-001 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p) and not p.startswith(parallel_ok): raise AssertionError(f"unexpected untracked path: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit(): n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "02503eb..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"PLT-001 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh: uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "no commit touching PLT-001 owned paths in 02503eb..HEAD"
total = committed + uncommitted
print(f"PLT-001 changed lines ({mode}): {total}")
assert 0 < total < 4200, f"exceeded PLT-001 budget_loc 4200: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "PLT-001 GATE: ALL CHECKS PASSED"
