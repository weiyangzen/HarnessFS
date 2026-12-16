#!/usr/bin/env bash
set -euo pipefail

# PERF-002 Verification Gate (T0 checks + T1 Linux FUSE passthrough / io_uring gate; default exits 77 on macOS)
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
      echo "PERF-002 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PERF-002 FAIL: $*" >&2
  exit 1
}

TMP_WORK="" TMP_DEP="" TMP_NEG="" TMP_CMAKE="" TMP_T1=""
cleanup() { rm -rf "${TMP_WORK:-}" "${TMP_DEP:-}" "${TMP_NEG:-}" "${TMP_CMAKE:-}" "${TMP_T1:-}"; }
trap cleanup EXIT

# 1. T0 Tool & Ancestor Checks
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

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC=()
OPENSSL_LIB=(-lcrypto)
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/evp.h" ] || fail "OpenSSL 3 evp.h missing"
  OPENSSL_INC=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
fi

for sha in b697649 2534fef 79102f5 588debc; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

# 2. Header Isolation, Hygiene, Consolidation & Unowned Immutability
[ ! -e "src/client/fast_path_dispatch" ] || fail "HFS-C-0042/0043/0044 must be consolidated out of src/client/fast_path_dispatch/"

LEAF_HDR_RE='#[[:space:]]*include[[:space:]]*[<"]harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|raid|control|extensions|daemon|cli)/'
OWNED_CODE_DIRS=(
  src/client/passthrough
  src/client/io_uring
)
OWNED_ALL_DIRS=(
  src/client/passthrough
  src/client/io_uring
  tests/cpp/client/passthrough
  tests/cpp/client/io_uring
)

grep -rnE "${LEAF_HDR_RE}" "${OWNED_CODE_DIRS[@]}" && fail "forbidden sibling-leaf include in PERF-002"
grep -rnE 'src/daemon/queues|memory_budget\.hpp|buffer_pool\.hpp' "${OWNED_CODE_DIRS[@]}" && fail "forbidden daemon queues include in PERF-002 sources"
grep -rnE 'HFS-C-004[234]|fast_path_dispatch' "${OWNED_ALL_DIRS[@]}" && fail "stale HFS-C-0042/0043/0044 or fast_path_dispatch reference"
find "${OWNED_ALL_DIRS[@]}" -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q . && fail "forbidden non-code/dotfile"
grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' \
  src/client/passthrough/hfs-module.cmake \
  src/client/io_uring/hfs-module.cmake \
  tests/cpp/client/passthrough/hfs-module.cmake \
  tests/cpp/client/io_uring/hfs-module.cmake && fail "forbidden cmake_language(DEFER)"

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_INV="\.in""valid([^a-zA-Z_]|$)"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_IP="192\.168\.50\."
TOK_PH="(TB""D|TO""DO|FIX""ME|PLACE""HOLDER)"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_IP}"; do
  grep -rnE "${pat}" "${OWNED_ALL_DIRS[@]}" verify/gates/PERF-002.sh && fail "forbidden token '${pat}'"
done
grep -rnwE "${TOK_PH}" "${OWNED_ALL_DIRS[@]}" verify/gates/PERF-002.sh && fail "forbidden placeholder token"

git diff --quiet 588debc -- \
  include/harnessfs/ \
  src/client/mount/ \
  src/client/core/ \
  src/client/namespace_ops/ \
  src/client/hedged_read/ \
  src/client/locking/ \
  src/client/statfs/ \
  src/client/supervisor/ \
  tests/cpp/client/core/ \
  tests/cpp/client/mount/ \
  tests/cpp/client/hedged_read/ \
  tests/cpp/client/locking/ \
  tests/cpp/client/statfs/ \
  tests/cpp/client/supervisor/ || fail "unowned client headers/sources/tests modified"

"${PYTHON_BIN}" - <<'PY'
import pathlib, re

repo = pathlib.Path(".").resolve()
pt_cc = (repo / "src/client/passthrough/passthrough.cc").read_text(encoding="utf-8")
pt_hpp = (repo / "src/client/passthrough/passthrough.hpp").read_text(encoding="utf-8")
ur_cc = (repo / "src/client/io_uring/io_uring.cc").read_text(encoding="utf-8")
ur_hpp = (repo / "src/client/io_uring/io_uring.hpp").read_text(encoding="utf-8")

for forbidden in ("dlopen(", "<dlfcn.h>", "setenv(", "unsetenv(", "putenv(",
                  "FUSE_URING_ENABLE", "<list>", "std::list"):
    assert forbidden not in pt_cc and forbidden not in pt_hpp, f"forbidden in passthrough: {forbidden}"
    assert forbidden not in ur_cc and forbidden not in ur_hpp, f"forbidden in io_uring: {forbidden}"

for req in ("FUSE_DEV_IOC_BACKING_OPEN", "FUSE_DEV_IOC_BACKING_CLOSE",
            "fuse_passthrough_open", "lower_bound", "O_NOFOLLOW", "Blake3Hasher",
            "passthrough=off:kernel<6.9", "passthrough=off:no_cap_sys_admin"):
    assert req in pt_cc, f"missing required token in passthrough.cc: {req}"

for req in ("std::memset(sqe_raw, 0, sqe_stride)", "std::memcpy", "IORING_SETUP_SQE128",
            "new (std::nothrow)", "kFuseCapIoUring", "io_uring=off:kernel<6.14",
            "io_uring=off:eperm", "io_uring=off:enosys"):
    assert req in ur_cc, f"missing required token in io_uring.cc: {req}"

assert "memset(sqe, 0, sizeof" not in ur_cc and "reinterpret_cast<std::uint64_t*>(sqe->cmd)" not in ur_cc

linux_hdr_re = re.compile(r"#\s*include\s*[<\"](?:sys/epoll\.h|liburing\.h|sys/eventfd\.h|sys/syscall\.h|sys/ioctl\.h|fuse3/|linux/)")
for d in ("src/client/passthrough", "src/client/io_uring",
          "tests/cpp/client/passthrough", "tests/cpp/client/io_uring"):
    for p in (repo / d).rglob("*"):
        if p.is_file() and p.suffix in {".hpp", ".cc", ".h", ".cpp"}:
            txt = p.read_text(encoding="utf-8")
            if linux_hdr_re.search(txt):
                assert "__linux__" in txt, f"unguarded Linux header in {p}"

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = (repo / "verify/gates/PERF-002.sh").read_text(encoding="utf-8").splitlines()
guards = [i for i, ln in enumerate(sh_lines) if ln.strip() == 'if [ "${T0_ONLY}" -eq 1 ]; then']
assert len(guards) == 1, f"expected unique T0_ONLY guard, got {guards}"
for i, ln in enumerate(sh_lines[:guards[0]]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"active 77 before T0_ONLY guard at line {i+1}"
assert sum(1 for ln in sh_lines if pat_77.search(ln.split("#", 1)[0])) == 1, "expected exactly 1 active T1 exit 77"

for d in ("tests/cpp/client/passthrough", "tests/cpp/client/io_uring"):
    for p in (repo / d).rglob("*"):
        if p.is_file() and p.suffix in {".cc", ".cpp", ".hpp", ".h"}:
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat_77.search(txt), f"active 77 in {p}"
print("PERF-002 static, consolidation & boundary invariants: OK")
PY

# 3. Hash-Duplication Lint across all Python 3 interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"hash-duplication lint (Python {rep['python_version']}): OK (violations=0)")
PY
done

# 4. C++20 Multi-Profile Compile & Test Matrix (ASan+UBSan, TSan, -O2) + Depfiles
TMP_WORK="$(mktemp -d /tmp/hfs_build_perf002_work.XXXXXX)"
TMP_DEP="$(mktemp -d /tmp/hfs_build_perf002_dep.XXXXXX)"
TMP_NEG="$(mktemp -d /tmp/hfs_build_perf002_neg.XXXXXX)"

CORE_SRCS=(src/client/core/core.cc src/client/core/model.cc)
MOUNT_SRCS=(src/client/mount/mount.cc)
CRYPTO_SRCS=(src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc)
PT_DEPS=("${CRYPTO_SRCS[@]}" src/platform/ports/port_types.cc src/daemon/queues/memory_budget.cc)

run_profile() {
  local tag="$1"; shift
  local flags=("$@")

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}" \
    -Iinclude -Isrc/client/passthrough -Isrc/daemon/queues \
    "${PT_DEPS[@]}" "${CORE_SRCS[@]}" src/client/passthrough/passthrough.cc \
    tests/cpp/client/passthrough/passthrough_contract_test.cc \
    "${OPENSSL_LIB[@]}" -lpthread -o "${TMP_WORK}/passthrough_contract_${tag}"
  "${TMP_WORK}/passthrough_contract_${tag}"

  "${CXX_BIN}" -std=c++20 "${flags[@]}" -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -Isrc/client/io_uring \
    "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" src/client/io_uring/io_uring.cc \
    tests/cpp/client/io_uring/io_uring_contract_test.cc \
    -lpthread -o "${TMP_WORK}/io_uring_contract_${tag}"
  "${TMP_WORK}/io_uring_contract_${tag}"
}

run_profile "asan" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
run_profile "tsan" -O1 -g -fsanitize=thread -fno-omit-frame-pointer
run_profile "o2" -O2

# Depfiles for all PERF-002 headers and sources + negative synthetic depfile check
for hdr in src/client/passthrough/passthrough.hpp src/client/io_uring/io_uring.hpp; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -I"$(dirname "${hdr}")" -x c++ -fsyntax-only \
    -MD -MF "${TMP_DEP}/hdr_$(basename "${hdr}" .hpp).d" "${hdr}"
done
for src in src/client/passthrough/passthrough.cc src/client/io_uring/io_uring.cc; do
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -I"$(dirname "${src}")" \
    -MD -MF "${TMP_DEP}/$(basename "${src}" .cc).d" \
    -c "${src}" -o "${TMP_DEP}/$(basename "${src}" .cc).o"
done

for py in "${PY_INTERPRETERS[@]}"; do
  DEP_OUT="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_DEP}" --skip-cargo --json)" || true
  "${py}" - "${DEP_OUT}" <<'PY'
import ast, json, sys
rep = json.loads(sys.argv[1])
assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
for err in rep.get("errors", []):
    if ": [" in err:
        for it in ast.literal_eval(err.split(": ", 1)[1]):
            assert it.get("src_node") != "perf#PERF-002", it
    else:
        assert "perf#PERF-002" not in err, err
print(f"PERF-002 M-030 depfile boundary audit (Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']})")
PY
done

cat > "${TMP_NEG}/bad_leaf.d" <<EOF
${TMP_NEG}/bad_leaf.o: ${REPO_ROOT}/src/client/passthrough/passthrough.cc \\
  ${REPO_ROOT}/include/harnessfs/security/ca/ca.hpp
EOF
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-030 --build-dir "${TMP_NEG}" --skip-cargo --json >/dev/null 2>&1; then
  fail "synthetic illegal leaf->leaf depfile was not rejected"
fi
echo "PERF-002 negative depfile rejection check: OK"

# 5. Conditional CMake / CTest
if command -v cmake >/dev/null 2>&1; then
  TMP_CMAKE="$(mktemp -d /tmp/hfs_build_perf002_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${TMP_CMAKE}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON
  cmake --build "${TMP_CMAKE}" --target \
    hfs_client_passthrough hfs_client_io_uring \
    hfs_client_passthrough_contract hfs_client_io_uring_contract
  ctest --test-dir "${TMP_CMAKE}" --output-on-failure -R '^cpp\.client_(passthrough|io_uring)_contract$'
fi

# 6. Security Scan, Blueprint Oracle, b3ehive & Immutability
for py in "${PY_INTERPRETERS[@]}"; do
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

# 7. Dual-Mode Owned-Paths & LOC Budget Check (< 4500 budget_loc, < 5000 hard cap)
"${PYTHON_BIN}" - <<'PY'
import subprocess

owned_pfx = (
    "src/client/passthrough/",
    "src/client/io_uring/",
    "src/client/fast_path_dispatch/",
    "tests/cpp/client/passthrough/",
    "tests/cpp/client/io_uring/",
)
owned_exact = {"verify/gates/PERF-002.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(
    ["git", "log", "--format=%H", "588debc..HEAD", "--", *owned_pfx, *owned_exact],
    text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"PERF-002 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
total = committed + uncommitted
print(f"PERF-002 changed lines ({mode}): {total}")
assert 0 < total < 4500, f"exceeded PERF-002 budget_loc 4500: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PERF-002 T0 GATE: ALL CHECKS PASSED"
  exit 0
fi

# 8. T1 Linux 6.9+/6.14+ FUSE Passthrough & io_uring Gate (honest exit 77 on macOS / unqualified host)
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/fuse ] || ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exact-version=3.18.2 fuse3 >/dev/null 2>&1; then
  T1_OK=0
else
  KREL="$(uname -r 2>/dev/null || echo 0.0.0)"
  CAP_EFF_HEX="$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || echo 0)"
  if ! "${PYTHON_BIN}" - "${KREL}" "${CAP_EFF_HEX}" <<'PY'; then
import re, sys
m = re.match(r"^(\d+)\.(\d+)", sys.argv[1])
kmaj, kmin = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
cap_ok = (int(sys.argv[2], 16) & (1 << 21)) != 0
sys.exit(0 if ((kmaj, kmin) >= (6, 9) and cap_ok) else 1)
PY
    T1_OK=0
  fi
fi
if [ "${T1_OK}" -ne 1 ]; then
  echo "PERF-002: UNQUALIFIED_ENV: Linux 6.8+/6.14+ FUSE passthrough / io_uring required"
  exit 77
fi

TMP_T1="$(mktemp -d /tmp/hfs_build_perf002_t1.XXXXXX)"
read -r -a FUSE_CFLAGS <<< "$(pkg-config --cflags fuse3)"
read -r -a FUSE_LIBS <<< "$(pkg-config --libs fuse3)"
cat > "${TMP_T1}/perf002_linux_t1_probe.cc" <<'CPP'
#include "passthrough.hpp"
#include "io_uring.hpp"
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <unistd.h>

int main() {
  namespace pt = harnessfs::client::passthrough;
  namespace ur = harnessfs::client::io_uring;

  const auto pt_caps = pt::probe_passthrough_capabilities();
  const auto pt_sel = pt::select_passthrough_mode(pt_caps, true);
  if (!pt_sel.enabled) {
    std::cerr << "T1 Tier-B passthrough probe not enabled: " << pt_sel.status_reason << '\n';
    return 1;
  }
  const int dev_fd = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
  if (dev_fd < 0) return 1;
  char tmpl[] = "/tmp/hfs_t1_backing_XXXXXX";
  const int bfd = ::mkstemp(tmpl);
  if (bfd < 0) { (void)::close(dev_fd); return 1; }
  (void)::write(bfd, "tier-b", 6);
  (void)::close(bfd);
  auto gen = pt::make_generation({1, 1, 1}, tmpl);
  ::unlink(tmpl);
  if (!gen) { (void)::close(dev_fd); return 1; }
  pt::GenerationStore store;
  if (store.publish(std::move(gen.value()))) { (void)::close(dev_fd); return 1; }
  auto opened = store.open_passthrough({1, 1, 1}, dev_fd);
  store.clear();
  (void)::close(dev_fd);
  if (!opened || !opened.value().fopen_passthrough || opened.value().backing_id == 0) {
    std::cerr << "T1 FUSE_DEV_IOC_BACKING_OPEN failed\n";
    return 1;
  }

  const auto ur_caps = ur::probe_capabilities();
  if (ur_caps.kernel >= ur::KernelVersion{6, 14, 0}) {
    auto [ring, err] = ur::Ring::open(8);
    if (!ring || err != 0) {
      std::cerr << "T1 Linux >= 6.14 Ring::open failed: errno=" << err << '\n';
      return 1;
    }
  }
  std::cout << "PERF-002 T1 kernel passthrough/io_uring probe: OK\n";
  return 0;
}
CPP
"${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror "${FUSE_CFLAGS[@]}" \
  "${OPENSSL_INC[@]+"${OPENSSL_INC[@]}"}" \
  -Iinclude -Isrc/client/passthrough -Isrc/client/io_uring \
  "${CRYPTO_SRCS[@]}" src/platform/ports/port_types.cc \
  "${CORE_SRCS[@]}" "${MOUNT_SRCS[@]}" \
  src/client/passthrough/passthrough.cc src/client/io_uring/io_uring.cc \
  "${TMP_T1}/perf002_linux_t1_probe.cc" "${FUSE_LIBS[@]}" "${OPENSSL_LIB[@]}" -lpthread -o "${TMP_T1}/t1_probe"
"${TMP_T1}/t1_probe"

echo "PERF-002 T1 GATE: ALL CHECKS PASSED"
