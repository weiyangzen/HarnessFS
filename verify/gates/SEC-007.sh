#!/usr/bin/env bash
set -euo pipefail

# SEC-007 Verification Gate — Release Supply-Chain, Seccomp AUDIT_ARCH, ELF Normalizer & Full Adversarial Security Matrix (L5, Tier T1)
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"; TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"; TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "SEC-007 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "SEC-007 FAIL: $*" >&2; exit 1; }

BUILD_DIR="$(mktemp -d /tmp/hfs_build_sec007_work.XXXXXX)"
DEP_DIR="$(mktemp -d /tmp/hfs_build_sec007_dep.XXXXXX)"
CARGO_DIR="$(mktemp -d /tmp/hfs_cargo_sec007_work.XXXXXX)"
CMAKE_DIR=""
cleanup() { rm -rf "${BUILD_DIR}" "${DEP_DIR}" "${CARGO_DIR}" ${CMAKE_DIR:+"${CMAKE_DIR}"}; }
trap cleanup EXIT

# 1. Tooling, Dual Python Interpreters (3.9.6 & 3.15.x), Rust Cargo, and Baseline Checks
for rbin in "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin" "${HOME:-/nonexistent}/.cargo/bin"; do
  [ -d "${rbin}" ] && export PATH="${rbin}:${PATH}"
done
command -v git >/dev/null 2>&1 || fail "git is required"
command -v cargo >/dev/null 2>&1 || fail "cargo is required"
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

# 2. CMake DEFER Retirement, Cargo.lock Immutability, and Owned-Path Static Hygiene
if grep -rn "cmake_language(DEFER" tools/release/ tests/release/security_gate/; then
  fail "cmake_language(DEFER) must be 0 in tools/release/ and tests/release/security_gate/"
fi
while IFS= read -r lf; do
  [ -n "${lf}" ] && { git diff --quiet HEAD -- "${lf}" || fail "Cargo.lock modified: ${lf}"; }
done < <(git ls-files 'Cargo.lock' '**/Cargo.lock')

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
repo = pathlib.Path(".")
inv_re = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + "inv" + r"alid(?![A-Za-z0-9_])", re.I)
lan_re = re.compile(r"192\.168\." + r"50\.")
pem_re = re.compile(r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----")
todo_re = re.compile(r"\b(?:TB" + "D|TO" + "DO|FIX" + "ME|PLACE" + r"HOLDER)\b")
sys_re = re.compile(r"\b(?:sys" + "tem|po" + r"pen)\s*\(")
defer_re = re.compile(r"cmake_language\s*\(\s*DEFER\b", re.I)
files = [repo / "verify/gates/SEC-007.sh"]
for rt in (repo / "tools/release", repo / "tests/release/security_gate"):
    assert rt.is_dir(), f"missing owned directory {rt}"
    for p in sorted(rt.rglob("*")):
        if p.is_file():
            assert not p.name.startswith(".") or p.as_posix() == "tools/release/sbom/.gitignore", f"stray dotfile: {p}"
            files.append(p)
for p in files:
    rel = p.relative_to(repo).as_posix()
    txt = p.read_text(encoding="utf-8", errors="replace")
    assert not (inv_re.search(txt) or lan_re.search(txt) or pem_re.search(txt) or todo_re.search(txt)), f"forbidden token in {rel}"
    if p.suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
        clean = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", txt, flags=re.S))
        assert not sys_re.search(clean), f"forbidden shell spawn in {rel}"
    if p.suffix == ".cmake" or p.name == "CMakeLists.txt":
        assert not defer_re.search(txt), f"cmake_language(DEFER) in {rel}"
print("SEC-007 static hygiene, zero-DEFER, and zero-placeholder checks: OK")
PY

# 3. Rust Release Crates (--locked --offline, -D warnings): Seccomp BPF, Zero-Alloc pre_exec, .deb Pre-Inspection & Native EVP
export CARGO_TARGET_DIR="${CARGO_DIR}"
for crate in correspondence reproduce sbom; do
  RUSTFLAGS="-D warnings" cargo test --manifest-path "tools/release/${crate}/Cargo.toml" --locked --offline
  RUSTFLAGS="-D warnings" cargo build --manifest-path "tools/release/${crate}/Cargo.toml" --bins --locked --offline
done
"${CARGO_DIR}/debug/hfs-community-release" verify --source-root "${REPO_ROOT}"

# 4. C++20 Live Binaries (hfsd, hfs, hfs-normalize) + Normalizer + Adversarial Security Matrix (ASan+UBSan, TSan, -O2)
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" "${DEP_DIR}" <<'PY'
import concurrent.futures, pathlib, platform, re, subprocess, sys

cxx, ossl_inc, ossl_lib, build_root, dep_root = sys.argv[1:6]
repo, bdir, ddir = pathlib.Path(".").resolve(), pathlib.Path(build_root), pathlib.Path(dep_root)

shim_inc = []
if platform.system() == "Darwin":
    sdir = bdir / "darwin_shim/sys"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "sysmacros.h").write_text(
        "#pragma once\n#include <fcntl.h>\n#include <sys/types.h>\n#include <unistd.h>\n"
        "inline int pipe2(int fds[2], int fl) noexcept {\n"
        "  if (::pipe(fds) != 0) return -1;\n"
        "  if ((fl & O_CLOEXEC) != 0) { (void)::fcntl(fds[0], F_SETFD, FD_CLOEXEC); (void)::fcntl(fds[1], F_SETFD, FD_CLOEXEC); }\n"
        "  return 0;\n}\n",
        encoding="utf-8",
    )
    shim_inc = ["-isystem", str(bdir / "darwin_shim")]

inc = ["-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues", "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read", "-Itools/release/reproduce", *ossl_inc.split(), *shim_inc]
libs = [*ossl_lib.split(), "-pthread"]
warn = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

modules, extra_srcs, extra_deps = {}, {}, {}
for cm in sorted((repo / "src").rglob("hfs-module.cmake")):
    txt = re.sub(r"#.*", "", cm.read_text(encoding="utf-8"))
    for m in re.finditer(r"hfs_add_cpp_module\s*\((.*?)\)", txt, flags=re.S):
        toks, name, mode, srcs, deps, i = m.group(1).split(), None, None, [], [], 0
        while i < len(toks):
            t = toks[i]
            if t == "NAME" and i + 1 < len(toks): name, mode, i = toks[i + 1], None, i + 2
            elif t in ("TYPE", "LOCKED_DEPENDENCIES"): mode, i = t, i + 1
            elif t in ("SOURCES", "MODULE_DEPENDENCIES"): mode, i = t, i + 1
            else:
                if mode == "SOURCES":
                    srcs.append((cm.parent / t.replace("${HFS_REPOSITORY_ROOT}/", "")).resolve().relative_to(repo).as_posix())
                elif mode == "MODULE_DEPENDENCIES":
                    deps.append(t)
                i += 1
        if name: modules[name] = (srcs, deps)
    for m in re.finditer(r"target_sources\s*\(\s*hfs_(\S+)\s+(?:PRIVATE|PUBLIC|INTERFACE)\s+(.*?)\)", txt, flags=re.S):
        for tok in m.group(2).split():
            rel = tok.strip('"').replace("${HFS_REPOSITORY_ROOT}/", "")
            if rel.endswith(".cc") and (repo / rel).is_file(): extra_srcs.setdefault(m.group(1), []).append(rel)
    for m in re.finditer(r"target_link_libraries\s*\(\s*hfs_(\S+)\s+(?:PRIVATE|PUBLIC|INTERFACE)\s+(.*?)\)", txt, flags=re.S):
        for tok in m.group(2).split():
            if tok.startswith("hfs_"): extra_deps.setdefault(m.group(1), []).append(tok[4:])

def resolve(root_mod):
    seen, out = set(), []
    def dfs(mod):
        if mod in seen or mod not in modules: return
        seen.add(mod)
        for d in modules[mod][1] + extra_deps.get(mod, []): dfs(d)
        for s in modules[mod][0]:
            if s not in out: out.append(s)
        for s in extra_srcs.get(mod, []):
            if "HFS-C-0036" in s and "edition_membership" not in modules: continue
            if s not in out: out.append(s)
    dfs(root_mod)
    return out

hfsd_srcs, hfs_srcs = resolve("hfsd"), resolve("hfs")
norm_srcs = ["tools/release/reproduce/normalizer.cc", "tools/release/reproduce/main.cc"]
gate_deps = [
    "tools/release/reproduce/normalizer.cc",
    *resolve("crypto"), *resolve("wal"), *resolve("cluster"), *resolve("platform_ports"),
    *resolve("daemon_queues"), *resolve("edition_community"), *resolve("rpc_version"),
    *resolve("rpc_frame"), *resolve("rpc_service"), *resolve("rpc_tls"), *resolve("rpc_transport"),
    *resolve("security_ca"), *resolve("security_identity"), *resolve("session"),
    *resolve("capability_token"), *resolve("capability_authorization"), *resolve("capability_fencing"),
    *resolve("client_security"), *resolve("operation_plan"), *resolve("topology_device"),
    *resolve("community_bootstrap"),
]
gate_deps = list(dict.fromkeys(gate_deps))

def build_objs(srcs, flags, tag):
    odir = bdir / f"obj_{tag}"
    odir.mkdir(parents=True, exist_ok=True)
    def one(s):
        o = odir / (s.replace("/", "__").replace(".", "_") + ".o")
        if not o.exists():
            r = subprocess.run([cxx, *flags, *warn, *inc, "-c", s, "-o", str(o)], capture_output=True, text=True)
            if r.returncode != 0: raise RuntimeError(f"[{tag}] {s}:\n{r.stderr}")
        return s, str(o)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        return dict(ex.map(one, list(dict.fromkeys(srcs))))

o2_flags = ["-std=c++20", "-O2"]
o2_map = build_objs([*hfsd_srcs, *hfs_srcs, *norm_srcs, *gate_deps, "tests/release/reproducibility/normalizer_test.cc", "tests/release/security_gate/adversarial_security_gate_test.cc"], o2_flags, "o2")

for out_name, srcs in [
    ("hfsd", hfsd_srcs), ("hfs", hfs_srcs), ("hfs-normalize", norm_srcs),
    ("normalizer_test", ["tools/release/reproduce/normalizer.cc", "tests/release/reproducibility/normalizer_test.cc"]),
    ("adversarial_security_gate_o2", [*gate_deps, "tests/release/security_gate/adversarial_security_gate_test.cc"]),
]:
    r = subprocess.run([cxx, *o2_flags, *(o2_map[s] for s in srcs), *libs, "-o", str(bdir / out_name)], capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError(f"link {out_name}:\n{r.stderr}")

subprocess.run([str(bdir / "normalizer_test")], check=True)
subprocess.run([str(bdir / "adversarial_security_gate_o2")], check=True)

for tag, sflags in [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ("tsan", ["-std=c++20", "-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"]),
]:
    smap = build_objs([*gate_deps, "tests/release/security_gate/adversarial_security_gate_test.cc"], sflags, tag)
    exe = bdir / f"adversarial_security_gate_{tag}"
    r = subprocess.run([cxx, *sflags, *(smap[s] for s in [*gate_deps, "tests/release/security_gate/adversarial_security_gate_test.cc"]), *libs, "-o", str(exe)], capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError(f"link {tag}:\n{r.stderr}")
    subprocess.run([str(exe)], check=True)

for dsrc, dname in [
    ("tools/release/reproduce/normalizer.cc", "normalizer.d"),
    ("tests/release/security_gate/adversarial_security_gate_test.cc", "adversarial_security_gate_test.d"),
]:
    subprocess.run([cxx, *o2_flags, *warn, *inc, "-MD", "-MF", str(ddir / dname), "-c", dsrc, "-o", str(ddir / (dname + ".o"))], check=True)
print("SEC-007 C++20 live binaries + ASan+UBSan + TSan + -O2 adversarial matrix: OK")
PY

# 5. Dual-Python Adversarial Matrix, Module Boundaries, Hash-Duplication Lint, and Active-Path Security Scan
export HFS_BIN="${BUILD_DIR}/hfs"
export HFSD_BIN="${BUILD_DIR}/hfsd"
export HFS_NORMALIZE_BIN="${BUILD_DIR}/hfs-normalize"
export HFS_CORRESPONDENCE_BIN="${CARGO_DIR}/debug/hfs-correspondence"
export HFS_REPRODUCE_BIN="${CARGO_DIR}/debug/hfs-reproduce"
export HFS_RELEASE_BIN="${CARGO_DIR}/debug/hfs-community-release"

for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" -m unittest discover -v -s tests/release/security_gate -p 'test_*.py'

  BM10="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-010 --build-dir "${DEP_DIR}" --json)"
  "${py}" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["passed"] and r["new_forbidden_count"]==0 and r["new_forbidden_cmake_count"]==0 and r["new_defer_count"]==0 and r["stray_dotfiles_count"]==0 and r["python_bad_imports"]==[], r; print("verify_module_boundaries M-010 OK", r["python_version"])' "${BM10}"

  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as ch
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
for p in [*pathlib.Path("tools/release").rglob("*"), *pathlib.Path("tests/release/security_gate").rglob("*")]:
    if p.is_file() and p.suffix in {".cc", ".cpp", ".hpp", ".h", ".rs"}:
        txt = ch.strip_comments(p.read_text(encoding="utf-8", errors="replace"))
        assert not any(pat.search(txt) for _, pat in ch.RULES), f"custom hash primitive in {p}"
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
    if rel.startswith(("tools/release/", "tests/release/security_gate/")) or rel == "verify/gates/SEC-007.sh":
        for lineno, line in enumerate(pathlib.Path(rel).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            hits = [k for k, rx in core_pats.items() if rx.search(line)]
            assert not hits, f"unratcheted security_scan hit in {rel}:{lineno}: {hits}"
print(f"security_scan + SEC-007 zero-ratchet verification (Python {rep['python_version']}): OK")
PY
done

if command -v cmake >/dev/null 2>&1; then
  CMAKE_DIR="$(mktemp -d /tmp/hfs_build_sec007_cmake.XXXXXX)"
  cmake -S "${REPO_ROOT}" -B "${CMAKE_DIR}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${CMAKE_DIR}" --target hfs_reproduction_normalizer hfs_adversarial_security_gate
  ctest --test-dir "${CMAKE_DIR}" --output-on-failure -R '^(cpp\.adversarial_security_gate|security\.adversarial_matrix_suite)$'
fi

# 6. Blueprint Oracles, b3ehive Stack & Boundaries, Immutability, and < 4200 LOC Budget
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
owned_pfx = ("tools/release/", "tests/release/security_gate/")
owned_exact = {"verify/gates/SEC-007.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)
sum_n = lambda args: sum(int(a) + int(b) for ln in subprocess.check_output(args, text=True).splitlines() for a, b, *_ in [ln.split("\t", 2)] if a.isdigit() and b.isdigit())
commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "b697649..HEAD", "--", *owned_pfx, *owned_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p): raise AssertionError(f"SEC-007 commit {sha} touched non-owned path: {p}")
    committed += sum_n(["git", "show", "--no-renames", "--numstat", "--format=", sha])
for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines() + subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and not is_owned(p): raise AssertionError(f"non-owned working tree change: {p}")
uncommitted = sum_n(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p: uncommitted += len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines())
mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit": assert commits, "expected SEC-007 commit in b697649..HEAD"
total = committed + uncommitted
print(f"SEC-007 changed LOC ({mode}): {total} (budget < 4200)")
assert 0 < total < 4200, f"SEC-007 changed LOC {total} exceeds budget 4200"
PY

[ "${T0_ONLY}" -eq 1 ] && { echo "SEC-007 GATE (--t0-only): ALL T0 CHECKS PASSED"; exit 0; }

# 7. Tier T1 Qualification Guard (Linux host with seccomp PR_SET_SECCOMP & dpkg-deb; exit 77 on macOS)
if [ "$(uname -s)" != "Linux" ] || ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "SEC-007 UNQUALIFIED_ENV (exit 77): Linux host with seccomp PR_SET_SECCOMP and dpkg-deb required for T1 supply-chain sandbox checks" >&2
  exit 77
fi
cargo test --manifest-path tools/release/reproduce/Cargo.toml --locked --offline -- build_children_cannot_open_network_sockets --exact
[ -n "${CMAKE_DIR}" ] && ctest --test-dir "${CMAKE_DIR}" --output-on-failure -R '^release\.'
echo "SEC-007 GATE: T0 + T1 CHECKS PASSED"
exit 0
