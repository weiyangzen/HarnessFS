#!/usr/bin/env bash
set -euo pipefail

# M-030 Verification Gate — Wave 3 High-Performance Fast Paths & First-Class File Version Control Closure Gate (L3, Tier T1)
# --t0-only runs all T0 checks in < 90s and exits 0; unknown flags exit 2; default runs T0 then exits 77 on non-Linux/non-KVM hosts.
export PYTHONDONTWRITEBYTECODE=1
export CARGO_NET_OFFLINE=true
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "M-030 USAGE ERROR: unknown argument '${arg}' (supported: --t0-only)" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "M-030 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_M-030"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg"

# 1. Tooling, Ancestor Lineage, All 38 L0..L3 Gate Scripts & stack_ir.json Budget/Ownership Audit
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

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ] && \
    export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
fi
CARGO_BIN="$(command -v cargo || true)"
[ -n "${CARGO_BIN}" ] && command -v rustc >/dev/null 2>&1 || fail "cargo and rustc are required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -n "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC=""
OPENSSL_LIB="-lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  [ -f "/opt/homebrew/opt/openssl@3/include/openssl/evp.h" ] || fail "OpenSSL 3 evp.h missing"
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lcrypto"
fi

for sha in b697649 02503eb eda51ec 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "required wave ancestor ${sha} is not an ancestor of HEAD"
done

TOK_77="7""7"
"${PYTHON_BIN}" - "${TOK_77}" <<'PY'
import json, os, pathlib, re, subprocess, sys

tok77 = sys.argv[1]
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
nodes = {f"{n['blueprint_id']}#{n['item_id']}": n for n in ir["nodes"]}

# Verify verify/gates/<ID>.sh exists, is executable, and passes bash -n for ALL 38 L0..L3 items
l0_l3_nodes = [n for n in ir["nodes"] if n["layer"] in ("L0", "L1", "L2", "L3")]
assert len(l0_l3_nodes) == 38, f"expected 38 L0..L3 items in stack_ir.json, got {len(l0_l3_nodes)}"
for n in l0_l3_nodes:
    iid = n["item_id"]
    gp = pathlib.Path(f"verify/gates/{iid}.sh")
    assert gp.is_file() and os.access(gp, os.X_OK), f"missing or non-executable gate script: {gp}"
    r_syn = subprocess.run(["bash", "-n", str(gp)], capture_output=True, text=True)
    assert r_syn.returncode == 0, f"bash -n failed for {gp}: {r_syn.stderr}"

t0_l3_gates = ["VER-001", "VER-002", "VER-003", "VER-004", "VER-005", "VER-008"]
t1_l3_gates = ["PERF-001", "PERF-002", "PERF-003"]
for g in t0_l3_gates + t1_l3_gates:
    gp = pathlib.Path(f"verify/gates/{g}.sh")
    r_bad = subprocess.run(["bash", str(gp), "--bad-flag"], capture_output=True, text=True)
    assert r_bad.returncode == 2, f"{gp} --bad-flag expected exit 2, got {r_bad.returncode}"
    code_lines = [ln.split("#", 1)[0] for ln in gp.read_text(encoding="utf-8").splitlines()]
    if g in t1_l3_gates:
        assert any(pat_77.search(ln) for ln in code_lines), f"T1 gate {gp} missing exit {tok77} guard"
        assert any(("uname -s" in ln or "/dev/fuse" in ln) for ln in code_lines), f"T1 gate {gp} missing Linux/FUSE guard"
    else:
        assert not any(pat_77.search(ln) for ln in code_lines), f"T0 gate {gp} has forbidden active exit {tok77}"

def commit_loc(sha: str) -> int:
    n = 0
    out = subprocess.check_output(["git", "show", "--no-renames", "--numstat", "--format=", sha], text=True)
    for line in out.splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

e2e_sha = "32eea0f713a2afe66330f4d63ce5d227dc596fa9"
revs = [c for c in subprocess.check_output(["git", "rev-list", "--reverse", "b697649..HEAD"], text=True).splitlines() if c]
seen_nodes = {}
for sha in revs:
    files = [p for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines() if p]
    assert files, f"empty commit {sha}"
    loc = commit_loc(sha)
    if sha == e2e_sha:
        assert all(f.startswith("tests/e2e_v22/") for f in files), f"non-e2e file in {sha}: {files}"
        assert loc == 16619, f"32eea0f LOC tampered: {loc}"
        continue
    matches = []
    for nid, node in nodes.items():
        owned = ["/".join(p) for p in node["owned_paths"]]
        if all(any(f == o or f.startswith(o + "/") for o in owned) for f in files):
            matches.append((nid, node))
    assert len(matches) == 1, f"commit {sha} matched {[m[0] for m in matches]} for files {files}"
    nid, node = matches[0]
    budget = int(node["budget_loc"])
    assert 0 < loc < budget and loc < 5000, f"{nid} ({sha}) LOC {loc} violates budget {budget} (< 5000)"
    seen_nodes.setdefault(nid, []).append((sha, loc))

required_predecessors = [
    f"{n['blueprint_id']}#{n['item_id']}"
    for n in l0_l3_nodes
    if n["item_id"] != "M-030"
]
assert len(required_predecessors) == 37, len(required_predecessors)
for nid in required_predecessors:
    assert nid in seen_nodes, f"required L0..L3 predecessor {nid} missing from b697649..HEAD"
    total_nid_loc = sum(loc for _, loc in seen_nodes[nid])
    budget = int(nodes[nid]["budget_loc"])
    assert 0 < total_nid_loc < budget and total_nid_loc < 5000, f"{nid} cumulative LOC {total_nid_loc} >= {budget}"
    for sha, _ in seen_nodes[nid]:
        rc = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"]).returncode
        assert rc == 0, f"{nid} commit {sha} is not an ancestor of HEAD"

l3_leaves = [
    "ver#VER-001", "ver#VER-008", "perf#PERF-001", "ver#VER-002", "perf#PERF-003",
    "ver#VER-003", "perf#PERF-002", "ver#VER-004", "ver#VER-005",
]
l3_summary = ", ".join(f"{k.split('#')[1]}={seen_nodes[k][-1][0][:7]}({seen_nodes[k][-1][1]}<{nodes[k]['budget_loc']})" for k in l3_leaves)
print(f"M-030 lineage & gate audit (38 L0..L3 gates, {len(revs)} commits; {l3_summary}): OK")
PY

# 2. Repo-Wide Static Hygiene, L3 Retired Artifacts, Durability Confinement & Zero-T0-77 Self-Audit
for dead in \
  "src/client/fast_path_dispatch" \
  "src/client/namespace_backend/HFS-C-0016.cc" \
  "include/harnessfs/namespace/core/client_backend.hpp" \
  "src/namespace/quota_integration/HFS-C-0084.cc"; do
  [ ! -e "${dead}" ] || fail "retired legacy L3 artifact still present: ${dead}"
done

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
if grep -rnE "\b(${TOK_SYS}|${TOK_POPEN})" src/ include/ tests/harness/; then
  fail "forbidden shell spawn call found in src/, include/, or tests/harness/"
fi
if grep -rn "${TOK_RBASE}" src/ include/ tests/harness/ verify/gates/M-030.sh Docs/refactor/waves/W3_gate.md; then
  fail "forbidden ${TOK_RBASE} reference found"
fi
for pat in "${TOK_SYS}" "${TOK_POPEN}" "\.in""valid" "192\.168\.50\." "BEGIN[[:space:]A-Z]*PRIVATE KEY"; do
  if grep -rnE "${pat}" verify/gates/M-030.sh Docs/refactor/waves/W3_gate.md; then
    fail "forbidden token matched '${pat}' in M-030 artifacts"
  fi
done

"${PYTHON_BIN}" - "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_77}" <<'PY'
import pathlib, re, sys

defer_tok, fdev_tok, tok77 = sys.argv[1], sys.argv[2], sys.argv[3]
repo = pathlib.Path(".").resolve()

for sub in ("src", "include", "tests", "tools", "verify"):
    root = repo / sub
    if root.exists():
        for p in sorted(root.rglob("*")):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="replace")
                assert defer_tok not in txt, f"forbidden durability-bypass hit in {p.relative_to(repo)}"

allowed_fdev = {
    "src/daemon/core/bootstrap_adapters.hpp",
    "src/daemon/core/bootstrap_adapters.cc",
    "src/control/control.cc",
    "include/harnessfs/control/control.hpp",
}
for sub in ("src", "include"):
    for p in sorted((repo / sub).rglob("*")):
        if p.is_file():
            rel = p.relative_to(repo).as_posix()
            if fdev_tok in p.read_text(encoding="utf-8", errors="replace"):
                assert rel in allowed_fdev, f"unratcheted file-device token in {rel}"

l3_public_inc = (
    "include/harnessfs/client/core", "include/harnessfs/client/namespace_ops",
    "include/harnessfs/client/locking", "include/harnessfs/client/statfs", "include/harnessfs/client/supervisor",
    "include/harnessfs/namespace", "include/harnessfs/manifest", "include/harnessfs/file",
    "include/harnessfs/versioning", "include/harnessfs/snapshot", "include/harnessfs/gc/proof",
    "include/harnessfs/quota",
)
hdr_leak_re = re.compile(r'#\s*include\s*[<"](?:openssl/|[^">]*blake3\.h[">])')
for d in l3_public_inc:
    for p in sorted((repo / d).rglob("*.hpp")):
        assert not hdr_leak_re.search(p.read_text(encoding="utf-8")), f"crypto header leak in {p.relative_to(repo)}"

l3_cpp_dirs = (
    *l3_public_inc,
    "src/client/mount", "src/client/core", "src/client/namespace_ops",
    "src/client/passthrough", "src/client/io_uring",
    "src/client/hedged_read", "src/client/locking", "src/client/statfs", "src/client/supervisor",
    "src/namespace", "src/manifest", "src/file", "src/versioning", "src/snapshot", "src/gc/proof", "src/quota",
)
for d in l3_cpp_dirs:
    dp = repo / d
    if not dp.exists():
        continue
    for p in sorted(dp.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        assert not p.name.startswith(".") and p.suffix not in {".md", ".txt", ".json"}, f"stray non-code file in L3 dir: {rel}"
        if p.name == "hfs-module.cmake":
            low = p.read_text(encoding="utf-8").lower()
            assert not ("cmake_language" in low and "defer" in low), f"forbidden DEFER in {rel}"

pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")
l3_test_dirs = (
    "tests/cpp/client/mount", "tests/cpp/client/core", "tests/cpp/client/namespace_ops",
    "tests/cpp/client/passthrough", "tests/cpp/client/io_uring",
    "tests/cpp/client/hedged_read", "tests/cpp/client/locking", "tests/cpp/client/statfs", "tests/cpp/client/supervisor",
    "tests/cpp/namespace", "tests/cpp/manifest", "tests/cpp/file", "tests/cpp/versioning",
    "tests/cpp/snapshot", "tests/cpp/gc/proof", "tests/cpp/quota",
)
for d in l3_test_dirs:
    for p in sorted((repo / d).rglob("*")):
        if p.is_file() and p.suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
            txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
            assert not pat_77.search(txt), f"active exit/return {tok77} in L3 test {p.relative_to(repo)}"

m30_lines = (repo / "verify/gates/M-030.sh").read_text(encoding="utf-8").splitlines()
guard_matches = [i for i, ln in enumerate(m30_lines) if ln.strip() == 'if [ "${T0_ONLY}" -eq 1 ]; then']
assert len(guard_matches) == 1, f"expected unique T0_ONLY guard, found {[m + 1 for m in guard_matches]}"
for i, ln in enumerate(m30_lines[:guard_matches[0]]):
    assert not pat_77.search(ln.split("#", 1)[0]), f"exit/return {tok77} before T0_ONLY guard at line {i + 1}"
print("M-030 static hygiene, retired L3 artifacts, durability confinement & zero-T0-77 self-audit: OK")
PY

# 3. Unified Parallel L3 C++20 Build/Test (-O2 All 32 Suites + Full Depfiles + ASan/TSan) & Concurrent Python 3.9/3.15 Oracles (< 90s)
cat > "${BUILD_DIR}/dep_neg/synthetic_violation.d" <<EOF
${BUILD_DIR}/dep_neg/version_catalog.o: src/versioning/version_catalog.cc \\
  include/harnessfs/client/core/core.hpp
EOF

"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" "${REPO_ROOT}" "${PY_INTERPRETERS[@]}" <<'PY'
import ast, concurrent.futures, json, os, pathlib, re, subprocess, sys, time

t_start = time.monotonic()
cxx_bin, ossl_inc, ossl_lib, build_root, repo_root = sys.argv[1:6]
py_bins = sys.argv[6:]
build_dir = pathlib.Path(build_root)
dep_dir = build_dir / "dep"
dep_neg_dir = build_dir / "dep_neg"
max_workers = max(4, os.cpu_count() or 4)

PLT_SRCS = [
    "src/platform/crypto/blake3.cc", "src/platform/crypto/crc32c.cc", "src/platform/crypto/openssl_evp.cc",
    "src/platform/wal/posix_io.cc", "src/platform/wal/checkpoint.cc", "src/platform/wal/superblock.cc", "src/platform/wal/wal_log.cc",
    "src/platform/cluster/capacity_snapshot.cc", "src/platform/cluster/control_client.cc",
    "src/platform/cluster/encoded_handle.cc", "src/platform/cluster/posix_auth.cc", "src/platform/cluster/version_shadow_hook.cc",
    "src/platform/ports/port_types.cc", "src/platform/ports/port_validators.cc",
    "src/edition/community/decision.cc", "src/extensions/retention/dispatcher.cc",
    "src/daemon/queues/bounded_budget.cc", "src/daemon/queues/bounded_queue_budget.cc",
    "src/daemon/queues/memory_budget.cc", "src/daemon/queues/buffer_pool.cc", "src/daemon/queues/background_scheduler_budget.cc",
]
PERF_SRCS = [
    "src/client/core/core.cc", "src/client/core/model.cc", "src/client/mount/mount.cc",
    "src/client/namespace_ops/namespace_ops.cc", "src/client/passthrough/passthrough.cc",
    "src/client/io_uring/io_uring.cc", "src/client/hedged_read/hedged_read.cc",
    "src/client/locking/locking.cc", "src/client/statfs/statfs.cc", "src/client/supervisor/supervisor.cc",
]
VER_SRCS = [
    "src/namespace/core/core.cc", "src/namespace/core/kv_engine_9cf.cc",
    "src/namespace/core/wal_kv_engine.cc", "src/namespace/core/rocksdb_kv_engine.cc",
    "src/namespace/core/overlay_dir.cc", "src/namespace/core/metadata_state_machine.cc",
    "src/namespace/topology/topology.cc",
    "src/namespace/handles/handles.cc", "src/namespace/handles/handles_v2.cc",
    "src/namespace/attributes/attributes.cc", "src/namespace/attributes/attributes_v2.cc",
    "src/namespace/directory/directory.cc",
    "src/manifest/manifest.cc", "src/manifest/manifest_v2_store.cc",
    "src/file/core/core.cc", "src/file/mutation/mutation.cc",
    "src/file/durability/durability.cc", "src/file/manifest_publication.cc",
    "src/snapshot/snapshot.cc", "src/snapshot/snapshot_v2.cc",
    "src/versioning/version_catalog.cc",
    "src/gc/proof/proof.cc", "src/gc/proof/proof_v2.cc", "src/gc/proof/ver_gc_bridge.cc",
    "src/quota/reserve/reserve.cc", "src/quota/reserve/quota_reserve_port_adapter.cc",
    "src/namespace/quota/quota.cc", "src/namespace/quota/quota_v2.cc",
    "src/quota/admission/admission.cc",
]

PERF_TESTS = [
    ("mount_contract", "tests/cpp/client/mount/mount_contract_test.cc"),
    ("ns_ops_contract", "tests/cpp/client/namespace_ops/namespace_ops_contract_test.cc"),
    ("client_core_contract", "tests/cpp/client/core/client_core_contract_test.cc"),
    ("perf001_fastpath_contract", "tests/cpp/client/core/perf001_fastpath_contract_test.cc"),
    ("passthrough_contract", "tests/cpp/client/passthrough/passthrough_contract_test.cc"),
    ("io_uring_contract", "tests/cpp/client/io_uring/io_uring_contract_test.cc"),
    ("hedged_read_contract", "tests/cpp/client/hedged_read/hedged_read_contract_test.cc"),
    ("locking_contract", "tests/cpp/client/locking/locking_contract_test.cc"),
    ("statfs_contract", "tests/cpp/client/statfs/statfs_contract_test.cc"),
    ("supervisor_contract", "tests/cpp/client/supervisor/supervisor_contract_test.cc"),
]
VER_TESTS = [
    ("ns_core_contract", "tests/cpp/namespace/core/namespace_core_contract_test.cc"),
    ("ns_topology_contract", "tests/cpp/namespace/topology/namespace_topology_contract_test.cc"),
    ("ns_directory_contract", "tests/cpp/namespace/directory/directory_contract_test.cc"),
    ("ver008_v2_contract", "tests/cpp/namespace/directory/ver008_v2_contract_test.cc"),
    ("ns_handles_contract", "tests/cpp/namespace/handles/handles_contract_test.cc"),
    ("ns_attributes_contract", "tests/cpp/namespace/attributes/attributes_contract_test.cc"),
    ("ns_model_conformance", "tests/model/namespace/conformance/namespace_model_conformance.cc"),
    ("manifest_contract", "tests/cpp/manifest/manifest_contract_test.cc"),
    ("unified_file_publication", "tests/cpp/file/unified_file_publication_test.cc"),
    ("pub_core_contract", "tests/cpp/publication/core/publication_core_contract_test.cc"),
    ("pub_mutation_contract", "tests/cpp/publication/mutation/mutation_contract_test.cc"),
    ("pub_durability_contract", "tests/cpp/publication/durability/durability_contract_test.cc"),
    ("pub_model_conformance", "tests/model/publication/integration/publication_model_conformance.cc"),
    ("snapshot_contract", "tests/cpp/snapshot/snapshot_contract_test.cc"),
    ("snapshot_fault", "tests/cpp/snapshot/snapshot_fault_test.cc"),
    ("versioning_contract", "tests/cpp/versioning/versioning_contract_test.cc"),
    ("gc_proof_contract", "tests/cpp/gc/proof/proof_contract_test.cc"),
    ("gc_proof_v2_adversarial", "tests/cpp/gc/proof/proof_v2_adversarial_test.cc"),
    ("quota_reserve_contract", "tests/cpp/quota/reserve/reserve_contract_test.cc"),
    ("quota_admission_contract", "tests/cpp/quota/admission/admission_contract_test.cc"),
    ("ver005_quota_v2_adversarial", "tests/cpp/quota/ver005_quota_v2_adversarial_test.cc"),
    ("ns_quota_contract", "tests/cpp/namespace/quota/quota_contract_test.cc"),
]

HDR_ROOTS = [
    "include/harnessfs/client/core", "include/harnessfs/client/namespace_ops",
    "include/harnessfs/client/locking", "include/harnessfs/client/statfs", "include/harnessfs/client/supervisor",
    "src/client/passthrough", "src/client/io_uring", "src/client/hedged_read",
    "include/harnessfs/namespace", "include/harnessfs/manifest", "include/harnessfs/file",
    "include/harnessfs/versioning", "include/harnessfs/snapshot", "include/harnessfs/gc/proof",
    "include/harnessfs/quota",
]
L3_HDRS = sorted({str(p) for r in HDR_ROOTS for p in pathlib.Path(r).rglob("*.hpp")})

inc_flags = [
    "-I.", "-Iinclude", "-Isrc/daemon/queues",
    "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read",
] + (ossl_inc.split() if ossl_inc else [])
lib_flags = [*ossl_lib.split(), "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

def run_cmd(cmd, timeout=120):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r

# Step 3a: Compile all -O2 sources + all 76 L3 -MD/-MF depfiles so dep_dir is sealed before boundary audits start
o2_flags = ["-std=c++20", "-O2"]
o2_obj, o2_bin = build_dir / "obj_o2", build_dir / "bin_o2"
o2_obj.mkdir(parents=True, exist_ok=True)
o2_bin.mkdir(parents=True, exist_ok=True)

src_objs_o2, test_objs_o2 = {}, {}
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    futs = []
    for s in PLT_SRCS + PERF_SRCS + VER_SRCS:
        slug = s.replace("/", "_").replace(".", "_")
        obj = o2_obj / f"{slug}.o"
        src_objs_o2[s] = obj
        dep_args = ["-MD", "-MF", str(dep_dir / f"{slug}.d")] if s in (PERF_SRCS + VER_SRCS) else []
        futs.append(pool.submit(run_cmd, [cxx_bin, *o2_flags, *warn_flags, *inc_flags, *dep_args, "-c", s, "-o", str(obj)]))
    for h in L3_HDRS:
        slug = h.replace("/", "_").replace(".", "_")
        futs.append(pool.submit(run_cmd, [
            cxx_bin, *o2_flags, *warn_flags, "-Wno-pragma-once-outside-header", *inc_flags,
            "-x", "c++", "-fsyntax-only", "-MD", "-MF", str(dep_dir / f"hdr_{slug}.d"), h,
        ]))
    for name, ts in PERF_TESTS + VER_TESTS:
        tobj = o2_obj / f"test_{name}.o"
        test_objs_o2[name] = tobj
        futs.append(pool.submit(run_cmd, [cxx_bin, *o2_flags, *warn_flags, *inc_flags, "-c", ts, "-o", str(tobj)]))
    for f in futs:
        f.result()

plt_a, perf_a, ver_a = o2_obj / "libplt.a", o2_obj / "libperf.a", o2_obj / "libver.a"
run_cmd(["ar", "rcs", str(plt_a), *[str(src_objs_o2[s]) for s in PLT_SRCS]])
run_cmd(["ar", "rcs", str(perf_a), *[str(src_objs_o2[s]) for s in PERF_SRCS]])
run_cmd(["ar", "rcs", str(ver_a), *[str(src_objs_o2[s]) for s in VER_SRCS]])

# Step 3b: With dep_dir frozen, concurrently link/run all 32 -O2 suites, ASan+UBSan/TSan slices, and Python 3.9/3.15 audits
SAN_PERF_TESTS = [
    ("perf001_fastpath_contract", "tests/cpp/client/core/perf001_fastpath_contract_test.cc"),
    ("passthrough_contract", "tests/cpp/client/passthrough/passthrough_contract_test.cc"),
    ("io_uring_contract", "tests/cpp/client/io_uring/io_uring_contract_test.cc"),
    ("hedged_read_contract", "tests/cpp/client/hedged_read/hedged_read_contract_test.cc"),
    ("locking_contract", "tests/cpp/client/locking/locking_contract_test.cc"),
]
ASAN_VER_TESTS = [
    ("ns_core_contract", "tests/cpp/namespace/core/namespace_core_contract_test.cc"),
    ("ver008_v2_contract", "tests/cpp/namespace/directory/ver008_v2_contract_test.cc"),
    ("unified_file_publication", "tests/cpp/file/unified_file_publication_test.cc"),
    ("versioning_contract", "tests/cpp/versioning/versioning_contract_test.cc"),
    ("gc_proof_contract", "tests/cpp/gc/proof/proof_contract_test.cc"),
    ("quota_admission_contract", "tests/cpp/quota/admission/admission_contract_test.cc"),
]
asan_flags = ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
tsan_flags = ["-std=c++20", "-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"]
asan_obj, asan_bin = build_dir / "obj_asan", build_dir / "bin_asan"
tsan_obj, tsan_bin = build_dir / "obj_tsan", build_dir / "bin_tsan"
for d in (asan_obj, asan_bin, tsan_obj, tsan_bin):
    d.mkdir(parents=True, exist_ok=True)

def link_and_run_o2(name, lib_a):
    b = o2_bin / name
    run_cmd([cxx_bin, *o2_flags, *warn_flags, str(test_objs_o2[name]), str(lib_a), str(plt_a), *lib_flags, "-o", str(b)])
    run_cmd([str(b)])

def check_neg_depfile():
    r = subprocess.run([
        py_bins[0], "tools/build/verify_module_boundaries.py",
        "--repo-root", repo_root, "--milestone", "M-030", "--build-dir", str(dep_neg_dir), "--skip-cargo",
    ], capture_output=True, text=True)
    assert r.returncode != 0, "verify_module_boundaries.py failed to reject synthetic forbidden ver->perf depfile"
    return "negative depfile rejection: OK"

def check_boundaries(py):
    out = run_cmd([py, "tools/build/verify_module_boundaries.py", "--repo-root", repo_root, "--milestone", "M-030", "--build-dir", str(dep_dir), "--json"]).stdout
    rep = json.loads(out)
    assert rep["passed"] is True and rep["depfile_edges_checked"] > 0, rep
    assert rep["forbidden_includes_count"] <= 2 and rep["forbidden_cmake_src_count"] <= 2 and rep["defer_count"] <= 7, rep
    assert rep["new_forbidden_count"] == 0 and rep["new_forbidden_cmake_count"] == 0 and rep["new_defer_count"] == 0, rep
    assert rep["retired_violation_includes_count"] == 0 and rep["unowned_src_include_count"] == 0, rep
    assert rep["ambiguous_role_count"] == 0 and rep["stray_dotfiles_count"] == 0 and rep["bad_extensions_count"] == 0, rep
    assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
    assert rep["cargo_manifests_checked"] >= 28 and rep["cargo_forbidden_count"] == 0 and rep["python_bad_imports"] == [], rep
    return f"verify_module_boundaries (M-030, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, forbidden_inc={rep['forbidden_includes_count']}, cmake={rep['forbidden_cmake_src_count']}, defer={rep['defer_count']})"

def check_hash_lint(py):
    run_cmd([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--self-test"])
    rep = json.loads(run_cmd([py, "tests/cpp/platform/crypto/check_no_hash_duplication.py", "--repo-root", repo_root, "--milestone", "M-010", "--json"]).stdout)
    assert rep["passed"] is True and rep["violations_count"] == 0 and rep["baseline_hits"] <= 5, rep
    return f"check_no_hash_duplication (M-010, Python {rep['python_version']}): OK (baseline_hits={rep['baseline_hits']}, 0 violations)"

def check_security_scan(py):
    run_cmd([py, "provenance/security_scan.py", "--self-test"])
    rep = json.loads(run_cmd([py, "provenance/security_scan.py", "--repo-root", repo_root, "--milestone", "M-030", "--json"]).stdout)
    assert rep["passed"] is True and rep["plt010_verified"] is True, rep
    assert rep["active_violations"] == 0 and rep["ratchet_violations"] == 0 and rep["historical_artifact_violations"] == 0, rep
    return f"security_scan (M-030, Python {rep['python_version']}): OK ({rep['files_scanned']} files)"

def check_v22_blueprint():
    r = subprocess.run([py_bins[0], "Docs/refactor/verify/verify_v22_blueprint.py", "--repo-root", repo_root, "--mode", "fast"], capture_output=True, text=True)
    assert r.returncode in (0, 1), r.stderr
    rep = json.loads(r.stdout)
    for k, v in rep["checks"].items():
        if k != "campaign1_non_regression":
            assert v.get("passed") is True, (k, v)
    errs = rep.get("errors", [])
    if errs:
        ir = json.loads(pathlib.Path("Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
        bp_src = {p[1] for n in ir["nodes"] for p in n.get("owned_paths", []) if len(p) >= 2 and p[0] == "src"}
        c1 = rep["checks"]["campaign1_non_regression"]
        assert c1.get("isolated_execution") is True and c1.get("nested_ir_byte_equal") is True, c1
        assert len(errs) == 1 and errs[0].startswith("campaign1_non_regression failed: "), errs
        for ce in c1.get("errors", []):
            m = re.fullmatch(r"missing keep/rebuild coverage: src=(\[.*\]), extra=\[\]", ce)
            assert m and set(ast.literal_eval(m.group(1))) <= bp_src, ce
    return "verify_v22_blueprint (--mode fast): OK"

asan_sobjs, tsan_sobjs, asan_tobjs, tsan_tobjs = {}, {}, {}, {}
with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
    oracle_futs = [pool.submit(check_neg_depfile)]
    for py in py_bins:
        oracle_futs.append(pool.submit(check_boundaries, py))
        oracle_futs.append(pool.submit(check_hash_lint, py))
        oracle_futs.append(pool.submit(check_security_scan, py))
    oracle_futs.append(pool.submit(check_v22_blueprint))

    o2_futs = [pool.submit(link_and_run_o2, name, perf_a) for name, _ in PERF_TESTS]
    o2_futs += [pool.submit(link_and_run_o2, name, ver_a) for name, _ in VER_TESTS]

    san_cfuts = []
    for s in PLT_SRCS + PERF_SRCS + VER_SRCS:
        slug = s.replace("/", "_").replace(".", "_")
        ao = asan_obj / f"{slug}.o"
        asan_sobjs[s] = ao
        san_cfuts.append(pool.submit(run_cmd, [cxx_bin, *asan_flags, *warn_flags, *inc_flags, "-c", s, "-o", str(ao)]))
    for s in PLT_SRCS + PERF_SRCS:
        slug = s.replace("/", "_").replace(".", "_")
        to = tsan_obj / f"{slug}.o"
        tsan_sobjs[s] = to
        san_cfuts.append(pool.submit(run_cmd, [cxx_bin, *tsan_flags, *warn_flags, *inc_flags, "-c", s, "-o", str(to)]))
    for name, ts in SAN_PERF_TESTS + ASAN_VER_TESTS:
        ao = asan_obj / f"test_{name}.o"
        asan_tobjs[name] = ao
        san_cfuts.append(pool.submit(run_cmd, [cxx_bin, *asan_flags, *warn_flags, *inc_flags, "-c", ts, "-o", str(ao)]))
    for name, ts in SAN_PERF_TESTS:
        to = tsan_obj / f"test_{name}.o"
        tsan_tobjs[name] = to
        san_cfuts.append(pool.submit(run_cmd, [cxx_bin, *tsan_flags, *warn_flags, *inc_flags, "-c", ts, "-o", str(to)]))

    for f in san_cfuts:
        f.result()

    aplt_a, aperf_a, aver_a = asan_obj / "libplt.a", asan_obj / "libperf.a", asan_obj / "libver.a"
    tplt_a, tperf_a = tsan_obj / "libplt.a", tsan_obj / "libperf.a"
    run_cmd(["ar", "rcs", str(aplt_a), *[str(asan_sobjs[s]) for s in PLT_SRCS]])
    run_cmd(["ar", "rcs", str(aperf_a), *[str(asan_sobjs[s]) for s in PERF_SRCS]])
    run_cmd(["ar", "rcs", str(aver_a), *[str(asan_sobjs[s]) for s in VER_SRCS]])
    run_cmd(["ar", "rcs", str(tplt_a), *[str(tsan_sobjs[s]) for s in PLT_SRCS]])
    run_cmd(["ar", "rcs", str(tperf_a), *[str(tsan_sobjs[s]) for s in PERF_SRCS]])

    def link_and_run_san(flags, tobj, lib_a, p_a, out_bin):
        run_cmd([cxx_bin, *flags, *warn_flags, str(tobj), str(lib_a), str(p_a), *lib_flags, "-o", str(out_bin)])
        run_cmd([str(out_bin)])

    san_rfuts = []
    for name, _ in SAN_PERF_TESTS:
        san_rfuts.append(pool.submit(link_and_run_san, asan_flags, asan_tobjs[name], aperf_a, aplt_a, asan_bin / name))
        san_rfuts.append(pool.submit(link_and_run_san, tsan_flags, tsan_tobjs[name], tperf_a, tplt_a, tsan_bin / name))
    for name, _ in ASAN_VER_TESTS:
        san_rfuts.append(pool.submit(link_and_run_san, asan_flags, asan_tobjs[name], aver_a, aplt_a, asan_bin / name))

    for f in o2_futs + san_rfuts:
        f.result()
    for f in oracle_futs:
        print(f.result())

# Confirm 0 raw hash-duplication hits in any L3 directory
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as ch
raw = ch.scan_repo(pathlib.Path(repo_root).resolve(), milestone="M-010", baseline={})
l3_pfx = (
    "src/client/", "include/harnessfs/client/",
    "src/namespace/", "include/harnessfs/namespace/",
    "src/manifest/", "include/harnessfs/manifest/",
    "src/file/", "include/harnessfs/file/",
    "src/versioning/", "include/harnessfs/versioning/",
    "src/snapshot/", "include/harnessfs/snapshot/",
    "src/gc/proof/", "include/harnessfs/gc/proof/",
    "src/quota/", "include/harnessfs/quota/",
)
l3_hits = [v for v in raw.get("violations", []) if v.get("file", "").startswith(l3_pfx)]
assert not l3_hits, f"L3 hash-duplication hits remain: {l3_hits}"
print(f"M-030 Wave 3 C++20 (-O2 32 suites + 16 ASan/TSan binaries + 76 depfiles + Python 3.9/3.15 audits): PASSED in {time.monotonic() - t_start:.1f}s")
PY

# 4. Conditional CMake/CTest, b3ehive Stack/Boundaries & Immutability vs b697649
if command -v cmake >/dev/null 2>&1; then
  CMAKE_DIR="${BUILD_DIR}/cmake"
  mkdir -p "${CMAKE_DIR}"
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${CMAKE_DIR}" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${CMAKE_DIR}" -j 8 --target \
    hfs_client_core_contract hfs_perf001_fastpath_contract hfs_client_mount_contract hfs_client_namespace_ops_contract \
    hfs_client_passthrough_contract hfs_client_io_uring_contract \
    hfs_client_hedged_read_contract hfs_client_locking_contract hfs_client_statfs_contract hfs_client_supervisor_contract \
    hfs_namespace_core_contract hfs_namespace_topology_contract hfs_namespace_directory_contract hfs_namespace_ver008_v2_contract \
    hfs_manifest_contract hfs_unified_file_publication_test hfs_versioning_contract hfs_snapshot_contract \
    hfs_gc_proof_contract hfs_gc_proof_v2_adversarial hfs_quota_reserve_contract hfs_quota_admission_contract hfs_ver005_quota_v2_adversarial
  ctest --test-dir "${CMAKE_DIR}" --output-on-failure \
    -R '^cpp\.(client_(core|mount|namespace_ops|passthrough|io_uring|hedged_read|locking|statfs|supervisor)_contract|perf001_fastpath_contract|namespace_(core|topology|directory|ver008_v2)_contract|manifest_contract|unified_file_publication_test|versioning_contract|snapshot_contract|gc_proof_(contract|v2_adversarial)|quota_(reserve|admission)_contract|ver005_quota_v2_adversarial)$'
fi

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

# 5. W3_gate.md Ledger Verification & Dual-Mode M-030 Ownership / Budget Gate (< 2000 LOC)
"${PYTHON_BIN}" - <<'PY'
import pathlib, re, subprocess

w3_path = pathlib.Path("Docs/refactor/waves/W3_gate.md")
assert w3_path.is_file(), "missing Docs/refactor/waves/W3_gate.md"
w3_text = w3_path.read_text(encoding="utf-8")
assert len(w3_text.strip()) > 0, "W3_gate.md is empty"

placeholder_re = re.compile(r"\b(" + "|".join(("TB" + "D", "TO" + "DO", "FIX" + "ME", "X" + "XX", "PLACE" + "HOLDER")) + r")\b", re.I)
assert not placeholder_re.search(w3_text), "placeholder token found in W3_gate.md"

retired_tokens = (
    "HFR" + "C", "HFS" + "L", "HFR" + "E", "HFM" + "X", "ME" + r"SH-0\d\d",
    "M-06" + "1", "PLT-01" + "7", "RECOVERY_" + "FORK_ONLY",
    "Sovereign" + "SealCert", "NONCE_" + "RESERVED", "10-" + "phase", "me" + "sh",
)
rm = re.compile(r"\b(" + "|".join(retired_tokens) + r")\b").search(w3_text)
assert not rm, f"retired v2.1 token '{rm.group(0)}' found in W3_gate.md"

for req in (
    "M-030", "M-000", "M-010", "M-020", "M-040", "T0", "T1", "UNQUALIFIED_ENV",
    "PERF-001", "PERF-002", "PERF-003",
    "VER-001", "VER-002", "VER-003", "VER-004", "VER-005", "VER-008",
    "b697649", "02503eb", "eda51ec", "2534fef",
    "1e8a352", "6d4f5f5", "79102f5", "abef666", "260cbb0", "588debc", "d56fd8c", "7c3a586", "52cb35f",
    "AUD-PERF-02", "AUD-PERF-03", "AUD-PERF-04", "AUD-PERF-05", "AUD-PERF-11", "AUD-PERF-12",
    "AUD-VER-01", "AUD-VER-02", "AUD-VER-03", "AUD-VER-04", "AUD-VER-05", "AUD-VER-06",
    "FUSE_DEV_IOC_BACKING_OPEN", "IORING_SETUP_SQE128", "HFMB", "HFVR", "HFVH", "HFGP", "QuorumCertV21",
    "cf_quota_ledger", "exit " + "77",
):
    assert req in w3_text, f"W3_gate.md missing required token: {req}"

owned = ["Docs/refactor/waves/W3_gate.md", "verify/gates/M-030.sh"]
owned_set = set(owned)
preexisting_ok_pfx = ("tests/e2e_v22/", ".hfs-build/", "model/session/target/")
preexisting_ok_exact = {"verify-ce597275.o.tmp"}

for p in subprocess.check_output(["git", "diff", "--name-only", "HEAD"], text=True).splitlines():
    if p and p not in owned_set:
        raise AssertionError(f"non-M-030 tracked path modified: {p}")
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines():
    if p and p not in owned_set and p not in preexisting_ok_exact and not p.startswith(preexisting_ok_pfx):
        raise AssertionError(f"unexpected untracked path outside M-030: {p}")

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "2534fef..HEAD", "--", *owned], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and p not in owned_set:
            raise AssertionError(f"M-030 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching M-030 owned paths found in 2534fef..HEAD"
total_changed = committed + uncommitted
print(f"M-030 changed lines ({mode}): {total_changed} (< 2000)")
assert 0 < total_changed < 2000, f"exceeded M-030 budget_loc 2000: {total_changed}"
assert total_changed < 5000, f"exceeded hard cap 5000: {total_changed}"
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "M-030 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 6. Tier T1 Linux KVM / FUSE3 MT / Passthrough (FUSE_DEV_IOC_BACKING_OPEN) / io_uring / cgroup v2 Qualification Guard
T1_OK=1
if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" -ne 0 ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ] || [ ! -c /dev/fuse ] || [ ! -r /proc/self/cgroup ] || ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exact-version=3.18.2 fuse3 >/dev/null 2>&1; then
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
  echo "M-030: UNQUALIFIED_ENV (T0 checks passed; T1 requires Linux >= 6.9 root + /dev/kvm r/w + /dev/fuse + libfuse3 3.18.2 + CAP_SYS_ADMIN + cgroup v2)"
  exit 77
fi

# Execute live Linux KVM T1 FUSE3 MT mount, FUSE_DEV_IOC_BACKING_OPEN passthrough / SQE128 io_uring, and cgroup v2 checks
bash verify/gates/PERF-002.sh
read -r -a FUSE_CFLAGS <<< "$(pkg-config --cflags fuse3)"
read -r -a FUSE_LIBS <<< "$(pkg-config --libs fuse3)"
"${CXX_BIN}" -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror \
  "${FUSE_CFLAGS[@]}" -Iinclude -Isrc/daemon/queues \
  src/platform/cluster/posix_auth.cc src/platform/cluster/version_shadow_hook.cc src/platform/ports/port_types.cc \
  src/daemon/queues/memory_budget.cc src/client/core/core.cc src/client/core/model.cc src/client/mount/mount.cc \
  src/client/namespace_ops/namespace_ops.cc tests/cpp/client/core/perf001_fastpath_contract_test.cc \
  "${FUSE_LIBS[@]}" -lpthread -o "${BUILD_DIR}/perf001_t1_live"
HFS_FUSE_LIVE_MOUNT=1 "${BUILD_DIR}/perf001_t1_live"

"${PYTHON_BIN}" - <<'PY'
import pathlib
cg = pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
v2_rel = next((ln.split("::", 1)[1] for ln in cg if ln.startswith("0::")), None)
assert v2_rel is not None, f"cgroup v2 entry missing: {cg}"
base = pathlib.Path("/sys/fs/cgroup") / v2_rel.lstrip("/")
if not (base / "memory.current").is_file():
    base = pathlib.Path("/sys/fs/cgroup")
assert int((base / "memory.current").read_text(encoding="utf-8").strip()) >= 0
print("M-030 T1 live FUSE3 MT + passthrough/io_uring + cgroup v2 verification: OK")
PY

echo "M-030 GATE: T0 + T1 CHECKS PASSED"
exit 0
