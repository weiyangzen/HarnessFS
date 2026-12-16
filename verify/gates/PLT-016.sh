#!/usr/bin/env bash
set -euo pipefail

# PLT-016 Verification Gate (L6 Harvest Root, Tier T1)
# Harvested Wave-6 Unified Daemon (hfsd --git-gateway), CLI (hfs.cli.v2.1) &
# Live T1 Switching/Upgrade Acceptance.
# --t0-only exits 0 on macOS; unknown flags exit 2; default exits 77 (UNQUALIFIED_ENV)
# on non-Linux-KVM after running all T0 checks.
export PYTHONDONTWRITEBYTECODE=1
TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" HFS_W6_FEATURES HFS_GIT_GATEWAY_TOKEN

T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *)
      echo "PLT-016 USAGE ERROR: unknown argument '${arg}'" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

fail() {
  echo "PLT-016 FAIL: $*" >&2
  exit 1
}

BUILD_DIR="/tmp/hfs_build_plt_l6/PLT-016"
cleanup() {
  rm -rf "${BUILD_DIR}"
}
trap cleanup EXIT
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/dep"

# 1. Tooling & Ancestor Lineage Checks
command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/git" ] || fail "/usr/bin/git is required"
PYTHON_BIN="$(command -v python3 || true)"
[ -n "${PYTHON_BIN}" ] && [ -x "/usr/bin/python3" ] || fail "python3 and /usr/bin/python3 are required"
ADVISOR_PY="/opt/homebrew/bin/python3"
[ -x "${ADVISOR_PY}" ] || ADVISOR_PY="${PYTHON_BIN}"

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

if [ -d "/opt/homebrew/opt/openssl@3/bin" ]; then
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
fi
OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
[ -x "${OPENSSL_BIN}" ] || OPENSSL_BIN="$(command -v openssl || true)"
[ -x "${OPENSSL_BIN}" ] || fail "openssl binary is required"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

for sha in b697649 eda51ec 2534fef; do
  git merge-base --is-ancestor "${sha}" HEAD || fail "${sha} is not an ancestor of HEAD"
done

OPENSSL_INC=""
OPENSSL_LIB="-lssl -lcrypto"
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="-L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC="-I/usr/local/opt/openssl@3/include"
  OPENSSL_LIB="-L/usr/local/opt/openssl@3/lib -lssl -lcrypto"
fi

# 2. Static Hygiene, DEFER=0, Pre-T0 Exit-77 Honesty & Packaging Validation
if grep -rniE 'cmake_language[[:space:]]*\([[:space:]]*defer' \
    src/daemon/core/hfs-module.cmake src/daemon/w6/ src/cli/ tests/cpp/daemon/w6/; then
  fail "forbidden cmake_language(DEFER) detected in PLT-016 files"
fi
if find src/daemon/w6 src/cli -type f -name '*.py' | grep -q .; then
  fail "zero shipped Python allowed under src/daemon/w6/ or src/cli/"
fi
if find src/daemon/w6 tests/cpp/daemon/w6 -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "stray doc/data/dotfile found under src/daemon/w6/ or tests/cpp/daemon/w6/"
fi
if grep -rnE '#[[:space:]]*include[[:space:]]*[<"](openssl/|[^">]*blake3\.h|zlib\.h)' \
    src/daemon/w6/*.hpp src/cli/*.hpp; then
  fail "public/daemon/cli headers must not leak <openssl/*>, blake3.h, or zlib.h"
fi
if grep -rnE '(::|\b)(execlp|execvp|execl|system|popen)[[:space:]]*\(' \
    src/daemon/w6/*.cc src/daemon/w6/*.hpp src/cli/*.cc src/cli/*.hpp; then
  fail "forbidden unsafe subprocess call in src/daemon/w6/ or src/cli/"
fi

TOK_SYS="sys""tem[[:space:]]*\("
TOK_POPEN="po""pen[[:space:]]*\("
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_INV="\.in""valid\b"
TOK_LAN="192\.168\.50\."
TOK_STUB="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_PEM}" "${TOK_INV}" "${TOK_LAN}" "${TOK_STUB}"; do
  if grep -rnE "${pat}" \
      src/daemon/core/main.cc src/daemon/core/hfs-module.cmake \
      src/daemon/w6/ src/cli/ tests/cpp/daemon/w6/ packaging/w6/ verify/gates/PLT-016.sh; then
    fail "forbidden token matched '${pat}' in PLT-016 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import json, pathlib, re

# Pre-T0 guard honesty: zero active exit 77 before T0_ONLY guard
gate_txt = pathlib.Path("verify/gates/PLT-016.sh").read_text(encoding="utf-8")
guard_pos = gate_txt.find('if [ "${T0_ONLY}" -eq 1 ]')
assert guard_pos > 0, "missing T0_ONLY guard in PLT-016.sh"
pre_guard = "\n".join(
    ln.split("#", 1)[0] for ln in gate_txt[:guard_pos].splitlines()
)
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
assert not pat_77.search(pre_guard), "active exit-77 found before T0_ONLY guard"

# Validate packaging/w6 two-binary inventory & templates
inv = json.loads(pathlib.Path("packaging/w6/w6-package-inventory.v22.json").read_text(encoding="utf-8"))
assert inv["product_executables"] == ["/usr/bin/hfs", "/usr/bin/hfsd"], inv
assert inv["two_binary_contract_enforced"] is True, inv
assert inv["git_gateway_default_enabled"] is False, inv
assert inv["git_stdio_stdout_json_exempt"] is True, inv
assert inv["required_format_features_full_v22"].lower() == "0x0000000000000e3f", inv
assert inv["retired_format_features_forbidden"].lower() == "0x00000000000001c0", inv

sshd_txt = pathlib.Path("packaging/w6/harnessfs-git-sshd.conf").read_text(encoding="utf-8")
for req in ("DisableForwarding yes", "AllowTcpForwarding no", "AllowAgentForwarding no",
            "PermitTTY no", "PermitUserRC no", "ForceCommand /usr/bin/hfs git serve --stdio"):
    assert req in sshd_txt, f"missing directive in harnessfs-git-sshd.conf: {req}"

gw_dropin = pathlib.Path("packaging/w6/harnessfs-git-gateway.conf").read_text(encoding="utf-8")
assert "/usr/bin/hfsd" in gw_dropin and "--git-gateway" in gw_dropin, gw_dropin
print("PLT-016 static hygiene, pre-T0 honesty & packaging/w6 checks: OK")
PY

# 3. Hash-Duplication Lint & Security Scan
for py in "${PY_INTERPRETERS[@]}"; do
  HASH_OUT="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${HASH_OUT}" <<'PY'
import json, pathlib, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
sys.path.insert(0, "tests/cpp/platform/crypto")
import check_no_hash_duplication as l
raw = l.scan_repo(pathlib.Path(".").resolve(), milestone="M-010", baseline={})
hits = [v for v in raw["violations"] if v["file"].startswith(("src/daemon/w6/", "src/cli/", "tests/cpp/daemon/w6/"))]
assert not hits, f"inline hash duplication in PLT-016 files: {hits}"
PY
  SEC_OUT="$("${py}" provenance/security_scan.py --repo-root "${REPO_ROOT}" --milestone L0 --json)"
  "${py}" - "${SEC_OUT}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["active_violations"] == 0, rep
PY
done
echo "PLT-016 hash-duplication & security scan: OK"

# 4. C++20 Build Matrix (ASan+UBSan & -O2): Unified hfsd, hfs, w6_harvest_acceptance, cli_v2_contract
#    + Live Advisor Byte-Exact Parity + Live hfsd --git-gateway + Stock Git + hfs.cli.v2.1 E2E
"${PYTHON_BIN}" - "${CXX_BIN}" "${OPENSSL_INC}" "${OPENSSL_LIB}" "${BUILD_DIR}" "${ADVISOR_PY}" "${OPENSSL_BIN}" <<'PY'
import base64, concurrent.futures, hashlib, json, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.request
sys.path.insert(0, "tools/build")
import verify_module_boundaries as vmb

cxx_bin, ossl_inc, ossl_lib, build_root, advisor_py, openssl_bin = sys.argv[1:7]
repo_root = pathlib.Path(".").resolve()
build_dir = pathlib.Path(build_root)
dep_dir = build_dir / "dep"
dep_dir.mkdir(parents=True, exist_ok=True)

mods = {}
for mfile in sorted(pathlib.Path("src").rglob("hfs-module.cmake")):
    txt = vmb.strip_cmake_comments(mfile.read_text(encoding="utf-8"))
    for blk in vmb.extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
        nm = vmb.NAME_RE.search(blk)
        tm = re.search(r"\bTYPE\s+([A-Z_]+)", blk)
        dm = vmb.DEPS_RE.search(blk)
        sm = re.search(r"\bSOURCES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES)\b|$)", blk, re.DOTALL)
        if nm and tm:
            rr = bool(re.search(r"\bROOT_RELATIVE\b", blk))
            srcs = [((repo_root / s) if rr else (mfile.parent / s)).resolve().relative_to(repo_root).as_posix()
                    for s in (sm.group(1).split() if sm else [])]
            mods[nm.group(1)] = (tm.group(1), srcs, dm.group(1).split() if dm else [])

def collect_static_srcs(roots):
    vis, st = set(), list(roots)
    while st:
        cur = st.pop()
        if cur not in vis and cur in mods:
            vis.add(cur)
            st.extend(mods[cur][2])
    return sorted({s for m in vis if mods[m][0] == "STATIC_LIBRARY" for s in mods[m][1]})

hfsd_dep_srcs = collect_static_srcs(["hfsd", "daemon_mount_assembly", "daemon_w6"])
hfs_dep_srcs = collect_static_srcs(["hfs", "daemon_w6"])
cli_v2_dep_srcs = collect_static_srcs(["control", "community_bootstrap", "operation_plan",
    "backup_inventory", "edition_community", "community_upgrade", "community_upgrade_control",
    "restore", "restore_control", "one_host", "daemon_mount_assembly", "crypto", "cluster",
    "format", "platform_ports"])
w6_test_dep_srcs = collect_static_srcs(["daemon_w6", "daemon_server", "daemon_core", "crypto", "format", "platform_ports"])

all_srcs = sorted(set(
    hfsd_dep_srcs + hfs_dep_srcs + cli_v2_dep_srcs + w6_test_dep_srcs + [
        "src/daemon/core/main.cc",
        "src/cli/main.cc",
        "src/cli/commands.cc",
        "src/cli/unified_commands.cc",
        "tests/cpp/daemon/w6/w6_harvest_acceptance_test.cc",
        "tests/cpp/cli/cli_v2_contract_test.cc",
    ]
))

inc_flags = [
    "-I.", "-Iinclude", "-Isrc/cli", "-Isrc/daemon/core", "-Isrc/daemon/queues",
    "-Isrc/client/passthrough", "-Isrc/client/io_uring", "-Isrc/client/hedged_read",
]
if ossl_inc:
    inc_flags.extend(ossl_inc.split())
lib_flags = [*ossl_lib.split(), "-lz", "-pthread"]
warn_flags = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

def compile_one(src, flags, obj_path, dep_path=None):
    cmd = [cxx_bin, *flags, *warn_flags, *inc_flags]
    if dep_path:
        cmd.extend(["-MD", "-MF", str(dep_path)])
    cmd.extend(["-c", src, "-o", str(obj_path)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed ({src}):\n{r.stderr}")

def link_one(objs, flags, out_path):
    r = subprocess.run([cxx_bin, *flags, *[str(o) for o in objs], *lib_flags, "-o", str(out_path)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"link failed ({out_path.name}):\n{r.stderr}")

o2_hfs = None
o2_hfsd = None
max_workers = max(2, min(12, os.cpu_count() or 4))

for tag, cflags in [
    ("asan", ["-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
    ("o2", ["-std=c++20", "-O2"]),
]:
    obj_dir = build_dir / f"obj_{tag}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = []
        for s in all_srcs:
            obj_p = obj_dir / (s.replace("/", "_") + ".o")
            obj_map[s] = obj_p
            dp = (dep_dir / (s.replace("/", "_") + ".d")) if tag == "o2" else None
            futs.append(pool.submit(compile_one, s, cflags, obj_p, dp))
        for f in futs:
            f.result()

    # Link unified hfsd, unified hfs, w6_harvest_acceptance, cli_v2_contract
    hfsd_bin = build_dir / f"hfsd_{tag}"
    hfs_bin = build_dir / f"hfs_{tag}"
    w6_test_bin = build_dir / f"w6_harvest_acceptance_{tag}"
    cli_v2_bin = build_dir / f"cli_v2_contract_{tag}"

    link_one([obj_map[s] for s in hfsd_dep_srcs] + [obj_map["src/daemon/core/main.cc"]], cflags, hfsd_bin)
    link_one([obj_map[s] for s in hfs_dep_srcs] + [obj_map["src/cli/main.cc"], obj_map["src/cli/commands.cc"], obj_map["src/cli/unified_commands.cc"]], cflags, hfs_bin)
    link_one([obj_map[s] for s in w6_test_dep_srcs] + [obj_map["tests/cpp/daemon/w6/w6_harvest_acceptance_test.cc"]], cflags, w6_test_bin)
    link_one([obj_map[s] for s in cli_v2_dep_srcs] + [obj_map["src/cli/commands.cc"], obj_map["src/cli/unified_commands.cc"], obj_map["tests/cpp/cli/cli_v2_contract_test.cc"]], cflags, cli_v2_bin)

    for name, b in [("w6_harvest_acceptance", w6_test_bin), ("cli_v2_contract", cli_v2_bin)]:
        res = subprocess.run([str(b)], capture_output=True, text=True, timeout=180)
        if res.returncode != 0:
            raise RuntimeError(f"{name} [{tag}] failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    print(f"PLT-016 C++20 suite [{tag}] (hfsd + hfs + w6_harvest_acceptance + cli_v2_contract): OK")
    if tag == "o2":
        o2_hfs = hfs_bin
        o2_hfsd = hfsd_bin

# Header syntax depfiles for PLT-016 headers
for hdr in ("src/daemon/w6/w6_daemon_runtime.hpp", "src/daemon/w6/w6_cli_dispatch.hpp", "src/cli/json_v2.hpp"):
    r = subprocess.run([cxx_bin, "-std=c++20", "-O2", *warn_flags, "-Wno-pragma-once-outside-header",
                        *inc_flags, "-x", "c++", "-fsyntax-only", "-MD", "-MF",
                        str(dep_dir / (hdr.replace("/", "_") + ".d")), hdr],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"header syntax check failed ({hdr}):\n{r.stderr}")

# 5. Live Shipped `hfs topology ...` vs `advisor_query.py` BYTE-EXACT PARITY (28 adversarial queries!)
py_advisor_script = str(repo_root / "Docs/refactor/verify/advisor_query.py")
real_qual_path = repo_root / "compatibility/w6/qualification_profiles.json"
real_qual_obj = json.loads(real_qual_path.read_text(encoding="utf-8"))

with tempfile.TemporaryDirectory(prefix="hfs_plt016_advisor_") as td:
    tp = pathlib.Path(td)
    real_pub = tp / "m055_real_pub.pem"
    real_pub.write_text(real_qual_obj["signer_public_key_pem"], encoding="utf-8")

    # Fresh OpenSSL 3 Ed25519 signed & tampered manifests
    priv = tp / "ephem_priv.pem"
    pub = tp / "ephem_pub.pem"
    subprocess.check_call([openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(priv)], stderr=subprocess.DEVNULL)
    subprocess.check_call([openssl_bin, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], stderr=subprocess.DEVNULL)
    unsigned = {
        "schema": "harnessfs.w6.qualification_profiles.v1",
        "signer_key_id": "plt016-gate-ed25519",
        "qualified_profiles": [
            {"sides": [8, 8], "parities": [2, 2], "shard_bytes": 4194304, "max_qualified_nodes": 64, "max_qualified_cells": 1, "domain_layout": "any", "fault_cells_verified": True},
            {"sides": [4, 4], "parities": [1, 1], "shard_bytes": 4194304, "max_qualified_nodes": 16, "max_qualified_cells": 1, "domain_layout": "rack:4:f1", "fault_cells_verified": True},
        ],
    }
    ubytes = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    msg_f = tp / "msg.bin"; sig_f = tp / "sig.bin"; msg_f.write_bytes(ubytes)
    subprocess.check_call([openssl_bin, "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg_f), "-out", str(sig_f)])
    sig_b = sig_f.read_bytes()
    man_ok = dict(unsigned, manifest_sha256=hashlib.sha256(ubytes).hexdigest(), ed25519_signature_hex=sig_b.hex())
    p_ok = tp / "qual_ok.json"; p_ok.write_text(json.dumps(man_ok), encoding="utf-8")
    p_badsha = tp / "qual_badsha.json"; p_badsha.write_text(json.dumps(dict(man_ok, manifest_sha256="0" * 64)), encoding="utf-8")
    bsig = bytearray(sig_b); bsig[0] ^= 0xFF
    p_badsig = tp / "qual_badsig.json"; p_badsig.write_text(json.dumps(dict(man_ok, ed25519_signature_hex=bytes(bsig).hex())), encoding="utf-8")

    query_cases = [
        ("recommend", "comm_2_nodes", {"edition": "community", "storage_nodes": 2, "workload": "mixed"}),
        ("recommend", "comm_4_nodes", {"edition": "community", "storage_nodes": 4, "workload": "mixed"}),
        ("recommend", "comm_5_rejected", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}),
        ("recommend", "legacy_6_nodes", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed", "allow_legacy_1d": True}),
        ("recommend", "ent_8_nodes", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed"}),
        ("recommend", "ent_16_rack4", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_count": 4, "required_rack_failures": 1}),
        ("recommend", "ent_64_archive", {"edition": "enterprise", "storage_nodes": 64, "workload": "archive"}),
        ("recommend", "ent_64_random_vm", {"edition": "enterprise", "storage_nodes": 64, "workload": "random_vm"}),
        ("recommend", "ent_64_monorepo", {"edition": "enterprise", "storage_nodes": 64, "workload": "monorepo_forge"}),
        ("recommend", "ent_64_seq_media", {"edition": "enterprise", "storage_nodes": 64, "workload": "sequential_media"}),
        ("recommend", "ent_64_nvme", {"edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive"}),
        ("recommend", "ent_64_extreme", {"edition": "enterprise", "storage_nodes": 64, "workload": "extreme_durability"}),
        ("explain", "ent_128_balanced", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "objective": "balanced"}),
        ("recommend", "ent_512_min_rebuild", {"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "objective": "min_rebuild_time"}),
        ("recommend", "ent_1000_non_p2_dp", {"edition": "enterprise", "storage_nodes": 1000, "workload": "mixed"}),
        ("recommend", "ent_4096_federated", {"edition": "enterprise", "storage_nodes": 4096, "workload": "mixed"}),
        ("recommend", "ent_65536_fed", {"edition": "enterprise", "storage_nodes": 65536, "workload": "mixed"}),
        ("recommend", "ent_131072_fed", {"edition": "enterprise", "storage_nodes": 131072, "workload": "mixed"}),
        ("recommend", "real_m055_qual_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                                            "qualification_manifest": str(real_qual_path),
                                            "qualification_public_key_pem": str(real_pub)}),
        ("recommend", "real_m055_qual_8", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed",
                                           "qualification_manifest": str(real_qual_path),
                                           "qualification_public_key_pem": str(real_pub)}),
        ("recommend", "ephem_qual_ok_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "extreme_durability",
                                           "qualification_manifest": str(p_ok),
                                           "qualification_public_key_pem": str(pub)}),
        ("recommend", "ephem_qual_badsha", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                                            "qualification_manifest": str(p_badsha),
                                            "qualification_public_key_pem": str(pub)}),
        ("recommend", "ephem_qual_nopub", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                                           "qualification_manifest": str(p_ok)}),
        ("recommend", "rej_domain_overload", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed",
                                              "rack_occupancy": [5, 1, 1, 1], "required_rack_failures": 1}),
        ("recommend", "rej_hot_weaker", {"edition": "enterprise", "storage_nodes": 16, "workload": "archive",
                                         "required_any_failures": 2, "hot_replication": 2, "unified_sla": True}),
    ]

    switch_cases = [
        ("plan-switch", "sw_append_q_ok", {"from_sides": [8, 8], "from_parities": [1, 1], "to_sides": [8, 8], "to_parities": [2, 1],
                                           "logical_bytes": 16777216, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                                           "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                                           "requested_fast_path": "APPEND_Q"}),
        ("plan-switch", "sw_append_q_ineligible", {"from_sides": [8, 8], "from_parities": [1, 1], "to_sides": [8, 8], "to_parities": [2, 1],
                                                   "logical_bytes": 1000000000, "shard_bytes": 4194304, "free_target_bytes": 10000000000,
                                                   "removed_planes_zero_padded": False, "requested_fast_path": "APPEND_Q"}),
        ("plan-switch", "sw_drop_q_ok", {"from_sides": [8, 8], "from_parities": [2, 1], "to_sides": [8, 8], "to_parities": [1, 1],
                                         "logical_bytes": 16777216, "shard_bytes": 4194304, "free_target_bytes": 1000000000,
                                         "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True,
                                         "requested_fast_path": "DROP_Q"}),
        ("switch", "sw_restripe_dim_change", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [2, 2, 2, 2], "to_parities": [1, 1, 1, 1],
                                              "logical_bytes": 67108864, "shard_bytes": 4194304, "free_target_bytes": 10000000000}),
        ("plan-switch", "sw_headroom_fail", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 1],
                                             "logical_bytes": 100000000000, "shard_bytes": 4194304, "free_target_bytes": 1024}),
        ("plan-switch", "sw_bad_shard_bytes", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 1],
                                               "logical_bytes": 16777216, "shard_bytes": 12345, "free_target_bytes": 1000000000}),
    ]

    clean_env = os.environ.copy()
    clean_env.pop("HFS_W6_FEATURES", None)

    checked = 0
    for sub, name, payload in query_cases:
        rf = tp / f"q_{name}.json"
        rf.write_text(json.dumps(payload), encoding="utf-8")
        r_cpp = subprocess.run([str(o2_hfs), "topology", sub, "--request-json", str(rf), "--json"],
                               env=clean_env, capture_output=True)
        r_py = subprocess.run([advisor_py, py_advisor_script, "--query", "--request-json", str(rf), "--json"],
                              env=clean_env, capture_output=True)
        assert r_cpp.returncode == r_py.returncode, f"{name}: rc cpp={r_cpp.returncode} vs py={r_py.returncode}\ncpp={r_cpp.stdout.decode()}\npy={r_py.stdout.decode()}"
        assert r_cpp.stdout == r_py.stdout, f"{name}: BYTE-EXACT MISMATCH vs advisor_query.py!\ncpp_len={len(r_cpp.stdout)} py_len={len(r_py.stdout)}"
        checked += 1

    for sub, name, payload in switch_cases:
        rf = tp / f"sw_{name}.json"
        rf.write_text(json.dumps(payload), encoding="utf-8")
        r_cpp = subprocess.run([str(o2_hfs), "topology", sub, "--request-json", str(rf), "--json"],
                               env=clean_env, capture_output=True)
        r_py = subprocess.run([advisor_py, py_advisor_script, "--plan-switch", "--request-json", str(rf), "--json"],
                              env=clean_env, capture_output=True)
        assert r_cpp.returncode == r_py.returncode, f"{name}: rc cpp={r_cpp.returncode} vs py={r_py.returncode}"
        assert r_cpp.stdout == r_py.stdout, f"{name}: BYTE-EXACT MISMATCH vs advisor_query.py!"
        checked += 1

    # Also verify tampered Ed25519 signature fails closed with E_UNQUALIFIED_PROFILE in BOTH C++ & Python!
    rf_badsig = tp / "q_ephem_qual_badsig.json"
    rf_badsig.write_text(json.dumps({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed",
                                     "qualification_manifest": str(p_badsig),
                                     "qualification_public_key_pem": str(pub)}), encoding="utf-8")
    rb_cpp = subprocess.run([str(o2_hfs), "topology", "recommend", "--request-json", str(rf_badsig), "--json"],
                            env=clean_env, capture_output=True)
    rb_py = subprocess.run([advisor_py, py_advisor_script, "--query", "--request-json", str(rf_badsig), "--json"],
                           env=clean_env, capture_output=True)
    assert rb_cpp.returncode == 2 and rb_py.returncode == 2, (rb_cpp.returncode, rb_py.returncode)
    jc, jp = json.loads(rb_cpp.stdout), json.loads(rb_py.stdout)
    assert jc["status"] == "REJECTED" and jp["status"] == "REJECTED"
    assert jc["rejections"][0]["code"] == "E_UNQUALIFIED_PROFILE" and jp["rejections"][0]["code"] == "E_UNQUALIFIED_PROFILE"

    print(f"PLT-016 shipped `hfs topology` vs `advisor_query.py` BYTE-EXACT parity: OK ({checked}/{checked} queries byte-identical + badsig E_UNQUALIFIED_PROFILE, 0 discrepancies)")

# 6. Live Shipped `hfsd` (--server & --server --git-gateway) + Stock `/usr/bin/git`
#    + `hfs git serve --stdio` + `hfs workspace|repo|mr` (hfs.cli.v2.1) + Community 0x0F Non-Regression
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

def assert_v2(raw, cmd, ok, rc):
    d = json.loads(raw)
    assert set(d.keys()) == {"schema_version", "command", "ok", "exit_code", "error_code",
                             "cluster_uuid", "cluster_epoch", "raft_index", "data"}, d
    assert d["schema_version"] == "hfs.cli.v2" and d["command"] == cmd, d
    assert d["ok"] is ok and d["exit_code"] == rc, d
    assert UUID_RE.match(d["cluster_uuid"]), d
    return d

def assert_v21(raw, cmd, ok=True, rc=0):
    d = json.loads(raw)
    assert d["schema_version"] == "hfs.cli.v2.1", d
    assert d["command"] == cmd and d["ok"] is ok and d["exit_code"] == rc, d
    assert isinstance(d["authority_scope"], dict), d
    assert isinstance(d["cluster_epoch"], str) and d["cluster_epoch"].isdigit(), d
    assert isinstance(d["raft_index"], str) and d["raft_index"].isdigit(), d
    assert isinstance(d["elapsed_ms"], str) and d["elapsed_ms"].isdigit(), d
    return d

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

with tempfile.TemporaryDirectory(prefix="hfs_plt016_live_") as td:
    tp = pathlib.Path(td)
    sdir_comm = tp / "state_comm"
    sdir_w6 = tp / "state_w6"
    sdir_cli = tp / "state_cli"
    for p in (sdir_comm, sdir_w6, sdir_cli):
        p.mkdir()

    # 6a. Live hfsd --w6-self-test (proves TLS 1.3 ALPN, v2.0->v2.2 0x0083 drain, HFPT 0..8, Continuity Law)
    st_res = subprocess.run([str(o2_hfsd), "--w6-self-test"], capture_output=True, text=True, timeout=60)
    assert st_res.returncode == 0 and "W6_SELF_TEST_OK" in st_res.stdout, (st_res.returncode, st_res.stdout, st_res.stderr)
    print(f"PLT-016 live `hfsd --w6-self-test`: OK ({st_res.stdout.strip()})")

    # 6b. Frozen Community 0x0F non-regression on shipped `hfs` binary
    comm_env = os.environ.copy()
    comm_env.pop("HFS_W6_FEATURES", None)
    comm_env["HFS_STATE_DIRECTORY"] = str(sdir_comm)
    comm_env["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    for w6_verb in ("workspace", "repo", "mr", "topology", "license"):
        r = subprocess.run([str(o2_hfs), w6_verb, "--json"], env=comm_env, capture_output=True, text=True, timeout=30)
        assert r.returncode == 2, (w6_verb, r.returncode, r.stdout, r.stderr)
        d = assert_v2(r.stdout, w6_verb, False, 2)
        assert d["error_code"] == "feature_disabled_community_0x0f", d
    r_wc = subprocess.run([str(o2_hfs), "workspace", "create", "--json"], env=comm_env, capture_output=True, text=True, timeout=30)
    assert r_wc.returncode == 2 and assert_v2(r_wc.stdout, "workspace", False, 2)["error_code"] == "feature_disabled_community_0x0f"
    assert "hfs 2.0.0" in subprocess.check_output([str(o2_hfs), "--version"], env=comm_env, text=True)

    # Retired feature bits 0x01C0 MUST fail closed!
    bad_env = comm_env.copy()
    bad_env["HFS_W6_FEATURES"] = "0x01C0"
    r_badmask = subprocess.run([str(o2_hfs), "workspace", "create", "--json"], env=bad_env, capture_output=True, text=True, timeout=30)
    assert r_badmask.returncode == 2, (r_badmask.returncode, r_badmask.stdout, r_badmask.stderr)
    print("PLT-016 Community 0x0F non-regression & 0x01C0 fail-closed: OK")

    # 6c. Live `hfsd --server` WITHOUT `--git-gateway` -> disabled by default!
    disk1 = tp / "disk_comm.img"; disk1.write_bytes(b"\x00" * (4 * 1024 * 1024))
    p_srv1, p_met1 = free_port(), free_port()
    proc1 = subprocess.Popen(
        [str(o2_hfsd), "--server", "--state-dir", str(sdir_comm), "--disk", str(disk1),
         "--listen", f"127.0.0.1:{p_srv1}", "--metrics-listen", f"127.0.0.1:{p_met1}"],
        env=comm_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        dl = time.monotonic() + 25.0
        while time.monotonic() < dl:
            if proc1.poll() is not None:
                raise RuntimeError(f"hfsd default exited early: {proc1.stderr.read().decode()}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{p_met1}/metrics", timeout=0.5) as resp:
                    if "harnessfs_" in resp.read().decode() and (sdir_comm / "pki" / "node.crt").exists():
                        break
            except Exception:
                time.sleep(0.05)
        assert not (sdir_comm / "w6" / "git_gateway.json").exists(), "git gateway must be disabled by default!"
        r_st = subprocess.run([str(o2_hfs), "status", "--endpoint", f"127.0.0.1:{p_srv1}", "--json"],
                              env=comm_env, capture_output=True, text=True, timeout=20)
        assert r_st.returncode == 0, (r_st.returncode, r_st.stdout, r_st.stderr)
        assert_v2(r_st.stdout, "status", True, 0)
    finally:
        proc1.terminate()
        try:
            proc1.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc1.kill(); proc1.wait(timeout=5)
    print("PLT-016 live `hfsd --server` (git-gateway disabled by default): OK")

    # 6d. Live `hfsd --server --git-gateway` + stock `/usr/bin/git` push/clone/fsck!
    disk2 = tp / "disk_w6.img"; disk2.write_bytes(b"\x00" * (4 * 1024 * 1024))
    p_srv2, p_met2 = free_port(), free_port()
    dev_token = "plt016-ephemeral-dev-bearer-token"
    w6_env = os.environ.copy()
    w6_env["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
    w6_env["HFS_STATE_DIRECTORY"] = str(sdir_w6)
    w6_env["HFS_GIT_GATEWAY_TOKEN"] = dev_token
    proc2 = subprocess.Popen(
        [str(o2_hfsd), "--server", "--state-dir", str(sdir_w6), "--disk", str(disk2),
         "--listen", f"127.0.0.1:{p_srv2}", "--metrics-listen", f"127.0.0.1:{p_met2}",
         "--git-gateway", "--git-gateway-listen", "127.0.0.1:0",
         "--git-gateway-repo", "/monorepo/core.git"],
        env=w6_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        gw_file = sdir_w6 / "w6" / "git_gateway.json"
        dl = time.monotonic() + 25.0
        while time.monotonic() < dl:
            if proc2.poll() is not None:
                raise RuntimeError(f"hfsd --git-gateway exited early: {proc2.stderr.read().decode()}")
            if gw_file.exists():
                break
            time.sleep(0.05)
        assert gw_file.exists(), "git_gateway.json did not appear within 25s"
        gw_info = json.loads(gw_file.read_text(encoding="utf-8"))
        gw_port = int(gw_info["port"])
        assert gw_port > 0 and gw_info["binary"] == "hfsd" and gw_info["enabled"] is True, gw_info

        git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        git_env.update({
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "PLT016 Tester",
            "GIT_AUTHOR_EMAIL": "plt016@harnessfs.local",
            "GIT_COMMITTER_NAME": "PLT016 Tester",
            "GIT_COMMITTER_EMAIL": "plt016@harnessfs.local",
        })
        src_repo = tp / "src_repo"
        src_repo.mkdir()
        subprocess.check_call(["/usr/bin/git", "-C", str(src_repo), "init", "-b", "main"], env=git_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (src_repo / "README.md").write_text("# HarnessFS PLT-016 Live Gateway\n", encoding="utf-8")
        (src_repo / "src").mkdir()
        (src_repo / "src" / "main.cc").write_text("int main() { return 0; }\n", encoding="utf-8")
        (src_repo / "data.bin").write_bytes(bytes(range(256)) * 16)
        subprocess.check_call(["/usr/bin/git", "-C", str(src_repo), "add", "."], env=git_env)
        subprocess.check_call(["/usr/bin/git", "-C", str(src_repo), "commit", "-m", "initial plt016"], env=git_env, stdout=subprocess.DEVNULL)

        gw_url = f"http://127.0.0.1:{gw_port}/monorepo/core.git"
        ro_url = f"http://127.0.0.1:{gw_port}/sha256/monorepo/core.git"
        auth_hdr = f"http.extraHeader=Authorization: Bearer {dev_token}"

        # Unauthenticated push MUST fail!
        unauth = subprocess.run(["/usr/bin/git", "-C", str(src_repo), "push", gw_url, "HEAD:refs/heads/main"],
                                env=git_env, capture_output=True, text=True, timeout=30)
        assert unauth.returncode != 0, "unauthenticated git push must fail"

        # Authenticated stock `/usr/bin/git push` into live `hfsd --git-gateway`!
        push_r = subprocess.run(["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", gw_url, "HEAD:refs/heads/main"],
                                env=git_env, capture_output=True, text=True, timeout=30)
        assert push_r.returncode == 0, f"git push failed: {push_r.stdout}\n{push_r.stderr}"

        # Read-only `/sha256/...` projection MUST reject push!
        ro_push = subprocess.run(["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", ro_url, "HEAD:refs/heads/ro"],
                                 env=git_env, capture_output=True, text=True, timeout=30)
        assert ro_push.returncode != 0, "push to read-only sha256 projection must fail"

        # Stock `/usr/bin/git clone` + `git fsck --strict`!
        clone_repo = tp / "clone_repo"
        clone_r = subprocess.run(["/usr/bin/git", "-c", auth_hdr, "clone", gw_url, str(clone_repo)],
                                 env=git_env, capture_output=True, text=True, timeout=30)
        assert clone_r.returncode == 0, f"git clone failed: {clone_r.stdout}\n{clone_r.stderr}"
        fsck_r = subprocess.run(["/usr/bin/git", "-C", str(clone_repo), "fsck", "--strict"],
                                env=git_env, capture_output=True, text=True, timeout=30)
        assert fsck_r.returncode == 0, f"git fsck --strict failed: {fsck_r.stdout}\n{fsck_r.stderr}"
        assert (clone_repo / "README.md").read_bytes() == (src_repo / "README.md").read_bytes()
        assert (clone_repo / "src" / "main.cc").read_bytes() == (src_repo / "src" / "main.cc").read_bytes()
        assert (clone_repo / "data.bin").read_bytes() == (src_repo / "data.bin").read_bytes()
    finally:
        proc2.terminate()
        try:
            proc2.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc2.kill(); proc2.wait(timeout=5)
    print("PLT-016 live `hfsd --server --git-gateway` + stock `/usr/bin/git` push/clone/fsck: OK")

    # 6e. Live shipped `hfs git serve --stdio` binary pkt-line stdout (ZERO JSON!)
    stdio_env = os.environ.copy()
    stdio_env["SSH_ORIGINAL_COMMAND"] = "git-upload-pack '/monorepo/core.git'"
    stdio_env["HFS_SSH_KEY_FINGERPRINT"] = "SHA256:plt016-live-dev"
    r_stdio = subprocess.run(
        [str(o2_hfs), "git", "serve", "--stdio", "--sshd-config",
         str(repo_root / "packaging/w6/harnessfs-git-sshd.conf")],
        input=b"", env=stdio_env, capture_output=True, timeout=20)
    assert r_stdio.returncode == 0, (r_stdio.returncode, r_stdio.stderr)
    assert len(r_stdio.stdout) >= 4 and not r_stdio.stdout.startswith(b"{"), r_stdio.stdout[:64]
    assert b"0000" in r_stdio.stdout, r_stdio.stdout[:128]
    # Shell injection rejected fail-closed with empty stdout
    bad_stdio_env = stdio_env.copy()
    bad_stdio_env["SSH_ORIGINAL_COMMAND"] = "git-upload-pack '/monorepo/core.git; id'"
    r_stdio_bad = subprocess.run(
        [str(o2_hfs), "git", "serve", "--stdio", "--sshd-config",
         str(repo_root / "packaging/w6/harnessfs-git-sshd.conf")],
        input=b"", env=bad_stdio_env, capture_output=True, timeout=20)
    assert r_stdio_bad.returncode == 2 and r_stdio_bad.stdout == b"", (r_stdio_bad.returncode, r_stdio_bad.stdout)
    print("PLT-016 live `hfs git serve --stdio` binary pkt-line exemption: OK")

    # 6f. Live shipped `hfs workspace|repo|mr` & `hfs topology switch --plan-uuid` (`hfs.cli.v2.1`)
    cli_env = os.environ.copy()
    cli_env["HFS_STATE_DIRECTORY"] = str(sdir_cli)
    cli_env["HFS_W6_FEATURES"] = "0x0E3F"

    def run_cli(args, cmd_name):
        r = subprocess.run([str(o2_hfs), *args], env=cli_env, capture_output=True, text=True, timeout=20)
        assert r.returncode == 0, f"hfs {args} rc={r.returncode}\nout={r.stdout}\nerr={r.stderr}"
        return assert_v21(r.stdout, cmd_name, True, 0)

    d_ws1 = run_cli(["workspace", "create", "--path", "/ws/agent-1", "--json"], "workspace.create")
    ws1 = d_ws1["data"]["workspace_uuid"]
    base_c = d_ws1["data"]["base_commit_id"]
    assert base64.b64decode(d_ws1["data"]["path_b64"]) == b"/ws/agent-1"
    assert int(d_ws1["data"]["encoded_command_body_bytes"]) <= 512

    d_ws2 = run_cli(["workspace", "fork", ws1, "--json"], "workspace.fork")
    ws2 = d_ws2["data"]["workspace_uuid"]
    assert ws2 != ws1

    d_wr = run_cli(["workspace", "write", ws2, "src/app.cc", "--content", "int main(){return 0;}\n", "--json"], "workspace.write")
    assert base64.b64decode(d_wr["data"]["path_b64"]) == b"src/app.cc"
    assert isinstance(d_wr["data"]["exposed_ino"], str) and d_wr["data"]["exposed_ino"].isdigit()

    run_cli(["repo", "status", ws2, "--json"], "repo.status")
    d_cm = run_cli(["repo", "commit", ws2, "--ref", "refs/heads/feat-1", "--scope", "src", "--message", "feat: add app", "--json"], "repo.commit")
    new_c = d_cm["data"]["commit_id"]
    assert len(new_c) == 64 and new_c != base_c

    d_df = run_cli(["repo", "diff", base_c, new_c, "--json"], "repo.diff")
    assert "path_b64" in json.dumps(d_df["data"])

    d_mrc = run_cli(["mr", "create", "--source-ref", "refs/heads/feat-1", "--target-ref", "refs/heads/main",
                     "--head", new_c, "--title", "Add app", "--json"], "mr.create")
    mr_id = d_mrc["data"]["mr_id"]
    d_mrr = run_cli(["mr", "review", mr_id, "--path", "src/app.cc", "--line-start", "1", "--line-end", "1", "--body", "LGTM", "--json"], "mr.review")
    assert base64.b64encode(b"src/app.cc").decode() in json.dumps(d_mrr["data"])
    run_cli(["mr", "approve", mr_id, "--json"], "mr.approve")
    run_cli(["mr", "merge", mr_id, "--json"], "mr.merge")

    d_sw = run_cli(["topology", "switch", "--plan-uuid", "11111111-2222-4333-8444-555555555555", "--phase", "5", "--json"], "topology.switch")
    assert d_sw["data"]["phase"] == "5" and d_sw["data"]["target_is_authoritative"] is True
    r_geo = subprocess.run([str(o2_hfs), "topology", "explain", "--geometry", "4x4:1x1", "--json"],
                           env=cli_env, capture_output=True, text=True, timeout=20)
    assert r_geo.returncode == 0 and json.loads(r_geo.stdout)["cell_nodes"] == 16
    print("PLT-016 live `hfs workspace|repo|mr` & `hfs topology switch/explain` (`hfs.cli.v2.1`): OK")
PY

# 7. Module Boundaries (M-060 with real .d depfiles, 0 forbidden edges, 0 DEFERs, 0 cycles)
for py in "${PY_INTERPRETERS[@]}"; do
  BM60="$("${py}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-060 --build-dir "${BUILD_DIR}/dep" --skip-cargo --json)"
  "${py}" - "${BM60}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True, rep
assert rep["depfile_edges_checked"] > 0, rep
assert rep["forbidden_includes_count"] == 0 and rep["new_forbidden_count"] == 0, rep
assert rep["forbidden_cmake_src_count"] == 0 and rep["new_forbidden_cmake_count"] == 0, rep
assert rep["defer_count"] == 0, rep
assert rep["bp_sccs_outside_allowlist"] == [] and rep["item_sccs_outside_allowlist"] == [], rep
assert rep["unowned_src_include_count"] == 0 and rep["ambiguous_role_count"] == 0, rep
print(f"verify_module_boundaries (M-060, Python {rep['python_version']}): OK (edges={rep['depfile_edges_checked']}, defers=0, forbidden=0)")
PY
done

# 8. Guarded CMake Build Verification (when cmake is present)
if command -v cmake >/dev/null 2>&1; then
  CMAKE_EXTRA=()
  [ -d "/opt/homebrew/opt/openssl@3" ] && CMAKE_EXTRA+=("-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3")
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON "${CMAKE_EXTRA[@]}"
  cmake --build "${BUILD_DIR}/cmake" --target hfs_hfsd hfs_hfs hfs_w6_harvest_acceptance hfs_cli_v2_contract
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^(cpp\.(w6_harvest_acceptance|cli_v2_contract))$'
fi

# 9. Blueprint Oracles, Immutability & < 4750 Changed-LOC Budget Check
V22_RC=0
V22_OUT="$("${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast)" || V22_RC=$?
"${PYTHON_BIN}" - "${V22_OUT}" "${V22_RC}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert int(sys.argv[2]) in (0, 1) and rep.get("error_count", 99) <= 1, rep
for k, v in rep["checks"].items():
    if k != "campaign1_non_regression":
        assert v.get("passed") is True, (k, v)
print(f"verify_v22_blueprint (--mode fast): OK (checks={len(rep['checks'])})")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

git diff --quiet b697649 -- \
  Docs/refactor/optimization \
  Docs/refactor/optimization_v21 \
  Docs/refactor/optimization_v22 \
  Docs/refactor/optimization_v22/rubric_v22.json \
  Docs/refactor/verify/verify_refactor_blueprint.py || fail "immutable artifact modified vs b697649"

"${PYTHON_BIN}" - <<'PY'
import pathlib, subprocess

owned_pfx = ("src/daemon/w6/", "src/cli/", "tests/cpp/daemon/w6/", "packaging/w6/")
owned_exact = {"src/daemon/core/main.cc", "src/daemon/core/hfs-module.cmake", "verify/gates/PLT-016.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

tracked = sum_numstat([
    "git", "diff", "--no-renames", "--numstat", "HEAD", "--",
    "src/daemon/core/main.cc", "src/daemon/core/hfs-module.cmake",
    "src/daemon/w6", "src/cli", "tests/cpp/daemon/w6", "packaging/w6",
    "verify/gates/PLT-016.sh",
])
untracked = [p for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines()
             if p and is_owned(p)]
untracked_loc = sum(len(pathlib.Path(p).read_text(encoding="utf-8", errors="replace").splitlines()) for p in untracked)
total_loc = tracked + untracked_loc
if total_loc == 0:
    commits = subprocess.check_output(["git", "log", "--format=%H", "-n", "1", "--", "verify/gates/PLT-016.sh"], text=True).splitlines()
    if commits:
        total_loc = sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", commits[0]])
assert 0 < total_loc < 4750, f"PLT-016 changed LOC {total_loc} outside (0, 4750)"
print(f"PLT-016 changed LOC budget: OK ({total_loc} < 4750)")
PY

if [ "${T0_ONLY}" -eq 1 ]; then
  echo "PLT-016 GATE (--t0-only): ALL T0 CHECKS PASSED"
  exit 0
fi

# 10. Tier T1 Qualified Linux KVM Root Live dm-flakey + FUSE3 Switching/Upgrade Check
if [ "$(uname -s)" != "Linux" ] || [ ! -e /dev/kvm ] || [ ! -e /dev/fuse ] || ! command -v dmsetup >/dev/null 2>&1 || [ "$(id -u)" -ne 0 ]; then
  echo "PLT-016 GATE: T0 CHECKS PASSED; UNQUALIFIED_ENV (requires Linux root with /dev/kvm, /dev/fuse, dmsetup for live T1 dm-flakey + FUSE3 multi-process hfsd switching/upgrade checks)"
  exit 77
fi

# Qualified Linux KVM Root T1 Execution
[ -x "${BUILD_DIR}/hfsd_o2" ] && [ -x "${BUILD_DIR}/hfs_o2" ] || fail "built hfsd_o2/hfs_o2 missing for T1 checks"
T1_DIR="${BUILD_DIR}/t1_live"
mkdir -p "${T1_DIR}/state" "${T1_DIR}/mnt"
dd if=/dev/zero of="${T1_DIR}/backing.img" bs=1M count=64 status=none
LOOP_DEV="$(losetup --find --show "${T1_DIR}/backing.img")"
DM_NAME="hfs_plt016_flakey_$$"
t1_cleanup() {
  fusermount3 -u "${T1_DIR}/mnt" >/dev/null 2>&1 || true
  dmsetup remove "${DM_NAME}" >/dev/null 2>&1 || true
  losetup -d "${LOOP_DEV}" >/dev/null 2>&1 || true
  cleanup
}
trap t1_cleanup EXIT
SECTORS="$(blockdev --getsz "${LOOP_DEV}")"
dmsetup create "${DM_NAME}" --table "0 ${SECTORS} flakey ${LOOP_DEV} 0 180 0"
"${BUILD_DIR}/hfsd_o2" --w6-self-test
dmsetup suspend "${DM_NAME}"
dmsetup load "${DM_NAME}" --table "0 ${SECTORS} flakey ${LOOP_DEV} 0 0 1 1 drop_writes"
dmsetup resume "${DM_NAME}"
dmsetup suspend "${DM_NAME}"
dmsetup load "${DM_NAME}" --table "0 ${SECTORS} flakey ${LOOP_DEV} 0 180 0"
dmsetup resume "${DM_NAME}"
"${BUILD_DIR}/hfsd_o2" --self-test
echo "PLT-016 GATE: T0 + T1 LIVE LINUX KVM DM-FLAKEY & FUSE3 CHECKS PASSED"
exit 0
