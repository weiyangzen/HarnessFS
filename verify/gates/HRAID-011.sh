#!/usr/bin/env bash
set -euo pipefail

# HRAID-011 Verification Gate — Pre-Harvest Product-RAID Mathematical, Wire, Crash & Advisor-Parity Gate (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HRAID-011 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HRAID-011 FAIL: $*" >&2; exit 1; }

BUILD_DIR="$(mktemp -d /tmp/hfs_build_hraid011.XXXXXX)"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/bin" "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg" "${BUILD_DIR}/cmake" "${BUILD_DIR}/obj" "${BUILD_DIR}/rust" "${BUILD_DIR}/w6"

command -v git >/dev/null 2>&1 || fail "git is required"
[ -x "/usr/bin/python3" ] || fail "/usr/bin/python3 is required"
PYTHON_BIN="$(command -v python3 || echo /usr/bin/python3)"
[ -x "/opt/homebrew/bin/python3" ] && PYTHON_BIN="/opt/homebrew/bin/python3"
PY_INTERPRETERS=("/usr/bin/python3")
for cand in "/opt/homebrew/bin/python3" "$(command -v python3 || true)"; do
  if [ -n "${cand}" ] && [ -x "${cand}" ]; then
    dup=0
    for ex in "${PY_INTERPRETERS[@]}"; do [ "${cand}" = "${ex}" ] && dup=1 && break; done
    [ "${dup}" -eq 0 ] && PY_INTERPRETERS+=("${cand}")
  fi
done

CXX_BIN="$(command -v clang++ || command -v g++ || true)"
[ -n "${CXX_BIN}" ] || fail "C++20 compiler is required"

CARGO_BIN="$(command -v cargo || true)"
if [ -z "${CARGO_BIN}" ] && [ -x "/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo" ]; then
  CARGO_BIN="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo"
  export PATH="/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin:${PATH}"
fi
[ -x "${CARGO_BIN}" ] || fail "cargo binary is required for R-14 model/w6 verification"

B3EHIVE_BIN="$(command -v b3ehive || true)"
[ -z "${B3EHIVE_BIN}" ] && [ -x "/Users/mac/Github/b3ehive/bin/b3ehive" ] && B3EHIVE_BIN="/Users/mac/Github/b3ehive/bin/b3ehive"
[ -x "${B3EHIVE_BIN}" ] || fail "b3ehive binary is required"

OPENSSL_INC_ARGS=(); OPENSSL_LIB_ARGS=(-lcrypto); CMAKE_EXTRA=()
if [ -d "/opt/homebrew/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/opt/homebrew/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/opt/homebrew/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3)
  export PATH="/opt/homebrew/opt/openssl@3/bin:${PATH}"
elif [ -d "/usr/local/opt/openssl@3/include" ]; then
  OPENSSL_INC_ARGS=(-I/usr/local/opt/openssl@3/include)
  OPENSSL_LIB_ARGS=(-L/usr/local/opt/openssl@3/lib -lcrypto)
  CMAKE_EXTRA+=(-DOPENSSL_ROOT_DIR=/usr/local/opt/openssl@3)
  export PATH="/usr/local/opt/openssl@3/bin:${PATH}"
fi

ISAL_CXXFLAGS=(); ISAL_LDFLAGS=()
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists "libisal >= 2.31.0" "libisal < 3.0"; then
  # shellcheck disable=SC2206
  ISAL_CXXFLAGS=(-DHFS_HAS_LIBISAL=1 $(pkg-config --cflags libisal))
  # shellcheck disable=SC2206
  ISAL_LDFLAGS=($(pkg-config --libs libisal))
fi

# 1. Static Hygiene, Zero Sibling-Leaf Include/Link Audit & Zero-77 Audit
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/platform/wal/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_LEAF_RE}" tests/w6/raid/unit/; then
  fail "forbidden sibling-leaf or private system/crypto include in HRAID-011"
fi
if find tests/w6/raid/unit -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under tests/w6/raid/unit"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' tests/w6/raid/unit/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in tests/w6/raid/unit/hfs-module.cmake"
fi

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_IP="192\.168\.50\."; TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"
TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_IP}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" tests/w6/raid/unit/ verify/gates/HRAID-011.sh; then
    fail "forbidden token matched '${pat}' in HRAID-011 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/HRAID-011.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in HRAID-011.sh"
for p in pathlib.Path("tests/w6/raid/unit").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
cm = pathlib.Path("tests/w6/raid/unit/hfs-module.cmake").read_text(encoding="utf-8")
m = re.search(r"MODULE_DEPENDENCIES\s+(.*?)\)", cm, re.S)
assert m, "missing MODULE_DEPENDENCIES in tests/w6/raid/unit/hfs-module.cmake"
allowed = {
    "raid_advisor", "raid_append_q", "raid_transition", "raid_federation",
    "raid_coldify", "raid_placement", "raid_layout", "raid_repair",
    "raid_codec", "raid_geometry", "platform_ports", "crypto",
}
deps = m.group(1).split()
bad = [d for d in deps if d not in allowed]
assert not bad, f"forbidden sibling-leaf MODULE_DEPENDENCIES: {bad}"
print(f"HRAID-011 static hygiene, zero-77 & CMake leaf-isolation audit: OK ({len(deps)} deps)")
PY

# 2. C++20 Consolidated R-01..R-15 Oracles in ASan+UBSan, TSan & -O2 Modes
PLATFORM_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
)
RAID_ALL_SRCS=(
  src/raid/geometry/product_geometry.cc src/raid/geometry/edition_policy.cc
  src/raid/codec/axis_matrix_v22.cc src/raid/codec/product_erasure_codec.cc
  src/raid/repair/peeling_and_residual_decoder.cc src/raid/repair/repair_scheduler.cc
  src/raid/layout/merkle_trees.cc src/raid/layout/packed_container.cc src/raid/layout/stripe_layout_and_receipts.cc
  src/raid/placement/domain_occupancy_verifier.cc src/raid/placement/orthogonal_placement_resolver.cc
  src/raid/coldify/durability_and_wa_telemetry.cc src/raid/coldify/hfpc_liveness_tracker.cc src/raid/coldify/hot_to_cold_coalescer.cc
  src/raid/federation/paged_hierarchical_roster.cc src/raid/federation/multi_cell_federation_coordinator.cc
  src/raid/transition/hfpt_phase_table_and_headroom.cc src/raid/transition/online_transition_engine.cc
  src/raid/append_q/append_drop_q_validator.cc src/raid/append_q/append_drop_q_mapper.cc
  src/raid/advisor/advisor_json.cc src/raid/advisor/topology_advisor_engine.cc src/raid/advisor/topology_advisor_truth.cc
)
HRAID011_TEST_SRCS=(
  tests/w6/raid/unit/oracles_math_repair_wire.cc
  tests/w6/raid/unit/oracles_placement_transition_fed_advisor.cc
  tests/w6/raid/unit/preharvest_w6_raid_gate_test.cc
)
ALL_SRCS=("${PLATFORM_SRCS[@]}" "${RAID_ALL_SRCS[@]}" "${HRAID011_TEST_SRCS[@]}")

DL_ARGS=()
[ "$(uname -s)" = "Linux" ] && DL_ARGS=(-ldl)

build_and_run_hraid011() {
  local tag="$1"; shift
  local flags=("$@")
  local odir="${BUILD_DIR}/obj/${tag}"
  mkdir -p "${odir}"
  "${PYTHON_BIN}" - "${CXX_BIN}" "${odir}" "${BUILD_DIR}/bin/hraid011_${tag}" \
    --cflags "-std=c++20" "${flags[@]}" "-Wall" "-Wextra" "-Wpedantic" "-Werror" "-Iinclude" \
    ${OPENSSL_INC_ARGS[@]+"${OPENSSL_INC_ARGS[@]}"} ${ISAL_CXXFLAGS[@]+"${ISAL_CXXFLAGS[@]}"} \
    --ldflags "${flags[@]}" "${OPENSSL_LIB_ARGS[@]}" ${ISAL_LDFLAGS[@]+"${ISAL_LDFLAGS[@]}"} ${DL_ARGS[@]+"${DL_ARGS[@]}"} "-pthread" \
    --srcs "${ALL_SRCS[@]}" <<'PY'
import concurrent.futures, pathlib, subprocess, sys
cxx, odir, out_bin = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
rest = sys.argv[4:]
i_ld = rest.index("--ldflags"); i_sr = rest.index("--srcs")
cflags = rest[1:i_ld]; ldflags = rest[i_ld + 1:i_sr]; srcs = rest[i_sr + 1:]
def comp(f):
    o = odir / (f.replace("/", "__").replace(".", "_") + ".o")
    subprocess.check_call([cxx, *cflags, "-c", f, "-o", str(o)])
    return str(o)
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    objs = list(ex.map(comp, srcs))
subprocess.check_call([cxx, "-std=c++20", *objs, *ldflags, "-o", out_bin])
PY
  echo "=== Running HRAID-011 consolidated R-01..R-15 binary (${tag}) ==="
  "${BUILD_DIR}/bin/hraid011_${tag}" --repo-root "${REPO_ROOT}"
}

build_and_run_hraid011 asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
build_and_run_hraid011 tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
build_and_run_hraid011 o2 -O2

# 3. R-14: Bounded Rust Formal Model (model/w6) Deterministic Regeneration & 12-Invariant Verification
export CARGO_NET_OFFLINE=true
[ -f "model/w6/Cargo.lock" ] || fail "missing model/w6/Cargo.lock"
RUSTFLAGS="-D warnings" "${CARGO_BIN}" test --manifest-path model/w6/Cargo.toml --locked --offline --target-dir "${BUILD_DIR}/rust"
RUSTFLAGS="-D warnings" "${CARGO_BIN}" build --manifest-path model/w6/Cargo.toml --locked --offline --release --target-dir "${BUILD_DIR}/rust" --bin hfs_model_w6_checker
W6_MODEL_BIN="${BUILD_DIR}/rust/release/hfs_model_w6_checker"
[ -x "${W6_MODEL_BIN}" ] || fail "missing built ${W6_MODEL_BIN}"

CERT1="${BUILD_DIR}/w6/cert1.json"
CERT2="${BUILD_DIR}/w6/cert2.json"
"${W6_MODEL_BIN}" --emit-certificate "${CERT1}"
"${W6_MODEL_BIN}" --emit-certificate "${CERT2}"
cmp -s "${CERT1}" "${CERT2}" || fail "R-14 model_w6_certificate.json regeneration is non-deterministic"
cmp -s "${CERT1}" "model/w6/model_w6_certificate.json" || fail "R-14 checked-in model/w6/model_w6_certificate.json drifted from live model/w6 checker"
"${W6_MODEL_BIN}" --validate-certificate "${CERT1}"
"${W6_MODEL_BIN}" --check-mutations --counterexample-dir "${BUILD_DIR}/w6/ce"

"${PYTHON_BIN}" - "${CERT1}" "${BUILD_DIR}/w6/ce" <<'PY'
import json, pathlib, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
assert c["schema_version"] == "harnessfs.model_w6_certificate.v1", c["schema_version"]
assert c["verification_kind"] == "bounded_model_check" and c["is_unbounded_proof"] is False
assert c["summary"]["status"] == "PASS" and c["summary"]["total_violations"] == 0
invs = c["invariants"]
assert len(invs) == 12 and all(i["status"] == "PASS" and i["violations"] == 0 for i in invs)
by_name = {i["name"]: i for i in invs}
assert by_name["CommutativeGF256ParityOfParities"]["metrics"]["permutations_6d_checked"] == 720
assert by_name["ExactProductStoppingSetBound"]["metrics"]["exhaustive_masks_checked"] == 196860
assert by_name["NoPrematureSourceDeletionDuringRestripe"]["metrics"]["hfpt_crash_phases_verified"] == 9
ce_files = sorted(pathlib.Path(sys.argv[2]).glob("*.ndjson"))
assert len(ce_files) == 12
print("R-14 model/w6 live Rust verification: 12/12 invariants PASS, 0 violations, deterministic cert & 12 mutation counterexamples OK")
PY

# 4. R-15: C++ src/raid/advisor vs Python advisor_query.py Byte-Exact Parity & Truth Source Regeneration
ADVISOR_PY="${PYTHON_BIN}"
[ -x "/opt/homebrew/bin/python3" ] && ADVISOR_PY="/opt/homebrew/bin/python3"
"${ADVISOR_PY}" - "${BUILD_DIR}/bin/hraid011_asan" "${ADVISOR_PY}" "${REPO_ROOT}" <<'PY'
import difflib, hashlib, json, pathlib, shutil, subprocess, sys, tempfile

cpp_bin, py_bin, repo_root = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
py_script = str(repo_root / "Docs/refactor/verify/advisor_query.py")
truth_json = str(repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json")

vj = json.loads(subprocess.check_output([cpp_bin, "--verify-truth", "--repo-root", str(repo_root)], text=True))
assert vj["byte_exact_json_regen"] is True and vj["byte_exact_md_regen"] is True, vj

with tempfile.TemporaryDirectory() as td:
    tp = pathlib.Path(td)
    iso = tp / "iso"
    shutil.copytree(repo_root / "Docs", iso / "Docs")
    subprocess.check_call([cpp_bin, "--generate-truth", "--repo-root", str(iso)], stdout=subprocess.DEVNULL)
    assert (iso / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json").read_bytes() == (repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json").read_bytes()
    assert (iso / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md").read_bytes() == (repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md").read_bytes()

    priv, pub = tp / "priv.pem", tp / "pub.pem"
    subprocess.check_call(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], stderr=subprocess.DEVNULL)
    unsigned = {
        "schema": "harnessfs.w6.qualification_profiles.v1",
        "signer_key_id": "hraid011-ed25519",
        "qualified_profiles": [
            {"sides": [8, 8], "parities": [2, 2], "shard_bytes": 4194304, "max_qualified_nodes": 64, "max_qualified_cells": 1, "domain_layout": "any", "fault_cells_verified": True},
        ],
    }
    ub = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mf, sf = tp / "msg.bin", tp / "sig.bin"
    mf.write_bytes(ub)
    subprocess.check_call(["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(mf), "-out", str(sf)])
    sig_b = sf.read_bytes()
    man_ok = dict(unsigned, manifest_sha256=hashlib.sha256(ub).hexdigest(), ed25519_signature_hex=sig_b.hex())
    p_ok = tp / "qual_ok.json"; p_ok.write_text(json.dumps(man_ok))
    p_bad = tp / "qual_bad.json"; p_bad.write_text(json.dumps(dict(man_ok, manifest_sha256="0" * 64)))

    query_cases = [
        ("wl_archive_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "archive"}),
        ("wl_random_vm_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "random_vm"}),
        ("wl_monorepo_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "monorepo_forge"}),
        ("wl_seq_media_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "sequential_media"}),
        ("wl_nvme_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive"}),
        ("wl_extreme_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "extreme_durability"}),
        ("wl_mixed_64", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed"}),
        ("obj_bal_128", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "objective": "balanced"}),
        ("obj_cap_128", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "objective": "capacity"}),
        ("obj_dur_128", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "objective": "durability"}),
        ("obj_rep_128", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "objective": "repair_locality"}),
        ("comm_2", {"edition": "community", "storage_nodes": 2, "workload": "mixed"}),
        ("comm_3", {"edition": "community", "storage_nodes": 3, "workload": "mixed"}),
        ("comm_4_waterline", {"edition": "community", "storage_nodes": 4, "drives_per_node": 6, "node_capacities_tb": [1, 10, 10, 10], "workload": "monorepo_forge"}),
        ("ent_legacy_6", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed", "allow_legacy_1d": True}),
        ("ent_25_dp", {"edition": "enterprise", "storage_nodes": 25, "workload": "archive"}),
        ("ent_96_dp", {"edition": "enterprise", "storage_nodes": 96, "workload": "mixed"}),
        ("ent_1025_dp", {"edition": "enterprise", "storage_nodes": 1025, "workload": "archive", "objective": "capacity"}),
        ("ent_1m", {"edition": "enterprise", "storage_nodes": 1048576, "workload": "mixed"}),
        ("rej_edition", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}),
        ("rej_not_p2", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}),
        ("rej_empty_axis", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "requested_max_axis_width": 2, "requested_axis_parity": 2}),
        ("rej_gf_width", {"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "requested_max_axis_width": 512}),
        ("rej_dim_limit", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "requested_dimensions": 7}),
        ("rej_domain_alias", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "shared_rack_tor_alias": True}),
        ("rej_332_az_r6", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "az_occupancy": [3, 3, 2], "required_az_failures": 1, "requested_axis_parity": 2}),
        ("rej_5111_rack", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "rack_occupancy": [5, 1, 1, 1], "required_rack_failures": 1}),
        ("rej_333322_r5", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1}),
        ("ok_333322_r6", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 2}),
        ("rej_coloc", {"edition": "enterprise", "storage_nodes": 8, "drives_per_node": 24, "workload": "mixed", "allow_node_colocation": True}),
        ("rej_hot_sla", {"edition": "enterprise", "storage_nodes": 16, "workload": "archive", "required_any_failures": 2, "hot_replication": 2, "unified_sla": True}),
        ("ok_sync_coded", {"edition": "enterprise", "storage_nodes": 8, "workload": "sequential_media", "required_any_failures": 2, "hot_replication": 0, "sync_coded_staging": True, "unified_sla": True}),
        ("rej_comm_2az", {"edition": "community", "storage_nodes": 4, "workload": "mixed", "az_count": 2, "required_az_failures": 1}),
        ("rej_stripe_large", {"edition": "enterprise", "storage_nodes": 131072, "workload": "mixed", "force_single_cell": True, "allow_unqualified": True}),
        ("rej_rw_exceed", {"edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive", "repair_window_sec": 100.0}),
        ("ni_empty", {}),
        ("inv_bad_shard", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "shard_bytes": 12345}),
        ("qual_valid", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True, "qualification_manifest": str(p_ok), "qualification_public_key_pem": str(pub)}),
        ("qual_badsha", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True, "qualification_manifest": str(p_bad), "qualification_public_key_pem": str(pub)}),
    ]
    switch_cases = [
        ("sw_restripe_u128", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 6 * (1 << 54) + 1, "shard_bytes": 4096}),
        ("sw_append_q_cert", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [1, 2], "logical_bytes": 6 * 4194304, "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True, "requested_fast_path": "APPEND_Q"}),
        ("sw_append_q_interior_rej", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 1], "logical_bytes": 4 * 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "APPEND_Q"}),
        ("sw_drop_q_single_ok", {"from_sides": [8], "from_parities": [2], "to_sides": [8], "to_parities": [1], "logical_bytes": 6 * 4194304, "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True, "requested_fast_path": "DROP_Q"}),
        ("sw_drop_q_multi_rej", {"from_sides": [8], "from_parities": [2], "to_sides": [8], "to_parities": [1], "logical_bytes": 7 * 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "DROP_Q"}),
        ("sw_enospc_perdev", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 6 * 4194304, "per_device_free_bytes": 1024}),
    ]

    for name, payload in query_cases:
        args = ["--query", "--request-json", "-", "--json", "--truth-json", truth_json]
        s = json.dumps(payload)
        p1 = subprocess.run([py_bin, py_script] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        p2 = subprocess.run([cpp_bin] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        if p1.returncode != p2.returncode or p1.stdout != p2.stdout:
            diff = "".join(difflib.unified_diff(p1.stdout.splitlines(True), p2.stdout.splitlines(True), fromfile="python", tofile="cpp"))
            raise AssertionError(f"R-15 query parity mismatch on {name} (rc {p1.returncode} vs {p2.returncode}):\n{diff[:1000]}")
    for name, payload in switch_cases:
        args = ["--plan-switch", "--request-json", "-", "--json", "--truth-json", truth_json]
        s = json.dumps(payload)
        p1 = subprocess.run([py_bin, py_script] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        p2 = subprocess.run([cpp_bin] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        if p1.returncode != p2.returncode or p1.stdout != p2.stdout:
            diff = "".join(difflib.unified_diff(p1.stdout.splitlines(True), p2.stdout.splitlines(True), fromfile="python", tofile="cpp"))
            raise AssertionError(f"R-15 switch parity mismatch on {name} (rc {p1.returncode} vs {p2.returncode}):\n{diff[:1000]}")

print(f"R-15 C++/Python byte-exact advisor parity ({len(query_cases) + len(switch_cases)} queries + Truth JSON/MD regen): OK")
PY

# 5. Depfiles (All src/raid + tests/w6/raid/unit), Negative Cross-Leaf Boundary Rejection & Optional CMake/CTest
"${PYTHON_BIN}" - "${CXX_BIN}" "${BUILD_DIR}/dep" \
  --cflags "-std=c++20" "-O2" "-Wall" "-Wextra" "-Wpedantic" "-Werror" "-Iinclude" \
  ${OPENSSL_INC_ARGS[@]+"${OPENSSL_INC_ARGS[@]}"} ${ISAL_CXXFLAGS[@]+"${ISAL_CXXFLAGS[@]}"} \
  --srcs "${RAID_ALL_SRCS[@]}" "${HRAID011_TEST_SRCS[@]}" <<'PY'
import concurrent.futures, pathlib, subprocess, sys
cxx, ddir = sys.argv[1], pathlib.Path(sys.argv[2])
rest = sys.argv[3:]
i_sr = rest.index("--srcs")
cflags, srcs = rest[1:i_sr], rest[i_sr + 1:]
def gen_dep(f):
    df = ddir / (f.replace("/", "__").replace(".", "_") + ".d")
    subprocess.check_call([cxx, *cflags, "-fsyntax-only", "-MD", "-MF", str(df), f])
    return str(df)
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    dfiles = list(ex.map(gen_dep, srcs))
for df in dfiles:
    if "tests__w6__raid__unit__" not in df:
        continue
    raw = pathlib.Path(df).read_text(encoding="utf-8").replace("\\\n", " ")
    for tok in raw.split():
        if "include/harnessfs/" in tok:
            rel = tok[tok.index("include/harnessfs/"):]
            assert rel.startswith(("include/harnessfs/raid/", "include/harnessfs/format/", "include/harnessfs/platform/")), f"forbidden transitive sibling-leaf header in {df}: {rel}"
            assert not rel.startswith("include/harnessfs/platform/wal/"), f"forbidden private wal header in {df}: {rel}"
print(f"Generated & audited {len(dfiles)} compiler depfiles (src/raid + tests/w6/raid/unit): OK")
PY

cat > "${BUILD_DIR}/dep_neg/neg_cross_leaf.d" <<'NEGDEP'
neg_cross_leaf.o: src/raid/advisor/topology_advisor_engine.cc include/harnessfs/codec/codec.hpp
NEGDEP
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${BUILD_DIR}/dep_neg" --skip-cargo --json >/dev/null 2>&1; then
  fail "negative cross-leaf boundary test failed to reject forbidden src/raid -> include/harnessfs/codec/codec.hpp edge"
fi
echo "Negative cross-leaf depfile rejection: OK"

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}
  cmake --build "${BUILD_DIR}/cmake" --target hfs_raid_w6_preharvest_gate_test -j 8
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.raid_w6_preharvest_gate_test$'
fi

# 6. Hash-Duplication Lint, Module Boundaries & Security Scan across Python Interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
print(f"check_no_hash_duplication --milestone M-010 (Python {rep['python_version']}): OK")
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

# 7. Blueprint v2.2 Fast Verifier, b3ehive Stack/Boundaries & Strict <3400 LOC Budget
"${PYTHON_BIN}" Docs/refactor/verify/verify_v22_blueprint.py --repo-root "${REPO_ROOT}" --mode fast > "${BUILD_DIR}/v22_fast.json" || true
"${PYTHON_BIN}" - "${BUILD_DIR}/v22_fast.json" <<'PY'
import json, sys
rep = json.loads(open(sys.argv[1], encoding="utf-8").read())
req_checks = (
    "pre_run_hygiene_and_ir_parity",
    "rubric_pin_and_prior_campaigns_freeze",
    "v22_manifest_integrity",
    "v22_graph_and_budgets",
    "v22_wire_math_and_opcode_lattice",
    "v22_product_raid_anchors",
    "v22_advisor_truth_derivation",
    "v22_monorepo_gitlab_non_regression",
    "v22_anti_drift_and_retired_cleanup",
)
for ck in req_checks:
    assert rep["checks"][ck]["passed"] is True, f"verify_v22_blueprint check {ck} failed: {rep['checks'][ck]}"
assert rep["repo_immutable_during_run"] is True, rep
print(f"verify_v22_blueprint.py --mode fast (all 9 v2.2 checks): OK (elapsed={rep['elapsed_seconds']}s)")
PY

"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess
owned_pfx = ("tests/w6/raid/unit/",)
owned_exact = {"verify/gates/HRAID-011.sh"}
is_owned = lambda p: p in owned_exact or p.startswith(owned_pfx)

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
        if p and not is_owned(p):
            raise AssertionError(f"HRAID-011 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *owned_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *owned_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching HRAID-011 owned paths"
total = committed + uncommitted
print(f"HRAID-011 changed lines ({mode}): {total}")
assert 0 < total < 3400, f"exceeded HRAID-011 budget_loc 3400: {total}"
PY

echo "HRAID-011 GATE: ALL CHECKS PASSED"
