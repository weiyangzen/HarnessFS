#!/usr/bin/env bash
set -euo pipefail

# HRAID-010 Verification Gate — Deterministic Topology Advisor Engine & Mechanically Derived Truth Source (L6, Tier T0)
T0_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --t0-only) T0_ONLY=1 ;;
    *) echo "HRAID-010 USAGE ERROR: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done
export T0_ONLY PYTHONDONTWRITEBYTECODE=1

TOK_DEFER="HFS_DEFER_""FILE_DURABILITY"
TOK_FDEV="HFS_ALLOW_""FILE_DEVICE"
TOK_RBASE="RESULT_""BASE"
unset "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"
fail() { echo "HRAID-010 FAIL: $*" >&2; exit 1; }

BUILD_DIR="$(mktemp -d /tmp/hfs_build_hraid010.XXXXXX)"
cleanup() { rm -rf "${BUILD_DIR}"; }
trap cleanup EXIT
mkdir -p "${BUILD_DIR}/bin" "${BUILD_DIR}/dep" "${BUILD_DIR}/dep_neg" "${BUILD_DIR}/cmake" "${BUILD_DIR}/obj"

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

# 1. Static Hygiene, Module Boundary & Zero-77 Audit
FORBIDDEN_LEAF_RE='#[[:space:]]*include[[:space:]]*[<"](openssl/|blake3\.h|fcntl\.h|unistd\.h|endian\.h|harnessfs/platform/wal/|harnessfs/(raft|store|locator|distributed|one_host|gc|rebalance|repair|backup|restore|upgrade|client|codec|coldifier|placement|metrics|rpc|security|capability|session|plan|topology|namespace|manifest|file|versioning|snapshot|quota|git|control|edition|extensions|daemon|cli)/)'
if grep -rnE "${FORBIDDEN_LEAF_RE}" include/harnessfs/raid/advisor/ src/raid/advisor/ tests/cpp/raid/advisor/; then
  fail "forbidden sibling-leaf or private system/crypto include in HRAID-010"
fi
if find include/harnessfs/raid/advisor src/raid/advisor tests/cpp/raid/advisor -type f \( -name '*.md' -o -name '*.txt' -o -name '*.json' -o -name '.*' \) | grep -q .; then
  fail "forbidden .md/.txt/.json or dotfile under HRAID-010 C++ directories"
fi
if grep -qiE 'cmake_language[[:space:]]*\([[:space:]]*defer' src/raid/advisor/hfs-module.cmake tests/cpp/raid/advisor/hfs-module.cmake; then
  fail "forbidden cmake_language(DEFER) in HRAID-010 CMake manifests"
fi

TOK_SYS="sys""tem[[:space:]]*\("; TOK_POPEN="po""pen[[:space:]]*\("; TOK_INV="\.in""valid"
TOK_PEM="BEGIN[[:space:]A-Z]*PRIVATE KEY"; TOK_PH="\b(TO""DO|FIX""ME|TB""D|PLACE""HOLDER|X""XX)\b"
for pat in "${TOK_SYS}" "${TOK_POPEN}" "${TOK_DEFER}" "${TOK_FDEV}" "${TOK_RBASE}" "${TOK_INV}" "${TOK_PEM}" "${TOK_PH}"; do
  if grep -rnE "${pat}" include/harnessfs/raid/advisor/ src/raid/advisor/ tests/cpp/raid/advisor/ verify/gates/HRAID-010.sh; then
    fail "forbidden token matched '${pat}' in HRAID-010 owned files"
  fi
done

"${PYTHON_BIN}" - <<'PY'
import pathlib, re
pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + "7" + "7" + r"\b")
sh_lines = [ln.split("#", 1)[0] for ln in pathlib.Path("verify/gates/HRAID-010.sh").read_text(encoding="utf-8").splitlines()]
assert not any(pat_77.search(ln) for ln in sh_lines), "active 77 exit/return in HRAID-010.sh"
for p in pathlib.Path("tests/cpp/raid/advisor").rglob("*"):
    if p.is_file():
        txt = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S))
        assert not pat_77.search(txt), f"active 77 exit/return in {p}"
PY

# 2. C++20 Parallel Sanitizer & Optimization Matrix (ASan+UBSan, TSan, -O2)
PLATFORM_SRCS=(
  src/platform/crypto/crc32c.cc src/platform/crypto/blake3.cc src/platform/crypto/openssl_evp.cc
  src/platform/ports/port_types.cc src/platform/ports/port_validators.cc
)
RAID_PREREQ_SRCS=(
  src/raid/geometry/product_geometry.cc src/raid/geometry/edition_policy.cc
  src/raid/codec/axis_matrix_v22.cc src/raid/codec/product_erasure_codec.cc
  src/raid/repair/peeling_and_residual_decoder.cc src/raid/repair/repair_scheduler.cc
  src/raid/layout/merkle_trees.cc src/raid/layout/packed_container.cc src/raid/layout/stripe_layout_and_receipts.cc
  src/raid/placement/domain_occupancy_verifier.cc src/raid/placement/orthogonal_placement_resolver.cc
  src/raid/coldify/durability_and_wa_telemetry.cc src/raid/coldify/hfpc_liveness_tracker.cc src/raid/coldify/hot_to_cold_coalescer.cc
  src/raid/federation/paged_hierarchical_roster.cc src/raid/federation/multi_cell_federation_coordinator.cc
  src/raid/transition/hfpt_phase_table_and_headroom.cc src/raid/transition/online_transition_engine.cc
  src/raid/append_q/append_drop_q_validator.cc src/raid/append_q/append_drop_q_mapper.cc
)
HRAID010_SRCS=(
  src/raid/advisor/advisor_json.cc
  src/raid/advisor/topology_advisor_engine.cc
  src/raid/advisor/topology_advisor_truth.cc
)
ALL_SRCS=("${PLATFORM_SRCS[@]}" "${RAID_PREREQ_SRCS[@]}" "${HRAID010_SRCS[@]}" tests/cpp/raid/advisor/topology_advisor_test.cc)

DL_ARGS=()
[ "$(uname -s)" = "Linux" ] && DL_ARGS=(-ldl)

build_and_run_hraid010() {
  local tag="$1"; shift
  local flags=("$@")
  local odir="${BUILD_DIR}/obj/${tag}"
  mkdir -p "${odir}"
  "${PYTHON_BIN}" - "${CXX_BIN}" "${odir}" "${BUILD_DIR}/bin/hraid010_${tag}" \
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
  "${BUILD_DIR}/bin/hraid010_${tag}"
}

build_and_run_hraid010 asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
build_and_run_hraid010 tsan -O1 -g -fsanitize=thread -fno-omit-frame-pointer
build_and_run_hraid010 o2 -O2

# 3. Byte-Exact C++ vs Python Advisor Parity Harness (103 Adversarial Queries + Signed Ed25519 + Truth Regen)
"${PYTHON_BIN}" - "${BUILD_DIR}/bin/hraid010_asan" "${PYTHON_BIN}" "${REPO_ROOT}" <<'PY'
import difflib, hashlib, json, pathlib, shutil, subprocess, sys, tempfile

cpp_bin, py_bin, repo_root = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
py_script = str(repo_root / "Docs/refactor/verify/advisor_query.py")
truth_json = str(repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json")

v_out = subprocess.check_output([cpp_bin, "--verify-truth", "--repo-root", str(repo_root)], text=True)
vj = json.loads(v_out)
assert vj["byte_exact_json_regen"] is True and vj["byte_exact_md_regen"] is True, vj

with tempfile.TemporaryDirectory() as td:
    tp = pathlib.Path(td)
    iso = tp / "iso_repo"
    shutil.copytree(repo_root / "Docs", iso / "Docs")
    subprocess.check_call([cpp_bin, "--generate-truth", "--repo-root", str(iso)], stdout=subprocess.DEVNULL)
    assert (iso / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json").read_bytes() == (repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json").read_bytes()
    assert (iso / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md").read_bytes() == (repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md").read_bytes()

    priv = tp / "priv.pem"; pub = tp / "pub.pem"
    subprocess.check_call(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], stderr=subprocess.DEVNULL)
    unsigned = {
        "schema": "harnessfs.w6.qualification_profiles.v1",
        "signer_key_id": "m055-gate-ed25519",
        "qualified_profiles": [
            {"sides": [8, 8], "parities": [2, 2], "shard_bytes": 4194304, "max_qualified_nodes": 64, "max_qualified_cells": 1, "domain_layout": "any", "fault_cells_verified": True},
            {"sides": [4, 4], "parities": [1, 1], "shard_bytes": 4194304, "max_qualified_nodes": 16, "max_qualified_cells": 1, "domain_layout": "rack:4:f1", "fault_cells_verified": True},
        ],
    }
    ubytes = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    msg_f = tp / "msg.bin"; sig_f = tp / "sig.bin"; msg_f.write_bytes(ubytes)
    subprocess.check_call(["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg_f), "-out", str(sig_f)])
    sig_b = sig_f.read_bytes()
    man_ok = dict(unsigned, manifest_sha256=hashlib.sha256(ubytes).hexdigest(), ed25519_signature_hex=sig_b.hex())
    p_ok = tp / "qual_ok.json"; p_ok.write_text(json.dumps(man_ok))
    p_badsha = tp / "qual_badsha.json"; p_badsha.write_text(json.dumps(dict(man_ok, manifest_sha256="0" * 64)))
    bsig = bytearray(sig_b); bsig[0] ^= 0xFF
    p_badsig = tp / "qual_badsig.json"; p_badsig.write_text(json.dumps(dict(man_ok, ed25519_signature_hex=bytes(bsig).hex())))
    p_badsc = tp / "qual_badsc.json"; p_badsc.write_text('{"schema":"bad"}')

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
        ("comm_4", {"edition": "community", "storage_nodes": 4, "workload": "mixed"}),
        ("comm_4_waterline_int", {"edition": "community", "storage_nodes": 4, "drives_per_node": 6, "node_capacities_tb": [1, 10, 10, 10], "workload": "monorepo_forge"}),
        ("comm_4_waterline_flt", {"edition": "community", "storage_nodes": 4, "node_capacities_tb": [1.5, 10.0, 10.0, 10.0], "workload": "mixed"}),
        ("ent_legacy_5", {"edition": "enterprise", "storage_nodes": 5, "workload": "mixed", "allow_legacy_1d": True}),
        ("ent_legacy_6", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed", "allow_legacy_1d": True}),
        ("ent_legacy_7", {"edition": "enterprise", "storage_nodes": 7, "workload": "monorepo_forge", "allow_legacy_1d": True}),
        ("ent_10", {"edition": "enterprise", "storage_nodes": 10, "workload": "mixed"}),
        ("ent_12_strict", {"edition": "enterprise", "storage_nodes": 12, "workload": "mixed", "strict_power_of_two": True}),
        ("ent_24", {"edition": "enterprise", "storage_nodes": 24, "workload": "mixed"}),
        ("ent_25", {"edition": "enterprise", "storage_nodes": 25, "workload": "archive"}),
        ("ent_96", {"edition": "enterprise", "storage_nodes": 96, "workload": "mixed"}),
        ("ent_1025", {"edition": "enterprise", "storage_nodes": 1025, "workload": "archive", "objective": "capacity"}),
        ("ent_512_flim3", {"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "frontier_limit": 3}),
        ("ent_4096_unqual", {"edition": "enterprise", "storage_nodes": 4096, "workload": "extreme_durability", "force_single_cell": True, "allow_unqualified": True, "frontier_limit": 5}),
        ("ent_65536", {"edition": "enterprise", "storage_nodes": 65536, "workload": "archive"}),
        ("ent_1m", {"edition": "enterprise", "storage_nodes": 1048576, "workload": "mixed"}),
        ("ent_16_waterline_mc", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "node_capacities_tb": [2, 2, 4, 4, 8, 8, 8, 8, 10, 10, 10, 10, 12, 12, 12, 12]}),
        ("rej_edition_limit", {"edition": "community", "storage_nodes": 5, "workload": "mixed"}),
        ("rej_not_p2_6", {"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}),
        ("rej_not_p2_comm1", {"edition": "community", "storage_nodes": 1, "workload": "mixed"}),
        ("rej_empty_axis", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "requested_max_axis_width": 2, "requested_axis_parity": 2}),
        ("rej_gf_width", {"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "requested_max_axis_width": 512}),
        ("rej_dim_limit", {"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "requested_dimensions": 7}),
        ("rej_domain_alias", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "shared_rack_tor_alias": True}),
        ("rej_domain_overload_5111", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "rack_occupancy": [5, 1, 1, 1], "required_rack_failures": 1}),
        ("rej_node_coloc", {"edition": "enterprise", "storage_nodes": 8, "drives_per_node": 24, "workload": "mixed", "allow_node_colocation": True}),
        ("rej_hot_weaker_r0", {"edition": "enterprise", "storage_nodes": 8, "workload": "sequential_media", "required_any_failures": 2, "hot_replication": 0, "unified_sla": True}),
        ("rej_hot_weaker_r2", {"edition": "enterprise", "storage_nodes": 16, "workload": "archive", "required_any_failures": 2, "hot_replication": 2, "unified_sla": True}),
        ("rej_quorum_comm_2az", {"edition": "community", "storage_nodes": 4, "workload": "mixed", "az_count": 2, "required_az_failures": 1}),
        ("rej_quorum_bad_voters", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "raft_voters": 4}),
        ("rej_quorum_voter_loss", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "raft_voters": 5, "required_voter_losses": 3}),
        ("rej_stripe_too_large", {"edition": "enterprise", "storage_nodes": 131072, "workload": "mixed", "force_single_cell": True, "allow_unqualified": True}),
        ("rej_force_single_unqual", {"edition": "enterprise", "storage_nodes": 1024, "workload": "mixed", "force_single_cell": True}),
        ("rej_require_signed", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True}),
        ("bp_16_333322_any", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1}),
        ("bp_16_333322_r5", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1}),
        ("bp_16_333322_r6_f2", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 2, "requested_dimensions": 2, "requested_axis_parity": 2}),
        ("bp_16_4444_1d", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [4, 4, 4, 4], "required_rack_failures": 1, "requested_dimensions": 1}),
        ("bp_32_77774_r5_rej", {"edition": "enterprise", "storage_nodes": 32, "workload": "mixed", "rack_occupancy": [7, 7, 7, 7, 4], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1, "requested_max_axis_width": 4}),
        ("bp_32_77774_r6_ok", {"edition": "enterprise", "storage_nodes": 32, "workload": "mixed", "rack_occupancy": [7, 7, 7, 7, 4], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 2, "requested_max_axis_width": 4}),
        ("bp_16_8800_empty_az", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "az_occupancy": [8, 8, 0, 0], "required_az_failures": 1}),
        ("bp_8_332_az_r5_rej", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "az_occupancy": [3, 3, 2], "required_az_failures": 1, "requested_axis_parity": 1}),
        ("bp_8_332_az_r6_rej", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "az_occupancy": [3, 3, 2], "required_az_failures": 1, "requested_axis_parity": 2}),
        ("bp_64_8racks_4az", {"edition": "enterprise", "storage_nodes": 64, "workload": "monorepo_forge", "rack_count": 8, "required_rack_failures": 1, "az_count": 4, "required_az_failures": 1}),
        ("bp_10_spares_wl", {"edition": "enterprise", "storage_nodes": 10, "workload": "mixed", "rack_occupancy": [3, 3, 2, 2], "required_rack_failures": 1}),
        ("bp_comm4_rack_overload", {"edition": "community", "storage_nodes": 4, "workload": "mixed", "rack_occupancy": [2, 1, 1], "required_rack_failures": 1}),
        ("ni_missing_all", {}),
        ("ni_missing_nodes_wl", {"edition": "enterprise"}),
        ("ni_missing_dom_info", {"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "required_rack_failures": 1}),
        ("inv_early_rf_str", {"required_rack_failures": "1"}),
        ("inv_unknown_edition", {"edition": "pro", "storage_nodes": 8, "workload": "mixed"}),
        ("inv_unknown_workload", {"edition": "enterprise", "storage_nodes": 8, "workload": "gaming"}),
        ("inv_unknown_objective", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "objective": "speed"}),
        ("inv_str_bool", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "unified_sla": "false"}),
        ("inv_nfp_str_bool", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "node_failure_profile": "false"}),
        ("inv_bad_shard_bytes", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "shard_bytes": 12345}),
        ("inv_bad_caps_len", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "node_capacities_tb": [1, 2]}),
        ("inv_conflict_dom_cnt", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "rack_count": 5, "rack_occupancy": [2, 2, 2, 2], "required_rack_failures": 1}),
        ("inv_bg_share_zero", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "repair_window_sec": 3600, "bg_share": 0}),
        ("inv_bg_share_gt1", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "repair_window_sec": 3600, "bg_share": 1.5}),
        ("rw_ok", {"edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive", "repair_window_sec": 20000, "live_bytes_per_drive_tb": 4.0}),
        ("rw_exceeded", {"edition": "enterprise", "storage_nodes": 64, "workload": "nvme_rebuild_sensitive", "repair_window_sec": 100.0}),
        ("sla_unsat_99", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "required_any_failures": 99}),
        ("sync_coded_r0_ok", {"edition": "enterprise", "storage_nodes": 8, "workload": "sequential_media", "required_any_failures": 2, "hot_replication": 0, "sync_coded_staging": True, "unified_sla": True}),
        ("q_sw_comm4_to_ent8", {"edition": "enterprise", "storage_nodes": 8, "workload": "monorepo_forge", "switch_from_sides": [4], "switch_from_parities": [1], "logical_bytes": 104857600}),
        ("q_sw_missing_lbytes", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "switch_from_sides": [8], "switch_from_parities": [1]}),
        ("q_sw_enospc", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "switch_from_sides": [8], "switch_from_parities": [1], "logical_bytes": 1073741824, "free_target_bytes": 1024}),
        ("q_sw_append_q_cond", {"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "switch_from_sides": [8], "switch_from_parities": [1], "logical_bytes": 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "APPEND_Q"}),
        ("qual_signed_valid", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True, "qualification_manifest": str(p_ok), "qualification_public_key_pem": str(pub)}),
        ("qual_signed_nopub", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "qualification_manifest": str(p_ok)}),
        ("qual_signed_badsha", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "qualification_manifest": str(p_badsha), "qualification_public_key_pem": str(pub)}),
        ("qual_signed_badschema", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "qualification_manifest": str(p_badsc)}),
        ("qual_signed_missing", {"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "qualification_manifest": str(tp / "missing.json")}),
    ]
    switch_cases = [
        ("sw_restripe_8_to_16", {"from_sides": [8], "from_parities": [1], "to_sides": [4, 4], "to_parities": [1, 1], "logical_bytes": 100000000}),
        ("sw_big_l_u128", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 6 * (1 << 54) + 1, "shard_bytes": 4096}),
        ("sw_append_q_cond", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [1, 2], "logical_bytes": 6 * 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "APPEND_Q"}),
        ("sw_append_q_cert", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [1, 2], "logical_bytes": 6 * 4194304, "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True, "requested_fast_path": "APPEND_Q"}),
        ("sw_append_q_interior_rej", {"from_sides": [4, 4], "from_parities": [1, 1], "to_sides": [4, 4], "to_parities": [2, 1], "logical_bytes": 4 * 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "APPEND_Q"}),
        ("sw_drop_q_multistripe_rej", {"from_sides": [8], "from_parities": [2], "to_sides": [8], "to_parities": [1], "logical_bytes": 7 * 4194304, "removed_planes_zero_padded": True, "requested_fast_path": "DROP_Q"}),
        ("sw_drop_q_single_ok", {"from_sides": [8], "from_parities": [2], "to_sides": [8], "to_parities": [1], "logical_bytes": 6 * 4194304, "removed_planes_zero_padded": True, "all_six_stripe_proofs_certified": True, "requested_fast_path": "DROP_Q"}),
        ("sw_enospc_agg", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 10 * 1024**3, "free_target_bytes": 1024}),
        ("sw_enospc_perdev", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 6 * 4194304, "per_device_free_bytes": 1024}),
        ("sw_str_bool", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2], "logical_bytes": 4194304, "all_six_stripe_proofs_certified": "false", "requested_fast_path": "APPEND_Q"}),
        ("sw_needs_input", {"from_sides": [8], "from_parities": [1], "to_sides": [8], "to_parities": [2]}),
        ("sw_bad_geom", {"from_sides": [2], "from_parities": [2], "to_sides": [8], "to_parities": [1], "logical_bytes": 4194304}),
    ]
    flag_cases = [
        ("cli_comm4", ["--query", "--edition", "community", "--nodes", "4", "--workload", "mixed", "--objective", "balanced", "--json", "--truth-json", truth_json]),
        ("cli_ent64_rack8", ["--query", "--edition", "enterprise", "--nodes", "64", "--workload", "monorepo_forge", "--rack-count", "8", "--required-rack-failures", "1", "--json", "--truth-json", truth_json]),
        ("cli_sw_dropq", ["--plan-switch", "--from-sides", "8", "--from-parities", "2", "--to-sides", "8", "--to-parities", "1", "--logical-bytes", str(7 * 4194304), "--free-target-bytes", str(100 * 1024 * 1024), "--requested-fast-path", "DROP_Q", "--json", "--truth-json", truth_json]),
    ]

    checked = 0
    for name, payload in query_cases:
        checked += 1
        args = ["--query", "--request-json", "-", "--json", "--truth-json", truth_json]
        s = json.dumps(payload)
        p1 = subprocess.run([py_bin, py_script] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        p2 = subprocess.run([cpp_bin] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        if p1.returncode != p2.returncode or p1.stdout != p2.stdout:
            diff = "".join(difflib.unified_diff(p1.stdout.splitlines(True), p2.stdout.splitlines(True), fromfile="python", tofile="cpp"))
            raise AssertionError(f"Parity mismatch on {name} (rc {p1.returncode} vs {p2.returncode}):\n{diff[:1000]}")
    for name, payload in switch_cases:
        checked += 1
        args = ["--plan-switch", "--request-json", "-", "--json", "--truth-json", truth_json]
        s = json.dumps(payload)
        p1 = subprocess.run([py_bin, py_script] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        p2 = subprocess.run([cpp_bin] + args, input=s, text=True, capture_output=True, cwd=repo_root)
        if p1.returncode != p2.returncode or p1.stdout != p2.stdout:
            diff = "".join(difflib.unified_diff(p1.stdout.splitlines(True), p2.stdout.splitlines(True), fromfile="python", tofile="cpp"))
            raise AssertionError(f"Switch parity mismatch on {name} (rc {p1.returncode} vs {p2.returncode}):\n{diff[:1000]}")
    for name, args in flag_cases:
        checked += 1
        p1 = subprocess.run([py_bin, py_script] + args, text=True, capture_output=True, cwd=repo_root)
        p2 = subprocess.run([cpp_bin] + args, text=True, capture_output=True, cwd=repo_root)
        if p1.returncode != p2.returncode or p1.stdout != p2.stdout:
            diff = "".join(difflib.unified_diff(p1.stdout.splitlines(True), p2.stdout.splitlines(True), fromfile="python", tofile="cpp"))
            raise AssertionError(f"Flag parity mismatch on {name} (rc {p1.returncode} vs {p2.returncode}):\n{diff[:1000]}")

    checked += 2
    treq = json.dumps({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True, "qualification_manifest": str(p_badsig), "qualification_public_key_pem": str(pub)})
    pt1 = subprocess.run([py_bin, py_script, "--query", "--request-json", "-", "--json", "--truth-json", truth_json], input=treq, text=True, capture_output=True, cwd=repo_root)
    pt2 = subprocess.run([cpp_bin, "--query", "--request-json", "-", "--json", "--truth-json", truth_json], input=treq, text=True, capture_output=True, cwd=repo_root)
    jt1, jt2 = json.loads(pt1.stdout), json.loads(pt2.stdout)
    assert pt1.returncode == pt2.returncode == 2 and jt1["status"] == jt2["status"] == "REJECTED"
    assert jt1["input_digest"] == jt2["input_digest"] and jt1["rejections"][0]["code"] == jt2["rejections"][0]["code"] == "E_UNQUALIFIED_PROFILE"

    pm1 = subprocess.run([py_bin, py_script, "--query", "--request-json", "-", "--json", "--truth-json", truth_json], input="{malformed", text=True, capture_output=True, cwd=repo_root)
    pm2 = subprocess.run([cpp_bin, "--query", "--request-json", "-", "--json", "--truth-json", truth_json], input="{malformed", text=True, capture_output=True, cwd=repo_root)
    jm1, jm2 = json.loads(pm1.stdout), json.loads(pm2.stdout)
    assert pm1.returncode == pm2.returncode == 2 and jm1["status"] == jm2["status"] == "REJECTED"
    assert jm1["rejections"][0]["code"] == jm2["rejections"][0]["code"] == "E_INVALID_INPUT"

print(f"HRAID-010 C++/PYTHON BYTE-EXACT PARITY ({checked} adversarial queries + Truth JSON/MD regen): OK")
PY

# 4. Blueprint v2.2 Fast Verifier Non-Regression (all 9 v2.2 checks + byte-exact advisor truth & -O self-test)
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
adv = rep["checks"]["v22_advisor_truth_derivation"]
assert adv["byte_exact_json_regen"] is True and adv["byte_exact_md_regen"] is True, adv
assert adv["python_O_self_test"]["passed"] is True, adv
assert all(adv["python_O_self_test"]["cli_smoke"].values()), adv
assert rep["repo_immutable_during_run"] is True, rep
print(f"verify_v22_blueprint.py --mode fast (all 9 v2.2 checks + advisor truth + 6 CLI smokes): OK (elapsed={rep['elapsed_seconds']}s)")
PY

# 5. Compiler Depfiles, Boundary Audit (+ Negative Sibling-Leaf Test) & CMake Build
for hdr in include/harnessfs/raid/advisor/*.hpp; do
  tag="$(echo "${hdr}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wno-pragma-once-outside-header \
    -Iinclude -x c++ -fsyntax-only -MD -MF "${BUILD_DIR}/dep/${tag}.d" "${hdr}"
done
for src in "${HRAID010_SRCS[@]}"; do
  tag="$(echo "${src}" | tr '/.' '__')"
  "${CXX_BIN}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    ${OPENSSL_INC_ARGS[@]+"${OPENSSL_INC_ARGS[@]}"} \
    -fsyntax-only -MD -MF "${BUILD_DIR}/dep/${tag}.d" "${src}"
done

cat > "${BUILD_DIR}/dep_neg/neg_sibling_leaf.d" <<'NEGDEP'
neg_sibling_leaf.o: src/raid/advisor/topology_advisor_engine.cc include/harnessfs/codec/codec.hpp
NEGDEP
if "${PYTHON_BIN}" tools/build/verify_module_boundaries.py --repo-root "${REPO_ROOT}" --milestone M-000 --build-dir "${BUILD_DIR}/dep_neg" --skip-cargo --json >/dev/null 2>&1; then
  fail "negative boundary test failed to reject forbidden include/harnessfs/codec/codec.hpp edge"
fi

if command -v cmake >/dev/null 2>&1; then
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}/cmake" -DHFS_ENABLE_CPP=ON -DHFS_ENABLE_RUST=OFF -DHFS_BUILD_TESTING=ON ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}
  cmake --build "${BUILD_DIR}/cmake" --target hfs_raid_advisor hfs_raid_advisor_test -j 8
  ctest --test-dir "${BUILD_DIR}/cmake" --output-on-failure -R '^cpp\.raid_advisor_test$'
fi

# 6. Hash-Duplication Lint, Module Boundaries & Security Scan across Python Interpreters
for py in "${PY_INTERPRETERS[@]}"; do
  "${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --self-test
  LINT_M010="$("${py}" tests/cpp/platform/crypto/check_no_hash_duplication.py --repo-root "${REPO_ROOT}" --milestone M-010 --json)"
  "${py}" - "${LINT_M010}" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
assert rep["passed"] is True and rep["violations_count"] == 0, rep
hits = [v for v in rep.get("violations", []) if v.get("file", "").startswith(("include/harnessfs/raid/advisor/", "src/raid/advisor/"))]
assert not hits, f"HRAID-010 hash-duplication violations: {hits}"
print(f"check_no_hash_duplication --milestone M-010 (Python {rep['python_version']}): OK (HRAID-010 hits=0)")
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

# 7. b3ehive Blueprint & Budget Validation
"${B3EHIVE_BIN}" validate stack Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget
"${B3EHIVE_BIN}" validate boundaries Docs/refactor/blueprint_stack.json --repo-root "${REPO_ROOT}" --strict-budget

"${PYTHON_BIN}" - <<'PY'
import subprocess
code_pfx = ("include/harnessfs/raid/advisor/", "src/raid/advisor/", "tests/cpp/raid/advisor/")
code_exact = {"verify/gates/HRAID-010.sh"}
owned_exact = code_exact | {
    "Docs/refactor/verify/advisor_query.py",
    "Docs/refactor/Blueprint_Topology_Advisor_Truth.md",
    "Docs/refactor/Blueprint_Topology_Advisor_Truth.json",
}
is_owned = lambda p: p in owned_exact or p.startswith(code_pfx)

def sum_numstat(args):
    n = 0
    for line in subprocess.check_output(args, text=True).splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            n += int(parts[0]) + int(parts[1])
    return n

commits = [c for c in subprocess.check_output(["git", "log", "--format=%H", "-n", "5", "--", *code_pfx, *code_exact], text=True).splitlines() if c]
committed = 0
for sha in commits:
    for p in subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha], text=True).splitlines():
        if p and not is_owned(p):
            raise AssertionError(f"HRAID-010 commit {sha} touched non-owned path {p}")
    committed += sum_numstat(["git", "show", "--no-renames", "--numstat", "--format=", sha])

uncommitted = sum_numstat(["git", "diff", "--no-renames", "--numstat", "HEAD", "--", *code_pfx, *owned_exact])
for p in subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *code_pfx, *owned_exact], text=True).splitlines():
    if p:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            uncommitted += sum(1 for _ in fh)

mode = "mixed" if (committed and uncommitted) else ("pre-commit" if uncommitted else "post-commit")
if mode == "post-commit":
    assert commits, "no commit touching HRAID-010 owned paths"
total = committed + uncommitted
print(f"HRAID-010 changed lines ({mode}): {total}")
assert 0 < total < 4300, f"exceeded HRAID-010 budget_loc 4300: {total}"
assert total < 5000, f"exceeded Design Spec hard cap 5000: {total}"
PY

echo "HRAID-010 GATE: ALL CHECKS PASSED"
