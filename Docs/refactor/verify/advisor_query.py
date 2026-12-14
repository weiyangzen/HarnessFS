#!/usr/bin/env python3
"""HarnessFS v2.2 Mechanically Derived Agentic Topology Advisor & Truth-Source Generator.

Authority hierarchy:
  Normative Blueprints & Specs (13 pinned files: blueprint_stack.json + 00..07 + specs/*.md)
    -> Deterministic Reference Enumerator & GF(2^8) Oracle (this script, matching C++ HRAID-010)
      -> Machine-Readable Catalog (Docs/refactor/Blueprint_Topology_Advisor_Truth.json)
        -> Agentic Truth Document (Docs/refactor/Blueprint_Topology_Advisor_Truth.md) + CLI Queries

Zero external dependencies (Python 3.8+ stdlib only — compatible with macOS /usr/bin/python3 3.9 & Python 3.10+).
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

SPEC_VERSION = "harnessfs.v2.2.topology_advisor.v3"

TRUTH_SOURCE_FILES: List[str] = [
    "Docs/refactor/blueprint_stack.json",
    "Docs/refactor/00_Master_Refactor_Blueprint.md",
    "Docs/refactor/01_Platform_Foundation_Blueprint.md",
    "Docs/refactor/02_HA_Distributed_Storage_Blueprint.md",
    "Docs/refactor/03_Performance_FastPath_Blueprint.md",
    "Docs/refactor/04_Security_Hardening_Blueprint.md",
    "Docs/refactor/05_File_Version_Control_Blueprint.md",
    "Docs/refactor/06_Monorepo_GitLab_Blueprint.md",
    "Docs/refactor/07_Hypercube_Product_RAID_Blueprint.md",
    "Docs/refactor/specs/wire_and_ports_v2.md",
    "Docs/refactor/specs/monorepo_gitlab_v21.md",
    "Docs/refactor/specs/verification_and_handoff_v2.md",
    "Docs/refactor/specs/hypercube_product_raid_v22.md",
]

ADMISSIBLE_SHARD_BYTES: Tuple[int, ...] = (
    4 * 1024,
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1 * 1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
)

MANDATORY_REJECTION_CODES: Dict[str, str] = {
    "E_EDITION_LIMIT": "Community edition exceeds 4 storage nodes (2..4 storage nodes only; use Enterprise for legacy 5..7 1D EC or 8..unlimited 2^K Product RAID).",
    "E_NOT_POWER_OF_TWO": "Requested Enterprise Product-RAID cell node count does not factor into valid 2^{b_i} power-of-two axes (minimum 8 = 2^3; use allow_legacy_1d=true for 5..7 legacy Enterprise 1D EC continuity).",
    "E_EMPTY_AXIS": "Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2).",
    "E_GF_WIDTH": "Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8; valid k_i <= 255 for RAID-5, k_i <= 254 for RAID-6).",
    "E_DIMENSION_LIMIT": "Requested hypercube dimensions exceed v2.2 maximum (d > 6).",
    "E_DOMAIN_ALIAS": "Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch).",
    "E_DOMAIN_OVERLOAD": "Required domain failure removes > p_i slices under capacity-bounded bin-packing & actual domain occupancy (e.g., 3/3/2 AZs, 5/1/1/1 racks, or [3,3,3,3,2,2] packing contention).",
    "E_NODE_COLOCATION": "Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA.",
    "E_HOT_WEAKER_THAN_SLA": "Acknowledged HOT tier (including unaligned tails when r=0 without synchronous coded staging) cannot satisfy the claimed unified arbitrary-failure SLA.",
    "E_QUORUM_UNAVAILABLE": "Required node or occupied-domain outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1) or uses an unsupported voter group size.",
    "E_STRIPE_TOO_LARGE": "Single-cell stripe width exceeds maximum mathematical/buffering limits; federate across multiple cells (N = M * N_cell).",
    "E_MIGRATION_ENOSPC": "Per-device/per-domain free capacity is below exact integer C_target = ceil_div(L, D_t*B_shard)*N_t*B_shard plus HOT/repair/delta reserves.",
    "E_APPEND_Q_INELIGIBLE": "Requested APPEND_Q or DROP_Q violates compact-stride logical-index equivalence (L <= min(D_s,D_t)*B_shard), nonzero removed-plane checks, or one of the 6 compatibility conditions; use immutable RESTRIPE.",
    "E_UNQUALIFIED_PROFILE": "Geometry is mathematically valid over GF(2^8) but lacks a cryptographically verified signed M-055 qualification manifest matching the exact deployment tuple.",
}

EXTRA_VALIDATION_CODES: Dict[str, str] = {
    "E_INVALID_INPUT": "Request violates strict schema validation (unknown enum, non-int/boolean/NaN/non-positive numeric field, malformed JSON, conflicting domain count/occupancy, or invalid shard_bytes).",
    "E_REPAIR_WINDOW_EXCEEDED": "Physical repair-time lower bound T_repair_min exceeds requested repair_window_sec.",
    "SLA_UNSATISFIABLE": "No valid geometry at the requested scale can satisfy the requested arbitrary failure tolerance F_any.",
}

AGENT_ANTIPATTERNS: List[str] = [
    "Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.",
    "Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).",
    "Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).",
    "Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).",
    "Never infer physical fault-domain independence or uniform occupancy from coordinate names without actual topology incidence & bin-packing proof.",
    "Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).",
    "Never claim fixed-width RAID-5 -> RAID-6 or DROP_Q is always metadata-only, zero-allocation, or Append-Q eligible (interior-axis stride shifts, multi-stripe DROP_Q & P relocation must be proven!).",
    "Never promise zero migration headroom or zero lifecycle write amplification (always quote disjoint WA_lifecycle and exact integer per-device C_target).",
    "Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.",
    "Never equate COLD shard tolerance with end-to-end object durability when metadata/manifests/HOT use lower replication (always report F_cold, F_hot, F_metadata, and F_e2e separately!).",
    "Never present an unsigned or unverified-signature manifest as production-qualified without cryptographically verifying M-055 compatibility/w6/qualification_profiles.json.",
]

WORKLOAD_PROFILES: Dict[str, Dict[str, Any]] = {
    "archive": {
        "prefer": "Wide 1D RAID-6 or efficient 2D (e.g. 8x8 5/5 or 16x16 5/5) maximizing effective fleet eta",
        "avoid": "High-dimensional low-efficiency cubes (4^6) unless extreme durability is explicitly mandated",
        "hot_replication": 2,
        "hot_fraction_h": 0.90,
        "direct_cold_fraction_b": 0.10,
        "coldify_ratio_c": 0.88,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.98,
        "default_objective": "capacity",
    },
    "random_vm": {
        "prefer": "Strong replicated HOT log (REP3) + bounded coldification + short local repair axis (min k_i <= 7)",
        "avoid": "In-place product parity updates or wide cross-rack repair axes",
        "hot_replication": 3,
        "hot_fraction_h": 1.00,
        "direct_cold_fraction_b": 0.00,
        "coldify_ratio_c": 0.65,
        "stripe_fill_ub": 1.00,
        "stripe_fill_uc": 0.92,
        "default_objective": "repair_locality",
    },
    "monorepo_forge": {
        "prefer": "HOT metadata & small objects + immutable packed HFPC COLD extents in balanced 2D/3D cells (e.g. 8x8 5/5 or 5/6, 8x4 5/5)",
        "avoid": "Per-file enormous EC stripes or unbatched random small-object parity updates",
        "hot_replication": 3,
        "hot_fraction_h": 0.95,
        "direct_cold_fraction_b": 0.05,
        "coldify_ratio_c": 0.78,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.95,
        "default_objective": "balanced",
    },
    "sequential_media": {
        "prefer": "Direct full-stripe COLD bypass (b=0.95) with REP2/REP3 tail protection avoiding double HOT+COLD staging",
        "avoid": "Mandatory double staging through HOT log or unprotected r=0 tails under unified SLA",
        "hot_replication": 2,
        "hot_fraction_h": 0.05,
        "direct_cold_fraction_b": 0.95,
        "coldify_ratio_c": 0.05,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.95,
        "default_objective": "capacity",
    },
    "nvme_rebuild_sensitive": {
        "prefer": "Short intra-rack local repair axis (s_i=4 or s_i=8 -> R_repair <= 6 or 7) to meet NVMe repair windows",
        "avoid": "Wide WAN or 16/32-wide 1D repair lines",
        "hot_replication": 3,
        "hot_fraction_h": 0.90,
        "direct_cold_fraction_b": 0.10,
        "coldify_ratio_c": 0.80,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.95,
        "default_objective": "repair_locality",
    },
    "extreme_durability": {
        "prefer": "Multi-D mixed RAID-5/6 paired with matching metadata/HOT durability or explicit 3-layer durability disclosure",
        "avoid": "Equating total parity P to arbitrary tolerance or hiding REP2/REP3 metadata/HOT under high-D COLD SLA",
        "hot_replication": 3,
        "hot_fraction_h": 0.85,
        "direct_cold_fraction_b": 0.15,
        "coldify_ratio_c": 0.80,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.95,
        "default_objective": "durability",
    },
    "mixed": {
        "prefer": "Balanced 2D/3D cells (e.g. 4x4 5/5, 8x4 5/5, 8x8 5/5, 8x8 5/6) with Hot-Log->Cold-Hypercube batching",
        "avoid": "Single giant cell beyond 256-512 nodes when multi-cell federation isolates blast radius better",
        "hot_replication": 3,
        "hot_fraction_h": 0.90,
        "direct_cold_fraction_b": 0.10,
        "coldify_ratio_c": 0.75,
        "stripe_fill_ub": 0.99,
        "stripe_fill_uc": 0.94,
        "default_objective": "balanced",
    },
}

VALID_EDITIONS = {"community", "enterprise"}
VALID_OBJECTIVES = {"balanced", "capacity", "durability", "repair_locality"}

INITIAL_QUALIFICATION_TARGETS: set = {
    tuple(sorted(zip(s, p), key=lambda x: (-x[0], x[1])))
    for s, p in [
        ((2,), (1,)),
        ((3,), (1,)),
        ((4,), (1,)),
        ((8,), (1,)),
        ((8,), (2,)),
        ((4, 4), (1, 1)),
        ((4, 4), (1, 2)),
        ((4, 4), (2, 2)),
        ((8, 4), (1, 1)),
        ((8, 4), (1, 2)),
        ((8, 4), (2, 1)),
        ((8, 8), (1, 1)),
        ((8, 8), (1, 2)),
        ((8, 8), (2, 2)),
        ((4, 4, 4), (1, 1, 1)),
        ((16, 8), (1, 1)),
        ((16, 8), (2, 1)),
        ((16, 16), (1, 1)),
        ((16, 16), (1, 2)),
        ((16, 16), (2, 2)),
        ((8, 8, 8), (1, 1, 1)),
        ((8, 8, 8), (1, 1, 2)),
    ]
}

MAX_DEFAULT_CELL_NODES = 512
MAX_MATHEMATICAL_CELL_NODES = 65536
_HAS_BIT_COUNT = hasattr(int, "bit_count")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def popcount(x: int) -> int:
    """Python 3.8+ portable population count (immune to Python 3.9 lack of int.bit_count, V22-GRILL-R3-01)."""
    return x.bit_count() if _HAS_BIT_COUNT else bin(x).count("1")


def require(cond: bool, msg: str) -> None:
    """Unconditional validation check immune to `python3 -O` assert stripping."""
    if not cond:
        raise RuntimeError(msg)


def is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def exact_log2(n: int) -> int:
    return n.bit_length() - 1


def ceil_div(num: int, den: int) -> int:
    require(num >= 0 and den > 0, f"Invalid ceil_div({num}, {den})")
    return (num + den - 1) // den


def canonical_geom_key(sides: Sequence[int], parities: Sequence[int]) -> Tuple[Tuple[int, int], ...]:
    return tuple(sorted(zip(sides, parities), key=lambda x: (-x[0], x[1])))


def unordered_compositions(total: int, parts: int, lo: int = 1, hi: int = 8) -> List[Tuple[int, ...]]:
    out: List[Tuple[int, ...]] = []

    def rec(rem: int, left: int, max_v: int, acc: List[int]) -> None:
        if left == 1:
            if lo <= rem <= min(hi, max_v):
                out.append(tuple(acc + [rem]))
            return
        upper = min(hi, max_v, rem - (left - 1) * lo)
        lower = max(lo, ceil_div(rem, left))
        for v in range(upper, lower - 1, -1):
            acc.append(v)
            rec(rem - v, left - 1, v, acc)
            acc.pop()

    rec(total, parts, hi, [])
    return out


def compressed_balanced_slice_counts(slices: int, domains: int) -> List[Tuple[int, int]]:
    if domains <= 0:
        return [(slices, 1)]
    base, rem = divmod(slices, domains)
    res: List[Tuple[int, int]] = []
    if rem > 0:
        res.append((base + 1, rem))
    if domains - rem > 0 and base > 0:
        res.append((base, domains - rem))
    return res


def sum_top_f_compressed(comp: List[Tuple[int, int]], f: int) -> int:
    total = 0
    rem = f
    for sz, cnt in comp:
        take = min(rem, cnt)
        total += sz * take
        rem -= take
        if rem <= 0:
            break
    return total


def validate_hfpr_geometry(
    sides: Sequence[Any],
    parities: Sequence[Any],
    shard_bytes: Any = 4 * 1024 * 1024,
    allow_legacy_hfsp: bool = False,
) -> List[Dict[str, str]]:
    """Shared strict HFPR validator (optionally admitting legacy 2..7 HFSP v2.0 1D EC as migration source, V22-GRILL-R3-08)."""
    errs: List[Dict[str, str]] = []
    if not isinstance(sides, (list, tuple)) or not isinstance(parities, (list, tuple)) or not sides or not parities or len(sides) != len(parities):
        errs.append({"code": "E_INVALID_INPUT", "detail": "Geometry sides and parities must be non-empty arrays of identical arity."})
        return errs
    if len(sides) > 6:
        errs.append({"code": "E_DIMENSION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_DIMENSION_LIMIT"]})
    if not is_exact_int(shard_bytes) or shard_bytes not in ADMISSIBLE_SHARD_BYTES:
        errs.append({"code": "E_INVALID_INPUT", "detail": f"shard_bytes={shard_bytes!r} must be exact int in {ADMISSIBLE_SHARD_BYTES}."})
    for idx, (s, p) in enumerate(zip(sides, parities)):
        if not is_exact_int(s) or not is_exact_int(p):
            errs.append({"code": "E_INVALID_INPUT", "detail": f"Axis {idx} width/parity must be integers."})
            continue
        if p not in (1, 2):
            errs.append({"code": "E_INVALID_INPUT", "detail": f"Axis {idx} parity p_i={p} must be 1 (RAID-5) or 2 (RAID-6)."})
        if s > 256:
            errs.append({"code": "E_GF_WIDTH", "detail": MANDATORY_REJECTION_CODES["E_GF_WIDTH"]})
        if s <= p:
            errs.append({"code": "E_EMPTY_AXIS", "detail": MANDATORY_REJECTION_CODES["E_EMPTY_AXIS"]})
        is_leg_1d = allow_legacy_hfsp and len(sides) == 1 and 2 <= s <= 7 and (s - p) >= 1 and (s - p) <= 4
        if not is_power_of_two(s) and not is_leg_1d:
            errs.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
    if not errs:
        n_c = math.prod(sides)
        is_leg_1d = allow_legacy_hfsp and len(sides) == 1 and 2 <= n_c <= 7
        if not is_leg_1d and n_c < 8:
            errs.append({"code": "E_NOT_POWER_OF_TWO", "detail": f"Enterprise Product-RAID cell size N_c={n_c} < minimum 8 (2^3)."})
        if n_c > MAX_MATHEMATICAL_CELL_NODES:
            errs.append({"code": "E_STRIPE_TOO_LARGE", "detail": MANDATORY_REJECTION_CODES["E_STRIPE_TOO_LARGE"]})
    return errs


def load_signed_qualification_manifest(
    path_str: Optional[str],
    public_key_pem: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], bool, Optional[str]]:
    """Load and cryptographically verify M-055 qualification manifest (never trusting arbitrary hex strings, V22-GRILL-R3-09!)."""
    if not path_str:
        return None, False, None
    p = pathlib.Path(path_str)
    if not p.is_file():
        return None, False, f"qualification manifest not found: {path_str}"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, False, f"malformed qualification manifest: {exc}"
    if not isinstance(data, dict) or data.get("schema") != "harnessfs.w6.qualification_profiles.v1":
        return None, False, "qualification manifest missing required schema 'harnessfs.w6.qualification_profiles.v1'"
    sig_hex = data.get("ed25519_signature_hex", "")
    man_sha = data.get("manifest_sha256", "")
    key_id = data.get("signer_key_id", "")
    if not isinstance(sig_hex, str) or not _HEX128_RE.match(sig_hex):
        return None, False, "qualification manifest ed25519_signature_hex must be exactly 128 hex characters (64 B Ed25519 signature)"
    if not isinstance(man_sha, str) or not _HEX64_RE.match(man_sha) or not isinstance(key_id, str) or not key_id:
        return None, False, "qualification manifest missing valid manifest_sha256 (64 hex) or signer_key_id"

    # Recompute canonical unsigned payload SHA-256
    unsigned = {k: v for k, v in data.items() if k not in ("ed25519_signature_hex", "manifest_sha256")}
    unsigned_bytes = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual_sha = hashlib.sha256(unsigned_bytes).hexdigest()
    if actual_sha != man_sha.lower():
        return None, False, f"qualification manifest_sha256 mismatch: computed {actual_sha[:12]} != declared {man_sha[:12]}"

    # Cryptographic Ed25519 verification via OpenSSL if public_key_pem is provided; otherwise mark cryptographically unverified!
    crypto_verified = False
    if public_key_pem:
        pub_p = pathlib.Path(public_key_pem)
        if not pub_p.is_file():
            return None, False, f"qualification public key not found: {public_key_pem}"
        with tempfile.TemporaryDirectory() as td:
            msg_f = pathlib.Path(td) / "msg.bin"
            sig_f = pathlib.Path(td) / "sig.bin"
            msg_f.write_bytes(unsigned_bytes)
            sig_f.write_bytes(bytes.fromhex(sig_hex))
            proc = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(msg_f), "-sigfile", str(sig_f)],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                return None, False, f"Ed25519 signature verification failed: {proc.stderr.strip()[:120]}"
            crypto_verified = True
    return data, crypto_verified, None


def check_signed_qualification(
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    shard_bytes: int,
    cells: int,
    total_nodes: int,
    domain_layout_sig: str,
    manifest: Optional[Dict[str, Any]],
    crypto_verified: bool,
) -> str:
    ckey = canonical_geom_key(sides, parities)
    if manifest is not None:
        for prof in manifest.get("qualified_profiles", []):
            p_sides = tuple(prof.get("sides", []))
            p_par = tuple(prof.get("parities", []))
            p_cells = int(prof.get("max_qualified_cells", 1))
            p_dom = str(prof.get("domain_layout", "any"))
            p_fault = prof.get("fault_cells_verified", False) is True
            if (
                canonical_geom_key(p_sides, p_par) == ckey
                and int(prof.get("shard_bytes", 0)) == shard_bytes
                and int(prof.get("max_qualified_nodes", 0)) >= total_nodes
                and p_cells >= cells
                and p_fault
                and (p_dom == "any" or p_dom == domain_layout_sig)
            ):
                return "QUALIFIED_SIGNED" if crypto_verified else "MANIFEST_SIG_UNVERIFIED_IN_STDLIB"
        return "MATHEMATICAL_ONLY"
    if ckey in INITIAL_QUALIFICATION_TARGETS:
        return "UNVERIFIED_INITIAL_CANDIDATE"
    return "MATHEMATICAL_ONLY"


def compute_waterline_efficiency(
    cell_capacities_tb: Optional[List[float]],
    cell_nodes: int,
    cells: int,
    eta: float,
    spare_nodes: int,
) -> Tuple[float, float, float, float]:
    total_active = cells * cell_nodes
    total_inv = total_active + spare_nodes
    if not cell_capacities_tb:
        eff_eta = eta * (total_active / total_inv) if total_inv > 0 else eta
        return 0.0, 0.0, 0.0, eff_eta
    caps = sorted(cell_capacities_tb, reverse=True)
    total_raw = sum(caps)
    active_caps = caps[:total_active]
    usable_raw = 0.0
    for c_idx in range(cells):
        chunk = active_caps[c_idx * cell_nodes : (c_idx + 1) * cell_nodes]
        if len(chunk) < cell_nodes:
            break
        usable_raw += min(chunk) * cell_nodes
    usable_logical = usable_raw * eta
    stranded_raw = max(0.0, total_raw - usable_raw)
    fleet_eta = (usable_logical / total_raw) if total_raw > 0 else 0.0
    return round(usable_logical, 4), round(total_raw, 4), round(stranded_raw, 4), fleet_eta


def compute_feature_mask(edition: str, cells: int, workload: str, has_switch: bool, is_legacy_1d: bool = False) -> str:
    """Exact required feature mask combining Community/Enterprise, Forge (0x0030), Product RAID (0x0200), Switch (0x0400), Federation (0x0800) (V22-GRILL-R3-08)."""
    mask = 0x000F
    if edition == "enterprise":
        if workload == "monorepo_forge":
            mask |= 0x0030
        if not is_legacy_1d:
            mask |= 0x0200
            if cells > 1:
                mask |= 0x0800
        if has_switch:
            mask |= 0x0600  # switch requires {9, 10}
    return f"0x{mask:04X}"


def eval_geometry(
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    cells: int = 1,
    edition: str = "enterprise",
    workload: str = "mixed",
    hot_replication: int = 3,
    metadata_replication: int = 3,
    hot_fraction_h: float = 0.90,
    direct_cold_fraction_b: float = 0.10,
    coldify_ratio_c: float = 0.75,
    stripe_fill_ub: float = 0.99,
    stripe_fill_uc: float = 0.94,
    spare_nodes: int = 0,
    shard_bytes: int = 4 * 1024 * 1024,
    federation_note: str = "",
    node_capacities_tb: Optional[List[float]] = None,
    manifest: Optional[Dict[str, Any]] = None,
    manifest_crypto_verified: bool = False,
    domain_layout_sig: str = "any",
    sync_coded_staging: bool = False,
    has_switch: bool = False,
    is_legacy_1d: bool = False,
) -> Dict[str, Any]:
    d = len(sides)
    ks = tuple(s - p for s, p in zip(sides, parities))
    n_c = math.prod(sides)
    data_pos = math.prod(ks)
    parity_pos = n_c - data_pos
    eta = data_pos / n_c
    wa_cold = n_c / data_pos
    d_min = math.prod(p + 1 for p in parities)
    f_any_cold = d_min - 1
    r_repair = min(ks)

    wa_data_path = hot_fraction_h * hot_replication + (direct_cold_fraction_b / stripe_fill_ub + coldify_ratio_c / stripe_fill_uc) * wa_cold
    has_repl_axis = any(s == 2 and p == 1 for s, p in zip(sides, parities))

    total_active = cells * n_c
    usable_tb, raw_tb, stranded_tb, fleet_eta = compute_waterline_efficiency(node_capacities_tb, n_c, cells, eta, spare_nodes)

    f_hot = f_any_cold if (hot_replication == 0 and sync_coded_staging) else max(0, hot_replication - 1)
    f_meta = max(0, metadata_replication - 1)
    f_e2e = min(f_any_cold, f_meta, f_hot if hot_fraction_h > 0 else f_any_cold)

    qual_status = check_signed_qualification(sides, parities, shard_bytes, cells, total_active, domain_layout_sig, manifest, manifest_crypto_verified)
    req_mask = compute_feature_mask(edition, cells, workload, has_switch, is_legacy_1d)

    raid_label = "/".join("5(repl)" if (s == 2 and p == 1) else ("5" if p == 1 else "6") for s, p in zip(sides, parities))
    geom_str = "x".join(str(s) for s in sides)
    return {
        "edition": edition,
        "required_feature_mask": req_mask,
        "cells": cells,
        "cell_nodes": n_c,
        "total_active_nodes": total_active,
        "spare_nodes": spare_nodes,
        "dimensions": d,
        "sides": list(sides),
        "parities": list(parities),
        "data_per_axis": list(ks),
        "shard_bytes": shard_bytes,
        "geometry_label": f"{cells}x({geom_str})" if cells > 1 else geom_str,
        "raid_axes_label": raid_label,
        "has_replication_axis": has_repl_axis,
        "data_positions": data_pos,
        "parity_positions": parity_pos,
        "efficiency_eta": round(eta, 6),
        "efficiency_pct": round(eta * 100.0, 2),
        "effective_fleet_efficiency_eta": round(fleet_eta, 6),
        "effective_fleet_efficiency_pct": round(fleet_eta * 100.0, 2),
        "waterline_usable_logical_tb": usable_tb if node_capacities_tb else None,
        "total_inventory_raw_tb": raw_tb if node_capacities_tb else None,
        "stranded_raw_tb": stranded_tb if node_capacities_tb else None,
        "wa_cold_full_stripe": round(wa_cold, 4),
        "wa_inplace_avoided": d_min,
        "wa_lifecycle_data_path_est": round(wa_data_path, 4),
        "wa_gc_and_meta_note": "workload_dependent_measured_at_runtime",
        "d_min_stopping_set": d_min,
        "f_any_guaranteed": f_any_cold,
        "durability_layers": {
            "cold_shard_f_any": f_any_cold,
            "hot_tier_f_any": f_hot,
            "metadata_manifest_f_any": f_meta,
            "end_to_end_object_f_any": f_e2e,
        },
        "r_repair_min_reads": r_repair,
        "r_repair_scope_note": "worst_case_uninformed_whole_symbol_lower_bound; actual_selected_axis >= r_repair_min_reads",
        "qualification_status": qual_status,
        "federation_note": federation_note,
    }


def enumerate_cell_candidates(
    cell_exponent_B: int,
    workload: str,
    hot_replication: int,
    metadata_replication: int,
    wp: Dict[str, Any],
    cells: int = 1,
    spare_nodes: int = 0,
    shard_bytes: int = 4 * 1024 * 1024,
    federation_note: str = "",
    node_capacities_tb: Optional[List[float]] = None,
    manifest: Optional[Dict[str, Any]] = None,
    manifest_crypto_verified: bool = False,
    domain_layout_sig: str = "any",
    sync_coded_staging: bool = False,
    has_switch: bool = False,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: set = set()
    max_d = min(6, cell_exponent_B)
    for d in range(1, max_d + 1):
        for b_tuple in unordered_compositions(cell_exponent_B, d, 1, 8):
            sides = tuple(1 << b for b in b_tuple)
            for p_tuple in itertools.product((1, 2), repeat=d):
                if any(s <= p for s, p in zip(sides, p_tuple)):
                    continue
                key = canonical_geom_key(sides, p_tuple)
                if key in seen:
                    continue
                seen.add(key)
                c_sides = tuple(x[0] for x in key)
                c_par = tuple(x[1] for x in key)
                out.append(
                    eval_geometry(
                        sides=c_sides,
                        parities=c_par,
                        cells=cells,
                        edition="enterprise",
                        workload=workload,
                        hot_replication=hot_replication,
                        metadata_replication=metadata_replication,
                        hot_fraction_h=wp["hot_fraction_h"],
                        direct_cold_fraction_b=wp["direct_cold_fraction_b"],
                        coldify_ratio_c=wp["coldify_ratio_c"],
                        stripe_fill_ub=wp["stripe_fill_ub"],
                        stripe_fill_uc=wp["stripe_fill_uc"],
                        spare_nodes=spare_nodes,
                        shard_bytes=shard_bytes,
                        federation_note=federation_note,
                        node_capacities_tb=node_capacities_tb,
                        manifest=manifest,
                        manifest_crypto_verified=manifest_crypto_verified,
                        domain_layout_sig=domain_layout_sig,
                        sync_coded_staging=sync_coded_staging,
                        has_switch=has_switch,
                    )
                )
    return out


def pareto_frontier(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    frontier: List[Dict[str, Any]] = []
    for i, c in enumerate(candidates):
        dominated = False
        ci = (c["effective_fleet_efficiency_eta"], c["f_any_guaranteed"], -c["r_repair_min_reads"], -c["dimensions"])
        for j, o in enumerate(candidates):
            if i == j:
                continue
            co = (o["effective_fleet_efficiency_eta"], o["f_any_guaranteed"], -o["r_repair_min_reads"], -o["dimensions"])
            if all(co[k] >= ci[k] for k in range(4)) and any(co[k] > ci[k] for k in range(4)):
                dominated = True
                break
        if not dominated:
            frontier.append(c)
    frontier.sort(key=lambda x: (-x["effective_fleet_efficiency_eta"], -x["f_any_guaranteed"], x["r_repair_min_reads"], x["dimensions"]))
    return frontier


def score_candidate(c: Dict[str, Any], objective: str) -> float:
    eta = c["effective_fleet_efficiency_eta"]
    f_any = c["f_any_guaranteed"]
    r_rep = c["r_repair_min_reads"]
    dim = c["dimensions"]
    signed_bonus = 12.0 if c["qualification_status"] == "QUALIFIED_SIGNED" else 0.0
    repl_pen = -8.0 if c["has_replication_axis"] else 0.0
    cell_blast_pen = -10.0 if c["cell_nodes"] > MAX_DEFAULT_CELL_NODES else 0.0
    if objective == "capacity":
        return 100.0 * eta + 1.5 * math.log2(f_any + 1) - 0.15 * r_rep + signed_bonus + repl_pen + cell_blast_pen
    if objective == "durability":
        return 35.0 * math.log2(f_any + 1) + 45.0 * eta - 0.3 * r_rep + signed_bonus + cell_blast_pen
    if objective == "repair_locality":
        return 55.0 * (1.0 / (1.0 + r_rep)) + 45.0 * eta + 12.0 * math.log2(f_any + 1) + signed_bonus + repl_pen + cell_blast_pen
    return 58.0 * eta + 18.0 * math.log2(f_any + 1) + 22.0 * (1.0 / (1.0 + r_rep)) - 1.5 * dim + signed_bonus + repl_pen + cell_blast_pen


# --- Exact Capacity-Bounded Bin-Packing & Multi-Cell Occupancy Verifier (V22-GRILL-R3-02) ---

def _can_pack_no_split(items_desc: List[int], num_bins: int, bin_cap: int) -> bool:
    """Exact backtracking bin-packing: can `items_desc` be placed into `num_bins` bins of capacity `bin_cap` without splitting?"""
    if not items_desc:
        return True
    if items_desc[0] > bin_cap or sum(items_desc) > num_bins * bin_cap:
        return False
    # Fast path when every item fits identically
    if all(x == bin_cap for x in items_desc):
        return len(items_desc) <= num_bins
    # Exact DFS with equal-bin symmetry pruning (bounded step budget for safety)
    rem_caps = [bin_cap] * num_bins
    steps = [0]
    n_items = len(items_desc)

    def dfs(idx: int) -> bool:
        if idx == n_items:
            return True
        steps[0] += 1
        if steps[0] > 200000:
            return False  # fail-closed on intractable packing
        sz = items_desc[idx]
        seen_rem: set = set()
        for b in range(num_bins):
            rc = rem_caps[b]
            if rc >= sz and rc not in seen_rem:
                seen_rem.add(rc)
                rem_caps[b] -= sz
                if dfs(idx + 1):
                    return True
                rem_caps[b] += sz
        return False

    return dfs(0)


def _trim_spares_waterlevel(occ_pos: List[int], spares: int) -> List[int]:
    """Allocate `spares` from the largest domains first (water-leveling) to minimize active-fleet domain concentration."""
    active = sorted(occ_pos, reverse=True)
    rem = spares
    while rem > 0 and active and active[0] > 0:
        max_v = active[0]
        # Count how many domains tie at max_v
        k = 0
        while k < len(active) and active[k] == max_v:
            k += 1
        next_v = active[k] if k < len(active) else 0
        diff = max_v - next_v
        if rem >= k * diff:
            for i in range(k):
                active[i] = next_v
            rem -= k * diff
        else:
            q, r = divmod(rem, k)
            for i in range(k):
                active[i] -= q + (1 if i < r else 0)
            rem = 0
    return [v for v in active if v > 0]


def _can_pack_multicell_exact(
    items_desc: List[int],
    cells: int,
    num_slices: int,
    slice_cap: int,
    max_slices_per_cell: int,
) -> bool:
    """100% sound constructive verifier for placing `items_desc` into `cells` x `num_slices` bins of capacity `slice_cap`,
    allowing each domain to occupy at most `max_slices_per_cell` (1 or 2) slices per cell.
    Returns True ONLY when an explicit valid assignment is constructed; fails closed otherwise.
    """
    if not items_desc:
        return True
    if max_slices_per_cell < 1 or cells < 1 or num_slices < 1 or slice_cap < 1:
        return False
    if items_desc[0] > cells * max_slices_per_cell * slice_cap:
        return False
    if sum(items_desc) > cells * num_slices * slice_cap:
        return False
    if cells == 1 and max_slices_per_cell == 1:
        return _can_pack_no_split(items_desc, num_slices, slice_cap)

    def _take_from_cell(cell_bins: List[int], need: int) -> Optional[List[Tuple[int, int]]]:
        """Try to allocate `need` inside one cell using <= max_slices_per_cell bins; returns [(bin_idx, take), ...]."""
        if need <= 0:
            return []
        if max_slices_per_cell == 1:
            # Best-fit single bin
            best_i = -1
            best_rem = slice_cap + 1
            for i, rc in enumerate(cell_bins):
                if rc >= need and rc < best_rem:
                    best_rem = rc
                    best_i = i
            return [(best_i, need)] if best_i >= 0 else None
        # max_slices_per_cell == 2: prefer exact single bin, else two largest bins covering `need`
        best_i = -1
        best_rem = slice_cap + 1
        for i, rc in enumerate(cell_bins):
            if rc >= need and rc < best_rem:
                best_rem = rc
                best_i = i
        if best_i >= 0:
            return [(best_i, need)]
        ranked = sorted(((rc, i) for i, rc in enumerate(cell_bins) if rc > 0), reverse=True)
        if len(ranked) < 2 or ranked[0][0] + ranked[1][0] < need:
            return None
        t0 = min(need, ranked[0][0])
        t1 = need - t0
        return [(ranked[0][1], t0), (ranked[1][1], t1)]

    def _cell_max_take(cell_bins: List[int]) -> int:
        if max_slices_per_cell == 1:
            return max(cell_bins) if cell_bins else 0
        top1 = top2 = 0
        for rc in cell_bins:
            if rc >= top1:
                top2 = top1
                top1 = rc
            elif rc > top2:
                top2 = rc
        return top1 + top2

    def _try_greedy(balanced: bool) -> bool:
        rem = [[slice_cap] * num_slices for _ in range(cells)]
        for sz in items_desc:
            need = sz
            order = sorted(range(cells), key=lambda m: (_cell_max_take(rem[m]), sum(rem[m])), reverse=True)
            if balanced:
                active_cells = [m for m in order if _cell_max_take(rem[m]) > 0]
                for idx_c, m in enumerate(active_cells):
                    if need <= 0:
                        break
                    cap_m = _cell_max_take(rem[m])
                    rem_after = sum(_cell_max_take(rem[m2]) for m2 in active_cells[idx_c + 1 :])
                    min_here = max(0, need - rem_after)
                    share = ceil_div(need, len(active_cells) - idx_c)
                    take = min(cap_m, max(min_here, share), need)
                    if take <= 0:
                        continue
                    plan = _take_from_cell(rem[m], take)
                    if plan is None:
                        return False
                    for bi, amt in plan:
                        rem[m][bi] -= amt
                    need -= take
            else:
                for m in order:
                    if need <= 0:
                        break
                    cap_m = _cell_max_take(rem[m])
                    take = min(cap_m, need)
                    if take <= 0:
                        continue
                    plan = _take_from_cell(rem[m], take)
                    if plan is None:
                        return False
                    for bi, amt in plan:
                        rem[m][bi] -= amt
                    need -= take
            if need != 0:
                return False
        return True

    if _try_greedy(True) or _try_greedy(False):
        return True

    # Phase 2: Exact bounded DFS backtracking with cell-state & bin-capacity symmetry pruning (fails closed on budget)
    rem = [[slice_cap] * num_slices for _ in range(cells)]
    steps = [0]
    n_items = len(items_desc)

    def place_item_across_cells(item_idx: int, cell_idx: int, need: int) -> bool:
        steps[0] += 1
        if steps[0] > 200000:
            return False
        if need == 0:
            return dfs_item(item_idx + 1)
        if cell_idx == cells:
            return False
        # Prune using remaining cell capacities
        max_rem_total = 0
        for m in range(cell_idx, cells):
            max_rem_total += _cell_max_take(rem[m])
        if max_rem_total < need:
            return False

        cap_here = _cell_max_take(rem[cell_idx])
        max_after = max_rem_total - cap_here
        lo = max(0, need - max_after)
        hi = min(need, cap_here)

        # Try largest feasible allocation in cell_idx first down to lo
        bins_m = rem[cell_idx]
        if max_slices_per_cell == 1:
            # Try distinct bin capacities in bins_m
            for take in range(hi, lo - 1, -1):
                if take == 0:
                    if place_item_across_cells(item_idx, cell_idx + 1, need):
                        return True
                    continue
                seen_rc: set = set()
                for b in range(num_slices):
                    rc = bins_m[b]
                    if rc >= take and rc not in seen_rc:
                        seen_rc.add(rc)
                        bins_m[b] -= take
                        if place_item_across_cells(item_idx, cell_idx + 1, need - take):
                            return True
                        bins_m[b] += take
        else:
            # max_slices_per_cell == 2: allocate `take` in 1 bin or 2 bins
            for take in range(hi, lo - 1, -1):
                if take == 0:
                    if place_item_across_cells(item_idx, cell_idx + 1, need):
                        return True
                    continue
                # 1-bin placements
                seen_rc1: set = set()
                for b in range(num_slices):
                    rc = bins_m[b]
                    if rc >= take and rc not in seen_rc1:
                        seen_rc1.add(rc)
                        bins_m[b] -= take
                        if place_item_across_cells(item_idx, cell_idx + 1, need - take):
                            return True
                        bins_m[b] += take
                # 2-bin placements (split take = a + (take - a) across distinct bins b1 < b2)
                seen_pairs: set = set()
                for b1 in range(num_slices):
                    if bins_m[b1] <= 0:
                        continue
                    for b2 in range(b1 + 1, num_slices):
                        if bins_m[b2] <= 0 or bins_m[b1] + bins_m[b2] < take:
                            continue
                        pair_sig = (min(bins_m[b1], bins_m[b2]), max(bins_m[b1], bins_m[b2]))
                        if pair_sig in seen_pairs:
                            continue
                        seen_pairs.add(pair_sig)
                        a = min(take, bins_m[b1])
                        b_amt = take - a
                        if b_amt > 0 and b_amt <= bins_m[b2]:
                            bins_m[b1] -= a
                            bins_m[b2] -= b_amt
                            if place_item_across_cells(item_idx, cell_idx + 1, need - take):
                                return True
                            bins_m[b1] += a
                            bins_m[b2] += b_amt
        return False

    def dfs_item(item_idx: int) -> bool:
        if item_idx == n_items:
            return True
        return place_item_across_cells(item_idx, 0, items_desc[item_idx])

    return dfs_item(0)


def _evaluate_axis_actual_occupancy(
    occ: List[int],
    s_ax: int,
    p_ax: int,
    f: int,
    cell_nodes: int,
    cells: int,
    spare_nodes: int,
) -> Tuple[bool, int, Any]:
    """100% sound constructive evaluation of actual occupancy across single-cell AND multi-cell/spare topologies."""
    occ_pos = sorted([v for v in occ if v > 0], reverse=True)
    nodes_per_slice = max(1, cell_nodes // s_ax)

    # Trim spares from active fleet via optimal water-leveling
    active_occ = _trim_spares_waterlevel(occ_pos, spare_nodes) if spare_nodes > 0 else occ_pos
    per_cell_proj = [ceil_div(c, cells) for c in active_occ] if cells > 1 else active_occ

    if f <= 0:
        return True, 0, per_cell_proj
    if f > len(occ_pos):
        return False, s_ax, per_cell_proj

    if p_ax == 1:
        if f >= 2:
            if s_ax >= 2 and len(active_occ) >= 2:
                return False, min(s_ax, max(2, ceil_div(sum(per_cell_proj[:f]), nodes_per_slice))), per_cell_proj
            return True, min(s_ax, f), per_cell_proj
        # f == 1, p_ax == 1: each domain may touch AT MOST 1 slice in every cell!
        ok_pack = _can_pack_multicell_exact(active_occ, cells, s_ax, nodes_per_slice, max_slices_per_cell=1)
        return ok_pack, (1 if ok_pack else min(s_ax, max(2, ceil_div(per_cell_proj[0], nodes_per_slice)))), per_cell_proj
    else:
        # p_ax == 2 (RAID-6)
        if f == 1:
            # Each domain may touch AT MOST 2 slices in every cell!
            ok_pack = _can_pack_multicell_exact(active_occ, cells, s_ax, nodes_per_slice, max_slices_per_cell=2)
            return ok_pack, (min(2, max(1, ceil_div(per_cell_proj[0], nodes_per_slice))) if ok_pack else min(s_ax, max(3, ceil_div(per_cell_proj[0], nodes_per_slice)))), per_cell_proj
        elif f == 2:
            if s_ax <= 2:
                return True, s_ax, per_cell_proj
            # Proven theorem: for s_ax >= 3, |S(u) U S(v)| <= 2 in every cell holds IFF every domain touches <= 1 slice per cell!
            ok_pack = _can_pack_multicell_exact(active_occ, cells, s_ax, nodes_per_slice, max_slices_per_cell=1)
            return ok_pack, (2 if ok_pack else min(s_ax, max(3, ceil_div(sum(per_cell_proj[:2]), nodes_per_slice)))), per_cell_proj
        else:
            if s_ax <= 2:
                return True, s_ax, per_cell_proj
            return False, min(s_ax, max(3, ceil_div(sum(per_cell_proj[:f]), nodes_per_slice))), per_cell_proj


def check_domain_survival(
    sides: List[int],
    parities: List[int],
    domain_reqs: List[Dict[str, Any]],
    cell_nodes: int,
    cells: int = 1,
    spare_nodes: int = 0,
) -> Tuple[bool, Optional[str], List[Dict[str, Any]]]:
    if not domain_reqs:
        return True, None, []
    d = len(sides)
    if len(domain_reqs) > d:
        return False, "E_DOMAIN_OVERLOAD", [{"reason": f"{len(domain_reqs)} orthogonal domain requirements exceed geometry dimension d={d}"}]
    best_failure: List[Dict[str, Any]] = []
    for axis_perm in itertools.permutations(range(d), len(domain_reqs)):
        ok = True
        mapping: List[Dict[str, Any]] = []
        for dreq, ax in zip(domain_reqs, axis_perm):
            dname = dreq["name"]
            q = dreq["q"]
            f = dreq["f"]
            occ = dreq.get("occupancy")
            s_ax = sides[ax]
            p_ax = parities[ax]
            if occ is not None:
                survives, lost_slices, dist_repr = _evaluate_axis_actual_occupancy(occ, s_ax, p_ax, f, cell_nodes, cells, spare_nodes)
                occ_model = "actual_capacity_bounded_bin_packing"
            else:
                comp = compressed_balanced_slice_counts(s_ax, q)
                lost_slices = sum_top_f_compressed(comp, f)
                survives = lost_slices <= p_ax
                dist_repr = [{"slices_per_domain": sz, "domain_count": cnt} for sz, cnt in comp]
                occ_model = "balanced_lower_bound"
            mapping.append(
                {
                    "domain": dname,
                    "axis": ax,
                    "axis_width": s_ax,
                    "axis_parity": p_ax,
                    "domain_count_q": q,
                    "occupancy_model": occ_model,
                    "per_cell_or_slice_distribution": dist_repr,
                    "required_failures_f": f,
                    "worst_lost_slices": lost_slices,
                    "survives": survives,
                }
            )
            if not survives:
                ok = False
        if ok:
            return True, None, mapping
        best_failure = mapping
    return False, "E_DOMAIN_OVERLOAD", best_failure


def compute_repair_time_lower_bound(
    r_sel: int,
    live_bytes_per_drive: int,
    bw_read_agg_bps: float,
    bw_write_dst_bps: float,
    bw_cut_bps: float,
    bw_decode_bps: float,
    bg_share: float,
) -> float:
    t_read = (r_sel * live_bytes_per_drive) / bw_read_agg_bps
    t_write = live_bytes_per_drive / bw_write_dst_bps
    t_cut = (r_sel * live_bytes_per_drive) / bw_cut_bps
    t_dec = live_bytes_per_drive / bw_decode_bps
    return round(max(t_read, t_write, t_cut, t_dec) / bg_share, 3)


def evaluate_switch_plan(
    src_sides: Sequence[Any],
    src_parities: Sequence[Any],
    dst_sides: Sequence[Any],
    dst_parities: Sequence[Any],
    logical_bytes: Any,
    shard_bytes: Any = 4 * 1024 * 1024,
    free_target_bytes: Any = None,
    per_device_free_bytes: Any = None,
    removed_planes_zero_padded: bool = False,
    all_six_stripe_proofs_certified: bool = False,
    requested_fast_path: Optional[str] = None,
    allow_legacy_src: bool = True,
) -> Dict[str, Any]:
    """Strict HFPT transition planner (V22-GRILL-R3-03/08: checks min(d_s, d_t) for DROP_Q & allows legacy 2..7 HFSP upgrade sources!)."""
    if logical_bytes is None:
        return {"status": "NEEDS_INPUT", "missing_fields": ["logical_bytes"], "message": "Provide exact logical_bytes (never fabricate a 1 GiB default) to evaluate migration headroom."}
    if not is_exact_int(logical_bytes) or logical_bytes < 0:
        return {"status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "logical_bytes must be a non-negative integer."}]}
    if free_target_bytes is not None and (not is_exact_int(free_target_bytes) or free_target_bytes < 0):
        return {"status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "free_target_bytes must be a non-negative integer."}]}
    if per_device_free_bytes is not None and (not is_exact_int(per_device_free_bytes) or per_device_free_bytes < 0):
        return {"status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "per_device_free_bytes must be a non-negative integer."}]}

    src_errs = validate_hfpr_geometry(src_sides, src_parities, shard_bytes, allow_legacy_hfsp=allow_legacy_src)
    dst_errs = validate_hfpr_geometry(dst_sides, dst_parities, shard_bytes, allow_legacy_hfsp=False)
    if src_errs or dst_errs:
        return {"status": "REJECTED", "rejections": src_errs + dst_errs}

    d_s = math.prod(s - p for s, p in zip(src_sides, src_parities))
    d_t = math.prod(s - p for s, p in zip(dst_sides, dst_parities))
    n_t = math.prod(dst_sides)
    stripes_s = ceil_div(logical_bytes, d_s * shard_bytes) if logical_bytes > 0 else 0
    stripes_t = ceil_div(logical_bytes, d_t * shard_bytes) if logical_bytes > 0 else 0
    c_target_restripe = stripes_t * n_t * shard_bytes

    same_shape = list(src_sides) == list(dst_sides)
    upgraded_axes = [i for i, (sp, dp) in enumerate(zip(src_parities, dst_parities)) if dp > sp] if same_shape else []
    downgraded_axes = [i for i, (sp, dp) in enumerate(zip(src_parities, dst_parities)) if dp < sp] if same_shape else []

    is_append_q_shape = same_shape and len(upgraded_axes) > 0 and len(downgraded_axes) == 0
    is_drop_q_shape = same_shape and len(downgraded_axes) > 0 and len(upgraded_axes) == 0

    # V22-GRILL-R2-14 & V22-GRILL-R3-03: Check min(d_s, d_t) * shard_bytes so multi-stripe DROP_Q (L > d_s*B_shard) is REJECTED!
    compact_stride_ok = False
    stride_reason = ""
    if is_append_q_shape or is_drop_q_shape:
        d = len(src_sides)
        changed = upgraded_axes if is_append_q_shape else downgraded_axes
        interior_changed = [ax for ax in changed if ax < d - 1]
        min_d = min(d_s, d_t)
        if not interior_changed:
            if logical_bytes <= min_d * shard_bytes:
                compact_stride_ok = True
            else:
                op_name = "APPEND_Q" if is_append_q_shape else "DROP_Q"
                stride_reason = (
                    f"{op_name} incompatible with multi-stripe or occupied trailing plane: "
                    f"logical_bytes={logical_bytes} > min(D_s,D_t)*B_shard={min_d * shard_bytes} "
                    f"(stripes_s={stripes_s}, stripes_t={stripes_t}); use immutable RESTRIPE."
                )
        else:
            k_min_first = min(src_sides[0] - src_parities[0], dst_sides[0] - dst_parities[0])
            if logical_bytes <= k_min_first * shard_bytes:
                compact_stride_ok = True
            else:
                stride_reason = (
                    f"Interior axis {interior_changed} parity change shifts compact systematic strides "
                    f"(source k={tuple(s-p for s,p in zip(src_sides, src_parities))} vs target k={tuple(s-p for s,p in zip(dst_sides, dst_parities))}); "
                    "cannot preserve logical byte offsets without RESTRIPE."
                )

    newly_written_or_relocated_positions = 0
    if is_append_q_shape or is_drop_q_shape:
        ks_s = [s - p for s, p in zip(src_sides, src_parities)]
        ks_t = [s - p for s, p in zip(dst_sides, dst_parities)]
        for coord in itertools.product(*(range(s) for s in dst_sides)):
            if all(c < min(ks_s[i], ks_t[i]) for i, c in enumerate(coord)):
                continue
            newly_written_or_relocated_positions += 1

    append_q_math_eligible = is_append_q_shape and compact_stride_ok and removed_planes_zero_padded
    drop_q_math_eligible = is_drop_q_shape and compact_stride_ok and removed_planes_zero_padded

    if requested_fast_path == "APPEND_Q" and not append_q_math_eligible:
        return {"status": "REJECTED", "rejections": [{"code": "E_APPEND_Q_INELIGIBLE", "detail": stride_reason or "APPEND_Q rejected: 6 conditions unmet. Fallback: immutable RESTRIPE."}], "fallback_operation": "RESTRIPE", "min_target_capacity_bytes": c_target_restripe}
    if requested_fast_path == "DROP_Q" and not drop_q_math_eligible:
        return {"status": "REJECTED", "rejections": [{"code": "E_APPEND_Q_INELIGIBLE", "detail": stride_reason or "DROP_Q rejected: multi-stripe/relocation/zero-shard certification unmet. Fallback: immutable RESTRIPE."}], "fallback_operation": "RESTRIPE", "min_target_capacity_bytes": c_target_restripe}

    if append_q_math_eligible:
        op = "APPEND_Q"
        min_extra_bytes = stripes_s * newly_written_or_relocated_positions * shard_bytes
        per_dev_need = stripes_s * shard_bytes
    elif drop_q_math_eligible:
        op = "DROP_Q"
        min_extra_bytes = stripes_s * newly_written_or_relocated_positions * shard_bytes
        per_dev_need = stripes_s * shard_bytes
    else:
        op = "RESTRIPE"
        min_extra_bytes = c_target_restripe
        per_dev_need = stripes_t * shard_bytes

    if free_target_bytes is not None and free_target_bytes < min_extra_bytes:
        return {"status": "REJECTED", "operation": op, "min_target_capacity_bytes": min_extra_bytes, "free_target_bytes": free_target_bytes, "rejections": [{"code": "E_MIGRATION_ENOSPC", "detail": f"Aggregate free space {free_target_bytes} B < exact integer C_target {min_extra_bytes} B (+ HOT/delta/repair reserves)."}]}
    if per_device_free_bytes is not None and per_device_free_bytes < per_dev_need:
        return {"status": "REJECTED", "operation": op, "min_per_device_bytes": per_dev_need, "per_device_free_bytes": per_device_free_bytes, "rejections": [{"code": "E_MIGRATION_ENOSPC", "detail": f"Per-device free space {per_device_free_bytes} B < required {per_dev_need} B per target device."}]}

    status = "CONDITIONAL_NEEDS_STRIPE_PROOF" if (op in ("APPEND_Q", "DROP_Q") and not all_six_stripe_proofs_certified) else "OK"
    return {
        "status": status,
        "operation": op,
        "hfpt_phases": "0:PLANNED -> 1:PINNED_AND_FENCED -> 2:COPYING -> 3:DRAIN_AND_REPLAY -> 4:VERIFIED_FINAL -> 5:COMMITTED -> 6:RETIRING -> 7:DONE | 8:ABORTED",
        "compact_stride_compatible": compact_stride_ok,
        "relocated_or_new_positions_per_stripe": newly_written_or_relocated_positions if op != "RESTRIPE" else n_t,
        "min_target_capacity_bytes": min_extra_bytes,
        "min_per_device_bytes": per_dev_need,
        "forge_logical_identity_invariant": True,
        "fresh_target_hfwr_receipts_required": True,
        "hfgp_v21_physical_layout_retire_tag": 6,
    }


def query_advisor(req: Dict[str, Any], truth_json_sha256: str = "", catalog_verified: bool = False) -> Dict[str, Any]:
    if not isinstance(req, dict):
        return {"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "Request payload must be a JSON object."}]}

    canonical_req_bytes = json.dumps(req, sort_keys=True, separators=(",", ":")).encode("utf-8")
    input_digest = hashlib.sha256(canonical_req_bytes).hexdigest()

    # 1. Strict pre-check on required_*_failures type BEFORE NEEDS_INPUT comparison (V22-GRILL-R3-07)
    early_errs: List[Dict[str, str]] = []
    for dname in ("az", "rack", "power"):
        rf = req.get(f"required_{dname}_failures")
        if rf is not None and (not is_exact_int(rf) or rf < 0):
            early_errs.append({"code": "E_INVALID_INPUT", "detail": f"required_{dname}_failures must be a non-negative integer."})
    if early_errs:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": early_errs}

    # 2. Mandatory presence check -> NEEDS_INPUT
    missing = []
    if req.get("storage_nodes") is None:
        missing.append("storage_nodes")
    if req.get("workload") is None or req.get("workload") == "":
        missing.append("workload")
    if req.get("edition") is None or req.get("edition") == "":
        missing.append("edition")
    for dname in ("az", "rack", "power"):
        req_f = req.get(f"required_{dname}_failures")
        if req_f is not None and req_f > 0:
            if req.get(f"{dname}_count") is None and req.get(f"{dname}_occupancy") is None:
                missing.append(f"{dname}_count_or_{dname}_occupancy")
    if missing:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "NEEDS_INPUT", "missing_fields": missing, "message": "Provide missing mandatory constraints before selecting a topology; never fabricate an optimum."}

    # 3. Strict pre-coercion input schema validation across ALL fields (V22-GRILL-R3-06/07)
    rejections: List[Dict[str, str]] = []
    edition = str(req["edition"]).lower()
    if edition not in VALID_EDITIONS:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"Unknown edition '{req['edition']}'; must be one of {sorted(VALID_EDITIONS)}."})
    workload = str(req["workload"]).lower()
    if workload not in WORKLOAD_PROFILES:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"Unknown workload '{req['workload']}'; must be one of {sorted(WORKLOAD_PROFILES)}."})

    raw_nodes = req["storage_nodes"]
    if not is_exact_int(raw_nodes) or raw_nodes <= 0:
        rejections.append({"code": "E_INVALID_INPUT", "detail": "storage_nodes must be a positive integer."})
    raw_dpn = req.get("drives_per_node", 1)
    if not is_exact_int(raw_dpn) or raw_dpn <= 0:
        rejections.append({"code": "E_INVALID_INPUT", "detail": "drives_per_node must be a positive integer."})
    shard_bytes = req.get("shard_bytes", 4 * 1024 * 1024)
    if not is_exact_int(shard_bytes) or shard_bytes not in ADMISSIBLE_SHARD_BYTES:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"shard_bytes must be an exact int in {ADMISSIBLE_SHARD_BYTES}."})

    for bfield in ("unified_sla", "strict_power_of_two", "allow_unqualified", "require_signed_qualification", "allow_node_colocation", "shared_rack_tor_alias", "force_single_cell", "sync_coded_staging", "allow_legacy_1d", "removed_planes_zero_padded", "all_six_stripe_proofs_certified"):
        if bfield in req and not isinstance(req[bfield], bool):
            rejections.append({"code": "E_INVALID_INPUT", "detail": f"Field '{bfield}' must be a JSON boolean."})

    for ifield, lo in [("required_any_failures", 0), ("hot_replication", 0), ("metadata_replication", 1), ("raft_voters", 1), ("required_voter_losses", 0), ("frontier_limit", 0), ("requested_dimensions", 1), ("requested_max_axis_width", 2), ("requested_axis_parity", 1)]:
        if req.get(ifield) is not None:
            if not is_exact_int(req[ifield]) or req[ifield] < lo:
                rejections.append({"code": "E_INVALID_INPUT", "detail": f"Field '{ifield}' must be an integer >= {lo}."})

    if req.get("requested_axis_parity") is not None and is_exact_int(req["requested_axis_parity"]) and req["requested_axis_parity"] not in (1, 2):
        rejections.append({"code": "E_INVALID_INPUT", "detail": "requested_axis_parity must be 1 (RAID-5) or 2 (RAID-6)."})

    # Repair-window finite positive bounds validation (V22-GRILL-R3-06)
    repair_window = req.get("repair_window_sec")
    if repair_window is not None:
        if not is_finite_num(repair_window) or float(repair_window) <= 0.0:
            rejections.append({"code": "E_INVALID_INPUT", "detail": "repair_window_sec must be a finite positive number."})
        for pfield, lo_strict in [("live_bytes_per_drive_tb", False), ("bw_read_agg_gbps", True), ("bw_write_dst_gbps", True), ("bw_cut_gbps", True), ("bw_decode_gbps", True), ("bg_share", True)]:
            if req.get(pfield) is not None:
                v = req[pfield]
                if not is_finite_num(v) or (float(v) <= 0.0 if lo_strict else float(v) < 0.0):
                    rejections.append({"code": "E_INVALID_INPUT", "detail": f"Field '{pfield}' must be finite and {'> 0' if lo_strict else '>= 0'}."})
        bg_val = req.get("bg_share", 0.5)
        if is_finite_num(bg_val) and float(bg_val) > 1.0:
            rejections.append({"code": "E_INVALID_INPUT", "detail": "bg_share must satisfy 0 < bg_share <= 1.0."})

    manifest_data, manifest_crypto_ok, manifest_err = load_signed_qualification_manifest(
        req.get("qualification_manifest"), req.get("qualification_public_key_pem")
    )
    if manifest_err:
        rejections.append({"code": "E_UNQUALIFIED_PROFILE", "detail": manifest_err})

    if rejections:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": rejections}

    nodes = int(raw_nodes)
    drives_per_node = int(raw_dpn)
    wp = WORKLOAD_PROFILES[workload]
    objective = str(req.get("objective") or wp["default_objective"]).lower()
    if objective not in VALID_OBJECTIVES:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": f"Unknown objective '{objective}'; must be one of {sorted(VALID_OBJECTIVES)}."}]}

    req_any = int(req.get("required_any_failures", 1))
    hot_rep = int(req["hot_replication"]) if req.get("hot_replication") is not None else int(wp["hot_replication"])
    meta_rep = int(req.get("metadata_replication", 3))
    # Strict boolean validation (reject JSON strings like "false" that bool() would coerce to True!)
    bool_specs = (
        ("unified_sla", False), ("sync_coded_staging", False), ("strict_power_of_two", False),
        ("allow_unqualified", False), ("require_signed_qualification", False), ("allow_node_colocation", False),
        ("shared_rack_tor_alias", False), ("force_single_cell", False), ("allow_legacy_1d", False),
        ("node_failure_profile", True), ("removed_planes_zero_padded", False), ("all_six_stripe_proofs_certified", False),
    )
    bvals: Dict[str, bool] = {}
    for bk, bdef in bool_specs:
        if bk not in req or req[bk] is None:
            bvals[bk] = bdef
        elif isinstance(req[bk], bool):
            bvals[bk] = req[bk]
        else:
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": f"Field '{bk}' must be a boolean (true/false), got {type(req[bk]).__name__}."}]}
    unified_sla = bvals["unified_sla"]
    sync_coded = bvals["sync_coded_staging"]
    strict_p2 = bvals["strict_power_of_two"]
    allow_unqualified = bvals["allow_unqualified"]
    require_signed_qual = bvals["require_signed_qualification"]
    allow_colocation = bvals["allow_node_colocation"]
    shared_rack_tor = bvals["shared_rack_tor_alias"]
    force_single_cell = bvals["force_single_cell"]
    allow_legacy_1d = bvals["allow_legacy_1d"]
    has_switch = req.get("switch_from_sides") is not None or req.get("switch_from_parities") is not None
    req_dim = req.get("requested_dimensions")
    req_max_w = req.get("requested_max_axis_width")
    req_axis_p = req.get("requested_axis_parity")
    node_caps = req.get("node_capacities_tb")
    if node_caps is not None:
        if not isinstance(node_caps, list) or len(node_caps) != nodes or any(not is_finite_num(x) or float(x) <= 0.0 for x in node_caps):
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": f"node_capacities_tb must be a list of {nodes} finite positive numbers."}]}

    residual_risks: List[str] = []

    # 4. Common structural, domain, HOT-SLA & Raft quorum checks BEFORE edition branching
    if shared_rack_tor:
        rejections.append({"code": "E_DOMAIN_ALIAS", "detail": MANDATORY_REJECTION_CODES["E_DOMAIN_ALIAS"]})
    if allow_colocation and drives_per_node > 1 and req.get("node_failure_profile", True):
        rejections.append({"code": "E_NODE_COLOCATION", "detail": MANDATORY_REJECTION_CODES["E_NODE_COLOCATION"]})
    if req_dim is not None and int(req_dim) > 6:
        rejections.append({"code": "E_DIMENSION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_DIMENSION_LIMIT"]})
    if req_max_w is not None and int(req_max_w) > 256:
        rejections.append({"code": "E_GF_WIDTH", "detail": MANDATORY_REJECTION_CODES["E_GF_WIDTH"]})
    if req_max_w is not None and req_axis_p is not None and int(req_max_w) <= int(req_axis_p):
        rejections.append({"code": "E_EMPTY_AXIS", "detail": MANDATORY_REJECTION_CODES["E_EMPTY_AXIS"]})

    domain_reqs: List[Dict[str, Any]] = []
    for dname in ("az", "rack", "power"):
        q = req.get(f"{dname}_count")
        occ = req.get(f"{dname}_occupancy")
        f = req.get(f"required_{dname}_failures")
        if q is not None and (not is_exact_int(q) or q <= 0):
            rejections.append({"code": "E_INVALID_INPUT", "detail": f"{dname}_count must be a positive integer."})
            continue
        if occ is not None:
            if not isinstance(occ, list) or not occ or any(not is_exact_int(v) or v < 0 for v in occ) or sum(occ) != nodes:
                rejections.append({"code": "E_INVALID_INPUT", "detail": f"{dname}_occupancy must be non-negative integers summing to storage_nodes={nodes}."})
                continue
            if q is not None and q != len(occ):
                rejections.append({"code": "E_INVALID_INPUT", "detail": f"Conflicting {dname}_count={q} != len({dname}_occupancy)={len(occ)}."})
                continue
            q = len(occ)
        if f is not None and int(f) > 0:
            occupied_q = sum(1 for v in occ if v > 0) if occ is not None else int(q or 0)
            if occupied_q <= 0 or int(f) > occupied_q:
                rejections.append({"code": "E_DOMAIN_OVERLOAD", "detail": f"Invalid domain requirement for {dname}: f={f} > occupied_domains={occupied_q}."})
            else:
                domain_reqs.append({"name": dname, "q": occupied_q, "f": int(f), "occupancy": occ})

    domain_layout_sig = ",".join(f"{d['name']}:{d['q']}:f{d['f']}" for d in sorted(domain_reqs, key=lambda x: x["name"])) or "any"

    default_voters = 3 if (edition == "community" or nodes < 16) else 5
    raft_voters = int(req["raft_voters"]) if req.get("raft_voters") is not None else default_voters
    permitted_voters = {3} if edition == "community" else {3, 5}
    if raft_voters not in permitted_voters:
        rejections.append({"code": "E_QUORUM_UNAVAILABLE", "detail": f"Unsupported raft_voters={raft_voters} for {edition}; permitted={sorted(permitted_voters)} (2-node Community uses 2 nodes + 1 witness = 3 voters)."})
    else:
        quorum_needed = (raft_voters // 2) + 1
        req_voter_losses = int(req.get("required_voter_losses", 0))
        if raft_voters - req_voter_losses < quorum_needed:
            rejections.append({"code": "E_QUORUM_UNAVAILABLE", "detail": f"Losing {req_voter_losses} of {raft_voters} Raft voters leaves {raft_voters - req_voter_losses} < quorum {quorum_needed}."})
        for dreq in domain_reqs:
            # Project voters ONLY onto occupied non-empty domains (V22-GRILL-R3-07 closing [8,8,0,0]!)
            v_comp = compressed_balanced_slice_counts(raft_voters, dreq["q"])
            v_lost = sum_top_f_compressed(v_comp, dreq["f"])
            if raft_voters - v_lost < quorum_needed:
                rejections.append({"code": "E_QUORUM_UNAVAILABLE", "detail": f"Losing {dreq['f']} of {dreq['q']} occupied {dreq['name']} domains removes {v_lost}/{raft_voters} Raft voters (remaining {raft_voters - v_lost} < quorum {quorum_needed})."})

    if unified_sla:
        if hot_rep == 0 and not sync_coded:
            rejections.append({"code": "E_HOT_WEAKER_THAN_SLA", "detail": "hot_replication=0 without sync_coded_staging=true leaves unaligned tails unprotected under unified_sla."})
        elif hot_rep > 0 and (hot_rep - 1) < req_any:
            rejections.append({"code": "E_HOT_WEAKER_THAN_SLA", "detail": f"Unified SLA requires F_any>={req_any}, but HOT REP{hot_rep} only tolerates {hot_rep - 1} failures."})
    elif hot_rep > 0 and (hot_rep - 1) < req_any:
        residual_risks.append(f"Separate HOT/COLD classes: newly ACKed HOT writes (REP{hot_rep}) tolerate {hot_rep - 1} arbitrary failures until coldified.")
    # Always warn when metadata/manifest durability caps end-to-end object durability (independent of sync_coded_staging, V22-GRILL-R3-12!)
    if (meta_rep - 1) < req_any:
        residual_risks.append(f"End-to-end object durability is capped by metadata/manifest replication (F_meta={meta_rep - 1} < requested F_any={req_any}) unless metadata uses matching protection.")

    if edition == "community":
        if nodes > 4:
            rejections.append({"code": "E_EDITION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_EDITION_LIMIT"]})
        elif nodes < 2:
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": "Community requires 2..4 storage nodes."})
    else:
        if nodes < 8 and not (allow_legacy_1d and 5 <= nodes <= 7):
            legacy_hint = " Set allow_legacy_1d=true to query legacy Enterprise 5..7-node 1D EC continuity (HFSP v2.0 4+1/4+2) with online migration to >=8-node Product RAID." if 5 <= nodes <= 7 else ""
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": f"{nodes} storage nodes cannot form a minimum 8-node (2^3) Product-RAID cell.{legacy_hint}"})
        if force_single_cell and not is_power_of_two(nodes) and not (allow_legacy_1d and 5 <= nodes <= 7):
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
        if force_single_cell and nodes > MAX_MATHEMATICAL_CELL_NODES:
            rejections.append({"code": "E_STRIPE_TOO_LARGE", "detail": MANDATORY_REJECTION_CODES["E_STRIPE_TOO_LARGE"]})
        if force_single_cell and nodes > MAX_DEFAULT_CELL_NODES and not allow_unqualified:
            rejections.append({"code": "E_UNQUALIFIED_PROFILE", "detail": MANDATORY_REJECTION_CODES["E_UNQUALIFIED_PROFILE"]})

    if rejections:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": rejections}

    if drives_per_node > 1:
        residual_risks.append(f"{nodes} hosts x {drives_per_node} drives/node = {nodes} independent host failure domains (NOT {nodes * drives_per_node} hosts); placement enforces <=1 shard/host.")

    # 5. Enumerate candidates (Community / Enterprise legacy 5..7 1D continuity / Enterprise 8..unlimited 2^K Product RAID)
    raw_candidates: List[Dict[str, Any]] = []
    if edition == "community":
        comm_hot = hot_rep if req.get("hot_replication") is not None else 2
        cand = eval_geometry(
            sides=(nodes,),
            parities=(1,),
            cells=1,
            edition="community",
            workload=workload,
            hot_replication=comm_hot,
            metadata_replication=min(meta_rep, nodes),
            hot_fraction_h=wp["hot_fraction_h"],
            direct_cold_fraction_b=wp["direct_cold_fraction_b"],
            coldify_ratio_c=wp["coldify_ratio_c"],
            stripe_fill_ub=wp["stripe_fill_ub"],
            stripe_fill_uc=wp["stripe_fill_uc"],
            shard_bytes=shard_bytes,
            node_capacities_tb=node_caps,
            manifest=manifest_data,
            manifest_crypto_verified=manifest_crypto_ok,
            domain_layout_sig=domain_layout_sig,
            sync_coded_staging=sync_coded,
            has_switch=has_switch,
            federation_note="Community 2..4-node plain 1D default",
        )
        cand["raid_axes_label"] = "REP2" if nodes == 2 else ("5 (2+1 plain RAID-5)" if nodes == 3 else "5 (3+1 plain RAID-5)")
        raw_candidates.append(cand)
    elif allow_legacy_1d and 5 <= nodes <= 7:
        # V22-GRILL-R3-08: Explicit Legacy Enterprise 5..7-node 1D EC continuity (HFSP v2.0 4+1 or 4+2 + spares)
        legacy_opts = [((5,), (1,), nodes - 5, "Legacy Enterprise 1D HFSP v2.0 (4+1 RAID-5) + spares; migrate online to >=8-node Product RAID")]
        if nodes >= 6:
            legacy_opts.append(((6,), (2,), nodes - 6, "Legacy Enterprise 1D HFSP v2.0 (4+2 RAID-6) + spares; migrate online to >=8-node Product RAID"))
        for l_sides, l_par, l_spares, l_note in legacy_opts:
            cand = eval_geometry(
                sides=l_sides,
                parities=l_par,
                cells=1,
                edition="enterprise",
                workload=workload,
                hot_replication=hot_rep,
                metadata_replication=meta_rep,
                hot_fraction_h=wp["hot_fraction_h"],
                direct_cold_fraction_b=wp["direct_cold_fraction_b"],
                coldify_ratio_c=wp["coldify_ratio_c"],
                stripe_fill_ub=wp["stripe_fill_ub"],
                stripe_fill_uc=wp["stripe_fill_uc"],
                spare_nodes=l_spares,
                shard_bytes=shard_bytes,
                federation_note=l_note,
                node_capacities_tb=node_caps,
                manifest=manifest_data,
                manifest_crypto_verified=manifest_crypto_ok,
                domain_layout_sig=domain_layout_sig,
                sync_coded_staging=sync_coded,
                has_switch=has_switch,
                is_legacy_1d=True,
            )
            cand["qualification_status"] = "LEGACY_ENTERPRISE_1D_CONTINUITY"
            raw_candidates.append(cand)
    else:
        cell_plans: List[Tuple[int, int, int, str]] = []
        max_single_B = 16 if allow_unqualified else exact_log2(MAX_DEFAULT_CELL_NODES)
        if force_single_cell:
            cell_plans.append((1, exact_log2(nodes), 0, "Single cell (forced)"))
        elif is_power_of_two(nodes):
            K = exact_log2(nodes)
            for B in range(3, min(K, max_single_B) + 1):
                M = 1 << (K - B)
                note = "Single cell" if M == 1 else f"Strict 2^K multi-cell federation: {M} cells x {1 << B} nodes (horizontal scale only; not cross-cell redundancy)"
                cell_plans.append((M, B, 0, note))
        elif strict_p2:
            largest_p2 = 1 << (nodes.bit_length() - 1)
            spares = nodes - largest_p2
            K = exact_log2(largest_p2)
            for B in range(3, min(K, max_single_B) + 1):
                M = 1 << (K - B)
                cell_plans.append((M, B, spares, f"Strict 2^K active fleet ({largest_p2} = {M}x{1 << B}) + {spares} spare nodes"))
        else:
            for B in range(3, max_single_B + 1):
                nc = 1 << B
                if nc > nodes:
                    break
                M, spares = divmod(nodes, nc)
                if M >= 1:
                    note = (
                        f"Generalized federation: {M} independent {nc}-node cells (0 spares)"
                        if spares == 0 and M > 1
                        else (f"Single {nc}-node cell + {spares} spare nodes" if M == 1 and spares > 0 else f"Generalized federation: {M}x{nc}-node cells + {spares} spare nodes")
                    )
                    cell_plans.append((M, B, spares, note))
            big = 1 << (nodes.bit_length() - 1)
            rem_p2 = nodes - big
            if rem_p2 >= 8 and is_power_of_two(rem_p2) and big <= (1 << max_single_B):
                residual_risks.append(f"Heterogeneous 2-cell option available: {big} + {rem_p2} nodes (0 spares; min durability = min(cell_A, cell_B)).")

        for M, B, spares, note in cell_plans:
            raw_candidates.extend(
                enumerate_cell_candidates(
                    cell_exponent_B=B,
                    workload=workload,
                    hot_replication=hot_rep,
                    metadata_replication=meta_rep,
                    wp=wp,
                    cells=M,
                    spare_nodes=spares,
                    shard_bytes=shard_bytes,
                    federation_note=note,
                    node_capacities_tb=node_caps,
                    manifest=manifest_data,
                    manifest_crypto_verified=manifest_crypto_ok,
                    domain_layout_sig=domain_layout_sig,
                    sync_coded_staging=sync_coded,
                    has_switch=has_switch,
                )
            )

    # 6. Apply ALL filters
    all_feasible: List[Dict[str, Any]] = []
    rejected_candidates: List[Dict[str, Any]] = []

    for c in raw_candidates:
        if req_dim is not None and c["dimensions"] != int(req_dim):
            continue
        if req_max_w is not None and any(s > int(req_max_w) for s in c["sides"]):
            continue
        if req_axis_p is not None and any(p != int(req_axis_p) for p in c["parities"]):
            continue
        if require_signed_qual and c["qualification_status"] != "QUALIFIED_SIGNED":
            rejected_candidates.append({"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": "E_UNQUALIFIED_PROFILE"})
            continue
        if not allow_unqualified and c["qualification_status"] == "MATHEMATICAL_ONLY":
            continue
        if c["f_any_guaranteed"] < req_any:
            rejected_candidates.append({"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": "SLA_UNSATISFIABLE", "f_any": c["f_any_guaranteed"]})
            continue
        ok_dom, dom_err, dom_map = check_domain_survival(c["sides"], c["parities"], domain_reqs, c["cell_nodes"], c["cells"], c["spare_nodes"])
        if not ok_dom:
            rejected_candidates.append({"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": dom_err, "domain_check": dom_map})
            continue
        if dom_map:
            c["domain_mapping"] = dom_map
        if repair_window is not None:
            live_b = int(float(req.get("live_bytes_per_drive_tb", 4.0)) * (1024**4))
            bw_r = float(req.get("bw_read_agg_gbps", 4.0)) * (1024**3)
            bw_w = float(req.get("bw_write_dst_gbps", 2.0)) * (1024**3)
            bw_cut = float(req.get("bw_cut_gbps", 3.0)) * (1024**3)
            bw_dec = float(req.get("bw_decode_gbps", 8.0)) * (1024**3)
            bg_share = float(req.get("bg_share", 0.5))
            t_min = compute_repair_time_lower_bound(c["r_repair_min_reads"], live_b, bw_r, bw_w, bw_cut, bw_dec, bg_share)
            c["repair_time_lower_bound_sec"] = t_min
            if t_min > float(repair_window):
                rejected_candidates.append({"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": "E_REPAIR_WINDOW_EXCEEDED", "t_repair_min_sec": t_min, "window_sec": repair_window})
                continue
        all_feasible.append(c)

    if not all_feasible:
        for prio in ("E_DOMAIN_OVERLOAD", "E_REPAIR_WINDOW_EXCEEDED", "SLA_UNSATISFIABLE", "E_UNQUALIFIED_PROFILE"):
            hits = [r for r in rejected_candidates if r.get("code") == prio]
            if hits:
                return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": prio, "detail": MANDATORY_REJECTION_CODES.get(prio, EXTRA_VALIDATION_CODES.get(prio, "")), "sample_failure": hits[0]}]}
        if edition == "community":
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_EDITION_LIMIT", "detail": f"Community {nodes}-node plain RAID-5 cannot satisfy requested constraints."}]}
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_UNQUALIFIED_PROFILE" if not allow_unqualified else "SLA_UNSATISFIABLE", "detail": "No candidate satisfies all requested failure, domain, repair-window, and qualification constraints."}]}

    # 7. Rank ALL feasible candidates BEFORE presentation slicing
    for c in all_feasible:
        c["objective_score"] = round(score_candidate(c, objective), 4)
    ranked_all = sorted(all_feasible, key=lambda x: (-x["objective_score"], -x["effective_fleet_efficiency_eta"], x["r_repair_min_reads"], x["dimensions"]))
    winner = ranked_all[0]
    frontier_full = pareto_frontier(all_feasible)
    for c in frontier_full:
        c["objective_score"] = round(score_candidate(c, objective), 4)
    frontier_limit = int(req.get("frontier_limit", 0))
    frontier_returned = frontier_full[:frontier_limit] if frontier_limit > 0 else frontier_full

    if winner["cells"] > 1:
        residual_risks.append(f"Multi-cell federation ({winner['cells']}x{winner['cell_nodes']}) isolates blast radius and scales to 2^K, but does NOT protect against complete cell loss without explicit cross-cell DR.")
    if winner["qualification_status"] != "QUALIFIED_SIGNED":
        residual_risks.append(f"Qualification status is '{winner['qualification_status']}' (no cryptographically verified signed M-055 manifest supplied; signed T2/T2+ qualification required before production SLA claim).")

    switch_plan = None
    if has_switch:
        switch_plan = evaluate_switch_plan(
            src_sides=req.get("switch_from_sides") or [],
            src_parities=req.get("switch_from_parities") or [],
            dst_sides=winner["sides"],
            dst_parities=winner["parities"],
            logical_bytes=req.get("logical_bytes"),
            shard_bytes=shard_bytes,
            free_target_bytes=req.get("free_target_bytes"),
            per_device_free_bytes=req.get("per_device_free_bytes"),
            removed_planes_zero_padded=bvals["removed_planes_zero_padded"],
            all_six_stripe_proofs_certified=bvals["all_six_stripe_proofs_certified"],
            requested_fast_path=req.get("requested_fast_path"),
            allow_legacy_src=True,
        )
        if switch_plan["status"] in ("REJECTED", "NEEDS_INPUT"):
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": switch_plan["status"], "missing_fields": switch_plan.get("missing_fields", []), "rejections": switch_plan.get("rejections", []), "target_candidate_evaluated": winner, "switch_plan": switch_plan}

    resp: Dict[str, Any] = {
        "schema_version": SPEC_VERSION,
        "input_digest": input_digest,
        "truth_json_sha256": truth_json_sha256,
        "catalog_verified": catalog_verified,
        "status": "OK",
        "edition": edition,
        "workload": workload,
        "objective": objective,
        "inventory_summary": {
            "storage_nodes": nodes,
            "drives_per_node": drives_per_node,
            "independent_host_domains": nodes,
            "raft_voters_per_group": raft_voters,
        },
        "total_feasible_count": len(all_feasible),
        "total_pareto_count": len(frontier_full),
        "search_truncated": False,
        "recommended": winner,
        "pareto_frontier": frontier_returned,
        "rejected_sample": rejected_candidates[:8],
        "residual_risks": residual_risks,
    }
    if switch_plan is not None:
        resp["switch_plan"] = switch_plan
    return resp


# --- Executable GF(2^8) Math, Exhaustive 196,860-Mask Peeling & Exact p_50 Oracles ---

def _build_gf256_tables() -> Tuple[List[int], List[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _build_gf256_tables()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def gf_inv(a: int) -> int:
    require(a != 0, "GF(2^8) inverse of 0")
    return _GF_EXP[255 - _GF_LOG[a]]


def gf_det(mat: List[List[int]]) -> int:
    n = len(mat)
    m = [row[:] for row in mat]
    det = 1
    for col in range(n):
        piv = -1
        for r in range(col, n):
            if m[r][col] != 0:
                piv = r
                break
        if piv == -1:
            return 0
        if piv != col:
            m[col], m[piv] = m[piv], m[col]
        val = m[col][col]
        det = gf_mul(det, val)
        inv = gf_inv(val)
        for r in range(col + 1, n):
            if m[r][col] != 0:
                factor = gf_mul(m[r][col], inv)
                for c in range(col, n):
                    m[r][c] ^= gf_mul(factor, m[col][c])
    return det


def encode_tensor_axis_order(
    data_bytes: Dict[Tuple[int, ...], int],
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    order: Tuple[int, ...],
) -> Dict[Tuple[int, ...], int]:
    cur: Dict[Tuple[int, ...], int] = dict(data_bytes)
    d = len(sides)
    ks = [s - p for s, p in zip(sides, parities)]
    active_limits = list(ks)
    for ax in order:
        k_ax = ks[ax]
        p_ax = parities[ax]
        other_ranges = [range(active_limits[j]) for j in range(d) if j != ax]
        for other in itertools.product(*other_ranges):
            p_val = 0
            q_val = 0
            for j in range(k_ax):
                coord = list(other)
                coord.insert(ax, j)
                v = cur[tuple(coord)]
                p_val ^= v
                if p_ax == 2:
                    q_val ^= gf_mul(_GF_EXP[j % 255], v)
            c_p = list(other)
            c_p.insert(ax, k_ax)
            cur[tuple(c_p)] = p_val
            if p_ax == 2:
                c_q = list(other)
                c_q.insert(ax, k_ax + 1)
                cur[tuple(c_q)] = q_val
        active_limits[ax] = sides[ax]
    return cur


def exhaustive_peeling_audit(sides: Tuple[int, ...], parities: Tuple[int, ...]) -> Dict[str, Any]:
    """Exhaustively evaluate ALL (2^N - 1) nonempty erasure masks (Python 3.8+ popcount) and compute exact p_50!"""
    n = math.prod(sides)
    d = len(sides)
    strides = []
    st = 1
    for s in sides:
        strides.append(st)
        st *= s
    line_masks_with_p: List[Tuple[int, int]] = []
    for ax in range(d):
        p = parities[ax]
        other_ranges = [range(sides[j]) for j in range(d) if j != ax]
        for other in itertools.product(*other_ranges):
            lm = 0
            for x in range(sides[ax]):
                full = list(other)
                full.insert(ax, x)
                idx = sum(full[j] * strides[j] for j in range(d))
                lm |= 1 << idx
            line_masks_with_p.append((lm, p))

    min_unrec = n + 1
    unrec_by_weight = [0] * (n + 1)
    total_masks = (1 << n) - 1
    for mask in range(1, 1 << n):
        m = mask
        while m:
            progressed = False
            for lm, p in line_masks_with_p:
                inter = m & lm
                if inter and popcount(inter) <= p:
                    m &= ~inter
                    progressed = True
            if not progressed:
                break
        if m:
            w = popcount(mask)
            unrec_by_weight[w] += 1
            if w < min_unrec:
                min_unrec = w

    # Exact binomial survival probability surv(p) and bisection root surv(p_50) = 0.5 (V22-GRILL-R3-05!)
    def surv_prob(p_fail: float) -> float:
        tot = 0.0
        for w in range(n + 1):
            rec = math.comb(n, w) - unrec_by_weight[w]
            if rec > 0:
                tot += rec * (p_fail**w) * ((1.0 - p_fail) ** (n - w))
        return tot

    lo, hi = 0.0, 1.0
    for _ in range(50):
        mid = 0.5 * (lo + hi)
        if surv_prob(mid) >= 0.5:
            lo = mid
        else:
            hi = mid
    p50 = round(0.5 * (lo + hi), 4)
    return {
        "geometry": "x".join(str(s) for s in sides),
        "parities": list(parities),
        "masks_checked": total_masks,
        "min_stopping_set": min_unrec,
        "expected_d_min": math.prod(p + 1 for p in parities),
        "exact_p50": p50,
        "unrecoverable_by_weight": unrec_by_weight,
    }


def build_truth_catalog(repo_root: pathlib.Path) -> Dict[str, Any]:
    derived_hashes: Dict[str, str] = {}
    for rel in TRUTH_SOURCE_FILES:
        fp = repo_root / rel
        if not fp.is_file():
            raise FileNotFoundError(f"Missing normative truth source: {rel}")
        derived_hashes[rel] = sha256_file(fp)

    reference_scales = [2, 3, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 4096, 65536, 1048576]
    scale_catalog: Dict[str, Any] = {}
    for n in reference_scales:
        if n <= 4:
            q_in = {"edition": "community", "storage_nodes": n, "workload": "mixed", "required_any_failures": 1}
            res = query_advisor(q_in)
            scale_catalog[str(n)] = {
                "edition": "community",
                "normalized_query": q_in,
                "recommended_balanced": res["recommended"],
                "residual_risks": res["residual_risks"],
                "pareto_frontier": res["pareto_frontier"],
            }
        else:
            req_dur = 2 if n == 8 else 3
            q_bal = {"edition": "enterprise", "storage_nodes": n, "workload": "mixed", "objective": "balanced", "required_any_failures": 2}
            q_cap = {"edition": "enterprise", "storage_nodes": n, "workload": "archive", "objective": "capacity", "required_any_failures": 2}
            q_dur = {"edition": "enterprise", "storage_nodes": n, "workload": "extreme_durability", "objective": "durability", "required_any_failures": req_dur}
            res_bal = query_advisor(q_bal)
            res_cap = query_advisor(q_cap)
            res_dur = query_advisor(q_dur)
            entry: Dict[str, Any] = {
                "edition": "enterprise",
                "normalized_queries": {"balanced": q_bal, "capacity": q_cap, "durability": q_dur},
                "recommended_balanced": res_bal["recommended"],
                "recommended_capacity": res_cap["recommended"],
                "recommended_durability": res_dur["recommended"],
                "residual_risks": res_bal["residual_risks"],
                "total_pareto_count": res_bal["total_pareto_count"],
                "pareto_frontier": res_bal["pareto_frontier"],
            }
            if n == 4096:
                entry["single_cell_4096_landmarks"] = [
                    eval_geometry((16, 16, 16), (2, 2, 2), cells=1),
                    eval_geometry((8, 8, 8, 8), (1, 1, 1, 1), cells=1),
                    eval_geometry((8, 8, 8, 8), (2, 2, 2, 2), cells=1),
                    eval_geometry((4, 4, 4, 4, 4, 4), (1, 1, 1, 1, 1, 1), cells=1),
                ]
            scale_catalog[str(n)] = entry

    non_p2_playbook = [
        {"inventory": "3 nodes", "advice": "Community plain 1D RAID-5 (2+1), 66.67% efficiency, F_any=1, R_repair=2"},
        {"inventory": "4 nodes", "advice": "Community plain 1D RAID-5 (3+1), 75.00% efficiency, F_any=1, R_repair=3"},
        {"inventory": "5..7 nodes", "advice": "Below Product-RAID 8-node minimum; supported via legacy Enterprise 1D EC (`allow_legacy_1d=true`, HFSP v2.0 4+1/4+2) with online RESTRIPE migration to >=8-node Product RAID"},
        {"inventory": "10 nodes", "advice": "1 Enterprise 8-node cell (RAID-6 75% cell / 60% fleet or RAID-5 87.5% cell / 70% fleet) + 2 hot-spare nodes"},
        {"inventory": "12 nodes", "advice": "1 Enterprise 8-node cell + 4 spare/staging nodes"},
        {"inventory": "24 nodes", "advice": "Generalized federation: 3 independent 8-node cells (3x8, 0 spares, 75% fleet efficiency @ RAID-6); strict 2^K: 16-node 4x4 cell + 8 spares"},
        {"inventory": "25 / 1,025 nodes", "advice": "Complete quotient+remainder federation: 25 = 3x8 + 1 spare (72% fleet @ RAID-6); 1,025 = 128x8 + 1 spare or 16x64 + 1 spare"},
        {"inventory": "96 nodes", "advice": "Generalized federation: 3x32-node cells (0 spares) or heterogeneous 64+32 cells; strict 2^K: 64-node 8x8 cell + 32 spares"},
        {"inventory": "4 nodes x 24 SSDs", "advice": "4 independent host failure domains (NOT 96 hosts!); Community 4-node plain RAID-5 (3+1) with <=1 shard/host"},
    ]

    return {
        "schema_version": SPEC_VERSION,
        "generator_path": "Docs/refactor/verify/advisor_query.py",
        "derived_from_sha256": derived_hashes,
        "mathematical_laws": {
            "finite_field": "GF(2^8) polynomial 0x11D, primitive alpha=0x02 (k_i <= 255 for RAID-5 pure XOR; k_i <= 254 for RAID-6 P/Q; zero GF(2^16) needed)",
            "disjoint_indexing": "data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j vs flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j; shard size = B_shard",
            "efficiency_eta": "D / N_c = prod_{i=1}^d (1 - p_i / s_i); fleet_eta = usable_logical_tb / total_inventory_raw_tb (waterline on unequal drives)",
            "wa_cold_full_stripe": "N_c / D = 1 / eta",
            "d_min_and_stopping_set": "d_min = S_min = prod_{i=1}^d (p_i + 1)",
            "f_any_guaranteed": "prod_{i=1}^d (p_i + 1) - 1 (NEVER advertise P = N_c - D!)",
            "end_to_end_durability": "F_e2e = min(F_cold, F_manifest_and_history, F_locator_metadata, F_hot_if_unflushed)",
            "r_repair_min_reads": "min_{i=1..d} (s_i - p_i) (worst-case uninformed whole-symbol lower bound; report theoretical/selected/actual separately)",
            "repair_time_lower_bound": "T_repair_min = max(R_sel*S/BW_read, S/BW_write, Bytes_cut/BW_cut, S/BW_decode) / bg_share",
            "w_inplace_eliminated_by_hot_log": "prod_{i=1}^d (p_i + 1) = d_min",
            "wa_lifecycle_disjoint": "h*r + (b/u_b + c/u_c)*(N_c/D) + WA_GC + WA_meta (h+b=1, c<=h)",
            "orthogonal_and_actual_domain_bound": "Recoverable iff |A_i| <= p_i and capacity-bounded bin-packing + sum_{j=1}^f c_j <= p_i holds on ACTUAL domain occupancy",
            "multi_cell_federation": "N = M * N_cell (cold roster hops = 4 + ceil(log_256 M), warm cached <= 2; horizontal scale only, not cross-cell redundancy)",
            "migration_min_target_bytes": "C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard (exact integer ceil, enforced per device + reserves)",
        },
        "edition_matrix": {
            "community": {"storage_nodes": [2, 3, 4], "default_4node": "plain 1D RAID-5 (3+1)", "feature_mask": "0x000F"},
            "enterprise_legacy_1d": {"storage_nodes": [5, 6, 7], "protection": "legacy 1D EC (HFSP v2.0 4+1/4+2 via allow_legacy_1d=true)", "feature_mask": "0x000F..0x003F"},
            "enterprise_product_raid": {
                "storage_nodes": "8..unlimited 2^K (N = M * N_cell)",
                "dimensions": "1..6",
                "axis_parity": [1, 2],
                "feature_masks": {"product_only": "0x020F", "product_forge": "0x023F", "product_switch": "0x060F", "product_federation": "0x0A0F", "full_v22": "0x0E3F"},
            },
        },
        "workload_profiles": WORKLOAD_PROFILES,
        "mandatory_rejection_codes": MANDATORY_REJECTION_CODES,
        "extra_validation_codes": EXTRA_VALIDATION_CODES,
        "agent_antipatterns": AGENT_ANTIPATTERNS,
        "non_power_of_two_playbook": non_p2_playbook,
        "scale_pareto_catalog": scale_catalog,
    }


def render_truth_markdown(catalog: Dict[str, Any], json_sha256: str) -> str:
    lines: List[str] = []
    lines.append("# HarnessFS v2.2 Blueprint Derived Truth Source: Agentic Topology Advisor")
    lines.append("")
    lines.append("> **Mechanically Derived Truth Document (Byte-Exact Zero-Drift Guarantee)**")
    lines.append(f"> - Schema Version: `{catalog['schema_version']}`")
    lines.append(f"> - Machine-Readable Catalog: `Docs/refactor/Blueprint_Topology_Advisor_Truth.json`")
    lines.append(f"> - **Pinned Catalog SHA-256**: `{json_sha256}`")
    lines.append("> - Deterministic Query CLI (Python 3.8+ stdlib, sharing versioned `--request-json` schema with C++ `HRAID-010`): `python3 Docs/refactor/verify/advisor_query.py`")
    lines.append("> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` regenerates BOTH `.json` and `.md` in memory and fails closed on ANY 1-byte mismatch against disk or the 13 pinned normative sources.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 1. Mandatory Agentic Query Protocol")
    lines.append("")
    lines.append("1. **Strict Input Gate (`NEEDS_INPUT`)**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts, NEVER total drives), and `workload` (plus actual domain count/occupancy whenever domain failure tolerance is requested, and exact `logical_bytes` when planning a switch). Missing inputs MUST return `NEEDS_INPUT`.")
    lines.append("2. **Deterministic Solver Execution**: Run `python3 Docs/refactor/verify/advisor_query.py --query --request-json <file> --json` (or `hfs topology recommend --request-json <file> --json`). The solver validates its pinned catalog digests before answering (fail closed on missing/stale catalog!).")
    lines.append("3. **3-Layer Durability & Cryptographic Qualification Honesty**: Always report `cold_shard_f_any`, `hot_tier_f_any`, `metadata_manifest_f_any`, and `end_to_end_object_f_any = min(...)` separately, quote `R_repair` + `T_repair_min`, report exact `required_feature_mask` (`0x000F`, `0x020F`, `0x023F`, `0x060F`, `0x0A0F`, `0x0E3F`), and NEVER award `QUALIFIED_SIGNED` without cryptographically verifying a signed `M-055` manifest!")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 2. Normative Mathematical Laws (Derived from `specs/hypercube_product_raid_v22.md`)")
    lines.append("")
    for k, v in catalog["mathematical_laws"].items():
        lines.append(f"- **`{k}`**: `{v}`")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 3. Quick-Reference Verified Catalog (`2` to `1,048,576+` Storage Nodes)")
    lines.append("")
    lines.append("| Storage Nodes | Edition | Feature Mask | Balanced Candidate | RAID Axes | Fleet `eta` | `WA_cold` | `F_cold` (`d_min`) | `F_e2e` (HOT/Meta/Cold) | `R_repair` | Qual Status | Multi-Cell Role |")
    lines.append("|---:|---|---|---|---|---:|---:|---:|---:|---:|---|---|")
    for n_str, entry in catalog["scale_pareto_catalog"].items():
        r = entry["recommended_balanced"]
        dl = r["durability_layers"]
        role = r["federation_note"] or ("Community plain 1D" if entry["edition"] == "community" else "Single cell")
        lines.append(
            f"| {int(n_str):,} | {entry['edition']} | `{r['required_feature_mask']}` | `{r['geometry_label']}` | `{r['raid_axes_label']}` | "
            f"`{r['effective_fleet_efficiency_pct']:.2f}%` | `{r['wa_cold_full_stripe']:.3f}x` | `{dl['cold_shard_f_any']}` (`{r['d_min_stopping_set']}`) | "
            f"`{dl['end_to_end_object_f_any']}` (`{dl['hot_tier_f_any']}/{dl['metadata_manifest_f_any']}/{dl['cold_shard_f_any']}`) | "
            f"`{r['r_repair_min_reads']}` | `{r['qualification_status']}` | {role} |"
        )
    lines.append("")
    lines.append("### 3.1 Single-Cell 4,096-Node Mathematical Landmarks (Why Multi-Cell `64x(8x8)` Beats Monolithic `4^6` for Most Workloads)")
    lines.append("")
    lines.append("| Single-Cell Geometry (4,096 nodes) | RAID Axes | Data (`D`) | Efficiency | Full-Stripe `WA_cold` | `F_cold` (`d_min`) | `R_repair` | Status |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---|")
    for lm in catalog["scale_pareto_catalog"]["4096"]["single_cell_4096_landmarks"]:
        lines.append(
            f"| `{lm['geometry_label']}` | `{lm['raid_axes_label']}` | {lm['data_positions']:,} | `{lm['efficiency_pct']:.2f}%` | "
            f"`{lm['wa_cold_full_stripe']:.3f}x` | `{lm['f_any_guaranteed']}` (`d_min={lm['d_min_stopping_set']}`) | "
            f"`{lm['r_repair_min_reads']}` | `{lm['qualification_status']}` |"
        )
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 4. Non-Power-of-Two, Legacy `5..7` Enterprise & Multi-Drive-Per-Host Playbook")
    lines.append("")
    lines.append("| Physical Inventory | Honest Advisor Recommendation |")
    lines.append("|---|---|")
    for row in catalog["non_power_of_two_playbook"]:
        lines.append(f"| `{row['inventory']}` | {row['advice']} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 5. Workload & Characteristic Decision Matrix")
    lines.append("")
    lines.append("| Workload | Default Objective | HOT Tier (`h`/`b` split) | Prefer | Avoid |")
    lines.append("|---|---|---|---|---|")
    for wname, wp in catalog["workload_profiles"].items():
        hot_str = f"`REP{wp['hot_replication']}` (`h={wp['hot_fraction_h']:.2f}, b={wp['direct_cold_fraction_b']:.2f}`)"
        lines.append(f"| `{wname}` | `{wp['default_objective']}` | {hot_str} | {wp['prefer']} | {wp['avoid']} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 6. Online Geometry Switching (`HFPT` v2.2 400 B: `RESTRIPE` vs. Compact-Stride `APPEND_Q` / `DROP_Q`)")
    lines.append("")
    lines.append("- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, Community/Legacy->Enterprise upgrades, axis width changes, interior-axis RAID-5<->6, and `CELL_MOVE` (linearized by Federation Directory `0x0323`). Uses exact integer `C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard` per affected device (`E_MIGRATION_ENOSPC`), 9-phase explicit transition table (`0:PLANNED..7:DONE | 8:ABORTED`), replay-before-verify, physical-layout `HFGP` v2.1 retirement (`purpose_tag=6`), and keeps Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.")
    lines.append("- **Strict 6-Condition `APPEND_Q` / `DROP_Q`**: Requires compact-stride logical-index equivalence (`L <= min(D_s, D_t) * B_shard`; interior-axis parity changes and multi-stripe `DROP_Q` are rejected!), explicit injective shard relocation budgeting ALL shifted `P`/`PP` + new `Q`/`Q-Q` or certified zero records (`DROP_Q` is NEVER zero-allocation!), and returns `CONDITIONAL_NEEDS_STRIPE_PROOF` until all 6 per-stripe proofs are certified; otherwise rejects with **`E_APPEND_Q_INELIGIBLE`** -> `RESTRIPE`.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 7. All 14 Mandatory Rejection Codes (+ 3 Schema/Repair-Window/SLA Codes)")
    lines.append("")
    lines.append("| Rejection Code | Mandatory Trigger Condition |")
    lines.append("|---|---|")
    for code, desc in catalog["mandatory_rejection_codes"].items():
        lines.append(f"| `{code}` | {desc} |")
    for code, desc in catalog["extra_validation_codes"].items():
        lines.append(f"| `{code}` | {desc} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 8. All 11 Agent Anti-Patterns (Hard Prohibitions)")
    lines.append("")
    for idx, ap in enumerate(catalog["agent_antipatterns"], 1):
        lines.append(f"{idx}. {ap}")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 9. Deterministic Agentic Query CLI Examples (`--request-json` & Flags)")
    lines.append("")
    lines.append("```bash")
    lines.append("# 1. Community 4-node plain RAID-5 (3+1) with unequal drives (waterline math):")
    lines.append("echo '{\"edition\":\"community\",\"storage_nodes\":4,\"drives_per_node\":6,\"node_capacities_tb\":[1,10,10,10],\"workload\":\"monorepo_forge\"}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json")
    lines.append("")
    lines.append("# 2. Enterprise 64-node Monorepo Forge across 8 racks (survive 1 full rack failure):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 64 --workload monorepo_forge --rack-count 8 --required-rack-failures 1 --json")
    lines.append("")
    lines.append("# 3. Enterprise 1,025-node non-power-of-two fleet (128x8 + 1 spare or 16x64 + 1 spare):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 1025 --workload archive --objective capacity --json")
    lines.append("")
    lines.append("# 4. Single-cell bin-packing contention trap (16 nodes, 4x4, racks [3,3,3,3,2,2] -> E_DOMAIN_OVERLOAD):")
    lines.append("echo '{\"edition\":\"enterprise\",\"storage_nodes\":16,\"workload\":\"mixed\",\"rack_occupancy\":[3,3,3,3,2,2],\"required_rack_failures\":2,\"requested_dimensions\":2}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json")
    lines.append("")
    lines.append("# 5. Verify multi-stripe DROP_Q rejection (8 RAID-6 -> 8 RAID-5 with 7*4 MiB > 6*4 MiB -> E_APPEND_Q_INELIGIBLE):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 8 --from-parities 2 --to-sides 8 --to-parities 1 --requested-fast-path DROP_Q --logical-bytes 29360128 --json")
    lines.append("```")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 10. Pinned Normative Truth-Source SHA-256 Digests (`13` Governed Files)")
    lines.append("")
    lines.append("| Normative Source File | SHA-256 Digest |")
    lines.append("|---|---|")
    for rel, dig in catalog["derived_from_sha256"].items():
        lines.append(f"| `{rel}` | `{dig}` |")
    lines.append("")
    return "\n".join(lines)


def verify_catalog_integrity(truth_json_path: pathlib.Path, repo_root: pathlib.Path) -> Tuple[bool, str, str]:
    if not truth_json_path.is_file():
        return False, "", f"Truth catalog missing: {truth_json_path}"
    try:
        raw = truth_json_path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return False, "", f"Truth catalog unreadable: {exc}"
    if data.get("schema_version") != SPEC_VERSION:
        return False, "", f"Truth catalog schema mismatch: {data.get('schema_version')} != {SPEC_VERSION}"
    pinned = data.get("derived_from_sha256", {})
    if set(pinned.keys()) != set(TRUTH_SOURCE_FILES):
        return False, "", "Truth catalog derived_from_sha256 file set mismatch"
    for rel, exp_h in pinned.items():
        fp = repo_root / rel
        if not fp.is_file() or sha256_file(fp) != exp_h:
            return False, "", f"Truth catalog stale against {rel}"
    return True, hashlib.sha256(raw).hexdigest(), ""


def run_self_test(truth_json_path: pathlib.Path, repo_root: pathlib.Path) -> Dict[str, Any]:
    """Unconditional (python3 -O & Python 3.9+ safe) math, exhaustive-mask, bin-packing & advisor self-test."""
    ok_cat, truth_sha, cat_err = verify_catalog_integrity(truth_json_path, repo_root)
    require(ok_cat, f"Catalog integrity failed: {cat_err}")
    truth = json.loads(truth_json_path.read_text(encoding="utf-8"))
    passed: List[str] = []

    # 1. GF(2^8) 0x11D primitive cycle (255 nonzero elements) + (256,1)/(256,2)
    x = 1
    seen = set()
    for _ in range(255):
        seen.add(x)
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    require(len(seen) == 255 and x == 1, "GF(2^8) primitive cycle failed")
    require(len(validate_hfpr_geometry([256], [1])) == 0, "(256,1) RAID-5 k=255 must be valid")
    require(len(validate_hfpr_geometry([256], [2])) == 0, "(256,2) RAID-6 k=254 must be valid")
    passed.append("gf256_255_cycle_and_256_1_256_2_bounds")

    # 2. Actual EXHAUSTIVE 196,860-mask peeling audit + exact p_50 assertions (V22-GRILL-R3-05!)
    total_masks = 0
    expected_p50 = {
        ((4, 2), (1, 1)): 0.621,
        ((4, 4), (1, 1)): 0.406,
        ((4, 4), (1, 2)): 0.600,
        ((4, 4), (2, 2)): 0.753,
    }
    a42 = exhaustive_peeling_audit((4, 2), (1, 1))
    require(abs(a42["exact_p50"] - 0.6211) < 0.002, f"4x2 exact_p50 mismatch: {a42['exact_p50']}")
    for sides, par in [((4, 4), (1, 1)), ((4, 4), (1, 2)), ((4, 4), (2, 2)), ((2, 2, 2), (1, 1, 1))]:
        aud = exhaustive_peeling_audit(sides, par)
        require(aud["min_stopping_set"] == aud["expected_d_min"], f"Stopping set mismatch on {sides}/{par}: {aud}")
        if (sides, par) in expected_p50:
            require(abs(aud["exact_p50"] - expected_p50[(sides, par)]) < 0.002, f"exact_p50 mismatch on {sides}/{par}: {aud['exact_p50']}")
        total_masks += aud["masks_checked"]
    require(total_masks == 196860, f"Expected 196860 exhaustive masks, ran {total_masks}")
    passed.append("exhaustive_196860_masks_and_exact_p50_verified")

    # 3. Residual-rank GF(2^8) determinant witnesses on 4x4 RAID-6/6
    g_axis = [[1, 0], [0, 1], [1, 1], [1, 2]]
    def kron_row(r: int, c: int) -> List[int]:
        return [gf_mul(g_axis[r][a], g_axis[c][b]) for a in range(2) for b in range(2)]
    require(gf_det([kron_row(0, 0), kron_row(1, 1), kron_row(2, 3), kron_row(3, 2)]) == 0x05, "Expected det=0x05")
    require(gf_det([kron_row(0, 0), kron_row(1, 1), kron_row(2, 2), kron_row(3, 3)]) == 0x00, "Expected det=0x00")
    passed.append("residual_rank_witnesses_det05_and_det00")

    # 4. Actual 720-permutation 6D GF(2^8) tensor commutativity test
    sides_6d = (2, 2, 2, 2, 2, 4)
    par_6d = (1, 1, 1, 1, 1, 2)
    ks_6d = tuple(s - p for s, p in zip(sides_6d, par_6d))
    base_data = {c: ((sum((i + 1) * (v + 3) for i, v in enumerate(c)) * 37 + 19) & 0xFF) for c in itertools.product(*(range(k) for k in ks_6d))}
    ref_enc = encode_tensor_axis_order(base_data, sides_6d, par_6d, (0, 1, 2, 3, 4, 5))
    perm_count = 0
    for perm in itertools.permutations(range(6)):
        require(encode_tensor_axis_order(base_data, sides_6d, par_6d, perm) == ref_enc, f"Commutativity failed on {perm}")
        perm_count += 1
    require(perm_count == 720, f"Expected 720 permutations, ran {perm_count}")
    passed.append("commutativity_720_6d_permutations_verified")

    # 5. Exact 4096 landmarks + exact integer ceil at L = 6*2^54 + 1
    g46 = eval_geometry((4, 4, 4, 4, 4, 4), (1, 1, 1, 1, 1, 1))
    g84_5 = eval_geometry((8, 8, 8, 8), (1, 1, 1, 1))
    g84_6 = eval_geometry((8, 8, 8, 8), (2, 2, 2, 2))
    g163_6 = eval_geometry((16, 16, 16), (2, 2, 2))
    require(round(g46["wa_cold_full_stripe"], 3) == 5.619 and g46["d_min_stopping_set"] == 64 and g46["r_repair_min_reads"] == 3, "4^6 math error")
    require(round(g84_5["wa_cold_full_stripe"], 3) == 1.706 and g84_5["d_min_stopping_set"] == 16 and g84_5["r_repair_min_reads"] == 7, "8^4 R5 math error")
    require(round(g84_6["wa_cold_full_stripe"], 3) == 3.160 and g84_6["d_min_stopping_set"] == 81 and g84_6["r_repair_min_reads"] == 6, "8^4 R6 math error")
    require(round(g163_6["wa_cold_full_stripe"], 3) == 1.493 and g163_6["d_min_stopping_set"] == 27 and g163_6["r_repair_min_reads"] == 14, "16^3 R6 math error")
    big_L = 6 * (1 << 54) + 1
    sw_big = evaluate_switch_plan([8], [1], [8], [2], logical_bytes=big_L, shard_bytes=4096)
    require(sw_big["min_target_capacity_bytes"] == ((big_L + 6 * 4096 - 1) // (6 * 4096)) * 8 * 4096, "Integer ceil_div mismatch")
    passed.append("exact_4096_landmarks_and_u128_ceil_div")

    # 6. NEEDS_INPUT + ALL 14 mandatory rejection codes
    ni = query_advisor({"edition": "enterprise"}, truth_sha, True)
    require(ni["status"] == "NEEDS_INPUT" and "storage_nodes" in ni["missing_fields"], "NEEDS_INPUT failed")

    triggered: set = set()
    cases = [
        ("E_EDITION_LIMIT", query_advisor({"edition": "community", "storage_nodes": 5, "workload": "mixed"}, truth_sha, True)),
        ("E_NOT_POWER_OF_TWO", query_advisor({"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}, truth_sha, True)),
        ("E_EMPTY_AXIS", query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "requested_max_axis_width": 2, "requested_axis_parity": 2}, truth_sha, True)),
        ("E_GF_WIDTH", query_advisor({"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "requested_max_axis_width": 512}, truth_sha, True)),
        ("E_DIMENSION_LIMIT", query_advisor({"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "requested_dimensions": 7}, truth_sha, True)),
        ("E_DOMAIN_ALIAS", query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "shared_rack_tor_alias": True}, truth_sha, True)),
        ("E_DOMAIN_OVERLOAD", query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "rack_occupancy": [5, 1, 1, 1], "required_rack_failures": 1}, truth_sha, True)),
        ("E_NODE_COLOCATION", query_advisor({"edition": "enterprise", "storage_nodes": 8, "drives_per_node": 24, "workload": "mixed", "allow_node_colocation": True}, truth_sha, True)),
        ("E_HOT_WEAKER_THAN_SLA", query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "sequential_media", "required_any_failures": 2, "hot_replication": 0, "unified_sla": True}, truth_sha, True)),
        ("E_QUORUM_UNAVAILABLE", query_advisor({"edition": "community", "storage_nodes": 4, "workload": "mixed", "az_count": 2, "required_az_failures": 1}, truth_sha, True)),
        ("E_STRIPE_TOO_LARGE", query_advisor({"edition": "enterprise", "storage_nodes": 131072, "workload": "mixed", "force_single_cell": True, "allow_unqualified": True}, truth_sha, True)),
        ("E_UNQUALIFIED_PROFILE", query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "require_signed_qualification": True}, truth_sha, True)),
        ("E_MIGRATION_ENOSPC", evaluate_switch_plan([8], [1], [8], [2], logical_bytes=10 * 1024**3, free_target_bytes=1024)),
        ("E_APPEND_Q_INELIGIBLE", evaluate_switch_plan([4, 4], [1, 1], [4, 4], [2, 1], logical_bytes=4 * 4 * 1024 * 1024, removed_planes_zero_padded=True, requested_fast_path="APPEND_Q")),
    ]
    for exp_code, resp in cases:
        codes = {r["code"] for r in resp.get("rejections", [])}
        require(resp["status"] == "REJECTED" and exp_code in codes, f"Expected {exp_code}, got {resp}")
        triggered.add(exp_code)
    require(triggered == set(MANDATORY_REJECTION_CODES.keys()), f"Missing codes: {set(MANDATORY_REJECTION_CODES.keys()) - triggered}")
    passed.append("all_14_mandatory_rejection_codes")

    # 7. R3 closure regressions (R3-02 bin packing + multi-cell occ, R3-03 multi-stripe DROP_Q, R3-06 bg_share=0/NaN, R3-07 [8,8,0,0] & SLA_UNSATISFIABLE, R3-08 legacy 5..7 & Community->Enterprise switch & 0x023F Forge mask!)
    # R3-02(a): multi-cell [4,4,4,4] on 16 nodes, 1D 2x(8) RAID-6 MUST PASS!
    mc_ok = query_advisor({"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [4, 4, 4, 4], "required_rack_failures": 1, "requested_dimensions": 1}, truth_sha, True)
    require(mc_ok["status"] == "OK" and mc_ok["recommended"]["cells"] == 2 and mc_ok["recommended"]["cell_nodes"] == 8, f"R3-02a failed: {mc_ok}")
    # R3-02(b): single-cell [3,3,3,3,2,2] on 4x4 5/5 (f=1) AND 6/6 (f=2) MUST REJECT E_DOMAIN_OVERLOAD!
    bp_r5 = query_advisor({"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1}, truth_sha, True)
    bp_r6 = query_advisor({"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "rack_occupancy": [3, 3, 3, 3, 2, 2], "required_rack_failures": 2, "requested_dimensions": 2, "requested_axis_parity": 2}, truth_sha, True)
    require(bp_r5["status"] == "REJECTED" and any(r["code"] == "E_DOMAIN_OVERLOAD" for r in bp_r5["rejections"]), f"R3-02b R5 failed: {bp_r5}")
    require(bp_r6["status"] == "REJECTED" and any(r["code"] == "E_DOMAIN_OVERLOAD" for r in bp_r6["rejections"]), f"R3-02b R6 failed: {bp_r6}")
    # R3-03: multi-stripe DROP_Q (8 RAID-6 -> 8 RAID-5, 7*4 MiB > 6*4 MiB) MUST REJECT E_APPEND_Q_INELIGIBLE!
    dq_bad = evaluate_switch_plan([8], [2], [8], [1], logical_bytes=7 * 4 * 1024 * 1024, removed_planes_zero_padded=True, requested_fast_path="DROP_Q")
    require(dq_bad["status"] == "REJECTED" and any(r["code"] == "E_APPEND_Q_INELIGIBLE" for r in dq_bad["rejections"]), f"R3-03 DROP_Q failed: {dq_bad}")
    # R3-06: bg_share=0 & NaN MUST REJECT E_INVALID_INPUT without ZeroDivisionError!
    rw_zero = query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "repair_window_sec": 3600, "bg_share": 0}, truth_sha, True)
    rw_nan = query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "repair_window_sec": float("nan")}, truth_sha, True)
    require(rw_zero["status"] == "REJECTED" and rw_nan["status"] == "REJECTED", "R3-06 repair_window guard failed")
    # R3-07: [8,8,0,0] empty domains MUST trigger E_QUORUM_UNAVAILABLE, and req_any=99 MUST trigger SLA_UNSATISFIABLE!
    emp_dom = query_advisor({"edition": "enterprise", "storage_nodes": 16, "workload": "mixed", "az_occupancy": [8, 8, 0, 0], "required_az_failures": 1}, truth_sha, True)
    require(emp_dom["status"] == "REJECTED" and any(r["code"] == "E_QUORUM_UNAVAILABLE" for r in emp_dom["rejections"]), f"R3-07 empty AZ failed: {emp_dom}")
    sla_hi = query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "required_any_failures": 99}, truth_sha, True)
    require(sla_hi["status"] == "REJECTED" and any(r["code"] == "SLA_UNSATISFIABLE" for r in sla_hi["rejections"]), f"R3-07 SLA classification failed: {sla_hi}")
    # R3-08: Legacy 6-node Enterprise continuity, Community 4 -> Enterprise 8 migration, Forge feature mask 0x023F!
    leg6 = query_advisor({"edition": "enterprise", "storage_nodes": 6, "workload": "mixed", "allow_legacy_1d": True}, truth_sha, True)
    require(leg6["status"] == "OK" and leg6["recommended"]["qualification_status"] == "LEGACY_ENTERPRISE_1D_CONTINUITY", f"R3-08 legacy6 failed: {leg6}")
    c4_to_e8 = query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "monorepo_forge", "switch_from_sides": [4], "switch_from_parities": [1], "logical_bytes": 100 * 1024 * 1024}, truth_sha, True)
    require(c4_to_e8["status"] == "OK" and c4_to_e8["recommended"]["required_feature_mask"] == "0x063F", f"R3-08 upgrade/mask failed: {c4_to_e8}")
    # R2 waterline + 1025 + 512 Pareto
    c4_uneq = query_advisor({"edition": "community", "storage_nodes": 4, "node_capacities_tb": [1, 10, 10, 10], "workload": "monorepo_forge"}, truth_sha, True)
    require(c4_uneq["status"] == "OK" and c4_uneq["recommended"]["waterline_usable_logical_tb"] == 3.0, "Waterline error")
    e1025 = query_advisor({"edition": "enterprise", "storage_nodes": 1025, "workload": "archive"}, truth_sha, True)
    require(e1025["status"] == "OK" and e1025["recommended"]["total_active_nodes"] == 1024 and e1025["recommended"]["spare_nodes"] == 1, "1025 non-p2 error")
    # Post-blind-review Codex counterexample: 32 nodes [7,7,7,7,4] on 2x(4x4) R5 f=1 MUST REJECT, while 2x(4x4) R6 f=1 MUST PASS!
    mc_r5_bad = query_advisor({"edition": "enterprise", "storage_nodes": 32, "workload": "mixed", "rack_occupancy": [7, 7, 7, 7, 4], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 1, "requested_max_axis_width": 4}, truth_sha, True)
    mc_r6_ok = query_advisor({"edition": "enterprise", "storage_nodes": 32, "workload": "mixed", "rack_occupancy": [7, 7, 7, 7, 4], "required_rack_failures": 1, "requested_dimensions": 2, "requested_axis_parity": 2, "requested_max_axis_width": 4}, truth_sha, True)
    require(mc_r5_bad["status"] == "REJECTED" and any(r["code"] == "E_DOMAIN_OVERLOAD" for r in mc_r5_bad["rejections"]), f"Multi-cell [7,7,7,7,4] 2x(4x4) R5 failed: {mc_r5_bad}")
    require(mc_r6_ok["status"] == "OK" and mc_r6_ok["recommended"]["cells"] == 2 and mc_r6_ok["recommended"]["sides"] == [4, 4] and mc_r6_ok["recommended"]["parities"] == [2, 2], f"Multi-cell [7,7,7,7,4] 2x(4x4) R6 failed: {mc_r6_ok}")
    # Strict boolean check on string-valued flags ("false" MUST NOT coerce to True!)
    str_bool = query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "unified_sla": "false"}, truth_sha, True)
    require(str_bool["status"] == "REJECTED" and any(r["code"] == "E_INVALID_INPUT" for r in str_bool["rejections"]), f"Strict bool check failed: {str_bool}")
    passed.append("r2_and_r3_regression_suite_verified")

    require(len(truth["derived_from_sha256"]) == len(TRUTH_SOURCE_FILES), "Catalog pin count mismatch")
    require(len(truth["mandatory_rejection_codes"]) == 14 and len(truth["agent_antipatterns"]) == 11, "Catalog completeness error")
    passed.append("catalog_completeness")

    return {
        "passed": True,
        "truth_json_sha256": truth_sha,
        "tests_passed": len(passed),
        "exhaustive_masks_checked": total_masks,
        "commutativity_6d_permutations_checked": perm_count,
        "checks": passed,
        "rejection_codes_verified": sorted(triggered),
    }


def _parse_int_csv(val: str, field_name: str) -> Tuple[Optional[List[int]], Optional[str]]:
    if not val:
        return [], None
    out: List[int] = []
    for tok in val.split(","):
        tok_s = tok.strip()
        if not tok_s:
            continue
        try:
            out.append(int(tok_s))
        except ValueError:
            return None, f"Invalid integer '{tok_s}' in {field_name}"
    return out, None


def _load_request_json(spec_arg: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        raw = sys.stdin.read() if spec_arg == "-" else pathlib.Path(spec_arg).read_text(encoding="utf-8")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return None, "request JSON root must be an object"
        return obj, None
    except Exception as exc:
        return None, f"failed to load --request-json: {exc}"


def main() -> int:
    ap = argparse.ArgumentParser(description="HarnessFS v2.2 Agentic Topology Advisor & Truth-Source Generator")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--generate-truth", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--truth-json", default="Docs/refactor/Blueprint_Topology_Advisor_Truth.json")
    ap.add_argument("--allow-unverified-catalog", action="store_true")
    ap.add_argument("--query", action="store_true")
    ap.add_argument("--plan-switch", action="store_true")
    ap.add_argument("--request-json", default=None)
    ap.add_argument("--edition", default=None)
    ap.add_argument("--nodes", type=int, default=None)
    ap.add_argument("--drives-per-node", type=int, default=1)
    ap.add_argument("--workload", default=None)
    ap.add_argument("--objective", default=None)
    ap.add_argument("--required-any-failures", type=int, default=1)
    ap.add_argument("--hot-replication", type=int, default=None)
    ap.add_argument("--unified-sla", action="store_true")
    ap.add_argument("--az-count", type=int, default=None)
    ap.add_argument("--required-az-failures", type=int, default=None)
    ap.add_argument("--rack-count", type=int, default=None)
    ap.add_argument("--required-rack-failures", type=int, default=None)
    ap.add_argument("--raft-voters", type=int, default=None)
    ap.add_argument("--required-voter-losses", type=int, default=0)
    ap.add_argument("--strict-power-of-two", action="store_true")
    ap.add_argument("--allow-unqualified", action="store_true")
    ap.add_argument("--allow-legacy-1d", action="store_true")
    ap.add_argument("--force-single-cell", action="store_true")
    ap.add_argument("--qualification-manifest", default=None)
    ap.add_argument("--qualification-public-key-pem", default=None)
    ap.add_argument("--from-sides", default="")
    ap.add_argument("--from-parities", default="")
    ap.add_argument("--to-sides", default="")
    ap.add_argument("--to-parities", default="")
    ap.add_argument("--logical-bytes", type=int, default=None)
    ap.add_argument("--free-target-bytes", type=int, default=None)
    ap.add_argument("--removed-planes-zero-padded", action="store_true")
    ap.add_argument("--requested-fast-path", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()

    if args.generate_truth:
        catalog = build_truth_catalog(repo_root)
        json_path = repo_root / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.json"
        md_path = repo_root / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.md"
        json_bytes = (json.dumps(catalog, indent=2, ensure_ascii=False, sort_keys=False) + "\n").encode("utf-8")
        json_path.write_bytes(json_bytes)
        j_sha = hashlib.sha256(json_bytes).hexdigest()
        md_text = render_truth_markdown(catalog, j_sha)
        md_path.write_text(md_text, encoding="utf-8")
        sys.stdout.write(json.dumps({"generated": [str(json_path.relative_to(repo_root)), str(md_path.relative_to(repo_root))], "truth_json_sha256": j_sha, "pinned_sources": len(catalog["derived_from_sha256"])}, indent=2) + "\n")
        return 0

    if args.self_test:
        tj = pathlib.Path(args.truth_json)
        if not tj.is_absolute():
            tj = repo_root / tj
        res = run_self_test(tj, repo_root)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0

    if args.plan_switch:
        if args.request_json:
            rj, err = _load_request_json(args.request_json)
            if err or rj is None:
                sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": err}]}, indent=2) + "\n")
                return 2
            for bk in ("removed_planes_zero_padded", "all_six_stripe_proofs_certified"):
                if bk in rj and rj[bk] is not None and not isinstance(rj[bk], bool):
                    sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": f"Field '{bk}' must be a JSON boolean (true/false), got {type(rj[bk]).__name__}."}]} , indent=2) + "\n")
                    return 2
            res = evaluate_switch_plan(
                src_sides=rj.get("from_sides", []),
                src_parities=rj.get("from_parities", []),
                dst_sides=rj.get("to_sides", []),
                dst_parities=rj.get("to_parities", []),
                logical_bytes=rj.get("logical_bytes"),
                shard_bytes=rj.get("shard_bytes", 4 * 1024 * 1024),
                free_target_bytes=rj.get("free_target_bytes"),
                per_device_free_bytes=rj.get("per_device_free_bytes"),
                removed_planes_zero_padded=rj.get("removed_planes_zero_padded", False) is True,
                all_six_stripe_proofs_certified=rj.get("all_six_stripe_proofs_certified", False) is True,
                requested_fast_path=rj.get("requested_fast_path"),
            )
        else:
            fs, e1 = _parse_int_csv(args.from_sides, "--from-sides")
            fp, e2 = _parse_int_csv(args.from_parities, "--from-parities")
            ts, e3 = _parse_int_csv(args.to_sides, "--to-sides")
            tp, e4 = _parse_int_csv(args.to_parities, "--to-parities")
            errs = [e for e in (e1, e2, e3, e4) if e]
            if errs:
                sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "; ".join(errs)}]}, indent=2) + "\n")
                return 2
            res = evaluate_switch_plan(
                src_sides=fs or [],
                src_parities=fp or [],
                dst_sides=ts or [],
                dst_parities=tp or [],
                logical_bytes=args.logical_bytes,
                free_target_bytes=args.free_target_bytes,
                removed_planes_zero_padded=args.removed_planes_zero_padded,
                requested_fast_path=args.requested_fast_path,
            )
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0 if res.get("status") in ("OK", "CONDITIONAL_NEEDS_STRIPE_PROOF") else 2

    if args.query:
        tj = pathlib.Path(args.truth_json)
        if not tj.is_absolute():
            tj = repo_root / tj
        ok_cat, t_sha, cat_err = verify_catalog_integrity(tj, repo_root)
        if not ok_cat and not args.allow_unverified_catalog:
            sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "catalog_verified": False, "rejections": [{"code": "E_UNQUALIFIED_PROFILE", "detail": f"Fail-closed catalog check: {cat_err}"}]}, indent=2) + "\n")
            return 2

        if args.request_json:
            req, err = _load_request_json(args.request_json)
            if err or req is None:
                sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": err}]}, indent=2) + "\n")
                return 2
        else:
            req = {
                "edition": args.edition,
                "storage_nodes": args.nodes,
                "drives_per_node": args.drives_per_node,
                "workload": args.workload,
                "objective": args.objective,
                "required_any_failures": args.required_any_failures,
                "unified_sla": args.unified_sla,
                "az_count": args.az_count,
                "required_az_failures": args.required_az_failures,
                "rack_count": args.rack_count,
                "required_rack_failures": args.required_rack_failures,
                "required_voter_losses": args.required_voter_losses,
                "strict_power_of_two": args.strict_power_of_two,
                "allow_unqualified": args.allow_unqualified,
                "allow_legacy_1d": args.allow_legacy_1d,
                "force_single_cell": args.force_single_cell,
                "qualification_manifest": args.qualification_manifest,
                "qualification_public_key_pem": args.qualification_public_key_pem,
            }
            if args.hot_replication is not None:
                req["hot_replication"] = args.hot_replication
            if args.raft_voters is not None:
                req["raft_voters"] = args.raft_voters
            if args.from_sides or args.from_parities:
                fs, e1 = _parse_int_csv(args.from_sides, "--from-sides")
                fp, e2 = _parse_int_csv(args.from_parities, "--from-parities")
                if e1 or e2:
                    sys.stdout.write(json.dumps({"schema_version": SPEC_VERSION, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": e1 or e2}]}, indent=2) + "\n")
                    return 2
                req["switch_from_sides"] = fs
                req["switch_from_parities"] = fp
            if args.logical_bytes is not None:
                req["logical_bytes"] = args.logical_bytes
            if args.free_target_bytes is not None:
                req["free_target_bytes"] = args.free_target_bytes
        res = query_advisor(req, t_sha, ok_cat)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0 if res.get("status") == "OK" else 2

    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
