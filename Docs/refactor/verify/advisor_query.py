#!/usr/bin/env python3
"""HarnessFS v2.2 Mechanically Derived Agentic Topology Advisor & Truth-Source Generator.

Authority hierarchy:
  Normative Blueprints & Specs (13 pinned files: blueprint_stack.json + 00..07 + specs/*.md)
    -> Deterministic Reference Enumerator & GF(2^8) Oracle (this script, matching C++ HRAID-010)
      -> Machine-Readable Catalog (Docs/refactor/Blueprint_Topology_Advisor_Truth.json)
        -> Agentic Truth Document (Docs/refactor/Blueprint_Topology_Advisor_Truth.md) + CLI Queries

Zero external dependencies (Python 3 stdlib only). Deterministic JSON output.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import pathlib
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

SPEC_VERSION = "harnessfs.v2.2.topology_advisor.v2"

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
    "E_NOT_POWER_OF_TWO": "Requested Enterprise Product-RAID cell node count does not factor into valid 2^{b_i} power-of-two axes (minimum 8 = 2^3).",
    "E_EMPTY_AXIS": "Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2).",
    "E_GF_WIDTH": "Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8; valid k_i <= 255 for RAID-5, k_i <= 254 for RAID-6).",
    "E_DIMENSION_LIMIT": "Requested hypercube dimensions exceed v2.2 maximum (d > 6).",
    "E_DOMAIN_ALIAS": "Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch).",
    "E_DOMAIN_OVERLOAD": "Required domain failure removes sum_{j=1}^f c_j > p_i coordinate slices under actual supplied domain occupancy (e.g., 3/3/2 AZs or 5/1/1/1 racks).",
    "E_NODE_COLOCATION": "Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA.",
    "E_HOT_WEAKER_THAN_SLA": "Acknowledged HOT tier (including unaligned tails when r=0 without synchronous coded staging) cannot satisfy the claimed unified arbitrary-failure SLA.",
    "E_QUORUM_UNAVAILABLE": "Required node or domain outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1) or uses an unsupported voter group size.",
    "E_STRIPE_TOO_LARGE": "Single-cell stripe width exceeds maximum mathematical/buffering limits; federate across multiple cells (N = M * N_cell).",
    "E_MIGRATION_ENOSPC": "Per-device/per-domain free capacity is below exact integer C_target = ceil(L/(D_t*B_shard))*N_t*B_shard plus HOT/repair/delta reserves.",
    "E_APPEND_Q_INELIGIBLE": "Requested APPEND_Q or DROP_Q violates compact-stride logical-index equivalence, nonzero removed-plane checks, or one of the 6 compatibility conditions; use immutable RESTRIPE.",
    "E_UNQUALIFIED_PROFILE": "Geometry is mathematically valid over GF(2^8) but lacks a verified signed M-055 qualification manifest matching the exact deployment tuple.",
}

EXTRA_VALIDATION_CODES: Dict[str, str] = {
    "E_INVALID_INPUT": "Request violates strict schema validation (unknown enum, invalid integer/boolean, out-of-range shard_bytes, or malformed occupancy vector).",
    "E_REPAIR_WINDOW_EXCEEDED": "Physical repair-time lower bound T_repair_min exceeds requested repair_window_sec.",
}

AGENT_ANTIPATTERNS: List[str] = [
    "Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.",
    "Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).",
    "Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).",
    "Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).",
    "Never infer physical fault-domain independence or uniform occupancy from coordinate names without actual topology incidence data.",
    "Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).",
    "Never claim fixed-width RAID-5 -> RAID-6 or DROP_Q is always metadata-only, zero-allocation, or Append-Q eligible (interior-axis stride shifts & P relocation must be proven!).",
    "Never promise zero migration headroom or zero lifecycle write amplification (always quote disjoint WA_lifecycle and exact integer per-device C_target).",
    "Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.",
    "Never equate COLD shard tolerance with end-to-end object durability when metadata/manifests/HOT use lower replication (always report F_cold, F_hot, F_metadata, and F_e2e separately!).",
    "Never present an unsigned or mathematical-only geometry as production-qualified without verifying a signed M-055 compatibility/w6/qualification_profiles.json manifest.",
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

# Target initial qualification candidate templates (strictly NOT certified until matched in a signed M-055 manifest!)
INITIAL_QUALIFICATION_TARGETS: set[Tuple[Tuple[int, int], ...]] = {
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


def require(cond: bool, msg: str) -> None:
    """Unconditional validation check immune to `python3 -O` assert stripping."""
    if not cond:
        raise RuntimeError(msg)


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def exact_log2(n: int) -> int:
    return n.bit_length() - 1


def ceil_div(num: int, den: int) -> int:
    """Exact arbitrary-precision integer ceiling division (zero float truncation!)."""
    require(num >= 0 and den > 0, f"Invalid ceil_div({num}, {den})")
    return (num + den - 1) // den


def canonical_geom_key(sides: Sequence[int], parities: Sequence[int]) -> Tuple[Tuple[int, int], ...]:
    return tuple(sorted(zip(sides, parities), key=lambda x: (-x[0], x[1])))


def unordered_compositions(total: int, parts: int, lo: int = 1, hi: int = 8) -> List[Tuple[int, ...]]:
    """Symmetry-reduced descending integer compositions b_1 >= b_2 >= ... >= b_parts summing to total."""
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
    """Compressed descending (slice_count, num_domains) pairs — O(1) memory even for huge q!"""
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
    sides: Sequence[int],
    parities: Sequence[int],
    shard_bytes: int = 4 * 1024 * 1024,
    allow_community_3: bool = False,
) -> List[Dict[str, str]]:
    """Shared strict HFPR validator for both endpoints and advisor queries."""
    errs: List[Dict[str, str]] = []
    if not sides or not parities or len(sides) != len(parities):
        errs.append({"code": "E_INVALID_INPUT", "detail": "Geometry sides and parities must be non-empty arrays of identical arity."})
        return errs
    if len(sides) > 6:
        errs.append({"code": "E_DIMENSION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_DIMENSION_LIMIT"]})
    if shard_bytes not in ADMISSIBLE_SHARD_BYTES:
        errs.append({"code": "E_INVALID_INPUT", "detail": f"shard_bytes={shard_bytes} not in admissible set {ADMISSIBLE_SHARD_BYTES}."})
    for idx, (s, p) in enumerate(zip(sides, parities)):
        if not isinstance(s, int) or not isinstance(p, int) or isinstance(s, bool) or isinstance(p, bool):
            errs.append({"code": "E_INVALID_INPUT", "detail": f"Axis {idx} width/parity must be integers."})
            continue
        if p not in (1, 2):
            errs.append({"code": "E_INVALID_INPUT", "detail": f"Axis {idx} parity p_i={p} must be 1 (RAID-5) or 2 (RAID-6)."})
        if s > 256:
            errs.append({"code": "E_GF_WIDTH", "detail": MANDATORY_REJECTION_CODES["E_GF_WIDTH"]})
        if s <= p:
            errs.append({"code": "E_EMPTY_AXIS", "detail": MANDATORY_REJECTION_CODES["E_EMPTY_AXIS"]})
        if not is_power_of_two(s) and not (allow_community_3 and len(sides) == 1 and s == 3 and p == 1):
            errs.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
    if not errs:
        n_c = math.prod(sides)
        if not allow_community_3 and n_c < 8:
            errs.append({"code": "E_NOT_POWER_OF_TWO", "detail": f"Enterprise Product-RAID cell size N_c={n_c} < minimum 8 (2^3)."})
        if n_c > MAX_MATHEMATICAL_CELL_NODES:
            errs.append({"code": "E_STRIPE_TOO_LARGE", "detail": MANDATORY_REJECTION_CODES["E_STRIPE_TOO_LARGE"]})
    return errs


def load_signed_qualification_manifest(path_str: Optional[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not path_str:
        return None, None
    p = pathlib.Path(path_str)
    if not p.is_file():
        return None, f"qualification manifest not found: {path_str}"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"malformed qualification manifest: {exc}"
    if data.get("schema") != "harnessfs.w6.qualification_profiles.v1" or not data.get("ed25519_signature_hex"):
        return None, "qualification manifest missing required schema or Ed25519 signature"
    return data, None


def check_signed_qualification(
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    shard_bytes: int,
    total_nodes: int,
    manifest: Optional[Dict[str, Any]],
) -> str:
    ckey = canonical_geom_key(sides, parities)
    if manifest is not None:
        for prof in manifest.get("qualified_profiles", []):
            p_sides = tuple(prof.get("sides", []))
            p_par = tuple(prof.get("parities", []))
            if (
                canonical_geom_key(p_sides, p_par) == ckey
                and int(prof.get("shard_bytes", 0)) == shard_bytes
                and int(prof.get("max_qualified_nodes", 0)) >= total_nodes
            ):
                return "QUALIFIED_SIGNED"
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
    """Return (usable_logical_tb, total_raw_tb, stranded_raw_tb, effective_fleet_eta)."""
    total_active = cells * cell_nodes
    total_inv = total_active + spare_nodes
    if not cell_capacities_tb:
        eff_eta = eta * (total_active / total_inv) if total_inv > 0 else eta
        return 0.0, 0.0, 0.0, eff_eta
    caps = sorted(cell_capacities_tb, reverse=True)
    total_raw = sum(caps)
    # Active nodes take highest-capacity nodes; within each full-width stripe cell, waterline = min capacity in that cell!
    active_caps = caps[:total_active]
    usable_raw = 0.0
    for c_idx in range(cells):
        chunk = active_caps[c_idx * cell_nodes : (c_idx + 1) * cell_nodes]
        if len(chunk) < cell_nodes:
            break
        waterline = min(chunk)
        usable_raw += waterline * cell_nodes
    usable_logical = usable_raw * eta
    stranded_raw = max(0.0, total_raw - usable_raw)
    fleet_eta = (usable_logical / total_raw) if total_raw > 0 else 0.0
    return round(usable_logical, 4), round(total_raw, 4), round(stranded_raw, 4), fleet_eta


def eval_geometry(
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    cells: int = 1,
    edition: str = "enterprise",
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
    sync_coded_staging: bool = False,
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

    # Disjoint-fraction WA_lifecycle (V22-GRILL-R2-11)
    wa_data_path = hot_fraction_h * hot_replication + (direct_cold_fraction_b / stripe_fill_ub + coldify_ratio_c / stripe_fill_uc) * wa_cold
    has_repl_axis = any(s == 2 and p == 1 for s, p in zip(sides, parities))

    total_active = cells * n_c
    usable_tb, raw_tb, stranded_tb, fleet_eta = compute_waterline_efficiency(node_capacities_tb, n_c, cells, eta, spare_nodes)

    f_hot = f_any_cold if (hot_replication == 0 and sync_coded_staging) else max(0, hot_replication - 1)
    f_meta = max(0, metadata_replication - 1)
    f_e2e = min(f_any_cold, f_meta, f_hot if hot_fraction_h > 0 else f_any_cold)

    qual_status = check_signed_qualification(sides, parities, shard_bytes, total_active, manifest)
    if edition == "community":
        req_mask = "0x000F"
    elif cells > 1:
        req_mask = "0x0A0F"
    else:
        req_mask = "0x020F"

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
    hot_replication: int,
    metadata_replication: int,
    wp: Dict[str, Any],
    cells: int = 1,
    spare_nodes: int = 0,
    shard_bytes: int = 4 * 1024 * 1024,
    federation_note: str = "",
    node_capacities_tb: Optional[List[float]] = None,
    manifest: Optional[Dict[str, Any]] = None,
    sync_coded_staging: bool = False,
) -> List[Dict[str, Any]]:
    """Symmetry-reduced exact Product-RAID enumerator for cell exponent B (fast even at B=16!)."""
    out: List[Dict[str, Any]] = []
    seen: set[Tuple[Tuple[int, int], ...]] = set()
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
                        sync_coded_staging=sync_coded_staging,
                    )
                )
    return out


def pareto_frontier(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Nondominated Pareto frontier preserving exact fleet efficiency, durability, repair locality & dimension."""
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
    """Honest scoring with ZERO fabricated qualification bonus (only signed manifests boost!)."""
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


def check_domain_survival(
    sides: List[int],
    parities: List[int],
    domain_reqs: List[Dict[str, Any]],
    cell_nodes: int,
) -> Tuple[bool, Optional[str], List[Dict[str, Any]]]:
    """Verify exact actual-occupancy domain survival sum_{j=1}^f c_j <= p_i across axes."""
    if not domain_reqs:
        return True, None, []
    d = len(sides)
    if len(domain_reqs) > d:
        return False, "E_DOMAIN_OVERLOAD", [
            {"reason": f"{len(domain_reqs)} orthogonal domain requirements exceed geometry dimension d={d}"}
        ]
    best_failure: List[Dict[str, Any]] = []
    for axis_perm in itertools.permutations(range(d), len(domain_reqs)):
        ok = True
        mapping: List[Dict[str, Any]] = []
        for dreq, ax in zip(domain_reqs, axis_perm):
            dname = dreq["name"]
            q = dreq["q"]
            f = dreq["f"]
            occ = dreq.get("occupancy")  # actual descending per-domain node counts if provided
            s_ax = sides[ax]
            p_ax = parities[ax]
            if occ is not None:
                # Actual worst-case slices lost in a cell when f largest domains fail!
                # Each slice along axis ax holds cell_nodes // s_ax nodes; losing L nodes removes >= ceil(L / (cell_nodes // s_ax)) slices.
                nodes_per_slice = max(1, cell_nodes // s_ax)
                lost_nodes = sum(sorted(occ, reverse=True)[:f])
                # In worst-case cell concentration, lost slices = min(s_ax, ceil_div(lost_nodes, nodes_per_slice))
                # For single-cell exact match (sum(occ)==cell_nodes), exact slice counts per domain = ceil_div(occ_j, nodes_per_slice)
                if sum(occ) == cell_nodes:
                    slice_counts = sorted([ceil_div(c, nodes_per_slice) for c in occ], reverse=True)
                    lost_slices = min(s_ax, sum(slice_counts[:f]))
                else:
                    lost_slices = min(s_ax, ceil_div(lost_nodes, nodes_per_slice))
                dist_repr: Any = sorted(occ, reverse=True)
            else:
                comp = compressed_balanced_slice_counts(s_ax, q)
                lost_slices = sum_top_f_compressed(comp, f)
                dist_repr = [{"slices_per_domain": sz, "domain_count": cnt} for sz, cnt in comp]
            survives = lost_slices <= p_ax
            mapping.append(
                {
                    "domain": dname,
                    "axis": ax,
                    "axis_width": s_ax,
                    "axis_parity": p_ax,
                    "domain_count_q": q,
                    "occupancy_model": "actual_supplied" if occ is not None else "balanced_lower_bound",
                    "slice_or_node_distribution": dist_repr,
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
    src_sides: Sequence[int],
    src_parities: Sequence[int],
    dst_sides: Sequence[int],
    dst_parities: Sequence[int],
    logical_bytes: Optional[int],
    shard_bytes: int = 4 * 1024 * 1024,
    free_target_bytes: Optional[int] = None,
    per_device_free_bytes: Optional[int] = None,
    removed_planes_zero_padded: bool = False,
    all_six_stripe_proofs_certified: bool = False,
    requested_fast_path: Optional[str] = None,
    allow_community_src: bool = False,
) -> Dict[str, Any]:
    """Strict HFPT transition planner with exact integer ceil, compact-stride & relocation proofs."""
    if logical_bytes is None:
        return {
            "status": "NEEDS_INPUT",
            "missing_fields": ["logical_bytes"],
            "message": "Provide exact logical_bytes (never fabricate a 1 GiB default) to evaluate migration headroom.",
        }
    if not isinstance(logical_bytes, int) or isinstance(logical_bytes, bool) or logical_bytes < 0:
        return {"status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": "logical_bytes must be a non-negative integer."}]}

    src_errs = validate_hfpr_geometry(src_sides, src_parities, shard_bytes, allow_community_3=allow_community_src)
    dst_errs = validate_hfpr_geometry(dst_sides, dst_parities, shard_bytes, allow_community_3=False)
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

    # V22-GRILL-R2-14: Compact-stride logical-index equivalence check!
    # Shrinking any interior axis (i < d - 1) shifts subsequent axis strides unless higher axes have only slice 0 occupied!
    compact_stride_ok = False
    stride_reason = ""
    if is_append_q_shape or is_drop_q_shape:
        d = len(src_sides)
        changed = upgraded_axes if is_append_q_shape else downgraded_axes
        interior_changed = [ax for ax in changed if ax < d - 1]
        if not interior_changed:
            # Only outermost axis (d-1) changed -> check if removed plane lies strictly in trailing unused zero-padding!
            # For multi-stripe data, every full stripe uses all D_s data positions so fixed-width APPEND_Q is only
            # eligible for single partial stripe where logical_bytes <= D_t * shard_bytes (or reserved empty planes).
            if logical_bytes <= d_t * shard_bytes:
                compact_stride_ok = True
            else:
                stride_reason = (
                    f"Multi-stripe or occupied trailing plane (logical_bytes={logical_bytes} > D_t*B_shard={d_t * shard_bytes}): "
                    "fixed-width RAID-5->6 removes active data coordinates."
                )
        else:
            # Interior axis changed -> only stride-compatible if logical_bytes <= min(k_0_s, k_0_t) * shard_bytes (single row)!
            k_min_first = min(src_sides[0] - src_parities[0], dst_sides[0] - dst_parities[0])
            if logical_bytes <= k_min_first * shard_bytes:
                compact_stride_ok = True
            else:
                stride_reason = (
                    f"Interior axis {interior_changed} parity change shifts compact systematic strides "
                    f"(source k={tuple(s-p for s,p in zip(src_sides, src_parities))} vs target k={tuple(s-p for s,p in zip(dst_sides, dst_parities))}); "
                    "cannot preserve logical byte offsets without RESTRIPE."
                )

    # V22-GRILL-R2-15/16: Explicit injective relocation & physical allocation count (relocated P/PP + new Q/Q-Q or zero shards!)
    # Count target coordinates whose physical role or flat_index changes relative to source!
    newly_written_or_relocated_positions = 0
    if is_append_q_shape or is_drop_q_shape:
        ks_s = [s - p for s, p in zip(src_sides, src_parities)]
        ks_t = [s - p for s, p in zip(dst_sides, dst_parities)]
        for coord in itertools.product(*(range(s) for s in dst_sides)):
            # Unchanged iff every axis coord < min(k_s, k_t) (retained systematic data at identical coord!)
            if all(c < min(ks_s[i], ks_t[i]) for i, c in enumerate(coord)):
                continue
            newly_written_or_relocated_positions += 1

    append_q_math_eligible = is_append_q_shape and compact_stride_ok and removed_planes_zero_padded
    drop_q_math_eligible = is_drop_q_shape and compact_stride_ok and removed_planes_zero_padded

    if requested_fast_path == "APPEND_Q" and not append_q_math_eligible:
        return {
            "status": "REJECTED",
            "rejections": [
                {
                    "code": "E_APPEND_Q_INELIGIBLE",
                    "detail": stride_reason or "APPEND_Q rejected: removed planes are not proven canonical zero-padding / 6 conditions unmet. Fallback: immutable RESTRIPE.",
                }
            ],
            "fallback_operation": "RESTRIPE",
            "min_target_capacity_bytes": c_target_restripe,
        }
    if requested_fast_path == "DROP_Q" and not drop_q_math_eligible:
        return {
            "status": "REJECTED",
            "rejections": [
                {
                    "code": "E_APPEND_Q_INELIGIBLE",
                    "detail": stride_reason or "DROP_Q rejected: coordinate relocation / zero-shard certification unmet. Fallback: immutable RESTRIPE.",
                }
            ],
            "fallback_operation": "RESTRIPE",
            "min_target_capacity_bytes": c_target_restripe,
        }

    if append_q_math_eligible:
        op = "APPEND_Q"
        min_extra_bytes = stripes_s * newly_written_or_relocated_positions * shard_bytes
        per_dev_need = stripes_s * shard_bytes
    elif drop_q_math_eligible:
        op = "DROP_Q"
        # DROP_Q is NEVER zero-allocation: relocated P shards + newly certified zero shards require fresh physical writes!
        min_extra_bytes = stripes_s * newly_written_or_relocated_positions * shard_bytes
        per_dev_need = stripes_s * shard_bytes
    else:
        op = "RESTRIPE"
        min_extra_bytes = c_target_restripe
        per_dev_need = stripes_t * shard_bytes

    if free_target_bytes is not None and free_target_bytes < min_extra_bytes:
        return {
            "status": "REJECTED",
            "operation": op,
            "min_target_capacity_bytes": min_extra_bytes,
            "free_target_bytes": free_target_bytes,
            "rejections": [
                {
                    "code": "E_MIGRATION_ENOSPC",
                    "detail": f"Aggregate free space {free_target_bytes} B < exact integer C_target {min_extra_bytes} B (+ HOT/delta/repair reserves).",
                }
            ],
        }
    if per_device_free_bytes is not None and per_device_free_bytes < per_dev_need:
        return {
            "status": "REJECTED",
            "operation": op,
            "min_per_device_bytes": per_dev_need,
            "per_device_free_bytes": per_device_free_bytes,
            "rejections": [
                {
                    "code": "E_MIGRATION_ENOSPC",
                    "detail": f"Per-device free space {per_device_free_bytes} B < required {per_dev_need} B per target device.",
                }
            ],
        }

    # V22-GRILL-R2-51: Fast path returns CONDITIONAL_NEEDS_STRIPE_PROOF until all 6 per-stripe proofs are certified!
    status = "OK"
    if op in ("APPEND_Q", "DROP_Q") and not all_six_stripe_proofs_certified:
        status = "CONDITIONAL_NEEDS_STRIPE_PROOF"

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
    """Strict-schema deterministic topology advisor answering ANY drive/node/domain/workload query."""
    canonical_req_bytes = json.dumps(req, sort_keys=True, separators=(",", ":")).encode("utf-8")
    input_digest = hashlib.sha256(canonical_req_bytes).hexdigest()

    # 1. Mandatory presence check -> NEEDS_INPUT (never fabricate!)
    missing = []
    if req.get("storage_nodes") is None:
        missing.append("storage_nodes")
    if req.get("workload") is None or req.get("workload") == "":
        missing.append("workload")
    if req.get("edition") is None or req.get("edition") == "":
        missing.append("edition")
    # If domain failures are requested without domain count/occupancy -> NEEDS_INPUT!
    for dname in ("az", "rack", "power"):
        req_f = req.get(f"required_{dname}_failures")
        if req_f is not None and req_f > 0:
            if req.get(f"{dname}_count") is None and req.get(f"{dname}_occupancy") is None:
                missing.append(f"{dname}_count_or_{dname}_occupancy")
    if missing:
        return {
            "schema_version": SPEC_VERSION,
            "input_digest": input_digest,
            "truth_json_sha256": truth_json_sha256,
            "catalog_verified": catalog_verified,
            "status": "NEEDS_INPUT",
            "missing_fields": missing,
            "message": "Provide missing mandatory constraints before selecting a topology; never fabricate an optimum.",
        }

    # 2. Strict pre-coercion input schema validation (V22-GRILL-R2-39)
    rejections: List[Dict[str, str]] = []
    edition = str(req["edition"]).lower()
    if edition not in VALID_EDITIONS:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"Unknown edition '{req['edition']}'; must be one of {sorted(VALID_EDITIONS)}."})
    workload = str(req["workload"]).lower()
    if workload not in WORKLOAD_PROFILES:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"Unknown workload '{req['workload']}'; must be one of {sorted(WORKLOAD_PROFILES)}."})

    raw_nodes = req["storage_nodes"]
    if not isinstance(raw_nodes, int) or isinstance(raw_nodes, bool) or raw_nodes <= 0:
        rejections.append({"code": "E_INVALID_INPUT", "detail": "storage_nodes must be a positive integer."})
    raw_dpn = req.get("drives_per_node", 1)
    if not isinstance(raw_dpn, int) or isinstance(raw_dpn, bool) or raw_dpn <= 0:
        rejections.append({"code": "E_INVALID_INPUT", "detail": "drives_per_node must be a positive integer."})
    shard_bytes = req.get("shard_bytes", 4 * 1024 * 1024)
    if not isinstance(shard_bytes, int) or isinstance(shard_bytes, bool) or shard_bytes not in ADMISSIBLE_SHARD_BYTES:
        rejections.append({"code": "E_INVALID_INPUT", "detail": f"shard_bytes must be in {ADMISSIBLE_SHARD_BYTES}."})

    for bfield in ("unified_sla", "strict_power_of_two", "allow_unqualified", "allow_node_colocation", "shared_rack_tor_alias", "force_single_cell", "sync_coded_staging"):
        if bfield in req and not isinstance(req[bfield], bool):
            rejections.append({"code": "E_INVALID_INPUT", "detail": f"Field '{bfield}' must be a JSON boolean."})

    manifest_data, manifest_err = load_signed_qualification_manifest(req.get("qualification_manifest"))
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
    unified_sla = bool(req.get("unified_sla", False))
    sync_coded = bool(req.get("sync_coded_staging", False))
    strict_p2 = bool(req.get("strict_power_of_two", False))
    allow_unqualified = bool(req.get("allow_unqualified", False))
    require_signed_qual = bool(req.get("require_signed_qualification", False))
    allow_colocation = bool(req.get("allow_node_colocation", False))
    shared_rack_tor = bool(req.get("shared_rack_tor_alias", False))
    force_single_cell = bool(req.get("force_single_cell", False))
    req_dim = req.get("requested_dimensions")
    req_max_w = req.get("requested_max_axis_width")
    req_axis_p = req.get("requested_axis_parity")
    node_caps = req.get("node_capacities_tb")
    if node_caps is not None:
        if not isinstance(node_caps, list) or len(node_caps) != nodes or any(not isinstance(x, (int, float)) or isinstance(x, bool) or x <= 0 for x in node_caps):
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_INVALID_INPUT", "detail": f"node_capacities_tb must be a list of {nodes} positive numbers."}]}

    residual_risks: List[str] = []

    # 3. Common structural, domain, HOT-SLA & Raft quorum checks BEFORE edition branching (V22-GRILL-R2-41..44)!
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

    # Parse & validate domain requirements cleanly
    domain_reqs: List[Dict[str, Any]] = []
    for dname in ("az", "rack", "power"):
        q = req.get(f"{dname}_count")
        occ = req.get(f"{dname}_occupancy")
        f = req.get(f"required_{dname}_failures")
        if occ is not None:
            if not isinstance(occ, list) or not occ or any(not isinstance(v, int) or isinstance(v, bool) or v < 0 for v in occ) or sum(occ) != nodes:
                rejections.append({"code": "E_INVALID_INPUT", "detail": f"{dname}_occupancy must be non-negative integers summing to storage_nodes={nodes}."})
                continue
            q = len(occ)
        if f is not None and int(f) > 0:
            if q is None or int(q) <= 0 or int(f) > int(q):
                rejections.append({"code": "E_DOMAIN_OVERLOAD", "detail": f"Invalid domain requirement for {dname}: f={f} > q={q}."})
            else:
                domain_reqs.append({"name": dname, "q": int(q), "f": int(f), "occupancy": occ})

    # Real permitted Raft voter group check + voter-domain projection (V22-GRILL-R2-44)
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
            # Project voters across q domains (worst-case balanced voter placement loses sum_top_f voters)
            v_comp = compressed_balanced_slice_counts(raft_voters, dreq["q"])
            v_lost = sum_top_f_compressed(v_comp, dreq["f"])
            if raft_voters - v_lost < quorum_needed:
                rejections.append(
                    {
                        "code": "E_QUORUM_UNAVAILABLE",
                        "detail": f"Losing {dreq['f']} of {dreq['q']} {dreq['name']} domains removes {v_lost}/{raft_voters} Raft voters (remaining {raft_voters - v_lost} < quorum {quorum_needed}); add witness/domains or increase voters.",
                    }
                )

    # HOT-vs-COLD SLA honesty (closing hot_replication=0 bypass, V22-GRILL-R2-43!)
    if hot_rep < 0:
        rejections.append({"code": "E_INVALID_INPUT", "detail": "hot_replication cannot be negative."})
    elif unified_sla:
        if hot_rep == 0 and not sync_coded:
            rejections.append({"code": "E_HOT_WEAKER_THAN_SLA", "detail": "hot_replication=0 without sync_coded_staging=true leaves unaligned tails unprotected under unified_sla."})
        elif hot_rep > 0 and (hot_rep - 1) < req_any:
            rejections.append({"code": "E_HOT_WEAKER_THAN_SLA", "detail": f"Unified SLA requires F_any>={req_any}, but HOT REP{hot_rep} only tolerates {hot_rep - 1} failures."})
        if (meta_rep - 1) < req_any and not sync_coded:
            residual_risks.append(f"End-to-end object durability is capped by metadata/manifest replication (F_meta={meta_rep - 1} < requested F_any={req_any}) unless metadata uses matching protection.")
    elif hot_rep > 0 and (hot_rep - 1) < req_any:
        residual_risks.append(f"Separate HOT/COLD classes: newly ACKed HOT writes (REP{hot_rep}) tolerate {hot_rep - 1} arbitrary failures until coldified.")

    if edition == "community":
        if nodes > 4:
            rejections.append({"code": "E_EDITION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_EDITION_LIMIT"]})
        elif nodes < 2:
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": "Community requires 2..4 storage nodes."})
    else:
        if nodes < 8:
            legacy_hint = (
                " Legacy Enterprise 5..7-node deployments remain supported via legacy 1D EC (HFSP v2.0 4+1/4+2) with online migration to >=8-node Product RAID."
                if 5 <= nodes <= 7
                else ""
            )
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": f"{nodes} storage nodes cannot form a minimum 8-node (2^3) Product-RAID cell.{legacy_hint}"})
        if force_single_cell and not is_power_of_two(nodes):
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
        if force_single_cell and nodes > MAX_MATHEMATICAL_CELL_NODES:
            rejections.append({"code": "E_STRIPE_TOO_LARGE", "detail": MANDATORY_REJECTION_CODES["E_STRIPE_TOO_LARGE"]})
        if force_single_cell and nodes > MAX_DEFAULT_CELL_NODES and not allow_unqualified:
            rejections.append({"code": "E_UNQUALIFIED_PROFILE", "detail": MANDATORY_REJECTION_CODES["E_UNQUALIFIED_PROFILE"]})

    if rejections:
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": rejections}

    if drives_per_node > 1:
        residual_risks.append(f"{nodes} hosts x {drives_per_node} drives/node = {nodes} independent host failure domains (NOT {nodes * drives_per_node} hosts); placement enforces <=1 shard/host.")

    # 4. Enumerate feasible candidates (Community OR Enterprise single-cell / multi-cell / heterogeneous!)
    raw_candidates: List[Dict[str, Any]] = []
    if edition == "community":
        c_sides = (nodes,)
        c_par = (1,)
        cand = eval_geometry(
            sides=c_sides,
            parities=c_par,
            cells=1,
            edition="community",
            hot_replication=2,
            metadata_replication=min(3, nodes),
            hot_fraction_h=wp["hot_fraction_h"],
            direct_cold_fraction_b=wp["direct_cold_fraction_b"],
            coldify_ratio_c=wp["coldify_ratio_c"],
            stripe_fill_ub=wp["stripe_fill_ub"],
            stripe_fill_uc=wp["stripe_fill_uc"],
            shard_bytes=shard_bytes,
            node_capacities_tb=node_caps,
            manifest=manifest_data,
            federation_note="Community 2..4-node plain 1D default",
        )
        cand["raid_axes_label"] = "REP2" if nodes == 2 else ("5 (2+1 plain RAID-5)" if nodes == 3 else "5 (3+1 plain RAID-5)")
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
            # V22-GRILL-R2-46: Complete quotient/remainder enumeration across ALL 3 <= B <= max_single_B (handles 1025=128x8+1, 25=3x8+1, 24=3x8!)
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
            # Also enumerate exact 2-cell heterogeneous power-of-two partition (e.g., 96 = 64 + 32!) as a first-class note/option
            big = 1 << (nodes.bit_length() - 1)
            rem_p2 = nodes - big
            if rem_p2 >= 8 and is_power_of_two(rem_p2) and big <= (1 << max_single_B):
                residual_risks.append(f"Heterogeneous 2-cell option available: {big} + {rem_p2} nodes (0 spares; min durability = min(cell_A, cell_B)).")

        for M, B, spares, note in cell_plans:
            raw_candidates.extend(
                enumerate_cell_candidates(
                    cell_exponent_B=B,
                    hot_replication=hot_rep,
                    metadata_replication=meta_rep,
                    wp=wp,
                    cells=M,
                    spare_nodes=spares,
                    shard_bytes=shard_bytes,
                    federation_note=note,
                    node_capacities_tb=node_caps,
                    manifest=manifest_data,
                    sync_coded_staging=sync_coded,
                )
            )

    # 5. Apply ALL filters (V22-GRILL-R2-40/41/42/09/37): requested width/parity/dim, SLA, domains, repair window, signed qualification!
    all_feasible: List[Dict[str, Any]] = []
    rejected_candidates: List[Dict[str, Any]] = []
    repair_window = req.get("repair_window_sec")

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
            rejected_candidates.append({"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": "SLA_F_ANY_INSUFFICIENT", "f_any": c["f_any_guaranteed"]})
            continue
        ok_dom, dom_err, dom_map = check_domain_survival(c["sides"], c["parities"], domain_reqs, c["cell_nodes"])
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
        for prio in ("E_DOMAIN_OVERLOAD", "E_REPAIR_WINDOW_EXCEEDED", "E_UNQUALIFIED_PROFILE"):
            hits = [r for r in rejected_candidates if r.get("code") == prio]
            if hits:
                return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": prio, "detail": MANDATORY_REJECTION_CODES.get(prio, EXTRA_VALIDATION_CODES.get(prio, "")), "sample_failure": hits[0]}]}
        if edition == "community":
            return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_EDITION_LIMIT", "detail": f"Community {nodes}-node plain RAID-5 cannot satisfy requested constraints (F_any>={req_any})."}]}
        return {"schema_version": SPEC_VERSION, "input_digest": input_digest, "truth_json_sha256": truth_json_sha256, "catalog_verified": catalog_verified, "status": "REJECTED", "rejections": [{"code": "E_UNQUALIFIED_PROFILE" if not allow_unqualified else "SLA_UNSATISFIABLE", "detail": "No candidate satisfies all requested failure, domain, repair-window, and qualification constraints."}]}

    # 6. Rank ALL feasible candidates BEFORE Pareto/presentation slicing (V22-GRILL-R2-47/48)!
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
        residual_risks.append(f"Qualification status is '{winner['qualification_status']}' (no verified signed M-055 manifest supplied; signed T2/T2+ qualification required before production SLA claim).")

    # 7. Integrate switch plan BEFORE returning OK — propagate switch rejections/NEEDS_INPUT to top level (V22-GRILL-R2-53)!
    switch_plan = None
    if req.get("switch_from_sides") is not None or req.get("switch_from_parities") is not None:
        switch_plan = evaluate_switch_plan(
            src_sides=req.get("switch_from_sides") or [],
            src_parities=req.get("switch_from_parities") or [],
            dst_sides=winner["sides"],
            dst_parities=winner["parities"],
            logical_bytes=req.get("logical_bytes"),
            shard_bytes=shard_bytes,
            free_target_bytes=req.get("free_target_bytes"),
            per_device_free_bytes=req.get("per_device_free_bytes"),
            removed_planes_zero_padded=bool(req.get("removed_planes_zero_padded", False)),
            all_six_stripe_proofs_certified=bool(req.get("all_six_stripe_proofs_certified", False)),
            requested_fast_path=req.get("requested_fast_path"),
            allow_community_src=(edition == "community"),
        )
        if switch_plan["status"] in ("REJECTED", "NEEDS_INPUT"):
            return {
                "schema_version": SPEC_VERSION,
                "input_digest": input_digest,
                "truth_json_sha256": truth_json_sha256,
                "catalog_verified": catalog_verified,
                "status": switch_plan["status"],
                "missing_fields": switch_plan.get("missing_fields", []),
                "rejections": switch_plan.get("rejections", []),
                "target_candidate_evaluated": winner,
                "switch_plan": switch_plan,
            }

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


# --- Executable GF(2^8) Math, Exhaustive 196,860-Mask Peeling & Residual-Rank Oracles (V22-GRILL-R2-74) ---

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
    """Exact determinant over GF(2^8)."""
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
    """Encode a d-dimensional single-byte tensor in arbitrary axis permutation order over GF(2^8)."""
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
    """Exhaustively evaluate ALL (2^N - 1) nonempty erasure masks via bitmask peeling!"""
    n = math.prod(sides)
    d = len(sides)
    strides = []
    st = 1
    for s in sides:
        strides.append(st)
        st *= s
    # Precompute bitmasks for every line per axis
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
                if inter and inter.bit_count() <= p:
                    m &= ~inter
                    progressed = True
            if not progressed:
                break
        if m:
            w = mask.bit_count()
            unrec_by_weight[w] += 1
            if w < min_unrec:
                min_unrec = w
    return {
        "geometry": "x".join(str(s) for s in sides),
        "parities": list(parities),
        "masks_checked": total_masks,
        "min_stopping_set": min_unrec,
        "expected_d_min": math.prod(p + 1 for p in parities),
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
        {"inventory": "5..7 nodes", "advice": "Below Product-RAID 8-node minimum; supported via legacy Enterprise 1D EC (HFSP v2.0 4+1/4+2) with online migration to >=8-node Product RAID, or Community 4-node + spares"},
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
            "orthogonal_and_actual_domain_bound": "Recoverable iff |A_i| <= p_i and sum_{j=1}^f c_j <= p_i on ACTUAL supplied domain occupancy",
            "multi_cell_federation": "N = M * N_cell (cold roster hops = 4 + ceil(log_256 M), warm cached <= 2; horizontal scale only, not cross-cell redundancy)",
            "migration_min_target_bytes": "C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard (exact integer ceil, enforced per device + reserves)",
        },
        "edition_matrix": {
            "community": {"storage_nodes": [2, 3, 4], "default_4node": "plain 1D RAID-5 (3+1)", "feature_mask": "0x000F"},
            "enterprise_legacy_1d": {"storage_nodes": [5, 6, 7], "protection": "legacy 1D EC (HFSP v2.0 4+1/4+2)", "feature_mask": "0x000F..0x003F"},
            "enterprise_product_raid": {
                "storage_nodes": "8..unlimited 2^K (N = M * N_cell)",
                "dimensions": "1..6",
                "axis_parity": [1, 2],
                "feature_masks": {"product_only": "0x020F", "product_plus_switch": "0x060F", "product_plus_federation": "0x0A0F", "full_v22": "0x0E3F"},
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
    lines.append("> - Deterministic Query CLI (sharing versioned `--request-json` schema with C++ `HRAID-010`): `python3 Docs/refactor/verify/advisor_query.py`")
    lines.append("> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` regenerates BOTH `.json` and `.md` in memory and fails closed on ANY 1-byte mismatch against disk or the 13 pinned normative sources.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 1. Mandatory Agentic Query Protocol")
    lines.append("")
    lines.append("1. **Strict Input Gate (`NEEDS_INPUT`)**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts, NEVER total drives), and `workload` (plus actual domain count/occupancy whenever domain failure tolerance is requested, and exact `logical_bytes` when planning a switch). Missing inputs MUST return `NEEDS_INPUT`.")
    lines.append("2. **Deterministic Solver Execution**: Run `python3 Docs/refactor/verify/advisor_query.py --query --request-json <file> --json` (or `hfs topology recommend --request-json <file> --json`). The solver validates its pinned catalog digests before answering (fail closed on missing/stale catalog!).")
    lines.append("3. **3-Layer Durability & Signed Qualification Honesty**: Always report `cold_shard_f_any`, `hot_tier_f_any`, `metadata_manifest_f_any`, and `end_to_end_object_f_any = min(...)` separately, quote `R_repair` + `T_repair_min`, report exact `required_feature_mask` (`0x000F`, `0x020F`, `0x0A0F`, `0x0E3F`), and NEVER report `QUALIFIED_SIGNED` without a verified signed `M-055` manifest!")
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
    lines.append("- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, axis width changes, interior-axis RAID-5<->6, and `CELL_MOVE` (linearized by Federation Directory `0x0323`). Uses exact integer `C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard` per affected device (`E_MIGRATION_ENOSPC`), 9-phase explicit transition table (`0:PLANNED..7:DONE | 8:ABORTED`), replay-before-verify, physical-layout `HFGP` v2.1 retirement (`purpose_tag=6`), and keeps Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.")
    lines.append("- **Strict 6-Condition `APPEND_Q` / `DROP_Q`**: Requires compact-stride logical-index equivalence (interior-axis parity changes shift strides and are rejected!), explicit injective shard relocation budgeting ALL shifted `P`/`PP` + new `Q`/`Q-Q` or certified zero records (`DROP_Q` is NEVER zero-allocation!), and returns `CONDITIONAL_NEEDS_STRIPE_PROOF` until all 6 per-stripe proofs are certified; otherwise rejects with **`E_APPEND_Q_INELIGIBLE`** -> `RESTRIPE`.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 7. All 14 Mandatory Rejection Codes (+ 2 Schema/Repair-Window Codes)")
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
    lines.append("# 4. Actual uneven rack occupancy trap (8 nodes across 4 racks = [5,1,1,1] -> E_DOMAIN_OVERLOAD):")
    lines.append("echo '{\"edition\":\"enterprise\",\"storage_nodes\":8,\"workload\":\"mixed\",\"rack_occupancy\":[5,1,1,1],\"required_rack_failures\":1}' | python3 Docs/refactor/verify/advisor_query.py --query --request-json - --json")
    lines.append("")
    lines.append("# 5. Verify interior-axis APPEND_Q compact-stride rejection (4x4 5/5 -> 6/5 -> E_APPEND_Q_INELIGIBLE):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 4,4 --from-parities 1,1 --to-sides 4,4 --to-parities 2,1 --requested-fast-path APPEND_Q --logical-bytes 16777216 --json")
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
    """Fail-closed runtime verification of Blueprint_Topology_Advisor_Truth.json against disk."""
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
    """Unconditional (python3 -O safe) mathematical, exhaustive-mask, commutativity & advisor self-test suite."""
    ok_cat, truth_sha, cat_err = verify_catalog_integrity(truth_json_path, repo_root)
    require(ok_cat, f"Catalog integrity failed: {cat_err}")
    truth = json.loads(truth_json_path.read_text(encoding="utf-8"))
    passed: List[str] = []

    # 1. GF(2^8) 0x11D primitive cycle (255 nonzero elements) + (256,1)/(256,2) bounds (V22-GRILL-R2-01)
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

    # 2. Actual EXHAUSTIVE 196,860-mask peeling audit across 4x4 (5/5, 5/6, 6/6) & 2x2x2 (V22-GRILL-R2-74)
    total_masks = 0
    for sides, par in [((4, 4), (1, 1)), ((4, 4), (1, 2)), ((4, 4), (2, 2)), ((2, 2, 2), (1, 1, 1))]:
        aud = exhaustive_peeling_audit(sides, par)
        require(aud["min_stopping_set"] == aud["expected_d_min"], f"Stopping set mismatch on {sides}/{par}: {aud}")
        total_masks += aud["masks_checked"]
    require(total_masks == 196860, f"Expected 196860 exhaustive masks, ran {total_masks}")
    passed.append("exhaustive_196860_masks_verified")

    # 3. Residual-rank GF(2^8) determinant witnesses on 4x4 RAID-6/6 (V22-GRILL-R2-04/05)
    # Generator G for k=2, s=4: rows [[1,0],[0,1],[1,1],[1,2]]; tensor G (x) G row at (r,c) = G[r] (x) G[c]
    g_axis = [[1, 0], [0, 1], [1, 1], [1, 2]]
    def kron_row(r: int, c: int) -> List[int]:
        return [gf_mul(g_axis[r][a], g_axis[c][b]) for a in range(2) for b in range(2)]
    det_rank_ok = gf_det([kron_row(0, 0), kron_row(1, 1), kron_row(2, 3), kron_row(3, 2)])
    det_diag_zero = gf_det([kron_row(0, 0), kron_row(1, 1), kron_row(2, 2), kron_row(3, 3)])
    require(det_rank_ok == 0x05, f"Expected det=0x05 on (0,0),(1,1),(2,3),(3,2), got {hex(det_rank_ok)}")
    require(det_diag_zero == 0x00, f"Expected det=0 on diagonal, got {hex(det_diag_zero)}")
    passed.append("residual_rank_witnesses_det05_and_det00")

    # 4. Actual 720-permutation 6D GF(2^8) tensor commutativity test (V22-GRILL-R2-74)
    sides_6d = (2, 2, 2, 2, 2, 4)  # mixed 6D: 5 axes p=1 + 1 axis s=4, p=2 (RAID-6!)
    par_6d = (1, 1, 1, 1, 1, 2)
    ks_6d = tuple(s - p for s, p in zip(sides_6d, par_6d))
    base_data = {c: ((sum((i + 1) * (v + 3) for i, v in enumerate(c)) * 37 + 19) & 0xFF) for c in itertools.product(*(range(k) for k in ks_6d))}
    ref_enc = encode_tensor_axis_order(base_data, sides_6d, par_6d, (0, 1, 2, 3, 4, 5))
    perm_count = 0
    for perm in itertools.permutations(range(6)):
        enc = encode_tensor_axis_order(base_data, sides_6d, par_6d, perm)
        require(enc == ref_enc, f"Commutativity failed on 6D permutation {perm}")
        perm_count += 1
    require(perm_count == 720, f"Expected 720 permutations, ran {perm_count}")
    passed.append("commutativity_720_6d_permutations_verified")

    # 5. Exact 4096 landmarks + exact integer ceil at L = 6*2^54 + 1 (V22-GRILL-R2-52)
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
    exp_stripes = (big_L + 6 * 4096 - 1) // (6 * 4096)
    require(sw_big["min_target_capacity_bytes"] == exp_stripes * 8 * 4096, "Integer ceil_div mismatch on 6*2^54+1")
    passed.append("exact_4096_landmarks_and_u128_ceil_div")

    # 6. NEEDS_INPUT + ALL 14 mandatory rejection codes + R2 regression cases (V22-GRILL-R2-37..55)
    ni = query_advisor({"edition": "enterprise"}, truth_sha, True)
    require(ni["status"] == "NEEDS_INPUT" and "storage_nodes" in ni["missing_fields"], "NEEDS_INPUT failed")

    triggered: set[str] = set()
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
    passed.append("all_14_mandatory_rejection_codes_and_r2_traps")

    # 7. Specific R2 regression proofs (waterline [1,10,10,10], 1025 nodes, 512 archive Pareto winner, empty switch rejected, switch rejection propagated!)
    c4_uneq = query_advisor({"edition": "community", "storage_nodes": 4, "node_capacities_tb": [1, 10, 10, 10], "workload": "monorepo_forge"}, truth_sha, True)
    require(c4_uneq["status"] == "OK" and c4_uneq["recommended"]["waterline_usable_logical_tb"] == 3.0, f"Waterline error: {c4_uneq}")
    e1025 = query_advisor({"edition": "enterprise", "storage_nodes": 1025, "workload": "archive"}, truth_sha, True)
    require(e1025["status"] == "OK" and e1025["recommended"]["total_active_nodes"] == 1024 and e1025["recommended"]["spare_nodes"] == 1, f"1025 non-p2 error: {e1025}")
    e512 = query_advisor({"edition": "enterprise", "storage_nodes": 512, "workload": "archive", "objective": "capacity", "allow_unqualified": True}, truth_sha, True)
    require(e512["status"] == "OK" and e512["recommended"]["efficiency_pct"] >= 87.8, f"512 archive winner error: {e512['recommended']}")
    sw_empty = evaluate_switch_plan([], [], [], [], logical_bytes=4096)
    require(sw_empty["status"] == "REJECTED", "Empty switch must reject")
    sw_cond = evaluate_switch_plan([8], [1], [8], [2], logical_bytes=6 * 4 * 1024 * 1024, removed_planes_zero_padded=True, requested_fast_path="APPEND_Q")
    require(sw_cond["status"] == "CONDITIONAL_NEEDS_STRIPE_PROOF" and sw_cond["relocated_or_new_positions_per_stripe"] == 2, f"Conditional APPEND_Q error: {sw_cond}")
    q_prop = query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "switch_from_sides": [8, 8], "switch_from_parities": [1, 1], "logical_bytes": 10**9, "free_target_bytes": 0}, truth_sha, True)
    require(q_prop["status"] == "REJECTED", "Switch ENOSPC must propagate to top-level REJECTED")
    passed.append("r2_regression_waterline_1025_pareto_switch_propagation")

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


def main() -> int:
    ap = argparse.ArgumentParser(description="HarnessFS v2.2 Agentic Topology Advisor & Truth-Source Generator")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--generate-truth", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--truth-json", default="Docs/refactor/Blueprint_Topology_Advisor_Truth.json")
    ap.add_argument("--allow-unverified-catalog", action="store_true")
    ap.add_argument("--query", action="store_true")
    ap.add_argument("--plan-switch", action="store_true")
    ap.add_argument("--request-json", default=None, help="Path to strict JSON request file or '-' for stdin")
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
    ap.add_argument("--force-single-cell", action="store_true")
    ap.add_argument("--qualification-manifest", default=None)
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
            raw_j = sys.stdin.read() if args.request_json == "-" else pathlib.Path(args.request_json).read_text(encoding="utf-8")
            rj = json.loads(raw_j)
            res = evaluate_switch_plan(
                src_sides=rj.get("from_sides", []),
                src_parities=rj.get("from_parities", []),
                dst_sides=rj.get("to_sides", []),
                dst_parities=rj.get("to_parities", []),
                logical_bytes=rj.get("logical_bytes"),
                shard_bytes=rj.get("shard_bytes", 4 * 1024 * 1024),
                free_target_bytes=rj.get("free_target_bytes"),
                per_device_free_bytes=rj.get("per_device_free_bytes"),
                removed_planes_zero_padded=bool(rj.get("removed_planes_zero_padded", False)),
                all_six_stripe_proofs_certified=bool(rj.get("all_six_stripe_proofs_certified", False)),
                requested_fast_path=rj.get("requested_fast_path"),
            )
        else:
            res = evaluate_switch_plan(
                src_sides=[int(x) for x in args.from_sides.split(",") if x],
                src_parities=[int(x) for x in args.from_parities.split(",") if x],
                dst_sides=[int(x) for x in args.to_sides.split(",") if x],
                dst_parities=[int(x) for x in args.to_parities.split(",") if x],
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
            raw_j = sys.stdin.read() if args.request_json == "-" else pathlib.Path(args.request_json).read_text(encoding="utf-8")
            req = json.loads(raw_j)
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
                "force_single_cell": args.force_single_cell,
                "qualification_manifest": args.qualification_manifest,
            }
            if args.hot_replication is not None:
                req["hot_replication"] = args.hot_replication
            if args.raft_voters is not None:
                req["raft_voters"] = args.raft_voters
            if args.from_sides:
                req["switch_from_sides"] = [int(x) for x in args.from_sides.split(",") if x]
            if args.from_parities:
                req["switch_from_parities"] = [int(x) for x in args.from_parities.split(",") if x]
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
