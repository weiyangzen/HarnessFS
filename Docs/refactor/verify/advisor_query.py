#!/usr/bin/env python3
"""HarnessFS v2.2 Mechanically Derived Agentic Topology Advisor & Truth-Source Generator.

Authority hierarchy:
  Normative Blueprints & Specs (00..07 + blueprint_stack.json + specs/*.md)
    -> Deterministic Reference Enumerator (this script, matching C++ HRAID-010)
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
from typing import Any, Dict, List, Optional, Tuple

SPEC_VERSION = "harnessfs.v2.2.topology_advisor.v1"

# Normative truth sources pinned via SHA-256 into Blueprint_Topology_Advisor_Truth.json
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

MANDATORY_REJECTION_CODES: Dict[str, str] = {
    "E_EDITION_LIMIT": "Community edition exceeds 4 storage nodes (2..4 storage nodes only; use Enterprise for 8..unlimited 2^K).",
    "E_NOT_POWER_OF_TWO": "Requested Enterprise cell node count does not factor into valid 2^{b_i} power-of-two axes.",
    "E_EMPTY_AXIS": "Axis parity p_i >= axis width s_i yields zero systematic data symbols (e.g., s_i=2, p_i=2).",
    "E_GF_WIDTH": "Axis width exceeds GF(2^8) component limit (s_i > 256, b_i > 8).",
    "E_DIMENSION_LIMIT": "Requested hypercube dimensions exceed v2.2 maximum (d > 6).",
    "E_DOMAIN_ALIAS": "Declared orthogonal failure domains share correlated physical infrastructure (e.g., rack + exclusive ToR switch).",
    "E_DOMAIN_OVERLOAD": "Required domain failure removes sum_{j=1}^f c_j > p_i coordinate slices (e.g., 8 slices across 3 AZs = 3/3/2).",
    "E_NODE_COLOCATION": "Multiple positions of the same stripe would co-locate on the same physical host under node-failure SLA.",
    "E_HOT_WEAKER_THAN_SLA": "Acknowledged HOT replication (REP2/REP3) cannot satisfy the claimed unified arbitrary-failure SLA.",
    "E_QUORUM_UNAVAILABLE": "Required outage destroys Raft metadata quorum (surviving voters < floor(V/2) + 1).",
    "E_STRIPE_TOO_LARGE": "Single-cell stripe width exceeds qualified buffering/fanout profile; federate across multiple cells (N = M * N_cell).",
    "E_MIGRATION_ENOSPC": "Per-device/per-domain free capacity is below C_target = ceil(L/(D_t*B_t))*N_t*B_t plus HOT/repair/delta reserves.",
    "E_APPEND_Q_INELIGIBLE": "Fixed-width RAID-5->RAID-6 APPEND_Q changes nonzero systematic data planes or violates one of the 6 compatibility conditions; use immutable RESTRIPE.",
    "E_UNQUALIFIED_PROFILE": "Geometry is mathematically valid over GF(2^8) but exceeds the signed production qualification profile (requires T2+ qualification).",
}

AGENT_ANTIPATTERNS: List[str] = [
    "Never recommend the maximum number of dimensions (d=6) simply because nodes allow it.",
    "Never call a width-2 parity-1 axis (s_i=2, p_i=1) plain RAID-5 without labeling it a replication axis (1+1).",
    "Never claim total parity count P = N_c - D equals arbitrary simultaneous failure tolerance (true guarantee is F_any = prod(p_i+1) - 1).",
    "Never treat drives, physical hosts, and Raft voters as interchangeable (e.g., 4 hosts x 24 NVMe = 4 host domains, not 96 hosts).",
    "Never infer physical fault-domain independence from logical coordinate names without topology proof.",
    "Never recommend GF(2^16) merely because total cluster or stripe size exceeds 256 drives (GF(2^8) suffices whenever every axis s_i <= 256).",
    "Never claim fixed-width RAID-5 -> RAID-6 is always metadata-only or always Append-Q eligible.",
    "Never promise zero migration headroom or zero lifecycle write amplification (always quote WA_lifecycle and per-device C_target).",
    "Never treat Multi-Cell Federation (N = M * N_cell) as protection against complete cell loss.",
    "Never recommend a geometry from unmeasured theoretical IOPS/latency alone without workload & repair-window inputs.",
    "Never present a mathematical-only geometry as production-qualified without matching signed compatibility/w6/qualification_profiles.json.",
]

WORKLOAD_PROFILES: Dict[str, Dict[str, Any]] = {
    "archive": {
        "prefer": "Wide 1D RAID-6 or efficient 2D (e.g. 8x8 5/5 or 16x16 5/5) maximizing eta",
        "avoid": "High-dimensional low-efficiency cubes (4^6) unless extreme durability is explicitly mandated",
        "hot_replication": 2,
        "coldify_ratio": 0.98,
        "stripe_fill": 0.99,
        "default_objective": "capacity",
    },
    "random_vm": {
        "prefer": "Strong replicated HOT log (REP3) + bounded coldification + short local repair axis (min k_i <= 7)",
        "avoid": "In-place product parity updates or wide cross-rack repair axes",
        "hot_replication": 3,
        "coldify_ratio": 0.65,
        "stripe_fill": 0.92,
        "default_objective": "repair_locality",
    },
    "monorepo_forge": {
        "prefer": "HOT metadata & small objects + immutable packed COLD extents in balanced 2D/3D cells (e.g. 8x8 5/5 or 5/6, 8x4 5/5)",
        "avoid": "Per-file enormous EC stripes or unbatched random small-object parity updates",
        "hot_replication": 3,
        "coldify_ratio": 0.80,
        "stripe_fill": 0.95,
        "default_objective": "balanced",
    },
    "sequential_media": {
        "prefer": "Direct full-stripe COLD bypass avoiding double HOT+COLD staging",
        "avoid": "Mandatory double staging through HOT log for aligned sequential writes",
        "hot_replication": 0,  # direct full-stripe COLD bypass
        "coldify_ratio": 1.0,
        "stripe_fill": 0.99,
        "default_objective": "capacity",
    },
    "nvme_rebuild_sensitive": {
        "prefer": "Short intra-rack local repair axis (s_i=4 or s_i=8 -> R_repair <= 6 or 7) to cap NVMe rebuild blast radius",
        "avoid": "Wide WAN or 16/32-wide 1D repair lines",
        "hot_replication": 3,
        "coldify_ratio": 0.85,
        "stripe_fill": 0.95,
        "default_objective": "repair_locality",
    },
    "extreme_durability": {
        "prefer": "Multi-D mixed RAID-5/6 (e.g. 8x8 6/6, 4x4x4 5/5/5, 8x8x8 5/5/5, or 8^4 5/5/5/5) paired with matching HOT SLA or explicit HOT/COLD durability split",
        "avoid": "Equating total parity count P to arbitrary failure tolerance or hiding REP2 HOT under high-D COLD SLA",
        "hot_replication": 3,
        "coldify_ratio": 0.90,
        "stripe_fill": 0.95,
        "default_objective": "durability",
    },
    "mixed": {
        "prefer": "Balanced 2D/3D cells (e.g. 4x4 5/5, 8x4 5/5, 8x8 5/5, 8x8 5/6) with Hot-Log->Cold-Hypercube batching",
        "avoid": "Single giant cell beyond 256-512 nodes when multi-cell federation isolates blast radius better",
        "hot_replication": 3,
        "coldify_ratio": 0.80,
        "stripe_fill": 0.94,
        "default_objective": "balanced",
    },
}

# Initial qualification profiles matching specs/hypercube_product_raid_v22.md & M-055
QUALIFIED_CELL_PROFILES: set[Tuple[Tuple[int, ...], Tuple[int, ...]]] = {
    ((2,), (1,)),               # Community 2-node REP2 fallback
    ((3,), (1,)),               # Community 3-node 2+1 plain RAID-5
    ((4,), (1,)),               # Community 4-node 3+1 plain RAID-5
    ((8,), (1,)),               # Enterprise 8-node 1D RAID-5
    ((8,), (2,)),               # Enterprise 8-node 1D RAID-6
    ((4, 4), (1, 1)),           # Enterprise 16-node 4x4 RAID-5/5
    ((4, 4), (1, 2)),           # Enterprise 16-node 4x4 RAID-5/6
    ((4, 4), (2, 2)),           # Enterprise 16-node 4x4 RAID-6/6
    ((8, 4), (1, 1)),           # Enterprise 32-node 8x4 RAID-5/5
    ((8, 4), (1, 2)),           # Enterprise 32-node 8x4 RAID-5/6
    ((8, 4), (2, 1)),           # Enterprise 32-node 8x4 RAID-6/5
    ((8, 8), (1, 1)),           # Enterprise 64-node 8x8 RAID-5/5
    ((8, 8), (1, 2)),           # Enterprise 64-node 8x8 RAID-5/6
    ((8, 8), (2, 2)),           # Enterprise 64-node 8x8 RAID-6/6
    ((4, 4, 4), (1, 1, 1)),     # Enterprise 64-node 4x4x4 RAID-5/5/5
    ((16, 8), (1, 1)),          # Enterprise 128-node 16x8 RAID-5/5
    ((16, 8), (2, 1)),          # Enterprise 128-node 16x8 RAID-6/5
    ((16, 16), (1, 1)),         # Enterprise 256-node 16x16 RAID-5/5
    ((16, 16), (2, 1)),         # Enterprise 256-node 16x16 RAID-6/5
    ((16, 16), (2, 2)),         # Enterprise 256-node 16x16 RAID-6/6
    ((8, 8, 8), (1, 1, 1)),     # Enterprise 512-node 8x8x8 RAID-5/5/5
    ((8, 8, 8), (2, 1, 1)),     # Enterprise 512-node 8x8x8 RAID-6/5/5
}

MAX_QUALIFIED_CELL_NODES = 512
MAX_MATHEMATICAL_CELL_NODES = 65536


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def exact_log2(n: int) -> int:
    return n.bit_length() - 1


def ordered_compositions(total: int, parts: int, lo: int = 1, hi: int = 8) -> List[Tuple[int, ...]]:
    """All ordered integer tuples (b_1..b_parts) summing to total with lo <= b_i <= hi."""
    if parts == 1:
        return [(total,)] if lo <= total <= hi else []
    out: List[Tuple[int, ...]] = []
    min_rem = (parts - 1) * lo
    max_rem = (parts - 1) * hi
    for first in range(max(lo, total - max_rem), min(hi, total - min_rem) + 1):
        for tail in ordered_compositions(total - first, parts - 1, lo, hi):
            out.append((first,) + tail)
    return out


def balanced_slice_counts(slices: int, domains: int) -> List[int]:
    """Balanced descending counts of s_i coordinate slices assigned across q physical domains."""
    if domains <= 0:
        return [slices]
    base, rem = divmod(slices, domains)
    return [base + (1 if j < rem else 0) for j in range(domains)]


def eval_geometry(
    sides: Tuple[int, ...],
    parities: Tuple[int, ...],
    cells: int = 1,
    edition: str = "enterprise",
    hot_replication: int = 3,
    coldify_ratio: float = 0.80,
    stripe_fill: float = 0.95,
    spare_nodes: int = 0,
    federation_note: str = "",
) -> Dict[str, Any]:
    d = len(sides)
    ks = tuple(s - p for s, p in zip(sides, parities))
    n_c = math.prod(sides)
    data_pos = math.prod(ks)
    parity_pos = n_c - data_pos
    eta = data_pos / n_c
    wa_cold = n_c / data_pos
    d_min = math.prod(p + 1 for p in parities)
    f_any = d_min - 1
    r_repair = min(ks)
    wa_lifecycle = hot_replication + coldify_ratio * (n_c / (stripe_fill * data_pos))
    has_repl_axis = any(s == 2 and p == 1 for s, p in zip(sides, parities))

    # Canonical tuple for qualification lookup (symmetric order-insensitive check)
    canonical_pairs = tuple(sorted(zip(sides, parities), key=lambda x: (-x[0], x[1])))
    c_sides = tuple(x[0] for x in canonical_pairs)
    c_par = tuple(x[1] for x in canonical_pairs)
    is_qualified = (c_sides, c_par) in QUALIFIED_CELL_PROFILES or (sides, parities) in QUALIFIED_CELL_PROFILES

    raid_label = "/".join("5(repl)" if (s == 2 and p == 1) else ("5" if p == 1 else "6") for s, p in zip(sides, parities))
    geom_str = "x".join(str(s) for s in sides)
    total_active = cells * n_c
    total_inventory = total_active + spare_nodes
    fleet_eta = eta * (total_active / total_inventory) if total_inventory > 0 else eta
    return {
        "edition": edition,
        "cells": cells,
        "cell_nodes": n_c,
        "total_active_nodes": total_active,
        "spare_nodes": spare_nodes,
        "dimensions": d,
        "sides": list(sides),
        "parities": list(parities),
        "data_per_axis": list(ks),
        "geometry_label": f"{cells}x({geom_str})" if cells > 1 else geom_str,
        "raid_axes_label": raid_label,
        "has_replication_axis": has_repl_axis,
        "data_positions": data_pos,
        "parity_positions": parity_pos,
        "efficiency_eta": round(eta, 6),
        "efficiency_pct": round(eta * 100.0, 2),
        "effective_fleet_efficiency_eta": round(fleet_eta, 6),
        "effective_fleet_efficiency_pct": round(fleet_eta * 100.0, 2),
        "wa_cold_full_stripe": round(wa_cold, 4),
        "wa_inplace_avoided": d_min,
        "wa_lifecycle_est": round(wa_lifecycle, 4),
        "d_min_stopping_set": d_min,
        "f_any_guaranteed": f_any,
        "r_repair_min_reads": r_repair,
        "qualification_status": "QUALIFIED_CANDIDATE" if is_qualified else "MATHEMATICAL_ONLY",
        "federation_note": federation_note,
    }


def enumerate_cell_candidates(
    cell_exponent_B: int,
    preserve_axis_order: bool = False,
    hot_replication: int = 3,
    coldify_ratio: float = 0.80,
    stripe_fill: float = 0.95,
    cells: int = 1,
    spare_nodes: int = 0,
    federation_note: str = "",
) -> List[Dict[str, Any]]:
    """Exact Product-RAID enumerator for cell exponent B (N_c = 2^B)."""
    out: List[Dict[str, Any]] = []
    seen_canonical: set[Tuple[Tuple[int, int], ...]] = set()
    max_d = min(6, cell_exponent_B)
    for d in range(1, max_d + 1):
        for b_tuple in ordered_compositions(cell_exponent_B, d, 1, 8):
            sides = tuple(1 << b for b in b_tuple)
            for p_tuple in itertools.product((1, 2), repeat=d):
                if any(s <= p for s, p in zip(sides, p_tuple)):
                    continue  # E_EMPTY_AXIS (e.g., s=2, p=2)
                if not preserve_axis_order:
                    key = tuple(sorted(zip(sides, p_tuple), key=lambda x: (-x[0], x[1])))
                    if key in seen_canonical:
                        continue
                    seen_canonical.add(key)
                    sides_use = tuple(x[0] for x in key)
                    p_use = tuple(x[1] for x in key)
                else:
                    sides_use, p_use = sides, p_tuple
                out.append(
                    eval_geometry(
                        sides=sides_use,
                        parities=p_use,
                        cells=cells,
                        edition="enterprise",
                        hot_replication=hot_replication,
                        coldify_ratio=coldify_ratio,
                        stripe_fill=stripe_fill,
                        spare_nodes=spare_nodes,
                        federation_note=federation_note,
                    )
                )
    return out


def pareto_frontier(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Nondominated Pareto frontier maximizing (effective_fleet_efficiency_eta, f_any_guaranteed, -r_repair_min_reads, -dimensions)."""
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
    qual_bonus = 12.0 if c["qualification_status"] == "QUALIFIED_CANDIDATE" else 0.0
    repl_pen = -8.0 if c["has_replication_axis"] else 0.0
    cell_blast_pen = -10.0 if c["cell_nodes"] > MAX_QUALIFIED_CELL_NODES else 0.0
    if objective == "capacity":
        return 100.0 * eta + 1.5 * math.log2(f_any + 1) - 0.15 * r_rep + qual_bonus + repl_pen + cell_blast_pen
    if objective == "durability":
        return 35.0 * math.log2(f_any + 1) + 45.0 * eta - 0.3 * r_rep + qual_bonus + cell_blast_pen
    if objective == "repair_locality":
        return 55.0 * (1.0 / (1.0 + r_rep)) + 45.0 * eta + 12.0 * math.log2(f_any + 1) + qual_bonus + repl_pen + cell_blast_pen
    # balanced
    return 58.0 * eta + 18.0 * math.log2(f_any + 1) + 22.0 * (1.0 / (1.0 + r_rep)) - 1.5 * dim + qual_bonus + repl_pen + cell_blast_pen


def check_domain_survival(
    sides: List[int],
    parities: List[int],
    domain_reqs: List[Tuple[str, int, int]],
) -> Tuple[bool, Optional[str], List[Dict[str, Any]]]:
    """Verify exact uneven domain survival bound sum_{j=1}^f c_j <= p_i across axes.

    domain_reqs: list of (domain_name, domain_count_q, required_failures_f).
    Tries every distinct injection of required domains onto available axes.
    """
    if not domain_reqs:
        return True, None, []
    d = len(sides)
    if len(domain_reqs) > d:
        return False, "E_DOMAIN_OVERLOAD", [
            {"reason": f"{len(domain_reqs)} independent orthogonal domain requirements exceed geometry dimension d={d}"}
        ]
    best_failure: List[Dict[str, Any]] = []
    for axis_perm in itertools.permutations(range(d), len(domain_reqs)):
        ok = True
        mapping: List[Dict[str, Any]] = []
        for (dname, q, f), ax in zip(domain_reqs, axis_perm):
            counts = balanced_slice_counts(sides[ax], q)
            lost_slices = sum(counts[:f]) if f <= len(counts) else sides[ax]
            mapping.append(
                {
                    "domain": dname,
                    "axis": ax,
                    "axis_width": sides[ax],
                    "axis_parity": parities[ax],
                    "domain_count_q": q,
                    "slice_distribution": counts,
                    "required_failures_f": f,
                    "worst_lost_slices": lost_slices,
                    "survives": lost_slices <= parities[ax],
                }
            )
            if lost_slices > parities[ax]:
                ok = False
        if ok:
            return True, None, mapping
        best_failure = mapping
    return False, "E_DOMAIN_OVERLOAD", best_failure


def evaluate_switch_plan(
    src_sides: List[int],
    src_parities: List[int],
    dst_sides: List[int],
    dst_parities: List[int],
    logical_bytes: int,
    shard_bytes: int = 4 * 1024 * 1024,
    free_target_bytes: Optional[int] = None,
    removed_planes_zero_padded: bool = False,
    requested_fast_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate online HFPT transition plan (RESTRIPE vs strict 6-condition APPEND_Q / DROP_Q)."""
    rejections: List[Dict[str, str]] = []
    if len(dst_sides) > 6:
        rejections.append({"code": "E_DIMENSION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_DIMENSION_LIMIT"]})
    if any(not is_power_of_two(s) for s in dst_sides):
        rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
    if any(s > 256 for s in dst_sides):
        rejections.append({"code": "E_GF_WIDTH", "detail": MANDATORY_REJECTION_CODES["E_GF_WIDTH"]})
    if any(s <= p for s, p in zip(dst_sides, dst_parities)):
        rejections.append({"code": "E_EMPTY_AXIS", "detail": MANDATORY_REJECTION_CODES["E_EMPTY_AXIS"]})
    if rejections:
        return {"status": "REJECTED", "rejections": rejections}

    d_t = math.prod(s - p for s, p in zip(dst_sides, dst_parities))
    n_t = math.prod(dst_sides)
    stripes_needed = math.ceil(logical_bytes / (d_t * shard_bytes)) if logical_bytes > 0 else 0
    c_target_min = stripes_needed * n_t * shard_bytes

    same_shape = (src_sides == dst_sides)
    is_append_q_shape = same_shape and all(dp >= sp for sp, dp in zip(src_parities, dst_parities)) and src_parities != dst_parities
    is_drop_q_shape = same_shape and all(dp <= sp for sp, dp in zip(src_parities, dst_parities)) and src_parities != dst_parities

    append_q_eligible = is_append_q_shape and removed_planes_zero_padded
    drop_q_eligible = is_drop_q_shape and removed_planes_zero_padded

    if requested_fast_path == "APPEND_Q" and not append_q_eligible:
        return {
            "status": "REJECTED",
            "rejections": [
                {
                    "code": "E_APPEND_Q_INELIGIBLE",
                    "detail": (
                        "Fixed-width RAID-5->RAID-6 reduces k_i from s_i-1 to s_i-2; "
                        "APPEND_Q is forbidden unless all 6 conditions hold (removed planes provably zero-padded/reserved, "
                        "coefficient-compatible P, verified shards, all new Q/Q-Q intersections, valid placement). "
                        "Fallback: immutable HFPT RESTRIPE."
                    ),
                }
            ],
            "fallback_operation": "RESTRIPE",
            "min_target_capacity_bytes": c_target_min,
        }

    if append_q_eligible:
        op = "APPEND_Q"
        # Count new Q + Q-Q intersection positions
        new_q_positions = math.prod(dst_sides) - math.prod(
            s - (dp - sp) for s, sp, dp in zip(dst_sides, src_parities, dst_parities)
        )
        min_extra_bytes = stripes_needed * new_q_positions * shard_bytes
    elif drop_q_eligible:
        op = "DROP_Q"
        min_extra_bytes = 0
    else:
        op = "RESTRIPE"
        min_extra_bytes = c_target_min

    if free_target_bytes is not None and free_target_bytes < min_extra_bytes:
        return {
            "status": "REJECTED",
            "operation": op,
            "min_target_capacity_bytes": min_extra_bytes,
            "free_target_bytes": free_target_bytes,
            "rejections": [
                {
                    "code": "E_MIGRATION_ENOSPC",
                    "detail": f"Need >= {min_extra_bytes} B target capacity (+ HOT/delta/repair reserves), only {free_target_bytes} B available.",
                }
            ],
        }

    return {
        "status": "OK",
        "operation": op,
        "hfpt_phases": "0:PLANNED -> 1:PINNED -> 2:ROUTING -> 3:COPYING -> 4:VERIFIED -> 5:CAUGHT_UP -> 6:COMMITTED -> 7:RETIRING -> 8:DONE",
        "append_q_eligible": append_q_eligible,
        "drop_q_eligible": drop_q_eligible,
        "min_target_capacity_bytes": min_extra_bytes,
        "forge_logical_identity_invariant": True,
        "fresh_target_hfwr_receipts_required": True,
        "hfgp_v21_source_pin_required": True,
    }


def query_advisor(req: Dict[str, Any], truth_json_sha256: str = "") -> Dict[str, Any]:
    """Deterministic topology advisor answering optimal config for ANY node/drive count & constraints."""
    canonical_req_bytes = json.dumps(req, sort_keys=True, separators=(",", ":")).encode("utf-8")
    input_digest = hashlib.sha256(canonical_req_bytes).hexdigest()

    # Check mandatory inputs -> return NEEDS_INPUT rather than fabricating an optimum!
    missing = []
    if req.get("storage_nodes") is None:
        missing.append("storage_nodes")
    if not req.get("workload"):
        missing.append("workload")
    if not req.get("edition"):
        missing.append("edition")
    if missing:
        return {
            "schema_version": SPEC_VERSION,
            "input_digest": input_digest,
            "truth_json_sha256": truth_json_sha256,
            "status": "NEEDS_INPUT",
            "missing_fields": missing,
            "message": "Provide missing mandatory constraints before selecting a topology; never fabricate an optimum.",
        }

    edition = str(req["edition"]).lower()
    nodes = int(req["storage_nodes"])
    drives_per_node = int(req.get("drives_per_node", 1))
    workload = str(req["workload"]).lower()
    if workload not in WORKLOAD_PROFILES:
        workload = "mixed"
    wp = WORKLOAD_PROFILES[workload]
    objective = str(req.get("objective") or wp["default_objective"]).lower()
    req_any = int(req.get("required_any_failures", 1))
    hot_rep = int(req.get("hot_replication", wp["hot_replication"]))
    unified_sla = bool(req.get("unified_sla", False))
    strict_p2 = bool(req.get("strict_power_of_two", False))
    allow_unqualified = bool(req.get("allow_unqualified", False))
    allow_colocation = bool(req.get("allow_node_colocation", False))
    shared_rack_tor = bool(req.get("shared_rack_tor_alias", False))
    raft_voters = int(req.get("raft_voters", 3 if nodes < 16 else 5))
    req_voters_lost = int(req.get("required_voter_losses", 0))
    req_dim = req.get("requested_dimensions")
    req_axis_width = req.get("requested_max_axis_width")
    req_axis_parity = req.get("requested_axis_parity")
    force_single_cell = bool(req.get("force_single_cell", False))

    rejections: List[Dict[str, str]] = []
    residual_risks: List[str] = []

    # 1. Hard structural / contract rejections
    if shared_rack_tor:
        rejections.append({"code": "E_DOMAIN_ALIAS", "detail": MANDATORY_REJECTION_CODES["E_DOMAIN_ALIAS"]})
    if allow_colocation and drives_per_node > 1 and req.get("node_failure_profile", True):
        rejections.append({"code": "E_NODE_COLOCATION", "detail": MANDATORY_REJECTION_CODES["E_NODE_COLOCATION"]})
    if req_dim is not None and int(req_dim) > 6:
        rejections.append({"code": "E_DIMENSION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_DIMENSION_LIMIT"]})
    if req_axis_width is not None and int(req_axis_width) > 256:
        rejections.append({"code": "E_GF_WIDTH", "detail": MANDATORY_REJECTION_CODES["E_GF_WIDTH"]})
    if req_axis_width is not None and req_axis_parity is not None and int(req_axis_width) <= int(req_axis_parity):
        rejections.append({"code": "E_EMPTY_AXIS", "detail": MANDATORY_REJECTION_CODES["E_EMPTY_AXIS"]})

    # Raft metadata quorum survival check (independent of data stripes!)
    quorum_needed = (raft_voters // 2) + 1
    if raft_voters - req_voters_lost < quorum_needed:
        rejections.append(
            {
                "code": "E_QUORUM_UNAVAILABLE",
                "detail": f"Losing {req_voters_lost} of {raft_voters} Raft voters leaves {raft_voters - req_voters_lost} < quorum {quorum_needed}.",
            }
        )

    # HOT-vs-COLD durability class honesty
    if unified_sla and hot_rep > 0 and (hot_rep - 1) < req_any:
        rejections.append(
            {
                "code": "E_HOT_WEAKER_THAN_SLA",
                "detail": f"Unified SLA demands F_any>={req_any}, but HOT REP{hot_rep} only guarantees {hot_rep - 1} arbitrary failures; either split HOT/COLD durability classes or increase HOT/use synchronous coded staging.",
            }
        )
    elif not unified_sla and hot_rep > 0 and (hot_rep - 1) < req_any:
        residual_risks.append(
            f"Separate HOT/COLD classes active: newly ACKed HOT writes (REP{hot_rep}) tolerate {hot_rep - 1} arbitrary failures until coldified to COLD Product RAID (F_any>={req_any})."
        )

    # Community edition checks
    if edition == "community":
        if nodes > 4:
            rejections.append({"code": "E_EDITION_LIMIT", "detail": MANDATORY_REJECTION_CODES["E_EDITION_LIMIT"]})
        elif nodes < 2:
            rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": "Community requires 2..4 storage nodes."})
        if rejections:
            return {
                "schema_version": SPEC_VERSION,
                "input_digest": input_digest,
                "truth_json_sha256": truth_json_sha256,
                "status": "REJECTED",
                "rejections": rejections,
            }
        if drives_per_node > 1:
            residual_risks.append(
                f"{nodes} hosts x {drives_per_node} drives/node = {nodes} independent host failure domains (NOT {nodes * drives_per_node} hosts!); stripe placement enforces <=1 shard per host."
            )
        if nodes == 2:
            cand = eval_geometry((2,), (1,), cells=1, edition="community", hot_replication=2, coldify_ratio=wp["coldify_ratio"], stripe_fill=wp["stripe_fill"])
            cand["raid_axes_label"] = "REP2"
        elif nodes == 3:
            cand = eval_geometry((3,), (1,), cells=1, edition="community", hot_replication=2, coldify_ratio=wp["coldify_ratio"], stripe_fill=wp["stripe_fill"])
            cand["raid_axes_label"] = "5 (2+1 plain RAID-5)"
        else:
            cand = eval_geometry((4,), (1,), cells=1, edition="community", hot_replication=2, coldify_ratio=wp["coldify_ratio"], stripe_fill=wp["stripe_fill"])
            cand["raid_axes_label"] = "5 (3+1 plain RAID-5)"

        if cand["f_any_guaranteed"] < req_any:
            return {
                "schema_version": SPEC_VERSION,
                "input_digest": input_digest,
                "truth_json_sha256": truth_json_sha256,
                "status": "REJECTED",
                "rejections": [
                    {
                        "code": "E_EDITION_LIMIT",
                        "detail": f"Community {nodes}-node plain RAID-5 guarantees F_any={cand['f_any_guaranteed']} < required {req_any}; upgrade to Enterprise (>=8 nodes) or lower SLA.",
                    }
                ],
            }
        return {
            "schema_version": SPEC_VERSION,
            "input_digest": input_digest,
            "truth_json_sha256": truth_json_sha256,
            "status": "OK",
            "edition": "community",
            "inventory_summary": {
                "storage_nodes": nodes,
                "drives_per_node": drives_per_node,
                "independent_host_domains": nodes,
                "raft_voters": min(3, nodes) if nodes >= 3 else 2,
            },
            "recommended": cand,
            "pareto_frontier": [cand],
            "rejected_candidates": [],
            "residual_risks": residual_risks,
        }

    # Enterprise edition (8 .. unlimited 2^K, plus honest non-power-of-two inventory advice!)
    if nodes < 8:
        rejections.append(
            {
                "code": "E_NOT_POWER_OF_TWO",
                "detail": f"{nodes} storage nodes cannot form a minimum 8-node (2^3) Enterprise cell. Options: use Community 4-node plain RAID-5 (+ {max(0, nodes - 4)} spares) or expand to 8 nodes.",
            }
        )
    if force_single_cell and not is_power_of_two(nodes):
        rejections.append({"code": "E_NOT_POWER_OF_TWO", "detail": MANDATORY_REJECTION_CODES["E_NOT_POWER_OF_TWO"]})
    if force_single_cell and nodes > MAX_MATHEMATICAL_CELL_NODES:
        rejections.append({"code": "E_STRIPE_TOO_LARGE", "detail": MANDATORY_REJECTION_CODES["E_STRIPE_TOO_LARGE"]})
    if force_single_cell and nodes > MAX_QUALIFIED_CELL_NODES and not allow_unqualified:
        rejections.append({"code": "E_UNQUALIFIED_PROFILE", "detail": MANDATORY_REJECTION_CODES["E_UNQUALIFIED_PROFILE"]})

    if rejections:
        return {
            "schema_version": SPEC_VERSION,
            "input_digest": input_digest,
            "truth_json_sha256": truth_json_sha256,
            "status": "REJECTED",
            "rejections": rejections,
        }

    if drives_per_node > 1:
        residual_risks.append(
            f"{nodes} hosts x {drives_per_node} drives/node = {nodes} independent host failure domains (NOT {nodes * drives_per_node} hosts); stripe placement strictly prevents same-host colocation."
        )

    # Determine valid cell factorizations (M cells of N_cell = 2^B, plus spare/heterogeneous handling!)
    cell_plans: List[Tuple[int, int, int, str]] = []  # (cells_M, cell_exp_B, spares, note)
    max_single_B = 16 if allow_unqualified else exact_log2(MAX_QUALIFIED_CELL_NODES)
    if force_single_cell:
        B = exact_log2(nodes)
        cell_plans.append((1, B, 0, "Single cell (forced)"))
    elif is_power_of_two(nodes):
        K = exact_log2(nodes)
        for B in range(3, min(K, max_single_B) + 1):
            M = 1 << (K - B)
            note = "Single cell" if M == 1 else f"Strict 2^K multi-cell federation: {M} cells x {1 << B} nodes (horizontal scale only; not cross-cell redundancy)"
            cell_plans.append((M, B, 0, note))
    else:
        if strict_p2:
            # Strict 2^K active fleet + explicit spare nodes
            largest_p2 = 1 << (nodes.bit_length() - 1)
            spares = nodes - largest_p2
            K = exact_log2(largest_p2)
            for B in range(3, min(K, max_single_B) + 1):
                M = 1 << (K - B)
                cell_plans.append(
                    (
                        M,
                        B,
                        spares,
                        f"Strict 2^K active fleet ({largest_p2} nodes = {M}x{1 << B}) + {spares} hot-spare/expansion nodes",
                    )
                )
        else:
            # Generalized federation: equal qualified 2^B cells (e.g. 24 = 3x8) or largest p2 + spares (e.g. 10 = 8+2)
            for B in range(3, max_single_B + 1):
                nc = 1 << B
                if nc > nodes:
                    break
                M, spares = divmod(nodes, nc)
                if M >= 1 and (spares == 0 or (M == 1 and spares < nc)):
                    note = (
                        f"Generalized federation: {M} independent {nc}-node cells (0 spares)"
                        if spares == 0 and M > 1
                        else (
                            f"Single {nc}-node cell + {spares} spare nodes"
                            if M == 1 and spares > 0
                            else f"Generalized federation: {M}x{nc}-node cells + {spares} spares"
                        )
                    )
                    cell_plans.append((M, B, spares, note))
            # Check exact 2-cell heterogeneous power-of-two sum (e.g., 96 = 64 + 32)
            rem_p2 = nodes - (1 << (nodes.bit_length() - 1))
            if rem_p2 >= 8 and is_power_of_two(rem_p2):
                big = 1 << (nodes.bit_length() - 1)
                residual_risks.append(
                    f"Non-power-of-two inventory ({nodes} nodes) also admits heterogeneous 2-cell federation ({big} + {rem_p2} nodes) without changing GF(2^8) codecs."
                )

    # Parse domain requirements
    domain_reqs: List[Tuple[str, int, int]] = []
    if req.get("az_count") and req.get("required_az_failures"):
        domain_reqs.append(("az", int(req["az_count"]), int(req["required_az_failures"])))
    if req.get("rack_count") and req.get("required_rack_failures"):
        domain_reqs.append(("rack", int(req["rack_count"]), int(req["required_rack_failures"])))
    if req.get("power_groups") and req.get("required_power_failures"):
        domain_reqs.append(("power", int(req["power_groups"]), int(req["required_power_failures"])))

    all_feasible: List[Dict[str, Any]] = []
    rejected_candidates: List[Dict[str, Any]] = []
    preserve_order = len(domain_reqs) > 0

    for M, B, spares, note in cell_plans:
        raw_cands = enumerate_cell_candidates(
            cell_exponent_B=B,
            preserve_axis_order=preserve_order,
            hot_replication=hot_rep,
            coldify_ratio=wp["coldify_ratio"],
            stripe_fill=wp["stripe_fill"],
            cells=M,
            spare_nodes=spares,
            federation_note=note,
        )
        for c in raw_cands:
            if req_dim is not None and c["dimensions"] != int(req_dim):
                continue
            if not allow_unqualified and c["qualification_status"] != "QUALIFIED_CANDIDATE":
                continue
            if c["f_any_guaranteed"] < req_any:
                rejected_candidates.append(
                    {"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": "SLA_F_ANY_INSUFFICIENT", "f_any": c["f_any_guaranteed"]}
                )
                continue
            ok_dom, dom_err, dom_map = check_domain_survival(c["sides"], c["parities"], domain_reqs)
            if not ok_dom:
                rejected_candidates.append(
                    {"geometry": c["geometry_label"], "raid": c["raid_axes_label"], "code": dom_err, "domain_check": dom_map}
                )
                continue
            if dom_map:
                c["domain_mapping"] = dom_map
            all_feasible.append(c)

    if not all_feasible:
        # Surface exact rejection code (preferring E_DOMAIN_OVERLOAD if domain checks eliminated candidates)
        dom_overloads = [r for r in rejected_candidates if r.get("code") == "E_DOMAIN_OVERLOAD"]
        if dom_overloads:
            return {
                "schema_version": SPEC_VERSION,
                "input_digest": input_digest,
                "truth_json_sha256": truth_json_sha256,
                "status": "REJECTED",
                "rejections": [
                    {
                        "code": "E_DOMAIN_OVERLOAD",
                        "detail": MANDATORY_REJECTION_CODES["E_DOMAIN_OVERLOAD"],
                        "sample_failure": dom_overloads[0],
                    }
                ],
            }
        return {
            "schema_version": SPEC_VERSION,
            "input_digest": input_digest,
            "truth_json_sha256": truth_json_sha256,
            "status": "REJECTED",
            "rejections": [
                {
                    "code": "E_UNQUALIFIED_PROFILE" if not allow_unqualified else "SLA_UNSATISFIABLE",
                    "detail": "No candidate satisfies all requested failure, domain, and qualification constraints (retry with allow_unqualified=true to inspect mathematical-only profiles or adjust constraints).",
                }
            ],
        }

    # Deduplicate by (cells, cell_nodes, canonical sides/parities) keeping domain-valid winner
    frontier = pareto_frontier(all_feasible)
    for c in frontier:
        c["objective_score"] = round(score_candidate(c, objective), 4)
    ranked = sorted(frontier, key=lambda x: (-x["objective_score"], -x["efficiency_eta"], x["r_repair_min_reads"]))
    winner = ranked[0]

    if winner["cells"] > 1:
        residual_risks.append(
            f"Multi-cell federation ({winner['cells']} cells x {winner['cell_nodes']} nodes) isolates blast radius and scales to 2^K, but does NOT protect against complete cell destruction without explicit cross-cell DR."
        )
    if winner["qualification_status"] != "QUALIFIED_CANDIDATE":
        residual_risks.append("Selected profile is MATHEMATICAL_ONLY and requires signed T2+ physical qualification before production use.")

    result: Dict[str, Any] = {
        "schema_version": SPEC_VERSION,
        "input_digest": input_digest,
        "truth_json_sha256": truth_json_sha256,
        "status": "OK",
        "edition": "enterprise",
        "workload": workload,
        "objective": objective,
        "inventory_summary": {
            "storage_nodes": nodes,
            "drives_per_node": drives_per_node,
            "independent_host_domains": nodes,
            "raft_voters_per_group": raft_voters,
        },
        "recommended": winner,
        "pareto_frontier": ranked[:12],
        "rejected_sample": rejected_candidates[:8],
        "residual_risks": residual_risks,
    }

    if req.get("switch_from_sides") and req.get("switch_from_parities"):
        result["switch_plan"] = evaluate_switch_plan(
            src_sides=list(req["switch_from_sides"]),
            src_parities=list(req["switch_from_parities"]),
            dst_sides=winner["sides"],
            dst_parities=winner["parities"],
            logical_bytes=int(req.get("logical_bytes", 1024 * 1024 * 1024)),
            free_target_bytes=req.get("free_target_bytes"),
            removed_planes_zero_padded=bool(req.get("removed_planes_zero_padded", False)),
            requested_fast_path=req.get("requested_fast_path"),
        )
    return result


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
            res = query_advisor({"edition": "community", "storage_nodes": n, "workload": "mixed", "required_any_failures": 1})
            scale_catalog[str(n)] = {
                "edition": "community",
                "recommended_balanced": res["recommended"],
                "pareto_frontier": res["pareto_frontier"],
            }
        else:
            # Show qualified multi-cell/single-cell balanced frontier + (for n<=4096) mathematical single-cell landmarks
            req_dur = 2 if n == 8 else 3
            res_bal = query_advisor({"edition": "enterprise", "storage_nodes": n, "workload": "mixed", "objective": "balanced", "required_any_failures": 2})
            res_cap = query_advisor({"edition": "enterprise", "storage_nodes": n, "workload": "archive", "objective": "capacity", "required_any_failures": 2})
            res_dur = query_advisor({"edition": "enterprise", "storage_nodes": n, "workload": "extreme_durability", "objective": "durability", "required_any_failures": req_dur})
            entry: Dict[str, Any] = {
                "edition": "enterprise",
                "recommended_balanced": res_bal["recommended"],
                "recommended_capacity": res_cap["recommended"],
                "recommended_durability": res_dur["recommended"],
                "pareto_frontier": res_bal["pareto_frontier"][:8],
            }
            if n == 4096:
                # Include explicit 4096 single-cell mathematical landmarks requested by user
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
        {"inventory": "5..7 nodes", "advice": "No eligible 2^3 Enterprise cell; run Community 4-node RAID-5 + spares or expand to 8 nodes"},
        {"inventory": "10 nodes", "advice": "1 Enterprise 8-node cell (RAID-6 75% or RAID-5 87.5%) + 2 hot-spare nodes"},
        {"inventory": "12 nodes", "advice": "1 Enterprise 8-node cell + 4 spare/staging nodes"},
        {"inventory": "24 nodes", "advice": "Generalized federation: 3 independent 8-node cells (3x8); strict 2^K: 16-node 4x4 cell + 8 spares"},
        {"inventory": "96 nodes", "advice": "Generalized federation: 3x32-node cells (or heterogeneous 64+32 cells); strict 2^K: 64-node 8x8 cell + 32 spares"},
        {"inventory": "4 nodes x 24 SSDs", "advice": "4 independent host failure domains (NOT 96 hosts!); Community 4-node plain RAID-5 (3+1) with <=1 shard/host"},
    ]

    return {
        "schema_version": SPEC_VERSION,
        "derived_from_sha256": derived_hashes,
        "mathematical_laws": {
            "finite_field": "GF(2^8) polynomial 0x11D, primitive alpha=0x02 (zero GF(2^16) needed whenever per-axis s_i <= 256)",
            "efficiency_eta": "D / N_c = prod_{i=1}^d (1 - p_i / s_i)",
            "wa_cold_full_stripe": "N_c / D = 1 / eta",
            "d_min_and_stopping_set": "d_min = S_min = prod_{i=1}^d (p_i + 1)",
            "f_any_guaranteed": "prod_{i=1}^d (p_i + 1) - 1 (NEVER advertise P = N_c - D!)",
            "r_repair_min_reads": "min_{i=1..d} (s_i - p_i)",
            "w_inplace_eliminated_by_hot_log": "prod_{i=1}^d (p_i + 1) = d_min",
            "wa_lifecycle": "r + c * (N_c / (u * D)) + WA_GC + WA_meta",
            "orthogonal_domain_survival": "Recoverable iff |A_i| <= p_i for all i",
            "uneven_domain_bound": "sum_{j=1}^f c_j <= p_i (sorted descending slice counts across q domains)",
            "multi_cell_federation": "N = M * N_cell (strict 2^K: M = 2^{K-B}, N_cell = 2^B; O(log_256 N) paged roster)",
            "migration_min_target_bytes": "C_target >= ceil(L / (D_t * B_t)) * N_t * B_t (+ HOT/delta/repair reserves per device)",
        },
        "edition_matrix": {
            "community": {"storage_nodes": [2, 3, 4], "default_4node": "plain 1D RAID-5 (3+1)", "feature_mask": "0x000F"},
            "enterprise": {"storage_nodes": "8..unlimited 2^K (N = M * N_cell)", "dimensions": "1..6", "axis_parity": [1, 2], "feature_mask": "0x0E3F"},
        },
        "workload_profiles": WORKLOAD_PROFILES,
        "mandatory_rejection_codes": MANDATORY_REJECTION_CODES,
        "agent_antipatterns": AGENT_ANTIPATTERNS,
        "non_power_of_two_playbook": non_p2_playbook,
        "scale_pareto_catalog": scale_catalog,
    }


def render_truth_markdown(catalog: Dict[str, Any], json_sha256: str) -> str:
    lines: List[str] = []
    lines.append("# HarnessFS v2.2 Blueprint Derived Truth Source: Agentic Topology Advisor")
    lines.append("")
    lines.append("> **Mechanically Derived Truth Document (Zero-Drift Guarantee)**")
    lines.append(f"> - Schema Version: `{catalog['schema_version']}`")
    lines.append(f"> - Machine-Readable Catalog: `Docs/refactor/Blueprint_Topology_Advisor_Truth.json`")
    lines.append(f"> - **Pinned Catalog SHA-256**: `{json_sha256}`")
    lines.append("> - Deterministic Query CLI (matching C++ `HRAID-010` / `hfs topology recommend --json`): `python3 Docs/refactor/verify/advisor_query.py`")
    lines.append("> - Authority Rule: **NEVER edit this file by hand.** Regenerate via `python3 Docs/refactor/verify/advisor_query.py --generate-truth --repo-root .`. `verify_v22_blueprint.py` fails closed on any 1-byte drift against the 13 pinned normative blueprint & spec sources.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 1. How an AI Agent MUST Answer Topology Questions")
    lines.append("")
    lines.append("When a user or automated planner asks *\"With N nodes / D drives and workload/SLA characteristics X, what HarnessFS configuration is optimal?\"*, an agent MUST follow this exact deterministic protocol:")
    lines.append("")
    lines.append("1. **Check Mandatory Inputs First**: Require `edition` (`community | enterprise`), `storage_nodes` (independent hosts — NEVER confuse total drives with independent hosts!), and `workload` (`archive | random_vm | monorepo_forge | sequential_media | nvme_rebuild_sensitive | extreme_durability | mixed`). If any mandatory input is missing, return **`NEEDS_INPUT`** — NEVER guess or fabricate an optimum.")
    lines.append("2. **Invoke the Deterministic Enumerator**: Run `python3 Docs/refactor/verify/advisor_query.py --query ... --json` (or `hfs topology recommend --json` in shipped `hfs.cli.v2.1`) to enumerate the exact Pareto frontier (`binom(B-1, d-1) * 2^d` per cell exponent `B`), evaluate exact domain survival masks, and enforce all 14 mandatory rejection codes.")
    lines.append("3. **Report Exact Guarantees & Residual Risks Honestly**: Always cite `F_any = prod(p_i+1) - 1` (NEVER total parity `P`), `R_repair = min_i(s_i - p_i)`, `WA_cold` vs `WA_lifecycle`, HOT-vs-COLD durability separation, Raft voter quorum independence, `qualification_status` (`QUALIFIED_CANDIDATE` vs `MATHEMATICAL_ONLY`), and the `input_digest` + `truth_json_sha256`.")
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
    lines.append("## 3. Quick-Reference Verified Pareto Catalog (`2` to `1,048,576+` Storage Nodes)")
    lines.append("")
    lines.append("| Storage Nodes | Edition | Balanced Recommendation | RAID Axes | Efficiency (`eta`) | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min-1`) | Min Repair Reads (`R_repair`) | Status | Multi-Cell / Federation Role |")
    lines.append("|---:|---|---|---|---:|---:|---:|---:|---|---|")
    for n_str, entry in catalog["scale_pareto_catalog"].items():
        r = entry["recommended_balanced"]
        role = r["federation_note"] or ("Community plain 1D" if entry["edition"] == "community" else "Single cell")
        lines.append(
            f"| {int(n_str):,} | {entry['edition']} | `{r['geometry_label']}` | `{r['raid_axes_label']}` | "
            f"`{r['efficiency_pct']:.2f}%` | `{r['wa_cold_full_stripe']:.3f}x` | `{r['f_any_guaranteed']}` (`d_min={r['d_min_stopping_set']}`) | "
            f"`{r['r_repair_min_reads']}` | `{r['qualification_status']}` | {role} |"
        )
    lines.append("")
    lines.append("### 3.1 Single-Cell 4,096-Node Mathematical Landmarks (Why Multi-Cell `64x(8x8)` Beats Monolithic `4^6` for Most Workloads)")
    lines.append("")
    lines.append("| Single-Cell Geometry (4,096 nodes) | RAID Axes | Data (`D`) | Efficiency | Full-Stripe `WA_cold` | Guaranteed `F_any` (`d_min`) | Min Repair Reads | Qualification |")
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
    lines.append("## 4. Non-Power-of-Two & Multi-Drive-Per-Host Inventory Playbook")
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
    lines.append("| Workload | Default Objective | HOT Tier | Prefer | Avoid |")
    lines.append("|---|---|---|---|---|")
    for wname, wp in catalog["workload_profiles"].items():
        hot_str = "Direct COLD bypass (`r=0`)" if wp["hot_replication"] == 0 else f"`REP{wp['hot_replication']}`"
        lines.append(f"| `{wname}` | `{wp['default_objective']}` | {hot_str} | {wp['prefer']} | {wp['avoid']} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 6. Online Geometry Switching (`HFPT` v2.2: `RESTRIPE` vs. 6-Condition `APPEND_Q` / `DROP_Q`)")
    lines.append("")
    lines.append("- **Default (`RESTRIPE`)**: Safe for ALL `d <-> d'`, axis width changes, domain remappings, and general fixed-width `RAID-5 <-> RAID-6`. Requires per-device target headroom `C_target >= ceil(L/(D_t*B_t))*N_t*B_t + reserves` (`E_MIGRATION_ENOSPC` otherwise), pins source/target/staging/delta roots in `HFGP` v2.1, and keeps Monorepo Forge `BlobCID`/`VersionID`/`TreeID`/`CommitID` 100% invariant.")
    lines.append("- **Strict 6-Condition `APPEND_Q`**: Legal ONLY when fixed-width RAID-5->6 retains the exact information tensor (removed planes provably canonical zero-padding/reserved), existing `P` is coefficient-compatible, retained shards are verified, ALL new `Q` and `Q-Q` intersections are generated, placement passes domain checks, and fresh target-bound `HFWR` v2.2 receipts are minted. Otherwise MUST reject with **`E_APPEND_Q_INELIGIBLE`** and fall back to `RESTRIPE`.")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 7. All 14 Mandatory Rejection Codes")
    lines.append("")
    lines.append("| Rejection Code | Mandatory Trigger Condition |")
    lines.append("|---|---|")
    for code, desc in catalog["mandatory_rejection_codes"].items():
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
    lines.append("## 9. Deterministic Agentic Query CLI Examples")
    lines.append("")
    lines.append("```bash")
    lines.append("# 1. Community 4-node plain RAID-5 (3+1):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition community --nodes 4 --drives-per-node 6 --workload monorepo_forge --json")
    lines.append("")
    lines.append("# 2. Enterprise 64-node Monorepo Forge across 8 racks (survive 1 full rack failure):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 64 --workload monorepo_forge --rack-count 8 --required-rack-failures 1 --json")
    lines.append("")
    lines.append("# 3. Enterprise 4,096-node hyperscale fleet (multi-cell federation vs capacity/durability):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 4096 --workload archive --objective capacity --required-any-failures 3 --json")
    lines.append("")
    lines.append("# 4. Uneven 3-AZ trap detection (8 slices across 3 AZs = 3/3/2 -> E_DOMAIN_OVERLOAD):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --query --edition enterprise --nodes 8 --workload mixed --az-count 3 --required-az-failures 1 --json")
    lines.append("")
    lines.append("# 5. Verify online switch eligibility (8 RAID-5 -> 8 RAID-6 APPEND_Q with nonzero removed planes -> E_APPEND_Q_INELIGIBLE):")
    lines.append("python3 Docs/refactor/verify/advisor_query.py --plan-switch --from-sides 8 --from-parities 1 --to-sides 8 --to-parities 2 --requested-fast-path APPEND_Q --logical-bytes 10737418240 --json")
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


def verify_exhaustive_stopping_set(sides: Tuple[int, ...], parities: Tuple[int, ...]) -> int:
    """Exact minimum stopping set size on small geometries via iterative peeling."""
    n = math.prod(sides)
    d = len(sides)
    strides = []
    st = 1
    for s in sides:
        strides.append(st)
        st *= s

    # Precompute lines per axis
    lines_by_axis: List[List[Tuple[int, ...]]] = []
    for ax in range(d):
        other_ranges = [range(sides[j]) for j in range(d) if j != ax]
        ax_lines = []
        for coords in itertools.product(*other_ranges):
            line = []
            for x in range(sides[ax]):
                full = list(coords)
                full.insert(ax, x)
                idx = sum(full[j] * strides[j] for j in range(d))
                line.append(idx)
            ax_lines.append(tuple(line))
        lines_by_axis.append(ax_lines)

    # Check sizes from 1 up to prod(p_i+1)
    expected = math.prod(p + 1 for p in parities)
    for k in range(1, expected + 1):
        for comb in itertools.combinations(range(n), k):
            erased = set(comb)
            changed = True
            while changed and erased:
                changed = False
                for ax, p in enumerate(parities):
                    for line in lines_by_axis[ax]:
                        miss = [idx for idx in line if idx in erased]
                        if 0 < len(miss) <= p:
                            for idx in miss:
                                erased.remove(idx)
                            changed = True
            if erased:
                return k
    return -1


def run_self_test(truth_json_path: pathlib.Path) -> Dict[str, Any]:
    truth = json.loads(truth_json_path.read_text(encoding="utf-8"))
    truth_sha = sha256_file(truth_json_path)
    passed: List[str] = []

    # 1. GF(2^8) 0x11D primitive generator check
    x = 1
    seen = set()
    for _ in range(255):
        seen.add(x)
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    assert len(seen) == 255 and x == 1, "GF(2^8) primitive cycle failed"
    passed.append("gf256_255_primitive_cycle")

    # 2. Exact stopping sets on 4x4 (5/5, 5/6) and 2x2x2 (5/5/5)
    assert verify_exhaustive_stopping_set((4, 4), (1, 1)) == 4
    assert verify_exhaustive_stopping_set((4, 4), (1, 2)) == 6
    assert verify_exhaustive_stopping_set((2, 2, 2), (1, 1, 1)) == 8
    passed.append("exact_stopping_sets_4x4_and_2x2x2")

    # 3. Exact 4096 landmarks (5.619x, 1.706x, 3.160x, 1.493x)
    g46 = eval_geometry((4, 4, 4, 4, 4, 4), (1, 1, 1, 1, 1, 1))
    g84_5 = eval_geometry((8, 8, 8, 8), (1, 1, 1, 1))
    g84_6 = eval_geometry((8, 8, 8, 8), (2, 2, 2, 2))
    g163_6 = eval_geometry((16, 16, 16), (2, 2, 2))
    assert round(g46["wa_cold_full_stripe"], 3) == 5.619 and g46["d_min_stopping_set"] == 64 and g46["r_repair_min_reads"] == 3
    assert round(g84_5["wa_cold_full_stripe"], 3) == 1.706 and g84_5["d_min_stopping_set"] == 16 and g84_5["r_repair_min_reads"] == 7
    assert round(g84_6["wa_cold_full_stripe"], 3) == 3.160 and g84_6["d_min_stopping_set"] == 81 and g84_6["r_repair_min_reads"] == 6
    assert round(g163_6["wa_cold_full_stripe"], 3) == 1.493 and g163_6["d_min_stopping_set"] == 27 and g163_6["r_repair_min_reads"] == 14
    passed.append("exact_4096_landmarks")

    # 4. NEEDS_INPUT when mandatory inputs missing
    ni = query_advisor({"edition": "enterprise"}, truth_sha)
    assert ni["status"] == "NEEDS_INPUT" and "storage_nodes" in ni["missing_fields"] and "workload" in ni["missing_fields"]
    passed.append("needs_input_guard")

    # 5. All 14 mandatory rejection codes deterministically triggered!
    triggered_codes: set[str] = set()
    test_cases = [
        ("E_EDITION_LIMIT", query_advisor({"edition": "community", "storage_nodes": 5, "workload": "mixed"}, truth_sha)),
        ("E_NOT_POWER_OF_TWO", query_advisor({"edition": "enterprise", "storage_nodes": 6, "workload": "mixed"}, truth_sha)),
        ("E_EMPTY_AXIS", query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "requested_max_axis_width": 2, "requested_axis_parity": 2}, truth_sha)),
        ("E_GF_WIDTH", query_advisor({"edition": "enterprise", "storage_nodes": 512, "workload": "mixed", "requested_max_axis_width": 512}, truth_sha)),
        ("E_DIMENSION_LIMIT", query_advisor({"edition": "enterprise", "storage_nodes": 128, "workload": "mixed", "requested_dimensions": 7}, truth_sha)),
        ("E_DOMAIN_ALIAS", query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "shared_rack_tor_alias": True}, truth_sha)),
        ("E_DOMAIN_OVERLOAD", query_advisor({"edition": "enterprise", "storage_nodes": 8, "workload": "mixed", "az_count": 3, "required_az_failures": 1}, truth_sha)),
        ("E_NODE_COLOCATION", query_advisor({"edition": "enterprise", "storage_nodes": 8, "drives_per_node": 24, "workload": "mixed", "allow_node_colocation": True}, truth_sha)),
        ("E_HOT_WEAKER_THAN_SLA", query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "required_any_failures": 3, "hot_replication": 2, "unified_sla": True}, truth_sha)),
        ("E_QUORUM_UNAVAILABLE", query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "mixed", "raft_voters": 3, "required_voter_losses": 2}, truth_sha)),
        ("E_STRIPE_TOO_LARGE", query_advisor({"edition": "enterprise", "storage_nodes": 131072, "workload": "mixed", "force_single_cell": True, "allow_unqualified": True}, truth_sha)),
        ("E_UNQUALIFIED_PROFILE", query_advisor({"edition": "enterprise", "storage_nodes": 4096, "workload": "mixed", "force_single_cell": True, "allow_unqualified": False}, truth_sha)),
        ("E_MIGRATION_ENOSPC", evaluate_switch_plan([8], [1], [8], [2], logical_bytes=10 * 1024**3, free_target_bytes=1024)),
        ("E_APPEND_Q_INELIGIBLE", evaluate_switch_plan([8], [1], [8], [2], logical_bytes=10 * 1024**3, removed_planes_zero_padded=False, requested_fast_path="APPEND_Q")),
    ]
    for exp_code, resp in test_cases:
        codes = {r["code"] for r in resp.get("rejections", [])}
        assert resp["status"] == "REJECTED" and exp_code in codes, f"Expected {exp_code}, got {resp}"
        triggered_codes.add(exp_code)
    assert triggered_codes == set(MANDATORY_REJECTION_CODES.keys()), f"Missing codes: {set(MANDATORY_REJECTION_CODES.keys()) - triggered_codes}"
    passed.append("all_14_mandatory_rejection_codes")

    # 6. Positive APPEND_Q on zero-padded removed planes + Community 4-node plain RAID-5 + Enterprise 24/64/4096/1048576
    aq_ok = evaluate_switch_plan([8], [1], [8], [2], logical_bytes=10 * 1024**3, removed_planes_zero_padded=True, requested_fast_path="APPEND_Q")
    assert aq_ok["status"] == "OK" and aq_ok["operation"] == "APPEND_Q"
    c4 = query_advisor({"edition": "community", "storage_nodes": 4, "drives_per_node": 24, "workload": "monorepo_forge"}, truth_sha)
    assert c4["status"] == "OK" and c4["recommended"]["data_positions"] == 3 and c4["recommended"]["f_any_guaranteed"] == 1
    e24 = query_advisor({"edition": "enterprise", "storage_nodes": 24, "workload": "mixed"}, truth_sha)
    assert e24["status"] == "OK" and e24["recommended"]["cells"] == 3 and e24["recommended"]["cell_nodes"] == 8
    e64 = query_advisor({"edition": "enterprise", "storage_nodes": 64, "workload": "monorepo_forge", "rack_count": 8, "required_rack_failures": 1}, truth_sha)
    assert e64["status"] == "OK" and e64["recommended"]["f_any_guaranteed"] >= 3
    e1m = query_advisor({"edition": "enterprise", "storage_nodes": 1048576, "workload": "archive"}, truth_sha)
    assert e1m["status"] == "OK" and e1m["recommended"]["total_active_nodes"] == 1048576
    passed.append("community_4node_nonp2_24_64_1M_and_append_q_ok")

    # 7. Verify catalog completeness
    assert len(truth["derived_from_sha256"]) == len(TRUTH_SOURCE_FILES)
    assert len(truth["mandatory_rejection_codes"]) == 14
    assert len(truth["agent_antipatterns"]) == 11
    passed.append("catalog_completeness")

    return {
        "passed": True,
        "truth_json_sha256": truth_sha,
        "tests_passed": len(passed),
        "checks": passed,
        "rejection_codes_verified": sorted(triggered_codes),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="HarnessFS v2.2 Agentic Topology Advisor & Truth-Source Generator")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--generate-truth", action="store_true", help="Regenerate Blueprint_Topology_Advisor_Truth.{json,md}")
    ap.add_argument("--self-test", action="store_true", help="Run deterministic mathematical & rejection-code self-tests")
    ap.add_argument("--truth-json", default="Docs/refactor/Blueprint_Topology_Advisor_Truth.json")
    ap.add_argument("--query", action="store_true", help="Run an advisor topology query")
    ap.add_argument("--plan-switch", action="store_true", help="Evaluate an online HFPT transition plan")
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
    ap.add_argument("--from-sides", default="")
    ap.add_argument("--from-parities", default="")
    ap.add_argument("--to-sides", default="")
    ap.add_argument("--to-parities", default="")
    ap.add_argument("--logical-bytes", type=int, default=1024 * 1024 * 1024)
    ap.add_argument("--free-target-bytes", type=int, default=None)
    ap.add_argument("--removed-planes-zero-padded", action="store_true")
    ap.add_argument("--requested-fast-path", default=None)
    ap.add_argument("--json", action="store_true", help="Emit JSON output (default)")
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
        sys.stdout.write(
            json.dumps(
                {
                    "generated": [str(json_path.relative_to(repo_root)), str(md_path.relative_to(repo_root))],
                    "truth_json_sha256": j_sha,
                    "pinned_sources": len(catalog["derived_from_sha256"]),
                },
                indent=2,
            )
            + "\n"
        )
        return 0

    if args.self_test:
        tj = pathlib.Path(args.truth_json)
        if not tj.is_absolute():
            tj = repo_root / tj
        res = run_self_test(tj)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0

    if args.plan_switch:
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
        return 0 if res.get("status") == "OK" else 2

    if args.query:
        tj = pathlib.Path(args.truth_json)
        if not tj.is_absolute():
            tj = repo_root / tj
        t_sha = sha256_file(tj) if tj.is_file() else ""
        req: Dict[str, Any] = {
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
        }
        if args.hot_replication is not None:
            req["hot_replication"] = args.hot_replication
        if args.raft_voters is not None:
            req["raft_voters"] = args.raft_voters
        res = query_advisor(req, t_sha)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0 if res.get("status") == "OK" else 2

    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
