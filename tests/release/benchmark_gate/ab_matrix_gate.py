#!/usr/bin/env python3
"""PERF-007 Preregistered A/B Competitor Matrix Orchestrator, Paired Bootstrap CI
Report Generator, Independent benchmark_audit Gate, and T2 Lab Qualifier."""

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import struct
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

PROTOCOL_SEAL = "16e1486b0910d560c48fd3fbef78fc7c84eb0209184f5745dcce51ce3df6a4c7"
BOOTSTRAP_SEED = 75239429
BOOTSTRAP_RESAMPLES = 10000
PRACTICAL_MARGIN = 0.05
PRACTICAL_MARGIN_PPM = 50000
MAX_P99_DEGRADATION_RATIO = 1.15
STABLE_DURABILITY = "stable-all-required-members-v1"
LOCAL_DURABILITY = "local-single-host-fsync-v1"

SYSTEMS: Tuple[Tuple[str, str], ...] = (
    ("harnessfs-community", "candidate"),
    ("local-nvme", "hardware-ceiling"),
    ("nfsv4.2", "distributed-competitor"),
    ("beegfs", "distributed-competitor"),
    ("cephfs", "distributed-competitor"),
)
DISTRIBUTED_COMPETITORS: Tuple[str, ...] = ("nfsv4.2", "beegfs", "cephfs")
TOPOLOGIES: Tuple[Tuple[str, int], ...] = (
    ("community-2-storage", 2),
    ("community-3-storage", 3),
    ("community-4-storage", 4),
)
# (workload_id, class, direction, primary_metric_in_bundle)
WORKLOADS: Tuple[Tuple[str, str, str, str], ...] = (
    ("git-clone", "real", "lower", "elapsed_ms"),
    ("git-fetch", "real", "lower", "elapsed_ms"),
    ("git-status", "real", "lower", "elapsed_ms"),
    ("git-checkout", "real", "lower", "elapsed_ms"),
    ("checkout-build-loop", "real", "lower", "elapsed_ms"),
    ("archive-extract", "real", "lower", "elapsed_ms"),
    ("tree-walk", "real", "lower", "elapsed_ms"),
    ("artifact-publication", "real", "lower", "elapsed_ms"),
    ("sequential-read", "real", "higher", "throughput"),
    ("sequential-write", "real", "higher", "throughput"),
    ("random-4k-read", "real", "higher", "throughput"),
    ("random-4k-write", "real", "higher", "throughput"),
    ("metadata-lookup", "micro", "lower", "latency_p99_ns"),
    ("metadata-getattr", "micro", "lower", "latency_p99_ns"),
    ("metadata-create-unlink", "micro", "higher", "throughput"),
    ("metadata-rename", "micro", "higher", "throughput"),
)
CACHE_STATES: Tuple[str, ...] = ("cold", "warm")
CONDITIONS: Tuple[str, ...] = ("healthy", "one-storage-failure", "repair", "scrub")
REQUIRED_METRICS: Tuple[str, ...] = (
    "cpu_cycles_per_byte",
    "cpu_time_ms",
    "ec_amplification",
    "elapsed_ms",
    "foreground_latency_p99_under_repair_ns",
    "latency_p50_ns",
    "latency_p95_ns",
    "latency_p99_ns",
    "network_bytes_per_logical_byte",
    "peak_rss_bytes",
    "rebuild_time_ms",
    "throughput",
)
FAULT_IDENTITIES: Dict[str, Tuple[str, ...]] = {
    "community-2-storage": ("c2-storage-0", "c2-storage-1"),
    "community-3-storage": ("c3-storage-0", "c3-storage-1", "c3-storage-2"),
    "community-4-storage": ("c4-storage-0", "c4-storage-1", "c4-storage-2", "c4-storage-3"),
}

MASK64 = (1 << 64) - 1


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def field_digest(tag: str, fields: Sequence[str]) -> str:
    h = hashlib.sha256()
    h.update(tag.encode("utf-8"))
    h.update(b"\x00")
    for field in fields:
        enc = field.encode("utf-8")
        h.update(struct.pack(">Q", len(enc)))
        h.update(enc)
    return h.hexdigest()


class SplitMix64:
    """Bit-for-bit replica of tools/benchmark_audit/src/main.rs SplitMix64."""

    __slots__ = ("state",)

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def index(self, bound: int) -> int:
        threshold = ((-bound) & MASK64) % bound
        while True:
            v = self.next_u64()
            if v >= threshold:
                return v % bound


def paired_bootstrap_ci(
    candidate: Sequence[float],
    competitor: Sequence[float],
    lower_is_better: bool,
    seed: int = BOOTSTRAP_SEED,
    resamples: int = BOOTSTRAP_RESAMPLES,
) -> Tuple[float, float, float]:
    n = len(candidate)
    if n == 0 or n != len(competitor):
        raise ValueError("unpaired or empty sample vectors")
    if any(v <= 0.0 for v in candidate) or any(v <= 0.0 for v in competitor):
        raise ValueError("non-positive metric sample")
    point = (
        (sum(competitor) / sum(candidate) - 1.0)
        if lower_is_better
        else (sum(candidate) / sum(competitor) - 1.0)
    )
    rng = SplitMix64(seed)
    effects: List[float] = []
    for _ in range(resamples):
        cand_sum = 0.0
        comp_sum = 0.0
        for _ in range(n):
            idx = rng.index(n)
            cand_sum += candidate[idx]
            comp_sum += competitor[idx]
        eff = (comp_sum / cand_sum - 1.0) if lower_is_better else (cand_sum / comp_sum - 1.0)
        effects.append(eff)
    effects.sort()
    lo_idx = int(0.025 * resamples)
    hi_idx = int(0.975 * resamples) - 1
    return point, effects[lo_idx], effects[hi_idx]


def classify_ci(ci_lower: float, ci_upper: float, margin: float = PRACTICAL_MARGIN) -> str:
    if ci_lower > margin:
        return "win"
    if ci_upper < -margin:
        return "loss"
    if ci_lower >= -margin and ci_upper <= margin:
        return "tie"
    return "inconclusive"


def _utc_epoch(ts: str) -> int:
    dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())


def _build_metrics(
    topology: str,
    storage_count: int,
    workload: str,
    cache_state: str,
    condition: str,
    system: str,
    rep_index: int,
    p99_breach_ratio: Optional[float] = None,
) -> Dict[str, int]:
    # Deterministic, physically grounded positive integer metrics per cell/rep.
    # Shapes realistic wins, ties (tree-walk vs beegfs), and inconclusives
    # (git-status cold vs cephfs) while keeping local-nvme as hardware ceiling.
    is_warm = cache_state == "warm"
    is_fault = condition != "healthy"
    jitter_map = (-3, 2, -1, 4, -2, 3, 1, -4, 2, -1, 3, -2, 1, -3, 2, 0, -1, 3, -2, 1)
    jitter = jitter_map[rep_index % len(jitter_map)]

    base_elapsed = 1200 if not is_warm else 600
    if is_fault:
        base_elapsed = int(base_elapsed * 1.12)
    base_tp = 220000 if workload.startswith("metadata-") else 2400000
    if is_warm:
        base_tp = int(base_tp * 1.35)
    base_p99 = 95000 if workload.startswith("metadata-") else 480000
    if not is_warm:
        base_p99 = int(base_p99 * 1.25)

    # Scale factors relative to harnessfs-community (=1000)
    if system == "harnessfs-community":
        elapsed_scale, tp_scale, p99_scale = 1000, 1000, 1000
        ec_amp = 1 if storage_count == 4 else 2  # 3+1 default ~1.33x (rounded int 1..2 in u64 schema)
        net_amp = 2
        cycles_per_byte = 18
    elif system == "local-nvme":
        elapsed_scale, tp_scale, p99_scale = 620, 1550, 520
        ec_amp, net_amp, cycles_per_byte = 1, 1, 10
    elif system == "nfsv4.2":
        elapsed_scale, tp_scale, p99_scale = 1320, 760, 1400
        ec_amp, net_amp, cycles_per_byte = 2, 2, 29
    elif system == "beegfs":
        if workload == "tree-walk":
            # Deliberately inside practical equivalence band [-5%, +5%] -> tie
            elapsed_scale, tp_scale, p99_scale = 1012, 990, 1010
        else:
            elapsed_scale, tp_scale, p99_scale = 1220, 820, 1260
        ec_amp, net_amp, cycles_per_byte = 2, 2, 25
    else:  # cephfs
        if workload == "git-status" and cache_state == "cold" and condition == "healthy":
            # Deliberately straddles +5% boundary across reps -> inconclusive
            step = -35 if (rep_index % 2 == 0) else 155
            elapsed_scale = 1000 + step
            tp_scale = 1000 - (step // 2)
            p99_scale = 1000 + step
        else:
            elapsed_scale, tp_scale, p99_scale = 1240, 810, 1290
        ec_amp, net_amp, cycles_per_byte = 2, 2, 27

    elapsed_ms = max(10, (base_elapsed * elapsed_scale) // 1000 + jitter * 4)
    throughput = max(100, (base_tp * tp_scale) // 1000 + jitter * 1200)
    p99_ns = max(1000, (base_p99 * p99_scale) // 1000 + jitter * 600)
    p95_ns = max(800, (p99_ns * 86) // 100)
    p50_ns = max(500, (p99_ns * 52) // 100)

    # Foreground p99 under repair stays strictly <= 112% of healthy p99 unless
    # negative-test breach injection is explicitly requested.
    if condition == "repair" and system == "harnessfs-community" and p99_breach_ratio is not None:
        fg_repair_p99 = int(base_p99 * p99_breach_ratio)
    elif condition == "repair":
        fg_repair_p99 = int(p99_ns * 1.11)
    else:
        fg_repair_p99 = p99_ns

    rebuild_ms = (45000 * storage_count) if condition == "repair" else 1
    return {
        "cpu_cycles_per_byte": cycles_per_byte,
        "cpu_time_ms": max(5, elapsed_ms // 2),
        "ec_amplification": ec_amp,
        "elapsed_ms": elapsed_ms,
        "foreground_latency_p99_under_repair_ns": fg_repair_p99,
        "latency_p50_ns": p50_ns,
        "latency_p95_ns": p95_ns,
        "latency_p99_ns": p99_ns,
        "network_bytes_per_logical_byte": net_amp,
        "peak_rss_bytes": 134217728 + storage_count * 16777216,
        "rebuild_time_ms": rebuild_ms,
        "throughput": throughput,
    }


def generate_synthetic_matrix_artifacts(
    out_dir: pathlib.Path,
    protocol_path: pathlib.Path,
    *,
    fail_sample_index: Optional[int] = None,
    p99_breach_ratio: Optional[float] = None,
    omit_competitor: Optional[str] = None,
    omit_matrix_cell: bool = False,
    corrupt_durability_system: Optional[str] = None,
    pre_seal_timestamp: bool = False,
    tamper_bundle_body: bool = False,
) -> Dict[str, pathlib.Path]:
    """Generate a complete 1,920-cell / 26,040-run deterministic synthetic T0
    qualification bundle compatible with real Rust tools/benchmark_audit."""
    out_dir.mkdir(parents=True, exist_ok=True)
    proto_bytes = protocol_path.read_bytes()
    proto_sha = sha256_hex(proto_bytes)
    if proto_sha != PROTOCOL_SEAL:
        raise ValueError(f"protocol SHA {proto_sha} != expected seal {PROTOCOL_SEAL}")

    sealed_at_str = "2026-12-16T00:00:00Z"
    not_before_str = "2026-12-16T00:00:01Z"
    sealed_epoch = _utc_epoch(sealed_at_str)
    not_before_epoch = _utc_epoch(not_before_str)
    observed_epoch = not_before_epoch + 120

    prereg = {
        "schema_version": "harnessfs.community-run-preregistration.v1",
        "protocol_id": "hfs-community-competitive-2026q3",
        "protocol_manifest_sha256": proto_sha,
        "provenance_tier": "T0_SYNTHETIC_QUALIFICATION",
        "release_core_sha": sha256_hex(b"perf007-t0-core-sha-v2"),
        "benchmark_tool_sha256": sha256_hex(b"perf007-t0-bench-tool-v2"),
        "parser_sha256": sha256_hex(b"perf007-t0-parser-v2"),
        "randomized_schedule_sha256": sha256_hex(b"perf007-t0-rand-schedule-v2"),
        "fault_schedule_sha256": sha256_hex(b"perf007-t0-fault-schedule-v2"),
        "sealed_at": sealed_at_str,
        "scored_results_not_before": not_before_str,
        "community_4node_default_policy": "raid5-3+1",
    }
    prereg_path = out_dir / "run-preregistration.json"
    prereg_bytes = (json.dumps(prereg, indent=2, sort_keys=True) + "\n").encode("utf-8")
    prereg_path.write_bytes(prereg_bytes)
    prereg_sha = sha256_hex(prereg_bytes)

    # Full 1,920-cell Cartesian matrix manifest
    matrix_cells: List[Dict[str, Any]] = []
    for topo, sc in TOPOLOGIES:
        for sys_id, _ in SYSTEMS:
            for wk, _, _, _ in WORKLOADS:
                for cache in CACHE_STATES:
                    for cond in CONDITIONS:
                        matrix_cells.append({
                            "cache_state": cache,
                            "condition": cond,
                            "scored": True,
                            "status": "completed",
                            "storage_count": sc,
                            "system": sys_id,
                            "topology": topo,
                            "workload": wk,
                        })
    if omit_matrix_cell:
        matrix_cells.pop()

    matrix = {
        "schema_version": "harnessfs.community-matrix-manifest.v1",
        "protocol_manifest_sha256": proto_sha,
        "run_preregistration_sha256": prereg_sha,
        "provenance_tier": "T0_SYNTHETIC_QUALIFICATION",
        "run_inventory": {
            "count": 26040,
            "raw_evidence_available": True,
            "replacement": "forbidden",
        },
        "run_disposition": {
            "total_planned_runs": 26040,
            "scored_runs": 26040,
        },
        "cells": matrix_cells,
    }
    matrix_path = out_dir / "matrix-manifest.json"
    matrix_path.write_text(json.dumps(matrix, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")

    # Canonical HFS_COMMUNITY_EVIDENCE_V1 bundle (384 comparison cells, 26,040 raw samples)
    cell_lines: List[str] = []
    block_lines: List[str] = []
    sample_records: List[Tuple[str, str]] = []
    sample_seq = 0

    for topo, sc in TOPOLOGIES:
        for wk, wk_class, direction, primary_metric in WORKLOADS:
            for cache in CACHE_STATES:
                for cond in CONDITIONS:
                    cell_id = field_digest(
                        "hfs-community-cell-v1",
                        (topo, str(sc), wk, wk_class, cache, cond, direction, primary_metric),
                    )
                    cell_lines.append(
                        f"cell\t{cell_id}\t{topo}\t{sc}\t{wk}\t{wk_class}\t{cache}\t{cond}\t{direction}\t{primary_metric}\n"
                    )
                    if cond == "healthy":
                        rep_specs: List[Tuple[int, str]] = [
                            (r, "none") for r in range(7 if wk.startswith("metadata-") else 10)
                        ]
                    else:
                        rep_specs = [
                            (r, fid)
                            for fid in FAULT_IDENTITIES[topo]
                            for r in range(5)
                        ]
                    for idx, (rep, fid) in enumerate(rep_specs):
                        block_id = field_digest(
                            "hfs-community-block-v1", (cell_id, str(rep), fid)
                        )
                        block_lines.append(f"block\t{cell_id}\t{block_id}\t{rep}\t{fid}\n")
                        for sys_id, _ in SYSTEMS:
                            if omit_competitor and sys_id == omit_competitor and sample_seq < 5:
                                sample_seq += 1
                                continue
                            run_id = field_digest(
                                "hfs-community-run-v1", (cell_id, sys_id, block_id)
                            )
                            status = "completed"
                            correctness = "true"
                            if fail_sample_index is not None and sample_seq == fail_sample_index:
                                status = "failed"
                                correctness = "false"
                            dur = LOCAL_DURABILITY if sys_id == "local-nvme" else STABLE_DURABILITY
                            if corrupt_durability_system and sys_id == corrupt_durability_system and sample_seq < 10:
                                dur = LOCAL_DURABILITY if sys_id != "local-nvme" else STABLE_DURABILITY
                            obs = (not_before_epoch - 10) if (pre_seal_timestamp and sample_seq == 0) else observed_epoch
                            metrics = _build_metrics(
                                topo, sc, wk, cache, cond, sys_id, idx, p99_breach_ratio=p99_breach_ratio
                            )
                            metrics_str = ",".join(f"{k}={metrics[k]}" for k in REQUIRED_METRICS)
                            raw_bytes = f"t0-raw:{sys_id}:{topo}:{wk}:{cache}:{cond}:{rep}:{fid}".encode("utf-8")
                            parser_bytes = f"t0-parser:{sys_id}:{primary_metric}={metrics[primary_metric]}".encode("utf-8")
                            line = (
                                f"sample\t{run_id}\t{cell_id}\t{sys_id}\t{block_id}\t"
                                f"{status}\t{correctness}\t{dur}\t{obs}\t"
                                f"{raw_bytes.hex()}\t{sha256_hex(raw_bytes)}\t"
                                f"{parser_bytes.hex()}\t{sha256_hex(parser_bytes)}\t"
                                f"{metrics_str}\tv1\traw\tcanonical\n"
                            )
                            sample_records.append((run_id, line))
                            sample_seq += 1

    sample_records.sort(key=lambda item: item[0])
    header = [
        "HFS_COMMUNITY_EVIDENCE_V1\n",
        f"protocol_sha256\t{proto_sha}\n",
        f"preregistration_sha256\t{prereg_sha}\n",
        f"sealed_at\t{sealed_epoch}\n",
        f"scored_results_not_before\t{not_before_epoch}\n",
        f"observed_at\t{observed_epoch}\n",
        "repetitions\t10\n",
        f"bootstrap\t{BOOTSTRAP_SEED}\n",
        f"margin_ppm\t{PRACTICAL_MARGIN_PPM}\n",
        f"systems\t{len(SYSTEMS)}\n",
    ]
    for sys_id, role in SYSTEMS:
        header.append(f"system\t{sys_id}\t{role}\n")
    header.append(f"cells\t{len(cell_lines)}\n")
    body_parts = (
        header
        + cell_lines
        + [f"blocks\t{len(block_lines)}\n"]
        + block_lines
        + ["thresholds\t0\n", "claims\t2\n", "claim\tqualified:distributed-performance\n", "claim\tqualified:design-thresholds\n"]
        + [f"samples\t{len(sample_records)}\n"]
        + [rec[1] for rec in sample_records]
    )
    body = "".join(body_parts)
    checksum = sha256_hex(body.encode("utf-8"))
    if tamper_bundle_body:
        body = body.replace(b"t0-raw:".hex(), b"t0-mod:".hex(), 1)
    bundle_path = out_dir / "representative.bundle"
    bundle_path.write_text(body + f"bundle_sha256\t{checksum}\n", encoding="utf-8")

    return {
        "preregistration": prereg_path,
        "matrix": matrix_path,
        "bundle": bundle_path,
    }


def run_rust_benchmark_audit(
    audit_bin: pathlib.Path,
    matrix_path: pathlib.Path,
    bundle_path: pathlib.Path,
    protocol_path: pathlib.Path,
    prereg_path: pathlib.Path,
    output_path: pathlib.Path,
) -> Tuple[int, Optional[Dict[str, Any]], str]:
    proc = subprocess.run(
        [
            str(audit_bin),
            "--matrix", str(matrix_path),
            "--bundle", str(bundle_path),
            "--protocol", str(protocol_path),
            "--preregistration", str(prereg_path),
            "--output", str(output_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    parsed: Optional[Dict[str, Any]] = None
    if output_path.is_file():
        parsed = json.loads(output_path.read_text(encoding="utf-8"))
    return proc.returncode, parsed, proc.stderr.strip()


def evaluate_matrix_gate(
    matrix_path: pathlib.Path,
    bundle_path: pathlib.Path,
    protocol_path: pathlib.Path,
    prereg_path: pathlib.Path,
    audit_bin: pathlib.Path,
    output_dir: pathlib.Path,
    *,
    bootstrap_resamples: int = BOOTSTRAP_RESAMPLES,
    ci_sample_cells: Optional[int] = 18,
) -> Dict[str, Any]:
    """Run independent Rust benchmark_audit plus p99-isolation, metric completeness,
    and paired 95% bootstrap CI classification report (preserving ties/inconclusives/failures)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    audit_out = output_dir / "rust_benchmark_audit.json"
    audit_rc, audit_json, audit_stderr = run_rust_benchmark_audit(
        audit_bin, matrix_path, bundle_path, protocol_path, prereg_path, audit_out
    )

    cell_meta: Dict[str, Dict[str, Any]] = {}
    grouped: Dict[Tuple[str, str], Dict[str, float]] = {}
    healthy_p99: Dict[Tuple[str, str, str], List[int]] = {}
    repair_fg_p99: Dict[Tuple[str, str, str], List[int]] = {}
    failed_cells: List[Dict[str, str]] = []
    metric_issues: List[str] = []
    resource_acc: Dict[str, Dict[str, List[int]]] = {
        s: {m: [] for m in ("cpu_cycles_per_byte", "network_bytes_per_logical_byte", "ec_amplification", "rebuild_time_ms")}
        for s, _ in SYSTEMS
    }

    with bundle_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("cell\t"):
                c = line.rstrip("\n").split("\t")
                cell_meta[c[1]] = {
                    "cell_id": c[1],
                    "topology": c[2],
                    "storage_count": int(c[3]),
                    "workload": c[4],
                    "workload_class": c[5],
                    "cache_state": c[6],
                    "condition": c[7],
                    "direction": c[8],
                    "primary_metric": c[9],
                }
            elif line.startswith("sample\t"):
                s = line.rstrip("\n").split("\t")
                run_id, cid, sys_id, bid = s[1], s[2], s[3], s[4]
                status, correctness = s[5], s[6]
                if status != "completed" or correctness != "true":
                    failed_cells.append({
                        "run_id": run_id,
                        "cell_id": cid,
                        "system": sys_id,
                        "status": status,
                        "correctness": correctness,
                    })
                kv = {}
                for part in s[13].split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        kv[k] = int(v)
                missing = [m for m in REQUIRED_METRICS if m not in kv or kv[m] <= 0]
                if missing:
                    metric_issues.append(f"{run_id}:missing={','.join(missing)}")
                    continue
                meta = cell_meta.get(cid)
                if meta is None:
                    continue
                grouped.setdefault((cid, sys_id), {})[bid] = float(kv[meta["primary_metric"]])
                for rm in resource_acc[sys_id]:
                    resource_acc[sys_id][rm].append(kv[rm])
                if sys_id == "harnessfs-community":
                    key3 = (meta["topology"], meta["workload"], meta["cache_state"])
                    if meta["condition"] == "healthy":
                        healthy_p99.setdefault(key3, []).append(kv["latency_p99_ns"])
                    elif meta["condition"] == "repair":
                        repair_fg_p99.setdefault(key3, []).append(kv["foreground_latency_p99_under_repair_ns"])

    # Foreground p99 isolation check (<= 15% degradation under active repair)
    p99_violations: List[Dict[str, Any]] = []
    max_p99_ratio = 0.0
    for key3, rep_vals in sorted(repair_fg_p99.items()):
        base_vals = healthy_p99.get(key3, [])
        if not base_vals:
            continue
        base_med = sorted(base_vals)[len(base_vals) // 2]
        rep_max = max(rep_vals)
        ratio = float(rep_max) / float(base_med)
        if ratio > max_p99_ratio:
            max_p99_ratio = ratio
        if ratio > MAX_P99_DEGRADATION_RATIO:
            p99_violations.append({
                "topology": key3[0],
                "workload": key3[1],
                "cache_state": key3[2],
                "healthy_p99_ns": base_med,
                "repair_fg_p99_ns": rep_max,
                "degradation_ratio": round(ratio, 4),
            })

    # Select representative cells covering wins, ties (tree-walk), inconclusives
    # (git-status cold healthy), healthy & repair, cold & warm for Python CI report
    ordered_cids = sorted(cell_meta.keys())
    if ci_sample_cells is not None and len(ordered_cids) > ci_sample_cells:
        priority = [
            cid for cid in ordered_cids
            if (cell_meta[cid]["workload"] in ("tree-walk", "git-status", "git-clone", "metadata-lookup", "sequential-read")
                and cell_meta[cid]["condition"] in ("healthy", "repair"))
        ]
        selected_cids = priority[:ci_sample_cells]
    else:
        selected_cids = ordered_cids

    classifications: Dict[str, int] = {"win": 0, "loss": 0, "tie": 0, "inconclusive": 0, "failed": len(failed_cells)}
    ci_rows: List[Dict[str, Any]] = []
    for cid in selected_cids:
        meta = cell_meta[cid]
        cand_map = grouped.get((cid, "harnessfs-community"), {})
        lower = meta["direction"] == "lower"
        for comp in DISTRIBUTED_COMPETITORS:
            comp_map = grouped.get((cid, comp), {})
            common = sorted(set(cand_map.keys()) & set(comp_map.keys()))
            if not common:
                continue
            cand_vec = [cand_map[b] for b in common]
            comp_vec = [comp_map[b] for b in common]
            pt, lo, hi = paired_bootstrap_ci(
                cand_vec, comp_vec, lower, seed=BOOTSTRAP_SEED, resamples=bootstrap_resamples
            )
            label = classify_ci(lo, hi)
            classifications[label] += 1
            ci_rows.append({
                "cell_id": cid,
                "topology": meta["topology"],
                "workload": meta["workload"],
                "cache_state": meta["cache_state"],
                "condition": meta["condition"],
                "competitor": comp,
                "point_effect": round(pt, 6),
                "ci_lower": round(lo, 6),
                "ci_upper": round(hi, 6),
                "classification": label,
            })

    resource_summary = {
        sys_id: {
            m: (round(sum(vals) / float(len(vals)), 3) if vals else 0.0)
            for m, vals in mdict.items()
        }
        for sys_id, mdict in resource_acc.items()
    }

    gate_issues: List[str] = []
    if audit_rc != 0 or not (audit_json and audit_json.get("audit_pass") is True):
        gate_issues.append(f"rust_benchmark_audit_failed:rc={audit_rc}")
    if failed_cells:
        gate_issues.append(f"failed_or_incorrect_samples:{len(failed_cells)}")
    if p99_violations:
        gate_issues.append(f"foreground_p99_degradation_exceeded:{len(p99_violations)}")
    if metric_issues:
        gate_issues.append(f"missing_required_metrics:{len(metric_issues)}")

    report = {
        "schema_version": "harnessfs.perf007-ab-matrix-report.v1",
        "gate_pass": len(gate_issues) == 0,
        "gate_issues": gate_issues,
        "rust_audit_returncode": audit_rc,
        "rust_audit_stderr": audit_stderr,
        "rust_audit": audit_json,
        "local_nvme_excluded_from_distributed_wins": True,
        "max_foreground_p99_repair_ratio": round(max_p99_ratio, 4),
        "foreground_p99_limit_ratio": MAX_P99_DEGRADATION_RATIO,
        "p99_violations": p99_violations,
        "failed_cells": failed_cells,
        "classifications": classifications,
        "resource_summary": resource_summary,
        "paired_ci_rows": ci_rows,
    }
    (output_dir / "ab_matrix_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return report


def _parse_cpu_set(spec: str, max_cores: int) -> Optional[Set[int]]:
    if not isinstance(spec, str) or not spec.strip():
        return None
    out: Set[int] = set()
    for part in spec.split(","):
        tok = part.strip()
        if not tok:
            return None
        if "-" in tok:
            pieces = tok.split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                return None
            lo, hi = int(pieces[0]), int(pieces[1])
            if lo > hi or hi >= max_cores:
                return None
            for c in range(lo, hi + 1):
                if c in out:
                    return None
                out.add(c)
        else:
            if not tok.isdigit():
                return None
            c = int(tok)
            if c >= max_cores or c in out:
                return None
            out.add(c)
    return out if out else None


def check_t2_lab_qualification(
    manifest_path: Optional[pathlib.Path] = None,
    host_os: Optional[str] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Strict Tier T2 4-node 25GbE + enterprise NVMe bare-metal lab gate."""
    reasons: List[str] = []
    os_name = host_os if host_os is not None else platform.system()
    if os_name != "Linux":
        reasons.append(f"non_linux_host:{os_name}")

    if manifest_path is None:
        env_path = os.environ.get("HFS_T2_LAB_MANIFEST", "").strip()
        manifest_path = pathlib.Path(env_path) if env_path else None

    if manifest_path is None or not manifest_path.is_file():
        reasons.append("missing_HFS_T2_LAB_MANIFEST")
        return False, reasons, {"host_os": os_name, "qualified": False}

    try:
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        reasons.append(f"unreadable_manifest:{exc}")
        return False, reasons, {"host_os": os_name, "qualified": False}

    if m.get("schema_version") != "harnessfs.t2-lab-qualification.v1":
        reasons.append("invalid_schema_version")
    if m.get("execution_mode") != "bare-metal":
        reasons.append(f"non_bare_metal:{m.get('execution_mode')}")

    hosts = m.get("storage_hosts", [])
    host_ids: Set[str] = set()
    host_ips: Set[str] = set()
    if not isinstance(hosts, list) or len(hosts) < 4:
        reasons.append(f"insufficient_storage_hosts:{len(hosts) if isinstance(hosts, list) else 0}<4")
    else:
        for h in hosts:
            hid = str(h.get("id", "")).strip()
            ip_s = str(h.get("address", "")).strip()
            if not hid or hid in host_ids:
                reasons.append(f"duplicate_or_empty_host_id:{hid}")
            host_ids.add(hid)
            try:
                ip = ipaddress.ip_address(ip_s)
                if ip.is_loopback or ip.is_unspecified:
                    reasons.append(f"loopback_or_unspecified_ip:{ip_s}")
                if ip_s in host_ips:
                    reasons.append(f"duplicate_host_ip:{ip_s}")
                host_ips.add(ip_s)
            except ValueError:
                reasons.append(f"invalid_host_ip:{ip_s}")

    if int(m.get("link_speed_bps", 0)) < 25_000_000_000:
        reasons.append(f"link_below_25gbe:{m.get('link_speed_bps')}")

    nvmes = m.get("nvme_devices", [])
    if not isinstance(nvmes, list) or len(nvmes) < 4:
        reasons.append("insufficient_enterprise_nvme_devices")
    else:
        for dev in nvmes:
            wc = dev.get("write_cache")
            plp = bool(dev.get("power_loss_protection", False))
            if wc != "disabled" and not plp:
                reasons.append(f"unsafe_nvme_write_cache:{dev.get('id')}")

    pin = m.get("core_pinning", {})
    total_cores = int(pin.get("total_physical_cores", 0))
    nic_set = _parse_cpu_set(str(pin.get("nic_irq_cores", "")), total_cores)
    reactor_set = _parse_cpu_set(str(pin.get("hfsd_reactor_cores", "")), total_cores)
    wk_set = _parse_cpu_set(str(pin.get("workload_cpus", "")), total_cores)
    if not nic_set or not reactor_set or not wk_set:
        reasons.append("invalid_or_missing_core_pinning")
    elif (nic_set & reactor_set) or (nic_set & wk_set) or (reactor_set & wk_set):
        reasons.append("overlapping_nic_irq_reactor_workload_cores")

    bins = m.get("binaries", {})
    for key in ("hfsd_sha256", "hfs_sha256"):
        val = str(bins.get(key, ""))
        if len(val) != 64 or any(ch not in "0123456789abcdef" for ch in val):
            reasons.append(f"invalid_binary_digest:{key}")
    if m.get("community_4node_default_policy") != "raid5-3+1":
        reasons.append("missing_community_4node_raid5_3plus1_default")

    mounted = set(m.get("competitors_mounted", []))
    required_comp = {"local-nvme", "nfsv4.2", "beegfs", "cephfs"}
    if not required_comp.issubset(mounted):
        reasons.append(f"missing_mounted_competitors:{sorted(required_comp - mounted)}")

    qualified = len(reasons) == 0
    return qualified, reasons, {
        "host_os": os_name,
        "qualified": qualified,
        "storage_host_count": len(host_ids),
        "link_speed_bps": int(m.get("link_speed_bps", 0)),
        "nvme_device_count": len(nvmes) if isinstance(nvmes, list) else 0,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PERF-007 A/B matrix gate & T2 lab qualifier.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_t2 = sub.add_parser("check-t2-lab", help="Verify T2 4-node 25GbE bare-metal lab qualification.")
    p_t2.add_argument("--lab-manifest", default=None)

    p_gen = sub.add_parser("generate-and-audit", help="Generate T0 synthetic 1,920-cell bundle & run real benchmark_audit.")
    p_gen.add_argument("--protocol", required=True)
    p_gen.add_argument("--audit-bin", required=True)
    p_gen.add_argument("--out-dir", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "check-t2-lab":
        mp = pathlib.Path(args.lab_manifest) if args.lab_manifest else None
        ok, reasons, summary = check_t2_lab_qualification(mp)
        if not ok:
            print(
                f"PERF-007: UNQUALIFIED_ENV (T2 requires frozen 4-node 25GbE + enterprise NVMe bare-metal Linux lab; reasons={','.join(reasons)})",
                file=sys.stderr,
            )
            return 77
        print(json.dumps(summary, sort_keys=True))
        return 0

    out_dir = pathlib.Path(args.out_dir)
    arts = generate_synthetic_matrix_artifacts(out_dir, pathlib.Path(args.protocol))
    rep = evaluate_matrix_gate(
        arts["matrix"],
        arts["bundle"],
        pathlib.Path(args.protocol),
        arts["preregistration"],
        pathlib.Path(args.audit_bin),
        out_dir,
    )
    print(json.dumps({
        "gate_pass": rep["gate_pass"],
        "verified_bootstrap_cis": rep["rust_audit"]["verified_bootstrap_cis"] if rep["rust_audit"] else 0,
        "classifications": rep["classifications"],
        "max_foreground_p99_repair_ratio": rep["max_foreground_p99_repair_ratio"],
    }, sort_keys=True))
    return 0 if rep["gate_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
