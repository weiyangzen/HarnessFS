#!/usr/bin/env python3
"""Capacity, edition, and protection planner for HarnessFS clusters."""

from __future__ import annotations

import argparse
import heapq
import json
import math
from dataclasses import asdict, dataclass
from fractions import Fraction


SMALL_NODE_POLICIES: dict[int, dict[str, tuple[int, int]]] = {
    2: {"raid5": (1, 1)},
    3: {"raid5": (2, 1), "raid6": (1, 2)},
    4: {"raid5": (3, 1), "raid6": (2, 2)},
    5: {"raid5": (4, 1), "raid6": (3, 2)},
    6: {"raid5": (4, 1), "raid6": (4, 2)},
    7: {"raid5": (4, 1), "raid6": (4, 2)},
    8: {"raid5": (4, 1), "raid6": (4, 2)},
}


def policies_for_nodes(nodes: int) -> dict[str, tuple[int, int]]:
    """Return fixed-width data layouts for any cluster with at least 2 nodes."""

    if nodes < 2:
        raise ValueError("HarnessFS requires at least 2 storage nodes")
    if nodes in SMALL_NODE_POLICIES:
        return SMALL_NODE_POLICIES[nodes]
    return {"raid5": (4, 1), "raid6": (4, 2)}


@dataclass(frozen=True)
class Plan:
    nodes: int
    edition: str
    enterprise_license_required: bool
    policy: str
    repair_headroom: int
    k: int
    m: int
    stripe_width: int
    unused_failure_domains: int
    data_domain_failures_tolerated: int
    raw_tb: float
    node_capacities_tb: tuple[float, ...]
    node_devices_tb: tuple[tuple[float, ...], ...]
    free_space_target_fraction: float
    configured_free_space_tb: float
    capacity_model_scope: str
    cold_nominal_logical_tb: float
    cold_planned_logical_tb: float
    cold_layout_efficiency: float
    cold_balanced_physical_tb: float
    cold_planned_physical_tb: float
    cold_stranded_raw_tb: float
    topology_stranded_after_target_tb: float
    repair_headroom_extra_tb: float
    total_unallocated_raw_tb: float
    total_unallocated_raw_fraction: float
    hot_format: str
    hot_replicas: int
    hot_nominal_logical_tb: float
    hot_planned_logical_tb: float
    coldify_extra_raw_per_logical: float
    coldify_peak_raw_per_logical: float
    cold_repair_bound_after_one_host_tb: float | None
    cold_repair_bound_after_two_hosts_tb: float | None
    hot_repair_bound_after_one_host_tb: float | None
    hot_repair_bound_after_two_hosts_tb: float | None
    device_failure_capacity_analysis: str
    cold_post_device_loss_capacity_upper_bound_tb: float | None
    cold_plan_fits_post_device_loss_bound: bool | None
    metadata_voters: int
    external_metadata_voters: int
    metadata_voter_failures_tolerated: int
    metadata_placement_certified: bool
    caveat: str | None


def edition_for_nodes(nodes: int) -> str:
    """Return the mandatory HarnessFS product edition for storage-node count."""

    if nodes < 2:
        raise ValueError("HarnessFS requires at least 2 storage nodes")
    return "Community" if nodes <= 4 else "Enterprise"


def _max_shard_volume(capacities: tuple[float, ...], width: int) -> float:
    """Return the fractional-placement capacity for one shard position.

    For cumulative one-shard volume S, node i can carry at most min(C_i, S).
    The fixed-width layout is feasible exactly when sum(min(C_i, S)) >= w*S.
    This is exact for divisible placement and an upper bound until a finite PG
    table has been compiled and checked for load skew.
    """

    if width < 1:
        raise ValueError("stripe width must be positive")
    if any(not math.isfinite(c) or c < 0 for c in capacities):
        raise ValueError("node capacities must be finite and non-negative")
    if width > sum(c > 0 for c in capacities):
        raise ValueError("stripe width exceeds the usable node failure domains")

    ordered = sorted(capacities)
    prefix = 0.0
    first_binding = len(ordered) - width + 1
    for count, capacity in enumerate(ordered, start=1):
        prefix = math.fsum((prefix, capacity))
        if count < first_binding:
            continue
        denominator = width - len(ordered) + count
        candidate = prefix / denominator
        next_capacity = ordered[count] if count < len(ordered) else math.inf
        tolerance = 8 * math.ulp(max(abs(candidate), abs(next_capacity), 1.0))
        if candidate <= next_capacity + tolerance:
            return max(0.0, candidate)
    raise AssertionError("water-filling solver failed to find a capacity bound")


def _shard_volume_from_top(
    total: Fraction, top_descending: list[float], width: int
) -> float:
    """Solve water-filling from total capacity and only the largest w hosts."""

    unbounded_sum = Fraction(0)
    for unbounded in range(width):
        candidate = (total - unbounded_sum) / (width - unbounded)
        next_largest = Fraction.from_float(top_descending[unbounded])
        if unbounded == width - 1 or next_largest <= candidate:
            return max(0.0, float(candidate))
        unbounded_sum += next_largest
    raise AssertionError("water-filling solver failed to find a capacity bound")


def _repair_capacity_bound(
    capacities: tuple[float, ...], k: int, m: int, failures: int
) -> float | None:
    """Return a worst-survivor capacity bound for restoring the same layout.

    This first enforces decodability (failures <= m), then checks whether every
    failure set leaves enough domains and aggregate capacity. It is not a proof
    for a concrete PG table; production plans additionally require a per-PG
    repair-flow certificate.
    """

    width = k + m
    if failures < 1 or failures > len(capacities):
        raise ValueError("failure count must be within the cluster size")
    if failures > m or len(capacities) - failures < width:
        return None

    # The function is symmetric and coordinate-wise monotone. Among every
    # N-f survivor set, the N-f smallest capacities are component-wise minimal
    # after sorting, so losing the f largest hosts is the exact aggregate worst
    # case. Concrete PG placement still needs a repair-flow certificate.
    survivors = tuple(sorted(capacities)[: len(capacities) - failures])
    return _max_shard_volume(survivors, width) * k


def _device_failure_capacity_bound(
    devices: tuple[tuple[float, ...], ...], k: int, m: int
) -> float | None:
    """Return the worst COLD capacity upper bound after any one device loss.

    Losing the largest device in a node component-wise dominates losing any
    smaller local device. The remaining node capacities are evaluated through
    the stable bottom-prefix water-filling solver. This is O(N^2 log N), but it
    is an offline diagnostic for explicitly supplied multi-device topology; the
    common large-N `--per-node-tb` path has one device per node and uses the
    host-loss bound directly.
    """

    width = k + m
    capacities = tuple(math.fsum(disks) for disks in devices)

    if all(len(disks) == 1 for disks in devices):
        return _repair_capacity_bound(capacities, k, m, 1)

    worst = math.inf
    for failed_node, node_devices in enumerate(devices):
        failed_device = max(range(len(node_devices)), key=node_devices.__getitem__)
        remaining_node = math.fsum(
            capacity
            for device, capacity in enumerate(devices[failed_node])
            if device != failed_device
        )
        remaining = tuple(
            remaining_node if node == failed_node else capacity
            for node, capacity in enumerate(capacities)
        )
        if sum(capacity > 0 for capacity in remaining) < width:
            return None
        bound = _max_shard_volume(remaining, width) * k
        worst = min(worst, bound)
    return None if math.isinf(worst) else worst


def _normalize_storage(
    nodes: int,
    raw_tb: float | None,
    node_capacities_tb: tuple[float, ...] | None,
    node_devices_tb: tuple[tuple[float, ...], ...] | None,
) -> tuple[float, tuple[float, ...], tuple[tuple[float, ...], ...]]:
    if node_capacities_tb is not None and node_devices_tb is not None:
        raise ValueError("provide either node capacities or per-node devices, not both")

    if node_devices_tb is not None:
        devices = tuple(tuple(disks) for disks in node_devices_tb)
        if len(devices) != nodes:
            raise ValueError("node device-group count must equal --nodes")
        if any(not disks for disks in devices):
            raise ValueError("every storage node must contain at least one device")
        if any(
            not math.isfinite(capacity) or capacity <= 0
            for disks in devices
            for capacity in disks
        ):
            raise ValueError("every device capacity must be finite and positive")
        capacities = tuple(math.fsum(disks) for disks in devices)
    elif node_capacities_tb is not None:
        capacities = tuple(node_capacities_tb)
        if len(capacities) != nodes:
            raise ValueError("node capacity count must equal --nodes")
        if any(not math.isfinite(c) or c <= 0 for c in capacities):
            raise ValueError("every node capacity must be finite and positive")
        devices = tuple((capacity,) for capacity in capacities)
    else:
        if raw_tb is None or not math.isfinite(raw_tb) or raw_tb <= 0:
            raise ValueError("raw capacity must be finite and positive")
        capacities = (raw_tb / nodes,) * nodes
        devices = tuple((capacity,) for capacity in capacities)

    capacity_sum = sum(capacities)
    if raw_tb is not None and not math.isclose(raw_tb, capacity_sum, rel_tol=1e-9):
        raise ValueError("raw capacity conflicts with the sum of device capacities")
    return capacity_sum, capacities, devices


def _select_metadata_voters(nodes: int, requested: int | None) -> int:
    voters = requested if requested is not None else (2 if nodes == 2 else 3 if nodes <= 4 else 5)
    allowed = {2, 3} if nodes == 2 else {3} if nodes <= 4 else {3, 5}
    if voters not in allowed:
        choices = ", ".join(str(choice) for choice in sorted(allowed))
        raise ValueError(f"{nodes} storage nodes support metadata voter count: {choices}")
    return voters


def make_plan(
    nodes: int,
    raw_tb: float | None,
    policy: str,
    reserve: float = 0.20,
    *,
    node_capacities_tb: tuple[float, ...] | None = None,
    node_devices_tb: tuple[tuple[float, ...], ...] | None = None,
    layout: tuple[int, int] | None = None,
    repair_headroom: int = 0,
    metadata_voters: int | None = None,
) -> Plan:
    edition = edition_for_nodes(nodes)
    if policy not in ("raid5", "raid6"):
        raise ValueError("policy must be 'raid5' or 'raid6'")
    policies = policies_for_nodes(nodes)
    if layout is None and policy not in policies:
        raise ValueError(f"policy {policy!r} is unavailable with {nodes} nodes")
    if not math.isfinite(reserve) or not 0 <= reserve < 1:
        raise ValueError("free-space target must be finite and in [0, 1)")
    if repair_headroom not in (0, 1, 2):
        raise ValueError("repair headroom must be 0, 1, or 2 failure domains")

    policy_parity = 1 if policy == "raid5" else 2
    if layout is not None and layout[1] != policy_parity:
        raise ValueError("explicit layout parity must match the selected policy")

    raw, capacities, devices = _normalize_storage(
        nodes, raw_tb, node_capacities_tb, node_devices_tb
    )

    if layout is not None:
        k, m = layout
    else:
        base_k, m = policies[policy]
        k = min(base_k, nodes - m - repair_headroom)
    if k < 1 or k > 4 or m not in (1, 2) or k + m > nodes:
        raise ValueError("layout must have 1 <= k <= 4, m in {1,2}, and k+m <= nodes")
    if repair_headroom > m:
        raise ValueError(
            f"repair headroom {repair_headroom} exceeds data failure tolerance m={m}; "
            "planned drains require a separate maintenance policy"
        )

    width = k + m
    if nodes - width < repair_headroom:
        raise ValueError("requested repair headroom does not fit the selected layout")

    cold_shard_volume = _max_shard_volume(capacities, width)
    cold_balanced_physical = cold_shard_volume * width
    cold_nominal = cold_shard_volume * k

    target_capacities = tuple(capacity * (1 - reserve) for capacity in capacities)
    target_cold_shard_volume = _max_shard_volume(target_capacities, width)
    target_cold_physical = target_cold_shard_volume * width
    target_cold_logical = target_cold_shard_volume * k

    repair_one = _repair_capacity_bound(capacities, k, m, 1)
    repair_two = _repair_capacity_bound(capacities, k, m, 2) if nodes >= 3 else None
    required_repair = repair_two if repair_headroom == 2 else repair_one if repair_headroom == 1 else None
    if repair_headroom and required_repair is None:
        raise ValueError("requested in-place repair is impossible for this layout")
    cold_planned = min(target_cold_logical, required_repair) if required_repair is not None else target_cold_logical
    cold_planned_physical = cold_planned * width / k

    hot_replicas = m + 1
    hot_nominal = _max_shard_volume(capacities, hot_replicas)
    hot_target = _max_shard_volume(target_capacities, hot_replicas)
    hot_repair_one = _repair_capacity_bound(capacities, 1, hot_replicas - 1, 1)
    hot_repair_two = (
        _repair_capacity_bound(capacities, 1, hot_replicas - 1, 2)
        if nodes >= 3
        else None
    )
    required_hot_repair = (
        hot_repair_two
        if repair_headroom == 2
        else hot_repair_one
        if repair_headroom == 1
        else None
    )
    hot_planned = (
        min(hot_target, required_hot_repair)
        if required_hot_repair is not None
        else hot_target
    )

    configured_free_space = reserve * raw
    topology_stranded_after_target = max(0.0, sum(target_capacities) - target_cold_physical)
    repair_headroom_extra = max(0.0, target_cold_physical - cold_planned_physical)
    total_unallocated = max(0.0, raw - cold_planned_physical)
    cold_raw_per_logical = width / k
    post_device_loss_bound = _device_failure_capacity_bound(devices, k, m)
    cold_fits_device_bound = (
        post_device_loss_bound is not None
        and cold_planned <= post_device_loss_bound + 1e-9
    )

    voters = _select_metadata_voters(nodes, metadata_voters)
    metadata_tolerance = (voters - 1) // 2

    caveats: list[str] = []
    if nodes == 2 and voters == 2:
        caveats.append(
            "Two storage nodes need an independent third metadata voter for one-node service HA."
        )
    if nodes == width:
        caveats.append(
            "No spare host remains for full-layout repair until a host returns or is replaced."
        )
    if m == 2 and metadata_tolerance < 2:
        caveats.append(
            "Data tolerates two host losses, but metadata quorum does not tolerate two voter losses."
        )
    if repair_headroom == 0 and (repair_one is None or cold_planned > repair_one):
        caveats.append(
            "The COLD endpoint survives one data-domain loss but cannot fully repair in place at this fill level."
        )
    if repair_headroom == 0 and (
        hot_repair_one is None or hot_planned > hot_repair_one
    ):
        caveats.append(
            "The HOT endpoint survives one data-domain loss but cannot fully repair in place at this fill level."
        )
    if not cold_fits_device_bound:
        caveats.append(
            "The COLD planned endpoint exceeds the post-device-loss full-width capacity upper bound; device-loss self-heal is not claimed."
        )
    caveats.append(
        "Metadata voter tolerance is count-only until independent voter placement is certified."
    )
    caveats.append(
        "COLD-only and HOT-only values are endpoints; mixed workloads are admitted by measured physical bytes."
    )

    return Plan(
        nodes=nodes,
        edition=edition,
        enterprise_license_required=nodes >= 5,
        policy=policy,
        repair_headroom=repair_headroom,
        k=k,
        m=m,
        stripe_width=width,
        unused_failure_domains=nodes - width,
        data_domain_failures_tolerated=m,
        raw_tb=raw,
        node_capacities_tb=capacities,
        node_devices_tb=devices,
        free_space_target_fraction=reserve,
        configured_free_space_tb=configured_free_space,
        capacity_model_scope="separate fully-COLD and fully-HOT endpoints",
        cold_nominal_logical_tb=cold_nominal,
        cold_planned_logical_tb=cold_planned,
        cold_layout_efficiency=cold_nominal / raw,
        cold_balanced_physical_tb=cold_balanced_physical,
        cold_planned_physical_tb=cold_planned_physical,
        cold_stranded_raw_tb=raw - cold_balanced_physical,
        topology_stranded_after_target_tb=topology_stranded_after_target,
        repair_headroom_extra_tb=repair_headroom_extra,
        total_unallocated_raw_tb=total_unallocated,
        total_unallocated_raw_fraction=total_unallocated / raw,
        hot_format=f"REP{hot_replicas}",
        hot_replicas=hot_replicas,
        hot_nominal_logical_tb=hot_nominal,
        hot_planned_logical_tb=hot_planned,
        coldify_extra_raw_per_logical=0.0 if k == 1 else cold_raw_per_logical,
        coldify_peak_raw_per_logical=float(hot_replicas) if k == 1 else hot_replicas + cold_raw_per_logical,
        cold_repair_bound_after_one_host_tb=repair_one,
        cold_repair_bound_after_two_hosts_tb=repair_two,
        hot_repair_bound_after_one_host_tb=hot_repair_one,
        hot_repair_bound_after_two_hosts_tb=hot_repair_two,
        device_failure_capacity_analysis="aggregate upper bound; concrete repair flow not certified",
        cold_post_device_loss_capacity_upper_bound_tb=post_device_loss_bound,
        cold_plan_fits_post_device_loss_bound=cold_fits_device_bound,
        metadata_voters=voters,
        external_metadata_voters=max(0, voters - nodes),
        metadata_voter_failures_tolerated=metadata_tolerance,
        metadata_placement_certified=False,
        caveat=" ".join(caveats) or None,
    )


def parse_capacities(value: str) -> tuple[tuple[float, ...], ...]:
    """Parse nodes separated by commas and devices in one node by plus signs."""

    try:
        nodes = tuple(
            tuple(float(disk) for disk in node.split("+"))
            for node in value.split(",")
        )
    except ValueError as exc:
        raise argparse.ArgumentTypeError("capacities must look like 3,3+3,6,3") from exc
    if any(not disks for disks in nodes) or any(
        not math.isfinite(capacity) or capacity <= 0
        for disks in nodes
        for capacity in disks
    ):
        raise argparse.ArgumentTypeError("capacities must be finite and positive")
    return nodes


def parse_layout(value: str) -> tuple[int, int]:
    try:
        k_text, m_text = value.split("+", 1)
        return int(k_text), int(m_text)
    except (ValueError, TypeError) as exc:
        raise argparse.ArgumentTypeError("layout must look like 4+1 or 4+2") from exc


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--nodes", type=int, required=True)
    capacity = p.add_mutually_exclusive_group(required=True)
    capacity.add_argument(
        "--raw-tb",
        type=float,
        help="aggregate raw TB, distributed equally across the storage nodes",
    )
    capacity.add_argument(
        "--node-tb",
        type=parse_capacities,
        help="arbitrary per-device TB; comma separates nodes and '+' separates local disks",
    )
    capacity.add_argument(
        "--per-node-tb",
        type=float,
        help="one equal raw-TB value repeated for every storage node; useful at large N",
    )
    p.add_argument("--policy", choices=("raid5", "raid6"), default="raid6")
    p.add_argument("--layout", type=parse_layout, help="expert fixed COLD layout such as 4+2")
    p.add_argument(
        "--repair-headroom",
        type=int,
        choices=(0, 1, 2),
        default=0,
        help="reserve hosts and capacity to restore protection after simultaneous host failures",
    )
    p.add_argument(
        "--reserve",
        type=float,
        default=0.20,
        help="per-node ordinary-write free-space target; does not create a spare host",
    )
    p.add_argument(
        "--metadata-voters",
        type=int,
        choices=(2, 3, 5),
        help="override the topology default (2/3/5 voters depending on node count)",
    )
    p.add_argument("--json", action="store_true")
    return p


def _layout_label(plan: Plan) -> str:
    return plan.hot_format if plan.k == 1 else f"{plan.k}+{plan.m}"


def _capacity_summary(capacities: tuple[float, ...]) -> str:
    if len(capacities) <= 16:
        return str(capacities)
    ordered = sorted(capacities)
    return (
        f"{len(capacities)} hosts; min={ordered[0]:.2f}, "
        f"median={ordered[len(ordered) // 2]:.2f}, max={ordered[-1]:.2f} TB"
    )


def main() -> int:
    args = parser().parse_args()
    try:
        plan = make_plan(
            args.nodes,
            args.raw_tb if args.per_node_tb is None else args.per_node_tb * args.nodes,
            args.policy,
            args.reserve,
            node_devices_tb=args.node_tb,
            layout=args.layout,
            repair_headroom=args.repair_headroom,
            metadata_voters=args.metadata_voters,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    if args.json:
        print(json.dumps(asdict(plan), indent=2, sort_keys=True))
        return 0

    print(
        f"HarnessFS {plan.edition}: {plan.policy}, COLD {_layout_label(plan)}, "
        f"{plan.nodes} storage nodes"
    )
    if plan.enterprise_license_required:
        print("License: Enterprise entitlement required (5 or more storage nodes)")
    else:
        print("License: Community entitlement (2-4 storage nodes)")
    print(f"Raw: {plan.raw_tb:.2f} TB across {_capacity_summary(plan.node_capacities_tb)}")
    print(
        "COLD-only steady ceiling: "
        f"{plan.cold_nominal_logical_tb:.2f} TB logical "
        f"({plan.cold_layout_efficiency:.1%} of raw)"
    )
    print(f"COLD-only planned ceiling: {plan.cold_planned_logical_tb:.2f} TB logical")
    print(
        f"HOT-only endpoint: {plan.hot_format}, "
        f"{plan.hot_nominal_logical_tb:.2f} TB steady / "
        f"{plan.hot_planned_logical_tb:.2f} TB planned"
    )
    print(
        f"Configured aggregate free-space target: {plan.configured_free_space_tb:.2f} TB raw "
        f"({plan.free_space_target_fraction:.0%} per-device policy; map not certified)"
    )
    print(f"Topology-stranded after target: {plan.topology_stranded_after_target_tb:.2f} TB raw")
    print(f"Additional failure headroom: {plan.repair_headroom_extra_tb:.2f} TB raw")
    print(
        f"Total raw outside the COLD plan: {plan.total_unallocated_raw_tb:.2f} TB "
        f"({plan.total_unallocated_raw_fraction:.1%})"
    )
    print(f"Unused host failure domains per COLD stripe: {plan.unused_failure_domains}")
    one = (
        "no"
        if plan.cold_repair_bound_after_one_host_tb is None
        else f"planning bound {plan.cold_repair_bound_after_one_host_tb:.2f} TB logical"
    )
    two = (
        "no"
        if plan.cold_repair_bound_after_two_hosts_tb is None
        else f"planning bound {plan.cold_repair_bound_after_two_hosts_tb:.2f} TB logical"
    )
    device = (
        "no full-width destination"
        if plan.cold_post_device_loss_capacity_upper_bound_tb is None
        else f"upper bound {plan.cold_post_device_loss_capacity_upper_bound_tb:.2f} TB logical"
    )
    print(f"COLD full-layout repair after one host loss: {one}")
    print(f"COLD full-layout repair after two host losses: {two}")
    fit = (
        "yes"
        if plan.cold_plan_fits_post_device_loss_bound
        else "no"
        if plan.cold_plan_fits_post_device_loss_bound is False
        else "not applicable"
    )
    print(f"Post-device-loss full-width COLD capacity: {device}; plan fits bound: {fit}")
    print(f"Device analysis: {plan.device_failure_capacity_analysis}")
    if plan.coldify_extra_raw_per_logical:
        print(
            "Coldification staging per 1 TB logical: "
            f"+{plan.coldify_extra_raw_per_logical:.2f} TB raw, "
            f"{plan.coldify_peak_raw_per_logical:.2f} TB peak including old {plan.hot_format}"
        )
    else:
        print(f"Coldification: not required; this topology uses {plan.hot_format}")
    print(
        "Metadata: "
        f"{plan.metadata_voters} voters "
        f"({plan.external_metadata_voters} external), "
        f"count tolerates {plan.metadata_voter_failures_tolerated} voter failure(s); "
        f"placement certified: {'yes' if plan.metadata_placement_certified else 'no'}"
    )
    if plan.caveat:
        print(f"Caveat: {plan.caveat}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
