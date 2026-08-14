# HarnessFS Community benchmark protocol v1

This directory is the immutable preregistration surface for scored Community
benchmark results. `community-preregistration.v1.json` freezes the complete
matrix and every comparison rule. `community-run-preregistration.v1.schema.json`
requires each release to fill every concrete core, tool, adapter, environment,
dataset, argv, and schedule pin before sealing its run manifest. The protocol
seal binds the master and all schema bytes before the first allowed scored-result
timestamp. A release may copy these files, but must not rewrite them after a
sample has been observed. A changed protocol is a new version and a new seal.

## Seal and time order

The bytewise SHA-256 digests of the manifest and both schemas are calculated
first. The seal then records those digests, `sealed_at`, and
`scored_results_not_before`, in that order. Both timestamps use canonical UTC
`YYYY-MM-DDTHH:MM:SSZ`; `sealed_at` must be strictly earlier than
`scored_results_not_before`. Every scored sample carries the manifest digest
and an `observed_at` at or after `scored_results_not_before`. A digest mismatch,
an earlier sample, a non-canonical timestamp, or an attempt to reseal is a hard
failure. Diagnostic runs may predate the seal only when they are permanently
marked unscored and never enter a rank, confidence interval, gate, or claim.

## Required cells and repetitions

The required cell set is the exact Cartesian product, in UTF-8 bytewise sorted
axis order, of the two-, three-, and four-storage-node topologies, five systems,
sixteen workloads, two cache states, and four conditions in the manifest: 1,920
cells. There are no implicit filters. Topology ID and storage count are stable
identity fields. The cell ID is SHA-256 over all versioned length-prefixed
identity fields; display names and schedule position are not identity inputs.

Each microbenchmark cell runs in seven independently reset blocks. Each real
Git, archive, build, publication, or dataset cell runs in ten independently
reset repetitions. For failure, repair, and scrub conditions, these minima are
superseded by every storage identity in each topology—two, three, and four,
respectively—with five independently reset repetitions per identity. The nine
topology-scoped identities satisfy the at-least-five-distinct-identity gate. The
runner sorts stable run identities before applying
the specified SplitMix64/Fisher-Yates shuffle separately to each block. Thus
input enumeration cannot bias order, while a seed reproduces it exactly.

Every cell first performs one identically configured warm-up whose outcome is
retained but never scored. The outlier rule is `none`: no finite sample is
automatically discarded. Warm-up failure, a nonfinite sample, or any post-result
rule change makes the release gate incomplete.

All 1,920 cells and all required repetitions are release gates. A missing
adapter, unavailable competitor, failed or timed-out run, missing metric,
unrecorded exclusion, or incomplete failure identity remains public evidence
and makes the matrix incomplete. It is never silently dropped or replaced.
The sole omission disposition in v1 is `incomplete_release_gate`; no imputation,
best-run substitution, or post-observation retry selection is permitted.

## Fairness and durability equivalence

The four distributed systems receive the same frozen CPU set, NUMA nodes,
memory ceiling, media devices and fill level, kernel, NIC/link/MTU, topology,
client/server counts, mount and protection settings, queue depth, cache-reset
operation, dataset bytes/digest, tool versions, workload argv, seed, and fault
schedule. Local NVMe is a labeled single-host hardware ceiling and is excluded
from distributed competitive wins.
The lease model enforces the per-run ceiling and forbids oversubscription.
Timeout starts when a durable `running` transition is written. A runner restart
replays the digest-chained journal and times out expired leases rather than
granting additional capacity.

A ranked acknowledged-write comparison additionally requires an exact match on
acknowledgement point, flush primitive, stable-media guarantee, protection
layout, tolerated failures, degraded-write policy, and client/server write-cache
policy. The baseline is `commit_after_all_required_members_stable`, with every
layout member acknowledging an `fsync`/FUA-equivalent stable-media write. A
different mode is retained as `diagnostic_non_equivalent` and is excluded from
all ranks, composites, confidence-bound wins, Design §6 gates, and edition
claims. Labels such as “sync” are not proof of equivalence.

## Metrics, thresholds, and competitive oracle

Every completed run retains raw parser input and publishes completion time or
throughput, p50/p95/p99 latency, CPU time, peak RSS, network bytes per logical
byte, EC amplification, rebuild time, and correctness/error outcome. No summary
can exist without its samples. The manifest freezes the Design §6 latency and
throughput thresholds; a result is evaluated against the threshold applicable
to its workload and environment, never a threshold selected after measurement.

Competitive conclusions use paired same-block samples and a deterministic 95%
bootstrap interval for the signed relative effect, where positive always favors
HarnessFS after applying the metric direction. Correctness, matrix completion,
equivalence, and required metrics are checked first. With practical margin
`m = 0.05`: lower CI greater than `m` is `harnessfs_superior`; upper CI less than `-m`
is `harnessfs_regression`; an interval wholly within `[-m,m]` is `tie`; every
boundary-touching or boundary-crossing interval is `inconclusive`. Failed and
ineligible evidence is published but cannot produce a competitive conclusion.

Release admission also freezes the real-workload geometric mean of competitor
elapsed time over HarnessFS elapsed time. Its paired 95% lower bound is at least
1.10 for NFSv4.2 and 1.00 for BeeGFS and CephFS; each distributed competitor has
at least one real-workload lower bound of 1.15, and no real workload may fall
below 0.80 of the fastest correctness-equivalent distributed competitor.

The Community targets are gates, not unqualified product claims. Results must
also retain the declared hardware, kernel, load, cache, and fault context.
