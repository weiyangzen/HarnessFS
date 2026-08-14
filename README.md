# HarnessFS

HarnessFS is a compact, failure-aware distributed filesystem for CPU-heavy
harness clusters. It targets two or more Ubuntu storage nodes with mixed local
storage layouts: one NVMe, two NVMe devices, or many U.2 devices per node.

Its product direction has three measurable priorities:

- extreme performance for immutable inputs, local Git mirrors, checkout/build
  trees, datasets, checkpoints, logs, and artifact publication;
- simple operation: one daemon, one CLI, plan-first destructive actions, and no
  external database or service fleet;
- public, reproducible, apples-to-apples measurements against named competitor
  versions instead of unqualified benchmark claims.

The product goal is deliberately narrow:

- one shared Linux namespace;
- node-level RAID5/RAID6-style erasure coding;
- strong namespace consistency and atomic publication;
- low-latency reads and single-writer files;
- automatic scrub, repair, replacement, and safe rolling upgrades;
- one daemon executable and one CLI;
- local Git mirrors and local build trees remain first-class fast paths.

The design is specified in the
[HarnessFS design specification](Docs/HarnessFS_Design_Specification.md).
Execution is split into two phase blueprints:

- [Community blueprint](Docs/HarnessFS_Community_Blueprint.md) — the open-source
  `2-4` storage-node product and complete shared core;
- [Enterprise blueprint](Docs/HarnessFS_Enterprise_Blueprint.md) — the
  closed-source strict increment for the release's signed
  `5..N_validated` storage-node range, mandatory governance/security, and
  optional advanced integrations.

Only one phase blueprint is the authoritative execution checklist at a time.
Community executes first; Enterprise remains sealed until the Community release
has been Master-accepted and its capability, validation, security, format, and
benchmark manifests pass the phase-promotion gate.

Every execution-checklist item is review-bounded: its complete hand-written
changed-line lineage is strictly below 5,000 lines (maximum 4,999), with no
waiver. Both additions and deletions count, and generated or vendored content is
excluded only with reproducible provenance. The item's authorized executor and
a distinct acceptance-side auditor calculate this independently; the normative
size, evidence, language, and FFI rules live
in the [design specification](Docs/HarnessFS_Design_Specification.md).

HarnessFS product data and control paths use C++20. C11 is limited to stable
ABIs, third-party C libraries, and thin kernel/syscall shims. Rust is reserved
for memory-safe entitlement, RBAC, and audit cores and for isolated model,
validator, benchmark, and controller tools. Product Rust cores link statically
or through a controlled, versioned C ABI into the existing `hfsd`/`hfs` shape;
isolated tools remain non-product tooling, and neither category adds a daemon.
The existing Python planner remains a bootstrap/reference tool rather than an
expansion of the future product stack.

Capacity and policy rules are executable through `tools/hfs_plan.py` and
covered by unit tests.

The public [Community quickstart](Docs/quickstart/community.md) is the release
path from offline package verification through a two-node bootstrap, mount,
and a checksum-verified durable file. It uses only `hfs`, `hfsd`, and ordinary
Ubuntu tools; no external database or orchestrator is part of the procedure.

HarnessFS is capacity-agnostic. Every storage node may contribute arbitrary
NVMe/U.2 device sizes and counts; the planner derives protected capacity from
the actual per-device topology rather than a fixed cluster-size example.

## Editions

The storage-node boundary is a product invariant, enforced at join and voter
commit time:

| Storage nodes | Edition and source | Product scope |
|---:|---|---|
| `2-4` | Community, open source | Complete shared core: namespace correctness, protection, HA, scrub/repair, snapshots, backup/restore, upgrade, CLI, and observability |
| `5..N_validated` | Enterprise, closed-source delta | Every accepted Community capability, plus scale-out, fleet governance, mandatory RBAC/two-person approval/tamper-evident audit, and optional advanced security profiles; entitlement required |

The Enterprise edition category begins at five storage nodes, but each signed
release freezes its own `N_validated >= 5` maximum. It admits every supported
size through that ceiling and rejects `N_validated+1` before membership, device
formatting, placement, or entitlement consumption. Raising the ceiling requires
a newly validated release; arbitrary-`N` planner output cannot raise it.

Enterprise is a strict functional, performance, security, and validation
superset of Community. It reuses the accepted Community core rather than
forking or weakening it. A Community capability cannot disappear behind an
Enterprise entitlement, and changes to shared code must continue to pass the
complete Community gate set.

Clients and persistent metadata-only witnesses do not count as storage nodes.
Changing a node into a storage node does count. Adding a fifth storage node is
plan-only until an offline-verifiable Enterprise entitlement has been accepted
by metadata quorum; a later license-server outage never takes a healthy mounted
cluster offline.

## Product Shape

```text
                         one /hfs namespace
                                |
                 C++20 low-level FUSE client
                                |
              metadata Raft + direct data RPCs
                                |
        +----------+------------+-----------+
        |          |                        |
      hfsd       hfsd        ...          hfsd       N >= 2 nodes
   meta+store  meta+store                meta+store
       disks      disks                    disks
```

`hfsd` is the only long-running executable. Server mode, mount mode, and the
optional mount supervisor may be isolated OS processes of that same executable;
they are not separately deployed products. The `hfs` CLI uses the same control
library. A node may hold multiple disks, but placement never treats two disks
in the same node as independent failure domains.

## Default Policies

HarnessFS exposes intent rather than raw `k+m` arithmetic:

```text
raid5     HOT=REP2; COLD has one parity shard, width capped at five nodes
raid6     HOT=REP3; COLD has two parity shards, width capped at six nodes
```

On two nodes raid5 is explicit REP2; raid6 is unavailable. On three nodes the
raid6 layout is explicit REP3. The planner reports separate fully-COLD and
fully-HOT capacity endpoints. A live mixed namespace is admitted by actual raw
bytes, including staging generations and metadata overhead; it never inherits
one fictional universal "usable" number.

The small-cluster policy table is normative in the
[design specification](Docs/HarnessFS_Design_Specification.md). At seven nodes
and beyond, COLD width stays capped at `4+1` or `4+2`, while PGs rotate across
all nodes. Capacity and throughput can therefore scale without increasing
per-I/O fanout.

The planner accepts any positive node count so topology and capacity can be
explored before deployment. That is not proof that the corresponding runtime,
entitlement, failure behavior, or performance has been implemented or
validated. In particular, a `5+`-node Enterprise plan is planning output only
until the Enterprise phase and its release gates are accepted.

```bash
# Community capacity model.
python3 tools/hfs_plan.py --nodes 4 --raw-tb 18 --policy raid6

# Enterprise capacity model only; '+' means multiple devices in one host.
python3 tools/hfs_plan.py --nodes 8 \
  --node-tb 1.92,3.84+3.84,7.68,1.92,3.84,7.68+7.68,1.92,3.84 \
  --policy raid6 --repair-headroom 1

# Large-N planning does not certify a runnable 64-node release.
python3 tools/hfs_plan.py --nodes 64 --per-node-tb 15.36 --policy raid6
```

## Performance Evidence

Every published performance claim must come from a reproducible A/B matrix on
the same hardware, kernel, network, dataset, durability policy, cache state,
and disclosed tuning. Results name exact HarnessFS and competitor versions and
publish the commands, raw samples, and run logs together with throughput,
p50/p95/p99 latency, CPU, network bytes, write amplification, rebuild time, and
foreground latency during repair. Cold and warm runs are reported separately;
failed thresholds and regressions block acceptance instead of being omitted.
The comparison method and evidence remain public even when the Enterprise
implementation delta is not.

## UX Sketch

```bash
# First node. The plan is read-only until explicitly applied.
sudo hfs init --name harness --advertise 10.42.0.11 \
  --disk /dev/nvme1n1 --policy raid6

# Storage nodes 2-4 use a short-lived, cluster-bound join token in Community.
sudo hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1

# A net fifth storage node is Enterprise-only and remains plan-first.
sudo hfs license install ./harnessfs-enterprise.jwt --plan
sudo hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1 --plan

sudo hfs mount /hfs
hfs status
hfs policy set /hfs/scratch raid5
hfs policy set /hfs/artifacts raid6
hfs backup create s3://offsite/harnessfs --incremental --plan
hfs restore verify s3://offsite/harnessfs/snap-... --plan

# Replacement is explicit and identity-safe.
hfs disk replace node-3/disk-1 /dev/nvme2n1 --plan
hfs disk replace node-3/disk-1 /dev/nvme2n1 --apply
```

No command selects or formats an unlisted disk. Destructive operations print
the device model, serial, capacity, current signatures, expected data movement,
and a one-time confirmation phrase.

## Non-Goals

Version 1 is not a general-purpose multi-datacenter filesystem. One namespace
Raft group keeps atomic directory operations simple; high-rate physical locator
journals are partitioned by PG, so namespace-mutation throughput rather than
payload placement is the first practical scale limit. It does not
promise simultaneous writers to one file, coherent cross-host shared `mmap`,
offline writes during a partition, arbitrary metadata sharding, or S3 APIs.
Those omissions are what keep the design understandable and fast.
