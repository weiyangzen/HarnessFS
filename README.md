# HarnessFS

HarnessFS is a compact, failure-aware distributed filesystem for CPU-heavy
harness clusters. It targets two or more Ubuntu storage nodes with mixed local
storage layouts: one NVMe, two NVMe devices, or many U.2 devices per node.

The product goal is deliberately narrow:

- one shared Linux namespace;
- node-level RAID5/RAID6-style erasure coding;
- strong namespace consistency and atomic publication;
- low-latency reads and single-writer files;
- automatic scrub, repair, replacement, and safe rolling upgrades;
- one daemon executable, one CLI, and no external database;
- local Git mirrors and local build trees remain first-class fast paths.

The design is specified in [DESIGN.md](DESIGN.md). Capacity and policy rules
are executable through `tools/hfs_plan.py` and covered by unit tests.

HarnessFS is capacity-agnostic. Every storage node may contribute arbitrary
NVMe/U.2 device sizes and counts; the planner derives protected capacity from
the actual per-device topology rather than a fixed cluster-size example.

## Editions

The storage-node boundary is a product invariant, enforced at join and voter
commit time:

| Storage nodes | Edition | Protection and HA features |
|---:|---|---|
| `2-4` | HarnessFS Community | Complete; no artificial feature reduction |
| `5+` | HarnessFS Enterprise | Enterprise entitlement required |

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

The small-cluster policy table is normative in `DESIGN.md`; at seven nodes and
beyond, COLD width stays capped at `4+1` or `4+2`, while PGs rotate across all
nodes. Capacity and throughput therefore scale without increasing per-I/O
fanout. The planner emits the result for any node count:

```bash
python3 tools/hfs_plan.py --nodes 6 --raw-tb 18 --policy raid6

# Arbitrary disk sizes and counts; '+' means multiple devices in one host.
python3 tools/hfs_plan.py --nodes 8 \
  --node-tb 1.92,3.84+3.84,7.68,1.92,3.84,7.68+7.68,1.92,3.84 \
  --policy raid6 --repair-headroom 1

# Equal-capacity large topology without spelling out every node.
python3 tools/hfs_plan.py --nodes 64 --per-node-tb 15.36 --policy raid6
```

## UX Sketch

```bash
# First node. The plan is read-only until explicitly applied.
sudo hfs init --name harness --advertise 10.42.0.11 \
  --disk /dev/nvme1n1 --policy raid6

# Other nodes use a short-lived, cluster-bound join token.
sudo hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1

# Joining storage node 5 or later requires Enterprise entitlement.
sudo hfs license install ./harnessfs-enterprise.jwt --plan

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
