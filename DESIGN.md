# HarnessFS Design Specification

Status: architecture baseline for implementation and failure testing.

## 1. Contract

HarnessFS provides a single Linux namespace across two or more Ubuntu storage
nodes. It is
optimized for distributed harness workloads: immutable inputs, local Git
mirrors, local checkout/build directories, shared datasets, checkpoints, logs,
and published artifacts.

Neither capacity nor cluster size is a product constant. Each node may expose
arbitrary sizes and counts of NVMe/U.2 targets; every calculation and admission
decision uses the discovered per-device topology. Two storage nodes is the only
minimum. Fixed `4+1`/`4+2` record width and rotating PG placement keep request
fanout bounded as node count grows.

The semantic contract is:

- linearizable namespace mutations;
- atomic `rename`, `link`, `unlink`, and committed file-version replacement;
- single writer per file, enforced by an epoch-fenced exclusive write lease;
- other clients see the last committed version until `fsync` or close publishes
  the next version;
- immutable data extents plus copy-on-write manifests;
- end-to-end checksums and automatic repair when enough shards remain;
- CP behavior: a minority partition never becomes independently writable;
- no publication through an under-policy PG/device set; unrelated writes may
  use a certified healthy placement only after its admission proof reserves all
  urgent-repair bytes. A violated cluster-wide reserve invariant freezes every
  user-data publication;
- reads may continue through declared failures if metadata quorum and at least
  one valid HOT replica or `k` valid COLD shards remain.

A publication is admitted only after durable receipts from every required
member of its chosen layout: both REP2 copies, all three REP3 copies, or all
`k+m` COLD shards. Otherwise it blocks or fails before committing a manifest.

HarnessFS does not claim fully coherent cross-host shared `mmap`. A second
writer waits, or receives `EWOULDBLOCK` in nonblocking mode. Advisory locks are
session-scoped and recovered during a bounded failover grace period.

## 2. Small Architecture

There are only three artifacts:

```text
hfsd       C++20 executable: server, metadata voter/learner, mount modes
hfs        CLI linked to the same control library
hfs.ko     optional future kernel fast path; not part of version 1
```

Every storage node runs server-mode `hfsd`. The cluster has two voters only in
non-HA two-storage-node mode, or three/five voters on independent persistent
failure domains. A metadata-only witness may run outside the storage set. The
client mount and its optional supervisor are isolated processes of the same
`hfsd` executable. These modes are not separately operated products.

No etcd, ZooKeeper, PostgreSQL, JVM, Kubernetes, or external object store is
required. Version 1 keeps namespace/inode MVCC in one Raft group so rename stays
single-transaction. High-rate physical locator ownership is partitioned by PG
among storage-hosted micro-Raft groups; common placement is derivable, so these
groups journal only sealed generation changes and exceptions. They are modes of
the same binary and control protocol, not an external service fleet.

Suggested implementation components:

- NuRaft or another reviewed and pinned C++ Raft library, qualified by crash,
  persistence, membership-change, snapshot, and model-based tests;
- RocksDB as the materialized metadata state machine;
- ISA-L Reed-Solomon and CRC primitives, with a portable fallback;
- BLAKE3 for extent and manifest identity/integrity;
- liburing for disk and TCP submission;
- libfuse3 low-level API for the Ubuntu client.

All on-disk and wire formats are versioned independently of the process binary.

HarnessFS is the product and protocol name. It neither embeds BeeGFS nor keeps
BeeGFS-compatible formats, services, licenses, or operational dependencies.

### 2.1 Editions and Hard Limits

HarnessFS ships with one data format and one correctness implementation:

| Storage nodes | Required edition | Runtime rule |
|---:|---|---|
| `2-4` | Community | all protection, HA, scrub, snapshot, and recovery features available |
| `5+` | Enterprise | quorum must validate an Enterprise entitlement before admitting expansion |

Mounted clients and persistent metadata-only witnesses are not storage nodes.
A role change that begins accepting shards counts as a storage-node join. The
license decision is committed through Raft and evaluated from signed offline
claims; expiration or a license-service outage never unmounts an already valid
cluster. An invalid entitlement blocks expansion beyond four, not reads,
repair, evacuation, backup, or shrinking an existing cluster.

Enterprise entitlement renewal controls only future expansion. An existing
five-or-more-node cluster whose entitlement later expires remains readable,
repairable, backup-capable, and writable at its current membership. Rejoining
the same fenced node identity and replacing a failed device or node one-for-one
are continuity operations, not expansion; adding a net storage member remains
blocked until renewal.

## 3. Failure Domains and Disks

A node is the coding failure domain. Multiple NVMe/U.2 devices in one node add
capacity and throughput, but never count as multiple independent EC shards for
the same stripe.

Within a node:

- each device is an independently formatted HarnessFS store;
- data placement uses weighted rendezvous hashing over eligible devices;
- device weight derives from usable bytes, free-space watermarks, and health;
- foreground I/O uses the selected device directly, with no local mdraid layer;
- a file stripe places at most one shard on any node;
- a node with many disks receives proportionally more stripes across the
  namespace, not multiple shards of one stripe.

This lets single-disk, dual-disk, and multi-U.2 nodes coexist without confusing
device count with failure tolerance. If disk-level rather than node-level
redundancy is desired inside one server, it must be an explicit separate local
pool and does not improve the cluster's node-failure claim.

Cluster watermarks:

```text
70%  rebalance target
80%  soft pressure: placement moves toward emptier devices
85%  high: background work throttles, new wide allocations avoid the device
90%  critical: reject new ordinary writes; reserve is kept for repair
```

Capacity is limited by failure-domain balance, not merely the sum of bytes.
The planner reports stranded capacity when one node is much larger than the
others. For width `w`, it solves for the greatest cumulative one-shard volume
`S` satisfying `sum(min(C_i,S)) >= w*S`, then reports `w*S` physical and `k*S`
logical bytes. Failure planning removes every relevant failed-host combination
and solves the same water-filling problem again.

## 4. Data Layout

### 4.1 Policies

Each policy selects exactly one of two versioned formats: fixed REP2/REP3 for
HOT records, or the node-count-specific fixed COLD geometry below. HarnessFS
never adapts `k` per write:

```text
raid5    m=1, Kmax=4
raid6    m=2, Kmax=4
```

The data path has only two formats. `HOT` records cover small files,
random/unaligned deltas, and COLD tails; raid5 stores them as REP2 and raid6 as
REP3. `COLD` extents are aligned 4 MiB units encoded using the table below.
Version 1 coldifies only complete immutable logical extents that fit the fixed
COLD geometry. Small files and tails remain replicated; cross-file EC packing
is deliberately deferred. This avoids small-write RMW and keeps normal small
reads to one replica.

The balanced maximum geometries are:

| Nodes | `raid5` (`m=1`) | `raid6` (`m=2`) | Spare domains |
|---:|---:|---:|---:|
| 2 | `REP2` | unavailable | 0 |
| 3 | `2+1` | `REP3` | 0 |
| 4 | `3+1` | `2+2` | 0 |
| 5 | `4+1` | `3+2` | 0 |
| 6 | `4+1` | `4+2` | raid5: 1, raid6: 0 |
| 7 | `4+1` | `4+2` | raid5: 2, raid6: 1 |
| 8 | `4+1` | `4+2` | raid5: 3, raid6: 2 |
| `N > 8` | `4+1` | `4+2` | raid5: `N-5`, raid6: `N-6` |

For `k=1`, HOT and COLD both use explicit REP2/REP3 replica records rather than
degenerate erasure coding. Internal `k/m` policy metadata remains available for
uniform fault calculations. All nodes still carry data because placement
groups rotate records through the pool; a spare domain is not an idle server.

Default names retain literal RAID intuition while capping fanout at five or six
nodes for latency. `--repair-headroom=f` means `f` simultaneously absent hosts,
never increases tolerance beyond recorded `m`, and rejects `f > m`. It lowers
`k` when necessary and also
reserves the topology-derived capacity required to restore the same geometry
after failures. It is explicit because, for example, six-node raid6 changes
from `4+2` to `3+2` when one repair domain is required.

An explicit layout creates a versioned fixed policy; it is not request-level
adaptive coding. `hfs policy` must
display fault tolerance, repair headroom, capacity efficiency, and the exact
failure mode before applying it.

Planner capacity has no assumed disk size and exposes separate endpoints:

- COLD-only logical capacity for the selected fixed `k+m` geometry;
- HOT-only capacity for REP2/REP3;
- configured aggregate free-space target derived from the per-device policy;
- topology-stranded bytes and extra failure headroom.

A compiled placement plan must separately certify the requested free fraction
on every device; the aggregate planner number alone is not that proof. A mixed
namespace has no single workload-independent logical ceiling. Online
admission charges actual HOT and COLD physical bytes, COW staging generations,
segment/metadata overhead, and the current repair certificate. Coldifying one
logical byte temporarily needs an additional `(k+m)/k` raw bytes until the new
COLD generation commits and the old HOT copies become GC-eligible.

### 4.2 Extents and Shards

Files are immutable sequences of extents referenced by a Merkle manifest.
Recommended defaults:

```text
maximum logical record      4 MiB
target data shard           1 MiB
read-verification leaf      CRC32C per 16 KiB stored block
per-shard checksum          BLAKE3-256 Merkle root over verification leaves
manifest identity          BLAKE3-256
```

The segment index maps logical block ranges to checksum leaves, so a 4 KiB read
fetches and verifies its containing 16 KiB block rather than hashing a complete
shard. Scrub verifies every leaf and recomputes the stored BLAKE3 root.

For `k>=2`, a COLD extent is split into the policy's fixed `k` equal data shards
and encoded into `m` parity shards. `m=1` uses XOR and `m=2` uses systematic P/Q
Reed-Solomon. `k=1` and every HOT record use explicit REP2/REP3. Each shard or
replica header contains:

```text
cluster_uuid, object_id, data_generation, extent_index,
layout_epoch, k, m, shard_index, logical_length,
payload_length, payload_blake3, header_crc32c
```

The client chooses candidate nodes from the signed placement map, opens direct
persistent connections, encodes using ISA-L, and sends shards in parallel.
Storage servers write to a temporary object, verify checksum, `fdatasync`, then
atomically seal it. A sealed shard is immutable.

Small shards do not become millions of local filesystem inodes. Each storage
target appends them to immutable 256 MiB segments with an indexed record
footer. This physical packing is private to one target and does not combine
unrelated files into a cross-file correctness transaction. The segment cleaner
may copy individually live records, but cross-file EC encoding is deliberately
deferred.

The codec/matrix identifier is part of the stable record format. Replica
records use explicit REP2/REP3 rather than a degenerate RS matrix; `k>=2` COLD
extents use ISA-L's systematic XOR or P/Q codec with a portable reference
decoder.

### 4.3 Manifests and Mutable Locators

A file-version manifest is an immutable Merkle tree of logical extents. Its
blocks are first-class protected objects: metadata-sized manifests use REP2 on
two storage nodes and REP3 on three or more, are checksummed per block, receive
durable receipts, and are committed before their root can enter an inode. A
manifest leaf stores stable logical content ID, object generation, logical
range, and content root, but no physical codec, layout, or target address.

A locator record maps `(content_id, generation)` to a versioned physical codec,
layout, and placement. Repair, rebalance, and HOT-to-COLD conversion CAS it only
after the new encoding is sealed and fully protected; old locator versions stay
pinned by bounded in-flight reader epochs until grace expiry. Thus physical
conversion never rewrites file manifests or snapshots.
Catalog entries, manifest blocks, and data objects share the same receipt,
scrub, orphan-scan, tombstone, and recovery rules. An inode commit referencing
an unprotected or unreachable manifest root is invalid.

### 4.4 No Write Hole

HarnessFS never overwrites a committed stripe in place:

1. acquire `FILEWRITE` and a monotonic `write_epoch` from metadata Raft;
2. build new immutable extents and parity under a staging object generation;
3. collect durable receipts from every replica or all `k+m` distinct domains;
4. atomically commit the new manifest root, size, and generation in Raft;
5. expose the new version and retire the old manifest asynchronously.

A crash before step 4 creates only invisible orphans. A crash after step 4
leaves a complete committed generation. This COW transaction is the write-hole
solution; a distributed parity journal is unnecessary.

Version 1 requires every receipt for the selected layout. Once a committed
object is under-policy, its PG/device set stops publication and coldification;
urgent repair owns the reserved survivor capacity. Unrelated writes continue
only through a certified healthy placement whose admission cannot consume that
repair budget. A cluster-wide reserve/certification failure freezes all writes.
Namespace-only mutations may continue under metadata quorum. Existing HOT data
reads from any verified replica; COLD data reads from any recorded `k` verified
shards. HarnessFS never publishes an under-protected object or lowers `m`.

## 5. Metadata and Namespace

One Raft state machine stores compact metadata only:

```text
inode      ino:u64, generation, mode, uid/gid, nlink, size, times,
           policy, data_generation, manifest_root, write_epoch
dentry     (parent_ino, name_bytes) -> child inode and generation
session    client identity, capabilities, fencing epoch
request    session -> acknowledged floor plus bounded contiguous result window
snapshot   name -> namespace MVCC sequence and retention state
cluster    membership, voter set, device map, placement epoch
pgroot     PG locator-group membership, epoch, and committed checkpoint root
```

File bytes, manifest blocks, and per-object locators are not placed in namespace
Raft; protected manifest roots and PG locator checkpoint roots are. Inode/dentry
versions live in a sequence-indexed MVCC state machine. Snapshot creation pins
the current committed sequence in O(1), and
Raft-log compaction may proceed only after the corresponding RocksDB checkpoint
and every retained snapshot version are durable. Inode numbers are monotonic
64-bit values and never reused. Wire handles also include cluster UUID and
generation, so stale handles return `ESTALE` after disaster recovery.

Every mutating request includes a client UUID and monotonically increasing
sequence number. Its result is persisted in the same Raft transaction, making
create, rename, and write publication safe to retry after lost replies. Clients
Raft-acknowledge a contiguous result floor; entries below it compact only after
the session is fenced or the ACK is durable. Sessions expire through a committed
tombstone, keeping dedup state bounded without making an old retry ambiguous.

`rename`, `link`, and `unlink` are one state-machine command. Because there is
only one metadata group, cross-directory rename needs neither 2PC nor a
distributed lock manager.

### 5.1 Voters

```text
2 storage nodes       2/2 CP metadata, or add an external third voter for HA
3-4 storage nodes     3 voters, tolerates one voter failure
5+ storage nodes      5 voters by default; explicit 3-voter low-overhead mode
```

An external voter stores metadata WAL/checkpoints but no file payload and does
not count toward the edition's storage-node limit. It can be a scheduler host
or small VM. For a two-storage-node cluster, one-storage-node metadata HA needs
a third voter on an independent power, storage, and host failure domain. This
preserves quorum and REP2 reads after one storage-node loss, but V1 freezes new
data publication until protection can be restored; it is not write HA.

Voter count alone reports only tolerance to voter-process loss. Before status
may claim host/service HA, the membership plan certifies that voters occupy the
advertised independent host, power, and persistent-storage failure domains.

Metadata WAL and checkpoints live on local ext4/XFS outside HarnessFS. Mutating
latency therefore includes one network RTT to the leader plus majority durable
WAL flush. Raft uses preallocated WAL, pipelining, and an adaptive 50-200 us
group-commit window. Read-only cached operations do not enter Raft.

### 5.2 Capabilities

The metadata leader grants term- and session-bound capabilities:

```text
LOOKUP(parent,name)  positive or negative dentry cache
DIRENUM(directory)   readdir cache
IATTR(inode)         attributes
DATA(inode)          committed data generation
DIRWRITE(directory)  exclusive mutation batching
FILEWRITE(inode)     exclusive file writer
```

Capabilities are renewable bounded leases. Kernel dentry, attribute, data, and
passthrough lifetimes never exceed capability expiry. Before a conflicting
mutation commits, the leader receives every recall ACK or waits until the old
lease is provably expired. Callback-channel loss makes mount-mode `hfsd`
invalidate cached state and abort FUSE/passthrough access it cannot invalidate.
A partitioned kernel therefore cannot serve stale cache beyond the committed
lease boundary.

Holder sets are dynamic compressed bitmaps keyed by active session ID; mounted
clients do not count as storage nodes and have a separately configurable
admission limit. Conflicts use break-before-make recall: revoke, stop new cached
operations, drain in-flight operations, invalidate, acknowledge, then commit
the conflicting mutation. Capabilities from an old Raft term or fenced session
cannot authorize a write.

During leader failover clients reconnect in a bounded grace period and reclaim
open handles and advisory locks. Missing clients are fenced before conflicting
operations resume. Quorum loss suspends mutation; it never permits offline
split-brain writes.

## 6. Client and Latency

Version 1 uses a C++20 low-level FUSE client because it is deployable on stock
Ubuntu and keeps iteration fast. It is not a high-level path-string FUSE loop.

- persistent TCP connections per remote node;
- separate metadata/control and bulk-data queues;
- `io_uring` for disk and network submissions;
- batched submission/completion, registered buffers, buffer pools;
- parallel recovery I/O using the fastest valid HOT replica or fastest `k`
  valid COLD shards;
- user-space metadata and local NVMe data-generation caches;
- kernel dentry/attribute TTL starts short; callback invalidation plus proven
  self-fencing permits longer TTLs after correctness tests;
- do not enable connection-wide FUSE writeback cache for remote EC writes;
- FUSE passthrough is allowed only when kernel/libfuse support is present and
  only for a complete immutable generation already materialized in local cache.

Linux 6.14+ may experimentally enable FUSE-over-io_uring when the running
kernel/libfuse stack supports it; some operations still use `/dev/fuse`. Version
3.18.0 introduced the libfuse mode, 3.18.1 fixed a critical ABI incompatibility,
and 3.18.2 fixed potentially security-critical io_uring defects, so HarnessFS
requires libfuse 3.18.2 or newer for this mode. Ubuntu 24.04's Linux 6.8 baseline
uses traditional `/dev/fuse`. Read-only passthrough additionally needs Linux
6.9+, libfuse 3.17+, `CONFIG_FUSE_PASSTHROUGH`, and the required privilege. An
optional kernel client is a post-profile optimization, not part of correctness.
RDMA and SPDK are deferred until TCP and NVMe measurements prove a bottleneck.

The mount-mode `hfsd` process is fail-stop in version 1. A supervisor process
of the same executable asks the kernel to abort a stuck FUSE connection and
remounts within a bounded target; existing open descriptors and jobs may receive
`EIO` and the harness retries them. Transparent takeover is not claimed until
upstream resend/takeover APIs and io_uring ring lifetime permit it.

Honest latency targets on a quiet 25GbE LAN with enterprise NVMe are:

| Operation | Warm target | Cold/durable target |
|---|---:|---:|
| kernel cache lookup/getattr | `p50 <= 2 us`, `p99 <= 10 us` | n/a |
| daemon metadata hit | `p50 <= 30 us` traditional FUSE | `p99 <= 120 us` |
| local immutable-cache read | local NVMe class | n/a |
| remote 4 KiB NVMe read | `p50 <= 500 us` | `p99 <= 2 ms` under stated load |
| namespace mutation | n/a | `p99 <= 1 ms`, includes Raft WAL |
| healthy 4+2 `fsync` | n/a | `p50 <= 3 ms`, `p99 <= 15 ms` |

On 9955HX-class hosts with 96 GiB RAM, enterprise NVMe/U.2 and a quiet 25GbE
fabric, the initial throughput gates are at least 85% of the lower of aggregate
media bandwidth and usable link bandwidth for sequential reads, at least 75%
for aligned full-extent writes, and at least 200k warm metadata operations/s per
mount before metadata-leader CPU saturation. A converged node reserves at least
one physical core for NIC IRQs and one for `hfsd` reactors; production sizing
must report CPU cycles/byte, network bytes/logical byte, EC amplification, and
p99 under repair. These are benchmark gates, not measured product claims.

These are design SLOs, not claims. They become release gates only on defined
hardware, kernel, network, queue depth, cache state, and fault state.

## 7. HA and Failure Semantics

| Event | Behavior |
|---|---|
| client process dies during write | committed generation unchanged; staging objects expire |
| storage process/node dies | HOT/COLD reads use verified survivors; the affected PG freezes publication, while unrelated certified placements preserve repair budget and may continue |
| one shard checksum fails | treat it as missing, read from other shards, enqueue repair |
| metadata leader dies | majority elects a leader; clients reconnect and retry by request ID |
| metadata quorum is lost | namespace mutations and publication stop; no minority writes |
| minority network partition | sessions self-fence after callback loss; old epochs cannot publish |
| disk reaches critical watermark | remove it from new placement; reserve remains for repair |
| power loss during shard write | temp object is ignored or deleted; only sealed receipt is publishable |
| power loss after Raft commit | manifest remains authoritative; retry returns the persisted result |
| losses within layout tolerance | verified degraded reads: REP2 tolerates 1, REP3 tolerates 2, COLD tolerates `m` |
| losses beyond layout tolerance | return `EIO`, report exact affected paths; never return unverified bytes |

Every disk object has a strong checksum. Foreground reads verify the requested
blocks; background scrub walks all sealed shards. Repair is source-verified,
rate-limited, and prioritized ahead of rebalance. A repaired shard must land on
a distinct eligible node and be sealed before the placement manifest changes.

Background priority order is:

```text
metadata quorum > foreground I/O > urgent repair > scrub > rebalance > GC
```

Repair uses at most a configurable share of each NIC/device and backs off on
foreground p99 latency. A failed node is never automatically removed merely
because of a timeout; replacement is explicit, preventing a temporary partition
from causing an unnecessary full-cluster rebuild.

GC is proof-gated. Metadata first commits a tombstone containing object
generation and a not-before namespace sequence. After snapshot/open-pin and
grace checks, a Raft quorum commits an idempotent delete intent bound to object,
generation, and tombstone sequence. Targets verify it by querying a current
metadata quorum in V1; threshold-signed proof is a later optimization. A
committed intent remains retryable across leader terms, while an uncommitted
leader request has no authority. Disaster recovery also changes cluster epoch.

Snapshots are immutable global namespace MVCC-sequence pins. They are O(1) to
create; old manifests and metadata versions remain reachable until snapshot
deletion and subsequent GC. Snapshots are not backups against loss beyond the
EC policy.

## 8. Placement, Growth, and Rebuild

Placement uses versioned hierarchical weighted-rendezvous buckets. Bucket count
scales with target count and expected object load, with a floor near 16K per
fixed layout rather than a fixed ceiling. Common placement is derivable from
`object_id + map_epoch`; compact per-PG exception journals record migration,
repair, and operator upmaps. This bounds control metadata while allowing every
eligible node to participate at arbitrary `N`. Conceptually it follows:

1. rank nodes using object ID, placement epoch, health, and available weight;
2. select the layout's replica count or `k+m` distinct nodes;
3. choose one eligible device per selected node using a second weighted hash;
4. commit exceptional node/device/shard placement in the responsible PG journal.

Old objects do not move merely because membership changes. Rebalance creates a
new immutable shard generation, seals it, updates its PG locator journal, then
deletes the old generation after bounded reader epochs release its locator.
Snapshots pin logical content generations, never historical physical
placements. This avoids surprise network storms and never mutates a manifest.

Disk or node replacement:

```text
detect -> mark suspect -> operator confirms replace -> freeze old identity
-> reconstruct affected shards -> verify -> atomically switch placement
-> retire old identity
```

The cluster exposes separate, explicit answers for `decodable`, `writable`, and
`self_heals_in_place`, plus estimated bytes at risk, repair ETA, stranded
capacity, and whether every committed record still satisfies policy. The
planner's survivor water-filling value is only an upper bound. Before status may
say `SELF-HEAL yes`, the compiled PG map must carry a certificate that, for each
declared host-failure set, a grouped bipartite repair-flow places every missing
shard on a survivor not already holding that record and stays within per-device
free bytes. Small clusters enumerate every one/two-host set. Large clusters use
placement-equivalence classes and adversarial max-flow cuts so certification
does not require a quadratic status payload. It never collapses data margin and
metadata quorum into one ambiguous green light.

Repair reserve is topology-derived. To reconstruct after `f` equal-capacity
node failures without adding hardware, aggregate used raw space must be no more
than `(N-f)/N`, and the survivor count must still admit the record's full
stripe width. The planner enumerates all relevant one- and two-host survivor
sets for heterogeneous nodes rather than assuming a universal 10% reserve.

## 9. Operator Experience

The CLI is declarative and plan-first:

```bash
hfs init --name harness --advertise 10.42.0.11 --disk /dev/nvme1n1
hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1
hfs mount /hfs

hfs status                      # one-screen health and next-failure safety
hfs explain                     # why the cluster is degraded or blocked
hfs disk add node-2 /dev/nvme2n1 --plan
hfs disk replace node-4/disk-1 /dev/nvme3n1 --plan
hfs node drain node-6 --plan
hfs policy set /hfs/artifacts raid6 --plan
hfs backup create s3://offsite/harnessfs --incremental --plan
hfs restore verify s3://offsite/harnessfs/snap-... --plan
hfs license install ./harnessfs-enterprise.jwt --plan
hfs upgrade ./harnessfs.deb --canary node-8
```

`hfs init` creates a sealed `PENDING` bootstrap identity on the first host; it
does not expose a mount or accept user data. Only a quorum-committed transition
after the minimum two storage nodes have joined changes the cluster to
`SERVING`. Bootstrap tokens are single-use and expire, and abandoning a pending
cluster requires an explicit wipe plan. The same membership engine uses Raft
joint consensus for voter add/remove, while storage membership follows:

```text
JOINING -> CATCHING_UP -> HEALTHY -> SUSPECT -> DOWN -> OUT -> RETIRED
```

Timeout alone reaches only `SUSPECT`; `OUT` requires fencing plus a committed
operator plan. A returning node must present the same device identities and
catch up every epoch, or it rejoins as a replacement with a new identity.

`--plan` is implicit for destructive/data-moving operations. Applying a plan
requires its content hash and rejects changes in topology, device identity, or
capacity since planning. HarnessFS never formats an implicit device and never
uses a path without checking stable serial/WWN identity and existing signatures.

`hfs status` must fit on one screen:

```text
HEALTH  OK       NODES 6/6   EDITION Enterprise    META 5/5
POLICY  raid6    COLD 4+2    HOT REP3              DATA MARGIN 2
RAW     18.0 TB  COLD CEIL 12.0 TB  HOT CEIL 6.0 TB  USED RAW 6.2 TB
WRITE   yes      SELF-HEAL no:no spare host        P99 read 311 us
```

The same daemon exposes Prometheus metrics and a structured event journal.
There is no separate dashboard requirement.

## 10. Upgrade and Recovery

Rolling upgrade is allowed only when the remaining voters retain quorum and
every EC policy remains readable. `hfs upgrade` performs one node at a time:

```text
preflight -> drain client/storage queues -> upgrade -> remount/self-test
-> wait clean -> advance
```

Wire compatibility supports current and previous minor versions. On-disk
format changes require an explicit feature gate committed through Raft only
after every node understands the new format.

`force-new-cluster` is a disaster command, never an automatic behavior. It
changes cluster UUID/config epoch, invalidates all sessions, mounts read-only by
default, inventories manifests and shards, and requires an explicit recovery
commit. Two partitions must never independently resurrect the same cluster.

`hfs recover-quorum` requires proof that old voters are powered off or fenced,
rotates cluster epoch and write credentials, restores the newest verified Raft
checkpoint, and remains read-only until manifest/shard reconciliation finishes.
Storage rejects leases, reservations, and deletion certificates from every
older epoch.

### 10.1 Off-Cluster Disaster Recovery

Quorum recovery salvages a surviving cluster; it is not backup. HarnessFS also
supports a streaming, repository-neutral backup format over an operator-supplied
sink such as S3-compatible storage, SSH, or mounted removable storage:

1. pin a namespace MVCC sequence and create either a verified checkpoint at or
   after that sequence, or a checkpoint plus verified Raft tail exactly through
   it; bind that metadata image, cluster UUID, format features, policy catalog,
   and identities into the signed backup root;
2. export every reachable manifest block and logical object by BLAKE3 identity,
   reconstructing from verified replicas/shards rather than copying raw target
   segments;
3. write an incremental inventory whose parent digest forms a signed chain;
4. publish the backup root only after every referenced object and metadata
   checkpoint is readable from the sink;
5. regularly run `hfs restore verify` into a clean temporary catalog.

`hfs restore bootstrap` creates a new empty cluster UUID, imports identities and
metadata read-only, verifies all content roots, then atomically enables mounts.
Restores never reuse old fencing keys. Default retention is seven daily and four
weekly roots; operators set RPO/RTO explicitly. The product release gate is a
24-hour maximum metadata RPO for scheduled backup and a documented restore-time
measurement, not an unmeasured HA claim. Backup traffic is low-priority and
does not require any external service for normal filesystem operation.

## 11. POSIX, Security, and Resource Contract

Version 1 supports regular files, directories, symlinks, hard links, stable
inode numbers, byte-range advisory locks, POSIX mode/uid/gid, `user.*` xattrs,
and Linux ACLs. Cluster identities map authenticated node/user credentials to
numeric IDs; RPC uses mutual TLS 1.3 with short-lived node certificates and
Raft-committed CA rotation. Storage accepts writes, repair, and deletion only
with term/session/epoch-bound capability tokens. Data-at-rest encryption is a
deployment-layer option in V1, not silently claimed by HarnessFS.

`open(O_TRUNC)` commits and exposes a zero-length generation before returning
the file descriptor, so a crash after successful open cannot resurrect the old
size. Later writes, ordinary `truncate`, append, sparse writes, and hole punching
create new immutable extent maps. `fallocate` reserves logical/raw admission
without exposing stale bytes. Open-after-unlink persists through an Raft-tracked
open pin. `renameat2`
supports `NOREPLACE` and `EXCHANGE`; unsupported flags return `EOPNOTSUPP`.
Readdir cookies bind directory generation and return `ESTALE` after incompatible
mutation rather than skipping entries.

`fsync`/`fdatasync` return only after all selected layout receipts and the inode
manifest commit are quorum durable. `O_SYNC` applies that boundary to each
write; `O_DSYNC` may omit unrelated timestamps. Directory `fsync` waits for the
namespace sequence containing preceding local mutations. Close publishes a
file generation but surfaces errors; applications requiring durability still
call `fsync`. `statfs` reports physical admission headroom and conservative
logical endpoints separately. V1 has per-directory logical/raw quotas; ENOSPC
is decided before staging and never consumes urgent-repair reserve.

RPC frames carry cluster epoch, protocol version, operation ID, deadline,
session, write epoch, object generation, length and CRC32C. Timeout means
unknown outcome; mutations retry with persisted deduplication. Separate bounded
control and bulk queues provide credit-based flow control and reject overload
before unbounded memory allocation.

The local segment index is write-ahead logged and rebuilt by scanning sealed
record headers/footers after crash. Mixed 256 MiB segments require a V1 cleaner:
copy live records to a new sealed segment, commit locator updates, then reclaim
the old segment after grace. Coldifier and repair progress are persisted as
idempotent state machines and resume after daemon or leader failure.

## 12. Release Gates

HarnessFS is not complete because it mounts. A release must prove:

1. random crash/power-cut testing at every write-publication boundary;
2. Jepsen-style namespace tests for create/rename/link/unlink and lost replies;
3. on every topology advertised as one-node service HA, kill any node during a
   raid5 workload: no acknowledged data loss, committed reads continue, user
   data publication freezes until policy is restored, and no split brain;
4. with five independent metadata voters, lose any two eligible storage domains
   under raid6: every committed object stays byte-identical/readable, while new
   publication remains frozen until full protection is restored;
5. corrupt random shard blocks: checksum detects them and repair reconstructs
   the original BLAKE3 root;
6. fill and unfill every watermark; foreground writes fail cleanly rather than
   consuming repair reserve;
7. rolling upgrade and rollback from every supported prior minor version;
8. real Git/archive/dataset harness A/B against local NVMe, NFS, and BeeGFS;
9. measure cache-cold/warm p50/p95/p99, CPU cost, network bytes, EC write
   amplification, rebuild time, and foreground latency during repair;
10. restore metadata checkpoint plus Raft tail onto replacement voters and
    reconcile every referenced manifest/shard;
11. restore the newest off-cluster backup into an empty cluster, verify every
    namespace/content root, and publish measured RPO/RTO;
12. exhaust storage joins across small and large topologies and prove Community
    accepts nodes 2-4 while storage node 5 and every later expansion require
    Enterprise entitlement;
13. on two storage nodes, publish and recover files whose manifests use REP2,
    then lose either payload domain and verify the documented read/quorum state.

Any checksum mismatch, stale generation publication, namespace double-commit,
or minority write is a release blocker.

## 13. Deliberate Deferrals

The following stay outside version 1 unless measurements force them in:

- metadata sharding and cross-group transactions;
- kernel client, RDMA, SPDK, DPDK, or custom NIC bypass;
- simultaneous multi-writer files and coherent shared `mmap`;
- multi-datacenter replication;
- S3, SMB, NFS gateway, CSI operator, or web control plane;
- automatic topology eviction based only on failure detection;
- transparent compression or deduplication.

This boundary is the product: one namespace consensus group, PG-sharded locator
journals, immutable EC extents, one daemon executable, and direct clients.

## 14. References

- Diego Ongaro and John Ousterhout, [In Search of an Understandable Consensus
  Algorithm](https://raft.github.io/raft.pdf); [NuRaft](https://github.com/eBay/NuRaft),
  the C++ Raft library considered for the metadata group.
- Intel, [Intelligent Storage Acceleration Library](https://github.com/intel/isa-l),
  including GF(2^8) erasure coding, CRC, XOR, and RAID P+Q primitives. HarnessFS
  freezes the selected API, polynomial, generator matrix, shard order, padding,
  and library version in codec IDs and portable test vectors.
- C2SP, [The BLAKE3 Hashing Framework](https://c2sp.org/BLAKE3@v1.0.0), and the
  [official implementations](https://github.com/BLAKE3-team/BLAKE3). Here
  `BLAKE3-256` means the first 32 output bytes of unkeyed BLAKE3 v1.0.0;
  authenticity uses signatures/MACs separately.
- Linux documentation for [FUSE-over-io_uring in Linux
  6.14](https://docs.kernel.org/6.14/filesystems/fuse-io-uring.html) and [FUSE
  passthrough](https://docs.kernel.org/6.16/filesystems/fuse-passthrough.html).
- libfuse [3.18.2 release](https://github.com/libfuse/libfuse/releases/tag/fuse-3.18.2)
  and its [versioned ChangeLog](https://github.com/libfuse/libfuse/blob/fuse-3.18.2/ChangeLog.rst).
- Sage Weil et al., [CRUSH: Controlled, Scalable, Decentralized Placement of
  Replicated Data](https://ceph.io/assets/pdfs/weil-crush-sc06.pdf), and Holland
  and Gibson, [Parity Declustering for Continuous Operation in Redundant Disk
  Arrays](https://doi.org/10.1145/143365.143383), as conceptual precedents rather
  than claims that they prove HarnessFS placement.
- [xfstests](https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git/about/) and
  [fsx](https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git/tree/ltp/fsx.c).
  HarnessFS runs a reviewed generic subset with explicit FUSE exclusions.
- [Jepsen](https://github.com/jepsen-io/jepsen) for fault/history testing and
  [Porcupine](https://github.com/anishathalye/porcupine) for linearizability
  checking against an independent sequential namespace model.
