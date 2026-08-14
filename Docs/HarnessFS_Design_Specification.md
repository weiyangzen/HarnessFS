# HarnessFS Design Specification

Status: architecture baseline for implementation and failure testing.

Execution order, item state, dependency closure, and acceptance evidence are
tracked in two scope-authoritative execution documents: the open-source
[Community Blueprint](HarnessFS_Community_Blueprint.md) and the private-delta
[Enterprise Blueprint](HarnessFS_Enterprise_Blueprint.md). The Community
blueprint owns the independently releasable common core. The Enterprise
blueprint may only import an accepted Community release and add Enterprise
work; it cannot redefine Community acceptance. This specification remains the
normative product and release contract, not a third implementation checklist.
At every instant the atomic phase selector chooses exactly one active blueprint:
Community executes first and Enterprise remains a sealed successor until the
accepted, drained Community phase is promoted. The two blueprints define the
selector, drain, handoff, and cleanup mechanics.

## Execution-Item Size and Language Contract

This section is a global, phase-independent acceptance invariant. It applies to
every static or dynamically admitted Community and Enterprise execution
checklist item, including implementation, validation, optimization,
infrastructure, packaging, decision, milestone, release, and final Master
items. A heading or `kind` never exempts an item whose lineage changes files.

### Changed-line budget

For one item, `hand_written_changed_lines` is the cumulative sum of added and
deleted text lines across its complete ordered change lineage. That lineage
starts at the immutable original claim baseline and contains every harvested
worker patch, repair/follow-up patch, replacement-worker patch, rebase of an
item-owned path, integration patch, and direct Master amendment associated with
the item through its final accepted candidate:

```text
hand_written_changed_lines = sum(text additions + text deletions)
accept only when hand_written_changed_lines < 5000
maximum accepted value = 4999
```

There is no waiver, averaging, reset, merge-credit, unproven generated/vendor
credit, or phase-specific increase. Rebase, repair, retry, worker replacement, and
worker-to-Master integration preserve the original item lineage and baseline;
they do not restart the counter. Adding a line and later deleting or rewriting
it counts every lineage event; a final baseline-to-candidate net diff cannot
cancel intermediate work. A file move or rename counts the deleted lines at the
old path and the added lines at the new path. Copy detection, rename similarity,
whitespace-ignore modes, text conversion, and subtraction of pre-existing
deletions are forbidden. Splitting work after the limit is known is valid only
by creating real checklist items with disjoint deliverables, acceptance oracles,
dependencies, ownership, and evidence; artificial wrapper items or shared
hidden patches fail review.

First-party product source and headers, tests, fuzzers, models, validators,
tools, benchmark harnesses and analysis, generators, build and packaging files,
CI, schemas, configuration, templates, fixtures, migrations, scripts, and
documentation all count when hand-written. Raw benchmark results and other
generated files may be excluded only when each path is declared before the run
and its evidence records the generator identity and digest, exact argv and
inputs, output digest, deterministic reproduction result, and license/source
provenance. Vendored upstream content additionally requires an immutable
upstream source/version/digest and license manifest; every first-party patch to
it counts. A directory name, extension, generated-file banner, large fixture,
or worker assertion is not provenance.

The only generated control-state exception is limited to predeclared exact
checklist-mark/evidence-reference/derived-status fields and exact LOC-report,
final-LOC-reconciliation, and post-state-record paths. They may be excluded only
when a pinned controller or verifier reproduces their bytes from immutable
inputs and records the same path-specific provenance required above. Templates,
policy, verifier, and any hand amendment still count. In particular, an item's
release or acceptance manifest is counted before its terminal LOC decision; it
cannot be relabeled as control state merely because it is machine-readable.

Unknown classification, undecodable text, binary content, submodules, missing
baseline blobs, path aliases, or incomplete provenance fail closed. They never
count as zero. A genuine generated or vendored binary may be excluded only
under the same path-specific provenance contract; otherwise the item must be
split or rejected. The claim's `planned_max` may reserve at most 4,999 changed
lines for scheduling and early decomposition, but it is an estimate, never
acceptance evidence and never a substitute for the final measurement.

The controller freezes one versioned changed-line policy and verifier before
the first product claim. Every claim card pins their digests, the original
baseline tree and per-path blob identities, the exact writable-path set, and
`planned_max`. An append-only item ledger chains the parent and
result digest of every lineage event; missing, reordered, overlapping, or
unattributed transitions fail closed. For a worker or validation item, the
worker computes and signs the first `loc_report` over its complete ledger and
handoff. A Master-only item receives no worker claim; its scoped Master executor
computes the corresponding first report over its own complete lineage. After
canonical integration, a distinct acceptance-side LOC auditor independently
replays that ledger, accounts for integration events, and recomputes a fresh
`loc_report` without trusting the executor total. It also compares the replay
result with the final candidate so an unlogged change cannot disappear. Each
report contains the item ID, phase and authority epoch,
baseline and candidate digests, ordered event and patch digests,
policy/verifier digests, every changed path, classification and language,
additions, deletions, exclusion provenance, cumulative total, and the `<5000`
decision. Path or baseline drift retires the claim instead of changing the
denominator or discarding the already attributed lineage.

The terminal item uses a non-self-referential two-stage envelope. Master first
writes and fsyncs its immutable release/acceptance manifest candidate, which
does not contain its own LOC-report or final-reconciliation digest. That manifest
is counted. The independent auditor then measures the complete lineage through
that immutable candidate and writes the predeclared generated final
reconciliation record. It enumerates the exact final checklist ID set and has
exactly one accepted auditor `loc_report` for every ID, including items that
changed only evidence or documentation and items whose total is zero. Missing,
duplicate, extra, stale-generation, or non-final reports block `[x]`. Only after
this record passes may the controller perform the reproducible, provenance-bound
mark/evidence/count transaction excluded above. The external post-state record
then binds the manifest digest, final-reconciliation digest, and accepted
checklist-state digest. Any later counted-content change invalidates the report
rather than being patched around it. Executor/auditor report pairs appropriate
to each item's execution mode and the final ID-set reconciliation are durable
acceptance evidence; checklist marks or a successful build alone are not size
evidence.

### Product languages and FFI boundary

HarnessFS uses a narrow language portfolio:

- C++20 owns all shipped filesystem product data and control paths: `hfsd`,
  `hfs`, FUSE handling, namespace/Raft integration, RPC, storage, codecs,
  placement, repair, recovery, observability, and performance-critical paths.
- C11 is limited to a stable interoperability ABI, required third-party C
  libraries, and thin kernel, syscall, or architecture shims. It must not grow
  an independent product object model, allocator policy, scheduler, protocol
  state machine, or daemon.
- Rust owns memory-safety-sensitive Enterprise entitlement, RBAC, and audit
  cores, and may implement isolated models, validators, benchmark tooling, and
  execution-controller tooling in either phase. Shipped Rust components link
  statically or through a controlled, version-pinned library boundary into the
  existing `hfsd` or `hfs`; Rust does not add a long-running daemon, sidecar,
  service fleet, alternate filesystem core, or alternate on-disk format.
- The existing Python capacity planner and its tests are bootstrap/reference
  assets. Python is not a precedent for new shipped product paths or for
  expanding the future product technology stack.

Every code-bearing item records its planned languages and justifies each one
against these roles; documentation/evidence-only items record `not_applicable`.
An item cannot relabel generated code or move logic across a language boundary
to evade the changed-line budget. Any language outside C++20, the bounded C11
surface, and the bounded Rust roles requires a prior normative design change
and complete build, packaging, SBOM, security, operability, and performance
review; an item-local preference cannot authorize it.

All Rust/C++ interoperability uses a versioned, fixed-width, and
ownership-explicit C ABI. It may expose opaque handles, byte spans, integers,
tagged result codes, and `extern "C"` functions only. STL types, C++ exceptions,
RTTI-dependent objects, Rust traits,
Rust references or layout-unstable types, templates, compiler-specific name
mangling, callbacks without an explicit lifetime, and allocator ownership
crossing the boundary are forbidden. Memory is allocated and freed on the same
side through paired APIs. No panic or exception crosses the ABI; both are
caught locally and translated to a stable error. Inputs are length-bounded and
validated, outputs define initialization on failure, handles are generation-
checked, concurrency and cancellation rules are explicit, and ABI/version/
size negotiation fails closed. Sanitizer, fuzz, malformed-input, unwind/panic,
use-after-free, double-free, concurrency, and mixed-version tests gate every
FFI surface.

## 1. Contract

HarnessFS provides a single Linux namespace across two or more Ubuntu storage
nodes. It is
optimized for distributed harness workloads: immutable inputs, local Git
mirrors, local checkout/build directories, shared datasets, checkpoints, logs,
and published artifacts.

Capacity is not a product constant. Each node may expose arbitrary sizes and
counts of NVMe/U.2 targets; every calculation and admission decision uses the
discovered per-device topology. Two storage nodes is the only minimum.
`tools/hfs_plan.py` may calculate a mathematical plan for arbitrary `N`, but a
planner result is not a runtime support claim. Community is validated only for
two through four storage nodes. Enterprise revalidates those Community
topologies and adds five through the `N_validated` recorded by that Enterprise
release manifest. Fixed `4+1`/`4+2` record width and rotating PG placement keep
request fanout bounded through that declared range.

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

Both editions retain the same operator-facing `hfsd` and `hfs` artifact shape.
Enterprise code registers behind narrow, versioned internal extension
interfaces; it does not introduce a second namespace server, data format, or
correctness path. Optional Enterprise identity and key-management integrations
are control-plane dependencies with explicit outage semantics, never hidden
dependencies for the ordinary Community data path.

Those interfaces include neutral Community-owned, versioned hooks for bounded
control-queue/placement lookup, data-I/O submission and verified-read/EC
operations, and repair scheduling/foreground-p99 feedback. Each hook has a
mandatory C++20 Community implementation and safe fallback, fixed C-ABI
ownership and resource bounds, no format or semantic authority, and no separate
process. An Enterprise performance module can register only through one of these
accepted hooks; an uncalled private leaf module is not an implementation or
performance capability.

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

HarnessFS is delivered in two sequential stages with one public data and
correctness core:

| Stage | Source boundary | Validated storage nodes | Required result |
|---|---|---:|---|
| Community | complete buildable source, tests, schemas, benchmark runner, packaging metadata, license, notices, and SBOM are published under the repository's declared open-source license | `2-4` | independently releasable filesystem with all common correctness, protection, HA, scrub, snapshot, repair, backup/restore, upgrade, observability, and measured fast-path features |
| Enterprise | closed-source increment linked only through versioned Community extension surfaces | inherited `2-4`; added `5 <= N <= N_validated` | the exact accepted Community core plus nonempty scale, performance-envelope, governance/security, and validation increments |

`N_validated` is an integer at least five, frozen in the signed Enterprise
release manifest. No release may advertise, accept a storage join, or imply support
beyond it merely because the planner can calculate a layout. Raising it is a
new Enterprise validation event, not a documentation-only change.

Let `F`, `P`, `S`, and `V` denote, respectively, the released functional
capability set, performance capability and SLO envelope, security capability
set, and validation/evidence set. For the exact Community release imported by
an Enterprise release, the edition contract is:

```text
F_Enterprise = F_Community ∪ Delta_F,  Delta_F != empty
P_Enterprise = P_Community ∪ Delta_P,  Delta_P != empty
S_Enterprise = S_Community ∪ Delta_S,  Delta_S != empty
V_Enterprise = V_Community ∪ Delta_V,  Delta_V != empty

therefore: F_Community ⊂ F_Enterprise, P_Community ⊂ P_Enterprise,
           S_Community ⊂ S_Enterprise, V_Community ⊂ V_Enterprise
```

The union is strict in all four dimensions. `Delta_P` may add validated
large-cluster scale, isolation, or an admitted fast path; it does not license a
regression on a Community topology. `Delta_S` begins with Enterprise
administrative governance, scoped roles, approval policy, and tamper-evident
audit export. Optional future encryption, external identity, retention, and
compliance features do not count until their own gates pass. `Delta_V` always
includes every Community gate plus Enterprise-only scale, entitlement,
governance, cross-edition, and non-regression evidence.

The stable on-disk and wire schemas, namespace/Raft state machine, COW
publication, codecs, checksums, fencing, repair, and recovery logic are
Community-owned. Enterprise must consume the same `core_sha`, schemas, and
semantic implementation; it may neither copy them into a private fork nor
override their invariants. An Enterprise need for a common hook or mandatory
format feature is first implemented and accepted as a neutral open-source
Community extension surface. Community encountering an unknown mandatory
feature bit rejects read-write activation explicitly. Returning an
Enterprise-created cluster to Community requires a plan-first export or
feature-retirement operation that proves no Enterprise-only state remains.

The open-source export must rebuild and pass Community validation without a
private repository, private artifact server, entitlement, or Enterprise
binary. A private-delta allowlist, public-export reproducibility check, and
secret/private-source leak scan enforce this source boundary. Shipping an
Enterprise implementation in the public tree behind a removable license check
does not satisfy the closed-source-delta contract.

Mounted clients and persistent metadata-only witnesses are not storage nodes.
A role change that begins accepting shards counts as a storage-node join. A
net join of storage node five through `N_validated` requires a signed,
offline-verifiable Enterprise entitlement committed through Raft. An invalid
or expired entitlement blocks new Enterprise-only state and net expansion; it
never unmounts a healthy cluster or blocks reads, writes at the already accepted
membership, scrub, repair, evacuation, backup, shrinking, or key access needed
to recover existing data. Rejoining the same fenced identity and replacing a
failed device or node one-for-one are continuity operations, not expansion.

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

This table defines layout arithmetic, not edition support. Community may admit
only rows `N=2..4`; Enterprise may admit rows `N=5..N_validated`. Rows above a
release's ceiling remain planner output and test input only.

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
2 Community storage nodes          2/2 CP metadata, or add an external third voter for HA
3-4 Community storage nodes        3 voters, tolerates one voter failure
5..N_validated Enterprise nodes    5 voters by default; explicit 3-voter low-overhead mode
above N_validated                  unsupported by that release, even if planning succeeds
```

An external voter stores metadata WAL/checkpoints but no file payload and does
not count toward either edition's storage-node limit. It can be a scheduler host
or small VM. For a two-storage-node Community cluster, one-storage-node metadata
HA needs a third voter on an independent power, storage, and host failure
domain. This preserves quorum and REP2 reads after one storage-node loss, but
Community freezes new data publication until protection can be restored; it is
not write HA.

Five-voter operation and its two-voter-loss claim are Enterprise increments.
The explicit three-voter Enterprise mode is a disclosed availability tradeoff,
not permission to weaken data checks, fencing, or any Community invariant.
Status and planning must report that this mode cannot make the five-voter
service-HA claim.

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

The Community core uses a C++20 low-level FUSE client because it is deployable
on stock Ubuntu and keeps iteration fast. It is not a high-level path-string
FUSE loop. Enterprise inherits this exact client and every accepted Community
fast path; an Enterprise extension may add a measured path but may not replace
the semantic implementation or make the common path slower by policy.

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
If later admitted as Enterprise increments, unsupported or disabled
installations retain the byte-identical accepted Community path.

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
| healthy Community four-node 2+2 `fsync` | n/a | `p50 <= 3 ms`, `p99 <= 15 ms` |
| healthy Enterprise 4+2 `fsync` (`N >= 6`) | n/a | `p50 <= 3 ms`, `p99 <= 15 ms` |

On 9955HX-class hosts with 96 GiB RAM, enterprise NVMe/U.2 and a quiet 25GbE
fabric, the initial throughput gates are at least 85% of the lower of aggregate
media bandwidth and usable link bandwidth for sequential reads, at least 75%
for aligned full-extent writes, and at least 200k warm metadata operations/s per
mount before metadata-leader CPU saturation. A converged node reserves at least
one physical core for NIC IRQs and one for `hfsd` reactors; production sizing
must report CPU cycles/byte, network bytes/logical byte, EC amplification, and
p99 under repair. These are benchmark gates, not measured product claims.

These are design SLOs, not claims. They become Community release gates only on
defined hardware, kernel, network, queue depth, cache state, and fault state.
Enterprise inherits every applicable target on two-to-four-node topologies and
adds scale and enabled-feature envelopes through `N_validated`.

### 6.1 Reproducible Competitor Measurements

Performance marketing is derived only from a release's immutable benchmark
evidence. The Community repository carries the runnable harness, manifests,
parsers, and report schema. A release matrix compares HarnessFS with local NVMe
as a hardware ceiling and with version-pinned NFSv4.2, BeeGFS, and CephFS as
direct operational alternatives. A missing competitor is an explicit
incomplete gate, not permission to omit its weakest-looking result.

Every comparison freezes CPU and NUMA placement, memory, media, filesystem fill
level, kernel, NIC/link/MTU, network topology, client/server counts, protection
and durability settings, mount options, queue depth, cache-reset procedure,
dataset digest, tool versions, workload order, seeds, and fault schedule. Only
runs with equivalent acknowledged-write durability and declared protection may
compete in rankings or support a superiority claim. A non-equivalent run may
remain as clearly labeled diagnostic evidence, but it is excluded from every
rank, composite, confidence-bound win, and edition gate. It covers at least:

- Git clone/fetch/status/checkout and a real checkout/build loop;
- archive extract, tree walk, and artifact publication;
- sequential and 4 KiB random dataset reads/writes plus metadata microtests;
- cache-cold and cache-warm operation in healthy state and during one allowed
  storage failure, repair, and scrub.

Microbenchmarks run in at least seven independently reset randomized blocks;
each real Git/archive/build/dataset workload runs at least ten independently
reset repetitions in a pre-registered randomized order. The fault matrix uses
at least five distinct failure identities, and every claimed failure or repair
result repeats each selected identity at least five times.
Reports publicly retain every raw sample, configuration, randomized schedule,
failed run, exclusion, and parser input. They publish completion time or
throughput, p50/p95/p99 latency, CPU time, peak RSS, network bytes per logical
byte, EC amplification, rebuild time, and correctness/error outcomes with a
paired 95% bootstrap confidence interval. A scoped claim such as "faster than
BeeGFS for Git checkout" is allowed only when the complete pre-registered
workload passes correctness and the entire bootstrap interval crosses the
pre-registered practical margin in the favorable direction. The protocol
freezes metric direction and a practical-equivalence band before measurement:
an interval wholly inside that band is a `tie`, while an interval that
intersects a band boundary without clearing the superiority threshold is
`inconclusive`, even when its point estimate favors HarnessFS. HarnessFS
publishes ties, inconclusive results, regressions, and failed runs; it never
substitutes a best run, an undisclosed synthetic score, or an average that
hides tail latency.

Enterprise reruns every fixed Community benchmark cell in
`community-compatible` mode against the exact imported `core_sha`, then adds
physical 5-, 6-, 8-, at-least-16-, and `N_validated`-node cells. If two named
points coincide, one run may satisfy both only when the preregistration says so.
On paired same-host common-mode cells, the 95% bootstrap confidence lower bound
for the Enterprise/Community throughput ratio must be at least `0.98`, and the
upper bound for the p99-latency ratio must be at most `1.02`. A breach blocks
the Enterprise release.

With mandatory Enterprise RBAC and audit enabled, the lower confidence bound
for bulk-throughput ratio against Enterprise common mode must be at least
`0.98`; the namespace p99 ratio upper bound must be at most `1.05`, and measured
namespace p99 must also remain at most `1 ms`. If the optional LUKS-backed
data-at-rest profile is enabled, its throughput-ratio lower bound against the
same unencrypted Enterprise mode must be at least `0.95` and its p99 ratio upper
bound at most `1.10`. Other enabled security and fast-path profiles freeze their
own absolute and relative overhead gates before measurement. Security overhead
is reported separately and cannot be hidden in an unqualified Enterprise
aggregate. These additional, accepted scale, failure/repair, governance, and
feature measurements make `P_Enterprise` and `V_Enterprise` strict supersets;
they do not rewrite the Community baseline.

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
eligible node to participate within an edition release's validated range. The
placement algorithm and planner can model arbitrary `N`; runtime admission
remains capped by the edition manifest. Conceptually it follows:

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

The shared CLI is declarative and plan-first. A complete Community workflow
does not contact an entitlement or private service:

```bash
hfs init --name harness --advertise 10.42.0.11 --disk /dev/nvme1n1
hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1
hfs mount /hfs

hfs status                      # one-screen health and next-failure safety
hfs explain                     # why the cluster is degraded or blocked
hfs disk add node-2 /dev/nvme2n1 --plan
hfs disk replace node-4/disk-1 /dev/nvme3n1 --plan
hfs policy set /hfs/artifacts raid6 --plan
hfs backup create s3://offsite/harnessfs --incremental --plan
hfs restore verify s3://offsite/harnessfs/snap-... --plan
hfs upgrade ./harnessfs-community.deb --canary node-3
```

The same command grammar exposes Enterprise increments only after an accepted
private delta and offline entitlement are present:

```bash
hfs license install ./harnessfs-enterprise.jwt --plan
hfs join 10.42.0.11 --token hfsj_... --disk /dev/nvme1n1  # net node 5+
hfs node drain node-6 --plan
hfs governance role bind storage-admin group:harness-ops --plan
hfs governance approval set destructive --minimum 2 --plan
hfs audit export ./audit.ndjson --verify
hfs upgrade ./harnessfs-enterprise.deb --canary node-8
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

`hfs status` must fit on one screen and show the active edition and validated
membership ceiling rather than implying that a planner result is supported.
The Enterprise line below is an output-shape example for a hypothetical release
whose signed manifest records `N_validated=64`, not a current scale claim:

```text
HEALTH OK  NODES 4/4  EDITION Community  VALIDATED 2-4  META 3/3
POLICY raid6  COLD 2+2  HOT REP3  WRITE yes  SELF-HEAL no:no spare host

HEALTH OK  NODES 8/8  EDITION Enterprise  VALIDATED 5-64  META 5/5
POLICY raid6  COLD 4+2  HOT REP3  WRITE yes  SELF-HEAL yes  P99 read 311 us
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

### 11.1 Community Security and POSIX Baseline

Community supports regular files, directories, symlinks, hard links, stable
inode numbers, byte-range advisory locks, POSIX mode/uid/gid, `user.*` xattrs,
and Linux ACLs. Cluster identities map authenticated node/user credentials to
numeric IDs; RPC uses mutual TLS 1.3 with short-lived node certificates and
Raft-committed CA rotation. Storage accepts writes, repair, and deletion only
with term/session/epoch-bound capability tokens. Checksums, durable receipts,
minority fencing, request deduplication, repair reserve, bounded queues,
identity-safe destructive plans, signed packages, backup, and recovery are
also Community security/correctness requirements. None may be withheld,
disabled, rate-limited, or weakened by edition policy. Integrated data-at-rest
encryption is not a Community claim; operators may use a disclosed deployment
layer such as encrypted block devices.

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

### 11.2 Enterprise Governance and Optional Advanced Security

Enterprise inherits every Community security control and adds a nonempty
governance increment: default-deny administrative RBAC with separate cluster,
security, and read-only auditor roles; short-lived service identities;
identity-bound approval policies; mandatory two-person approval for destructive
and quorum-recovery plans; time-bounded, separately audited break-glass; and
sequence-numbered, hash-chained, quorum-anchored signed audit export with an
offline verifier. Policy changes are themselves plan-first, quorum committed,
and audited. Disabling the Enterprise module restores Community behavior; it
never bypasses mTLS, capabilities, receipts, fencing, repair reserve, or device
identity checks. These accepted controls form the initial strict `Delta_S`.

The following are optional future Enterprise candidates, not current product
claims:

- a LUKS2 deployment profile with KMS/HSM-backed unlock, recovery material,
  KEK rewrap/rotation, crash recovery, and explicit key-service outage
  behavior; it does not change the HarnessFS data format or claim native
  per-object encryption;
- OIDC/SAML/LDAP identity federation and short-lived service identities mapped
  into the same authorization model;
- immutable snapshot retention/WORM policy and externally anchored audit
  proofs;
- a FIPS mode, but only when every in-scope cryptographic operation uses a
  named, validated module in an explicitly recorded configuration.

Each candidate requires its own threat model, format/compatibility review,
key-loss and control-plane-partition tests, performance-overhead matrix,
backup/restore and downgrade procedure, and Master acceptance before it enters
`S_Enterprise`. A label such as "FIPS compatible" or the use of a familiar
algorithm is not validation. Entitlement expiry or license-service failure can
never make existing data cryptographically inaccessible; a feature whose key
service can do so must state that separate operator-selected dependency before
activation and prove the documented recovery path.

## 12. Release Gates

HarnessFS is not complete because it mounts. Community is an independent first
release; Enterprise is a second release layered on one accepted Community
manifest. Passing an Enterprise gate cannot retroactively satisfy or weaken a
Community gate.

### 12.1 Stage 1 — Community Release

A Community release must prove all of the following on the complete `2-4`
storage-node range where applicable:

1. The public export contains the declared open-source license, notices,
   complete source, schemas, test/benchmark entry points, packaging metadata,
   and SBOM; a clean machine rebuilds the release and passes its final registry
   without private credentials, repositories, artifacts, or entitlement.
2. Random crash and power-cut tests at every write-publication boundary recover
   exactly an old or new committed generation.
3. Independent-model/Jepsen-style histories cover create, rename, link, unlink,
   concurrent operations, elections, partitions, lost replies, and retries;
   every accepted history is linearizable and no mutation double-commits.
4. On every Community topology advertised as one-node service HA, killing each
   node during a raid5 workload loses no acknowledged data, keeps committed data
   readable while quorum/layout permit, freezes publication until protection is
   restored, and never permits split brain.
5. Random shard-block and metadata corruption is detected before bytes are
   returned, and permitted repair reconstructs the original BLAKE3 root on a
   distinct eligible failure domain.
6. Filling and draining every watermark rejects foreground writes cleanly,
   preserves the urgent-repair reserve, and resumes only after the admission
   invariant is restored.
7. The reviewed POSIX/fsx/xfstests subset, MVCC snapshots, proof-gated GC,
   scrub, repair, plan-first replacement, and resource-limit tests pass with
   every exclusion mapped to a documented non-goal.
8. mTLS authentication, certificate/CA rotation, bounded capabilities, writer
   epochs, callback-loss invalidation, stale-session fencing, destructive-plan
   identity binding, overload rejection, signed-package verification, and
   epoch-safe recovery pass their misuse and fault matrices.
9. Rolling upgrade and rollback from every supported prior Community minor
   version retain wire/on-disk compatibility, quorum, and readable committed
   data.
10. The complete §6.1 Git/archive/build/dataset and microbenchmark matrix runs
    against local NVMe, NFSv4.2, BeeGFS, and CephFS with raw samples and scoped,
    confidence-backed conclusions.
11. Cache-cold/warm p50/p95/p99, CPU cost, memory, network bytes, EC write
    amplification, rebuild time, and foreground latency during repair are
    measured; every applicable §6 target passes on its frozen environment.
12. Replacement voters restore a verified metadata checkpoint plus exact Raft
    tail and reconcile every referenced manifest/shard; the newest off-cluster
    backup restores into an empty cluster with every root verified and measured
    RPO/RTO, including the 24-hour maximum scheduled metadata RPO.
13. Join tests accept storage nodes two through four without entitlement and
    reject a net fifth storage member before mutation. Clients and
    metadata-only witnesses do not consume that limit.
14. On two storage nodes, files with REP2 manifests survive either payload
    domain loss with exactly the documented metadata-quorum/read state.

Community final acceptance writes a signed manifest containing `core_sha`,
blueprint and validation-registry digests, source/export and artifact digests,
schema/format feature sets, SBOM digest, supported platform matrix, and the
`2-4` membership range. That manifest is the only admissible Enterprise base.

### 12.2 Stage 2 — Enterprise Release

An Enterprise release must first import one exact accepted Community manifest,
then prove all of the following:

1. The Enterprise build records the imported `core_sha` and reruns the complete
   Community final registry in `community-compatible` mode. Every Community
   behavior and gate remains accepted; disabled Enterprise increments are
   observably equivalent to that Community build.
2. The public-export reproducibility and private allowlist/leak scan prove that
   the private tree contains only Enterprise increments and that no private fork
   replaces a common schema, state machine, codec, checksum, publication,
   fencing, repair, or recovery path.
3. The release freezes `N_validated`, exhausts membership and layout admission
   for every integer `N=5..N_validated`, rejects `N_validated+1`, and proves
   offline-entitlement commit, renewal, expiry, rejoin, shrink, and one-for-one
   replacement semantics without interrupting continuity operations.
4. With five voters on certified independent domains, losing every applicable
   pair of voter/storage domains under raid6 leaves every committed object
   byte-identical and readable where metadata quorum and `k` shards remain;
   publication stays frozen until full protection returns.
5. Large-topology placement-equivalence classes and adversarial repair-flow cuts
   certify capacity, stranded bytes, reserve, and destination constraints.
   Boundary and representative scale/load/failure/repair runs through
   `N_validated` meet their frozen p99 admission and convergence thresholds.
6. Enterprise administrative RBAC, approval policy, audit sequencing,
   tamper-evidence, export verification, denial cases, policy recovery, and
   control-plane partitions pass the §11.2 governance matrix. No Enterprise
   authorization path bypasses Community identity or fencing.
7. Current/previous supported Enterprise minors and their imported Community
   cores pass rolling upgrade, rollback, backup/restore, license-expiry
   continuity, unknown-feature refusal, and plan-first retirement/export of all
   Enterprise-only state before a Community downgrade.
8. The complete Community competitor matrix passes the §6.1 common-mode,
   governance, and applicable optional-profile absolute/relative bounds.
   Additional 5-, 6-, 8-, at-least-16-, and `N_validated`-node governance,
   fault/repair, and enabled-feature matrices publish their raw measurements and
   scoped conclusions.
9. Every optional advanced-security or fast-path feature included in the
   release passes its feature-specific correctness, security, compatibility,
   failure, recovery, and performance-overhead gates. A pending or deferred
   feature contributes nothing to `F`, `P`, `S`, or `V` and is not advertised.
10. The final manifest enumerates nonempty `Delta_F`, `Delta_P`, `Delta_S`, and
    `Delta_V`, proves their dependency on the imported Community acceptance,
    and reconciles the strict-superset equations in §2.1.

For either stage, any checksum mismatch, stale generation publication,
namespace double-commit, minority write, undisclosed benchmark condition,
private dependency in the Community build, unsupported membership admission,
or unverified product/security claim is a release blocker.

## 13. Deliberate Deferrals

Stage 1 Community deliberately defers:

- metadata sharding and cross-group transactions;
- kernel client, RDMA, SPDK, DPDK, or custom NIC bypass;
- simultaneous multi-writer files and coherent shared `mmap`;
- multi-datacenter replication;
- S3, SMB, NFS gateway, CSI operator, or web control plane;
- automatic topology eviction based only on failure detection;
- transparent compression or deduplication.

These deferrals do not include checksums, fencing, repair, backup/restore,
snapshots, safe upgrade, observability, or the measured FUSE/TCP/NVMe paths;
those remain complete open-source Community requirements.

Stage 2 Enterprise may carry bounded future checklist items for:

- a measurement-admitted RDMA, SPDK, DPDK, or kernel front end with the common
  semantic path retained as fallback;
- rack/zone-aware placement, fleet policy, multi-tenant QoS, and a higher
  `N_validated` after new scale/failure evidence;
- the optional LUKS2/KMS/HSM deployment profile, external identity, immutable
  retention, audit anchoring, and validated-cryptography modes in §11.2;
- metadata sharding or gateways only after their extra correctness and
  operational complexity is justified against the small-architecture contract.

A future item remains deferred while `[ ]` or `[_]`; it cannot satisfy the
strict edition delta or appear in product claims until Master acceptance and
the applicable release gates pass. Measurements may authorize a new item, not
silently activate it. No Enterprise candidate may move a Community correctness,
security, recovery, or baseline-performance obligation behind a private gate.

The shared boundary remains the product: one namespace consensus group,
PG-sharded locator journals, immutable EC extents, one daemon executable, one
CLI, and direct clients. Enterprise is a private increment over that boundary,
not a second filesystem.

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
