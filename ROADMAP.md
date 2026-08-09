# HarnessFS Implementation Roadmap

Each milestone must prove its failure contract before admitting the next
performance feature.

## M0: Formats and Model

- freeze record, shard, manifest, receipt, placement-map, and Raft-command
  schemas;
- implement explicit REP2/REP3 plus an ISA-L XOR/PQ wrapper and portable
  reference codecs;
- property-test REP2/REP3 and every supported COLD `(k=2..4,m=1..2)` geometry
  against every allowed erasure/corruption combination;
- compile heterogeneous-capacity placement tables and verify the planner;
- preserve per-device topology and certify repair flows for every declared host
  and device failure set;
- build a deterministic in-memory namespace/state-machine model.

Exit gate: arbitrary payloads survive every allowed erase/corrupt combination,
and deterministic replay yields byte-identical state.

## M1: One-Host Laboratory

- one `hfsd`, loopback RPC, segment store, checksums, and sealed objects;
- C++ low-level FUSE mount with files/directories/symlinks;
- COW file versions and atomic local manifest publication;
- protected manifest objects, PG-sharded locator journals, MVCC namespace
  metadata, and a segment cleaner that survives crash/restart;
- `hfs init`, `mount`, `status`, `scrub`, and `fsck`;
- fsx/pjdfstest plus crash injection at every publication cut point.

Exit gate: after exhaustive crashes, each visible file is exactly an old or new
committed version, never a mixture.

## M2: Three-Node HA

- embedded three-voter Raft;
- sessions, request deduplication, capabilities, write epochs, and fencing;
- topology-appropriate raid5/raid6 records;
- full-protection HOT REP2/REP3 and topology-specific fixed COLD layouts;
- leader failover, minority self-fence, replacement, scrub, and repair;
- content-hashed plans for destructive operations.

Exit gate: modeled namespace histories are linearizable, and killing any one
node loses no acknowledged data under its declared policy.

## M3: Enterprise Scale-Out Product

- production coldifier, balanced `4+1`/`4+2`, and per-layout PG tables;
- multiple targets per host and exact stranded-capacity reporting;
- five-voter mode, snapshots, rebalance, GC certificates, and quorum recovery;
- incremental off-cluster backup and verified empty-cluster restore;
- hard edition gate: Community for 2-4 storage nodes and Enterprise for 5+;
- rolling upgrade, Prometheus metrics, signed DEB, and safe join workflow.

Exit gate: the repair-flow certificate covers every declared failure class;
representative and adversarial one/two-host members are fault-injected under
foreground load, and repair obeys the configured p99 latency budget.

## M4: Measured Fast Path

- FUSE-over-io_uring on a verified Linux/libfuse matrix;
- immutable local-NVMe passthrough and adaptive hedged reads;
- optional RDMA, SPDK, or thin kernel frontend only if profiling crosses a
  published admission threshold.

Exit gate: the optimization improves a real harness without weakening the
failure matrix or creating a second semantic implementation.
