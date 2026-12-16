# Community production system adapters

These five public manifests are the only adapters eligible for Community v1
scored cells. They pin real process argument vectors and configuration rather
than accepting a system name or a claimed `sync` mode as evidence. The compiled
registry binds each manifest's bytewise SHA-256 and its canonical
`jq -cS .command_plan` SHA-256. Any changed package, option, ordering, command,
or manifest byte therefore becomes `diagnostic_non_equivalent` until a new run
is preregistered.

`hfs_benchmark_adapter_runner list` prints the closed adapter registry and
`hfs_benchmark_adapter_runner plan SYSTEM` prints the digest-bound argv plan.
Placeholders use only values from the sealed run manifest:

- `{config}`, `{mount}`, `{fixture}`, `{capture}`, and `{cache_proof}` are paths
  below the run's exclusive scratch directory;
- `{device0}` and `{device1}` are stable IDs from the pinned inventory, resolved
  through `/dev/disk/by-id`, never mutable `/dev/nvmeXnY` names;
- `{server}` and `{monitors}` resolve only to inventory addresses; and
- `{plan_sha256}` and `{run_id}` come from the sealed run and runner journal.

Substitution is one argument at a time. No substituted value is evaluated by a
shell. Each row of `command_plan` is one process execution; an exit code from
one row cannot be hidden by a later row.

## Mandatory run sequence

The runner performs these steps for every warm-up and measured repetition:

1. Re-read the inventory, resolve every host and `/dev/disk/by-id` device, and
   compare it byte-for-byte with the sealed environment. Unknown, missing, or
   additional hardware is resource drift.
2. Install the inventory's `tc` ceiling. Start the adapter and workload beneath
   its transient systemd scope, which enforces the CPU set, NUMA set, memory and
   swap maxima, task count, and closed device allowlist. Read back all scope and
   qdisc properties before and after the fixture. Merely requesting limits is
   not proof that they took effect.
3. Hash the fully expanded argv stream and configuration. A difference from
   the sealed plan is a hidden retune. Execute every cache-reset row and prove a
   monotonically newer cache generation plus zero measured residency for cold
   runs. Command success without the probe is insufficient.
4. On the mounted system, write the nonempty common fixture, `fsync` it, rename
   it atomically, `fsync` the containing directory, reopen it, and compare every
   byte. Warm runs repeat the read without changing the fixture or controls.
5. Capture, do not infer, the adapter's `stable_write`, protection, and metadata
   proofs. The stable acknowledgement count must equal every required layout
   member. The exact equivalence profile is
   `commit_after_all_required_members_stable`, `fsync_or_fua_equivalent`, stable
   media, one tolerated storage failure, blocked degraded writes, a disabled or
   stably flushed client cache, and a power-loss-safe or disabled server cache.
6. Recheck resources/configuration and pass all evidence to
   `assess_for_scoring`. Only an empty reason set produces `scored`.

The HarnessFS proof uses live `hfs init`, `hfs mount`, `hfs unmount`,
`hfs status`, and `hfs fsck` commands against the mounted cluster. Local NVMe
deliberately uses two local devices in RAID1 so the durability
fixture remains equivalent; it is still labeled a single-host hardware ceiling
and cannot support a distributed win. NFSv4.2 uses a `sync` export backed by
RAID1 and additionally captures `FILE_SYNC4`/COMMIT evidence. BeeGFS requires
both storage and metadata buddy groups. CephFS requires `size=2,min_size=2` on
both data and metadata pools and a clean two-OSD acting set.

Failed setup, fixture, cache reset, positive proof, teardown, resource recheck,
or any equivalence field is retained with its concrete reason under
`diagnostic_non_equivalent`; it cannot enter a scored sample, rank, confidence
interval, threshold, composite, or release gate. Operators may not override
that disposition.

The reference inventory is
[`../environment/community-reference.v1.json`](../environment/community-reference.v1.json).
It includes the software-independent hardware pins and exact host, device,
network, CPU, NUMA, process, memory, swap, and scratch ceilings used by the
two-storage-node durable adapter fixture. The sealed release run replaces it
only by pinning a complete inventory with the same fields for its selected
two-, three-, or four-node topology; an in-place edit is forbidden.
