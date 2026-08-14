# Finite placement-group compiler

`hfs_pg_compile` turns a node/device capacity topology into a deterministic,
finite table of byte-weighted placement-group rows. Every row has the policy's
fixed width, uses distinct node failure domains, and sends one shard to one
device on each selected node. Aggregate row weights never exceed a device's
declared capacity.

The compiler accepts one of three topology forms:

```text
hfs_pg_compile --policy raid5 \
  --device node-a:nvme-a0:1000000 \
  --device node-b:nvme-b0:1000000

hfs_pg_compile --policy raid6 \
  --node-capacities 1000000,2000000,3000000,4000000

hfs_pg_compile --policy raid6 --nodes 6 --per-node-bytes 1000000
```

Input identifiers and emitted rows are canonically sorted, so equivalent
topologies produce byte-identical JSON regardless of argument order.

The `authority` object is part of the fail-closed interface. Valid complete
tables for two through four storage nodes enter the Community membership and
runtime registry. Every table with five or more nodes has
`calculation_only=true`, cannot enter that registry, and carries no service,
HA, or repair certification. A finite mathematical table is not an Enterprise
runtime support claim.
