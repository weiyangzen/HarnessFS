# HFS-C-0055 performance and repair evidence

The matrix is the candidate-side Community release gate for the preregistered
two-, three-, and four-storage-node topologies. It expands every workload,
cold/warm cache state, and healthy/repair condition (3 × 16 × 2 × 2 = 192
cells). Each cell retains the required latency percentiles, throughput,
resource counters, repair progress/rebuild time, foreground-under-repair p99,
and readable/writable/self-healing state.

`performance-repair-matrix.json` binds the frozen benchmark protocol,
environment inventory, and dependency evidence by SHA-256. Failed, timed-out,
excluded, missing, or imputed runs are not hidden: any such outcome changes the
empty release-gate arrays and the Rust contract fails.

