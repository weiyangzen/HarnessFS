# HFS-C-0044 adaptive hedged-read case

This case describes the deterministic workload used by the C++ contract test:
one logical read is issued to a HOT primary and a backup after the adaptive
delay. The primary is deliberately slow or corrupt, so the result can only be
published from a verifier-approved backup. A COLD case supplies three shards,
rejects one corrupt shard, and reconstructs from the first two verified
shards.

The case is intentionally a workload description rather than a claimed
benchmark result. A benchmark runner may bind each candidate callback to a real
RPC and record p50/p95/p99 latency, issued physical bytes, and the selected
winner. The acceptance invariant is that every returned byte came from the
verification/assembly boundary and total issued physical bytes stayed within
the configured amplification limit.
