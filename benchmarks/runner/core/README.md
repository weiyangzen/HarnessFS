# Benchmark runner core

This dependency-free Rust crate implements the deterministic, fail-closed
kernel for the sealed Community protocol. It deliberately does not invoke a
filesystem adapter; later items can bind adapters through process argv without
changing case identity, schedule order, lease accounting, or journal recovery.

The kernel provides:

- versioned SHA-256 case and run identities with unambiguous length framing;
- canonical Cartesian cell expansion and stable SplitMix64/Fisher-Yates block
  schedules independent of caller enumeration;
- a finite resource pool whose leases cannot exceed the frozen ceiling;
- an append-only digest-chained journal and state reconstruction after restart;
- durable pending/running/completed/failed/timed-out transitions;
- deterministic timeout recovery from the injected monotonic clock;
- a completion audit that fails on missing cells, repetitions, metrics,
  equivalence, correctness, competitor evidence, or nonterminal runs; and
- the frozen competitive confidence-interval classification.

Run all fixtures offline with:

```sh
cargo test --manifest-path benchmarks/runner/core/Cargo.toml --locked --offline
```
