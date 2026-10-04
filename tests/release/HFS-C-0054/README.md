# HFS-C-0054 benchmark release evidence

This directory is the release-side contract for the Community benchmark
comparison.  The immutable protocol and its seal remain under
`benchmarks/protocol/`; this item contributes only evidence and a reproducible
acceptance dossier.

## Evidence layout

* `run-preregistration.json` freezes the concrete run inputs and pins every
  adapter, topology, workload, dataset, environment field, and schedule.
* `matrix-manifest.json` enumerates the complete 1,920-cell Cartesian matrix.
  Every cell and planned repetition has an explicit disposition.  Rows that
  cannot execute in this worker are retained with the protocol's exact
  `incomplete_release_gate` disposition because the required external
  filesystems and benchmark dataset are unavailable; they are never imputed,
  retried, ranked, or hidden.
* `representative.bundle` is the canonical checksum-bound evidence ledger for
  the representative Git/archive A/B cells.  It retains each raw outcome and
  parser input, their SHA-256 digests, all required metrics, correctness, and
  durability labels.
* `representative-report.md` is rendered by the Rust analysis oracle and is
  byte-checked against the bundle.  Its excluded fixture outcomes deliberately
  produce `Decision: FAIL`; no confidence-bound, composite, or superiority
  conclusion is admitted.

The representative bundle is a parser/report contract fixture, not a claim
that this worker host mounted NFSv4.2, BeeGFS, CephFS, or even measured a
HarnessFS workload.  The matrix disposition makes that limitation explicit.
A future physical run must replace the incomplete rows with durable samples
using the frozen preregistration; replacement and best-run substitution are
forbidden.

Local NVMe is always shown with `local-single-host-fsync-v1`, is labeled as a
single-host hardware ceiling, and is excluded from distributed competitive
wins.  No durability-equivalent claim is inferred from it.

The registered validation command is the locked offline Rust analysis
contract.  It verifies canonical serialization, deterministic rendering,
paired bootstrap classification, completeness failures, raw-input tamper
detection, unsupported claims, and the local-NVMe label guard.
