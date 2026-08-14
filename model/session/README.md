# HarnessFS deterministic session model

This crate is an independent reference model for the namespace-Raft session
contract. It uses the deterministic client identity supplied by
`harnessfs-model-core`, but it does not implement a filesystem or a network
service. Every source of change is an explicit method call; there is no wall
clock, randomness, thread scheduling, or hash-map iteration in a model run.

## State-machine contract

- A client incarnation has a never-reused `fencing_epoch`. Expiry, callback
  loss, replacement, and administrative fencing commit a tombstone and revoke
  all of that incarnation's capabilities.
- Mutating sequences start at one and are contiguous. The mutation and result
  are stored in one transition. An identical retry returns the exact result;
  different bytes at the same sequence return `ConflictingRetry`.
- The unacknowledged result window is bounded. A durable contiguous ACK floor
  frees window capacity. Explicit compaction erases only ACKed exact results;
  their retries return `Acknowledged` and can never execute again.
- Capabilities are bound to an exact session, leader term, scope, and logical
  expiry. Recall stops new authorization immediately, while conflicting
  exclusive grants remain blocked until recall ACK (break before make).
- Every FILEWRITE grant advances the inode's write epoch. Publication checks
  both the capability and current write epoch. Election, session fencing,
  recall, expiry, or a newer writer therefore denies stale credentials.
- Deduplication is checked before current authorization. A reply lost before
  election or fencing can still be recovered exactly, but stale authority can
  never commit a new sequence or a second data generation.

`SessionModel::canonical_bytes()` writes the `HFSM` version-1 fixture format:
fixed-width big-endian integers, length-prefixed bytes, explicit enum tags, and
strict `BTreeMap` order. The fixture under `tests/fixtures/model/session` makes
the Rust model available to later executable-model and cross-language tests.

Run the model directly with:

```text
CARGO_NET_OFFLINE=true cargo test --manifest-path model/session/Cargo.toml --locked --offline
```
