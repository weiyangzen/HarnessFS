# HarnessFS publication model

This crate is the independent executable model for atomic file-generation
publication and proof-gated cleanup. Staged manifests stay invisible until all
declared protection domains have supplied durable receipts. A commit replaces
the visible generation in one transition and is fenced by cluster epoch, Raft
term, write epoch, and expected data generation.

Snapshots pin the version visible at their immutable namespace sequence. Open
handles pin their exact generation. A retired generation can receive a delete
intent only after every such pin is gone and its tombstone grace sequence has
passed. Delete intents remain retryable after an election, but applying one
requires fresh current control authority.

The model contains no wall clock, randomness, I/O, or platform-dependent
collections. `canonical_bytes()` is a versioned, order-stable representation
of all state that can affect a later transition.
