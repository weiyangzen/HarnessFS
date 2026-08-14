# Independent namespace linearizability gate

This crate is an isolated Rust validator. It does not call the C++ namespace
implementation or reuse `model/namespace`; its only boundary with the system
under test is the bounded `HFS_NAMESPACE_HISTORY_V1` text history.

The checked corpus has one nonempty history for each atomic namespace mutation:
`create`, `rename`, `link`, and `unlink`. Every history contains a successful
operation, a namespace-semantic failure, conflicting concurrent calls, an
unknown result followed by an exact-request retry, an election refusal, and a
minority-partition refusal. Initial and observed final path-to-inode maps make
lost-reply double application and partial namespace changes observable.

The checker parses unknown or duplicate fields fail-closed, validates fault
intervals and retry identity, then searches legal real-time orderings against
its own sequential path/inode and request-deduplication state. A corpus is
accepted only if every operation has every required case and every final state
has a legal linearization.

Run it without network access:

```sh
CARGO_NET_OFFLINE=true cargo run --locked --offline \
  --manifest-path tests/release/HFS-C-0048/Cargo.toml -- \
  tests/release/HFS-C-0048/histories
```
