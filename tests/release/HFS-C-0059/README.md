# HFS-C-0059 REP2 recovery evidence verifier

This dependency-free Rust tool verifies the deterministic evidence manifest at
`Artifacts/evidence/HFS-C-0059/rep2-manifest-recovery.v1.json`. It rejects an
incomplete or asymmetric payload-loss matrix, a mismatch between metadata
quorum and read admission, any under-protected write, any committed-identity
change, stale dependency/authority bindings, changed validation selectors, or
source files whose SHA-256 no longer matches the evidence.

From the repository root:

```sh
CARGO_NET_OFFLINE=true cargo test --locked --offline \
  --manifest-path tests/release/HFS-C-0059/Cargo.toml
CARGO_NET_OFFLINE=true cargo run --quiet --locked --offline \
  --manifest-path tests/release/HFS-C-0059/Cargo.toml -- \
  Artifacts/evidence/HFS-C-0059/rep2-manifest-recovery.v1.json .
```

The evidence deliberately distinguishes payload decodability from
metadata-authorized readability. After one storage-node loss, a verified REP2
survivor exists in both metadata modes. A two-voter `2/2` cluster has no quorum,
so file reads and all mutation stop. With an independent third voter, metadata
quorum remains and verified degraded reads plus namespace-only mutations may
continue, but file publication remains frozen until REP2 protection is restored.
