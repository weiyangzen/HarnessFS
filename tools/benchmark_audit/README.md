# Community benchmark structural diagnostic

This dependency-free Rust tool independently checks the exact preregistered
Cartesian cell set, expands its repetition rules, rejects duplicate/substituted
cells and invalid incomplete dispositions, binds protocol/preregistration
file digests, and checks the bundle envelope checksum and timestamp bindings.
It does not depend on the benchmark analysis crate.

This is preparation for HFS-C-0062, not the completed independent auditor. It
never admits a release: after structural checks it writes `audit_pass: false`
and exits 3. Raw metric recomputation, resource and durability equivalence,
warm-ups, complete confidence intervals/composites, public claim entailment,
independent execution, and signed audit remain required. It is deliberately
not registered as the `benchmark-audit` release profile and has no WILL_FAIL
release test.

```sh
cargo run --manifest-path tools/benchmark_audit/Cargo.toml --locked --offline -- \
  --matrix Artifacts/evidence/HFS-C-0054/matrix-manifest.json \
  --bundle Artifacts/evidence/HFS-C-0054/representative.bundle \
  --protocol benchmarks/protocol/community-preregistration.v1.json \
  --preregistration Artifacts/evidence/HFS-C-0054/run-preregistration.json \
  --output /tmp/hfs-benchmark-structural-audit.json
```

A valid matrix declaration is not proof of real measurements. Current inputs
contain placeholder pins, ten excluded fixture samples, and a bundle seal time
that differs from the run preregistration. These block release admission.
