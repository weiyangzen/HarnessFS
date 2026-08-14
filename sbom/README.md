# Community component inventory and SPDX SBOM

`community-components.v1.json` is the reviewed input inventory. Each shipped
component and external runtime dependency has one stable identity. External
entries pin an upstream source digest, SPDX license expression, source URL,
distribution mode, and source/notice obligation.
Each shipped component pins its build-entry source digest and names its exact
runtime dependency edges; orphan and unknown dependencies are rejected.

`harnessfs-community.spdx.json` is generated deterministically. It enumerates
every covered source file with SHA-1 and SHA-256 checksums, declares the frozen
first-party license, includes every component exactly once, and records the
source-to-component and component-to-dependency relationships. Run:

```sh
cargo run --manifest-path tools/release/sbom/Cargo.toml --locked --offline -- \
  generate --source-root .
cargo run --manifest-path tools/release/sbom/Cargo.toml --locked --offline -- \
  verify --source-root .
```
