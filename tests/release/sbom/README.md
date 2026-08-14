# Release metadata negative fixtures

The Rust unit suite feeds the malformed, missing-field, duplicate-component,
and unlicensed-component inventories directly to the same fail-closed parser
used for releases. A fixture passes only when the verifier rejects it.
