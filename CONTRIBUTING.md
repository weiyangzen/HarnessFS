# Contributing to HarnessFS Community

HarnessFS Community accepts contributions under the Apache License, Version
2.0. By submitting a contribution, you represent that you have the right to
submit it and agree that it is licensed under `Apache-2.0` without additional
terms.

Keep changes inside the Community source boundary, use the repository's module
registration APIs, and add deterministic tests for behavior changes. Builds
and tests must work offline after declared dependencies have been acquired.
Run the relevant profiles listed by `tools/build/run-profile --list` before
submission.

Do not commit credentials, release signing keys, generated build trees, or
third-party code without an immutable version/digest, its license text, source
location, and redistribution/source obligations in the Community component
inventory. The release metadata verifier rejects incomplete or incompatible
entries.
