# Binary SPDX 2.3 & CycloneDX 1.5 SBOM Pipeline

`community-components.v1.json` defines the two shipped product executables
(`/usr/bin/hfs` and `/usr/bin/hfsd`), the privilege-split systemd and udev
artifacts, the six Ubuntu 24.04 dynamic runtime package dependencies
(`libc6`, `libstdc++6`, `fuse3`, `libssl3t64 | libssl3`, `libisal2`,
`liburing2`), and the three `PLT-000` static archives (`RocksDB 9.10.0`,
`libfuse 3.18.2`, `libblake3 1.8.2`) with pinned upstream HTTPS URLs, SHA-256
digests, licenses, copyright attributions, and Package URLs (`purl`).

`generate_sbom.py` runs deterministically at package build time under
`SOURCE_DATE_EPOCH=0` (`1970-01-01T00:00:00Z`), hashing the actual compiled
`/usr/bin/hfs` and `/usr/bin/hfsd` binaries and emitting both `sbom.spdx.json`
(SPDX 2.3) and `sbom.cdx.json` (CycloneDX 1.5) with zero `NOASSERTION` and
zero RFC 2606 placeholder domains.

`harnessfs-community.spdx.json` is retained in-place as a retired v0.1 source
snapshot solely to preserve historical provenance and cumulative diff budgets;
active `.deb`, `.rpm`, and OCI container packages embed build-generated binary
SBOMs exclusively.
