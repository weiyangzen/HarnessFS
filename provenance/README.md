# Community source and build provenance

`harnessfs-community.source.intoto.json` is the deterministic unsigned source
statement. It binds the complete licensed source tree, reviewed component
inventory, and SPDX document. Release artifacts use the same graph and become
subjects of a signed statement through `attest`:

```sh
hfs-community-release attest --source-root . \
  --artifact hfs=/path/to/hfs --artifact hfsd=/path/to/hfsd \
  --artifact harnessfs-deb=/path/to/harnessfs.deb \
  --statement /release/harnessfs.intoto.json \
  --private-key /release/key.pem --signature /release/harnessfs.intoto.sig \
  --public-key /release/key.pub
hfs-community-release verify-attestation \
  --source-root . \
  --artifact hfs=/path/to/hfs --artifact hfsd=/path/to/hfsd \
  --artifact harnessfs-deb=/path/to/harnessfs.deb \
  --statement /release/harnessfs.intoto.json \
  --signature /release/harnessfs.intoto.sig \
  --public-key /release/key.pub
```

Private keys are release inputs and must never be placed in this repository.
Verification is offline and fails closed for a changed statement, signature,
public key, source material, SBOM, component inventory, or named artifact.
It reconstructs the expected statement from those current inputs before
checking the detached signature, so a valid signature over a stale graph is
also rejected.

## Canonical SLSA v1 URIs & Active-Path Security Scanner

- `buildType`: `https://harnessfs.org/build/community-v1`
- `resolvedDependencies[0].uri`: `git+https://github.com/weiyangzen/HarnessFS.git`
- `runDetails.builder.id`: `https://harnessfs.org/builders/community-release-v1`
- Active-path leak/PII/secret scanner: `provenance/security_scan.py` (with matched-line SHA-256 ratchets in `provenance/security_scan_ratchet.v1.json`, invoked by `verify/gates/SEC-001.sh`).
