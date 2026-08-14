# Community reproduction contract

The Community release is accepted only after `hfs-reproduce` creates two
independent, empty filesystem environments from one published source tag and
source-tree digest. Each environment receives its own source copy, read-only
source permissions, build directory, package directory, `HOME`, and `TMPDIR`.
The orchestrator exposes only this environment to build children:

```text
CARGO_NET_OFFLINE=true
LC_ALL=C
SOURCE_DATE_EPOCH=0
TZ=UTC
PATH=/usr/bin:/bin
HOME=<environment-local empty directory>
TMPDIR=<environment-local empty directory>
```

Linux seccomp filters deny `socket`, `socketpair`, `connect`, `accept`, and
`accept4` to the complete build process tree. This is an enforcement boundary,
not a proxy convention. Credential-shaped files, private-key markers, hidden
inputs, symlinks, hard links, special files, Enterprise paths, and unproven
binary blobs in the source fail before either build starts. A Git checkout must
have an unmodified tracked tree at the exact requested tag; a tag archive is
bound by the caller-supplied published tag and tree digest.

The dependency gate requires `tools/build/dependencies.v1.json` to pin the
offline C++ policy and requires an item-local supported `Cargo.lock` beside
every `Cargo.toml`. Private Git transports and credentialed locks are rejected.
The dependency-lock digest is repeated in the signed result.

## Release invocation

Run from a trusted bootstrap installation of the release tools. The source
root must be a clean public checkout or public tag archive, and all output paths
must initially be absent. The signing key remains outside both clean build
environments and is read only after both builds and all comparisons pass.

```bash
SOURCE_SHA=$(hfs-reproduce source-digest /srv/public/harnessfs-v0.1.0)
LOCK_SHA=$(sha256sum \
  /srv/public/harnessfs-v0.1.0/tools/build/dependencies.v1.json | cut -d' ' -f1)

hfs-reproduce build \
  --source /srv/public/harnessfs-v0.1.0 \
  --source-tag v0.1.0 \
  --source-sha256 "$SOURCE_SHA" \
  --dependency-lock-sha256 "$LOCK_SHA" \
  --work-root /srv/reproduction/run-001 \
  --signing-key /srv/release-keys/community.pem \
  --output-manifest /srv/reproduction/evidence/reproduction.v1.json \
  --output-signature /srv/reproduction/evidence/reproduction.v1.sig \
  --output-public-key /srv/reproduction/evidence/reproduction.v1.pub

hfs-reproduce verify-signature \
  /srv/reproduction/evidence/reproduction.v1.json \
  /srv/reproduction/evidence/reproduction.v1.sig \
  /srv/reproduction/evidence/reproduction.v1.pub
```

The command fixes the Community release profile: Release C++ product build,
`hfs` and `hfsd`, package version `0.1.0`, and DEB generation. It does not run a
caller-provided build script or inherit caller environment variables.

## Comparison and correspondence

Each clean build produces `hfs`, `hfsd`, `hfs-normalize`, and exactly one DEB.
The independently built normalizers must be byte-identical. Each normalizer is
also used across the other environment's binaries. Only `.comment`,
`.note.gnu.build-id`, and `.gnu_debuglink` may be cleared from a valid ELF64
little-endian image; other bytes and ordinary files remain untouched, and
malformed ELF metadata fails closed.

Acceptance requires all of these identities:

- raw DEBs are byte-for-byte identical;
- normalized `hfs` images are byte-for-byte identical;
- normalized `hfsd` images are byte-for-byte identical;
- both complete package/source correspondence reports are identical.

`hfs-correspondence` independently extracts the DEB and requires exactly five
payload files: the two product executables, the systemd unit, the Community
package inventory, and the package SPDX document. It rejects links, special
files, duplicate paths, control/checksum inventory drift, extra product files,
or missing files. The installed executables must be ELF and byte-identical to
their build outputs. The three metadata files must be byte-identical to their
declared public source paths. Generated binary lineage is bound to the complete
public source-tree digest, dependency-lock digest, build outputs, and DEB.

The verifier can also be run separately:

```bash
hfs-correspondence verify \
  --source /srv/public/harnessfs-v0.1.0 \
  --package /srv/build/harnessfs_0.1.0_amd64.deb \
  --hfs /srv/build/hfs \
  --hfsd /srv/build/hfsd \
  --scratch /srv/reproduction/correspondence-scratch \
  --output /srv/reproduction/correspondence.v1.json
```

## Signed manifest

The canonical, one-line JSON manifest has `schema_version: 1`. It binds the
public tag and source digest, dependency-lock digest, sanitized environment and
network-denial policy, both clean-environment results, raw and normalized
artifact digests, package correspondence digest, and SHA-256 digests of the
build tools. It declares a detached OpenSSL SHA-256 signature. No build-root,
temporary-root, clock time, hostname, user name, or credential enters its
bytes.

The tests include positive end-to-end clean builds plus fail-closed fixtures
for hidden input, missing public source, nondeterministic output, package
substitution, malformed ELF, and attempted network socket creation.

The source correspondence scope is intentionally broader than the release
tool modules themselves: the source-tree digest covers every public tracked
path while excluding only the VCS administrative directory. Generated
Community SBOM and provenance files are produced by the pinned
tools/release/sbom generator and are validated by the rust-unit profile.
