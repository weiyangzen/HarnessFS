# HarnessFS Community DEB

Configure this directory with absolute `HFS_CLI` and `HFS_DAEMON` paths, then
build its `package` target under `LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0`. The DEB
contains exactly two product executables: `hfs` and `hfsd`. Server and mount
processes, and any optional supervisor process, use modes of `hfsd`; separate
product binaries and `hfs.ko` are rejected by the package contract.

`sign.cmake` creates a deterministic RSA/SHA-256 detached signature and its
public key. `verify.cmake` is the offline verification gate. Signing keys are
release inputs and are never stored in the source tree or package.

Upgrades preserve `/var/lib/harnessfs` because the package owns no file below
that state directory. A supported prior DEB may therefore be reinstalled with
`dpkg --force-downgrade`; the compatibility coordinator remains responsible for
the cluster-wide rolling upgrade and rollback window.
