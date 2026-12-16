# HarnessFS Hardened Packaging (DEB, RPM, Systemd, udev, Container)

Configure `packaging/` with absolute `HFS_CLI` (`/usr/bin/hfs`) and `HFS_DAEMON`
(`/usr/bin/hfsd`) paths and build `package` under `LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0`.
All packaging formats (`.deb`, `rpm/harnessfs.spec`, `container/Containerfile`)
ship strictly two product executables (`hfs` and `hfsd`) with zero external
database, sidecar, supervisor binary, or kernel module (`hfs.ko`).

## Privilege Split & Device Scoping
- `/usr/lib/systemd/system/harnessfs.service`: `Type=notify`, dedicated non-root
  `User=harnessfs`, empty `CapabilityBoundingSet=`, `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `RestrictSUIDSGID=yes`, `LimitNOFILE=65536`, and `CPUAffinity` drop-in guidance.
- `/usr/lib/udev/rules.d/99-harnessfs-disks.rules`: grants `u:harnessfs:rw`
  strictly to HarnessFS-UUID or operator-enrolled block devices (never `disk` group).
- `/usr/lib/systemd/system/harnessfs-mount@.service`: `Type=notify` FUSE3 mount
  unit scoping `CAP_SYS_ADMIN` strictly to FUSE mount / explicit
  `--enable-passthrough`, with `--allow-other`, `--allowed-uid-range`, and
  `--root-squash`.

## Signatures, Maintainer Lifecycle & Binary SBOMs
- `debian/{postinst,prerm,postrm}` provision non-root `harnessfs`, reload udev
  and systemd, preserve `/var/lib/harnessfs` across upgrade/downgrade/remove,
  and delete state only on `purge`.
- `CMakeLists.txt` runs `../sbom/generate_sbom.py --verify` to embed deterministic
  binary-hashed `sbom.spdx.json` (SPDX 2.3) and `sbom.cdx.json` (CycloneDX 1.5).
