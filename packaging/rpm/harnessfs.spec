Name:           harnessfs
Version:        %{?_hfs_version}%{!?_hfs_version:0.1.0}
Release:        1%{?dist}
Summary:        HarnessFS Community distributed filesystem
License:        Apache-2.0
URL:            https://github.com/weiyangzen/HarnessFS
Packager:       HarnessFS Security <security@harnessfs.org>

# Statically links pinned libfuse 3.18.2, RocksDB 9.10.0, and libblake3 1.8.2 (PLT-000).
# Dynamic runtime dependencies strictly mirror the Ubuntu 24.04 two-binary contract.
Requires:       glibc >= 2.34
Requires:       libstdc++
Requires:       fuse3
Requires:       openssl-libs >= 1:3.0.0
Requires:       libisal
Requires:       liburing
Requires(pre):  shadow-utils
Requires(post): systemd-udev

%description
HarnessFS Community distributed filesystem shipping strictly two product
executables (/usr/bin/hfs and /usr/bin/hfsd) with privilege-split systemd
units, UUID-scoped udev block-device ACL rules, and binary SPDX/CycloneDX SBOMs.

%install
install -D -m 0755 "%{_sourcedir}/hfs" "%{buildroot}%{_bindir}/hfs"
install -D -m 0755 "%{_sourcedir}/hfsd" "%{buildroot}%{_bindir}/hfsd"
install -D -m 0644 "%{_sourcedir}/harnessfs.service" "%{buildroot}%{_unitdir}/harnessfs.service"
install -D -m 0644 "%{_sourcedir}/harnessfs-mount@.service" "%{buildroot}%{_unitdir}/harnessfs-mount@.service"
install -D -m 0644 "%{_sourcedir}/99-harnessfs-disks.rules" "%{buildroot}%{_udevrulesdir}/99-harnessfs-disks.rules"
install -D -m 0644 "%{_sourcedir}/community-package-inventory.v1.json" "%{buildroot}%{_datadir}/doc/harnessfs/community-package-inventory.v1.json"
install -D -m 0644 "%{_sourcedir}/sbom.spdx.json" "%{buildroot}%{_datadir}/doc/harnessfs/sbom.spdx.json"
install -D -m 0644 "%{_sourcedir}/sbom.cdx.json" "%{buildroot}%{_datadir}/doc/harnessfs/sbom.cdx.json"
install -d -m 0750 "%{buildroot}%{_sharedstatedir}/harnessfs"
install -d -m 0750 "%{buildroot}%{_sysconfdir}/harnessfs/mounts"
install -d -m 0750 "%{buildroot}%{_sysconfdir}/harnessfs/disks-by-uuid"

%pre
getent group harnessfs >/dev/null 2>&1 || groupadd -r harnessfs
getent passwd harnessfs >/dev/null 2>&1 || \
  useradd -r -g harnessfs -d /var/lib/harnessfs -M -s /sbin/nologin \
  -c "HarnessFS Storage Daemon" harnessfs
exit 0

%post
%systemd_post harnessfs.service
if [ -d /run/udev ] && command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || :
  udevadm trigger --subsystem-match=block --action=change >/dev/null 2>&1 || :
fi

%preun
%systemd_preun harnessfs.service

%postun
%systemd_postun_with_restart harnessfs.service

%files
%attr(0755,root,root) %{_bindir}/hfs
%attr(0755,root,root) %{_bindir}/hfsd
%attr(0644,root,root) %{_unitdir}/harnessfs.service
%attr(0644,root,root) %{_unitdir}/harnessfs-mount@.service
%attr(0644,root,root) %{_udevrulesdir}/99-harnessfs-disks.rules
%dir %attr(0750,harnessfs,harnessfs) %{_sharedstatedir}/harnessfs
%dir %attr(0750,root,harnessfs) %{_sysconfdir}/harnessfs
%dir %attr(0750,root,harnessfs) %{_sysconfdir}/harnessfs/mounts
%dir %attr(0750,root,harnessfs) %{_sysconfdir}/harnessfs/disks-by-uuid
%{_datadir}/doc/harnessfs/community-package-inventory.v1.json
%{_datadir}/doc/harnessfs/sbom.spdx.json
%{_datadir}/doc/harnessfs/sbom.cdx.json
