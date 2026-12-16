#!/usr/bin/env python3
"""Contract and negative-hardening test suite for SEC-009 packaging and binary SBOMs."""

import hashlib, importlib.util, json, os, pathlib, re, stat, subprocess, tempfile, unittest
from typing import Dict, List, Set

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGING_DIR = REPO_ROOT / "packaging"
SBOM_DIR = REPO_ROOT / "sbom"
EXPECTED_DEBIAN_DEPENDS = ["libc6", "libstdc++6", "fuse3", "libssl3t64 | libssl3", "libisal2", "liburing2"]


def _load_sbom_module():
    spec = importlib.util.spec_from_file_location("hfs_generate_sbom", SBOM_DIR / "generate_sbom.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_systemd_unit(text: str) -> Dict[str, Dict[str, List[str]]]:
    sections: Dict[str, Dict[str, List[str]]] = {}
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if not current or "=" not in line:
            raise ValueError(f"malformed systemd unit directive: {raw_line}")
        key, val = line.split("=", 1)
        sections[current].setdefault(key.strip(), []).append(val.strip())
    return sections


def estimate_systemd_exposure(svc: Dict[str, List[str]]) -> float:
    last = lambda k, default="": svc.get(k, [default])[-1]
    exposure = 9.6
    for passed, weight in (
        (last("User") not in ("", "root", "0"), 1.2),
        (last("NoNewPrivileges") in ("yes", "true"), 0.8),
        (last("ProtectSystem") == "strict", 0.9),
        (last("ProtectHome") in ("yes", "true"), 0.7),
        (last("PrivateTmp") in ("yes", "true"), 0.5),
        (last("RestrictSUIDSGID") in ("yes", "true"), 0.5),
        (last("CapabilityBoundingSet", "UNSET") == "", 1.0),
        (last("ProtectKernelModules") in ("yes", "true"), 0.5),
        (last("ProtectKernelTunables") in ("yes", "true"), 0.4),
        (last("ProtectKernelLogs") in ("yes", "true"), 0.3),
        (last("ProtectControlGroups") in ("yes", "true"), 0.4),
        (last("ProtectClock") in ("yes", "true"), 0.3),
        (last("ProtectHostname") in ("yes", "true"), 0.2),
        (last("ProtectProc") == "invisible" and last("ProcSubset") == "pid", 0.3),
        (last("LockPersonality") in ("yes", "true"), 0.2),
        (last("MemoryDenyWriteExecute") in ("yes", "true"), 0.3),
        (last("RestrictNamespaces") in ("yes", "true"), 0.3),
        (last("RestrictRealtime") in ("yes", "true"), 0.2),
        ("AF_PACKET" not in last("RestrictAddressFamilies", "AF_PACKET"), 0.3),
        (last("DevicePolicy") == "closed", 0.3),
        (last("SystemCallArchitectures") == "native" and len(svc.get("SystemCallFilter", [])) >= 2, 0.5),
        (last("UMask") == "0077" and last("KeyringMode") == "private", 0.2),
    ):
        if passed:
            exposure -= weight
    return round(max(0.1, exposure), 2)


def validate_server_systemd_unit(text: str) -> float:
    svc = parse_systemd_unit(text).get("Service", {})
    last = lambda k: svc.get(k, [""])[-1]
    if last("Type") != "notify" or last("User") != "harnessfs" or last("Group") != "harnessfs":
        raise ValueError("harnessfs.service must use Type=notify and dedicated User=harnessfs/Group=harnessfs")
    if "SupplementaryGroups" in svc and any("disk" in v.split() for v in svc["SupplementaryGroups"]):
        raise ValueError("blanket SupplementaryGroups=disk is forbidden")
    for key, expected in (
        ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"), ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"), ("RestrictSUIDSGID", "yes"), ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""), ("LimitNOFILE", "65536"), ("DevicePolicy", "closed"),
        ("SystemCallArchitectures", "native"),
    ):
        if key not in svc or last(key) != expected:
            raise ValueError(f"harnessfs.service {key} must equal '{expected}', got '{svc.get(key)}'")
    if not last("ExecStart").startswith("/usr/bin/hfsd --server"):
        raise ValueError(f"unexpected server ExecStart: {last('ExecStart')}")
    if any("HFS_BOOTSTRAP_LISTEN" in e for e in svc.get("Environment", [])) or "CPUAffinity" not in text:
        raise ValueError("harnessfs.service must exclude HFS_BOOTSTRAP_LISTEN and document CPUAffinity")
    score = estimate_systemd_exposure(svc)
    if score >= 3.0:
        raise ValueError(f"harnessfs.service exposure score {score} >= 3.0")
    return score


def validate_mount_systemd_unit(text: str) -> None:
    svc = parse_systemd_unit(text).get("Service", {})
    last = lambda k: svc.get(k, [""])[-1]
    for key, expected in (
        ("Type", "notify"), ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"), ("PrivateTmp", "yes"), ("RestrictSUIDSGID", "yes"),
        ("LimitNOFILE", "65536"), ("DevicePolicy", "closed"), ("DeviceAllow", "/dev/fuse rw"),
        ("SystemCallArchitectures", "native"),
    ):
        if key not in svc or last(key) != expected:
            raise ValueError(f"harnessfs-mount@.service {key} must equal '{expected}'")
    for cap_key in ("CapabilityBoundingSet", "AmbientCapabilities"):
        if set(last(cap_key).split()) != {"CAP_SYS_ADMIN"}:
            raise ValueError(f"harnessfs-mount@.service {cap_key} must scope strictly to CAP_SYS_ADMIN")
    exec_start = last("ExecStart")
    if not exec_start.startswith("/usr/bin/hfsd --mount") or not all(
        f in exec_start for f in ("--allow-other", "--allowed-uid-range", "--root-squash")
    ):
        raise ValueError(f"mount unit ExecStart missing required safety flags: {exec_start}")


def validate_udev_rules(text: str) -> None:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines or not any('SUBSYSTEM!="block"' in ln and "GOTO=" in ln for ln in lines):
        raise ValueError("udev rules missing SUBSYSTEM!=\"block\" guard")
    acl_rules = [ln for ln in lines if any(t in ln for t in ("setfacl", "OWNER=", "GROUP=", "MODE="))]
    if not acl_rules:
        raise ValueError("udev rules missing ACL rule")
    for ln in lines:
        if any(bad in ln for bad in ('GROUP="disk"', 'MODE="0666"', 'MODE="0777"')):
            raise ValueError(f"forbidden permissive udev rule: {ln}")
        if "KERNEL==" in ln and ("setfacl" in ln or 'OWNER="harnessfs"' in ln) and "UUID" not in ln and "HFS_ACL_SCOPE" not in ln:
            raise ValueError(f"blanket kernel device glob without UUID predicate: {ln}")
    for ln in acl_rules:
        if ('ENV{HFS_ACL_SCOPE}=="?*"' not in ln and "ID_FS_UUID_ENC" not in ln and "ID_PART_ENTRY_UUID" not in ln) or "u:harnessfs:rw" not in ln:
            raise ValueError(f"ACL grant rule lacks UUID predicate or u:harnessfs:rw scope: {ln}")


class TestSec009PackagingAndSbom(unittest.TestCase):
    def test_two_binary_contract_across_deb_rpm_container_and_inventory(self) -> None:
        inv = json.loads((PACKAGING_DIR / "community-package-inventory.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(inv["product_executables"], ["/usr/bin/hfs", "/usr/bin/hfsd"])
        self.assertEqual(inv["dedicated_service_user"], "harnessfs")
        self.assertEqual(inv["debian_depends"], EXPECTED_DEBIAN_DEPENDS)
        self.assertFalse(inv["optional_supervisor"]["shipped"])

        cmake_txt = (PACKAGING_DIR / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn('install(PROGRAMS "${HFS_CLI}" "${HFS_DAEMON}" DESTINATION usr/bin)', cmake_txt)
        self.assertEqual(len(re.findall(r"\binstall\s*\(\s*PROGRAMS\b", cmake_txt)), 1)
        m = re.search(r'set\(CPACK_DEBIAN_PACKAGE_DEPENDS\s+"([^"]+)"\)', cmake_txt)
        assert m is not None
        deps = [d.strip() for d in m.group(1).split(",")]
        self.assertEqual(deps, EXPECTED_DEBIAN_DEPENDS)
        self.assertTrue(all("*" not in d and d != "libfuse3-3" for d in deps))
        self.assertIn("security@harnessfs.org", cmake_txt)
        self.assertIn("https://github.com/weiyangzen/HarnessFS", cmake_txt)

        rpm_txt = (PACKAGING_DIR / "rpm/harnessfs.spec").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"%attr\(0755,[^)]+\)\s+(\S+)", rpm_txt), ["%{_bindir}/hfs", "%{_bindir}/hfsd"])
        for req in ("glibc", "libstdc++", "fuse3", "openssl-libs", "libisal", "liburing"):
            self.assertRegex(rpm_txt, rf"(?m)^Requires:\s+{re.escape(req)}(?:\s|$)")

        cfile = (PACKAGING_DIR / "container/Containerfile").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"(?m)^COPY\s+--chmod=0755\s+\S+\s+(\S+)", cfile), ["/usr/bin/hfs", "/usr/bin/hfsd"])
        self.assertIn("USER 987:987", cfile)
        self.assertIn('ENTRYPOINT ["/usr/bin/hfsd", "--server"]', cfile)
        self.assertIn("chmod a-s", cfile)

    def test_systemd_units_positive_and_negative_hardening(self) -> None:
        srv_txt = (PACKAGING_DIR / "debian/harnessfs.service").read_text(encoding="utf-8")
        self.assertLess(validate_server_systemd_unit(srv_txt), 3.0)
        mnt_txt = (PACKAGING_DIR / "debian/harnessfs-mount@.service").read_text(encoding="utf-8")
        validate_mount_systemd_unit(mnt_txt)

        for label, bad in (
            ("root_user", srv_txt.replace("User=harnessfs", "User=root")),
            ("disk_group", srv_txt.replace("Group=harnessfs", "Group=harnessfs\nSupplementaryGroups=disk")),
            ("non_empty_caps", srv_txt.replace("CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_SYS_ADMIN")),
            ("no_new_privs_off", srv_txt.replace("NoNewPrivileges=yes", "NoNewPrivileges=no")),
            ("weak_protect_sys", srv_txt.replace("ProtectSystem=strict", "ProtectSystem=full")),
            ("protect_home_off", srv_txt.replace("ProtectHome=yes", "ProtectHome=no")),
            ("private_tmp_off", srv_txt.replace("PrivateTmp=yes", "PrivateTmp=no")),
            ("suid_sgid_off", srv_txt.replace("RestrictSUIDSGID=yes", "RestrictSUIDSGID=no")),
            ("low_nofile", srv_txt.replace("LimitNOFILE=65536", "LimitNOFILE=1024")),
            ("legacy_env", srv_txt.replace("[Install]", "Environment=HFS_BOOTSTRAP_LISTEN=0.0.0.0:7420\n[Install]")),
        ):
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                validate_server_systemd_unit(bad)

        for label, bad in (
            ("excess_cap", mnt_txt.replace("CapabilityBoundingSet=CAP_SYS_ADMIN", "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RAWIO")),
            ("drop_root_squash", mnt_txt.replace("--root-squash ${HFS_ROOT_SQUASH}", "")),
            ("separate_mount_bin", mnt_txt.replace("/usr/bin/hfsd --mount", "/usr/bin/hfs-mount")),
            ("open_devices", mnt_txt.replace("DevicePolicy=closed", "DevicePolicy=auto")),
        ):
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                validate_mount_systemd_unit(bad)

    def test_udev_uuid_scoping_and_negative_rules(self) -> None:
        udev_txt = (PACKAGING_DIR / "udev/99-harnessfs-disks.rules").read_text(encoding="utf-8")
        validate_udev_rules(udev_txt)
        for label, bad in (
            ("disk_group", udev_txt + '\nSUBSYSTEM=="block", GROUP="disk", MODE="0660"\n'),
            ("world_rw", udev_txt.replace('MODE="0660"', 'MODE="0666"')),
            ("blanket_nvme", udev_txt + '\nKERNEL=="nvme*n1", RUN+="/usr/bin/setfacl -m u:harnessfs:rw $devnode"\n'),
            ("unscoped_acl", 'SUBSYSTEM!="block", GOTO="e"\nMODE="0660", RUN+="/usr/bin/setfacl -m u:harnessfs:rw $devnode"\nLABEL="e"\n'),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                validate_udev_rules(bad)

    def test_maintainer_scripts_permissions_syntax_and_fakeroot_lifecycle(self) -> None:
        scripts = {name: PACKAGING_DIR / "debian" / name for name in ("postinst", "prerm", "postrm")}
        for name, path in scripts.items():
            self.assertTrue(path.is_file() and bool(path.stat().st_mode & stat.S_IXUSR), name)
            self.assertEqual(subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True).returncode, 0, name)

        with tempfile.TemporaryDirectory(prefix="hfs_maint_test_") as td:
            root, bin_dir = pathlib.Path(td) / "fakeroot", pathlib.Path(td) / "mockbin"
            root.mkdir()
            bin_dir.mkdir()
            for tool in ("groupadd", "useradd", "getent", "chown", "udevadm", "systemctl"):
                shim = bin_dir / tool
                shim.write_text("#!/bin/sh\n" + ('exit 1\n' if tool == "getent" else 'exit 0\n'), encoding="utf-8")
                shim.chmod(0o755)
            env = dict(os.environ, DPKG_ROOT=str(root), PATH=f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}")

            self.assertEqual(subprocess.run(["sh", str(scripts["postinst"]), "configure"], env=env).returncode, 0)
            self.assertTrue((root / "var/lib/harnessfs").is_dir() and (root / "etc/harnessfs/disks-by-uuid").is_dir())
            sentinel = root / "var/lib/harnessfs/raft.wal"
            sentinel.write_text("durable-raft-log", encoding="utf-8")
            for sname, arg in (("prerm", "upgrade"), ("postrm", "upgrade"), ("prerm", "remove"), ("postrm", "remove")):
                self.assertEqual(subprocess.run(["sh", str(scripts[sname]), arg], env=env).returncode, 0)
                self.assertTrue(sentinel.is_file())
            self.assertEqual(subprocess.run(["sh", str(scripts["postrm"]), "purge"], env=env).returncode, 0)
            self.assertFalse((root / "var/lib/harnessfs").exists() or (root / "etc/harnessfs").exists())
            self.assertNotEqual(subprocess.run(["sh", str(scripts["postinst"]), "bad-action"], env=env, stderr=subprocess.DEVNULL).returncode, 0)

    def test_deterministic_spdx_and_cyclonedx_sbom_and_negative_tamper_checks(self) -> None:
        sbom_mod = _load_sbom_module()
        comp_path = SBOM_DIR / "community-components.v1.json"
        inv = json.loads(comp_path.read_text(encoding="utf-8"))
        lock = json.loads((REPO_ROOT / "tools/build/dependencies.v1.json").read_text(encoding="utf-8"))

        lock_by_name = {e["name"]: e["sha256"] for e in lock["cpp"]}
        inv_all = {d["id"]: d["sha256"] for d in inv["dependencies"] + inv["static_embedded_libraries"]}
        for inv_id, lock_id in (
            ("openssl-library-runtime", "openssl"), ("rocksdb-static", "rocksdb"),
            ("libfuse3-static", "libfuse3"), ("fuse3-runtime", "libfuse3"),
            ("libisal-runtime", "libisal"), ("libblake3-static", "libblake3"), ("liburing-runtime", "liburing"),
        ):
            self.assertEqual(inv_all[inv_id], lock_by_name[lock_id])
        self.assertEqual({d["package_name"] for d in inv["dependencies"]}, set(EXPECTED_DEBIAN_DEPENDS))

        with tempfile.TemporaryDirectory(prefix="hfs_pkg_sbom_test_") as td:
            tdir = pathlib.Path(td)
            hfs_elf, hfsd_elf = tdir / "hfs", tdir / "hfsd"
            hfs_elf.write_bytes(sbom_mod._craft_minimal_elf64(b"hfs-v2.0-x86_64", machine=62))
            hfsd_elf.write_bytes(sbom_mod._craft_minimal_elf64(b"hfsd-v2.0-aarch64", machine=183))

            spdx1, cdx1 = tdir / "out1/sbom.spdx.json", tdir / "out1/sbom.cdx.json"
            spdx2, cdx2 = tdir / "out2/sbom.spdx.json", tdir / "out2/sbom.cdx.json"
            sbom_mod.generate_sboms(hfs_elf, hfsd_elf, PACKAGING_DIR, comp_path, spdx1, cdx1, "2.0.0", 0, require_elf=True)
            sbom_mod.generate_sboms(hfs_elf, hfsd_elf, PACKAGING_DIR, comp_path, spdx2, cdx2, "2.0.0", 0, require_elf=True)
            self.assertEqual(spdx1.read_bytes(), spdx2.read_bytes())
            self.assertEqual(cdx1.read_bytes(), cdx2.read_bytes())
            digests = sbom_mod.verify_sboms(hfs_elf, hfsd_elf, spdx1, cdx1, packaging_dir=PACKAGING_DIR, require_elf=True)
            self.assertEqual(digests["hfs_sha256"], hashlib.sha256(hfs_elf.read_bytes()).hexdigest())
            self.assertEqual(digests["hfsd_sha256"], hashlib.sha256(hfsd_elf.read_bytes()).hexdigest())

            sym_bin = tdir / "sym_dir/hfs"
            sym_bin.parent.mkdir()
            sym_bin.symlink_to(hfs_elf)
            with self.assertRaises(ValueError):
                sbom_mod.inspect_binary(sym_bin, "hfs", require_elf=True)

            extra_bin = tdir / "hfs-sidecar"
            extra_bin.write_bytes(hfs_elf.read_bytes())
            with self.assertRaises(ValueError):
                sbom_mod.inspect_binary(extra_bin, "hfs", require_elf=True)

            non_elf = tdir / "plain/hfs"
            non_elf.parent.mkdir()
            non_elf.write_bytes(b"#!/bin/sh\necho hi\n")
            with self.assertRaises(ValueError):
                sbom_mod.inspect_binary(non_elf, "hfs", require_elf=True)

            bad_cdx = tdir / "bad.cdx.json"
            bad_cdx.write_text(cdx1.read_text(encoding="utf-8").replace("https://github.com", "https://leak." + "inv" + "alid"), encoding="utf-8")
            with self.assertRaises(ValueError):
                sbom_mod.verify_sboms(hfs_elf, hfsd_elf, spdx1, bad_cdx, require_elf=True)

            bad_inv = json.loads(comp_path.read_text(encoding="utf-8"))
            bad_inv["shipped_components"].append({
                "id": "extra-daemon", "name": "hfs-extra", "kind": "executable", "version": "0.1.0",
                "install_path": "/usr/bin/hfs-extra", "license": "Apache-2.0", "copyright": "Copyright 2026 HarnessFS",
                "source_path": "src/cli/main.cc", "source_sha256": "0" * 64,
                "purl": "pkg:generic/harnessfs/hfs-extra@0.1.0", "dependencies": [], "static_libraries": [],
            })
            bad_inv_path = tdir / "bad-components.json"
            bad_inv_path.write_text(json.dumps(bad_inv), encoding="utf-8")
            with self.assertRaises(ValueError):
                sbom_mod.generate_sboms(hfs_elf, hfsd_elf, PACKAGING_DIR, bad_inv_path, spdx1, cdx1, "2.0.0", 0)


if __name__ == "__main__":
    unittest.main()
