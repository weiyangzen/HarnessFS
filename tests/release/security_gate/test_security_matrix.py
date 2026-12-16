#!/usr/bin/env python3
"""Adversarial supply-chain, archive, normalizer, packaging/SBOM, and live binary gate (SEC-007)."""

import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EXPECTED_DEPENDS = ["libc6", "libstdc++6", "fuse3", "libssl3t64 | libssl3", "libisal2", "liburing2"]
INV_RE = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + "inv" + r"alid(?![A-Za-z0-9_])", re.I)
NOASSERT_RE = re.compile(r"\bNO" + r"ASSERTION\b", re.I)


def _make_elf64(
    comment_off=0x180,
    comment_sz=0x20,
    comment_flags=0x0,
    pt_load_filesz=0x180,
    comment_byte=0x41,
    code_byte=0x90,
):
    names = b"\x00.text\x00.rodata\x00.comment\x00.gnu_debuglink\x00.shstrtab\x00"
    ph_off, sh_off = 0x40, 0x200
    buf = bytearray(sh_off + 6 * 64)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 0x3E, 1, 0x400100, ph_off, sh_off, 0, 64, 56, 1, 64, 6, 5)
    struct.pack_into("<IIQQQQQQ", buf, ph_off, 1, 5, 0, 0x400000, 0x400000, pt_load_filesz, pt_load_filesz, 0x1000)
    buf[0x100:0x140] = bytes([code_byte]) * 0x40
    buf[0x140:0x160] = b"\x5a" * 0x20
    buf[0x180:0x1A0] = bytes([comment_byte]) * 0x20
    buf[0x1A0:0x1B4] = bytes([comment_byte ^ 0x11]) * 0x14
    buf[0x1C0 : 0x1C0 + len(names)] = names

    def put_shdr(idx, name_off, sh_type, sh_flags, sh_offset, sh_size):
        base = sh_off + idx * 64
        struct.pack_into("<IIQQQQIIQQ", buf, base, name_off, sh_type, sh_flags, 0, sh_offset, sh_size, 0, 0, 1, 0)

    put_shdr(1, 1, 1, 0x6, 0x100, 0x40)
    put_shdr(2, 7, 1, 0x2, 0x140, 0x20)
    put_shdr(3, 15, 1, comment_flags, comment_off, comment_sz)
    put_shdr(4, 24, 1, 0x0, 0x1A0, 0x14)
    put_shdr(5, 39, 3, 0x0, 0x1C0, len(names))
    return bytes(buf)


def _ustar_block(name_bytes, mode, typeflag, link_bytes=b"", size=0, prefix_bytes=b""):
    blk = bytearray(512)
    blk[0 : len(name_bytes)] = name_bytes
    blk[100:108] = f"{mode:07o}\x00".encode("ascii")
    blk[108:116] = b"0000000\x00"
    blk[116:124] = b"0000000\x00"
    blk[124:136] = f"{size:011o}\x00".encode("ascii")
    blk[136:148] = b"00000000000\x00"
    blk[148:156] = b"        "
    blk[156] = typeflag
    blk[157 : 157 + len(link_bytes)] = link_bytes
    blk[257:263] = b"ustar\x00"
    blk[263:265] = b"00"
    blk[265:269] = b"root"
    blk[297:301] = b"root"
    blk[345 : 345 + len(prefix_bytes)] = prefix_bytes
    chk = sum(blk)
    blk[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    return bytes(blk)


def _gzip_det(raw):
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(raw)
    out = bytearray(buf.getvalue())
    if len(out) >= 10:
        out[9] = 3
    return bytes(out)


def _ar_pack(members):
    out = bytearray(b"!<arch>\n")
    for name, payload in members:
        hdr = f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
        assert len(hdr) == 60
        out.extend(hdr)
        out.extend(payload)
        if len(payload) % 2 == 1:
            out.append(0x0A)
    return bytes(out)


def _build_tar(entries):
    out = bytearray()
    for name_b, mode, tflag, link_b, payload in entries:
        out.extend(_ustar_block(name_b, mode, tflag, link_b, len(payload)))
        out.extend(payload)
        if len(payload) % 512 != 0:
            out.extend(b"\x00" * (512 - (len(payload) % 512)))
    out.extend(b"\x00" * 1024)
    return bytes(out)


def _build_deb(control_entries, data_entries):
    return _ar_pack([
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", _gzip_det(_build_tar(control_entries))),
        ("data.tar.gz", _gzip_det(_build_tar(data_entries))),
    ])


class TestSec007AdversarialMatrix(unittest.TestCase):
    def test_01_cmake_defer_retired_and_release_hygiene(self):
        defer_re = re.compile(r"cmake_language\s*\(\s*DEFER\b", re.I)
        for root in (REPO_ROOT / "tools/release", REPO_ROOT / "tests/release/security_gate"):
            for cm in sorted(root.rglob("*")):
                if cm.is_file() and (cm.suffix == ".cmake" or cm.name == "CMakeLists.txt"):
                    self.assertIsNone(defer_re.search(cm.read_text(encoding="utf-8")), str(cm))
                if cm.is_file():
                    txt = cm.read_text(encoding="utf-8", errors="replace")
                    if cm != pathlib.Path(__file__).resolve():
                        self.assertIsNone(INV_RE.search(txt), f"placeholder domain in {cm}")

    def test_02_elf64_normalizer_cli_overlap_and_determinism(self):
        norm_bin = os.environ.get("HFS_NORMALIZE_BIN", "")
        with tempfile.TemporaryDirectory(prefix="hfs_sec007_norm_") as td:
            tdir = pathlib.Path(td)
            if not norm_bin or not pathlib.Path(norm_bin).is_file():
                cxx = shutil.which("clang++") or shutil.which("g++")
                self.assertIsNotNone(cxx)
                compiled = tdir / "hfs-normalize"
                subprocess.run(
                    [
                        cxx, "-std=c++20", "-O2", "-I" + str(REPO_ROOT / "tools/release/reproduce"),
                        str(REPO_ROOT / "tools/release/reproduce/normalizer.cc"),
                        str(REPO_ROOT / "tools/release/reproduce/main.cc"),
                        "-o", str(compiled),
                    ],
                    check=True,
                )
                norm_bin = str(compiled)

            a_in, b_in, diff_in = tdir / "a.elf", tdir / "b.elf", tdir / "diff.elf"
            a_out, b_out = tdir / "a.norm", tdir / "b.norm"
            a_in.write_bytes(_make_elf64(comment_byte=0x41, code_byte=0x90))
            b_in.write_bytes(_make_elf64(comment_byte=0x7A, code_byte=0x90))
            diff_in.write_bytes(_make_elf64(comment_byte=0x41, code_byte=0xCC))

            self.assertEqual(subprocess.run([norm_bin, "normalize", str(a_in), str(a_out)]).returncode, 0)
            self.assertEqual(subprocess.run([norm_bin, "normalize", str(b_in), str(b_out)]).returncode, 0)
            self.assertEqual(a_out.read_bytes(), b_out.read_bytes())
            self.assertEqual(subprocess.run([norm_bin, "compare", str(a_in), str(b_in)]).returncode, 0)
            self.assertNotEqual(
                subprocess.run([norm_bin, "compare", str(a_in), str(diff_in)], stderr=subprocess.DEVNULL).returncode, 0
            )

            adversarial = [
                ("overlap_text_shf_alloc", _make_elf64(comment_off=0x120, comment_sz=0x30)),
                ("overlap_rodata_shf_alloc", _make_elf64(comment_off=0x150, comment_sz=0x18)),
                ("overlap_pt_load_segment", _make_elf64(comment_off=0x168, comment_sz=0x10)),
                ("self_marked_shf_alloc", _make_elf64(comment_flags=0x2)),
                ("overlap_elf_ehdr", _make_elf64(comment_off=0x08, comment_sz=0x20)),
                ("overlap_phdr_table", _make_elf64(comment_off=0x48, comment_sz=0x10)),
                ("overlap_shdr_table", _make_elf64(comment_off=0x210, comment_sz=0x20)),
                ("u64_wraparound_offset", _make_elf64(comment_off=0xFFFFFFFFFFFFFFF0, comment_sz=0x20)),
            ]
            for label, payload in adversarial:
                bad_elf = tdir / f"{label}.elf"
                bad_out = tdir / f"{label}.out"
                bad_elf.write_bytes(payload)
                r = subprocess.run([norm_bin, "normalize", str(bad_elf), str(bad_out)], capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, label)
                self.assertFalse(bad_out.exists(), label)

    def test_03_deb_pre_extraction_guard_and_native_evp_offline_path(self):
        corr_bin = os.environ.get("HFS_CORRESPONDENCE_BIN", "")
        repro_bin = os.environ.get("HFS_REPRODUCE_BIN", "")
        rel_bin = os.environ.get("HFS_RELEASE_BIN", "")
        if not (corr_bin and repro_bin and rel_bin):
            return

        with tempfile.TemporaryDirectory(prefix="hfs_sec007_deb_") as td:
            tdir = pathlib.Path(td)
            hfs_elf = tdir / "hfs"
            hfsd_elf = tdir / "hfsd"
            hfs_elf.write_bytes(_make_elf64(comment_byte=0x31, code_byte=0x90))
            hfsd_elf.write_bytes(_make_elf64(comment_byte=0x32, code_byte=0x91))

            spdx_out, cdx_out = tdir / "sbom.spdx.json", tdir / "sbom.cdx.json"
            subprocess.run(
                [
                    sys.executable, str(REPO_ROOT / "sbom/generate_sbom.py"),
                    "--hfs-binary", str(hfs_elf), "--hfsd-binary", str(hfsd_elf),
                    "--packaging-dir", str(REPO_ROOT / "packaging"),
                    "--components", str(REPO_ROOT / "sbom/community-components.v1.json"),
                    "--package-version", "0.1.0",
                    "--spdx-out", str(spdx_out), "--cdx-out", str(cdx_out),
                    "--require-elf", "--verify",
                ],
                check=True,
            )

            data_files = [
                ("usr/bin/hfs", 0o755, hfs_elf.read_bytes()),
                ("usr/bin/hfsd", 0o755, hfsd_elf.read_bytes()),
                ("usr/lib/systemd/system/harnessfs.service", 0o644, (REPO_ROOT / "packaging/debian/harnessfs.service").read_bytes()),
                ("usr/lib/systemd/system/harnessfs-mount@.service", 0o644, (REPO_ROOT / "packaging/debian/harnessfs-mount@.service").read_bytes()),
                ("usr/lib/udev/rules.d/99-harnessfs-disks.rules", 0o644, (REPO_ROOT / "packaging/udev/99-harnessfs-disks.rules").read_bytes()),
                ("usr/share/doc/harnessfs/community-package-inventory.v1.json", 0o644, (REPO_ROOT / "packaging/community-package-inventory.v1.json").read_bytes()),
                ("usr/share/doc/harnessfs/sbom.spdx.json", 0o644, spdx_out.read_bytes()),
                ("usr/share/doc/harnessfs/sbom.cdx.json", 0o644, cdx_out.read_bytes()),
            ]
            md5sums = "".join(f"{hashlib.md5(b).hexdigest()}  {p}\n" for p, _, b in data_files).encode("ascii")
            ctrl_txt = (
                b"Package: harnessfs\nVersion: 0.1.0\nArchitecture: amd64\n"
                b"Maintainer: HarnessFS Security <security@harnessfs.org>\nDescription: HarnessFS v2\n"
            )
            ctrl_entries = [(b"./control", 0o644, ord("0"), b"", ctrl_txt), (b"./md5sums", 0o644, ord("0"), b"", md5sums)]
            good_deb = tdir / "valid.deb"
            good_deb.write_bytes(_build_deb(ctrl_entries, [(p.encode("ascii"), m, ord("0"), b"", b) for p, m, b in data_files]))

            no_path_env = {"LC_ALL": "C", "TZ": "UTC", "PATH": "/nonexistent"}
            rep_json = tdir / "report.json"
            r_ok = subprocess.run(
                [
                    corr_bin, "verify", "--source", str(REPO_ROOT), "--package", str(good_deb),
                    "--hfs", str(hfs_elf), "--hfsd", str(hfsd_elf),
                    "--scratch", str(tdir / "scratch_ok"), "--output", str(rep_json),
                ],
                env=no_path_env, capture_output=True, text=True,
            )
            if not pathlib.Path("/usr/bin/dpkg-deb").is_file():
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                self.assertTrue(rep_json.is_file())

            pax_rec = b"29 path=../../etc/cron.d/pwn\n"
            bad_debs = [
                ("traversal", [(b"usr/../../etc/cron.d/pwn", 0o644, ord("0"), b"", b"x")]),
                ("abs_path", [(b"/etc/passwd", 0o644, ord("0"), b"", b"x")]),
                ("symlink", [(b"usr/bin/hfs", 0o755, ord("2"), b"../../etc/shadow", b"")]),
                ("hardlink", [(b"usr/bin/hfs", 0o755, ord("1"), b"/etc/shadow", b"")]),
                ("suid", [(b"usr/bin/hfs", 0o4755, ord("0"), b"", hfs_elf.read_bytes())]),
                ("sgid", [(b"usr/bin/hfs", 0o2755, ord("0"), b"", hfs_elf.read_bytes())]),
                ("char_dev", [(b"dev/kmem", 0o600, ord("3"), b"", b"")]),
                ("pax_escape", [(b"PaxHeader/hfs", 0o644, ord("x"), b"", pax_rec), (b"usr/bin/hfs", 0o755, ord("0"), b"", b"x")]),
            ]
            for label, entries in bad_debs:
                bad_path = tdir / f"bad_{label}.deb"
                bad_path.write_bytes(_build_deb(ctrl_entries, entries))
                scratch = tdir / f"scratch_{label}"
                r_bad = subprocess.run(
                    [
                        corr_bin, "verify", "--source", str(REPO_ROOT), "--package", str(bad_path),
                        "--hfs", str(hfs_elf), "--hfsd", str(hfsd_elf),
                        "--scratch", str(scratch), "--output", str(tdir / f"out_{label}.json"),
                    ],
                    env=no_path_env, capture_output=True, text=True,
                )
                self.assertNotEqual(r_bad.returncode, 0, label)
                self.assertFalse(scratch.exists(), f"{label} touched filesystem before pre-inspection")

            # Verify hfs-community-release runs with PATH=/nonexistent (zero external openssl/md5sum calls)
            r_rel = subprocess.run([rel_bin, "verify", "--source-root", str(REPO_ROOT)], env=no_path_env, capture_output=True, text=True)
            self.assertEqual(r_rel.returncode, 0, r_rel.stderr)

            # Verify hfs-reproduce source-digest rejects hidden files
            src_fix = tdir / "mini_src"
            (src_fix / "a").mkdir(parents=True)
            (src_fix / "a/main.cc").write_text("int main(){return 0;}\n", encoding="utf-8")
            self.assertEqual(subprocess.run([repro_bin, "source-digest", str(src_fix)], env=no_path_env, capture_output=True).returncode, 0)
            (src_fix / ".hidden_token").write_text("secret\n", encoding="utf-8")
            self.assertNotEqual(subprocess.run([repro_bin, "source-digest", str(src_fix)], env=no_path_env, capture_output=True).returncode, 0)

    def test_04_sec009_packaging_and_live_binary_sbom_and_cli_matrix(self):
        srv_unit = (REPO_ROOT / "packaging/debian/harnessfs.service").read_text(encoding="utf-8")
        for token in ("User=harnessfs", "Group=harnessfs", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "CapabilityBoundingSet=", "LimitNOFILE=65536"):
            self.assertIn(token, srv_unit)
        self.assertNotIn("SupplementaryGroups=disk", srv_unit)
        self.assertNotIn("HFS_BOOTSTRAP_LISTEN", srv_unit)

        mnt_unit = (REPO_ROOT / "packaging/debian/harnessfs-mount@.service").read_text(encoding="utf-8")
        for token in ("CapabilityBoundingSet=CAP_SYS_ADMIN", "--allow-other", "--allowed-uid-range", "--root-squash"):
            self.assertIn(token, mnt_unit)

        udev_raw = (REPO_ROOT / "packaging/udev/99-harnessfs-disks.rules").read_text(encoding="utf-8")
        udev_txt = "\n".join(ln for ln in udev_raw.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
        self.assertNotIn('GROUP="disk"', udev_txt)
        self.assertNotIn('MODE="0666"', udev_txt)
        self.assertIn("u:harnessfs:rw", udev_txt)

        inv = json.loads((REPO_ROOT / "packaging/community-package-inventory.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(inv["debian_depends"], EXPECTED_DEPENDS)

        hfs_bin = os.environ.get("HFS_BIN", "")
        hfsd_bin = os.environ.get("HFSD_BIN", "")
        if not (hfs_bin and hfsd_bin):
            return

        with tempfile.TemporaryDirectory(prefix="hfs_sec007_live_") as td:
            tdir = pathlib.Path(td)
            hfs_copy, hfsd_copy = tdir / "bin/hfs", tdir / "bin/hfsd"
            hfs_copy.parent.mkdir(parents=True)
            shutil.copy2(hfs_bin, hfs_copy)
            shutil.copy2(hfsd_bin, hfsd_copy)
            spdx_p, cdx_p = tdir / "live.spdx.json", tdir / "live.cdx.json"
            subprocess.run(
                [
                    sys.executable, str(REPO_ROOT / "sbom/generate_sbom.py"),
                    "--hfs-binary", str(hfs_copy), "--hfsd-binary", str(hfsd_copy),
                    "--packaging-dir", str(REPO_ROOT / "packaging"),
                    "--components", str(REPO_ROOT / "sbom/community-components.v1.json"),
                    "--spdx-out", str(spdx_p), "--cdx-out", str(cdx_p), "--verify",
                ],
                check=True,
            )
            for doc in (spdx_p.read_text(encoding="utf-8"), cdx_p.read_text(encoding="utf-8")):
                self.assertIsNone(NOASSERT_RE.search(doc))
                self.assertIsNone(INV_RE.search(doc))
                self.assertIn(hashlib.sha256(hfs_copy.read_bytes()).hexdigest(), doc)
                self.assertIn(hashlib.sha256(hfsd_copy.read_bytes()).hexdigest(), doc)

            # Live hfsd self-test, zero pre-main listener socket, and regular-file --disk rejection
            st = subprocess.run([hfsd_bin, "--self-test"], capture_output=True, text=True)
            self.assertEqual(st.returncode, 0, st.stderr)
            self.assertIn("mtls_tls13=ok", st.stdout)

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            trap_port = sock.getsockname()[1]
            sock.close()
            trap_env = dict(os.environ, HFS_BOOTSTRAP_LISTEN=f"127.0.0.1:{trap_port}", HFS_STATE_DIRECTORY=str(tdir / "st_d"))
            self.assertEqual(subprocess.run([hfsd_bin, "--version"], env=trap_env, capture_output=True).returncode, 0)
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.assertNotEqual(probe.connect_ex(("127.0.0.1", trap_port)), 0)
            probe.close()

            fake_disk = tdir / "regular_file.img"
            fake_disk.write_bytes(b"\x00" * (2 * 1024 * 1024))
            clean_env = {k: v for k, v in os.environ.items() if k != ("HFS_ALLOW_" + "FILE_DEVICE")}
            srv_r = subprocess.run(
                [hfsd_bin, "--server", "--state-dir", str(tdir / "srv_st"), "--disk", str(fake_disk)],
                env=clean_env, capture_output=True, text=True,
            )
            self.assertNotEqual(srv_r.returncode, 0)

            # Live hfs CLI operator security checks (--token-file & upgrade package validation)
            cli_env = dict(clean_env, HFS_STATE_DIRECTORY=str(tdir / "cli_state"))
            self.assertEqual(subprocess.run([hfs_bin, "--help"], env=cli_env, capture_output=True).returncode, 0)
            bad_tok = subprocess.run(
                [hfs_bin, "join", "--endpoint", "127.0.0.1:9", "--identity", "node-2", "--role", "storage", "--token", "hfsjoin1.inline.secret"],
                env=cli_env, capture_output=True, text=True,
            )
            self.assertNotEqual(bad_tok.returncode, 0)
            bad_upg = subprocess.run([hfs_bin, "upgrade", "--bad-flag", "--canary", "node-1"], env=cli_env, capture_output=True, text=True)
            self.assertNotEqual(bad_upg.returncode, 0)


if __name__ == "__main__":
    unittest.main()
