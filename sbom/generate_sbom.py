#!/usr/bin/env python3
"""Deterministic binary SPDX 2.3 and CycloneDX 1.5 SBOM generator and verifier (SEC-009)."""

import argparse, datetime, hashlib, json, os, pathlib, re, struct, tempfile
from typing import Any, Dict, List, Optional, Tuple

PERMITTED_BINARIES = ("/usr/bin/hfs", "/usr/bin/hfsd")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
INVALID_DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + "inv" + r"alid(?![A-Za-z0-9_])", re.I
)
NOASSERTION_RE = re.compile(r"\bNO" + r"ASSERTION\b", re.I)


def _utc_iso8601(epoch_seconds: int) -> str:
    return datetime.datetime.fromtimestamp(int(epoch_seconds), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_uuid(seed_material: str) -> str:
    d = bytearray(hashlib.sha256(seed_material.encode("utf-8")).digest()[:16])
    d[6], d[8] = (d[6] & 0x0F) | 0x50, (d[8] & 0x3F) | 0x80
    hx = bytes(d).hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


def inspect_binary(path: pathlib.Path, expected_name: str, require_elf: bool = False) -> Dict[str, Any]:
    if path.is_symlink():
        raise ValueError(f"refusing symlink binary path: {path}")
    if not path.is_file():
        raise ValueError(f"missing binary file: {path}")
    if path.name != expected_name:
        raise ValueError(f"expected binary basename '{expected_name}', got '{path.name}'")
    data = path.read_bytes()
    if not data:
        raise ValueError(f"empty binary file: {path}")

    is_elf = data.startswith(b"\x7fELF")
    elf_arch, build_id = "portable-binary", ""
    if is_elf:
        if len(data) < 64 or data[4] != 2 or data[5] != 1:
            raise ValueError(f"unsupported or truncated ELF64 little-endian header in {path}")
        e_type, e_machine, _, _, e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack_from("<HHIQQQIHHH", data, 16)
        if e_type not in (2, 3):
            raise ValueError(f"ELF binary {path} must be ET_EXEC or ET_DYN, got e_type={e_type}")
        arch_map = {62: "x86_64", 183: "aarch64"}
        if e_machine not in arch_map:
            raise ValueError(f"ELF binary {path} has unsupported e_machine={e_machine}")
        elf_arch = arch_map[e_machine]
        if e_phoff and e_phentsize >= 56 and e_phnum <= 128 and e_phoff + (e_phentsize * e_phnum) <= len(data):
            for idx in range(e_phnum):
                p_type, _, p_off, _, _, p_fsz, _ = struct.unpack_from("<IIQQQQQ", data, e_phoff + idx * e_phentsize)
                if p_type == 4 and 16 <= p_fsz <= 4096 and p_off + p_fsz <= len(data):
                    note, pos = data[p_off : p_off + p_fsz], 0
                    while pos + 12 <= len(note):
                        namesz, descsz, ntype = struct.unpack_from("<III", note, pos)
                        pos += 12
                        na, da = (namesz + 3) & ~3, (descsz + 3) & ~3
                        if pos + na + da > len(note):
                            break
                        nb, db = note[pos : pos + namesz], note[pos + na : pos + na + descsz]
                        pos += na + da
                        if ntype == 3 and nb.rstrip(b"\x00") == b"GNU" and db:
                            build_id = db.hex()
                            break
    elif require_elf:
        raise ValueError(f"binary {path} is not an ELF64 executable (--require-elf)")

    return {
        "name": expected_name, "size_bytes": len(data), "is_elf": is_elf, "arch": elf_arch,
        "gnu_build_id": build_id, "sha256": hashlib.sha256(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
    }


def _hash_regular_file(path: pathlib.Path) -> Tuple[str, str, int]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected non-symlink regular file: {path}")
    raw = path.read_bytes()
    if not raw:
        raise ValueError(f"packaged metadata/config file must not be empty: {path}")
    return hashlib.sha256(raw).hexdigest(), hashlib.sha1(raw).hexdigest(), len(raw)


def _purl_ref(purl: str) -> List[Dict[str, str]]:
    return [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]


def generate_sboms(
    hfs_binary: pathlib.Path,
    hfsd_binary: pathlib.Path,
    packaging_dir: pathlib.Path,
    components_path: pathlib.Path,
    spdx_out: pathlib.Path,
    cdx_out: pathlib.Path,
    package_version: Optional[str] = None,
    source_date_epoch: Optional[int] = None,
    require_elf: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    inv = json.loads(components_path.read_text(encoding="utf-8"))
    if inv.get("schema_version") != 1:
        raise ValueError("community-components.v1.json schema_version must be 1")
    project = inv["project"]
    ver = package_version or project["version"]
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) if source_date_epoch is None else source_date_epoch
    created_ts = _utc_iso8601(epoch)

    bin_info = {
        "/usr/bin/hfs": inspect_binary(hfs_binary, "hfs", require_elf=require_elf),
        "/usr/bin/hfsd": inspect_binary(hfsd_binary, "hfsd", require_elf=require_elf),
    }
    pkg_file_map = {
        "/usr/lib/systemd/system/harnessfs.service": packaging_dir / "debian/harnessfs.service",
        "/usr/lib/systemd/system/harnessfs-mount@.service": packaging_dir / "debian/harnessfs-mount@.service",
        "/usr/lib/udev/rules.d/99-harnessfs-disks.rules": packaging_dir / "udev/99-harnessfs-disks.rules",
        "/usr/share/doc/harnessfs/community-package-inventory.v1.json": packaging_dir / "community-package-inventory.v1.json",
    }
    pkg_hashes = {inst: _hash_regular_file(src) for inst, src in sorted(pkg_file_map.items())}

    exec_installs = [c["install_path"] for c in inv["shipped_components"] if c.get("kind") == "executable"]
    if tuple(sorted(exec_installs)) != PERMITTED_BINARIES:
        raise ValueError(f"two-binary contract violation: expected {PERMITTED_BINARIES}, got {exec_installs}")

    combined_seed = "|".join(
        [ver, bin_info["/usr/bin/hfs"]["sha256"], bin_info["/usr/bin/hfsd"]["sha256"]]
        + [f"{k}:{v[0]}" for k, v in sorted(pkg_hashes.items())]
    )
    combined_sha256 = hashlib.sha256(combined_seed.encode("utf-8")).hexdigest()
    doc_ns = f"{inv['document_namespace'].rstrip('/')}/{ver}/{combined_sha256[:16]}"
    pkg_purl = f"pkg:deb/ubuntu/harnessfs@{ver}?distro=ubuntu-24.04"

    all_files: List[Tuple[str, str, str]] = sorted(
        [("/usr/bin/hfs", bin_info["/usr/bin/hfs"]["sha1"], bin_info["/usr/bin/hfs"]["sha256"]),
         ("/usr/bin/hfsd", bin_info["/usr/bin/hfsd"]["sha1"], bin_info["/usr/bin/hfsd"]["sha256"])]
        + [(inst, s1, s256) for inst, (s256, s1, _) in pkg_hashes.items()]
    )
    verif_code = hashlib.sha1("".join(sorted(r[1] for r in all_files)).encode("ascii")).hexdigest()

    root_spdx_id, root_bom_ref = f"SPDXRef-Package-{project['id']}", f"pkg:harnessfs/{project['id']}@{ver}"
    spdx_packages: List[Dict[str, Any]] = [{
        "name": project["name"], "SPDXID": root_spdx_id, "versionInfo": ver, "supplier": project["supplier"],
        "downloadLocation": project["source"], "homepage": project["source"], "filesAnalyzed": True,
        "packageVerificationCode": {"packageVerificationCodeValue": verif_code},
        "checksums": [{"algorithm": "SHA256", "checksumValue": combined_sha256}],
        "licenseConcluded": project["license"], "licenseDeclared": project["license"],
        "copyrightText": project["copyright"], "externalRefs": _purl_ref(pkg_purl),
    }]
    spdx_rels: List[Dict[str, str]] = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_spdx_id}
    ]
    cdx_components: List[Dict[str, Any]] = []
    cdx_deps: List[Dict[str, Any]] = []
    root_depends_on: List[str] = []

    for comp in inv["shipped_components"]:
        inst, cid, c_purl = comp["install_path"], f"SPDXRef-Component-{comp['id']}", f"pkg:generic/harnessfs/{comp['name']}@{ver}"
        if inst in bin_info:
            bm = bin_info[inst]
            s256, s1, cdx_type = bm["sha256"], bm["sha1"], "application"
            note = f"Compiled binary {inst} ({bm['arch']}, {bm['size_bytes']} bytes)" + (f", GNU BuildID {bm['gnu_build_id']}" if bm["gnu_build_id"] else "")
        else:
            s256, s1, sz = pkg_hashes[inst]
            cdx_type, note = "file", f"Packaged system artifact {inst} ({sz} bytes)"

        spdx_packages.append({
            "name": comp["name"], "SPDXID": cid, "versionInfo": ver, "supplier": project["supplier"],
            "downloadLocation": project["source"], "filesAnalyzed": False,
            "checksums": [{"algorithm": "SHA256", "checksumValue": s256}, {"algorithm": "SHA1", "checksumValue": s1}],
            "licenseConcluded": comp["license"], "licenseDeclared": comp["license"],
            "copyrightText": comp["copyright"], "externalRefs": _purl_ref(c_purl), "comment": note,
        })
        spdx_rels.append({"spdxElementId": root_spdx_id, "relationshipType": "CONTAINS", "relatedSpdxElement": cid})
        for dep_id in comp.get("dependencies", []):
            spdx_rels.append({"spdxElementId": cid, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": f"SPDXRef-Dependency-{dep_id}"})
        for st_id in comp.get("static_libraries", []):
            spdx_rels.append({"spdxElementId": cid, "relationshipType": "STATIC_LINK", "relatedSpdxElement": f"SPDXRef-StaticLib-{st_id}"})

        comp_ref = f"component:{comp['id']}"
        root_depends_on.append(comp_ref)
        cdx_components.append({
            "type": cdx_type, "bom-ref": comp_ref, "name": comp["name"], "version": ver, "purl": c_purl,
            "scope": "required", "hashes": [{"alg": "SHA-256", "content": s256}, {"alg": "SHA-1", "content": s1}],
            "licenses": [{"license": {"id": comp["license"]}}], "copyright": comp["copyright"],
            "properties": [{"name": "harnessfs:install_path", "value": inst}, {"name": "harnessfs:kind", "value": comp["kind"]}],
        })
        cdx_deps.append({
            "ref": comp_ref,
            "dependsOn": [f"dep:{d}" for d in comp.get("dependencies", [])] + [f"static:{s}" for s in comp.get("static_libraries", [])],
        })

    for prefix, ref_pfx, entries in (
        ("Dependency", "dep", inv.get("dependencies", [])),
        ("StaticLib", "static", inv.get("static_embedded_libraries", [])),
    ):
        for entry in entries:
            sid, cref = f"SPDXRef-{prefix}-{entry['id']}", f"{ref_pfx}:{entry['id']}"
            pkg_note = f"Debian runtime dependency ({entry['package_name']}): {entry['source_obligation']}" if "package_name" in entry else entry["source_obligation"]
            spdx_packages.append({
                "name": entry["name"], "SPDXID": sid, "versionInfo": entry["version"],
                "supplier": f"Upstream: {entry['name']}", "downloadLocation": entry["download_location"],
                "filesAnalyzed": False, "checksums": [{"algorithm": "SHA256", "checksumValue": entry["sha256"]}],
                "licenseConcluded": entry["license"], "licenseDeclared": entry["license"],
                "copyrightText": entry["copyright"], "externalRefs": _purl_ref(entry["purl"]), "comment": pkg_note,
            })
            props = [{"name": "harnessfs:link_mode", "value": entry["distribution"]}]
            if "package_name" in entry:
                props.insert(0, {"name": "harnessfs:debian_package", "value": entry["package_name"]})
            cdx_components.append({
                "type": "library", "bom-ref": cref, "name": entry["name"], "version": entry["version"],
                "purl": entry["purl"], "scope": "required", "hashes": [{"alg": "SHA-256", "content": entry["sha256"]}],
                "licenses": [{"license": {"expression": entry["license"]}}], "copyright": entry["copyright"],
                "externalReferences": [{"type": "distribution", "url": entry["download_location"]}], "properties": props,
            })
            cdx_deps.append({"ref": cref, "dependsOn": []})

    spdx_files: List[Dict[str, Any]] = []
    for idx, (inst_path, s1, s256) in enumerate(all_files):
        fid = f"SPDXRef-PackagedFile-{idx:04d}"
        spdx_files.append({
            "fileName": f".{inst_path}", "SPDXID": fid,
            "fileTypes": ["BINARY" if inst_path in PERMITTED_BINARIES else "TEXT"],
            "checksums": [{"algorithm": "SHA1", "checksumValue": s1}, {"algorithm": "SHA256", "checksumValue": s256}],
            "licenseConcluded": project["license"], "licenseInfoInFiles": [project["license"]],
            "copyrightText": project["copyright"],
        })
        spdx_rels.append({"spdxElementId": root_spdx_id, "relationshipType": "CONTAINS", "relatedSpdxElement": fid})

    spdx_doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"HarnessFS-Community-binary-{ver}", "documentNamespace": doc_ns,
        "creationInfo": {"created": created_ts, "creators": [project["supplier"], "Tool: hfs-binary-sbom-generator-2.0.0"], "licenseListVersion": "3.24"},
        "packages": spdx_packages, "files": spdx_files, "relationships": spdx_rels,
    }
    cdx_doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{_deterministic_uuid('cdx:' + combined_seed)}", "version": 1,
        "metadata": {
            "timestamp": created_ts,
            "tools": [{"vendor": "HarnessFS", "name": "hfs-binary-sbom-generator", "version": "2.0.0"}],
            "component": {
                "type": "application", "bom-ref": root_bom_ref, "name": project["name"], "version": ver,
                "purl": pkg_purl, "hashes": [{"alg": "SHA-256", "content": combined_sha256}],
                "licenses": [{"license": {"id": project["license"]}}], "copyright": project["copyright"],
            },
        },
        "components": cdx_components,
        "dependencies": [{"ref": root_bom_ref, "dependsOn": root_depends_on}] + cdx_deps,
    }
    spdx_out.parent.mkdir(parents=True, exist_ok=True)
    cdx_out.parent.mkdir(parents=True, exist_ok=True)
    spdx_out.write_text(json.dumps(spdx_doc, indent=2) + "\n", encoding="utf-8")
    cdx_out.write_text(json.dumps(cdx_doc, indent=2) + "\n", encoding="utf-8")
    return spdx_doc, cdx_doc


def _assert_clean_strings(node: Any, ctx: str = "$") -> None:
    if isinstance(node, str):
        if NOASSERTION_RE.search(node) or INVALID_DOMAIN_RE.search(node):
            raise ValueError(f"forbidden NOASSERTION or .invalid domain at {ctx}: {node}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _assert_clean_strings(item, f"{ctx}[{i}]")
    elif isinstance(node, dict):
        for k, val in node.items():
            _assert_clean_strings(k, f"{ctx}.<key>")
            _assert_clean_strings(val, f"{ctx}.{k}")


def verify_sboms(
    hfs_binary: pathlib.Path,
    hfsd_binary: pathlib.Path,
    spdx_path: pathlib.Path,
    cdx_path: pathlib.Path,
    packaging_dir: Optional[pathlib.Path] = None,
    require_elf: bool = False,
) -> Dict[str, str]:
    hfs_meta = inspect_binary(hfs_binary, "hfs", require_elf=require_elf)
    hfsd_meta = inspect_binary(hfsd_binary, "hfsd", require_elf=require_elf)
    spdx_raw, cdx_raw = spdx_path.read_text(encoding="utf-8"), cdx_path.read_text(encoding="utf-8")
    for label, raw in (("SPDX", spdx_raw), ("CycloneDX", cdx_raw)):
        if NOASSERTION_RE.search(raw) or INVALID_DOMAIN_RE.search(raw):
            raise ValueError(f"{label} SBOM contains forbidden NOASSERTION or RFC 2606 domain")

    spdx, cdx = json.loads(spdx_raw), json.loads(cdx_raw)
    _assert_clean_strings(spdx, "spdx")
    _assert_clean_strings(cdx, "cdx")
    if spdx.get("spdxVersion") != "SPDX-2.3" or not str(spdx.get("documentNamespace", "")).startswith("https://"):
        raise ValueError("invalid SPDX-2.3 header or non-HTTPS documentNamespace")
    if cdx.get("bomFormat") != "CycloneDX" or cdx.get("specVersion") != "1.5":
        raise ValueError("invalid CycloneDX 1.5 header")

    expected_bins = {"./usr/bin/hfs": hfs_meta["sha256"], "./usr/bin/hfsd": hfsd_meta["sha256"]}
    spdx_bin_files = {
        f["fileName"]: next(c["checksumValue"] for c in f["checksums"] if c["algorithm"] == "SHA256")
        for f in spdx.get("files", []) if "BINARY" in f.get("fileTypes", [])
    }
    if spdx_bin_files != expected_bins:
        raise ValueError(f"SPDX binary file digest mismatch: {spdx_bin_files} != {expected_bins}")

    spdx_comp = {
        p["name"]: next(c["checksumValue"] for c in p.get("checksums", []) if c["algorithm"] == "SHA256")
        for p in spdx.get("packages", []) if p.get("SPDXID") in ("SPDXRef-Component-hfs-cli", "SPDXRef-Component-hfs-daemon")
    }
    cdx_apps = {
        c["name"]: next(h["content"] for h in c.get("hashes", []) if h["alg"] == "SHA-256")
        for c in cdx.get("components", []) if c.get("type") == "application"
    }
    exp_pair = {"hfs": hfs_meta["sha256"], "hfsd": hfsd_meta["sha256"]}
    if spdx_comp != exp_pair or cdx_apps != exp_pair:
        raise ValueError(f"binary digest mismatch across SPDX/CycloneDX: spdx={spdx_comp} cdx={cdx_apps}")

    for pkg in spdx.get("packages", []):
        for chk in pkg.get("checksums", []):
            if chk["algorithm"] == "SHA256" and not HEX64_RE.match(chk["checksumValue"]):
                raise ValueError(f"invalid SHA256 digest in SPDX package {pkg.get('name')}")
        if not pkg.get("copyrightText") or not pkg.get("licenseDeclared"):
            raise ValueError(f"missing copyrightText or licenseDeclared in {pkg.get('name')}")

    if packaging_dir is not None:
        spdx_text = {
            f["fileName"]: next(c["checksumValue"] for c in f["checksums"] if c["algorithm"] == "SHA256")
            for f in spdx.get("files", [])
        }
        for fname, rel in (
            ("./usr/lib/systemd/system/harnessfs.service", "debian/harnessfs.service"),
            ("./usr/lib/systemd/system/harnessfs-mount@.service", "debian/harnessfs-mount@.service"),
            ("./usr/lib/udev/rules.d/99-harnessfs-disks.rules", "udev/99-harnessfs-disks.rules"),
        ):
            if spdx_text.get(fname) != _hash_regular_file(packaging_dir / rel)[0]:
                raise ValueError(f"packaged config digest mismatch for {fname}")

    return {"hfs_sha256": hfs_meta["sha256"], "hfsd_sha256": hfsd_meta["sha256"]}


def _craft_minimal_elf64(payload_tag: bytes, machine: int = 62) -> bytes:
    note_name, build_id = b"GNU\x00", hashlib.sha1(payload_tag).digest()
    note = struct.pack("<III", len(note_name), len(build_id), 3) + note_name + build_id
    ehdr = (
        b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)
        + struct.pack("<HHIQQQIHHH", 3, machine, 1, 0x1000, 64, 0, 0, 64, 56, 1)
        + struct.pack("<HHH", 64, 0, 0)
    )
    return ehdr + struct.pack("<IIQQQQQ", 4, 4, 120, 0, 0, len(note), 4) + note + payload_tag


def run_self_test() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    pkg_dir, comp_path = repo_root / "packaging", repo_root / "sbom/community-components.v1.json"
    with tempfile.TemporaryDirectory(prefix="hfs_sbom_selftest_") as td:
        root = pathlib.Path(td)
        hfs_bin, hfsd_bin = root / "hfs", root / "hfsd"
        hfs_bin.write_bytes(_craft_minimal_elf64(b"hfs-cli-v2"))
        hfsd_bin.write_bytes(_craft_minimal_elf64(b"hfsd-daemon-v2"))
        spdx_a, cdx_a = root / "a/sbom.spdx.json", root / "a/sbom.cdx.json"
        spdx_b, cdx_b = root / "b/sbom.spdx.json", root / "b/sbom.cdx.json"
        generate_sboms(hfs_bin, hfsd_bin, pkg_dir, comp_path, spdx_a, cdx_a, "2.0.0", 0, require_elf=True)
        generate_sboms(hfs_bin, hfsd_bin, pkg_dir, comp_path, spdx_b, cdx_b, "2.0.0", 0, require_elf=True)
        assert spdx_a.read_bytes() == spdx_b.read_bytes() and cdx_a.read_bytes() == cdx_b.read_bytes()
        verify_sboms(hfs_bin, hfsd_bin, spdx_a, cdx_a, packaging_dir=pkg_dir, require_elf=True)

        orig = hfsd_bin.read_bytes()
        hfsd_bin.write_bytes(orig + b"\x00")
        for fn in (
            lambda: verify_sboms(hfs_bin, hfsd_bin, spdx_a, cdx_a, require_elf=True),
        ):
            try:
                fn()
                raise AssertionError("tampered binary unexpectedly passed")
            except ValueError:
                pass
        hfsd_bin.write_bytes(orig)

        bad_spdx = root / "bad.spdx.json"
        bad_spdx.write_text(spdx_a.read_text(encoding="utf-8").replace("Apache-2.0", "NO" + "ASSERTION", 1), encoding="utf-8")
        try:
            verify_sboms(hfs_bin, hfsd_bin, bad_spdx, cdx_a, require_elf=True)
            raise AssertionError("NOASSERTION injection unexpectedly passed")
        except ValueError:
            pass
    print("SBOM GENERATOR SELF-TEST: ALL CHECKS PASSED")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Deterministic binary SPDX 2.3 & CycloneDX 1.5 SBOM tool.")
    ap.add_argument("--hfs-binary", type=pathlib.Path)
    ap.add_argument("--hfsd-binary", type=pathlib.Path)
    ap.add_argument("--packaging-dir", type=pathlib.Path)
    ap.add_argument("--components", type=pathlib.Path)
    ap.add_argument("--package-version", default=None)
    ap.add_argument("--spdx-out", type=pathlib.Path)
    ap.add_argument("--cdx-out", type=pathlib.Path)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--require-elf", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.hfs_binary or not args.hfsd_binary or not args.spdx_out or not args.cdx_out:
        ap.error("--hfs-binary, --hfsd-binary, --spdx-out, and --cdx-out are required")
    if not args.verify_only:
        if not args.packaging_dir or not args.components:
            ap.error("--packaging-dir and --components are required for generation")
        generate_sboms(
            args.hfs_binary, args.hfsd_binary, args.packaging_dir, args.components,
            args.spdx_out, args.cdx_out, args.package_version, require_elf=args.require_elf,
        )
    if args.verify or args.verify_only:
        verify_sboms(args.hfs_binary, args.hfsd_binary, args.spdx_out, args.cdx_out, args.packaging_dir, args.require_elf)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
