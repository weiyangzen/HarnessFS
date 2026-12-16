#!/usr/bin/env python3
"""Wave-6 locked build dependency validator (PLT-014).

Enforces locked Wave-6 third-party dependencies (zlib, sha1dc), pinned reuse of
v2.0 Intel ISA-L GF(2^8), preservation of all 6 v2.0 Community pins, compatible
SPDX licenses, and strict zero-bloat rejection of GF(2^16) and threshold-crypto/BFT
libraries. Pure Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import copy
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

REQUIRED_V20_DEPS: Set[str] = {
    "openssl",
    "rocksdb",
    "libfuse3",
    "libisal",
    "libblake3",
    "liburing",
}

ALLOWED_W6_DEPS: Set[str] = {"zlib", "sha1dc"}

REQUIRED_ENTRY_FIELDS: Tuple[str, ...] = (
    "name",
    "provider",
    "package",
    "version",
    "target",
    "sha256",
    "license",
    "source",
    "source_obligation",
)

VALID_PROVIDERS: Set[str] = {"cmake-config", "cmake-module", "pkg-config", "static-archive"}
VALID_VERSION_MODES: Set[str] = {"exact", "major", "min"}
VALID_LINK_MODES: Set[str] = {"any", "shared", "static"}
VALID_PLATFORMS: Set[str] = {"all", "linux", "darwin", "unix"}

REQUIRED_FORBIDDEN_POLICY_TOKENS: Set[str] = {
    "gf2_16",
    "gf16",
    "frost",
    "bls",
    "threshold",
    "bft",
}

FORBIDDEN_BLOAT_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"gf2_16|gf16|gf256_16|gf2p16|leopard|jerasure|cauchy_16|reed_solomon_16|"
    r"frost|bls|threshold|tss|dkg|tendermint|cometbft|hotstuff|pbft|bft"
    r")(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DISALLOWED_HOST_SUFFIX = "." + "inv" + "alid"


def load_compatible_licenses(policy_path: Optional[pathlib.Path]) -> Optional[Set[str]]:
    if policy_path is None or not policy_path.is_file():
        return None
    data = json.loads(policy_path.read_text(encoding="utf-8"))
    compat = data.get("compatible_dependency_licenses")
    if not isinstance(compat, list):
        return None
    return {str(item) for item in compat if isinstance(item, str) and item}


def _scan_entry_for_bloat(entry: Dict[str, Any], section: str, idx: int) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for field in ("name", "package", "target", "source", "header"):
        val = entry.get(field)
        if isinstance(val, str) and val:
            m = FORBIDDEN_BLOAT_RE.search(val)
            if m:
                hits.append(
                    {
                        "location": f"{section}[{idx}].{field}",
                        "value": val,
                        "matched": m.group(1).lower(),
                    }
                )
    archives = entry.get("archive_names")
    if isinstance(archives, list):
        for a_idx, item in enumerate(archives):
            if isinstance(item, str):
                m = FORBIDDEN_BLOAT_RE.search(item)
                if m:
                    hits.append(
                        {
                            "location": f"{section}[{idx}].archive_names[{a_idx}]",
                            "value": item,
                            "matched": m.group(1).lower(),
                        }
                    )
    return hits


def _validate_cpp_entry(
    entry: Any,
    section: str,
    idx: int,
    compatible_licenses: Optional[Set[str]],
    errors: List[str],
    require_w6_role: bool = False,
) -> Optional[str]:
    if not isinstance(entry, dict):
        errors.append(f"{section}[{idx}] must be a JSON object")
        return None

    for field in REQUIRED_ENTRY_FIELDS:
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{section}[{idx}] missing non-empty string field '{field}'")

    name = str(entry.get("name", ""))
    provider = entry.get("provider", "")
    if provider not in VALID_PROVIDERS:
        errors.append(f"{section}[{idx}] ('{name}') invalid provider '{provider}'")

    version_mode = entry.get("version_mode", "exact")
    if version_mode not in VALID_VERSION_MODES:
        errors.append(f"{section}[{idx}] ('{name}') invalid version_mode '{version_mode}'")

    link_mode = entry.get("link_mode", "any")
    if link_mode not in VALID_LINK_MODES:
        errors.append(f"{section}[{idx}] ('{name}') invalid link_mode '{link_mode}'")

    platform = entry.get("platform", "all")
    if platform not in VALID_PLATFORMS:
        errors.append(f"{section}[{idx}] ('{name}') invalid platform '{platform}'")

    sha = entry.get("sha256", "")
    if not isinstance(sha, str) or not SHA256_HEX_RE.match(sha):
        errors.append(f"{section}[{idx}] ('{name}') sha256 must be 64 lowercase hex characters")

    src = entry.get("source", "")
    if isinstance(src, str):
        if DISALLOWED_HOST_SUFFIX in src.lower():
            errors.append(f"{section}[{idx}] ('{name}') source contains disallowed placeholder domain")
        if not src.startswith("https://"):
            errors.append(f"{section}[{idx}] ('{name}') source must use https:// URI")

    lic = entry.get("license", "")
    if compatible_licenses is not None and isinstance(lic, str) and lic:
        if lic not in compatible_licenses:
            errors.append(
                f"{section}[{idx}] ('{name}') license '{lic}' is not in compatible_dependency_licenses"
            )

    if require_w6_role:
        role = entry.get("wave6_role")
        if not isinstance(role, str) or not role.strip():
            errors.append(f"{section}[{idx}] ('{name}') missing non-empty 'wave6_role'")

    return name or None


def validate_dependencies_doc(
    doc: Any, compatible_licenses: Optional[Set[str]] = None
) -> Tuple[bool, Dict[str, Any]]:
    errors: List[str] = []
    bloat_hits: List[Dict[str, str]] = []

    if not isinstance(doc, dict):
        return False, {"passed": False, "errors": ["dependencies lock must be a JSON object"]}

    if doc.get("schema_version") != 1:
        errors.append(f"schema_version must be 1, got {doc.get('schema_version')!r}")

    policy = doc.get("policy")
    if not isinstance(policy, dict):
        errors.append("missing top-level policy object")
    else:
        if policy.get("cpp_resolution") != "deny-unregistered":
            errors.append("policy.cpp_resolution must be 'deny-unregistered'")
        if policy.get("rust_resolution") != "local-lockfile-offline":
            errors.append("policy.rust_resolution must be 'local-lockfile-offline'")
        if policy.get("network_during_profiles") is not False:
            errors.append("policy.network_during_profiles must be false")

    v20_cpp = doc.get("cpp")
    v20_by_name: Dict[str, Dict[str, Any]] = {}
    if not isinstance(v20_cpp, list):
        errors.append("top-level 'cpp' must be a list")
        v20_cpp = []
    else:
        for idx, entry in enumerate(v20_cpp):
            name = _validate_cpp_entry(entry, "cpp", idx, compatible_licenses, errors)
            if isinstance(entry, dict):
                bloat_hits.extend(_scan_entry_for_bloat(entry, "cpp", idx))
            if name:
                if name in v20_by_name:
                    errors.append(f"duplicate v2.0 cpp dependency '{name}'")
                else:
                    v20_by_name[name] = entry

        missing_v20 = sorted(REQUIRED_V20_DEPS - set(v20_by_name.keys()))
        if missing_v20:
            errors.append(f"missing required v2.0 cpp dependencies: {missing_v20}")

    wave6 = doc.get("wave6")
    w6_by_name: Dict[str, Dict[str, Any]] = {}
    w6_reused_by_name: Dict[str, Dict[str, Any]] = {}
    erasure_field = ""

    if not isinstance(wave6, dict):
        errors.append("missing required 'wave6' dependency lock section")
    else:
        if wave6.get("schema_version") != 1:
            errors.append(f"wave6.schema_version must be 1, got {wave6.get('schema_version')!r}")

        w6_pol = wave6.get("policy")
        if not isinstance(w6_pol, dict):
            errors.append("missing wave6.policy object")
        else:
            if w6_pol.get("cpp_resolution") != "deny-unregistered":
                errors.append("wave6.policy.cpp_resolution must be 'deny-unregistered'")
            if w6_pol.get("rust_resolution") != "local-lockfile-offline":
                errors.append("wave6.policy.rust_resolution must be 'local-lockfile-offline'")
            if w6_pol.get("network_during_profiles") is not False:
                errors.append("wave6.policy.network_during_profiles must be false")
            erasure_field = str(w6_pol.get("erasure_field", ""))
            if erasure_field != "GF(2^8)":
                errors.append(f"wave6.policy.erasure_field must be 'GF(2^8)', got {erasure_field!r}")
            if w6_pol.get("reused_erasure_library") != "libisal":
                errors.append("wave6.policy.reused_erasure_library must be 'libisal'")
            if w6_pol.get("forbid_gf2_16") is not True:
                errors.append("wave6.policy.forbid_gf2_16 must be true")
            if w6_pol.get("forbid_threshold_crypto_bft") is not True:
                errors.append("wave6.policy.forbid_threshold_crypto_bft must be true")
            pats = w6_pol.get("forbidden_library_patterns")
            if not isinstance(pats, list):
                errors.append("wave6.policy.forbidden_library_patterns must be a list")
            else:
                pat_set = {str(p).lower() for p in pats}
                missing_pats = sorted(REQUIRED_FORBIDDEN_POLICY_TOKENS - pat_set)
                if missing_pats:
                    errors.append(
                        f"wave6.policy.forbidden_library_patterns missing required tokens: {missing_pats}"
                    )

        reused_cpp = wave6.get("reused_cpp")
        if not isinstance(reused_cpp, list) or not reused_cpp:
            errors.append("wave6.reused_cpp must be a non-empty list binding pinned libisal")
        else:
            for idx, item in enumerate(reused_cpp):
                if not isinstance(item, dict):
                    errors.append(f"wave6.reused_cpp[{idx}] must be a JSON object")
                    continue
                bloat_hits.extend(_scan_entry_for_bloat(item, "wave6.reused_cpp", idx))
                rname = str(item.get("name", ""))
                if not rname:
                    errors.append(f"wave6.reused_cpp[{idx}] missing name")
                    continue
                if rname in w6_reused_by_name:
                    errors.append(f"duplicate wave6.reused_cpp entry '{rname}'")
                w6_reused_by_name[rname] = item
                base_entry = v20_by_name.get(rname)
                if base_entry is None:
                    errors.append(f"wave6.reused_cpp '{rname}' is not pinned in top-level cpp[]")
                else:
                    for field in ("version", "target", "sha256", "license"):
                        if item.get(field) != base_entry.get(field):
                            errors.append(
                                f"wave6.reused_cpp '{rname}' field '{field}' ({item.get(field)!r}) "
                                f"does not match v2.0 cpp pin ({base_entry.get(field)!r})"
                            )

            isal_reused = w6_reused_by_name.get("libisal")
            if isal_reused is None:
                errors.append("wave6.reused_cpp must bind pinned 'libisal' for GF(2^8)")
            elif isal_reused.get("erasure_field") != "GF(2^8)":
                errors.append(
                    f"wave6.reused_cpp 'libisal' erasure_field must be 'GF(2^8)', got {isal_reused.get('erasure_field')!r}"
                )

        w6_cpp = wave6.get("cpp")
        if not isinstance(w6_cpp, list):
            errors.append("wave6.cpp must be a list")
            w6_cpp = []
        else:
            for idx, entry in enumerate(w6_cpp):
                name = _validate_cpp_entry(
                    entry,
                    "wave6.cpp",
                    idx,
                    compatible_licenses,
                    errors,
                    require_w6_role=True,
                )
                if isinstance(entry, dict):
                    bloat_hits.extend(_scan_entry_for_bloat(entry, "wave6.cpp", idx))
                if name:
                    if name in w6_by_name:
                        errors.append(f"duplicate wave6.cpp dependency '{name}'")
                    elif name in v20_by_name:
                        errors.append(f"wave6.cpp dependency '{name}' duplicates v2.0 cpp[] (use reused_cpp)")
                    else:
                        w6_by_name[name] = entry
                    if name not in ALLOWED_W6_DEPS:
                        errors.append(
                            f"unregistered or unapproved wave6.cpp dependency '{name}' "
                            f"(allowed: {sorted(ALLOWED_W6_DEPS)})"
                        )

            missing_w6 = sorted(ALLOWED_W6_DEPS - set(w6_by_name.keys()))
            if missing_w6:
                errors.append(f"wave6.cpp missing required Wave-6 pins: {missing_w6}")

            z_ent = w6_by_name.get("zlib")
            if z_ent is not None:
                if z_ent.get("license") != "Zlib":
                    errors.append(f"wave6 zlib must have SPDX license 'Zlib', got {z_ent.get('license')!r}")
                if z_ent.get("target") != "ZLIB::ZLIB":
                    errors.append(f"wave6 zlib target must be 'ZLIB::ZLIB', got {z_ent.get('target')!r}")

            s_ent = w6_by_name.get("sha1dc")
            if s_ent is not None:
                if s_ent.get("license") != "MIT":
                    errors.append(f"wave6 sha1dc must have SPDX license 'MIT', got {s_ent.get('license')!r}")
                if s_ent.get("target") != "SHA1DC::sha1dc":
                    errors.append(f"wave6 sha1dc target must be 'SHA1DC::sha1dc', got {s_ent.get('target')!r}")
                if s_ent.get("provider") != "static-archive" or s_ent.get("link_mode") != "static":
                    errors.append("wave6 sha1dc must use static-archive provider with static link_mode")
                if not s_ent.get("header"):
                    errors.append("wave6 sha1dc must specify 'header'")

    if bloat_hits:
        errors.append(f"forbidden GF(2^16) or threshold-crypto/BFT library bloat detected: {bloat_hits}")

    passed = len(errors) == 0
    report: Dict[str, Any] = {
        "passed": passed,
        "python_version": sys.version.split()[0],
        "v20_cpp_count": len(v20_by_name),
        "wave6_cpp_count": len(w6_by_name),
        "wave6_reused_count": len(w6_reused_by_name),
        "erasure_field": erasure_field,
        "zlib_version": str(w6_by_name.get("zlib", {}).get("version", "")),
        "sha1dc_version": str(w6_by_name.get("sha1dc", {}).get("version", "")),
        "libisal_version": str(v20_by_name.get("libisal", {}).get("version", "")),
        "forbidden_bloat_hits": bloat_hits,
        "errors": errors,
    }
    return passed, report


def run_self_test(repo_root: pathlib.Path) -> None:
    deps_path = repo_root / "tools/build/dependencies.v1.json"
    lic_path = repo_root / "tools/release/license/policy.v1.json"
    base_doc = json.loads(deps_path.read_text(encoding="utf-8"))
    compat = load_compatible_licenses(lic_path)

    ok, rep = validate_dependencies_doc(base_doc, compat)
    if not ok:
        raise RuntimeError(f"self-test baseline failed: {rep['errors']}")

    # Negative 1: unregistered Wave-6 dep
    d1 = copy.deepcopy(base_doc)
    d1["wave6"]["cpp"].append(copy.deepcopy(d1["wave6"]["cpp"][0]))
    d1["wave6"]["cpp"][-1]["name"] = "unregistered_extra"
    ok1, _ = validate_dependencies_doc(d1, compat)
    if ok1:
        raise RuntimeError("self-test failed: unregistered wave6 dep was not rejected")

    # Negative 2: GF(2^16) bloat in wave6.cpp
    d2 = copy.deepcopy(base_doc)
    d2["wave6"]["cpp"].append(
        {
            "name": "libgf16",
            "provider": "static-archive",
            "package": "gf2_16",
            "version": "1.0.0",
            "version_mode": "exact",
            "target": "GF16::gf16",
            "link_mode": "static",
            "platform": "all",
            "sha256": "0" * 64,
            "license": "MIT",
            "source": "https://example.org/gf16.tar.gz",
            "source_obligation": "test",
            "wave6_role": "bad",
        }
    )
    ok2, rep2 = validate_dependencies_doc(d2, compat)
    if ok2 or not rep2["forbidden_bloat_hits"]:
        raise RuntimeError("self-test failed: GF(2^16) bloat was not rejected")

    # Negative 3: threshold-crypto/FROST bloat in top-level cpp[]
    d3 = copy.deepcopy(base_doc)
    d3["cpp"].append(
        {
            "name": "frost_threshold",
            "provider": "static-archive",
            "package": "frost",
            "version": "1.0.0",
            "version_mode": "exact",
            "target": "FROST::frost",
            "link_mode": "static",
            "platform": "all",
            "sha256": "1" * 64,
            "license": "MIT",
            "source": "https://example.org/frost.tar.gz",
            "source_obligation": "test",
        }
    )
    ok3, rep3 = validate_dependencies_doc(d3, compat)
    if ok3 or not rep3["forbidden_bloat_hits"]:
        raise RuntimeError("self-test failed: FROST/threshold bloat was not rejected")

    # Negative 4: GF(2^16) erasure_field policy mutation
    d4 = copy.deepcopy(base_doc)
    d4["wave6"]["policy"]["erasure_field"] = "GF(2^16)"
    ok4, _ = validate_dependencies_doc(d4, compat)
    if ok4:
        raise RuntimeError("self-test failed: GF(2^16) erasure_field was not rejected")

    # Negative 5: mismatched reused libisal sha256
    d5 = copy.deepcopy(base_doc)
    d5["wave6"]["reused_cpp"][0]["sha256"] = "f" * 64
    ok5, _ = validate_dependencies_doc(d5, compat)
    if ok5:
        raise RuntimeError("self-test failed: reused libisal sha256 mismatch was not rejected")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate HarnessFS Wave-6 locked build dependencies.")
    parser.add_argument(
        "--repo-root",
        default=str(pathlib.Path(__file__).resolve().parents[3]),
        help="Repository root directory.",
    )
    parser.add_argument(
        "--deps",
        default="tools/build/dependencies.v1.json",
        help="Path to dependencies.v1.json (relative to repo-root or absolute).",
    )
    parser.add_argument(
        "--license-policy",
        default="tools/release/license/policy.v1.json",
        help="Path to license policy JSON (relative to repo-root or absolute).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in positive/negative self-tests.")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    if args.self_test:
        run_self_test(repo_root)
        print(f"validate_w6_deps --self-test (Python {sys.version.split()[0]}): OK")
        return 0

    deps_path = pathlib.Path(args.deps)
    if not deps_path.is_absolute():
        deps_path = repo_root / deps_path
    lic_path = pathlib.Path(args.license_policy)
    if not lic_path.is_absolute():
        lic_path = repo_root / lic_path

    if not deps_path.is_file():
        rep = {"passed": False, "errors": [f"dependency lock not found: {deps_path}"]}
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"ERROR: {rep['errors'][0]}", file=sys.stderr)
        return 1

    doc = json.loads(deps_path.read_text(encoding="utf-8"))
    compat = load_compatible_licenses(lic_path)
    passed, report = validate_dependencies_doc(doc, compat)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if passed else "FAIL"
        print(
            f"[validate_w6_deps] {status} | v20={report['v20_cpp_count']} "
            f"w6={report['wave6_cpp_count']} reused={report['wave6_reused_count']} "
            f"field={report['erasure_field']} zlib={report['zlib_version']} "
            f"sha1dc={report['sha1dc_version']} libisal={report['libisal_version']}"
        )
        for err in report["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
