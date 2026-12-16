#!/usr/bin/env python3
"""Fail-closed validator for M-055 frozen Wave-6 qualification profiles (PLT-014).

Validates compatibility/w6/qualification_profiles.json:
  - schema harnessfs.w6.qualification_profiles.v1
  - canonical unsigned manifest_sha256
  - real OpenSSL 3 Ed25519 signature over canonical unsigned bytes
  - predecessor lock to M-050 / HFS-C-0060 (including m050_qualification.yaml Ed25519 sig)
  - exact 22 INITIAL_QUALIFICATION_TARGETS x 7 admissible shard_bytes = 154 profiles
  - required_format_features_mask 0x0E3F & retired_bits_forbidden_mask 0x01C0
  - cross-check against Docs/refactor/verify/advisor_query.py (QUALIFIED_SIGNED +
    negative tampered/forged/unsigned fail-closed rejection).

Pure Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

EXPECTED_SCHEMA = "harnessfs.w6.qualification_profiles.v1"
EXPECTED_GATE_ID = "M-055"
EXPECTED_LAYER = "L6"
EXPECTED_FORMAT_MASK = "0x0E3F"
EXPECTED_RETIRED_MASK = "0x01C0"
EXPECTED_PREDECESSOR_GATE = "HFS-C-0060"
EXPECTED_M050_QUAL_PATH = "Artifacts/evidence/refactor_v20/m050_qualification.yaml"
EXPECTED_FINAL_LOC_PATH = "Artifacts/execution/final_loc/community.yaml"
EXPECTED_POST_STATE_PATH = "Artifacts/evidence/HFS-C-0060/post_state_commit.yaml"

ADMISSIBLE_SHARD_BYTES: Tuple[int, ...] = (
    4 * 1024,
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1 * 1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
)

INITIAL_QUALIFICATION_TARGETS: Set[Tuple[Tuple[int, int], ...]] = {
    tuple(sorted(zip(s, p), key=lambda x: (-x[0], x[1])))
    for s, p in [
        ((2,), (1,)),
        ((3,), (1,)),
        ((4,), (1,)),
        ((8,), (1,)),
        ((8,), (2,)),
        ((4, 4), (1, 1)),
        ((4, 4), (1, 2)),
        ((4, 4), (2, 2)),
        ((8, 4), (1, 1)),
        ((8, 4), (1, 2)),
        ((8, 4), (2, 1)),
        ((8, 8), (1, 1)),
        ((8, 8), (1, 2)),
        ((8, 8), (2, 2)),
        ((4, 4, 4), (1, 1, 1)),
        ((16, 8), (1, 1)),
        ((16, 8), (2, 1)),
        ((16, 16), (1, 1)),
        ((16, 16), (1, 2)),
        ((16, 16), (2, 2)),
        ((8, 8, 8), (1, 1, 1)),
        ((8, 8, 8), (1, 1, 2)),
    ]
}

HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _prod(nums: Sequence[int]) -> int:
    total = 1
    for n in nums:
        total *= n
    return total


def canonical_geom_key(sides: Sequence[int], parities: Sequence[int]) -> Tuple[Tuple[int, int], ...]:
    return tuple(sorted(zip(sides, parities), key=lambda x: (-x[0], x[1])))


def canonical_unsigned_bytes(data: Dict[str, Any]) -> bytes:
    unsigned = {
        k: v
        for k, v in data.items()
        if k not in ("ed25519_signature_hex", "manifest_sha256")
    }
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def resolve_openssl3(preferred: Optional[str] = None) -> Tuple[str, str]:
    candidates: List[str] = []
    if preferred:
        candidates.append(preferred)
    brew_openssl = "/opt/homebrew/opt/openssl@3/bin/openssl"
    if pathlib.Path(brew_openssl).is_file():
        candidates.append(brew_openssl)
    path_openssl = shutil.which("openssl")
    if path_openssl and path_openssl not in candidates:
        candidates.append(path_openssl)

    seen_errors: List[str] = []
    for cand in candidates:
        try:
            proc = subprocess.run(
                [cand, "version"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            seen_errors.append(f"{cand}: {exc}")
            continue
        ver = (proc.stdout or proc.stderr).strip()
        if proc.returncode == 0 and (ver.startswith("OpenSSL 3.") or ver.startswith("OpenSSL 4.")):
            return cand, ver
        seen_errors.append(f"{cand}: unsupported version '{ver}'")
    raise RuntimeError(f"OpenSSL 3 binary with Ed25519 support is required ({seen_errors})")


def verify_ed25519_signature(
    openssl_bin: str,
    pub_pem_text: str,
    payload_bytes: bytes,
    sig_hex: str,
) -> Tuple[bool, Optional[str]]:
    if not HEX128_RE.match(sig_hex):
        return False, "E_UNQUALIFIED_PROFILE: ed25519_signature_hex must be 128 hex characters"
    with tempfile.TemporaryDirectory(prefix="hfs_w6_ed25519_") as td:
        tdir = pathlib.Path(td)
        pub_f = tdir / "pub.pem"
        msg_f = tdir / "msg.bin"
        sig_f = tdir / "sig.bin"
        pub_f.write_text(pub_pem_text, encoding="utf-8")
        msg_f.write_bytes(payload_bytes)
        sig_f.write_bytes(bytes.fromhex(sig_hex))
        proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_f),
                "-rawin",
                "-in",
                str(msg_f),
                "-sigfile",
                str(sig_f),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:160]
            return False, f"E_UNQUALIFIED_PROFILE: OpenSSL 3 Ed25519 verification failed: {detail}"
    return True, None


def _load_advisor_query_module(repo_root: pathlib.Path) -> Any:
    aq_path = repo_root / "Docs/refactor/verify/advisor_query.py"
    if not aq_path.is_file():
        raise RuntimeError(f"advisor_query.py not found at {aq_path}")
    spec = importlib.util.spec_from_file_location("hfs_w6_advisor_query_crosscheck", str(aq_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module spec for {aq_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ensure_openssl3_on_path(openssl_bin: str) -> str:
    old_path = os.environ.get("PATH", "")
    bin_dir = str(pathlib.Path(openssl_bin).resolve().parent)
    parts = old_path.split(os.pathsep) if old_path else []
    if not parts or parts[0] != bin_dir:
        os.environ["PATH"] = f"{bin_dir}{os.pathsep}{old_path}" if old_path else bin_dir
    return old_path


def run_advisor_crosscheck(
    repo_root: pathlib.Path,
    manifest_path: pathlib.Path,
    pub_pem_text: str,
    openssl_bin: str,
    errors: List[str],
) -> bool:
    old_path = _ensure_openssl3_on_path(openssl_bin)
    try:
        aq = _load_advisor_query_module(repo_root)
        if set(aq.INITIAL_QUALIFICATION_TARGETS) != INITIAL_QUALIFICATION_TARGETS:
            errors.append("advisor_query.INITIAL_QUALIFICATION_TARGETS diverges from PLT-014 validator set")
            return False
        if tuple(aq.ADMISSIBLE_SHARD_BYTES) != ADMISSIBLE_SHARD_BYTES:
            errors.append("advisor_query.ADMISSIBLE_SHARD_BYTES diverges from PLT-014 validator tuple")
            return False

        with tempfile.TemporaryDirectory(prefix="hfs_w6_aq_xcheck_") as td:
            tdir = pathlib.Path(td)
            pub_f = tdir / "pub.pem"
            pub_f.write_text(pub_pem_text, encoding="utf-8")

            # Positive: real manifest verifies as QUALIFIED_SIGNED
            man, verified, err = aq.load_signed_qualification_manifest(str(manifest_path), str(pub_f))
            if err is not None or not verified or man is None:
                errors.append(f"advisor_query failed to verify valid manifest: verified={verified}, err={err}")
                return False

            probes = [
                ((2,), (1,), 4096, 1, 2),
                ((4,), (1,), 1048576, 1, 4),
                ((4, 4), (1, 1), 1048576, 1, 16),
                ((8, 8), (1, 2), 4194304, 1, 64),
                ((8, 8, 8), (1, 1, 2), 16777216, 16, 8192),
            ]
            for sides, parities, sb, cells, nodes in probes:
                st = aq.check_signed_qualification(sides, parities, sb, cells, nodes, "any", man, verified)
                if st != "QUALIFIED_SIGNED":
                    errors.append(
                        f"advisor_query returned {st!r} instead of QUALIFIED_SIGNED for {sides}/{parities}/{sb}"
                    )
                    return False

            # Negative 1: unsigned / no public key must NEVER return QUALIFIED_SIGNED
            man_u, ver_u, err_u = aq.load_signed_qualification_manifest(str(manifest_path), None)
            if err_u is not None or ver_u is not False or man_u is None:
                errors.append(
                    f"advisor_query unsigned check unexpected result: verified={ver_u}, err={err_u}"
                )
                return False
            st_u = aq.check_signed_qualification((4,), (1,), 1048576, 1, 4, "any", man_u, ver_u)
            if st_u == "QUALIFIED_SIGNED":
                errors.append("advisor_query returned QUALIFIED_SIGNED without public-key verification")
                return False

            # Negative 2: tampered JSON body fails closed
            raw_text = manifest_path.read_text(encoding="utf-8")
            tampered_p = tdir / "tampered.json"
            tampered_p.write_text(raw_text.replace(EXPECTED_FORMAT_MASK, "0x0FFF"), encoding="utf-8")
            _, bad_ver, bad_err = aq.load_signed_qualification_manifest(str(tampered_p), str(pub_f))
            if bad_ver or bad_err is None:
                errors.append("advisor_query failed to reject tampered manifest")
                return False

            # Negative 3: forged 128-hex signature with recomputed manifest_sha256 fails closed
            forged = json.loads(raw_text)
            forged["ed25519_signature_hex"] = "ab" * 64
            forged["manifest_sha256"] = hashlib.sha256(canonical_unsigned_bytes(forged)).hexdigest()
            forged_p = tdir / "forged.json"
            forged_p.write_text(json.dumps(forged, indent=2, sort_keys=True), encoding="utf-8")
            _, f_ver, f_err = aq.load_signed_qualification_manifest(str(forged_p), str(pub_f))
            if f_ver or f_err is None:
                errors.append("advisor_query failed to reject forged 128-hex signature")
                return False
        return True
    finally:
        os.environ["PATH"] = old_path


def validate_qualification_manifest(
    manifest_path: pathlib.Path,
    repo_root: pathlib.Path,
    public_key_pem_path: Optional[pathlib.Path] = None,
    openssl_bin_override: Optional[str] = None,
    verify_predecessor_files: bool = True,
    advisor_crosscheck: bool = True,
) -> Tuple[bool, Dict[str, Any]]:
    errors: List[str] = []
    openssl_bin = ""
    openssl_version = ""
    try:
        openssl_bin, openssl_version = resolve_openssl3(openssl_bin_override)
    except RuntimeError as exc:
        errors.append(str(exc))

    if not manifest_path.is_file():
        errors.append(f"E_UNQUALIFIED_PROFILE: qualification manifest not found: {manifest_path}")
        return False, {"passed": False, "errors": errors}

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"E_UNQUALIFIED_PROFILE: malformed qualification JSON: {exc}")
        return False, {"passed": False, "errors": errors}

    if not isinstance(data, dict):
        errors.append("E_UNQUALIFIED_PROFILE: qualification manifest root must be a JSON object")
        return False, {"passed": False, "errors": errors}

    schema = str(data.get("schema", ""))
    if schema != EXPECTED_SCHEMA:
        errors.append(f"E_UNQUALIFIED_PROFILE: expected schema '{EXPECTED_SCHEMA}', got {schema!r}")
    if data.get("gate_id") != EXPECTED_GATE_ID:
        errors.append(f"expected gate_id '{EXPECTED_GATE_ID}', got {data.get('gate_id')!r}")
    if data.get("layer") != EXPECTED_LAYER:
        errors.append(f"expected layer '{EXPECTED_LAYER}', got {data.get('layer')!r}")

    for field in ("signer_key_id", "signer_kind", "signer_public_key_pem"):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing non-empty string field '{field}'")

    pub_pem_text = str(data.get("signer_public_key_pem", ""))
    if public_key_pem_path is not None:
        if not public_key_pem_path.is_file():
            errors.append(f"external public key PEM not found: {public_key_pem_path}")
        else:
            pub_pem_text = public_key_pem_path.read_text(encoding="utf-8")
    if "-----BEGIN PUBLIC KEY-----" not in pub_pem_text or "-----END PUBLIC KEY-----" not in pub_pem_text:
        errors.append("signer_public_key_pem is not a valid PEM public key")

    declared_sha = str(data.get("manifest_sha256", ""))
    sig_hex = str(data.get("ed25519_signature_hex", ""))
    if not HEX64_RE.match(declared_sha):
        errors.append("E_UNQUALIFIED_PROFILE: manifest_sha256 must be 64 hex characters")
    if not HEX128_RE.match(sig_hex):
        errors.append("E_UNQUALIFIED_PROFILE: ed25519_signature_hex must be 128 hex characters")

    unsigned_bytes = canonical_unsigned_bytes(data)
    computed_sha = hashlib.sha256(unsigned_bytes).hexdigest()
    if HEX64_RE.match(declared_sha) and computed_sha != declared_sha.lower():
        errors.append(
            f"E_UNQUALIFIED_PROFILE: canonical manifest_sha256 mismatch "
            f"(computed {computed_sha[:16]} != declared {declared_sha[:16]})"
        )

    signature_verified = False
    if openssl_bin and HEX128_RE.match(sig_hex) and "-----BEGIN PUBLIC KEY-----" in pub_pem_text:
        sig_ok, sig_err = verify_ed25519_signature(openssl_bin, pub_pem_text, unsigned_bytes, sig_hex)
        signature_verified = sig_ok
        if not sig_ok and sig_err:
            errors.append(sig_err)

    # Successor selector & feature-bit mask checks
    sel = data.get("successor_selector")
    fmt_mask = ""
    ret_mask = ""
    if not isinstance(sel, dict):
        errors.append("missing successor_selector object")
    else:
        if sel.get("active_phase") != "wave6_successor":
            errors.append(f"successor_selector.active_phase must be 'wave6_successor', got {sel.get('active_phase')!r}")
        if sel.get("authoritative_path") != "Docs/refactor/00_Master_Refactor_Blueprint.md":
            errors.append("successor_selector.authoritative_path mismatch")
        if sel.get("evidence_namespace") != "Artifacts/w6/":
            errors.append("successor_selector.evidence_namespace must be 'Artifacts/w6/'")
        fmt_mask = str(sel.get("required_format_features_mask", ""))
        ret_mask = str(sel.get("retired_bits_forbidden_mask", ""))
        if fmt_mask != EXPECTED_FORMAT_MASK:
            errors.append(
                f"successor_selector.required_format_features_mask must be '{EXPECTED_FORMAT_MASK}', got {fmt_mask!r}"
            )
        if ret_mask != EXPECTED_RETIRED_MASK:
            errors.append(
                f"successor_selector.retired_bits_forbidden_mask must be '{EXPECTED_RETIRED_MASK}', got {ret_mask!r}"
            )
        try:
            fmt_int = int(fmt_mask, 16)
            ret_int = int(ret_mask, 16)
            if (fmt_int & ret_int) != 0:
                errors.append("required_format_features_mask overlaps retired_bits_forbidden_mask")
        except ValueError:
            errors.append("feature/retired masks must be hexadecimal strings")

    # Predecessor lock (M-050 / HFS-C-0060)
    pred = data.get("predecessor_lock")
    pred_gate = ""
    if not isinstance(pred, dict):
        errors.append("missing predecessor_lock object")
    else:
        pred_gate = str(pred.get("final_master_gate_id", ""))
        if pred_gate != EXPECTED_PREDECESSOR_GATE:
            errors.append(
                f"predecessor_lock.final_master_gate_id must be '{EXPECTED_PREDECESSOR_GATE}', got {pred_gate!r}"
            )
        if not HEX40_RE.match(str(pred.get("m050_commit_sha", ""))):
            errors.append("predecessor_lock.m050_commit_sha must be a 40-hex git commit SHA")
        for digest_k in ("m050_qualification_sha256", "stage1_handoff_inputs_sha256", "blueprint_state_sha256"):
            if not HEX64_RE.match(str(pred.get(digest_k, ""))):
                errors.append(f"predecessor_lock.{digest_k} must be a 64-hex SHA-256 digest")
        m050_rel = str(pred.get("m050_qualification_path", ""))
        if m050_rel != EXPECTED_M050_QUAL_PATH:
            errors.append(
                f"predecessor_lock.m050_qualification_path must be '{EXPECTED_M050_QUAL_PATH}', got {m050_rel!r}"
            )
        term = pred.get("expected_terminal_paths")
        if not isinstance(term, dict):
            errors.append("predecessor_lock.expected_terminal_paths must be an object")
        else:
            if term.get("final_loc_reconciliation") != EXPECTED_FINAL_LOC_PATH:
                errors.append("predecessor_lock.expected_terminal_paths.final_loc_reconciliation mismatch")
            if term.get("post_state_commit") != EXPECTED_POST_STATE_PATH:
                errors.append("predecessor_lock.expected_terminal_paths.post_state_commit mismatch")

        if verify_predecessor_files and m050_rel == EXPECTED_M050_QUAL_PATH:
            m050_file = repo_root / m050_rel
            m050_sig = repo_root / (m050_rel + ".sig")
            m050_pub = repo_root / "Artifacts/evidence/refactor_v20/m050_test_signer.pub.pem"
            if not m050_file.is_file():
                errors.append(f"predecessor M-050 qualification file missing: {m050_rel}")
            else:
                m050_bytes = m050_file.read_bytes()
                m050_actual_sha = hashlib.sha256(m050_bytes).hexdigest()
                if m050_actual_sha != str(pred.get("m050_qualification_sha256", "")).lower():
                    errors.append("predecessor_lock.m050_qualification_sha256 does not match file on disk")
                try:
                    m050_doc = json.loads(m050_bytes.decode("utf-8"))
                    if m050_doc.get("final_master_gate_id") != EXPECTED_PREDECESSOR_GATE:
                        errors.append("m050_qualification.yaml final_master_gate_id mismatch")
                except Exception as exc:
                    errors.append(f"failed to parse m050_qualification.yaml: {exc}")
                if openssl_bin and m050_sig.is_file() and m050_pub.is_file():
                    m_ok, m_err = verify_ed25519_signature(
                        openssl_bin,
                        m050_pub.read_text(encoding="utf-8"),
                        m050_bytes,
                        m050_sig.read_text(encoding="utf-8").strip(),
                    )
                    if not m_ok:
                        errors.append(f"predecessor M-050 Ed25519 signature verification failed: {m_err}")
                elif not m050_sig.is_file() or not m050_pub.is_file():
                    errors.append("predecessor M-050 signature or signer public key file missing")

    # Qualified profiles matrix: exact 22 INITIAL_QUALIFICATION_TARGETS x 7 admissible shard_bytes = 154
    profiles = data.get("qualified_profiles")
    seen_tuples: Set[Tuple[Tuple[Tuple[int, int], ...], int]] = set()
    unique_geoms: Set[Tuple[Tuple[int, int], ...]] = set()
    seen_shards: Set[int] = set()

    if not isinstance(profiles, list):
        errors.append("qualified_profiles must be a list")
        profiles = []
    else:
        expected_total = len(INITIAL_QUALIFICATION_TARGETS) * len(ADMISSIBLE_SHARD_BYTES)
        if len(profiles) != expected_total:
            errors.append(
                f"qualified_profiles count must be {expected_total} (22 x 7), got {len(profiles)}"
            )
        for idx, prof in enumerate(profiles):
            if not isinstance(prof, dict):
                errors.append(f"qualified_profiles[{idx}] must be an object")
                continue
            sides = prof.get("sides")
            parities = prof.get("parities")
            sb = prof.get("shard_bytes")
            max_cells = prof.get("max_qualified_cells")
            max_nodes = prof.get("max_qualified_nodes")
            if (
                not isinstance(sides, list)
                or not isinstance(parities, list)
                or not sides
                or len(sides) != len(parities)
                or not all(_is_exact_int(s) and s >= 2 for s in sides)
                or not all(_is_exact_int(p) and p in (1, 2) for p in parities)
            ):
                errors.append(f"qualified_profiles[{idx}] invalid sides/parities: {sides}/{parities}")
                continue
            if not _is_exact_int(sb) or sb not in ADMISSIBLE_SHARD_BYTES:
                errors.append(f"qualified_profiles[{idx}] inadmissible shard_bytes: {sb!r}")
                continue
            cell_nodes = _prod(sides)
            if not _is_exact_int(max_cells) or max_cells < 1:
                errors.append(f"qualified_profiles[{idx}] invalid max_qualified_cells: {max_cells!r}")
            if not _is_exact_int(max_nodes) or max_nodes < cell_nodes:
                errors.append(
                    f"qualified_profiles[{idx}] max_qualified_nodes {max_nodes!r} < cell_nodes {cell_nodes}"
                )
            if prof.get("fault_cells_verified") is not True:
                errors.append(f"qualified_profiles[{idx}] fault_cells_verified must be true")
            if not isinstance(prof.get("domain_layout"), str) or not prof["domain_layout"].strip():
                errors.append(f"qualified_profiles[{idx}] missing domain_layout")
            if not isinstance(prof.get("profile_class"), str) or not prof["profile_class"].strip():
                errors.append(f"qualified_profiles[{idx}] missing profile_class")
            if not isinstance(prof.get("hardware_signoff_status"), str) or not prof["hardware_signoff_status"].strip():
                errors.append(f"qualified_profiles[{idx}] missing hardware_signoff_status")

            ckey = canonical_geom_key(sides, parities)
            if ckey not in INITIAL_QUALIFICATION_TARGETS:
                errors.append(f"qualified_profiles[{idx}] geometry {ckey} not in INITIAL_QUALIFICATION_TARGETS")
            tup = (ckey, sb)
            if tup in seen_tuples:
                errors.append(f"duplicate qualified_profile tuple: {ckey} @ {sb}")
            seen_tuples.add(tup)
            unique_geoms.add(ckey)
            seen_shards.add(sb)

        expected_tuples = {(g, sb) for g in INITIAL_QUALIFICATION_TARGETS for sb in ADMISSIBLE_SHARD_BYTES}
        missing_tuples = expected_tuples - seen_tuples
        if missing_tuples:
            errors.append(
                f"qualified_profiles missing {len(missing_tuples)} expected (geometry, shard_bytes) entries"
            )

    advisor_ok = False
    if advisor_crosscheck and not errors and openssl_bin:
        advisor_ok = run_advisor_crosscheck(repo_root, manifest_path, pub_pem_text, openssl_bin, errors)

    passed = len(errors) == 0
    report: Dict[str, Any] = {
        "passed": passed,
        "python_version": sys.version.split()[0],
        "openssl_version": openssl_version,
        "schema": schema,
        "manifest_sha256": computed_sha,
        "profiles_count": len(profiles),
        "unique_geometries": len(unique_geoms),
        "shard_sizes": sorted(seen_shards),
        "predecessor_gate_id": pred_gate,
        "format_features_mask": fmt_mask,
        "retired_bits_forbidden_mask": ret_mask,
        "signature_verified": signature_verified,
        "advisor_crosscheck_passed": advisor_ok,
        "errors": errors,
    }
    return passed, report


def run_self_test(repo_root: pathlib.Path, openssl_bin_override: Optional[str] = None) -> None:
    qp_path = repo_root / "compatibility/w6/qualification_profiles.json"
    ok, rep = validate_qualification_manifest(
        qp_path,
        repo_root,
        openssl_bin_override=openssl_bin_override,
        verify_predecessor_files=True,
        advisor_crosscheck=True,
    )
    if not ok:
        raise RuntimeError(f"self-test positive check failed: {rep['errors']}")

    base = json.loads(qp_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="hfs_w6_qp_selftest_") as td:
        tdir = pathlib.Path(td)

        def write_and_expect_fail(name: str, obj: Dict[str, Any], recompute_sha: bool = False) -> None:
            if recompute_sha:
                obj["manifest_sha256"] = hashlib.sha256(canonical_unsigned_bytes(obj)).hexdigest()
            p = tdir / f"{name}.json"
            p.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding="utf-8")
            bad_ok, _ = validate_qualification_manifest(
                p,
                repo_root,
                openssl_bin_override=openssl_bin_override,
                verify_predecessor_files=True,
                advisor_crosscheck=False,
            )
            if bad_ok:
                raise RuntimeError(f"self-test negative case '{name}' unexpectedly passed")

        # 1. Tampered body
        c1 = copy.deepcopy(base)
        c1["successor_selector"]["required_format_features_mask"] = "0x0FFF"
        write_and_expect_fail("tampered_body", c1, recompute_sha=False)

        # 2. Forged 128-hex signature with recomputed manifest_sha256
        c2 = copy.deepcopy(base)
        c2["ed25519_signature_hex"] = "cd" * 64
        write_and_expect_fail("forged_sig", c2, recompute_sha=True)

        # 3. Wrong schema
        c3 = copy.deepcopy(base)
        c3["schema"] = "harnessfs.w6.qualification_profiles.v99"
        write_and_expect_fail("wrong_schema", c3, recompute_sha=True)

        # 4. Wrong predecessor gate
        c4 = copy.deepcopy(base)
        c4["predecessor_lock"]["final_master_gate_id"] = "HFS-C-9999"
        write_and_expect_fail("wrong_predecessor", c4, recompute_sha=True)

        # 5. Missing/corrupted retired 0x01C0 guard
        c5 = copy.deepcopy(base)
        c5["successor_selector"]["retired_bits_forbidden_mask"] = "0x0000"
        write_and_expect_fail("corrupted_retired_mask", c5, recompute_sha=True)

        # 6. Dropped 1 profile (153 != 154)
        c6 = copy.deepcopy(base)
        c6["qualified_profiles"] = c6["qualified_profiles"][:-1]
        write_and_expect_fail("dropped_profile", c6, recompute_sha=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed validator for M-055 frozen Wave-6 qualification_profiles.json."
    )
    parser.add_argument(
        "--repo-root",
        default=str(pathlib.Path(__file__).resolve().parents[3]),
        help="Repository root directory.",
    )
    parser.add_argument(
        "--manifest",
        default="compatibility/w6/qualification_profiles.json",
        help="Path to qualification_profiles.json.",
    )
    parser.add_argument(
        "--public-key-pem",
        default=None,
        help="Optional external Ed25519 public key PEM file.",
    )
    parser.add_argument(
        "--openssl-bin",
        default=None,
        help="Optional OpenSSL 3 binary path.",
    )
    parser.add_argument(
        "--skip-advisor-crosscheck",
        action="store_true",
        help="Skip cross-checking Docs/refactor/verify/advisor_query.py.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in positive/negative self-tests.")
    args = parser.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    if args.self_test:
        run_self_test(repo_root, openssl_bin_override=args.openssl_bin)
        print(f"validate_qualification_profiles --self-test (Python {sys.version.split()[0]}): OK")
        return 0

    manifest_path = pathlib.Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = repo_root / manifest_path
    pub_path = pathlib.Path(args.public_key_pem) if args.public_key_pem else None
    if pub_path is not None and not pub_path.is_absolute():
        pub_path = repo_root / pub_path

    passed, report = validate_qualification_manifest(
        manifest_path=manifest_path,
        repo_root=repo_root,
        public_key_pem_path=pub_path,
        openssl_bin_override=args.openssl_bin,
        verify_predecessor_files=True,
        advisor_crosscheck=not args.skip_advisor_crosscheck,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if passed else "FAIL"
        print(
            f"[validate_qualification_profiles] {status} | profiles={report.get('profiles_count', 0)} "
            f"geoms={report.get('unique_geometries', 0)} sig={report.get('signature_verified')} "
            f"advisor={report.get('advisor_crosscheck_passed')} mask={report.get('format_features_mask')}/"
            f"{report.get('retired_bits_forbidden_mask')}"
        )
        for err in report.get("errors", []):
            print(f"ERROR: {err}", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
