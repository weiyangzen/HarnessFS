#!/usr/bin/env python3
"""PLT-014 unit & contract test suite: Wave-6 deps, multilingual boundaries & qualification profiles.

Compatible with both macOS /usr/bin/python3 (3.9.6) and Homebrew Python 3.15+.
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
import unittest
from typing import Any, Dict, Optional

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


def _load_module(name: str, rel_path: str) -> Any:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vmb = _load_module("plt014_vmb", "tools/build/verify_module_boundaries.py")
w6_deps = _load_module("plt014_w6_deps", "tools/build/w6/validate_w6_deps.py")
w6_qp = _load_module("plt014_w6_qp", "tools/build/w6/validate_qualification_profiles.py")


def _make_audit_args(
    repo_root: pathlib.Path,
    milestone: str = "M-060",
    build_dir: Optional[pathlib.Path] = None,
    skip_cargo: bool = True,
) -> argparse.Namespace:
    return argparse.Namespace(
        repo_root=str(repo_root),
        ir=str(REPO_ROOT / "Docs/refactor/stack_ir.json"),
        stack=str(REPO_ROOT / "Docs/refactor/blueprint_stack.json"),
        ratchet=str(REPO_ROOT / "tools/build/boundary_ratchet.v1.json"),
        milestone=milestone,
        build_dir=str(build_dir) if build_dir is not None else None,
        skip_cargo=skip_cargo,
        json=True,
    )


class TestWave6DependencyLock(unittest.TestCase):
    def setUp(self) -> None:
        self.deps_path = REPO_ROOT / "tools/build/dependencies.v1.json"
        self.lic_path = REPO_ROOT / "tools/release/license/policy.v1.json"
        self.base_doc = json.loads(self.deps_path.read_text(encoding="utf-8"))
        self.compat = w6_deps.load_compatible_licenses(self.lic_path)

    def test_real_dependencies_lock_passes_and_preserves_v20_pins(self) -> None:
        ok, rep = w6_deps.validate_dependencies_doc(self.base_doc, self.compat)
        self.assertTrue(ok, rep["errors"])
        self.assertEqual(rep["v20_cpp_count"], 6)
        self.assertEqual(rep["wave6_cpp_count"], 2)
        self.assertEqual(rep["wave6_reused_count"], 1)
        self.assertEqual(rep["erasure_field"], "GF(2^8)")
        self.assertEqual(rep["zlib_version"], "1.3.1")
        self.assertEqual(rep["sha1dc_version"], "1.0.3")
        self.assertEqual(rep["libisal_version"], "2.31.0")
        self.assertEqual(rep["forbidden_bloat_hits"], [])

    def test_rejects_unregistered_wave6_dependency(self) -> None:
        doc = copy.deepcopy(self.base_doc)
        extra = copy.deepcopy(doc["wave6"]["cpp"][0])
        extra["name"] = "unregistered_pkg"
        extra["package"] = "UnregPkg"
        extra["target"] = "Unreg::pkg"
        doc["wave6"]["cpp"].append(extra)
        ok, rep = w6_deps.validate_dependencies_doc(doc, self.compat)
        self.assertFalse(ok)
        self.assertTrue(any("unregistered" in e or "unapproved" in e for e in rep["errors"]), rep)

    def test_rejects_gf2_16_and_leopard_bloat(self) -> None:
        for bad_name, bad_pkg in (("libgf16", "gf2_16"), ("leopard_rs", "leopard"), ("jerasure_codec", "jerasure")):
            doc = copy.deepcopy(self.base_doc)
            doc["wave6"]["cpp"].append(
                {
                    "name": bad_name,
                    "provider": "static-archive",
                    "package": bad_pkg,
                    "version": "1.0.0",
                    "version_mode": "exact",
                    "target": f"{bad_name.upper()}::lib",
                    "link_mode": "static",
                    "platform": "all",
                    "sha256": "a" * 64,
                    "license": "MIT",
                    "source": f"https://example.org/{bad_name}.tar.gz",
                    "source_obligation": "test",
                    "wave6_role": "bad",
                }
            )
            ok, rep = w6_deps.validate_dependencies_doc(doc, self.compat)
            self.assertFalse(ok, f"{bad_name} unexpectedly accepted")
            self.assertTrue(len(rep["forbidden_bloat_hits"]) >= 1, rep)

    def test_rejects_threshold_crypto_and_bft_bloat(self) -> None:
        for bad_name, bad_pkg in (("libfrost", "frost"), ("blst_sig", "bls"), ("bft_consensus", "tendermint")):
            doc = copy.deepcopy(self.base_doc)
            doc["cpp"].append(
                {
                    "name": bad_name,
                    "provider": "static-archive",
                    "package": bad_pkg,
                    "version": "1.0.0",
                    "version_mode": "exact",
                    "target": f"{bad_name.upper()}::lib",
                    "link_mode": "static",
                    "platform": "all",
                    "sha256": "b" * 64,
                    "license": "MIT",
                    "source": f"https://example.org/{bad_name}.tar.gz",
                    "source_obligation": "test",
                }
            )
            ok, rep = w6_deps.validate_dependencies_doc(doc, self.compat)
            self.assertFalse(ok, f"{bad_name} unexpectedly accepted")
            self.assertTrue(len(rep["forbidden_bloat_hits"]) >= 1, rep)

    def test_rejects_policy_tampering_and_bad_licenses_or_uris(self) -> None:
        # Bad erasure_field
        d1 = copy.deepcopy(self.base_doc)
        d1["wave6"]["policy"]["erasure_field"] = "GF(2^16)"
        self.assertFalse(w6_deps.validate_dependencies_doc(d1, self.compat)[0])

        # Disabled GF16 guard
        d2 = copy.deepcopy(self.base_doc)
        d2["wave6"]["policy"]["forbid_gf2_16"] = False
        self.assertFalse(w6_deps.validate_dependencies_doc(d2, self.compat)[0])

        # Wrong zlib license
        d3 = copy.deepcopy(self.base_doc)
        d3["wave6"]["cpp"][0]["license"] = "GPL-3.0-only"
        self.assertFalse(w6_deps.validate_dependencies_doc(d3, self.compat)[0])

        # Disallowed placeholder URI
        d4 = copy.deepcopy(self.base_doc)
        d4["wave6"]["cpp"][1]["source"] = "https://mirror.example." + "inv" + "alid/sha1dc.tar.gz"
        self.assertFalse(w6_deps.validate_dependencies_doc(d4, self.compat)[0])

        # Malformed SHA-256
        d5 = copy.deepcopy(self.base_doc)
        d5["wave6"]["cpp"][0]["sha256"] = "not-a-sha256"
        self.assertFalse(w6_deps.validate_dependencies_doc(d5, self.compat)[0])

    def test_cmake_root_and_w6_policy_have_zero_defer(self) -> None:
        defer_re = re.compile(r"cmake_language\s*\(\s*" + "DE" + r"FER\b", re.IGNORECASE)
        root_cmake = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        policy_cmake = (REPO_ROOT / "tools/build/w6/w6_build_policy.cmake").read_text(encoding="utf-8")
        mod_cmake = (REPO_ROOT / "tests/build/w6/hfs-module.cmake").read_text(encoding="utf-8")
        self.assertIn("HfsBuildEntry.cmake", root_cmake)
        self.assertIn("w6_build_policy.cmake", root_cmake)
        self.assertIn("hfs_w6_validate_dependency_lock", policy_cmake)
        self.assertIn("build.w6_plt014_suite", mod_cmake)
        for name, txt in (("CMakeLists.txt", root_cmake), ("w6_build_policy.cmake", policy_cmake), ("hfs-module.cmake", mod_cmake)):
            self.assertIsNone(defer_re.search(vmb.strip_cmake_comments(txt)), f"forbidden deferred directive in {name}")


class TestMultilingualBoundaryVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.ir_data = json.loads((REPO_ROOT / "Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
        self.stack_data = json.loads((REPO_ROOT / "Docs/refactor/blueprint_stack.json").read_text(encoding="utf-8"))
        self.classifier = vmb.OwnershipClassifier(self.ir_data, stack_data=self.stack_data)

    def test_longest_component_prefix_ownership_across_all_8_blueprints(self) -> None:
        self.assertEqual(set(self.classifier.blueprints.keys()), set(vmb.REQUIRED_BLUEPRINTS.keys()))

        cases = [
            ("src/git/tree/builder.cc", "git", "GIT-001", "leaf", False, ("src", "git", "tree")),
            ("include/harnessfs/git/oid/oid.hpp", "git", "GIT-003", "leaf", False, ("include", "harnessfs", "git", "oid")),
            ("src/raid/geometry/cube.cc", "raid", "HRAID-001", "leaf", False, ("src", "raid", "geometry")),
            ("include/harnessfs/raid/codec/product.hpp", "raid", "HRAID-002", "leaf", False, ("include", "harnessfs", "raid", "codec")),
            ("model/w6/src/lib.rs", "plt", "PLT-015", "platform", False, ("model", "w6")),
            ("src/daemon/w6/gateway.cc", "plt", "PLT-016", "platform", True, ("src", "daemon", "w6")),
            ("include/harnessfs/codec/codec.hpp", "perf", "PERF-004", "leaf", False, ("include", "harnessfs", "codec")),
            ("include/harnessfs/raft/core/core.hpp", "ha", "HA-001", "leaf", False, ("include", "harnessfs", "raft")),
            ("include/harnessfs/security/ca/ca.hpp", "sec", "SEC-003", "leaf", False, ("include", "harnessfs", "security")),
            ("include/harnessfs/versioning/v2/v2.hpp", "ver", "VER-003", "leaf", False, ("include", "harnessfs", "versioning")),
            ("compatibility/w6/qualification_profiles.json", "top", "M-055", "master", False, ("compatibility", "w6", "qualification_profiles.json")),
        ]
        for rel, exp_bp, exp_item, exp_role, exp_harvest, exp_pfx in cases:
            node, pfx, ambig = self.classifier.classify_with_prefix(rel)
            self.assertEqual(ambig, [], rel)
            self.assertIsNotNone(node, rel)
            self.assertEqual(node["blueprint_id"], exp_bp, rel)
            self.assertEqual(node["item_id"], exp_item, rel)
            self.assertEqual(node["role"], exp_role, rel)
            self.assertEqual(bool(node.get("harvest", False)), exp_harvest, rel)
            self.assertEqual(pfx, exp_pfx, rel)

        # Unowned files under src/git or include/harnessfs/raid remain unowned for item check,
        # yet still classify architecturally as git/raid leaf for fail-closed edge enforcement.
        item_git, ambig_git = self.classifier.classify("src/git/unlisted.cc")
        self.assertIsNone(item_git)
        self.assertEqual(ambig_git, [])
        arch_git, _, kind_git = self.classifier.classify_architectural("src/git/unlisted.cc")
        self.assertEqual(kind_git, "arch-root")
        self.assertEqual(arch_git["blueprint_id"], "git")
        self.assertEqual(arch_git["role"], "leaf")

        arch_raid, _, kind_raid = self.classifier.classify_architectural("include/harnessfs/raid/unlisted.hpp")
        self.assertEqual(kind_raid, "arch-root")
        self.assertEqual(arch_raid["blueprint_id"], "raid")
        self.assertEqual(arch_raid["role"], "leaf")

    def test_wave6_edge_policy_matrix(self) -> None:
        git_n, _ = self.classifier.classify("src/git/tree/x.cc")
        raid_n, _ = self.classifier.classify("src/raid/geometry/x.cc")
        ha_n, _ = self.classifier.classify("include/harnessfs/raft/core/core.hpp")
        perf_n, _ = self.classifier.classify("include/harnessfs/codec/codec.hpp")
        sec_n, _ = self.classifier.classify("include/harnessfs/security/ca/ca.hpp")
        ver_n, _ = self.classifier.classify("include/harnessfs/versioning/v2/v2.hpp")
        plt_n, _ = self.classifier.classify("include/harnessfs/format/w6/header.hpp")
        harvest_n, _ = self.classifier.classify("src/daemon/w6/gateway.cc")

        # Sibling leaf <-> leaf MUST all be forbidden
        for a, b in (
            (git_n, raid_n), (raid_n, git_n),
            (git_n, ha_n), (git_n, perf_n), (git_n, sec_n), (git_n, ver_n),
            (raid_n, ha_n), (raid_n, perf_n), (raid_n, sec_n), (raid_n, ver_n),
        ):
            ok, kind = vmb.is_edge_allowed(a, b)
            self.assertFalse(ok, f"{a['blueprint_id']}->{b['blueprint_id']} unexpectedly allowed")
            self.assertEqual(kind, "leaf->leaf")

        # Non-harvest plt -> git/raid forbidden; leaf -> plt allowed; plt#PLT-016 harvest -> git/raid allowed
        self.assertEqual(vmb.is_edge_allowed(plt_n, git_n), (False, "plt->leaf"))
        self.assertEqual(vmb.is_edge_allowed(plt_n, raid_n), (False, "plt->leaf"))
        self.assertEqual(vmb.is_edge_allowed(git_n, plt_n), (True, "leaf->platform"))
        self.assertEqual(vmb.is_edge_allowed(raid_n, plt_n), (True, "leaf->platform"))
        self.assertEqual(vmb.is_edge_allowed(harvest_n, git_n), (True, "harvest->leaf"))
        self.assertEqual(vmb.is_edge_allowed(harvest_n, raid_n), (True, "harvest->leaf"))

    def test_real_clang_depfile_including_asan_ignorelist_and_synthetic_w6_rejections(self) -> None:
        cxx = shutil.which("clang++") or shutil.which("g++")
        self.assertIsNotNone(cxx, "C++20 compiler required")

        with tempfile.TemporaryDirectory(prefix="hfs_plt014_dep_") as td:
            tdir = pathlib.Path(td)
            # 1. Real clang++ -MD -MF depfile + ASan-compiled depfile
            subprocess.check_call(
                [cxx, "-std=c++20", "-Iinclude", "-MD", "-MF", str(tdir / "codec.d"), "-c", "src/codec/codec.cc", "-o", str(tdir / "codec.o")],
                cwd=str(REPO_ROOT),
            )
            subprocess.check_call(
                [cxx, "-std=c++20", "-fsanitize=address", "-Iinclude", "-MD", "-MF", str(tdir / "codec_asan.d"), "-c", "src/codec/codec.cc", "-o", str(tdir / "codec_asan.o")],
                cwd=str(REPO_ROOT),
            )
            # Also explicitly verify Apple clang asan_ignorelist.txt token skipping
            (tdir / "explicit_asan.d").write_text(
                f"{tdir}/gateway.o: \\\n"
                "  /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/clang/16/share/asan_ignorelist.txt \\\n"
                "  src/daemon/w6/gateway.cc \\\n"
                "  include/harnessfs/git/tree/tree.hpp \\\n"
                "  include/harnessfs/raid/advisor/advisor.hpp\n",
                encoding="utf-8",
            )
            passed, rep = vmb.run_audit(_make_audit_args(REPO_ROOT, milestone="M-060", build_dir=tdir, skip_cargo=True))
            self.assertTrue(passed, rep["errors"])
            self.assertGreater(rep["depfile_edges_checked"], 0)
            self.assertGreaterEqual(rep["depfile_ignorelist_tokens_skipped"], 1)
            self.assertEqual(rep["forbidden_includes_count"], 0)
            self.assertEqual(rep["defer_count"], 0)

        # 2. Negative synthetic Wave-6 depfile violations (including behind asan_ignorelist.txt!)
        bad_edges = [
            ("git_to_raid", "src/git/tree/builder.cc", "include/harnessfs/raid/geometry/cube.hpp"),
            ("raid_to_git", "src/raid/codec/product.cc", "include/harnessfs/git/oid/oid.hpp"),
            ("git_to_codec", "src/git/pack/pack.cc", "include/harnessfs/codec/codec.hpp"),
            ("raid_to_sec", "src/raid/repair/repair.cc", "include/harnessfs/security/ca/ca.hpp"),
            ("plt_to_git", "src/platform/crypto/hash.cc", "include/harnessfs/git/tree/tree.hpp"),
        ]
        for label, src_rel, dst_rel in bad_edges:
            with tempfile.TemporaryDirectory(prefix=f"hfs_plt014_neg_{label}_") as td:
                tdir = pathlib.Path(td)
                (tdir / f"{label}.d").write_text(
                    f"{tdir}/{label}.o: \\\n"
                    "  /Library/Developer/CommandLineTools/usr/lib/clang/16/share/asan_ignorelist.txt \\\n"
                    f"  {src_rel} \\\n"
                    f"  {dst_rel}\n",
                    encoding="utf-8",
                )
                passed, rep = vmb.run_audit(_make_audit_args(REPO_ROOT, milestone="M-060", build_dir=tdir, skip_cargo=True))
                self.assertFalse(passed, f"negative depfile {label} ({src_rel} -> {dst_rel}) unexpectedly passed")
                self.assertGreaterEqual(rep["forbidden_includes_count"], 1, rep)
                self.assertGreaterEqual(rep["depfile_ignorelist_tokens_skipped"], 1, rep)

    def test_offline_cargo_audit_real_and_negative_cross_leaf_crate(self) -> None:
        # Real repo offline Cargo metadata check at M-060
        passed, rep = vmb.run_audit(_make_audit_args(REPO_ROOT, milestone="M-060", skip_cargo=False))
        self.assertTrue(passed, rep["errors"])
        self.assertGreaterEqual(rep["cargo_manifests_checked"], 28)
        self.assertEqual(rep["cargo_forbidden_count"], 0)

        cargo_bin = vmb.find_cargo_binary()
        self.assertIsNotNone(cargo_bin, "cargo required for offline negative test")

        # Synthetic mini-repo: model/w6 (plt) OK, but src/git/tree depends via path on src/raid/codec -> FAIL!
        with tempfile.TemporaryDirectory(prefix="hfs_plt014_cargo_neg_") as td:
            mini = pathlib.Path(td)
            for rel_dir in ("model/w6/src", "src/git/tree/src", "src/raid/codec/src"):
                (mini / rel_dir).mkdir(parents=True, exist_ok=True)
                (mini / rel_dir / "lib.rs").write_text("pub fn ok() -> u32 { 1 }\n", encoding="utf-8")
            (mini / "model/w6/Cargo.toml").write_text(
                '[package]\nname = "hfs-model-w6"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (mini / "src/raid/codec/Cargo.toml").write_text(
                '[package]\nname = "hfs-raid-codec-probe"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (mini / "src/git/tree/Cargo.toml").write_text(
                '[package]\nname = "hfs-git-tree-probe"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dependencies]\nhfs-raid-codec-probe = { path = "../../raid/codec" }\n',
                encoding="utf-8",
            )
            # Generate valid offline Cargo.lock files for the synthetic pure-local crates
            env = os.environ.copy()
            env["CARGO_NET_OFFLINE"] = "true"
            env["PATH"] = f"{pathlib.Path(cargo_bin).parent}:{env.get('PATH', '')}"
            for manifest in (mini / "model/w6/Cargo.toml", mini / "src/raid/codec/Cargo.toml", mini / "src/git/tree/Cargo.toml"):
                subprocess.check_call(
                    [cargo_bin, "generate-lockfile", "--offline", "--manifest-path", str(manifest)],
                    cwd=str(mini),
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

            neg_ok, neg_rep = vmb.run_audit(_make_audit_args(mini, milestone="M-060", skip_cargo=False))
            self.assertFalse(neg_ok, "cross-leaf Cargo path dep src/git -> src/raid unexpectedly passed")
            self.assertEqual(neg_rep["cargo_manifests_checked"], 3)
            self.assertEqual(neg_rep["cargo_forbidden_count"], 1, neg_rep)

    def test_python_ast_audit_real_and_negative_cross_leaf_and_external(self) -> None:
        passed, rep = vmb.run_audit(_make_audit_args(REPO_ROOT, milestone="M-060", skip_cargo=True))
        self.assertTrue(passed, rep["errors"])
        self.assertGreaterEqual(rep["python_files_checked"], 15)
        self.assertEqual(rep["python_bad_imports"], [])
        self.assertEqual(rep["python_cross_leaf_imports"], [])

        # Negative 1: sec leaf (sbom/) importing raid leaf (advisor_query)
        with tempfile.TemporaryDirectory(prefix="hfs_plt014_py_neg1_") as td:
            mini = pathlib.Path(td)
            (mini / "sbom").mkdir(parents=True)
            (mini / "Docs/refactor/verify").mkdir(parents=True)
            (mini / "Docs/refactor/verify/advisor_query.py").write_text("X = 1\n", encoding="utf-8")
            (mini / "sbom/generate_sbom.py").write_text("import advisor_query\n", encoding="utf-8")
            ok, neg = vmb.run_audit(_make_audit_args(mini, milestone="M-060", skip_cargo=True))
            self.assertFalse(ok, "sec -> raid Python cross-leaf import unexpectedly passed")
            self.assertEqual(len(neg["python_cross_leaf_imports"]), 1, neg)
            self.assertEqual(neg["python_cross_leaf_imports"][0]["reason"], "leaf->leaf")

        # Negative 2: raid leaf importing sec leaf via from-import
        with tempfile.TemporaryDirectory(prefix="hfs_plt014_py_neg2_") as td:
            mini = pathlib.Path(td)
            (mini / "provenance").mkdir(parents=True)
            (mini / "Docs/refactor/verify").mkdir(parents=True)
            (mini / "provenance/security_scan.py").write_text("Y = 2\n", encoding="utf-8")
            (mini / "Docs/refactor/verify/advisor_query.py").write_text(
                "from provenance import security_scan\n", encoding="utf-8"
            )
            ok, neg = vmb.run_audit(_make_audit_args(mini, milestone="M-060", skip_cargo=True))
            self.assertFalse(ok, "raid -> sec Python cross-leaf import unexpectedly passed")
            self.assertGreaterEqual(len(neg["python_cross_leaf_imports"]), 1, neg)

        # Negative 3: forbidden external dependency (static + dynamic importlib.import_module)
        with tempfile.TemporaryDirectory(prefix="hfs_plt014_py_neg3_") as td:
            mini = pathlib.Path(td)
            (mini / "tools/build/w6").mkdir(parents=True)
            (mini / "tools/build/w6/bad_ext.py").write_text(
                "import importlib\nimport requests\nimportlib.import_module('yaml')\n",
                encoding="utf-8",
            )
            ok, neg = vmb.run_audit(_make_audit_args(mini, milestone="M-060", skip_cargo=True))
            self.assertFalse(ok, "forbidden external Python imports unexpectedly passed")
            bad_names = {entry["import"] for entry in neg["python_bad_imports"]}
            self.assertIn("requests", bad_names)
            self.assertIn("yaml", bad_names)


class TestQualificationProfilesValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.qp_path = REPO_ROOT / "compatibility/w6/qualification_profiles.json"
        self.base = json.loads(self.qp_path.read_text(encoding="utf-8"))

    def test_real_qualification_manifest_passes_with_openssl3_and_advisor_crosscheck(self) -> None:
        ok, rep = w6_qp.validate_qualification_manifest(
            manifest_path=self.qp_path,
            repo_root=REPO_ROOT,
            verify_predecessor_files=True,
            advisor_crosscheck=True,
        )
        self.assertTrue(ok, rep["errors"])
        self.assertEqual(rep["schema"], "harnessfs.w6.qualification_profiles.v1")
        self.assertEqual(rep["profiles_count"], 154)
        self.assertEqual(rep["unique_geometries"], 22)
        self.assertEqual(len(rep["shard_sizes"]), 7)
        self.assertEqual(rep["predecessor_gate_id"], "HFS-C-0060")
        self.assertEqual(rep["format_features_mask"], "0x0E3F")
        self.assertEqual(rep["retired_bits_forbidden_mask"], "0x01C0")
        self.assertTrue(rep["signature_verified"])
        self.assertTrue(rep["advisor_crosscheck_passed"])
        self.assertTrue(rep["openssl_version"].startswith("OpenSSL 3."))

    def test_negative_mutations_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hfs_plt014_qp_neg_") as td:
            tdir = pathlib.Path(td)

            def check_reject(name: str, obj: Dict[str, Any], recompute_sha: bool, expect_substr: str) -> None:
                if recompute_sha:
                    obj["manifest_sha256"] = hashlib.sha256(w6_qp.canonical_unsigned_bytes(obj)).hexdigest()
                p = tdir / f"{name}.json"
                p.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding="utf-8")
                ok, rep = w6_qp.validate_qualification_manifest(
                    manifest_path=p,
                    repo_root=REPO_ROOT,
                    verify_predecessor_files=True,
                    advisor_crosscheck=False,
                )
                self.assertFalse(ok, f"negative case '{name}' unexpectedly passed")
                joined = " | ".join(rep["errors"])
                self.assertIn(expect_substr, joined, f"{name}: expected '{expect_substr}' in {joined}")

            # 1. Tampered JSON body without updating sha
            c1 = copy.deepcopy(self.base)
            c1["successor_selector"]["required_format_features_mask"] = "0x0FFF"
            check_reject("tampered_json", c1, False, "manifest_sha256 mismatch")

            # 2. Forged 128-hex signature with valid sha
            c2 = copy.deepcopy(self.base)
            c2["ed25519_signature_hex"] = "ef" * 64
            check_reject("forged_sig", c2, True, "Ed25519 verification failed")

            # 3. Wrong schema
            c3 = copy.deepcopy(self.base)
            c3["schema"] = "harnessfs.w6.qualification_profiles.v99"
            check_reject("wrong_schema", c3, True, "expected schema")

            # 4. Wrong predecessor gate ID
            c4 = copy.deepcopy(self.base)
            c4["predecessor_lock"]["final_master_gate_id"] = "HFS-C-0001"
            check_reject("wrong_predecessor_gate", c4, True, "final_master_gate_id")

            # 5. Missing/corrupted 0x01C0 retired bits guard
            c5 = copy.deepcopy(self.base)
            c5["successor_selector"]["retired_bits_forbidden_mask"] = "0x0000"
            check_reject("missing_retired_guard", c5, True, "0x01C0")

            # 6. Dropped profile count (153 instead of 154)
            c6 = copy.deepcopy(self.base)
            c6["qualified_profiles"] = c6["qualified_profiles"][:-1]
            check_reject("dropped_profile", c6, True, "154")


if __name__ == "__main__":
    unittest.main()
