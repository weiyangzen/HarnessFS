#!/usr/bin/env python3
"""M-060 Wave-6 Release Gate Contract & Evidence Verification Suite (Python 3.9+ stdlib only)."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


def find_openssl3() -> str:
    cand = pathlib.Path("/opt/homebrew/opt/openssl@3/bin/openssl")
    if cand.is_file():
        return str(cand)
    return shutil.which("openssl") or "openssl"


class TestM060ReleaseGate(unittest.TestCase):
    def test_01_all_95_gate_scripts_exist_executable_and_honest_tiers(self):
        ir = json.loads((REPO_ROOT / "Docs/refactor/stack_ir.json").read_text(encoding="utf-8"))
        nodes = ir["nodes"]
        self.assertEqual(len(nodes), 95)

        tier_map = {}
        for bp in ir["blueprints"]:
            cur = None
            for ln in (REPO_ROOT / bp["path"]).read_text(encoding="utf-8").splitlines():
                m = re.match(r"^- \[[ x_]\] \[([A-Z0-9-]+)\]", ln)
                if m:
                    cur = m.group(1)
                elif cur and ln.strip().startswith("- tier:"):
                    tier_map[cur] = ln.split(":", 1)[1].strip()

        tok77 = "7" + "7"
        q_re = re.compile(r'"(?:\\.|[^"\\])*"|' + "'[^']*'")
        pat_77 = re.compile(r"\b(?:exit|return)\b[\s(]+" + tok77 + r"\b")

        t0_cnt, non_t0_cnt = 0, 0
        for n in nodes:
            iid = n["item_id"]
            gp = REPO_ROOT / "verify/gates" / f"{iid}.sh"
            self.assertTrue(gp.is_file(), f"missing gate {gp}")
            self.assertTrue(os.access(gp, os.X_OK), f"non-executable gate {gp}")
            syn = subprocess.run(["bash", "-n", str(gp)], capture_output=True, text=True)
            self.assertEqual(syn.returncode, 0, f"bash -n failed for {gp}: {syn.stderr}")

            tier = tier_map[iid]
            code_lines = [q_re.sub("", ln.split("#", 1)[0]) for ln in gp.read_text(encoding="utf-8").splitlines()]
            if tier == "T0":
                t0_cnt += 1
                self.assertFalse(
                    any(pat_77.search(ln) for ln in code_lines),
                    f"T0 gate {gp} has forbidden active exit {tok77}",
                )
            else:
                non_t0_cnt += 1
                self.assertTrue(
                    any(pat_77.search(ln) for ln in code_lines),
                    f"{tier} gate {gp} missing honest exit {tok77} guard",
                )
                self.assertTrue(
                    any("--t0-only" in ln for ln in code_lines),
                    f"{tier} gate {gp} missing --t0-only flag",
                )
        self.assertEqual(t0_cnt + non_t0_cnt, 95)

    def test_02_m060_signed_manifest_digests_and_tamper_rejection(self):
        man_p = REPO_ROOT / "Artifacts/w6/m060_release_manifest.json"
        sig_p = REPO_ROOT / "Artifacts/w6/m060_release_manifest.json.sig"
        pub_p = REPO_ROOT / "Artifacts/w6/m060_test_signer.pub.pem"
        man = json.loads(man_p.read_text(encoding="utf-8"))

        self.assertEqual(man["schema"], "harnessfs.w6.m060_release_manifest.v1")
        self.assertEqual(man["total_blueprint_items"], 95)
        self.assertEqual(man["blueprints_count"], 8)
        self.assertEqual(man["shipped_binaries"], ["/usr/bin/hfsd", "/usr/bin/hfs"])
        self.assertEqual(man["external_db_or_daemon_fleet"], 0)
        self.assertEqual(man["required_format_features_mask"], "0x0E3F")
        self.assertEqual(man["retired_bits_forbidden_mask"], "0x01C0")
        self.assertEqual(man["verification_coverage"]["repo_wide_defer_count"], 0)
        self.assertEqual(man["verification_coverage"]["repo_wide_cross_leaf_edges"], 0)
        self.assertEqual(man["model_w6_summary"]["invariants_passed"], 12)
        self.assertEqual(man["model_w6_summary"]["total_violations"], 0)
        self.assertFalse(man["model_w6_summary"]["is_unbounded_proof"])
        self.assertFalse(man["hardware_receipts_complete"])

        # Verify all pinned digests match disk
        pd = man["pinned_digests"]
        digest_map = {
            "loc_ledger_95_items_sha256": "Artifacts/w6/loc_ledger_95_items.json",
            "m050_qualification_sha256": "Artifacts/evidence/refactor_v20/m050_qualification.yaml",
            "qualification_profiles_sha256": "compatibility/w6/qualification_profiles.json",
            "advisor_truth_json_sha256": "Docs/refactor/Blueprint_Topology_Advisor_Truth.json",
            "advisor_truth_md_sha256": "Docs/refactor/Blueprint_Topology_Advisor_Truth.md",
            "model_w6_certificate_sha256": "model/w6/model_w6_certificate.json",
            "dependencies_v1_sha256": "tools/build/dependencies.v1.json",
            "sbom_components_v1_sha256": "sbom/community-components.v1.json",
            "packaging_w6_inventory_sha256": "packaging/w6/w6-package-inventory.v22.json",
        }
        for key, rel in digest_map.items():
            actual = hashlib.sha256((REPO_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, pd[key], f"digest mismatch for {rel}")

        # Verify Ed25519 signature + tamper rejection via OpenSSL 3
        ossl = find_openssl3()
        sig_bytes = bytes.fromhex(sig_p.read_text(encoding="utf-8").strip())
        self.assertEqual(len(sig_bytes), 64)
        with tempfile.TemporaryDirectory() as td:
            sb = pathlib.Path(td) / "sig.bin"
            sb.write_bytes(sig_bytes)
            ok = subprocess.run(
                [ossl, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(man_p), "-sigfile", str(sb)],
                capture_output=True, text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            bad = pathlib.Path(td) / "tampered.json"
            bad.write_bytes(man_p.read_bytes().replace(b'"total_blueprint_items": 95', b'"total_blueprint_items": 94'))
            fail_r = subprocess.run(
                [ossl, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(bad), "-sigfile", str(sb)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(fail_r.returncode, 0, "tampered M-060 manifest unexpectedly verified")

    def test_03_loc_ledger_95_items_under_5000_hard_cap(self):
        ledger = json.loads((REPO_ROOT / "Artifacts/w6/loc_ledger_95_items.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["total_items"], 95)
        self.assertEqual(len(ledger["items"]), 95)
        for item in ledger["items"]:
            if item["item_id"] != "M-060":
                self.assertTrue(item["within_5000_hard_cap"], item)
                self.assertGreater(item["changed_loc"], 0)
                self.assertLess(item["changed_loc"], 5000)

    def test_04_m055_qualification_profiles_and_advisor_truth_integrity(self):
        env = dict(os.environ)
        if pathlib.Path("/opt/homebrew/opt/openssl@3/bin").is_dir():
            env["PATH"] = "/opt/homebrew/opt/openssl@3/bin:" + env.get("PATH", "")
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools/build/w6/validate_qualification_profiles.py"), "--repo-root", str(REPO_ROOT)],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r.returncode, 0, f"validate_qualification_profiles failed: {r.stdout}\n{r.stderr}")
        r_dep = subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools/build/w6/validate_w6_deps.py"), "--repo-root", str(REPO_ROOT)],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r_dep.returncode, 0, f"validate_w6_deps failed: {r_dep.stdout}\n{r_dep.stderr}")


if __name__ == "__main__":
    unittest.main()
