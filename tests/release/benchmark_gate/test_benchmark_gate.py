#!/usr/bin/env python3
"""Unit & integration tests for PERF-007 A/B competitor matrix gate, paired 95%
SplitMix64 bootstrap CIs, real offline Rust tools/benchmark_audit fail-closed
verification, foreground p99<=15% isolation, and strict T2 lab exit-77 guard."""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

import ab_matrix_gate as gate  # noqa: E402


def _find_or_build_audit_bin(temp_root: pathlib.Path) -> pathlib.Path:
    env_bin = os.environ.get("HFS_BENCHMARK_AUDIT_BIN", "").strip()
    if env_bin and pathlib.Path(env_bin).is_file():
        return pathlib.Path(env_bin)
    cargo = shutil.which("cargo")
    if not cargo:
        cand = pathlib.Path("/Users/mac/.rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo")
        if cand.is_file():
            cargo = str(cand)
    if not cargo:
        raise RuntimeError("cargo binary required to build offline tools/benchmark_audit")
    target_dir = temp_root / "cargo_target"
    env = dict(os.environ)
    env["CARGO_NET_OFFLINE"] = "true"
    subprocess.run(
        [
            cargo,
            "build",
            "--release",
            "--manifest-path",
            str(REPO_ROOT / "tools/benchmark_audit/Cargo.toml"),
            "--locked",
            "--offline",
            "--target-dir",
            str(target_dir),
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    return target_dir / "release/harnessfs-community-benchmark-audit"


def _resign_bundle(bundle_text: str) -> str:
    idx = bundle_text.rfind("bundle_sha256\t")
    if idx < 0:
        raise ValueError("missing bundle_sha256 trailer")
    body = bundle_text[:idx]
    return body + f"bundle_sha256\t{gate.sha256_hex(body.encode('utf-8'))}\n"


def _valid_t2_manifest() -> dict:
    return {
        "schema_version": "harnessfs.t2-lab-qualification.v1",
        "execution_mode": "bare-metal",
        "storage_hosts": [
            {"id": "hfs-bench-storage-01", "address": "10.88.0.11"},
            {"id": "hfs-bench-storage-02", "address": "10.88.0.12"},
            {"id": "hfs-bench-storage-03", "address": "10.88.0.13"},
            {"id": "hfs-bench-storage-04", "address": "10.88.0.14"},
        ],
        "client_host": {"id": "hfs-bench-client-01", "address": "10.88.0.10"},
        "link_speed_bps": 25_000_000_000,
        "mtu_bytes": 9000,
        "nvme_devices": [
            {"id": f"nvme-eui.0025385b01a0000{i}", "write_cache": "disabled", "power_loss_protection": True}
            for i in range(1, 5)
        ],
        "core_pinning": {
            "total_physical_cores": 16,
            "numa_node": 0,
            "nic_irq_cores": "0",
            "hfsd_reactor_cores": "1",
            "workload_cpus": "2-9",
        },
        "binaries": {
            "hfsd_sha256": gate.sha256_hex(b"live-plt009-hfsd"),
            "hfs_sha256": gate.sha256_hex(b"live-plt012-hfs"),
        },
        "community_4node_default_policy": "raid5-3+1",
        "competitors_mounted": ["local-nvme", "nfsv4.2", "beegfs", "cephfs"],
    }


class BenchmarkGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="hfs_perf007_py_"))
        cls.protocol = REPO_ROOT / "benchmarks/protocol/community-preregistration.v1.json"
        cls.audit_bin = _find_or_build_audit_bin(cls.tmp)
        cls.base_dir = cls.tmp / "valid_full"
        cls.base_arts = gate.generate_synthetic_matrix_artifacts(cls.base_dir, cls.protocol)
        cls.base_bundle_text = cls.base_arts["bundle"].read_text(encoding="utf-8")
        cls.base_matrix_data = json.loads(cls.base_arts["matrix"].read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_01_protocol_seal_and_splitmix64_classification(self) -> None:
        proto_sha = gate.sha256_hex(self.protocol.read_bytes())
        self.assertEqual(proto_sha, gate.PROTOCOL_SEAL)

        # Matches tools/benchmark_audit/src/main.rs diagnostic test vector
        pt, lo, hi = gate.paired_bootstrap_ci(
            [95.0, 100.0, 90.0, 98.0],
            [130.0, 134.0, 128.0, 136.0],
            lower_is_better=True,
            seed=gate.BOOTSTRAP_SEED,
        )
        self.assertGreater(pt, 0.30)
        self.assertGreater(lo, 0.05)
        self.assertGreaterEqual(hi, lo)
        self.assertEqual(gate.classify_ci(lo, hi), "win")

        # Explicit regression, tie, and inconclusive boundary classification
        self.assertEqual(gate.classify_ci(-0.20, -0.08), "loss")
        self.assertEqual(gate.classify_ci(-0.02, 0.03), "tie")
        self.assertEqual(gate.classify_ci(-0.01, 0.09), "inconclusive")
        self.assertEqual(gate.classify_ci(-0.09, 0.01), "inconclusive")

    def test_02_full_matrix_passes_real_rust_benchmark_audit(self) -> None:
        rep = gate.evaluate_matrix_gate(
            self.base_arts["matrix"],
            self.base_arts["bundle"],
            self.protocol,
            self.base_arts["preregistration"],
            self.audit_bin,
            self.tmp / "eval_valid",
            ci_sample_cells=18,
        )
        self.assertTrue(rep["gate_pass"], rep)
        self.assertEqual(rep["rust_audit_returncode"], 0)
        ra = rep["rust_audit"]
        self.assertIsNotNone(ra)
        self.assertTrue(ra["audit_pass"])
        self.assertEqual(ra["decision"], "pass")
        self.assertEqual(ra["matrix_cells"], 1920)
        self.assertEqual(ra["enumerated_planned_runs"], 26040)
        self.assertEqual(ra["bundle_samples"], 26040)
        self.assertEqual(ra["verified_bootstrap_cis"], 1152)
        self.assertEqual(ra["issues"], [])

        # Wins, ties, and inconclusive cells explicitly preserved and reported
        cls_counts = rep["classifications"]
        self.assertGreater(cls_counts["win"], 0)
        self.assertGreater(cls_counts["tie"], 0)
        self.assertGreater(cls_counts["inconclusive"], 0)
        self.assertEqual(cls_counts["failed"], 0)

        # Foreground p99 isolation <= 15% under repair & all resource metrics present
        self.assertLessEqual(rep["max_foreground_p99_repair_ratio"], 1.15)
        self.assertEqual(rep["p99_violations"], [])
        self.assertTrue(rep["local_nvme_excluded_from_distributed_wins"])
        for sys_id, _ in gate.SYSTEMS:
            res = rep["resource_summary"][sys_id]
            for metric in ("cpu_cycles_per_byte", "network_bytes_per_logical_byte", "ec_amplification", "rebuild_time_ms"):
                self.assertGreater(res[metric], 0.0)
        for row in rep["paired_ci_rows"]:
            self.assertNotEqual(row["competitor"], "local-nvme")

    def test_03_negative_cherry_pick_and_cell_omission_fail_closed(self) -> None:
        # 3A. Cherry-picking: drop one cephfs sample and re-sign bundle checksum
        lines = self.base_bundle_text.splitlines(keepends=True)
        removed = False
        pruned = []
        for ln in lines:
            if not removed and ln.startswith("sample\t") and "\tcephfs\t" in ln:
                removed = True
                continue
            pruned.append(ln)
        self.assertTrue(removed)
        cherry_bundle = self.tmp / "cherry.bundle"
        cherry_bundle.write_text(_resign_bundle("".join(pruned)), encoding="utf-8")

        rc, parsed, _ = gate.run_rust_benchmark_audit(
            self.audit_bin,
            self.base_arts["matrix"],
            cherry_bundle,
            self.protocol,
            self.base_arts["preregistration"],
            self.tmp / "audit_cherry.json",
        )
        self.assertEqual(rc, 3)
        self.assertIsNotNone(parsed)
        self.assertFalse(parsed["audit_pass"])
        self.assertTrue(
            any("unpaired_blocks" in i or "scored_sample_count_mismatch" in i for i in parsed["issues"]),
            parsed["issues"],
        )

        # 3B. Omit one matrix cell (1919 != 1920)
        bad_matrix = json.loads(json.dumps(self.base_matrix_data))
        bad_matrix["cells"].pop()
        bad_matrix_path = self.tmp / "matrix_omitted.json"
        bad_matrix_path.write_text(json.dumps(bad_matrix, separators=(",", ":")) + "\n", encoding="utf-8")
        rc2, _, stderr2 = gate.run_rust_benchmark_audit(
            self.audit_bin,
            bad_matrix_path,
            self.base_arts["bundle"],
            self.protocol,
            self.base_arts["preregistration"],
            self.tmp / "audit_omitted.json",
        )
        self.assertNotEqual(rc2, 0)
        self.assertIn("1919", stderr2)

    def test_04_negative_tamper_durability_and_timestamp_fail_closed(self) -> None:
        # 4A. Tamper 1 raw payload byte without updating checksum
        tampered = self.tmp / "tampered.bundle"
        tampered_text = self.base_bundle_text.replace(b"t0-raw:".hex(), b"t0-mod:".hex(), 1)
        self.assertNotEqual(tampered_text, self.base_bundle_text)
        tampered.write_text(tampered_text, encoding="utf-8")
        rc, _, stderr = gate.run_rust_benchmark_audit(
            self.audit_bin,
            self.base_arts["matrix"],
            tampered,
            self.protocol,
            self.base_arts["preregistration"],
            self.tmp / "audit_tamper.json",
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("checksum", stderr)

        # 4B. Durability mismatch on distributed competitor (nfsv4.2)
        dur_text = self.base_bundle_text.replace(
            f"\tnfsv4.2\t", "\tnfsv4.2\t", 1
        )
        lines = dur_text.splitlines(keepends=True)
        changed = False
        for i, ln in enumerate(lines):
            if ln.startswith("sample\t") and "\tnfsv4.2\t" in ln:
                lines[i] = ln.replace(gate.STABLE_DURABILITY, gate.LOCAL_DURABILITY, 1)
                changed = True
                break
        self.assertTrue(changed)
        dur_bundle = self.tmp / "dur_bad.bundle"
        dur_bundle.write_text(_resign_bundle("".join(lines)), encoding="utf-8")
        rc_d, parsed_d, _ = gate.run_rust_benchmark_audit(
            self.audit_bin,
            self.base_arts["matrix"],
            dur_bundle,
            self.protocol,
            self.base_arts["preregistration"],
            self.tmp / "audit_dur.json",
        )
        self.assertEqual(rc_d, 3)
        self.assertFalse(parsed_d["audit_pass"])
        self.assertTrue(any("durability_mismatch:nfsv4.2" in i for i in parsed_d["issues"]), parsed_d["issues"])

        # 4C. Sample timestamp predating scored_results_not_before
        ts_lines = self.base_bundle_text.splitlines(keepends=True)
        for i, ln in enumerate(ts_lines):
            if ln.startswith("sample\t"):
                cols = ln.split("\t")
                cols[8] = str(int(cols[8]) - 500)
                ts_lines[i] = "\t".join(cols)
                break
        ts_bundle = self.tmp / "ts_bad.bundle"
        ts_bundle.write_text(_resign_bundle("".join(ts_lines)), encoding="utf-8")
        rc_t, parsed_t, _ = gate.run_rust_benchmark_audit(
            self.audit_bin,
            self.base_arts["matrix"],
            ts_bundle,
            self.protocol,
            self.base_arts["preregistration"],
            self.tmp / "audit_ts.json",
        )
        self.assertEqual(rc_t, 3)
        self.assertFalse(parsed_t["audit_pass"])
        self.assertTrue(any("sample_before_seal" in i for i in parsed_t["issues"]), parsed_t["issues"])

    def test_05_negative_p99_over_15pct_and_failed_run_fail_closed(self) -> None:
        # 5A. Breach foreground p99 under repair (> 15% degradation)
        p99_lines = self.base_bundle_text.splitlines(keepends=True)
        breached = False
        for i, ln in enumerate(p99_lines):
            if ln.startswith("sample\t") and "\tharnessfs-community\t" in ln and "rebuild_time_ms=180000" in ln:
                cols = ln.split("\t")
                kvs = dict(p.split("=", 1) for p in cols[13].split(","))
                kvs["foreground_latency_p99_under_repair_ns"] = str(int(kvs["latency_p99_ns"]) * 2)
                cols[13] = ",".join(f"{k}={kvs[k]}" for k in gate.REQUIRED_METRICS)
                p99_lines[i] = "\t".join(cols)
                breached = True
                break
        self.assertTrue(breached)
        p99_bundle = self.tmp / "p99_breach.bundle"
        p99_bundle.write_text(_resign_bundle("".join(p99_lines)), encoding="utf-8")
        rep_p99 = gate.evaluate_matrix_gate(
            self.base_arts["matrix"],
            p99_bundle,
            self.protocol,
            self.base_arts["preregistration"],
            self.audit_bin,
            self.tmp / "eval_p99_breach",
            ci_sample_cells=6,
        )
        self.assertFalse(rep_p99["gate_pass"])
        self.assertGreater(rep_p99["max_foreground_p99_repair_ratio"], 1.15)
        self.assertGreater(len(rep_p99["p99_violations"]), 0)
        self.assertTrue(any("foreground_p99_degradation_exceeded" in x for x in rep_p99["gate_issues"]))

        # 5B. Failed sample MUST be retained explicitly and fail closed
        fail_lines = self.base_bundle_text.splitlines(keepends=True)
        for i, ln in enumerate(fail_lines):
            if ln.startswith("sample\t"):
                cols = ln.split("\t")
                cols[5] = "failed"
                cols[6] = "false"
                fail_lines[i] = "\t".join(cols)
                break
        fail_bundle = self.tmp / "failed_run.bundle"
        fail_bundle.write_text(_resign_bundle("".join(fail_lines)), encoding="utf-8")
        rep_f = gate.evaluate_matrix_gate(
            self.base_arts["matrix"],
            fail_bundle,
            self.protocol,
            self.base_arts["preregistration"],
            self.audit_bin,
            self.tmp / "eval_failed_run",
            ci_sample_cells=6,
        )
        self.assertFalse(rep_f["gate_pass"])
        self.assertEqual(rep_f["rust_audit_returncode"], 3)
        self.assertEqual(len(rep_f["failed_cells"]), 1)
        self.assertEqual(rep_f["classifications"]["failed"], 1)

    def test_06_baseline_hfs_c_0054_fixture_remains_honestly_incomplete(self) -> None:
        ev = REPO_ROOT / "Artifacts/evidence/HFS-C-0054"
        rc, parsed, _ = gate.run_rust_benchmark_audit(
            self.audit_bin,
            ev / "matrix-manifest.json",
            ev / "representative.bundle",
            self.protocol,
            ev / "run-preregistration.json",
            self.tmp / "audit_hfs_c_0054.json",
        )
        self.assertEqual(rc, 3)
        self.assertIsNotNone(parsed)
        self.assertFalse(parsed["audit_pass"])
        self.assertEqual(parsed["matrix_cells"], 1920)
        self.assertEqual(parsed["enumerated_planned_runs"], 26040)

    def test_07_t2_bare_metal_lab_qualification_and_exit_77(self) -> None:
        # Outside frozen T2 lab -> CLI MUST exit 77 and emit UNQUALIFIED_ENV
        env = dict(os.environ)
        env.pop("HFS_T2_LAB_MANIFEST", None)
        proc = subprocess.run(
            [sys.executable, str(HERE / "ab_matrix_gate.py"), "check-t2-lab"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 77)
        self.assertIn("UNQUALIFIED_ENV", proc.stderr)

        # Positive Linux 4-node 25GbE + enterprise NVMe bare-metal manifest
        good = _valid_t2_manifest()
        good_p = self.tmp / "t2_good.json"
        good_p.write_text(json.dumps(good), encoding="utf-8")
        ok, reasons, _ = gate.check_t2_lab_qualification(good_p, host_os="Linux")
        self.assertTrue(ok, reasons)

        # Non-Linux OS rejected even with valid manifest
        ok_mac, reasons_mac, _ = gate.check_t2_lab_qualification(good_p, host_os="Darwin")
        self.assertFalse(ok_mac)
        self.assertTrue(any("non_linux_host" in r for r in reasons_mac))

        # Negative manifest violations
        neg_cases = [
            ("vm_mode", lambda d: d.__setitem__("execution_mode", "vm")),
            ("three_hosts", lambda d: d["storage_hosts"].pop()),
            ("10gbe_link", lambda d: d.__setitem__("link_speed_bps", 10_000_000_000)),
            ("loopback_ip", lambda d: d["storage_hosts"][0].__setitem__("address", "127.0.0.1")),
            ("overlap_cores", lambda d: d["core_pinning"].__setitem__("hfsd_reactor_cores", "0")),
            ("unsafe_nvme", lambda d: d["nvme_devices"][0].update({"write_cache": "enabled", "power_loss_protection": False})),
            ("missing_ceph", lambda d: d["competitors_mounted"].remove("cephfs")),
            ("wrong_policy", lambda d: d.__setitem__("community_4node_default_policy", "rep2")),
        ]
        for label, mutate in neg_cases:
            bad = _valid_t2_manifest()
            mutate(bad)
            bp = self.tmp / f"t2_bad_{label}.json"
            bp.write_text(json.dumps(bad), encoding="utf-8")
            ok_b, reasons_b, _ = gate.check_t2_lab_qualification(bp, host_os="Linux")
            self.assertFalse(ok_b, f"T2 qualifier failed to reject {label}")
            self.assertGreater(len(reasons_b), 0)


if __name__ == "__main__":
    unittest.main()
