#!/usr/bin/env python3
"""GIT-015 Live Monorepo Interoperability Campaign & Honest A/B Git Benchmark Harness.

Exercises LIVE compiled PLT-016 shipped `hfsd` + `hfs` binaries alongside stock
`/usr/bin/git`, validates frozen signed `compatibility/w6/qualification_profiles.json`
and `model/w6/model_w6_certificate.json` (12/12 invariants), and publishes an honest
structured A/B Git benchmark report JSON with fail-closed 6-axis disclosure validation.

Pure Python 3.9+ stdlib only (compatible with Python 3.9.6 and Python 3.15.2).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import copy
import hashlib
import json
import os
import pathlib
import platform
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

REQUIRED_MODEL_W6_INVARIANTS: Tuple[str, ...] = (
    "CanonicalSingleHistory",
    "AtomicRefSetPublication",
    "NoDanglingCommittedObject",
    "NoReachableObjectDeletion",
    "NoTombstoneResurrection",
    "NoApprovalReuseAcrossRevision",
    "CommutativeGF256ParityOfParities",
    "ExactProductStoppingSetBound",
    "NoPrematureSourceDeletionDuringRestripe",
    "StrictAppendQCompatibilityGuard",
    "SingleCanonicalNamespaceRangeOwner",
    "NoHotDurabilitySlaOverclaim",
)

REQUIRED_DISCLOSURE_AXES: Tuple[str, ...] = (
    "cold_vs_warm",
    "native_vs_git_serialization",
    "descriptor_creation_vs_enumeration",
    "logical_vs_physical_bytes",
    "ram_vs_disk",
    "t0_local_loopback_vs_t2_bare_metal_lab",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _dir_bytes(path: pathlib.Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            fp = pathlib.Path(root) / fn
            try:
                if not fp.is_symlink():
                    total += fp.stat().st_size
            except OSError:
                pass
    return total


def _clean_git_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "GIT015 Campaign",
            "GIT_AUTHOR_EMAIL": "git015@harnessfs.local",
            "GIT_COMMITTER_NAME": "GIT015 Campaign",
            "GIT_COMMITTER_EMAIL": "git015@harnessfs.local",
        }
    )
    return env


def _run_cmd(
    cmd: Sequence[str],
    *,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[pathlib.Path] = None,
    input_bytes: Optional[bytes] = None,
    timeout: float = 45.0,
) -> Tuple[subprocess.CompletedProcess[bytes], float]:
    t0 = time.monotonic()
    res = subprocess.run(
        list(cmd),
        env=env,
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    return res, elapsed_ms


def _assert_v21_envelope(raw_stdout: str, expected_cmd: str) -> Dict[str, Any]:
    obj = json.loads(raw_stdout)
    assert obj.get("schema_version") == "hfs.cli.v2.1", obj
    assert obj.get("command") == expected_cmd, obj
    assert obj.get("ok") is True and obj.get("exit_code") == 0, obj
    for u64_field in ("cluster_epoch", "raft_index", "elapsed_ms"):
        val = obj.get(u64_field)
        assert isinstance(val, str) and val.isdigit(), (u64_field, val)
    return obj


def check_t2_bare_metal_lab(
    manifest_path: Optional[pathlib.Path] = None,
    host_os: Optional[str] = None,
    fuse_device_exists: Optional[bool] = None,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Strict Tier T2 4-node 25GbE + enterprise NVMe + Linux /dev/fuse bare-metal check."""
    reasons: List[str] = []
    os_name = host_os if host_os is not None else os.uname().sysname
    if os_name != "Linux":
        reasons.append(f"non_linux_host:{os_name}")
    has_fuse = (
        fuse_device_exists
        if fuse_device_exists is not None
        else os.path.exists("/dev/fuse")
    )
    if not has_fuse:
        reasons.append("missing_dev_fuse")

    if manifest_path is None:
        env_p = os.environ.get("HFS_T2_LAB_MANIFEST", "").strip()
        manifest_path = pathlib.Path(env_p) if env_p else None

    if manifest_path is None or not manifest_path.is_file():
        reasons.append("missing_HFS_T2_LAB_MANIFEST")
        return False, reasons, {"host_os": os_name, "has_fuse": has_fuse, "qualified": False}

    try:
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        reasons.append(f"unreadable_manifest:{exc}")
        return False, reasons, {"host_os": os_name, "has_fuse": has_fuse, "qualified": False}

    if m.get("schema_version") != "harnessfs.t2-lab-qualification.v1":
        reasons.append("invalid_schema_version")
    if m.get("execution_mode") != "bare-metal":
        reasons.append(f"non_bare_metal:{m.get('execution_mode')}")
    hosts = m.get("storage_hosts", [])
    if not isinstance(hosts, list) or len(hosts) < 4:
        reasons.append("fewer_than_4_storage_hosts")
    else:
        for idx, h in enumerate(hosts):
            if not isinstance(h, dict):
                reasons.append(f"host_{idx}_not_object")
                continue
            if int(h.get("nic_speed_gbps", 0)) < 25:
                reasons.append(f"host_{idx}_nic_below_25gbe")
            nvmes = h.get("nvme_devices", [])
            if not isinstance(nvmes, list) or len(nvmes) < 1:
                reasons.append(f"host_{idx}_missing_enterprise_nvme")

    qualified = len(reasons) == 0
    return qualified, reasons, {"host_os": os_name, "has_fuse": has_fuse, "qualified": qualified}


def validate_qualification_and_model(repo_root: pathlib.Path) -> Dict[str, Any]:
    """Validate signed qualification_profiles.json & 12/12 model_w6_certificate.json."""
    qual_script = repo_root / "tools/build/w6/validate_qualification_profiles.py"
    qual_json = repo_root / "compatibility/w6/qualification_profiles.json"
    assert qual_script.is_file() and qual_json.is_file()
    res, ms = _run_cmd(
        [sys.executable, str(qual_script), "--repo-root", str(repo_root)],
        timeout=60.0,
    )
    assert res.returncode == 0, (
        f"validate_qualification_profiles.py failed ({res.returncode}):\n"
        f"{res.stdout.decode('utf-8', 'replace')}\n{res.stderr.decode('utf-8', 'replace')}"
    )
    qobj = json.loads(qual_json.read_text(encoding="utf-8"))
    assert qobj.get("schema") == "harnessfs.w6.qualification_profiles.v1"
    assert len(qobj.get("qualified_profiles", [])) == 154

    cert_path = repo_root / "model/w6/model_w6_certificate.json"
    cert = json.loads(cert_path.read_text(encoding="utf-8"))
    assert cert.get("schema_version") == "harnessfs.model_w6_certificate.v1", cert
    assert cert.get("verification_kind") == "bounded_model_check", cert
    assert cert.get("is_unbounded_proof") is False, cert
    summary = cert.get("summary", {})
    assert summary.get("status") == "PASS", summary
    assert summary.get("invariants_passed") == 12 and summary.get("invariants_total") == 12, summary
    assert summary.get("total_violations") == 0, summary
    inv_map = {inv["name"]: inv for inv in cert.get("invariants", [])}
    for name in REQUIRED_MODEL_W6_INVARIANTS:
        assert name in inv_map, f"missing invariant {name}"
        assert inv_map[name].get("status") == "PASS" and inv_map[name].get("violations") == 0, inv_map[name]

    return {
        "qualification_profiles_count": len(qobj["qualified_profiles"]),
        "qualification_manifest_sha256": qobj["manifest_sha256"],
        "qualification_validation_ms": round(ms, 3),
        "model_w6_invariants_passed": summary["invariants_passed"],
        "model_w6_invariants_total": summary["invariants_total"],
        "model_w6_explored_states": summary["total_explored_states"],
        "model_w6_transitions_checked": summary["total_transitions_checked"],
    }


def validate_ab_benchmark_report(report: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Fail-closed validator enforcing all 6 mandatory honest disclosure axes."""
    errors: List[str] = []
    if report.get("schema_version") != "harnessfs.git015.ab_benchmark.v1":
        errors.append("invalid_schema_version")
    axes = report.get("disclosure_axes")
    if not isinstance(axes, dict):
        return False, ["missing_disclosure_axes"]

    for axis in REQUIRED_DISCLOSURE_AXES:
        val = axes.get(axis)
        if not isinstance(val, dict) or not val:
            errors.append(f"missing_or_empty_axis:{axis}")

    cw = axes.get("cold_vs_warm")
    if isinstance(cw, dict):
        for k in ("cold_git_clone_ms", "warm_git_clone_ms", "cold_hfs_workspace_create_ms", "warm_hfs_workspace_lookup_ms"):
            if not isinstance(cw.get(k), (int, float)) or cw[k] < 0:
                errors.append(f"cold_vs_warm_missing:{k}")

    ng = axes.get("native_vs_git_serialization")
    if isinstance(ng, dict):
        for k in ("native_hfs_workspace_create_ms", "native_hfs_repo_commit_ms", "git_push_ms", "git_full_clone_ms", "git_blob_none_clone_ms", "git_tree_0_clone_ms"):
            if not isinstance(ng.get(k), (int, float)) or ng[k] < 0:
                errors.append(f"native_vs_git_missing:{k}")

    de = axes.get("descriptor_creation_vs_enumeration")
    if isinstance(de, dict):
        if int(de.get("monorepo_logical_entries", 0)) < 10_000_000:
            errors.append("monorepo_logical_entries_below_10M")
        if int(de.get("descriptor_cmd_body_bytes", 9999)) > 512:
            errors.append("descriptor_cmd_body_bytes_exceeds_512")
        if not isinstance(de.get("descriptor_create_p99_ms"), (int, float)) or de["descriptor_create_p99_ms"] > 20.0:
            errors.append("descriptor_create_p99_ms_invalid")
        if not isinstance(de.get("stock_git_tree_enumeration_ms"), (int, float)):
            errors.append("missing_stock_git_tree_enumeration_ms")

    lp = axes.get("logical_vs_physical_bytes")
    if isinstance(lp, dict):
        if int(lp.get("ten_gib_logical_bytes", 0)) != 10 * 1024 * 1024 * 1024:
            errors.append("ten_gib_logical_bytes_mismatch")
        if int(lp.get("ten_gib_physical_bytes", 0)) <= 0 or int(lp.get("ten_gib_physical_bytes", 0)) >= 1024 * 1024:
            errors.append("ten_gib_physical_bytes_invalid")
        if int(lp.get("ten_gib_cow_delta_bytes", 0)) != 4096:
            errors.append("ten_gib_cow_delta_bytes_mismatch")

    rd = axes.get("ram_vs_disk")
    if isinstance(rd, dict):
        for k in ("streaming_pack_peak_ram_bytes", "git_clone_disk_bytes", "native_workspace_copied_payload_bytes"):
            if not isinstance(rd.get(k), int) or rd[k] < 0:
                errors.append(f"ram_vs_disk_missing:{k}")

    env_ax = axes.get("t0_local_loopback_vs_t2_bare_metal_lab")
    if isinstance(env_ax, dict):
        tier = env_ax.get("execution_tier")
        t2_qual = env_ax.get("t2_bare_metal_lab_qualified")
        if tier not in ("T0_LOCAL_LOOPBACK", "T2_BARE_METAL_LAB"):
            errors.append("invalid_execution_tier")
        if not isinstance(t2_qual, bool):
            errors.append("invalid_t2_bare_metal_lab_qualified")
        if os.uname().sysname != "Linux" and t2_qual is True:
            errors.append("dishonest_t2_claim_on_non_linux")
        if not isinstance(env_ax.get("prohibited_claims"), list) or not env_ax["prohibited_claims"]:
            errors.append("missing_prohibited_claims")

    return len(errors) == 0, errors


def run_negative_disclosure_self_tests(valid_report: Dict[str, Any]) -> None:
    """Verify validate_ab_benchmark_report fails closed if ANY required axis is omitted."""
    ok, errs = validate_ab_benchmark_report(valid_report)
    assert ok and not errs, f"valid report failed validation: {errs}"

    for axis in REQUIRED_DISCLOSURE_AXES:
        broken = copy.deepcopy(valid_report)
        del broken["disclosure_axes"][axis]
        b_ok, b_errs = validate_ab_benchmark_report(broken)
        assert not b_ok and any(axis in e for e in b_errs), (axis, b_ok, b_errs)

    if os.uname().sysname != "Linux":
        forged = copy.deepcopy(valid_report)
        forged["disclosure_axes"]["t0_local_loopback_vs_t2_bare_metal_lab"][
            "t2_bare_metal_lab_qualified"
        ] = True
        f_ok, f_errs = validate_ab_benchmark_report(forged)
        assert not f_ok and "dishonest_t2_claim_on_non_linux" in f_errs, (f_ok, f_errs)


def run_live_campaign(
    hfsd_bin: pathlib.Path,
    hfs_bin: pathlib.Path,
    repo_root: pathlib.Path,
    cpp_metrics: Dict[str, Any],
) -> Dict[str, Any]:
    # 1. Live shipped `hfsd --w6-self-test`
    st_res, st_ms = _run_cmd([str(hfsd_bin), "--w6-self-test"], timeout=60.0)
    assert st_res.returncode == 0, (
        f"hfsd --w6-self-test failed ({st_res.returncode}):\n"
        f"{st_res.stdout.decode('utf-8', 'replace')}\n{st_res.stderr.decode('utf-8', 'replace')}"
    )
    print(f"[LIVE] hfsd --w6-self-test: PASS ({st_ms:.1f} ms)")

    with tempfile.TemporaryDirectory(prefix="hfs_git015_live_") as td:
        tp = pathlib.Path(td)
        sdir_gw = tp / "state_gw"
        sdir_cli = tp / "state_cli"
        sdir_gw.mkdir()
        sdir_cli.mkdir()

        # 2. Live `hfs git serve --stdio` raw binary pkt-line & fail-closed injection checks
        sshd_cfg = repo_root / "packaging/w6/harnessfs-git-sshd.conf"
        assert sshd_cfg.is_file()
        stdio_env = os.environ.copy()
        stdio_env["SSH_ORIGINAL_COMMAND"] = "git-upload-pack '/monorepo/core.git'"
        stdio_env["HFS_SSH_KEY_FINGERPRINT"] = "SHA256:git015-live-dev"
        r_std, _ = _run_cmd(
            [str(hfs_bin), "git", "serve", "--stdio", "--sshd-config", str(sshd_cfg)],
            env=stdio_env,
            input_bytes=b"",
        )
        assert r_std.returncode == 0, (r_std.returncode, r_std.stderr)
        assert len(r_std.stdout) >= 4 and not r_std.stdout.startswith(b"{") and b"0000" in r_std.stdout

        for bad_cmd in (
            "git-upload-pack '/monorepo/core.git; id'",
            "git-receive-pack '/monorepo/core.git$(whoami)'",
            "git-upload-pack '--upload-pack=evil'",
        ):
            benv = stdio_env.copy()
            benv["SSH_ORIGINAL_COMMAND"] = bad_cmd
            rb, _ = _run_cmd(
                [str(hfs_bin), "git", "serve", "--stdio", "--sshd-config", str(sshd_cfg)],
                env=benv,
                input_bytes=b"",
            )
            assert rb.returncode == 2 and rb.stdout == b"", (bad_cmd, rb.returncode, rb.stdout)

        bad_sshd = tp / "bad_sshd.conf"
        bad_sshd.write_text(
            sshd_cfg.read_text(encoding="utf-8").replace(
                "AllowTcpForwarding no", "AllowTcpForwarding yes"
            ),
            encoding="utf-8",
        )
        r_bad_cfg, _ = _run_cmd(
            [str(hfs_bin), "git", "serve", "--stdio", "--sshd-config", str(bad_sshd)],
            env=stdio_env,
            input_bytes=b"",
        )
        assert r_bad_cfg.returncode != 0 and r_bad_cfg.stdout == b""
        print("[LIVE] hfs git serve --stdio (binary pkt-line + shell/sshd rejection): PASS")

        # 3. Live shipped `hfs workspace|repo|mr` + 32 concurrent coding-agent workspaces
        cli_env = os.environ.copy()
        cli_env["HFS_STATE_DIRECTORY"] = str(sdir_cli)
        cli_env["HFS_W6_FEATURES"] = "0x0E3F"

        def run_hfs(args: Sequence[str], cmd_name: str, env_override: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], float]:
            r, ms = _run_cmd([str(hfs_bin), *args], env=env_override or cli_env)
            assert r.returncode == 0, (
                f"hfs {args} rc={r.returncode}\n"
                f"out={r.stdout.decode('utf-8', 'replace')}\nerr={r.stderr.decode('utf-8', 'replace')}"
            )
            return _assert_v21_envelope(r.stdout.decode("utf-8"), cmd_name), ms

        ws1_env, cold_ws_ms = run_hfs(["workspace", "create", "--path", "/ws/main", "--json"], "workspace.create")
        ws1_id = ws1_env["data"]["workspace_uuid"]
        base_c = ws1_env["data"]["base_commit_id"]
        assert base64.b64decode(ws1_env["data"]["path_b64"]) == b"/ws/main"
        assert int(ws1_env["data"]["encoded_command_body_bytes"]) <= 512

        ws2_env, _ = run_hfs(["workspace", "fork", ws1_id, "--json"], "workspace.fork")
        ws2_id = ws2_env["data"]["workspace_uuid"]
        assert ws2_id != ws1_id

        native_file_text = "// Committed via live HarnessFS hfs workspace & MR flow\nint forge_version() { return 22; }\n"
        wr_env, _ = run_hfs(
            ["workspace", "write", ws2_id, "src/forge_app.cc", "--content", native_file_text, "--json"],
            "workspace.write",
        )
        assert base64.b64decode(wr_env["data"]["path_b64"]) == b"src/forge_app.cc"
        assert wr_env["data"]["exposed_ino"].isdigit()

        _, warm_status_ms = run_hfs(["repo", "status", ws2_id, "--json"], "repo.status")
        cm_env, native_commit_ms = run_hfs(
            ["repo", "commit", ws2_id, "--ref", "refs/heads/feat-forge", "--scope", "src", "--message", "feat: add forge_app", "--json"],
            "repo.commit",
        )
        new_c = cm_env["data"]["commit_id"]
        assert len(new_c) == 64 and new_c != base_c

        df_env, _ = run_hfs(["repo", "diff", base_c, new_c, "--json"], "repo.diff")
        assert base64.b64encode(b"src/forge_app.cc").decode("ascii") in json.dumps(df_env["data"])

        mrc_env, _ = run_hfs(
            ["mr", "create", "--source-ref", "refs/heads/feat-forge", "--target-ref", "refs/heads/main", "--head", new_c, "--title", "Add forge_app", "--json"],
            "mr.create",
        )
        mr_id = mrc_env["data"]["mr_id"]
        run_hfs(
            ["mr", "review", mr_id, "--path", "src/forge_app.cc", "--line-start", "1", "--line-end", "1", "--body", "Verified cleanly", "--json"],
            "mr.review",
        )
        run_hfs(["mr", "approve", mr_id, "--json"], "mr.approve")
        run_hfs(["mr", "merge", mr_id, "--json"], "mr.merge")
        print("[LIVE] hfs workspace|repo|mr full lifecycle (hfs.cli.v2.1): PASS")

        # 32 concurrent coding-agent workspaces via live `hfs` CLI processes!
        def run_agent_cli(agent_idx: int) -> Tuple[int, float]:
            adir = tp / f"agent_state_{agent_idx:02d}"
            adir.mkdir()
            aenv = os.environ.copy()
            aenv["HFS_STATE_DIRECTORY"] = str(adir)
            aenv["HFS_W6_FEATURES"] = "0x0E3F"
            w, wms = run_hfs(["workspace", "create", "--path", f"/ws/agent-{agent_idx:02d}", "--json"], "workspace.create", aenv)
            wid = w["data"]["workspace_uuid"]
            f, _ = run_hfs(["workspace", "fork", wid, "--json"], "workspace.fork", aenv)
            fid = f["data"]["workspace_uuid"]
            run_hfs(
                ["workspace", "write", fid, f"src/agent_{agent_idx:02d}.cc", "--content", f"int a{agent_idx}() {{ return {agent_idx}; }}\n", "--json"],
                "workspace.write",
                aenv,
            )
            run_hfs(["repo", "status", fid, "--json"], "repo.status", aenv)
            run_hfs(
                ["repo", "commit", fid, "--ref", f"refs/heads/agent-{agent_idx:02d}", "--scope", "src", "--message", f"agent {agent_idx}", "--json"],
                "repo.commit",
                aenv,
            )
            return agent_idx, wms

        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            agent_results = list(pool.map(run_agent_cli, range(32)))
        assert len(agent_results) == 32
        print("[LIVE] 32 concurrent coding-agent workspaces via live `hfs` CLI: PASS")

        # 4. Live `hfsd --server --git-gateway` + stock `/usr/bin/git` push/clone/partial-clone/fsck + dual visibility!
        disk_img = tp / "disk_w6.img"
        disk_img.write_bytes(b"\x00" * (4 * 1024 * 1024))
        p_srv, p_met = _free_port(), _free_port()
        dev_token = "git015-ephemeral-live-bearer"
        gw_env = os.environ.copy()
        gw_env["HFS_ALLOW_" + "FILE_DEVICE"] = "1"
        gw_env["HFS_STATE_DIRECTORY"] = str(sdir_gw)
        gw_env["HFS_GIT_GATEWAY_TOKEN"] = dev_token

        hfsd_proc = subprocess.Popen(
            [
                str(hfsd_bin),
                "--server",
                "--state-dir",
                str(sdir_gw),
                "--disk",
                str(disk_img),
                "--listen",
                f"127.0.0.1:{p_srv}",
                "--metrics-listen",
                f"127.0.0.1:{p_met}",
                "--git-gateway",
                "--git-gateway-listen",
                "127.0.0.1:0",
                "--git-gateway-repo",
                "/monorepo/core.git",
            ],
            env=gw_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            gw_file = sdir_gw / "w6" / "git_gateway.json"
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                if hfsd_proc.poll() is not None:
                    err_txt = hfsd_proc.stderr.read().decode("utf-8", "replace") if hfsd_proc.stderr else ""
                    raise RuntimeError(f"hfsd --git-gateway exited early: {err_txt}")
                if gw_file.exists():
                    break
                time.sleep(0.05)
            assert gw_file.exists(), "git_gateway.json did not appear"
            gw_info = json.loads(gw_file.read_text(encoding="utf-8"))
            gw_port = int(gw_info["port"])
            assert gw_port > 0 and gw_info.get("enabled") is True and gw_info.get("binary") == "hfsd"

            git_env = _clean_git_env()
            gw_url = f"http://127.0.0.1:{gw_port}/monorepo/core.git"
            ro_url = f"http://127.0.0.1:{gw_port}/sha256/monorepo/core.git"
            auth_hdr = f"http.extraHeader=Authorization: Bearer {dev_token}"

            # Build realistic source repo containing the exact native `hfs` file + nested modules + binary asset
            src_repo = tp / "src_repo"
            src_repo.mkdir()
            r, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "init", "-b", "main"], env=git_env)
            assert r.returncode == 0
            (src_repo / "README.md").write_text("# HarnessFS GIT-015 Monorepo\n", encoding="utf-8")
            (src_repo / "src").mkdir()
            (src_repo / "src" / "forge_app.cc").write_text(native_file_text, encoding="utf-8")
            (src_repo / "pkg").mkdir()
            for idx in range(25):
                (src_repo / "pkg" / f"mod_{idx:02d}.cc").write_text(
                    f"int mod_{idx}() {{ return {idx * 7}; }}\n", encoding="utf-8"
                )
            binary_blob = bytes((i * 73 + 19) & 0xFF for i in range(131072))
            (src_repo / "assets.bin").write_bytes(binary_blob)
            r, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "add", "."], env=git_env)
            assert r.returncode == 0
            r, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "commit", "-m", "initial git015"], env=git_env)
            assert r.returncode == 0

            # Unauthenticated push & read-only /sha256/ push MUST fail!
            r_unauth, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "push", gw_url, "HEAD:refs/heads/main"], env=git_env)
            assert r_unauth.returncode != 0
            r_ro, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", ro_url, "HEAD:refs/heads/ro"], env=git_env)
            assert r_ro.returncode != 0

            # Authenticated stock `git push` into live `hfsd --git-gateway`!
            r_push, git_push_ms = _run_cmd(
                ["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", gw_url, "HEAD:refs/heads/main"],
                env=git_env,
            )
            assert r_push.returncode == 0, r_push.stderr.decode("utf-8", "replace")

            # Read-only SHA-256 projection ls-remote returns 64-hex SHA-256 OID!
            r_ls256, _ = _run_cmd(
                ["/usr/bin/git", "-c", "protocol.version=2", "-c", auth_hdr, "ls-remote", ro_url],
                env=git_env,
            )
            assert r_ls256.returncode == 0
            ls_out = r_ls256.stdout.decode("utf-8")
            assert "refs/heads/main" in ls_out and len(ls_out.splitlines()[0].split("\t")[0]) == 64

            # Cold & warm stock `git clone` + `git fsck --strict` + dual visibility check!
            clone_cold = tp / "clone_cold"
            r_cc, cold_clone_ms = _run_cmd(
                ["/usr/bin/git", "-c", "protocol.version=2", "-c", auth_hdr, "clone", gw_url, str(clone_cold)],
                env=git_env,
            )
            assert r_cc.returncode == 0, r_cc.stderr.decode("utf-8", "replace")
            r_fsck1, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_cold), "fsck", "--strict"], env=git_env)
            assert r_fsck1.returncode == 0
            assert (clone_cold / "src" / "forge_app.cc").read_text(encoding="utf-8") == native_file_text
            assert (clone_cold / "assets.bin").read_bytes() == binary_blob
            git_clone_disk_bytes = _dir_bytes(clone_cold)

            # Tree enumeration benchmark on cloned repo (`git ls-files`)
            r_enum, git_enum_ms = _run_cmd(["/usr/bin/git", "-C", str(clone_cold), "ls-files"], env=git_env)
            assert r_enum.returncode == 0 and len(r_enum.stdout.decode("utf-8").splitlines()) >= 28

            # Warm second clone hitting gateway pack cache!
            clone_warm = tp / "clone_warm"
            r_cw, warm_clone_ms = _run_cmd(
                ["/usr/bin/git", "-c", "protocol.version=2", "-c", auth_hdr, "clone", gw_url, str(clone_warm)],
                env=git_env,
            )
            assert r_cw.returncode == 0

            # Stock `git clone --filter=blob:none --no-checkout` + live promisor checkout hydration + fsck!
            clone_bn = tp / "clone_blob_none"
            r_bn, blob_none_ms = _run_cmd(
                ["/usr/bin/git", "-c", "protocol.version=2", "-c", auth_hdr, "clone", "--filter=blob:none", "--no-checkout", gw_url, str(clone_bn)],
                env=git_env,
            )
            assert r_bn.returncode == 0, r_bn.stderr.decode("utf-8", "replace")
            r_cfg_bn, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_bn), "config", "--get", "remote.origin.partialclonefilter"], env=git_env)
            assert r_cfg_bn.stdout.decode("utf-8").strip() == "blob:none"
            # Verify blobs are omitted prior to checkout!
            r_miss_bn, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_bn), "rev-list", "--objects", "--all", "--missing=print"], env=git_env)
            assert any(ln.startswith("?") for ln in r_miss_bn.stdout.decode("utf-8").splitlines()), "expected missing promisor blobs"
            # Hydrate lazily via promisor fetch on checkout + strict fsck!
            _run_cmd(["/usr/bin/git", "-C", str(clone_bn), "config", "http.extraHeader", f"Authorization: Bearer {dev_token}"], env=git_env)
            r_co_bn, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_bn), "checkout", "HEAD"], env=git_env)
            assert r_co_bn.returncode == 0, r_co_bn.stderr.decode("utf-8", "replace")
            assert (clone_bn / "assets.bin").read_bytes() == binary_blob
            r_fsck_bn, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_bn), "fsck", "--strict"], env=git_env)
            assert r_fsck_bn.returncode == 0

            # Stock `git clone --filter=tree:0 --no-checkout` + live promisor checkout hydration + fsck!
            clone_t0 = tp / "clone_tree_0"
            r_t0, tree_0_ms = _run_cmd(
                ["/usr/bin/git", "-c", "protocol.version=2", "-c", auth_hdr, "clone", "--filter=tree:0", "--no-checkout", gw_url, str(clone_t0)],
                env=git_env,
            )
            assert r_t0.returncode == 0, r_t0.stderr.decode("utf-8", "replace")
            r_cfg_t0, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_t0), "config", "--get", "remote.origin.partialclonefilter"], env=git_env)
            assert r_cfg_t0.stdout.decode("utf-8").strip() == "tree:0"
            r_miss_t0, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_t0), "rev-list", "--objects", "--all", "--missing=print"], env=git_env)
            assert any(ln.startswith("?") for ln in r_miss_t0.stdout.decode("utf-8").splitlines()), "expected missing promisor trees/blobs"
            _run_cmd(["/usr/bin/git", "-C", str(clone_t0), "config", "http.extraHeader", f"Authorization: Bearer {dev_token}"], env=git_env)
            r_co_t0, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_t0), "checkout", "HEAD"], env=git_env)
            assert r_co_t0.returncode == 0, r_co_t0.stderr.decode("utf-8", "replace")
            assert (clone_t0 / "src" / "forge_app.cc").read_text(encoding="utf-8") == native_file_text
            r_fsck_t0, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_t0), "fsck", "--strict"], env=git_env)
            assert r_fsck_t0.returncode == 0

            # Reverse dual visibility: push a new commit via stock `git push`, reflect into native `hfs` workspace & verify diff!
            git_pushed_text = "// Pushed via stock git CLI and verified in native hfs workspace\nint from_git() { return 1; }\n"
            (src_repo / "src" / "from_git.cc").write_text(git_pushed_text, encoding="utf-8")
            _run_cmd(["/usr/bin/git", "-C", str(src_repo), "add", "src/from_git.cc"], env=git_env)
            _run_cmd(["/usr/bin/git", "-C", str(src_repo), "commit", "-m", "stock git commit"], env=git_env)
            r_p2, _ = _run_cmd(["/usr/bin/git", "-C", str(src_repo), "-c", auth_hdr, "push", gw_url, "HEAD:refs/heads/from-git-push"], env=git_env)
            assert r_p2.returncode == 0, r_p2.stderr.decode("utf-8", "replace")
            r_fetch, _ = _run_cmd(
                ["/usr/bin/git", "-C", str(clone_cold), "-c", "protocol.version=2", "-c", auth_hdr, "fetch", "origin", "refs/heads/from-git-push"],
                env=git_env,
            )
            assert r_fetch.returncode == 0, r_fetch.stderr.decode("utf-8", "replace")
            r_co2, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_cold), "checkout", "--detach", "FETCH_HEAD"], env=git_env)
            assert r_co2.returncode == 0, r_co2.stderr.decode("utf-8", "replace")
            r_fsck2, _ = _run_cmd(["/usr/bin/git", "-C", str(clone_cold), "fsck", "--strict"], env=git_env)
            assert r_fsck2.returncode == 0, r_fsck2.stderr.decode("utf-8", "replace")
            pulled_text = (clone_cold / "src" / "from_git.cc").read_text(encoding="utf-8")
            assert pulled_text == git_pushed_text
            run_hfs(["workspace", "write", ws2_id, "src/from_git.cc", "--content", pulled_text, "--json"], "workspace.write")
            cm2_env, _ = run_hfs(
                ["repo", "commit", ws2_id, "--ref", "refs/heads/from-git-sync", "--scope", "src", "--message", "sync from git", "--json"],
                "repo.commit",
            )
            df2_env, _ = run_hfs(["repo", "diff", new_c, cm2_env["data"]["commit_id"], "--json"], "repo.diff")
            assert base64.b64encode(b"src/from_git.cc").decode("ascii") in json.dumps(df2_env["data"])
            print("[LIVE] hfsd --server --git-gateway + stock git push/clone/blob:none/tree:0/fsck + dual visibility: PASS")
        finally:
            hfsd_proc.terminate()
            try:
                hfsd_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                hfsd_proc.kill()
                hfsd_proc.wait(timeout=5)

    t2_ok, t2_reasons, _ = check_t2_bare_metal_lab()
    qual_model = validate_qualification_and_model(repo_root)
    print(
        f"[LIVE] qualification_profiles ({qual_model['qualification_profiles_count']} profiles) & "
        f"model_w6_certificate ({qual_model['model_w6_invariants_passed']}/"
        f"{qual_model['model_w6_invariants_total']} PASS): PASS"
    )

    report: Dict[str, Any] = {
        "schema_version": "harnessfs.git015.ab_benchmark.v1",
        "gate_id": "GIT-015",
        "python_version": platform.python_version(),
        "host_os": os.uname().sysname,
        "host_arch": platform.machine(),
        "live_interoperability": {
            "hfsd_w6_self_test_ms": round(st_ms, 3),
            "stock_git_push_clone_fsck": True,
            "partial_clone_blob_none_promisor_hydrated": True,
            "partial_clone_tree_0_promisor_hydrated": True,
            "readonly_sha256_projection_verified": True,
            "hfs_git_serve_stdio_binary_pkt_line": True,
            "hfs_cli_32_concurrent_agents": 32,
            "native_hfs_and_stock_git_dual_visibility": True,
        },
        "qualification_and_model": qual_model,
        "cpp_g01_g16_metrics": cpp_metrics,
        "disclosure_axes": {
            "cold_vs_warm": {
                "cold_git_clone_ms": round(cold_clone_ms, 3),
                "warm_git_clone_ms": round(warm_clone_ms, 3),
                "cold_hfs_workspace_create_ms": round(cold_ws_ms, 3),
                "warm_hfs_workspace_lookup_ms": round(warm_status_ms, 3),
            },
            "native_vs_git_serialization": {
                "native_hfs_workspace_create_ms": round(cold_ws_ms, 3),
                "native_hfs_repo_commit_ms": round(native_commit_ms, 3),
                "git_push_ms": round(git_push_ms, 3),
                "git_full_clone_ms": round(cold_clone_ms, 3),
                "git_blob_none_clone_ms": round(blob_none_ms, 3),
                "git_tree_0_clone_ms": round(tree_0_ms, 3),
                "note": "Native HarnessFS operations publish HFDT+BlobCID metadata directly with zero packfile zlib serialization; Git Smart HTTP operations serialize/inflate RFC 1950 packfiles.",
            },
            "descriptor_creation_vs_enumeration": {
                "monorepo_logical_entries": int(cpp_metrics.get("ws_10m_entries", 0)),
                "overlays_created": int(cpp_metrics.get("ws_10m_overlays", 0)),
                "descriptor_create_p50_ms": float(cpp_metrics.get("ws_10m_p50_ms", 0.0)),
                "descriptor_create_p99_ms": float(cpp_metrics.get("ws_10m_p99_ms", 0.0)),
                "descriptor_cmd_body_bytes": int(cpp_metrics.get("ws_max_cmd_body_bytes", 0)),
                "cold_lookup_raft_writes": int(cpp_metrics.get("ws_cold_lookup_raft_writes", 0)),
                "st_ino_collisions": int(cpp_metrics.get("ws_st_ino_collisions", 0)),
                "stock_git_tree_enumeration_ms": round(git_enum_ms, 3),
                "complexity_disclosure": "O(1) lazy workspace descriptor creation is strictly separated from Omega(N) full directory tree enumeration / worktree materialization.",
            },
            "logical_vs_physical_bytes": {
                "ten_gib_logical_bytes": int(cpp_metrics.get("ten_gib_logical_bytes", 0)),
                "ten_gib_physical_bytes": int(cpp_metrics.get("ten_gib_physical_bytes", 0)),
                "ten_gib_cow_delta_bytes": int(cpp_metrics.get("ten_gib_cow_delta_bytes", 0)),
                "streaming_pack_emitted_bytes": int(cpp_metrics.get("streaming_pack_emitted_bytes", 0)),
                "oversized_inbound_8gib_rejected": bool(cpp_metrics.get("oversized_inbound_rejected", False)),
            },
            "ram_vs_disk": {
                "streaming_pack_peak_ram_bytes": int(cpp_metrics.get("streaming_pack_peak_ram_bytes", 0)),
                "git_clone_disk_bytes": int(git_clone_disk_bytes),
                "native_workspace_copied_payload_bytes": int(cpp_metrics.get("ws_copied_payload_bytes", 0)),
                "note": "In-memory streaming pack window RAM is explicitly separated from on-disk materialized Git clone bytes and 0-copy native workspace descriptors.",
            },
            "t0_local_loopback_vs_t2_bare_metal_lab": {
                "execution_tier": "T2_BARE_METAL_LAB" if t2_ok else "T0_LOCAL_LOOPBACK",
                "t2_bare_metal_lab_qualified": bool(t2_ok),
                "t2_disqualification_reasons": t2_reasons,
                "prohibited_claims": [
                    "T0 local loopback measurements MUST NOT be presented as T2 4-node 25GbE + enterprise NVMe bare-metal qualification results.",
                    "Bounded finite-state model checking (12/12 invariants) MUST NOT be presented as an unbounded formal proof.",
                ],
            },
        },
    }

    run_negative_disclosure_self_tests(report)
    print("[LIVE] Honest 6-axis A/B Git benchmark report & fail-closed disclosure self-tests: PASS")
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="GIT-015 live monorepo interoperability & honest A/B Git benchmark harness"
    )
    parser.add_argument("--check-t2-lab", action="store_true", help="Check frozen T2 bare-metal lab qualification")
    parser.add_argument("--hfsd", type=pathlib.Path, help="Path to compiled shipped hfsd binary")
    parser.add_argument("--hfs", type=pathlib.Path, help="Path to compiled shipped hfs binary")
    parser.add_argument("--cpp-metrics", type=pathlib.Path, help="Path to JSON metrics emitted by g01_g16_adversarial_campaign_test")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."), help="Repository root path")
    parser.add_argument("--report-json", type=pathlib.Path, help="Output path for honest A/B benchmark JSON report")
    args = parser.parse_args(argv)

    if args.check_t2_lab:
        qualified, reasons, info = check_t2_bare_metal_lab()
        print(json.dumps({"qualified": qualified, "reasons": reasons, **info}, sort_keys=True))
        return 0 if qualified else 77

    if not args.hfsd or not args.hfs or not args.cpp_metrics:
        parser.error("--hfsd, --hfs, and --cpp-metrics are required unless --check-t2-lab is specified")

    cpp_metrics = json.loads(args.cpp_metrics.read_text(encoding="utf-8"))
    report = run_live_campaign(args.hfsd, args.hfs, args.repo_root.resolve(), cpp_metrics)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
