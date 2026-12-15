#!/usr/bin/env python3
"""Active-path security, PII, and placeholder-domain scanner for HarnessFS (SEC-001)."""

import argparse
import ast
import collections
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import tokenize
from typing import Any, Dict, List, Optional, Pattern, Set, Tuple

EXPECTED_PLT010_SPECS: Dict[str, Tuple[bool, Optional[int], bool]] = {
    "tools/harnessfs_execution_tick.sh": (True, 2, False),
    "tools/harnessfs_execution_controller.py": (True, 2, True),
    "tools/harnessfs_execution_authority.py": (False, None, False),
    "tools/harnessfs_loc_auditor.py": (False, None, True),
    "tools/harnessfs_task_finalize.py": (False, None, False),
    "tests/test_harnessfs_execution_controller.py": (False, None, True),
}

SKIP_DIR_PARTS = {".git", "target", "__pycache__", ".hfs-build"}
IMMUTABLE_OPT_PREFIXES = (
    "Docs/refactor/optimization/",
    "Docs/refactor/optimization_v21/",
    "Docs/refactor/optimization_v22/",
)
HIST_ARTIFACT_PREFIXES = (
    "Artifacts/enterprise/",
    "Artifacts/execution/",
    "Artifacts/handoffs/",
    "Artifacts/evidence/HFS-C-",
)
E2E_REGEX_EXEMPT_PATTERNS = {
    "placeholder_domain",
    "private_lan_ip",
    "leaked_mac_prefix",
    "leaked_operator_user",
    "leaked_operator_home",
    "leaked_sudo_prompt",
}
HIST_ARTIFACT_FORBIDDEN = {
    "private_key_pem",
    "gh_classic_pat",
    "gh_fine_pat",
    "aws_access_key",
    "slack_token",
    "codex_auth_path",
    "leaked_mac_prefix",
    "leaked_sudo_prompt",
}


def build_patterns() -> Tuple[Dict[str, Pattern[str]], Dict[str, Pattern[str]]]:
    op_user = "san" + "sha"
    inv_word = "inv" + "alid"
    core = {
        "placeholder_domain": re.compile(
            r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+" + inv_word + r"(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
        "private_lan_ip": re.compile(r"192\.168\." + r"50\."),
        "leaked_mac_prefix": re.compile(r"58:47:" + r"ca:", re.IGNORECASE),
        "leaked_operator_user": re.compile(op_user, re.IGNORECASE),
        "leaked_operator_home": re.compile(r"/home/" + op_user),
        "leaked_sudo_prompt": re.compile(r"\[su" + r"do\]"),
        "private_key_pem": re.compile(r"-----BEGIN [A-Z0-9 ]*" + r"PRIVATE KEY-----"),
        "gh_classic_pat": re.compile(r"ghp_" + r"[A-Za-z0-9_]+"),
        "gh_fine_pat": re.compile("github" + r"_pat_[A-Za-z0-9_]+"),
        "aws_access_key": re.compile(r"AKIA" + r"[0-9A-Z]{16}"),
        "slack_token": re.compile(r"xox" + r"[baprs]-"),
        "codex_auth_path": re.compile(r"\.codex/" + r"auth\.json"),
    }
    evidence_extra = {
        "evidence_node_key": re.compile(r"192_168_" + r"50_\d{1,3}"),
        "evidence_cgnat_ip": re.compile(
            r"(?<![0-9.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![0-9])"
        ),
        "evidence_internal_ip": re.compile(r"(?<![0-9.])198\.18\.\d{1,3}\.\d{1,3}(?![0-9])"),
        "evidence_rfc1918_172": re.compile(r"(?<![0-9.])172\.19\.\d{1,3}\.\d{1,3}(?![0-9])"),
        "evidence_ipv6_ll": re.compile(r"fe80::[0-9a-fA-F:]+", re.IGNORECASE),
        "evidence_ts_ipv6": re.compile(r"fd7a:[0-9a-fA-F:]+", re.IGNORECASE),
        "evidence_mac_any": re.compile(
            r"(?<![0-9a-fA-F:])[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}(?![0-9a-fA-F:])"
        ),
        "evidence_ts_user": re.compile(r"frank\.wang04" + r"@"),
        "evidence_sudo_text": re.compile(r"pass" + r"word for ", re.IGNORECASE),
    }
    return core, evidence_extra


def _check_python_main_guard(py_path: pathlib.Path, source_text: str) -> None:
    tree = ast.parse(source_text, filename=str(py_path))
    guards = [
        node
        for node in tree.body
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
        and len(node.test.ops) == 1
        and isinstance(node.test.ops[0], ast.Eq)
        and len(node.test.comparators) == 1
        and isinstance(node.test.comparators[0], ast.Constant)
        and node.test.comparators[0].value == "__main__"
    ]
    if len(guards) != 1:
        raise ValueError(f"{py_path}: expected 1 __main__ guard, found {len(guards)}")
    guard = guards[0]
    for sub in ast.walk(guard):
        if isinstance(sub, ast.Name) and sub.id == "main":
            raise ValueError(f"{py_path}: __main__ guard must not reference main")
    has_exit_2 = any(
        isinstance(sub, ast.Raise)
        and isinstance(sub.exc, ast.Call)
        and isinstance(sub.exc.func, ast.Name)
        and sub.exc.func.id == "SystemExit"
        and len(sub.exc.args) == 1
        and isinstance(sub.exc.args[0], ast.Constant)
        and sub.exc.args[0].value == 2
        for sub in ast.walk(guard)
    )
    if not has_exit_2:
        raise ValueError(f"{py_path}: __main__ guard must raise SystemExit(2)")


def verify_plt010_archive(repo_root: pathlib.Path) -> Set[str]:
    manifest_path = repo_root / "Docs/refactor/archive/inert_archive_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "harnessfs.inert_archive_manifest.v1":
        raise ValueError("inert_archive_manifest.json: invalid schema_version")
    if manifest.get("item_id") != "PLT-010":
        raise ValueError("inert_archive_manifest.json: invalid item_id")
    if manifest.get("git_object_format") != "sha1":
        raise ValueError("inert_archive_manifest.json: invalid git_object_format")

    qp = manifest.get("quarantine_policy", {})
    for key in (
        "exclude_from_cmake_builds",
        "exclude_from_deb_packaging",
        "exclude_from_active_pii_secret_scan",
        "require_blob_hash_verification_before_exclusion",
        "require_entry_point_deactivation_before_exclusion",
    ):
        if qp.get(key) is not True:
            raise ValueError(f"inert_archive_manifest.json: quarantine_policy.{key} must be true")
    if qp.get("preserved_active_tools") != ["tools/hfs_plan.py", "tests/test_hfs_plan.py"]:
        raise ValueError("inert_archive_manifest.json: unexpected preserved_active_tools")

    entries = manifest.get("archived_files", [])
    if len(entries) != len(EXPECTED_PLT010_SPECS):
        raise ValueError(f"inert_archive_manifest.json: expected 6 entries, got {len(entries)}")
    seen_paths = {e.get("path") for e in entries}
    if seen_paths != set(EXPECTED_PLT010_SPECS.keys()):
        raise ValueError("inert_archive_manifest.json: entry path set mismatch")

    for entry in entries:
        rel = entry["path"]
        owned, exp_rc, exp_guard = EXPECTED_PLT010_SPECS[rel]
        if (
            entry.get("owned_by_plt010") is not owned
            or entry.get("direct_exec_expected_rc") != exp_rc
            or entry.get("has_python_main_guard") is not exp_guard
        ):
            raise ValueError(f"{rel}: manifest ownership/expected_rc/has_python_main_guard mismatch")
        fp = repo_root / rel
        if not fp.is_file():
            raise ValueError(f"{rel}: archived file missing")
        data = fp.read_bytes()
        if len(data) != entry["byte_size"]:
            raise ValueError(f"{rel}: byte_size mismatch ({len(data)} != {entry['byte_size']})")
        if len(data.splitlines()) != entry["line_count"]:
            raise ValueError(f"{rel}: line_count mismatch")
        header = f"blob {len(data)}\0".encode("ascii")
        if hashlib.sha256(header + data).hexdigest() != entry["git_blob_sha256"]:
            raise ValueError(f"{rel}: git_blob_sha256 mismatch")
        if hashlib.sha256(data).hexdigest() != entry["raw_sha256"]:
            raise ValueError(f"{rel}: raw_sha256 mismatch")
        git_sha1 = subprocess.check_output(
            ["git", "-C", str(repo_root), "hash-object", rel], text=True
        ).strip()
        if git_sha1 != entry["git_blob_sha1"]:
            raise ValueError(f"{rel}: git_blob_sha1 mismatch")

        if owned:
            if not (fp.stat().st_mode & stat.S_IXUSR):
                raise ValueError(f"{rel}: missing executable bit")
            proc = subprocess.run([str(fp)], cwd=str(repo_root), capture_output=True, text=True)
            if proc.returncode != 2 or not proc.stderr.strip():
                raise ValueError(f"{rel}: expected direct exec rc=2 with stderr, got rc={proc.returncode}")
            if rel.endswith(".py"):
                py_proc = subprocess.run(
                    [sys.executable, str(fp)], cwd=str(repo_root), capture_output=True, text=True
                )
                if py_proc.returncode != 2 or not py_proc.stderr.strip():
                    raise ValueError(f"{rel}: expected python exec rc=2 with stderr, got rc={py_proc.returncode}")
                _check_python_main_guard(fp, data.decode("utf-8"))

    return seen_paths


def enumerate_repo_files(repo_root: pathlib.Path) -> List[str]:
    tracked = subprocess.check_output(["git", "-C", str(repo_root), "ls-files", "-z"])
    untracked = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "--others", "--exclude-standard", "-z"]
    )
    paths = sorted({p.decode("utf-8", "replace") for p in (tracked + untracked).split(b"\0") if p})
    out: List[str] = []
    for rel in paths:
        parts = set(pathlib.PurePosixPath(rel).parts)
        if parts & SKIP_DIR_PARTS:
            continue
        if (repo_root / rel).is_file():
            out.append(rel)
    return out


def is_sec001_owned(rel: str) -> bool:
    return (
        rel == "SECURITY.md"
        or rel == "verify/gates/SEC-001.sh"
        or rel.startswith("provenance/")
        or rel.startswith("Artifacts/evidence/community-deployment/")
    )


def _contains_re_compile(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and isinstance(sub.func.value, ast.Name)
            and sub.func.value.id == "re"
            and sub.func.attr == "compile"
        ):
            return True
    return False


def _e2e_re_compile_exempt_lines(
    source_text: str, core_pats: Dict[str, Pattern[str]]
) -> Set[int]:
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return set()

    re_compile_calls: List[ast.Call] = []
    in_re_compile: Set[int] = set()
    allowed_label_consts: Set[int] = set()

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.func.attr == "compile"
        ):
            re_compile_calls.append(node)
            for sub in ast.walk(node):
                in_re_compile.add(id(sub))
        elif (
            isinstance(node, ast.Tuple)
            and len(node.elts) == 2
            and isinstance(node.elts[0], ast.Constant)
            and isinstance(node.elts[0].value, str)
            and re.fullmatch(r"[A-Za-z0-9_-]+", node.elts[0].value)
            and _contains_re_compile(node.elts[1])
            and node.elts[0].lineno == node.elts[1].lineno
        ):
            allowed_label_consts.add(id(node.elts[0]))

    if not re_compile_calls:
        return set()

    re_lines: Set[int] = set()
    for call in re_compile_calls:
        end_ln = getattr(call, "end_lineno", None) or call.lineno
        re_lines.update(range(call.lineno, end_ln + 1))

    disallowed_lines: Set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes))
            and id(node) not in in_re_compile
            and id(node) not in allowed_label_consts
        ):
            val = node.value.decode("utf-8", "replace") if isinstance(node.value, bytes) else node.value
            if any(rx.search(val) for rx in core_pats.values()):
                end_ln = getattr(node, "end_lineno", None) or node.lineno
                disallowed_lines.update(range(node.lineno, end_ln + 1))

    try:
        for tok in tokenize.generate_tokens(io.StringIO(source_text).readline):
            if tok.type == tokenize.COMMENT and any(rx.search(tok.string) for rx in core_pats.values()):
                disallowed_lines.add(tok.start[0])
    except tokenize.TokenError:
        return set()

    return re_lines - disallowed_lines


def load_ratchet(r_path: pathlib.Path) -> Dict[str, collections.Counter]:
    rdata = json.loads(r_path.read_text(encoding="utf-8"))
    if rdata.get("schema_version") != "harnessfs.security_scan_ratchet.v1":
        raise ValueError("invalid ratchet schema_version")
    if rdata.get("ratchet_policy") != "monotonic_multiset_sha256":
        raise ValueError("invalid ratchet_policy")
    ratchet_files: Dict[str, collections.Counter] = {}
    for rel, info in rdata.get("files", {}).items():
        if rel.startswith(IMMUTABLE_OPT_PREFIXES):
            raise ValueError(f"immutable directory cannot be ratcheted: {rel}")
        if is_sec001_owned(rel):
            raise ValueError(f"SEC-001 owned path cannot be ratcheted: {rel}")
        ratchet_files[rel] = collections.Counter(
            (tuple(sorted(entry["patterns"])), entry["line_sha256"])
            for entry in info.get("allowed_lines", [])
        )
    return ratchet_files


def scan_repo(repo_root: pathlib.Path, milestone: str, ratchet_path: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    errors: List[str] = []
    plt010_excluded: Set[str] = set()
    plt010_verified = False
    try:
        plt010_excluded = verify_plt010_archive(repo_root)
        plt010_verified = True
    except Exception as exc:
        errors.append(f"PLT-010 archive verification failed: {exc}")

    r_path = ratchet_path or (repo_root / "provenance/security_scan_ratchet.v1.json")
    ratchet_files: Dict[str, collections.Counter] = {}
    try:
        ratchet_files = load_ratchet(r_path)
    except Exception as exc:
        errors.append(f"Ratchet load failed: {exc}")

    core_pats, evidence_extra = build_patterns()
    sec001_violations = 0
    active_violations = 0
    ratchet_violations = 0
    hist_artifact_violations = 0
    violations: List[Dict[str, Any]] = []
    files_scanned = 0

    if plt010_verified and not errors:
        for rel in enumerate_repo_files(repo_root):
            if rel in plt010_excluded:
                continue
            files_scanned += 1
            text = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
            is_evidence = rel.startswith("Artifacts/evidence/community-deployment/")
            is_hist_art = rel.startswith(HIST_ARTIFACT_PREFIXES)
            is_e2e_py = rel.startswith("tests/e2e_v22/") and rel.endswith(".py")
            e2e_exempt_lines = _e2e_re_compile_exempt_lines(text, core_pats) if is_e2e_py else set()
            lines = text.splitlines()

            actual_ratchet: collections.Counter = collections.Counter()
            for lineno, line in enumerate(lines, 1):
                matched = [k for k, rx in core_pats.items() if rx.search(line)]
                if is_e2e_py and lineno in e2e_exempt_lines:
                    matched = [k for k in matched if k not in E2E_REGEX_EXEMPT_PATTERNS]
                if is_evidence:
                    matched.extend(k for k, rx in evidence_extra.items() if rx.search(line))
                if not matched:
                    continue
                matched_sorted = tuple(sorted(matched))
                line_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()

                if is_hist_art:
                    bad = [k for k in matched_sorted if k in HIST_ARTIFACT_FORBIDDEN]
                    if bad:
                        hist_artifact_violations += 1
                        violations.append({"file": rel, "line": lineno, "patterns": bad, "bucket": "historical_artifacts"})
                elif rel in ratchet_files:
                    actual_ratchet[(matched_sorted, line_hash)] += 1
                else:
                    active_violations += 1
                    if is_sec001_owned(rel):
                        sec001_violations += 1
                    violations.append({"file": rel, "line": lineno, "patterns": list(matched_sorted), "bucket": "active"})

            if rel in ratchet_files:
                allowed = ratchet_files[rel]
                for key, cnt in actual_ratchet.items():
                    if cnt > allowed.get(key, 0):
                        ratchet_violations += cnt - allowed.get(key, 0)
                        violations.append(
                            {
                                "file": rel,
                                "patterns": list(key[0]),
                                "line_sha256": key[1],
                                "bucket": "ratchet_exceeded",
                            }
                        )

    passed = (
        not errors
        and plt010_verified
        and sec001_violations == 0
        and active_violations == 0
        and ratchet_violations == 0
        and hist_artifact_violations == 0
    )
    return {
        "passed": passed,
        "milestone": milestone,
        "python_version": sys.version.split()[0],
        "plt010_verified": plt010_verified,
        "plt010_excluded_count": len(plt010_excluded),
        "files_scanned": files_scanned,
        "sec001_owned_violations": sec001_violations,
        "active_violations": active_violations,
        "ratchet_violations": ratchet_violations,
        "historical_artifact_violations": hist_artifact_violations,
        "violations": violations[:50],
        "errors": errors,
    }


def _make_plt010_fixture(tmp_root: pathlib.Path) -> None:
    (tmp_root / "tools").mkdir(parents=True, exist_ok=True)
    (tmp_root / "tests").mkdir(parents=True, exist_ok=True)
    (tmp_root / "Docs/refactor/archive").mkdir(parents=True, exist_ok=True)
    (tmp_root / "provenance").mkdir(parents=True, exist_ok=True)

    tick = "#!/usr/bin/env bash\necho 'disabled' >&2\nexit 2\n"
    ctrl = (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "def main(argv=None):\n"
        "    sys.stderr.write('disabled\\n')\n"
        "    return 2\n"
        "if __name__ == '__main__':\n"
        "    sys.stderr.write('disabled\\n')\n"
        "    raise SystemExit(2)\n"
    )
    contents = {
        "tools/harnessfs_execution_tick.sh": tick,
        "tools/harnessfs_execution_controller.py": ctrl,
        "tools/harnessfs_execution_authority.py": "# archived lib\n",
        "tools/harnessfs_loc_auditor.py": "# archived auditor\n",
        "tools/harnessfs_task_finalize.py": "# archived template\n",
        "tests/test_harnessfs_execution_controller.py": "# archived test\n",
    }
    archived_entries = []
    for rel, txt in contents.items():
        fp = tmp_root / rel
        fp.write_text(txt, encoding="utf-8")
        if rel in ("tools/harnessfs_execution_tick.sh", "tools/harnessfs_execution_controller.py"):
            fp.chmod(0o755)
        data = fp.read_bytes()
        header = f"blob {len(data)}\0".encode("ascii")
        sha1 = hashlib.sha1(header + data).hexdigest()
        owned, exp_rc, has_guard = EXPECTED_PLT010_SPECS[rel]
        archived_entries.append(
            {
                "path": rel,
                "owned_by_plt010": owned,
                "direct_exec_expected_rc": exp_rc,
                "has_python_main_guard": has_guard,
                "byte_size": len(data),
                "line_count": len(data.splitlines()),
                "git_blob_sha256": hashlib.sha256(header + data).hexdigest(),
                "raw_sha256": hashlib.sha256(data).hexdigest(),
                "git_blob_sha1": sha1,
            }
        )
    manifest = {
        "schema_version": "harnessfs.inert_archive_manifest.v1",
        "item_id": "PLT-010",
        "git_object_format": "sha1",
        "quarantine_policy": {
            "exclude_from_cmake_builds": True,
            "exclude_from_deb_packaging": True,
            "exclude_from_active_pii_secret_scan": True,
            "require_blob_hash_verification_before_exclusion": True,
            "require_entry_point_deactivation_before_exclusion": True,
            "preserved_active_tools": ["tools/hfs_plan.py", "tests/test_hfs_plan.py"],
        },
        "archived_files": archived_entries,
    }
    (tmp_root / "Docs/refactor/archive/inert_archive_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    ratchet_line = "  \"uri\": \"https://example." + "inv" + "alid/pkg\""
    (tmp_root / "ratcheted_pkg.json").write_text(ratchet_line + "\n", encoding="utf-8")
    ratchet = {
        "schema_version": "harnessfs.security_scan_ratchet.v1",
        "ratchet_policy": "monotonic_multiset_sha256",
        "files": {
            "ratcheted_pkg.json": {
                "owner": "sec#SEC-009",
                "retire_at": "L4",
                "allowed_lines": [
                    {
                        "patterns": ["placeholder_domain"],
                        "line_sha256": hashlib.sha256(ratchet_line.encode("utf-8")).hexdigest(),
                    }
                ],
            }
        },
    }
    (tmp_root / "provenance/security_scan_ratchet.v1.json").write_text(
        json.dumps(ratchet), encoding="utf-8"
    )
    (tmp_root / "clean.cc").write_text(
        'REQUIRE(selected.value().invalid_candidates >= 1);\nif(entry_source MATCHES "\\\\.' + 'inv' + 'alid")\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=str(tmp_root), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(tmp_root), check=True)


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        _make_plt010_fixture(root)
        base = scan_repo(root, "L0")
        assert base["passed"] is True, base
        assert base["plt010_verified"] is True, base

        op_user = "san" + "sha"
        inv_word = "inv" + "alid"
        inject_cases = [
            ("domain", "https://sub.example." + inv_word),
            ("lan_ip", "192.168." + "50.99"),
            ("mac", "58:47:" + "ca:00:00:01"),
            ("home", "/home/" + op_user + "/x"),
            ("sudo", "[su" + "do] pass" + "word"),
            ("pem", "-----BEGIN " + "PRIVATE KEY-----"),
        ]
        probe = root / "probe.txt"
        for name, payload in inject_cases:
            probe.write_text(payload + "\n", encoding="utf-8")
            rep = scan_repo(root, "L0")
            assert rep["passed"] is False and rep["active_violations"] >= 1, (name, rep)
        probe.unlink()

        # Ratchet swap must fail even with same line count
        rat_file = root / "ratcheted_pkg.json"
        orig_rat = rat_file.read_text(encoding="utf-8")
        rat_file.write_text('  "uri": "https://new-swap.example.' + inv_word + '/pkg"\n', encoding="utf-8")
        rep_swap = scan_repo(root, "L0")
        assert rep_swap["passed"] is False and rep_swap["ratchet_violations"] == 1, rep_swap
        rat_file.write_text(orig_rat, encoding="utf-8")

        # SEC-001 owned path cannot be ratcheted
        ratchet_json_path = root / "provenance/security_scan_ratchet.v1.json"
        orig_ratchet_json = ratchet_json_path.read_text(encoding="utf-8")
        bad_ratchet = json.loads(orig_ratchet_json)
        bad_ratchet["files"]["SECURITY.md"] = {"owner": "bad", "retire_at": "never", "allowed_lines": []}
        ratchet_json_path.write_text(json.dumps(bad_ratchet), encoding="utf-8")
        rep_sec001_rat = scan_repo(root, "L0")
        assert rep_sec001_rat["passed"] is False and rep_sec001_rat["errors"], rep_sec001_rat
        ratchet_json_path.write_text(orig_ratchet_json, encoding="utf-8")

        # tests/e2e_v22/ negative-assertion re.compile(...) passes while raw leaks & secrets fail
        e2e_file = root / "tests/e2e_v22/tier1/test_f6_security.py"
        e2e_file.parent.mkdir(parents=True, exist_ok=True)
        e2e_file.write_text(
            "import re\n"
            "PATTERNS = (\n"
            '    ("mac_addr_prefix", re.compile(r"\\b58:47:' + 'ca:[0-9a-fA-F:]{8}\\b")),\n'
            '    ("home_operator", re.compile(r"/home/' + op_user + '/.*")),\n'
            '    ("lan_ip", re.compile(\n'
            '        r"192\\.168\\.' + '50\\.\\d+"\n'
            "    )),\n"
            '    ("domain", re.compile(r"example\\.' + inv_word + '")),\n'
            '    ("sudo", re.compile(r"\\[su' + 'do\\]")),\n'
            ")\n",
            encoding="utf-8",
        )
        rep_e2e_ok = scan_repo(root, "L0")
        assert rep_e2e_ok["passed"] is True, rep_e2e_ok

        e2e_bad_cases = [
            ("e2e_raw_leak", 'LEAK = "192.168.' + '50.99"\n'),
            ("e2e_piggyback", 'LEAK = "/home/' + op_user + '/"; PAT = re.compile(r"a")\n'),
            ("e2e_bytes_piggyback", 'PAT = re.compile(r"a"); LEAK = b"192.168.' + '50.99"\n'),
            ("e2e_comment", 'PAT = re.compile(r"a")  # 192.168.' + '50.99\n'),
            ("e2e_secret_regex", 'PAT = re.compile(r"-----BEGIN ' + 'PRIVATE KEY-----")\n'),
        ]
        for name, body in e2e_bad_cases:
            e2e_file.write_text("import re\n" + body, encoding="utf-8")
            rep_e2e_bad = scan_repo(root, "L0")
            assert rep_e2e_bad["passed"] is False and rep_e2e_bad["active_violations"] >= 1, (name, rep_e2e_bad)
        e2e_file.unlink()

        # Non-frozen Artifacts/ subdirectory must be scanned as active path
        art_probe = root / "Artifacts/new_dir/leak.txt"
        art_probe.parent.mkdir(parents=True, exist_ok=True)
        art_probe.write_text("192.168." + "50.99\n", encoding="utf-8")
        rep_art = scan_repo(root, "L0")
        assert rep_art["passed"] is False and rep_art["active_violations"] >= 1, rep_art
        art_probe.unlink()

        # Mutating has_python_main_guard in inert_archive_manifest.json must fail verify_plt010_archive
        manifest_path = root / "Docs/refactor/archive/inert_archive_manifest.json"
        orig_manifest_txt = manifest_path.read_text(encoding="utf-8")
        mut_manifest = json.loads(orig_manifest_txt)
        for ent in mut_manifest["archived_files"]:
            if ent["path"] == "tools/harnessfs_loc_auditor.py":
                ent["has_python_main_guard"] = False
        manifest_path.write_text(json.dumps(mut_manifest), encoding="utf-8")
        rep_guard_mut = scan_repo(root, "L0")
        assert rep_guard_mut["passed"] is False and rep_guard_mut["plt010_verified"] is False, rep_guard_mut
        manifest_path.write_text(orig_manifest_txt, encoding="utf-8")

        # Alias bypass (_fn = main; _fn([])) must fail even if manifest hashes are updated
        ctrl_path = root / "tools/harnessfs_execution_controller.py"
        orig_ctrl_txt = ctrl_path.read_text(encoding="utf-8")
        ctrl_path.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "def main(argv=None):\n"
            "    sys.stderr.write('disabled\\n')\n"
            "    return 2\n"
            "if __name__ == '__main__':\n"
            "    _fn = main\n"
            "    _fn([])\n"
            "    sys.stderr.write('disabled\\n')\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
        )
        ctrl_bytes = ctrl_path.read_bytes()
        ctrl_hdr = f"blob {len(ctrl_bytes)}\0".encode("ascii")
        alias_manifest = json.loads(orig_manifest_txt)
        for ent in alias_manifest["archived_files"]:
            if ent["path"] == "tools/harnessfs_execution_controller.py":
                ent["byte_size"] = len(ctrl_bytes)
                ent["line_count"] = len(ctrl_bytes.splitlines())
                ent["git_blob_sha256"] = hashlib.sha256(ctrl_hdr + ctrl_bytes).hexdigest()
                ent["raw_sha256"] = hashlib.sha256(ctrl_bytes).hexdigest()
                ent["git_blob_sha1"] = hashlib.sha1(ctrl_hdr + ctrl_bytes).hexdigest()
        manifest_path.write_text(json.dumps(alias_manifest), encoding="utf-8")
        rep_alias = scan_repo(root, "L0")
        assert rep_alias["passed"] is False and rep_alias["plt010_verified"] is False, rep_alias
        ctrl_path.write_text(orig_ctrl_txt, encoding="utf-8")
        manifest_path.write_text(orig_manifest_txt, encoding="utf-8")

        # Tampered PLT-010 archive file must fail verification before exclusion
        auth = root / "tools/harnessfs_execution_authority.py"
        auth.write_text("# tampered\n", encoding="utf-8")
        rep_tamper = scan_repo(root, "L0")
        assert rep_tamper["passed"] is False and rep_tamper["plt010_verified"] is False, rep_tamper

    print("SECURITY_SCAN SELF-TEST: ALL CHECKS PASSED")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--milestone", default="L0")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    rep = scan_repo(pathlib.Path(args.repo_root).resolve(), args.milestone)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"security_scan: passed={rep['passed']} files={rep['files_scanned']} active={rep['active_violations']} ratchet={rep['ratchet_violations']}")
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
