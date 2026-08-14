#!/usr/bin/env python3
import difflib
import fnmatch
import hashlib
import json
import pathlib
import subprocess
import sys
import time
from pathlib import PurePosixPath

root = pathlib.Path(__file__).resolve().parent
claim = json.loads((root / "claim.json").read_text())
work = pathlib.Path(claim["work_root"])


def run(args):
    process = subprocess.run(args, cwd=work, text=True, capture_output=True)
    if process.returncode:
        print(process.stdout)
        print(process.stderr, file=sys.stderr)
        raise SystemExit(process.returncode)
    return process.stdout


def owned(path):
    value = PurePosixPath(path)
    if value.is_absolute() or ".." in value.parts or not value.parts:
        return False
    for pattern in claim["owned_paths"]:
        if fnmatch.fnmatchcase(path, pattern):
            return True
        if pattern.endswith("/**"):
            root_pattern = pattern[:-3].rstrip("/")
            if path == root_pattern or path.startswith(root_pattern + "/"):
                return True
    return False


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generated_output_policy():
    policy = claim.get("generated_output_loc_policy")
    if policy is None:
        return None
    paths = policy.get("paths") if isinstance(policy, dict) else None
    generators = policy.get("generator_paths") if isinstance(policy, dict) else None
    profiles = policy.get("required_validation_profiles") if isinstance(policy, dict) else None
    if (
        policy.get("schema_version") != 1
        or policy.get("classification") != "deterministic_generated_output_v1"
        or not isinstance(paths, list) or not paths or len(paths) != len(set(paths))
        or not isinstance(generators, list) or not generators
        or not isinstance(profiles, list) or not profiles
        or any(not isinstance(path, str) or not owned(path) for path in paths)
        or any(not isinstance(path, str) or not owned(path) for path in generators)
        or any(not isinstance(profile, str) for profile in profiles)
        or any(profile not in claim.get("validation_profiles", []) for profile in profiles)
    ):
        raise SystemExit("invalid generated-output LOC policy")
    return policy


untracked = [
    path for path in run(["git", "ls-files", "--others", "--exclude-standard", "-z"]).split("\0")
    if path
]
escaped = [path for path in untracked if not owned(path)]
if escaped:
    raise SystemExit(f"untracked path escapes ownership: {escaped}")
if untracked:
    run(["git", "add", "-N", "--", *untracked])


patch = run(["git", "diff", "--binary", "--no-ext-diff", "HEAD"])
(root / "changes.patch").write_text(patch)
names = [line for line in run(["git", "diff", "--name-only", "HEAD"]).splitlines() if line]
current_files = []
for line in run(["git", "diff", "--numstat", "HEAD"]).splitlines():
    additions_text, deletions_text, path = line.split("\t", 2)
    if additions_text == "-" or deletions_text == "-":
        raise SystemExit(f"binary/unaccounted content: {path}")
    current_files.append({
        "path": path,
        "additions": int(additions_text),
        "deletions": int(deletions_text),
    })

command_path = root / "worker_commands.json"
commands = json.loads(command_path.read_text()) if command_path.exists() else []
expected_commands = claim.get("validation_commands", [])
exact_command_evidence = (
    command_path.is_file()
    and isinstance(commands, list)
    and len(commands) == len(expected_commands)
    and all(
        isinstance(command, dict)
        and command.get("exit_code") == 0
        and sum(
            candidate.get("profile") == command.get("profile")
            and candidate.get("argv") == command.get("argv")
            and candidate.get("environment", {}) == command.get("environment", {})
            for candidate in expected_commands
        ) == 1
        for command in commands
    )
    and all(
        sum(
            command.get("profile") == expected.get("profile")
            and command.get("argv") == expected.get("argv")
            and command.get("environment", {}) == expected.get("environment", {})
            for command in commands
        ) == 1
        for expected in expected_commands
    )
)
status = "self_tested" if exact_command_evidence else "failed"
patch_digest = hashlib.sha256((root / "changes.patch").read_bytes()).hexdigest()
output_policy = generated_output_policy()

history_root = root / "repair-history"
materialized_histories = sorted(
    path for path in history_root.glob("attempt-*")
    if (path / "preimage.json").is_file()
) if history_root.exists() else []
complete_histories = [
    path for path in materialized_histories if (path / "result.json").is_file()
]
events = []
if complete_histories:
    prior_history = complete_histories[-1]
    prior_result = json.loads((prior_history / "result.json").read_text())
    prior_loc = prior_result["loc_report"]
    events = list(prior_loc.get("events") or [{
        "attempt": 0,
        "kind": "worker_initial",
        "patch_sha256": prior_result["patch_sha256"],
        "files": prior_loc["files"],
        "additions": prior_loc["additions"],
        "deletions": prior_loc["deletions"],
        "total": prior_loc["total"],
    }])
    preimage = prior_history / "preimage"
    preimage_manifest = json.loads((prior_history / "preimage.json").read_text())
    preimage_entries = {
        entry.get("path"): entry
        for entry in preimage_manifest
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    } if isinstance(preimage_manifest, list) else {}
    prior_paths = set(prior_result.get("changed_paths", []))
    current_paths = set(names)
    event_files = []
    for path in sorted(prior_paths | current_paths):
        old_path = preimage / path
        new_path = work / path
        entry = preimage_entries.get(path, {})
        if entry.get("existed") is True and not old_path.is_file():
            raise SystemExit(f"repair preimage is missing: {path}")
        old_lines = old_path.read_text().splitlines(keepends=True) if old_path.is_file() else []
        new_lines = new_path.read_text().splitlines(keepends=True) if new_path.is_file() else []
        delta = list(difflib.ndiff(old_lines, new_lines))
        additions = sum(line.startswith("+ ") for line in delta)
        deletions = sum(line.startswith("- ") for line in delta)
        if additions or deletions:
            event_files.append({"path": path, "additions": additions, "deletions": deletions})
    event_kind = "worker_repair"
    # A blocked or disconnected repair can materialize a later attempt without
    # producing a result.  Its preimage is evidence that the attempt exists,
    # but it is not a cumulative-lineage source.  Attribute the accumulated
    # delta from the latest complete result to the latest materialized attempt.
    event_attempt = max(
        int(path.name.rsplit("-", 1)[-1]) for path in materialized_histories
    )
else:
    events = list(claim.get("pre_origin_loc_events", []))
    event_files = current_files
    event_kind = "worker_initial"
    event_attempt = 0

event_additions = sum(entry["additions"] for entry in event_files)
event_deletions = sum(entry["deletions"] for entry in event_files)
generated_outputs = []
if output_policy is not None:
    generated_paths = set(output_policy["paths"])
    generated_files = [entry for entry in event_files if entry["path"] in generated_paths]
    event_files = [entry for entry in event_files if entry["path"] not in generated_paths]
    generator_digests = {}
    for path in output_policy["generator_paths"]:
        source = work / path
        if not source.is_file() or source.is_symlink():
            raise SystemExit(f"generated-output generator is unavailable: {path}")
        generator_digests[path] = sha256_file(source)
    for entry in generated_files:
        output = work / entry["path"]
        if not output.is_file() or output.is_symlink():
            raise SystemExit(f"generated output is unavailable: {entry['path']}")
        generated_outputs.append({
            **entry,
            "classification": output_policy["classification"],
            "output_sha256": sha256_file(output),
            "generator_digests": generator_digests,
            "required_validation_profiles": output_policy["required_validation_profiles"],
        })
event_additions = sum(entry["additions"] for entry in event_files)
event_deletions = sum(entry["deletions"] for entry in event_files)
event = {
    "attempt": event_attempt,
    "kind": event_kind,
    "patch_sha256": patch_digest,
    "files": event_files,
    "additions": event_additions,
    "deletions": event_deletions,
    "total": event_additions + event_deletions,
}
if generated_outputs:
    event["generated_outputs"] = generated_outputs
    event["physical_additions"] = event_additions + sum(entry["additions"] for entry in generated_outputs)
    event["physical_deletions"] = event_deletions + sum(entry["deletions"] for entry in generated_outputs)
    event["physical_total"] = event["physical_additions"] + event["physical_deletions"]
events.append(event)

cumulative = {}
for event in events:
    for entry in event["files"]:
        bucket = cumulative.setdefault(entry["path"], [0, 0])
        bucket[0] += entry["additions"]
        bucket[1] += entry["deletions"]
files = [
    {"path": path, "additions": counts[0], "deletions": counts[1]}
    for path, counts in sorted(cumulative.items())
]
additions = sum(entry["additions"] for entry in files)
deletions = sum(entry["deletions"] for entry in files)
total = additions + deletions

result = {
    "schema_version": 2,
    "claim_id": claim["claim_id"],
    "run_id": claim["run_id"],
    "item_id": claim["item_id"],
    "release_run_id": claim["release_run_id"],
    "active_phase": claim["active_phase"],
    "authoritative_path": claim["authoritative_path"],
    "authority_epoch": claim["authority_epoch"],
    "blueprint_generation": claim["blueprint_generation"],
    "blueprint_digest": claim["blueprint_digest"],
    "validation_registry_digest": claim["validation_registry_digest"],
    "spec_digest": claim["spec_digest"],
    "status": status,
    "completed_at_epoch": int(time.time()),
    "patch_sha256": patch_digest,
    "changed_paths": names,
    "commands": commands,
    "artifacts": [],
    "loc_report": {
        "metric": "canonical_handwritten_delta_ploc_v1",
        "origin": claim.get("loc_lineage_origin", claim["canonical_source_snapshot_digest"]),
        "events": events,
        "files": files,
        "additions": additions,
        "deletions": deletions,
        "total": total,
        "current_patch": {
            "patch_sha256": patch_digest,
            "files": current_files,
            "additions": sum(entry["additions"] for entry in current_files),
            "deletions": sum(entry["deletions"] for entry in current_files),
        },
        "planned_max": claim["loc_budget"]["planned_max"],
        "max_exclusive": claim["loc_budget"]["max_exclusive"],
        "generated_output_loc_policy": output_policy,
    },
}
(root / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
print(json.dumps({
    "status": status,
    "changed_paths": names,
    "loc_total": total,
    "patch_sha256": patch_digest,
}, indent=2))
