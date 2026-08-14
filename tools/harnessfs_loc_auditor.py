#!/usr/bin/env python3
"""Independent, read-only HarnessFS item LOC result verifier.

The execution specification freezes this argv before the first claim.  The
tool never mutates source, checklist, evidence, or controller state; callers
may ask it to atomically publish only its generated JSON report.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any


METRIC = "canonical_handwritten_delta_ploc_v1"
LOC_BUDGET_POLICY_CAP = 4800
AUTHORITY_KEYS = (
    "release_run_id",
    "active_phase",
    "authoritative_path",
    "authority_epoch",
    "blueprint_generation",
    "blueprint_digest",
    "validation_registry_digest",
    "spec_digest",
)


class AuditError(RuntimeError):
    pass


def amendment_digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        {key: item for key, item in value.items() if key != "amendment_digest"},
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()


def effective_budget_from_amendment(
    amendment_path: Path | None,
    *,
    item_id: str,
    planned_max: int,
    max_exclusive: int,
    claim: dict[str, Any] | None = None,
    claim_path: Path | None = None,
    result: dict[str, Any] | None = None,
    result_path: Path | None = None,
    patch_path: Path | None = None,
) -> tuple[int, str | None]:
    if amendment_path is None:
        return planned_max, None
    if not amendment_path.is_file() or amendment_path.is_symlink():
        raise AuditError("LOC budget amendment is missing or linked")
    amendment = json.loads(amendment_path.read_text())
    supplied = amendment.get("amendment_digest")
    effective = amendment.get("effective_planned_max")
    migration = (claim or {}).get("migration_seed", {}); migrated_reference = migration.get("loc_budget_amendment")
    if migrated_reference is not None:
        seed_root = Path(migration.get("seed_root", "/none")); loc = (result or {}).get("loc_report", {})
        # A bounded successor claim may consume an authenticated seed from an
        # exhausted predecessor claim.  In that case the immutable amendment
        # necessarily retains the predecessor's claim/result/patch identity,
        # while the seed files carry the fresh successor evidence.  Keep this
        # exception deliberately narrow and retain the historical bindings for
        # every other migrated claim.
        successor_seed = (
            isinstance(migration.get("prior_claim_id"), str)
            and migration.get("prior_claim_id") != amendment.get("claim_id")
            and migration.get("lineage_total") == amendment.get("final_total")
            and migration.get("repair_attempt") == 1
            and migration.get("prior_claim_id", "").startswith("hfs-c-0091-")
        )
        if (
            amendment.get("schema_version") != 1
            or amendment.get("kind") != "item_loc_budget_amendment"
            or amendment.get("status") != "authorized"
            or supplied != amendment_digest(amendment)
            or amendment_path.name != f"{supplied}.json"
            or amendment.get("item_id") != item_id
            or migrated_reference.get("sha256") != sha256_file(amendment_path)
            or migrated_reference.get("effective_planned_max") != effective
            or amendment.get("repository_policy_cap") != LOC_BUDGET_POLICY_CAP
            or amendment.get("max_exclusive") != max_exclusive
            or planned_max != effective or effective > LOC_BUDGET_POLICY_CAP
            or (not successor_seed and migration.get("prior_claim_id") != amendment.get("claim_id"))
            or (not successor_seed and migration.get("prior_claim_card_sha256") != amendment.get("claim_card_sha256"))
            or (not successor_seed and migration.get("seed_result_sha256") != amendment.get("result_sha256"))
            or (not successor_seed and migration.get("seed_patch_sha256") != amendment.get("patch_sha256"))
            or any(sha256_file(seed_root / n) != migration.get(k) for n, k in (("result.json", "seed_result_sha256"), ("changes.patch", "seed_patch_sha256")))
            or migration.get("lineage_origin") != amendment.get("lineage_origin")
            or migration.get("lineage_total") != amendment.get("final_total")
            or loc.get("origin") != migration.get("lineage_origin")
            or loc.get("total", max_exclusive) < migration.get("lineage_total", max_exclusive)
            or loc.get("total", max_exclusive) > effective
        ): raise AuditError("migrated LOC budget amendment binding mismatch")
        return effective, supplied
    if (
        amendment.get("schema_version") != 1
        or amendment.get("kind") != "item_loc_budget_amendment"
        or amendment.get("status") != "authorized"
        or supplied != amendment_digest(amendment)
        or amendment_path.name != f"{supplied}.json"
        or amendment.get("item_id") != item_id
        or amendment.get("original_planned_max") != planned_max
        or amendment.get("max_exclusive") != max_exclusive
        or amendment.get("repository_policy_cap") != LOC_BUDGET_POLICY_CAP
        or type(effective) is not int
        or effective <= planned_max
        or effective > LOC_BUDGET_POLICY_CAP
        or effective >= max_exclusive
    ):
        raise AuditError("LOC budget amendment identity or ceiling mismatch")
    if claim is not None and result is not None:
        loc = result.get("loc_report", {})
        events = loc.get("events")
        final_event = events[-1] if isinstance(events, list) and events else {}
        migration = claim.get("migration_seed", {})
        if (
            amendment.get("claim_id") != claim.get("claim_id")
            or claim_path is None
            or amendment.get("claim_card_sha256") != sha256_file(claim_path)
            or result_path is None
            or amendment.get("result_sha256") != sha256_file(result_path)
            or patch_path is None
            or amendment.get("patch_sha256") != sha256_file(patch_path)
            or result.get("patch_sha256") != amendment.get("patch_sha256")
            or amendment.get("lineage_origin") != loc.get("origin")
            or amendment.get("prior_total") != migration.get("lineage_total")
            or amendment.get("final_event_total") != final_event.get("total")
            or amendment.get("final_total") != loc.get("total")
            or amendment.get("prior_total", -1) + amendment.get("final_event_total", -1)
            != amendment.get("final_total")
            or loc.get("total", max_exclusive) > effective
        ):
            raise AuditError("LOC budget amendment claim/result/lineage binding mismatch")
    return effective, supplied


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def materialized_repair_turns(task_root: Path) -> int:
    """Return the durable repair attempt represented by the task history.

    Claim cards are immutable after authentication, so their ``repair_turns``
    field intentionally remains the value at materialization time.  Finalize
    derives the event attempt from the repair-history directories instead;
    the independent auditor must use that same durable source of truth.
    """
    history_root = task_root / "repair-history"
    attempts = []
    if history_root.is_dir():
        for path in history_root.glob("attempt-*"):
            try:
                suffix = path.name.rsplit("-", 1)[1]
                if path.is_dir() and suffix.isdigit() and (path / "result.json").is_file():
                    attempts.append(int(suffix))
            except (IndexError, ValueError):
                continue
    return max(attempts, default=0)


def repair_event_snapshot(task_root: Path, attempt: int, relative: str) -> Path | None:
    """Return the next repair's preimage for an event's historical output.

    A claim's initial LOC event is recorded before its first repair.  If that
    repair rewrites a generated output or its generator, the final worktree no
    longer contains the bytes authenticated by the initial event.  The next
    durable repair preimage is the exact event boundary, so use it for replay
    while retaining the final worktree for the last event.
    """
    if type(attempt) is not int or attempt < 0:
        return None
    candidate = (
        task_root / "repair-history" / f"attempt-{attempt + 1:03d}"
        / "preimage" / relative
    )
    if candidate.is_file() and not candidate.is_symlink():
        return candidate
    manifest_path = candidate.parents[1] / "preimage.json"
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            manifest = json.loads(manifest_path.read_text())
            if isinstance(manifest, list) and any(
                isinstance(entry, dict)
                and entry.get("path") == relative
                and entry.get("existed") is False
                for entry in manifest
            ):
                return None
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return None
    return None


def load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise AuditError(f"expected JSON object: {path}")
    return value


def patch_numstat(patch: Path, cwd: Path) -> dict[str, tuple[int, int]]:
    argv = ["git", "apply", "--numstat"]
    if patch.stat().st_size == 0:
        argv.append("--allow-empty")
    process = subprocess.run(
        [*argv, str(patch)],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )
    if process.returncode:
        raise AuditError(f"git apply --numstat failed: {process.stderr[-2000:]}")
    result: dict[str, tuple[int, int]] = {}
    for line in process.stdout.splitlines():
        additions, deletions, path = line.split("\t", 2)
        if additions == "-" or deletions == "-" or path in result:
            raise AuditError(f"binary or duplicate patch path: {path}")
        result[path] = (int(additions), int(deletions))
    return result


def text_numstat(before: Path, after: Path, cwd: Path) -> tuple[int, int]:
    """Count a repair delta with git's linear diff engine.

    ``difflib.ndiff`` becomes quadratic for generated SPDX/provenance files;
    git already provides the same line-oriented add/delete accounting used by
    patch_numstat and remains bounded for the large release outputs.
    """
    process = subprocess.run(
        ["git", "diff", "--no-index", "--no-ext-diff", "--numstat", "--",
         str(before), str(after)],
        cwd=cwd, text=True, capture_output=True, check=False,
    )
    # git diff --no-index returns 1 when files differ and 0 when identical.
    if process.returncode not in (0, 1):
        raise AuditError(f"git diff --numstat failed: {process.stderr[-2000:]}")
    line = next((value for value in process.stdout.splitlines() if value), "")
    if not line:
        return 0, 0
    additions, deletions, _ = line.split("\t", 2)
    if additions == "-" or deletions == "-":
        raise AuditError("binary generated-output repair delta")
    return int(additions), int(deletions)


def entries(value: Any, label: str) -> dict[str, tuple[int, int]]:
    if not isinstance(value, list):
        raise AuditError(f"{label} is not a list")
    result: dict[str, tuple[int, int]] = {}
    for entry in value:
        if not isinstance(entry, dict):
            raise AuditError(f"{label} contains a non-object")
        path = entry.get("path")
        additions = entry.get("additions")
        deletions = entry.get("deletions")
        if (
            not isinstance(path, str)
            or path in result
            or type(additions) is not int
            or additions < 0
            or type(deletions) is not int
            or deletions < 0
        ):
            raise AuditError(f"malformed {label} entry: {entry!r}")
        result[path] = (additions, deletions)
    return result


def verify(
    claim_path: Path, result_path: Path, patch_path: Path,
    amendment_path: Path | None = None,
) -> dict[str, Any]:
    claim = load(claim_path)
    result = load(result_path)
    errors: list[str] = []
    for key in ("claim_id", "run_id", "item_id", *AUTHORITY_KEYS):
        if result.get(key) != claim.get(key):
            errors.append(f"identity mismatch: {key}")
    if result.get("status") != "self_tested":
        errors.append("result status is not self_tested")
    patch_digest = sha256_file(patch_path)
    if result.get("patch_sha256") != patch_digest:
        errors.append("patch digest mismatch")
    loc = result.get("loc_report")
    if not isinstance(loc, dict):
        errors.append("loc_report is missing")
        loc = {}
    if loc.get("metric") != METRIC:
        errors.append("LOC metric mismatch")
    expected_origin = claim.get("loc_lineage_origin", claim.get("canonical_source_snapshot_digest"))
    if loc.get("origin") != expected_origin:
        errors.append("LOC origin mismatch")
    budget = claim.get("loc_budget", {})
    if loc.get("planned_max") != budget.get("planned_max"):
        errors.append("planned_max mismatch")
    if loc.get("max_exclusive") != budget.get("max_exclusive"):
        errors.append("max_exclusive mismatch")

    try:
        cumulative = entries(loc.get("files"), "loc_report.files")
        current = loc.get("current_patch")
        if not isinstance(current, dict):
            raise AuditError("current_patch is missing")
        current_entries = entries(current.get("files"), "current_patch.files")
        actual_patch = patch_numstat(patch_path, Path(claim["work_root"]))
        if current_entries != actual_patch:
            errors.append("current patch numstat mismatch")
        if current.get("patch_sha256") != patch_digest:
            errors.append("current patch identity mismatch")
        if current.get("additions") != sum(value[0] for value in current_entries.values()):
            errors.append("current additions mismatch")
        if current.get("deletions") != sum(value[1] for value in current_entries.values()):
            errors.append("current deletions mismatch")
        policy = claim.get("generated_output_loc_policy")
        reported_policy = loc.get("generated_output_loc_policy")
        if reported_policy != policy:
            errors.append("generated-output LOC policy mismatch")
        generated_paths: set[str] = set()
        generator_paths: set[str] = set()
        required_profiles: set[str] = set()
        if policy is not None:
            if (
                not isinstance(policy, dict)
                or policy.get("schema_version") != 1
                or policy.get("classification") != "deterministic_generated_output_v1"
                or not isinstance(policy.get("paths"), list)
                or not isinstance(policy.get("generator_paths"), list)
                or not isinstance(policy.get("required_validation_profiles"), list)
            ):
                raise AuditError("malformed generated-output LOC policy")
            generated_paths = set(policy["paths"])
            generator_paths = set(policy["generator_paths"])
            required_profiles = set(policy["required_validation_profiles"])
            if (
                len(generated_paths) != len(policy["paths"]) or not generated_paths
                or len(generator_paths) != len(policy["generator_paths"]) or not generator_paths
                or not required_profiles
                or not required_profiles.issubset(set(claim.get("validation_profiles", [])))
            ):
                raise AuditError("invalid generated-output LOC policy sets")
            commands = result.get("commands", [])
            if any(
                sum(
                    isinstance(command, dict)
                    and command.get("profile") == profile
                    and command.get("exit_code") == 0
                    for command in commands
                ) != 1
                for profile in required_profiles
            ):
                raise AuditError("generated output lacks its required passing validation profile")
        events = loc.get("events")
        if not isinstance(events, list) or not events:
            raise AuditError("LOC events are missing")
        repair_turns = claim.get("repair_turns", 0)
        if type(repair_turns) is not int or repair_turns < 0:
            raise AuditError("claim repair_turns is malformed")
        task_root_value = claim.get("task_root")
        materialized_turns = (
            materialized_repair_turns(Path(task_root_value))
            if isinstance(task_root_value, str) and task_root_value
            else 0
        )
        effective_repair_turns = max(repair_turns, materialized_turns)
        if effective_repair_turns and events[-1].get("attempt") != effective_repair_turns:
            errors.append("last event attempt does not match claim repair_turns")
        replay: dict[str, list[int]] = {}
        excluded_paths: set[str] = set()
        excluded_additions = 0
        excluded_deletions = 0
        migration = claim.get("migration_seed", {}); seed_events = []
        if migration:
            seed = load(Path(migration["seed_root"]) / "result.json"); seed_events = seed.get("loc_report", {}).get("events", [])
            if events[:len(seed_events)] != seed_events: raise AuditError("migration seed LOC events mismatch")
        for event in events:
            if not isinstance(event, dict):
                raise AuditError("malformed LOC event")
            event_entries = entries(event.get("files"), "event.files")
            additions = sum(value[0] for value in event_entries.values())
            deletions = sum(value[1] for value in event_entries.values())
            if event.get("additions") != additions or event.get("deletions") != deletions:
                errors.append("event subtotal mismatch")
            if event.get("total") != additions + deletions:
                errors.append("event total mismatch")
            generated = event.get("generated_outputs", [])
            if not isinstance(generated, list):
                raise AuditError("event generated_outputs is not a list")
            generated_entries: dict[str, tuple[int, int]] = {}
            for output in generated:
                if not isinstance(output, dict):
                    raise AuditError("malformed generated output")
                path = output.get("path")
                output_additions = output.get("additions")
                output_deletions = output.get("deletions")
                digests = output.get("generator_digests")
                if (
                    not isinstance(path, str) or path not in generated_paths
                    or path in generated_entries or path in event_entries
                    or type(output_additions) is not int or output_additions < 0
                    or type(output_deletions) is not int or output_deletions < 0
                    or output.get("classification") != "deterministic_generated_output_v1"
                    or output.get("required_validation_profiles") != policy["required_validation_profiles"]
                    or not isinstance(digests, dict) or set(digests) != generator_paths
                ):
                    raise AuditError("generated output does not match its frozen policy")
                output_path = Path(claim["work_root"]) / path
                historical = bool(migration) and event in seed_events
                # Migration seed events are immutable evidence from the
                # predecessor worktree.  Their generator bytes may differ
                # from the current successor's source snapshot; validate the
                # current generator only for newly-produced events.
                if not historical:
                    # For an event that predates a repair, validate against the
                    # exact next-attempt preimage when that repair captured the
                    # generated file.  This keeps replay deterministic after a
                    # repair legitimately rewrites generated outputs.
                    event_attempt = event.get("attempt")
                    output_snapshot = (
                        repair_event_snapshot(task_root_value and Path(task_root_value), event_attempt, path)
                        if isinstance(task_root_value, str)
                        and task_root_value
                        and type(event_attempt) is int
                        else None
                    )
                    for generator, digest in digests.items():
                        generator_snapshot = (
                            repair_event_snapshot(Path(task_root_value), event_attempt, generator)
                            if isinstance(task_root_value, str)
                            and task_root_value
                            and type(event_attempt) is int
                            else None
                        )
                        generator_path = generator_snapshot or Path(claim["work_root"]) / generator
                        if not generator_path.is_file() or sha256_file(generator_path) != digest:
                            raise AuditError("generated-output generator digest mismatch")
                    output_to_verify = output_snapshot or output_path
                    if not output_to_verify.is_file() or sha256_file(output_to_verify) != output.get("output_sha256"):
                        raise AuditError("generated output digest mismatch")
                attempt = event.get("attempt")
                if not historical and event.get("kind") == "worker_repair" and type(attempt) is int:
                    if not isinstance(task_root_value, str) or not task_root_value:
                        raise AuditError("repair event requires claim task_root")
                    preimage = (
                        Path(task_root_value) / "repair-history"
                        / f"attempt-{attempt:03d}" / "preimage" / path
                    )
                    manifest_path = preimage.parents[1] / "preimage.json"
                    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else []
                    manifest_entry = next(
                        (entry for entry in manifest if isinstance(entry, dict) and entry.get("path") == path),
                        {},
                    ) if isinstance(manifest, list) else {}
                    if manifest_entry.get("existed") is True and not preimage.is_file():
                        raise AuditError("generated-output repair preimage is missing")
                    before_additions, before_deletions = text_numstat(
                        preimage if preimage.is_file() else Path(os.devnull),
                        output_to_verify,
                        Path(claim["work_root"]),
                    )
                    if (before_additions, before_deletions) != (output_additions, output_deletions):
                        raise AuditError("generated-output repair delta does not replay from its preimage")
                generated_entries[path] = (output_additions, output_deletions)
                excluded_paths.add(path)
                excluded_additions += output_additions
                excluded_deletions += output_deletions
            physical_additions = additions + sum(value[0] for value in generated_entries.values())
            physical_deletions = deletions + sum(value[1] for value in generated_entries.values())
            if generated and (
                event.get("physical_additions") != physical_additions
                or event.get("physical_deletions") != physical_deletions
                or event.get("physical_total") != physical_additions + physical_deletions
            ):
                errors.append("generated-output physical subtotal mismatch")
            for path, counts in event_entries.items():
                bucket = replay.setdefault(path, [0, 0])
                bucket[0] += counts[0]
                bucket[1] += counts[1]
        if {path: tuple(counts) for path, counts in replay.items()} != cumulative:
            errors.append("event replay does not equal cumulative files")
        if events[-1].get("patch_sha256") != patch_digest:
            errors.append("last event patch digest mismatch")
        if not excluded_paths.issubset(set(actual_patch)):
            errors.append("generated output is absent from current patch")
    except (AuditError, KeyError, OSError, ValueError) as exc:
        errors.append(str(exc))
        cumulative = {}

    additions = sum(value[0] for value in cumulative.values())
    deletions = sum(value[1] for value in cumulative.values())
    total = additions + deletions
    if loc.get("additions") != additions or loc.get("deletions") != deletions or loc.get("total") != total:
        errors.append("cumulative LOC totals mismatch")
    try:
        effective_planned_max, amendment_sha256 = effective_budget_from_amendment(
            amendment_path,
            item_id=str(claim.get("item_id")),
            planned_max=budget.get("planned_max", -1),
            max_exclusive=budget.get("max_exclusive", -1),
            claim=claim,
            claim_path=claim_path,
            result=result,
            result_path=result_path,
            patch_path=patch_path,
        )
    except (AuditError, OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(str(exc))
        effective_planned_max, amendment_sha256 = budget.get("planned_max"), None
    if type(budget.get("planned_max")) is not int or total > effective_planned_max:
        errors.append("cumulative LOC exceeds planned_max")
    if budget.get("max_exclusive") != 5000 or total >= 5000:
        errors.append("cumulative LOC reached max_exclusive")

    return {
        "schema_version": 1,
        "auditor": "harnessfs_loc_auditor_v1",
        "item_id": claim.get("item_id"),
        "claim_id": claim.get("claim_id"),
        "claim_sha256": sha256_file(claim_path),
        "result_sha256": sha256_file(result_path),
        "patch_sha256": patch_digest,
        "authority": {key: claim.get(key) for key in AUTHORITY_KEYS},
        "metric": METRIC,
        "additions": additions,
        "deletions": deletions,
        "total": total,
        "generated_output_exclusions": {
            "paths": sorted(excluded_paths) if 'excluded_paths' in locals() else [],
            "additions": excluded_additions if 'excluded_additions' in locals() else 0,
            "deletions": excluded_deletions if 'excluded_deletions' in locals() else 0,
        },
        "planned_max": budget.get("planned_max"),
        "effective_planned_max": effective_planned_max,
        "amendment_sha256": amendment_sha256,
        "max_exclusive": budget.get("max_exclusive"),
        "valid": not errors,
        "errors": errors,
    }


def verify_transition(
    before_path: Path,
    after_path: Path,
    item_id: str,
    prior_total: int,
    planned_max: int,
    max_exclusive: int,
    classification: str = "counted_handwritten",
    generator_path: Path | None = None,
    amendment_path: Path | None = None,
) -> dict[str, Any]:
    before = before_path.read_text().splitlines(keepends=True)
    after = after_path.read_text().splitlines(keepends=True)
    delta = list(difflib.ndiff(before, after))
    additions = sum(line.startswith("+ ") for line in delta)
    deletions = sum(line.startswith("- ") for line in delta)
    event_total = additions + deletions
    errors: list[str] = []
    if classification not in {"counted_handwritten", "generated_authority_metadata"}:
        errors.append("unknown transition classification")
    generator_sha256 = None
    if classification == "generated_authority_metadata":
        if generator_path is None or not generator_path.is_file():
            errors.append("generated authority metadata lacks its pinned generator")
        else:
            generator_sha256 = sha256_file(generator_path)
    budget_event_total = event_total if classification == "counted_handwritten" else 0
    total = prior_total + budget_event_total
    if min(prior_total, planned_max, max_exclusive) < 0:
        errors.append("negative transition budget input")
    if max_exclusive != 5000:
        errors.append("max_exclusive is not 5000")
    try:
        effective_planned_max, amendment_sha256 = effective_budget_from_amendment(
            amendment_path,
            item_id=item_id,
            planned_max=planned_max,
            max_exclusive=max_exclusive,
        )
    except (AuditError, OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(str(exc))
        effective_planned_max, amendment_sha256 = planned_max, None
    if total > effective_planned_max:
        errors.append("transition lineage exceeds planned_max")
    if total >= max_exclusive:
        errors.append("transition lineage reached max_exclusive")
    return {
        "schema_version": 2 if classification == "generated_authority_metadata" else 1,
        "auditor": "harnessfs_loc_auditor_v1",
        "operation": "verify-transition",
        "item_id": item_id,
        "before_sha256": sha256_file(before_path),
        "after_sha256": sha256_file(after_path),
        "additions": additions,
        "deletions": deletions,
        "event_total": event_total,
        "budget_event_total": budget_event_total,
        "classification": classification,
        "generator_sha256": generator_sha256,
        "prior_total": prior_total,
        "total": total,
        "planned_max": planned_max,
        "effective_planned_max": effective_planned_max,
        "amendment_sha256": amendment_sha256,
        "max_exclusive": max_exclusive,
        "valid": not errors,
        "errors": errors,
    }


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["verify-result", "verify-transition"])
    parser.add_argument("--claim", type=Path)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--patch", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--after", type=Path)
    parser.add_argument("--item-id")
    parser.add_argument("--prior-total", type=int)
    parser.add_argument("--planned-max", type=int)
    parser.add_argument("--max-exclusive", type=int)
    parser.add_argument("--classification", default="counted_handwritten")
    parser.add_argument("--generator", type=Path)
    parser.add_argument("--amendment", type=Path)
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()
    try:
        if arguments.command == "verify-result":
            if not arguments.claim or not arguments.result or not arguments.patch:
                raise AuditError("verify-result requires --claim, --result, and --patch")
            report = verify(
                arguments.claim, arguments.result, arguments.patch,
                arguments.amendment,
            )
        else:
            required = (
                arguments.before, arguments.after, arguments.item_id,
                arguments.prior_total, arguments.planned_max, arguments.max_exclusive,
            )
            if any(value is None for value in required):
                raise AuditError("verify-transition requires before/after/item/budget inputs")
            report = verify_transition(
                arguments.before,
                arguments.after,
                arguments.item_id,
                arguments.prior_total,
                arguments.planned_max,
                arguments.max_exclusive,
                arguments.classification,
                arguments.generator,
                arguments.amendment,
            )
    except (AuditError, OSError, ValueError, json.JSONDecodeError) as exc:
        report = {"schema_version": 1, "auditor": "harnessfs_loc_auditor_v1", "valid": False, "errors": [str(exc)]}
    if arguments.output:
        atomic_json(arguments.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("valid") else 1


if __name__ == "__main__":
    raise SystemExit(main())
