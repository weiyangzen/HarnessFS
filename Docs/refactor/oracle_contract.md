# Oracle Contract — HarnessFS v2 Refactor Optimization & Blueprint

Frozen before Round 1. Workers and rounds read this contract and never edit or weaken its checks.

| Field | Value |
|---|---|
| definition | Inputs: `Docs/refactor/blueprint_stack.json`, all referenced blueprints (`00..05`), `*_Gantt.md`, `HarnessFS_Forensic_Audit_Report.md`, `Architecture_Optimization_Dossier.md`, `verify/findings_registry.json`. Outputs: deterministic JSON verification receipt with pass/fail booleans, coverage metrics, empirical LOC stats, and exit code `0` iff all hard gates pass. |
| workloads | Full three-tier stack validation, boundary & Rule-of-Two audit, Gantt freshness check, canonical IR export, 100% forensic finding-to-item mapping across all 8 optimization axes (54 findings: 32 blockers, 22 majors), live baseline `path:line` existence verification against commit `121aced`, 100% module `keep`/`rebuild` accounting across all 32 `src/*` modules + `model`/`benchmarks`/`packaging`/`tools`, empirical LOC sanity checks (`0 < est_loc <= budget <= 5000`, `<= 8` prefixes), anti-placeholder lint, and baseline repository non-regression (`test_hfs_plan.py` 23/23 + Rust 10 crates 72/72). |
| reference | `b3ehive 3.3.0` (`bin/b3ehive validate stack|boundaries|export-ir --strict-budget`, `bin/b3ehive gantt --check`, `bin/b3ehive optimize rubric-score` with frozen `well-v1` SHA-256) + `HarnessFS` git baseline `121aced`. |
| tolerance | Zero validator errors, zero boundary/Rule-of-Two violations, zero stale Gantts, 100% (54/54) forensic findings mapped to concrete checklist items with concrete non-stub oracles, 100% of cited baseline `path:line` references verified existing in commit `121aced`, 100% (32/32) `src/*` modules classified in `keep`/`rebuild` table, 0 unresolved `TBD`/`TODO`/`FIXME` placeholders, 0 regressions in baseline Python/Rust tests. |
| measurement | Deterministic static/structural check + fresh git-tree verification + isolated Docker Rust test rerun; wall-clock recorded in each round receipt. |
| baseline | HarnessFS `v0.1.0` commit `121acedafe7e9ba12a1429b96cac19245306708d` (tree `dd615a8d8fa084692b495fe4593b10abfce5b02b`), with `round_0` baseline rubric score computed against empty refactor blueprint surface. |
| anti-gaming | (1) `verify_refactor_blueprint.py`, `findings_registry.json`, and `rubric.json` are frozen at `round_0` and SHA-256 pinned; (2) every `path:line` in `findings_registry.json` and audit reports is checked against `git show 121aced:<path>` line counts; (3) `well-v1` quadratic-well scoring penalizes any concentrated gap and `veto: true` blocks weak spots; (4) Mode 3 post-hoc blind review stages anonymized snapshots outside the working tree for independent non-author reviewers after `open_phase_complete: true`. |
| oracle.fast | `/opt/homebrew/bin/python3 Docs/refactor/verify/verify_refactor_blueprint.py --repo-root . --mode fast` |
| oracle.full | `/opt/homebrew/bin/python3 Docs/refactor/verify/verify_refactor_blueprint.py --repo-root . --mode full` |
| tier | T1 (mechanical validator + live git citation verification + full baseline Rust/Python non-regression + independent blind review) |
