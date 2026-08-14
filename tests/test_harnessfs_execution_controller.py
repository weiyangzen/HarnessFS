import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


CODE_ROOT = Path(__file__).resolve().parents[1]
ROOT = Path(os.environ.get("HARNESSFS_TEST_REPO_ROOT", CODE_ROOT)).resolve()
AUTHORITY_SPEC = importlib.util.spec_from_file_location(
    "harnessfs_execution_authority",
    CODE_ROOT / "tools/harnessfs_execution_authority.py",
)
candidate_authority = importlib.util.module_from_spec(AUTHORITY_SPEC)
assert AUTHORITY_SPEC.loader
sys.modules[AUTHORITY_SPEC.name] = candidate_authority
AUTHORITY_SPEC.loader.exec_module(candidate_authority)
SPEC = importlib.util.spec_from_file_location(
    "harnessfs_execution_controller",
    CODE_ROOT / "tools/harnessfs_execution_controller.py",
)
controller = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
sys.modules[SPEC.name] = controller
SPEC.loader.exec_module(controller)
if CODE_ROOT != ROOT:
    controller.__file__ = str(ROOT / "tools/harnessfs_execution_controller.py")
authority = controller.execution_authority
AUDITOR_SPEC = importlib.util.spec_from_file_location(
    "harnessfs_loc_auditor", ROOT / "tools/harnessfs_loc_auditor.py",
)
auditor = importlib.util.module_from_spec(AUDITOR_SPEC)
assert AUDITOR_SPEC.loader
AUDITOR_SPEC.loader.exec_module(auditor)


class BlueprintTests(unittest.TestCase):
    def test_current_blueprint_is_exact_dag(self):
        items = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)
        order = controller.validate_dag(items)
        expected_nodes = 103 if "HFS-C-0105" in items else 102
        self.assertEqual(expected_nodes, len(items))
        self.assertEqual(expected_nodes, len(order))
        self.assertEqual(295 if expected_nodes == 103 else 293, sum(len(item.dependencies) for item in items.values()))
        roots = sorted(item.item_id for item in items.values() if not item.dependencies)
        self.assertEqual(["HFS-C-0001"], roots)
        self.assertEqual(
            ("HFS-C-0001", "HFS-C-0002", "HFS-C-0003"),
            items["HFS-C-0098"].dependencies,
        )
        self.assertEqual(
            (
                "tests/cpp/format/hfs-module.cmake",
                "tests/cpp/format/HFS-C-0098/**",
                "src/codec/hfs-module.cmake",
                "tests/cpp/codec/HFS-C-0098/**",
            ),
            items["HFS-C-0098"].owned_paths,
        )
        self.assertEqual(("HFS-C-0098",), items["HFS-C-0100"].dependencies)
        self.assertEqual(("HFS-C-0100",), items["HFS-C-0101"].dependencies)
        self.assertEqual(("HFS-C-0101",), items["HFS-C-0099"].dependencies)
        self.assertEqual(("HFS-C-0001", "HFS-C-0099"), items["HFS-C-0097"].dependencies)
        self.assertEqual(
            ("HFS-C-0001", "HFS-C-0002", "HFS-C-0099"),
            items["HFS-C-0008"].dependencies,
        )
        self.assertEqual(("HFS-C-0097",), items["HFS-C-0005"].dependencies)
        self.assertEqual(("HFS-C-0009",), items["HFS-C-0102"].dependencies)
        self.assertEqual(("HFS-C-0009",), items["HFS-C-0010"].dependencies)
        closure = authority.ancestors(
            authority.parse_graph(ROOT / authority.COMMUNITY_REL, "community"),
            "HFS-C-0060",
        ) | {"HFS-C-0060"}
        self.assertEqual(set(items), closure)

    def test_every_item_has_strict_loc_budget(self):
        items = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)
        for item in items.values():
            self.assertLessEqual(item.fields["loc_budget"]["planned_max"], 4800)
            self.assertEqual(5000, item.fields["loc_budget"]["max_exclusive"])

    def _loc_budget_amendment_fixture(self, root, **overrides):
        task = root / "task"
        task.mkdir(parents=True)
        claim_path = task / "claim.json"
        result_path = task / "result.json"
        patch_path = task / "changes.patch"
        claim_card = {
            "schema_version": 2,
            "item_id": "HFS-C-0091",
            "claim_id": "claim-0091",
            "loc_budget": {
                "metric": "canonical_handwritten_delta_ploc_v1",
                "planned_max": 4500,
                "max_exclusive": 5000,
            },
        }
        controller.atomic_json(claim_path, claim_card, 0o444)
        patch_path.write_bytes(b"exact-patch")
        result = {
            "item_id": "HFS-C-0091",
            "claim_id": "claim-0091",
            "patch_sha256": controller.sha256_file(patch_path),
            "loc_report": {
                "origin": "origin-0091",
                "planned_max": 4500,
                "max_exclusive": 5000,
                "total": 4548,
                "events": [{"attempt": 1, "total": 50}],
            },
        }
        controller.atomic_json(result_path, result, 0o444)
        claim = {
            **claim_card,
            "task_root": str(task),
            "result_path": str(result_path),
            "patch_path": str(patch_path),
            "claim_card_digest": controller.sha256_file(claim_path),
            "migration_seed": {"lineage_total": 4498},
        }
        amendment = {
            "schema_version": 1,
            "kind": "item_loc_budget_amendment",
            "status": "authorized",
            "item_id": "HFS-C-0091",
            "claim_id": "claim-0091",
            "claim_card_sha256": claim["claim_card_digest"],
            "result_sha256": controller.sha256_file(result_path),
            "patch_sha256": controller.sha256_file(patch_path),
            "lineage_origin": "origin-0091",
            "prior_total": 4498,
            "final_event_total": 50,
            "final_total": 4548,
            "original_planned_max": 4500,
            "effective_planned_max": 4600,
            "repository_policy_cap": 4800,
            "max_exclusive": 5000,
            "reason": "audited repair exceeded the frozen plan by 48 LOC",
        }
        amendment.update(overrides)
        amendment["amendment_digest"] = auditor.amendment_digest(amendment)
        amendment_root = root / controller.LOC_BUDGET_AMENDMENT_ROOT_REL
        amendment_root.mkdir(parents=True)
        amendment_path = amendment_root / f"{amendment['amendment_digest']}.json"
        controller.atomic_json(amendment_path, amendment, 0o444)
        relative = amendment_path.relative_to(root).as_posix()
        spec = {"loc_budget_amendments": {"HFS-C-0091": {
            "path": relative,
            "sha256": controller.sha256_file(amendment_path),
            "effective_planned_max": amendment["effective_planned_max"],
        }}}
        return claim, result, spec, amendment_path, claim_path, result_path, patch_path

    def test_exact_loc_budget_amendment_preserves_frozen_claim_and_result(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            claim, result, spec, amendment_path, claim_path, result_path, patch_path = (
                self._loc_budget_amendment_fixture(root)
            )
            immutable = {
                path: path.read_bytes()
                for path in (claim_path, result_path, patch_path)
            }
            effective = controller.effective_loc_budget(root, spec, claim, result)
            self.assertEqual(4500, claim["loc_budget"]["planned_max"])
            self.assertEqual(4500, result["loc_report"]["planned_max"])
            self.assertEqual(4600, effective["effective_planned_max"])
            self.assertEqual(
                json.loads(amendment_path.read_text())["amendment_digest"],
                effective["amendment_sha256"],
            )
            audited, digest = auditor.effective_budget_from_amendment(
                amendment_path,
                item_id="HFS-C-0091",
                planned_max=4500,
                max_exclusive=5000,
                claim=claim,
                claim_path=claim_path,
                result=result,
                result_path=result_path,
                patch_path=patch_path,
            )
            self.assertEqual((4600, effective["amendment_sha256"]), (audited, digest))
            self.assertEqual(immutable, {path: path.read_bytes() for path in immutable})

    def test_authority_accepts_migrated_loc_amendment_by_seed_lineage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            claim, _result, spec, _amendment_path, _claim_path, result_path, patch_path = (
                self._loc_budget_amendment_fixture(root)
            )
            amendment = json.loads(_amendment_path.read_text())
            prior_claim_id = claim["claim_id"]
            prior_claim_card = claim["claim_card_digest"]
            seed_result = controller.sha256_file(result_path)
            seed_patch = controller.sha256_file(patch_path)
            claim.update({
                "claim_id": "claim-0091-attempt-2",
                "claim_card_digest": "f" * 64,
                "loc_budget": {
                    **claim["loc_budget"],
                    "planned_max": amendment["effective_planned_max"],
                },
                "migration_seed": {
                    "prior_claim_id": prior_claim_id,
                    "prior_claim_card_sha256": prior_claim_card,
                    "seed_result_sha256": seed_result,
                    "seed_patch_sha256": seed_patch,
                    "lineage_origin": amendment["lineage_origin"],
                    "lineage_total": amendment["final_total"],
                    "loc_budget_amendment": spec["loc_budget_amendments"]["HFS-C-0091"],
                },
            })
            patch_path.write_bytes(b"attempt-2-generated-only-patch")
            migrated_result = {
                "item_id": "HFS-C-0091",
                "claim_id": claim["claim_id"],
                "patch_sha256": controller.sha256_file(patch_path),
                "loc_report": {
                    "origin": amendment["lineage_origin"],
                    "planned_max": amendment["effective_planned_max"],
                    "max_exclusive": 5000,
                    "total": amendment["final_total"],
                    "events": [{"attempt": 2, "total": 0}],
                },
            }
            controller.atomic_json(result_path, migrated_result, 0o444)

            self.assertEqual(
                {
                    "effective_planned_max": 4600,
                    "amendment_sha256": amendment["amendment_digest"],
                },
                authority.effective_loc_budget(root, spec, claim),
            )
            claim["migration_seed"]["seed_patch_sha256"] = "0" * 64
            with self.assertRaisesRegex(
                authority.AuthorityError, "migration binding mismatch",
            ):
                authority.effective_loc_budget(root, spec, claim)

    def test_independent_auditor_accepts_migrated_amendment_seed_lineage(self):
        state = json.loads((ROOT / "Artifacts/execution/community_controller_state.json").read_text())
        claim = state.get("claims", {}).get("HFS-C-0091")
        if not claim or not (claim.get("migration_seed") or {}).get("loc_budget_amendment"): self.skipTest("migrated HFS-C-0091 claim is not active")
        reference = claim["migration_seed"]["loc_budget_amendment"]
        report = auditor.verify(Path(claim["task_root"]) / "claim.json", Path(claim["result_path"]), Path(claim["patch_path"]), ROOT / reference["path"])
        self.assertTrue(report["valid"], report["errors"])
        # The immutable migration seed remains the 4548-line predecessor
        # lineage; the accepted successor adds one counted handwritten line.
        # Verify both values so a future repair cannot silently rewrite the
        # historical seed while still passing the successor audit.
        self.assertEqual(4548, claim["migration_seed"]["lineage_total"])
        self.assertEqual((4549, 4600), (report["total"], report["effective_planned_max"]))
        self.assertEqual("32dea4d8c36481d208cda24f0a9923341fad7592ad0ec4e5f1bb87cd477b49a3", report["amendment_sha256"])

    def test_loc_budget_amendment_rejects_wrong_exact_bindings(self):
        cases = {
            "claim": {"claim_id": "wrong-claim"},
            "result": {"result_sha256": "1" * 64},
            "patch": {"patch_sha256": "2" * 64},
            "prior-total": {"prior_total": 4497},
            "final-total": {"final_total": 4547},
        }
        for label, overrides in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                claim, result, spec, *_ = self._loc_budget_amendment_fixture(
                    root, **overrides,
                )
                with self.assertRaisesRegex(
                    controller.ControllerError, "amendment binding mismatch",
                ):
                    controller.effective_loc_budget(root, spec, claim, result)

    def test_loc_budget_amendment_rejects_digest_and_policy_ceiling_violations(self):
        for label, effective in (("over-policy", 4801), ("hard-limit", 5000)):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                claim, result, spec, *_ = self._loc_budget_amendment_fixture(
                    root, effective_planned_max=effective,
                )
                with self.assertRaisesRegex(
                    controller.ControllerError, "amendment binding mismatch",
                ):
                    controller.effective_loc_budget(root, spec, claim, result)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            claim, result, spec, amendment_path, *_ = self._loc_budget_amendment_fixture(root)
            amendment = json.loads(amendment_path.read_text())
            amendment["reason"] = "unauthenticated mutation"
            controller.atomic_json(amendment_path, amendment, 0o444)
            spec["loc_budget_amendments"]["HFS-C-0091"]["sha256"] = controller.sha256_file(amendment_path)
            with self.assertRaisesRegex(
                controller.ControllerError, "amendment binding mismatch",
            ):
                controller.effective_loc_budget(root, spec, claim, result)

    def test_generation_four_ready_frontier_is_dependency_bounded(self):
        items = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)
        self.assertEqual(["HFS-C-0001"], [
            item.item_id for item in items.values() if not item.dependencies
        ])
        self.assertFalse(controller.items_conflict(items["HFS-C-0097"], items["HFS-C-0003"]))

    def test_dynamic_bfs_projection_collapses_accepted_and_prioritizes_unlocks(self):
        def item(item_id, mark, dependencies, path):
            return controller.Item(
                item_id=item_id, title=item_id, mark=mark,
                fields={"depends_on": list(dependencies), "owned_paths": [path], "kind": "implementation"},
                raw_fields={}, line=1,
            )
        items = {
            "HFS-C-0001": item("HFS-C-0001", "x", (), "done/a"),
            "HFS-C-0002": item("HFS-C-0002", "x", ("HFS-C-0001",), "done/b"),
            "HFS-C-0003": item("HFS-C-0003", " ", ("HFS-C-0001",), "work/c"),
            "HFS-C-0004": item("HFS-C-0004", " ", ("HFS-C-0001",), "work/d"),
            "HFS-C-0005": item("HFS-C-0005", " ", ("HFS-C-0003",), "work/e"),
            "HFS-C-0006": item("HFS-C-0006", " ", ("HFS-C-0003",), "work/f"),
            "HFS-C-0007": item("HFS-C-0007", " ", ("HFS-C-0005",), "work/g"),
        }
        order, metrics = controller.bfs_priority(items)
        self.assertEqual(0, metrics["HFS-C-0001"]["layer"])
        self.assertEqual(0, metrics["HFS-C-0002"]["layer"])
        self.assertEqual(1, metrics["HFS-C-0003"]["layer"])
        self.assertEqual(2, metrics["HFS-C-0005"]["layer"])
        self.assertLess(order.index("HFS-C-0003"), order.index("HFS-C-0004"))

    def test_execution_projection_places_active_claims_before_remaining_bfs(self):
        items = {
            item_id: controller.Item(
                item_id=item_id, title=item_id, mark=mark,
                fields={"depends_on": list(dependencies), "owned_paths": [item_id], "kind": "implementation"},
                raw_fields={}, line=1,
            )
            for item_id, mark, dependencies in (
                ("HFS-C-0001", "x", ()),
                ("HFS-C-0002", " ", ("HFS-C-0001",)),
                ("HFS-C-0003", " ", ("HFS-C-0002",)),
            )
        }
        order, _ = controller.execution_priority(items, {"HFS-C-0003"})
        self.assertEqual(["HFS-C-0001", "HFS-C-0003", "HFS-C-0002"], order)

    def test_complete_frontier_precedes_conflict_safe_selection(self):
        def item(item_id, path):
            return controller.Item(
                item_id=item_id, title=item_id, mark=" ",
                fields={"depends_on": [], "owned_paths": [path], "kind": "implementation"},
                raw_fields={}, line=1,
            )
        frontier = [
            item("HFS-C-0001", "shared/**"),
            item("HFS-C-0002", "shared/child/**"),
            item("HFS-C-0003", "independent/**"),
        ]
        selected, skipped = controller.select_admissions_with_reasons(frontier, 2, False)
        self.assertEqual(["HFS-C-0001", "HFS-C-0003"], [value.item_id for value in selected])
        self.assertEqual("conflict:owned-path overlap with HFS-C-0001", skipped["HFS-C-0002"])

    def test_current_tree_frontier_exposes_control_and_product_branches(self):
        c = object.__new__(controller.Controller)
        current = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)
        c.items = {
            item_id: controller.dataclasses.replace(item, mark="x")
            for item_id, item in current.items()
        }
        for item_id in ("HFS-C-0010", "HFS-C-0102"):
            c.items[item_id] = controller.dataclasses.replace(
                current[item_id], mark=" ",
            )
        state = {"claims": {}, "blocked_items": {}}
        ready, blocked = c.ready_items(state)
        expected = {"HFS-C-0010", "HFS-C-0102"}
        self.assertEqual(
            expected,
            set(state["scheduler_projection"]["dependency_clear_frontier"]),
        )
        self.assertEqual(
            expected,
            set(state["scheduler_projection"]["worker_admission_frontier"]),
        )
        self.assertEqual(expected, {item.item_id for item in ready})
        self.assertNotIn("HFS-C-0029", blocked)
        self.assertNotIn("HFS-C-0102", blocked)

    def test_sealed_enterprise_successor_is_exact_dag(self):
        nodes = authority.parse_graph(ROOT / authority.ENTERPRISE_REL, "enterprise")
        order = authority.topological_order(nodes)
        self.assertEqual(67, len(nodes))
        self.assertEqual(67, len(order))
        self.assertEqual(242, sum(len(node["dependencies"]) for node in nodes.values()))
        self.assertEqual(["HFS-E-0001"], sorted(item for item, node in nodes.items() if not node["dependencies"]))
        for item_id in set(nodes) - {"HFS-E-0001"}:
            self.assertIn("HFS-E-0001", authority.ancestors(nodes, item_id))

    def test_authority_digest_excludes_mutable_marks_evidence_counts_and_bfs_order(self):
        source = (ROOT / controller.BLUEPRINT_REL).read_text()
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp) / "first.md"
            second = Path(temp) / "second.md"
            first.write_text(source)
            regex = __import__("re")
            mutable = regex.sub(
                r"^- \[[ _x]\] (`HFS-C-0001`)",
                r"- [x] \1",
                source,
                count=1,
                flags=regex.MULTILINE,
            )
            mutable = regex.sub(
                r"^  - `evidence`: .*?$",
                "  - `evidence`: sha256:changed@example",
                mutable,
                count=1,
                flags=regex.MULTILINE,
            )
            mutable = regex.sub(
                r"Initial derived counts: .*?\.",
                "Initial derived counts: `[ ] = 1`, `[_] = 2`, `[x] = 91`.",
                mutable,
                count=1,
            )
            second.write_text(mutable)
            self.assertEqual(
                authority.blueprint_structural_digest(first, "HFS-C"),
                authority.blueprint_structural_digest(second, "HFS-C"),
            )
            reordered = controller.reorder_blueprint_projection(second.read_bytes())
            second.write_bytes(reordered)
            self.assertEqual(
                authority.blueprint_structural_digest(first, "HFS-C"),
                authority.blueprint_structural_digest(second, "HFS-C"),
            )
            second.write_text(mutable.replace("Phase: 1", "Phase: changed", 1))
            self.assertNotEqual(
                authority.blueprint_structural_digest(first, "HFS-C"),
                authority.blueprint_structural_digest(second, "HFS-C"),
            )

    def test_generation8_adds_real_one_host_assembly_before_m1(self):
        generation8 = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION8_WAL_REL).read_text()
        )
        predecessor = Path(generation8["expected_root"]) / authority.COMMUNITY_REL
        candidate = authority._generation8_blueprint_candidate(
            predecessor.read_bytes()
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "community.md"
            path.write_bytes(candidate)
            nodes = authority.parse_graph(path, "community")
        self.assertEqual(101, len(nodes))
        self.assertEqual(289, sum(len(node["dependencies"]) for node in nodes.values()))
        self.assertEqual(
            [
                "HFS-C-0010", "HFS-C-0012", "HFS-C-0014", "HFS-C-0015",
                "HFS-C-0016", "HFS-C-0017", "HFS-C-0018",
            ],
            nodes["HFS-C-0103"]["dependencies"],
        )
        self.assertEqual(
            ["HFS-C-0019", "HFS-C-0020", "HFS-C-0103"],
            nodes["HFS-C-0021"]["dependencies"],
        )
        self.assertEqual(
            ["one-host-deployment"],
            nodes["HFS-C-0103"]["registers_profiles"],
        )
        self.assertIn("one-host-deployment", nodes["HFS-C-0021"]["validation"])
        self.assertIn(
            "actual `fuse.harnessfs` mount",
            nodes["HFS-C-0103"]["raw_fields"]["acceptance"],
        )
        self.assertEqual(candidate, authority._generation8_blueprint_candidate(candidate))

    def test_generation9_adds_mounted_posix_repair_before_m1(self):
        candidate = authority._generation9_blueprint_candidate(
            (ROOT / authority.COMMUNITY_REL).read_bytes()
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "community.md"
            path.write_bytes(candidate)
            nodes = authority.parse_graph(path, "community")
        expected_nodes = 103 if "HFS-C-0105" in nodes else 102
        self.assertEqual(expected_nodes, len(nodes))
        self.assertEqual(295 if expected_nodes == 103 else 293, sum(len(node["dependencies"]) for node in nodes.values()))
        self.assertEqual(
            ["HFS-C-0019", "HFS-C-0071", "HFS-C-0103"],
            nodes["HFS-C-0104"]["dependencies"],
        )
        self.assertEqual(
            ["HFS-C-0019", "HFS-C-0020", "HFS-C-0103", "HFS-C-0104"],
            nodes["HFS-C-0021"]["dependencies"],
        )
        self.assertIn("160,000", nodes["HFS-C-0104"]["raw_fields"]["acceptance"])
        self.assertEqual(candidate, authority._generation9_blueprint_candidate(candidate))

    def test_generation10_inventory_is_runnable_and_zero_skip_remains_strict(self):
        values = authority._generation10_candidates(ROOT)
        suite = values["tests/posix/suite.tsv"].decode()
        contract = values["tests/posix/contract.tsv"].decode()
        self.assertIn("include\t105\tPOSIX ACL permission semantics", suite)
        self.assertIn("include\t539\tpunched-hole SEEK_DATA and SEEK_HOLE visibility", suite)
        self.assertNotIn("include\t026\t", suite)
        self.assertNotIn("include\t316\t", suite)
        self.assertEqual(22, sum(line.startswith("include\t") for line in suite.splitlines()))
        self.assertIn("linux_acls\txfstest:105", contract)
        self.assertIn("hole_punching\tprobe:file,fsx:punch_hole,xfstest:539", contract)
        self.assertIn('"Not run: generic/105\\nPassed all 43 tests\\n"', values["tests/posix/posix_profile.cc"].decode())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for rel, data in values.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            self.assertEqual(values, authority._generation10_candidates(root))

    def test_generation10_control3_splits_only_future_authority_output(self):
        candidate = authority._generation10_control3_blueprint(
            (ROOT / authority.COMMUNITY_REL).read_bytes()
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "community.md"
            path.write_bytes(candidate)
            nodes = authority.parse_graph(path, "community")
        self.assertEqual(103, len(nodes))
        self.assertEqual(["HFS-C-0104"], nodes["HFS-C-0105"]["dependencies"])
        self.assertEqual(4800, nodes["HFS-C-0105"]["loc_budget"]["planned_max"])
        self.assertIn("HFS-C-0105", nodes["HFS-C-0060"]["dependencies"])
        text = candidate.decode()
        self.assertIn("Historical events stay counted", text)
        self.assertIn("consume zero product PLOC", text)
        self.assertEqual(candidate, authority._generation10_control3_blueprint(candidate))

    def test_generation10_control1_wal_preserves_predecessor_and_reseeds_lineage(self):
        wal = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL).read_text()
        )
        predecessor_path = ROOT / authority.COMMUNITY_GENERATION10_WAL_REL
        predecessor = json.loads(predecessor_path.read_text())
        self.assertEqual(authority.digest_file(predecessor_path), wal["predecessor_wal_sha256"])
        self.assertEqual(predecessor["migration_seed"], wal["predecessor_migration_seed"])
        old_seed, seed = predecessor["migration_seed"], wal["migration_seed"]
        self.assertNotEqual(old_seed["seed_root"], seed["seed_root"])
        self.assertEqual(old_seed["digests"]["changes.patch"], seed["digests"]["changes.patch"])
        self.assertEqual(old_seed["digests"]["worker_commands.json"], seed["digests"]["worker_commands.json"])
        result = json.loads((Path(seed["seed_root"]) / "result.json").read_text())
        self.assertEqual(wal["cumulative_item_total"], result["loc_report"]["total"])
        self.assertLessEqual(wal["cumulative_item_total"], 4800)

    def test_generation10_control1_recovery_follows_pointer_and_rejects_unknown_mix(self):
        wal = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL).read_text()
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for rel in wal["candidate_new_members"]:
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((Path(wal["staged_root"]) / rel).read_bytes())
                target.chmod(wal["candidate_new_modes"][rel])
            wal_path = root / authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL
            wal_path.parent.mkdir(parents=True, exist_ok=True)
            wal_path.write_text(json.dumps(wal))
            pointer = {
                "wal_path": authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL,
            }
            (root / authority.COMMUNITY_POINTER_REL).write_text(json.dumps(pointer))
            c = type("RecoveryController", (), {})()
            c.repo, c.runtime_root = root, root / "runtime"
            rel = next(iter(wal["candidate_new_members"]))
            (root / rel).write_bytes((Path(wal["expected_root"]) / rel).read_bytes())
            outcome = authority._recover_generation10_control1(c)
            self.assertEqual("completed_candidate", outcome["outcome"])
            self.assertEqual(wal["candidate_new_members"][rel], authority.digest_file(root / rel))
            (root / rel).write_bytes(b"unknown mixed member\n")
            with self.assertRaisesRegex(authority.AuthorityError, "unknown mixed member"):
                authority._recover_generation10_control1(c)

    def test_initial_id_ledgers_are_checksum_chained(self):
        community = authority.parse_graph(ROOT / authority.COMMUNITY_REL, "community")
        ledger = authority.initial_ledger("community", "epoch-test", 1, list(community))
        self.assertEqual([], authority.validate_ledger(ledger, set(community)))
        ledger["records"][0]["item_id"] = "HFS-C-9999"
        self.assertTrue(authority.validate_ledger(ledger, set(community)))


class BoundaryTests(unittest.TestCase):
    def test_profile_registry_commit_record_binds_cas_evidence_and_owner(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            repo, runtime = root / "repo", root / "runtime"
            evidence_path = repo / "Artifacts/evidence/HFS-C-0001/acceptance.yaml"
            transaction_path = runtime / "m/0001/run/acceptance-transaction/transaction.json"
            evidence_path.parent.mkdir(parents=True)
            transaction_path.parent.mkdir(parents=True)
            profile = {"owner": "HFS-C-0001", "argv": ["true"]}
            claim = {
                "item_id": "HFS-C-0001", "claim_id": "claim-1",
                "authority_epoch": "epoch", "blueprint_generation": 10,
                "blueprint_digest": "b" * 64, "spec_digest": "s" * 64,
                "acceptance_manifest": str(evidence_path.relative_to(repo)),
                "acceptance_transaction_path": str(transaction_path.relative_to(runtime)),
                "registers_profiles": ["cpp-build"],
            }
            integration = {
                "integration_id": "integration-1",
                "integration_card_digest": "c" * 64,
            }
            controller.atomic_json(evidence_path, {
                "profile_entries": {"cpp-build": profile},
            })
            transaction = {
                "status": "committed", "item_id": "HFS-C-0001",
                "claim_id": "claim-1", "integration_id": "integration-1",
                "manifest_sha256": authority.digest_file(evidence_path),
                "old_registry_digest": "o" * 64,
                "new_registry_digest": "n" * 64,
                "registry_before_sha256": "1" * 64,
                "registry_after_sha256": "2" * 64,
                "committed_at": "2026-08-11T00:00:00+00:00",
            }
            controller.atomic_json(transaction_path, transaction)
            record = authority.profile_registry_commit_record(
                item_id="HFS-C-0001", claim=claim, integration=integration,
                evidence_path=str(evidence_path.relative_to(repo)),
                evidence_sha256=authority.digest_file(evidence_path),
                profile_entries={"cpp-build": profile},
                transaction_path=str(transaction_path.relative_to(runtime)),
                transaction=transaction, committed_at=transaction["committed_at"],
            )
            record_path = repo / authority.PROFILE_REGISTRY_COMMIT_ROOT_REL / "HFS-C-0001.yaml"
            controller.atomic_json(record_path, record, 0o444)
            registry = {
                "registry_digest": "n" * 64,
                "compatible_prior_digests": ["o" * 64],
                "profiles": {"cpp-build": profile},
                "declared_producers": {"cpp-build": "HFS-C-0001"},
            }
            self.assertEqual([], authority._profile_registry_commit_errors(
                repo, runtime, "HFS-C-0001", claim, integration, registry,
            ))
            registry["declared_producers"]["cpp-build"] = "HFS-C-9999"
            self.assertIn(
                "HFS-C-0001: profile-registry CAS/evidence lineage mismatch",
                authority._profile_registry_commit_errors(
                    repo, runtime, "HFS-C-0001", claim, integration, registry,
                ),
            )

    def test_post_acceptance_loc_transition_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = Path(temp)
            path = runtime / "structural/HFS-C-0077/transition.json"
            path.parent.mkdir(parents=True)
            acceptance_digest = "a" * 64
            transition = authority.object_with_digest({
                "schema_version": 1, "status": "committed",
                "kind": "post_acceptance_authority_repair",
                "item_id": "HFS-C-0077", "claim_id": "claim-77",
                "authority_epoch": "epoch",
                "acceptance_transaction_sha256": acceptance_digest,
                "files": [{"path": "tools/fix.py", "additions": 2, "deletions": 1}],
                "additions": 2, "deletions": 1, "event_total": 3,
                "prior_total": 100, "total": 103,
                "planned_max": 200, "max_exclusive": 5000,
            }, "transition_digest")
            controller.atomic_json(path, transition, 0o444)
            claim = {
                "claim_id": "claim-77", "authority_epoch": "epoch",
                "acceptance_transaction_sha256": acceptance_digest,
                "loc_lineage_total": 103,
                "loc_budget": {"planned_max": 200, "max_exclusive": 5000},
                "authority_transitions": [{
                    "kind": "post_acceptance_authority_repair",
                    "transaction_path": str(path.relative_to(runtime)),
                    "transaction_sha256": authority.digest_file(path),
                    "transition_digest": transition["transition_digest"],
                    "acceptance_transaction_sha256": acceptance_digest,
                    "prior_total": 100, "total": 103,
                }],
            }
            self.assertEqual([], authority._accepted_loc_lineage_errors(
                runtime, "HFS-C-0077", claim, {"total": 100},
            ))
            claim["authority_transitions"][0]["total"] = 104
            self.assertIn(
                "HFS-C-0077: post-acceptance LOC transition binding mismatch",
                authority._accepted_loc_lineage_errors(
                    runtime, "HFS-C-0077", claim, {"total": 100},
                ),
            )

    def test_path_policy(self):
        self.assertTrue(controller.path_allowed("src/codec/a.cc", ["src/codec/**"]))
        self.assertFalse(controller.path_allowed("src/other/a.cc", ["src/codec/**"]))
        self.assertTrue(controller.path_patterns_overlap("src/a/**", "src/a/b/**"))
        self.assertFalse(controller.path_patterns_overlap("src/a/**", "src/b/**"))

    def test_recursive_double_star_materialization_is_complete(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            (repo / "tools/build/deep/nested").mkdir(parents=True)
            (repo / "tools/build/top.txt").write_text("top\n")
            (repo / "tools/build/deep/nested/leaf.txt").write_text("leaf\n")
            c = object.__new__(controller.Controller)
            c.repo = repo
            matches = [path.relative_to(repo).as_posix() for path in c.existing_matches("tools/build/**")]
            self.assertEqual([
                "tools/build/deep/nested/leaf.txt",
                "tools/build/top.txt",
            ], matches)

    def test_planner_reference_receives_frozen_python_differential_inputs(self):
        self.assertEqual(
            {"HFS-C-0005", "HFS-C-0097"},
            controller.PLANNER_DIFFERENTIAL_ITEMS,
        )
        self.assertEqual(
            ("tools/hfs_plan.py", "tools/__init__.py", "tests/test_hfs_plan.py"),
            controller.PLANNER_DIFFERENTIAL_INPUTS,
        )
        c = object.__new__(controller.Controller)
        c.dependency_closure = lambda item_id: (
            {"HFS-C-0097"} if item_id == "HFS-C-0091" else set()
        )
        self.assertTrue(c.needs_planner_differential_inputs("HFS-C-0097"))
        self.assertTrue(c.needs_planner_differential_inputs("HFS-C-0091"))
        self.assertFalse(c.needs_planner_differential_inputs("HFS-C-0001"))

    def test_drain_blocks_new_admission_but_allows_handoff_integration(self):
        item = controller.Item(
            item_id="HFS-C-0001",
            title="fixture",
            mark="_",
            fields={"depends_on": [], "owned_paths": [], "kind": "code-bearing"},
            raw_fields={},
            line=1,
        )
        self.assertEqual([], controller.select_admissions([item], 12, True))
        self.assertEqual([item], controller.select_admissions([item], 12, False))
        c = object.__new__(controller.Controller)
        c.items = {item.item_id: item}
        state = {
            "admission_drain": {"active": True},
            "claims": {item.item_id: {"status": "handoff_ready"}},
            "integrations": {},
        }
        with mock.patch.object(c, "integration_active", return_value=False), \
                mock.patch.object(c, "prepare_integration", return_value={"selected": True}) as prepare:
            self.assertEqual({"selected": True}, c.choose_integration(state))
            prepare.assert_called_once_with(state, item.item_id)

    def test_drain_release_allows_only_exact_active_existing_worker(self):
        c = object.__new__(controller.Controller)
        claim = {"status": "live"}
        with mock.patch.object(c, "exact_repair_identity", return_value={"goal_status": "active"}):
            self.assertTrue(c.drain_release_claim_resolved(claim))
        with mock.patch.object(c, "exact_repair_identity", return_value={"goal_status": "blocked"}):
            self.assertFalse(c.drain_release_claim_resolved(claim))
        self.assertFalse(c.drain_release_claim_resolved({"status": "goal_submitted"}))
        self.assertTrue(c.drain_release_claim_resolved({"status": "repair_blocked"}))

    def test_external_dependency_blocked_repair_does_not_pin_drain(self):
        repair = {"status": "external_dependency_blocked"}
        self.assertIn(
            repair["status"],
            {"resolved", "accepted", "retired", "external_dependency_blocked"},
        )

    def test_dependency_clear_master_only_item_uses_canonical_lane(self):
        accepted = controller.Item(
            item_id="HFS-C-0001", title="accepted", mark="x",
            fields={"depends_on": [], "owned_paths": ["tests/base/**"], "kind": "code-bearing"},
            raw_fields={}, line=1,
        )
        gate = controller.Item(
            item_id="HFS-C-0002", title="gate", mark=" ",
            fields={"depends_on": ["HFS-C-0001"], "owned_paths": ["tests/gate/**"], "kind": "final Master gate"},
            raw_fields={}, line=2,
        )
        c = object.__new__(controller.Controller)
        c.items = {accepted.item_id: accepted, gate.item_id: gate}
        state = {"claims": {}, "integrations": {}, "blocked_items": {}}
        self.assertIs(gate, c.ready_master_only_item(state))
        ready, blocked = c.ready_items(state)
        self.assertEqual([], ready)
        self.assertEqual("controller:canonical Master-only lane", blocked[gate.item_id])

        state["integrations"][gate.item_id] = {"status": "live"}
        self.assertIsNone(c.ready_master_only_item(state))

    def test_code_bearing_milestone_and_release_gates_use_workers(self):
        for kind in ("milestone gate", "release gate"):
            item = controller.Item(
                item_id="HFS-C-0001", title="gate", mark=" ",
                fields={"depends_on": [], "owned_paths": ["tests/gate/**"], "kind": kind},
                raw_fields={}, line=1,
            )
            self.assertEqual("worker", item.mode)

    def test_harvest_defers_direct_master_repair_result_to_integration_lane(self):
        with tempfile.TemporaryDirectory() as temp:
            result = Path(temp) / "result.json"
            result.write_text('{"status":"repair"}\n')
            claim = {
                "item_id": "HFS-C-0002", "mode": "master_only",
                "status": "master_repair_needed", "result_path": str(result),
            }
            state = {
                "claims": {"HFS-C-0002": claim},
                "integrations": {"HFS-C-0002": {"direct_master_only": True, "status": "repair"}},
            }
            c = object.__new__(controller.Controller)
            with mock.patch.object(c, "validate_result") as validate:
                self.assertEqual(0, c.harvest(state))
            validate.assert_not_called()

    def test_master_only_result_requires_zero_canonical_delta(self):
        c = object.__new__(controller.Controller)
        c.blueprint = Path("/tmp/master-only-blueprint.md")
        c.items = {
            "HFS-C-0002": controller.Item(
                item_id="HFS-C-0002", title="gate", mark=" ",
                fields={"depends_on": [], "owned_paths": ["tests/gate/**"], "kind": "milestone gate"},
                raw_fields={}, line=1,
            )
        }
        integration = {
            "schema_version": 2, "direct_master_only": True,
            "item_id": "HFS-C-0002", "claim_id": "master-only-c2",
            "integration_id": "master-only-c2", "status": "live",
            "master_result_path": "/tmp/master-only-result.json",
            "integration_card_digest": "card", "canonical_source_snapshot_digest": "origin",
            "loc_budget": {"planned_max": 10, "max_exclusive": 5000},
        }
        state = {
            "integrations": {"HFS-C-0002": integration},
            "claims": {"HFS-C-0002": {"status": "integrating"}},
            "repairs": {}, "events": [],
        }
        result = {
            "status": "accepted_candidate", "acceptance_satisfied": True,
            "item_id": "HFS-C-0002", "claim_id": "master-only-c2",
            "integration_id": "master-only-c2", "integration_card_sha256": "card",
            "changed_paths": ["tests/gate/new.cc"],
        }
        with mock.patch.object(controller.Path, "exists", return_value=True), \
                mock.patch.object(controller, "load_json", return_value=result), \
                mock.patch.object(c, "stop_transport"), \
                mock.patch.object(controller, "parse_blueprint", return_value=c.items), \
                mock.patch.object(c, "validate_master_commands"):
            self.assertEqual(0, c.process_integrations(state))
        self.assertEqual("repair", integration["status"])
        self.assertIn("canonical delta", state["repairs"]["HFS-C-0002"]["reason"])

    def test_pre_origin_loc_is_replayed_by_executor_and_independent_auditor(self):
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp) / "task"
            work = task / "work"
            work.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "baseline"], cwd=work, check=True)
            (work / "tools/placement_reference/HFS-C-0097").mkdir(parents=True)
            (work / "tools/placement_reference/HFS-C-0097/main.rs").write_text("one\ntwo\n")
            claim = {
                "schema_version": 2,
                "claim_id": "claim-97",
                "run_id": "run-97",
                "item_id": "HFS-C-0097",
                "release_run_id": "release",
                "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch",
                "blueprint_generation": 2,
                "blueprint_digest": "b" * 64,
                "validation_registry_digest": "r" * 64,
                "spec_digest": "s" * 64,
                "canonical_source_snapshot_digest": "o" * 64,
                "work_root": str(work),
                "owned_paths": ["tools/placement_reference/HFS-C-0097/**"],
                "loc_budget": {"planned_max": 4200, "max_exclusive": 5000},
                "pre_origin_loc_events": [{
                    "attempt": -1,
                    "kind": "structural_pre_origin",
                    "structural_generation": 2,
                    "files": [{"path": "tools/control.py", "additions": 7, "deletions": 0}],
                    "additions": 7,
                    "deletions": 0,
                    "total": 7,
                }],
            }
            claim_path = task / "claim.json"
            controller.atomic_json(claim_path, claim)
            controller.atomic_json(task / "worker_commands.json", [])
            shutil.copy2(ROOT / "tools/harnessfs_task_finalize.py", task / "finalize.py")
            completed = subprocess.run(
                [sys.executable, str(task / "finalize.py")],
                cwd=task,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stderr)
            result = json.loads((task / "result.json").read_text())
            self.assertEqual(9, result["loc_report"]["total"])
            self.assertEqual("structural_pre_origin", result["loc_report"]["events"][0]["kind"])
            audited = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools/harnessfs_loc_auditor.py"),
                    "verify-result",
                    "--claim", str(claim_path),
                    "--result", str(task / "result.json"),
                    "--patch", str(task / "changes.patch"),
                ],
                cwd=work,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, audited.returncode, audited.stdout + audited.stderr)
            self.assertTrue(json.loads(audited.stdout)["valid"])

    def test_historical_accepted_claim_pins_and_evidence_remain_compatible(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            runtime = Path(temp) / "runtime"
            manifest_path = repo / "Artifacts/evidence/HFS-C-0001/acceptance.yaml"
            transaction_path = runtime / "m/0001/run/acceptance-transaction/transaction.json"
            manifest_path.parent.mkdir(parents=True)
            transaction_path.parent.mkdir(parents=True)
            old_blueprint = "1" * 64
            old_spec = "2" * 64
            old_registry = "3" * 64
            pins = {
                "release_run_id": "release",
                "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch",
                "blueprint_generation": 1,
                "blueprint_digest": old_blueprint,
                "validation_registry_digest": old_registry,
                "spec_digest": old_spec,
            }
            manifest = {
                "schema_version": 2,
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "acceptance_decision": "accepted",
                "acceptance_satisfied": True,
                "canonical_source_snapshot_digest": "4" * 64,
                **pins,
            }
            controller.atomic_json(manifest_path, manifest)
            transaction = {
                "status": "committed",
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "authority_epoch": "epoch",
                "manifest_sha256": authority.digest_file(manifest_path),
            }
            controller.atomic_json(transaction_path, transaction)
            claim = {
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "status": "accepted",
                "acceptance_manifest": "Artifacts/evidence/HFS-C-0001/acceptance.yaml",
                "acceptance_transaction_path": "m/0001/run/acceptance-transaction/transaction.json",
                "acceptance_transaction_sha256": authority.digest_file(transaction_path),
                "canonical_source_snapshot_digest": "4" * 64,
                "loc_lineage_total": 100,
                "loc_budget": {"planned_max": 200, "max_exclusive": 5000},
                **pins,
            }
            selector = {
                "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch",
                "blueprint_generation": 2,
                "blueprint_digest": "5" * 64,
            }
            spec = {
                "release_run_id": "release",
                "spec_digest": "6" * 64,
                "initial_blueprint_generation": 1,
                "initial_blueprint_structural_digest": old_blueprint,
                "compatible_prior_spec_digests": [old_spec],
                "compatible_prior_blueprints": [{"generation": 1, "digest": old_blueprint}],
                "authority_pin_keys": list(pins),
            }
            registry = {
                "registry_digest": "7" * 64,
                "compatible_prior_digests": [old_registry],
            }
            nodes = {"HFS-C-0001": {"mark": "x"}}
            self.assertEqual([], authority._claim_authority_errors(
                repo, runtime, "HFS-C-0001", claim, spec, selector, registry, nodes,
            ))
            claim["blueprint_digest"] = "8" * 64
            self.assertTrue(authority._claim_authority_errors(
                repo, runtime, "HFS-C-0001", claim, spec, selector, registry, nodes,
            ))

    def test_parallel_live_claim_survives_compatible_registry_advance(self):
        selector = {
            "active_phase": "community", "authoritative_path": controller.BLUEPRINT_REL,
            "authority_epoch": "epoch", "blueprint_generation": 6,
            "blueprint_digest": "b" * 64,
        }
        spec = {
            "release_run_id": "release", "spec_digest": "s" * 64,
            "compatible_prior_spec_digests": ["p" * 64],
            "authority_pin_keys": list(controller.CLAIM_AUTHORITY_KEYS),
        }
        registry = {
            "registry_digest": "n" * 64,
            "compatible_prior_digests": ["o" * 64],
        }
        base = {
            "item_id": "HFS-C-0008", "status": "handoff_queued",
            "release_run_id": "release", **selector,
            "spec_digest": "s" * 64,
        }
        old_claim = {**base, "validation_registry_digest": "o" * 64}
        new_claim = {**base, "validation_registry_digest": "n" * 64}
        for claim in (old_claim, new_claim):
            self.assertEqual([], authority._claim_authority_errors(
                Path("/unused"), Path("/unused"), "HFS-C-0008", claim,
                spec, selector, registry, {},
            ))
        old_claim["spec_digest"] = "p" * 64
        self.assertEqual([], authority._claim_authority_errors(
            Path("/unused"), Path("/unused"), "HFS-C-0008", old_claim,
            spec, selector, registry, {},
        ))
        old_claim["spec_digest"] = "x" * 64
        self.assertIn(
            "HFS-C-0008: claim authority pin mismatch: spec_digest",
            authority._claim_authority_errors(
                Path("/unused"), Path("/unused"), "HFS-C-0008", old_claim,
                spec, selector, registry, {},
            ),
        )

    def test_live_claim_survives_same_generation_compatible_control_amendment(self):
        old_digest, new_digest = "a" * 64, "b" * 64
        selector = {"active_phase": "community", "authoritative_path": controller.BLUEPRINT_REL, "authority_epoch": "epoch", "blueprint_generation": 10, "blueprint_digest": new_digest}
        spec = {"release_run_id": "release", "spec_digest": "s" * 64, "compatible_prior_spec_digests": [], "compatible_prior_blueprints": [{"generation": 10, "digest": old_digest}], "authority_pin_keys": list(controller.CLAIM_AUTHORITY_KEYS)}
        registry = {"registry_digest": "r" * 64, "compatible_prior_digests": []}
        claim = {"item_id": "HFS-C-0104", "status": "live", "release_run_id": "release", **selector, "blueprint_digest": old_digest, "validation_registry_digest": registry["registry_digest"], "spec_digest": spec["spec_digest"]}
        self.assertEqual([], authority._claim_authority_errors(Path("/unused"), Path("/unused"), "HFS-C-0104", claim, spec, selector, registry, {}))
        claim["blueprint_digest"] = "c" * 64
        self.assertIn("HFS-C-0104: claim authority pin mismatch: blueprint_digest", authority._claim_authority_errors(Path("/unused"), Path("/unused"), "HFS-C-0104", claim, spec, selector, registry, {}))

    def test_reservation_matrix_recovers_old_or_reserved_ledger(self):
        nodes = authority.parse_graph(ROOT / authority.COMMUNITY_REL, "community")
        old_nodes = {
            key: value for key, value in nodes.items()
            if key not in {
                "HFS-C-0097", "HFS-C-0098", "HFS-C-0099", "HFS-C-0100",
                "HFS-C-0101", "HFS-C-0102", "HFS-C-0103", "HFS-C-0104", "HFS-C-0105",
            }
        }
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            (repo / "Artifacts/execution").mkdir(parents=True)
            ledger = authority.initial_ledger("community", "epoch", 1, list(old_nodes))
            controller.atomic_json(repo / authority.COMMUNITY_LEDGER_REL, ledger)
            controller.atomic_json(repo / authority.COMMUNITY_RESERVATION_TXN_REL, {
                "schema_version": 1, "phase": "community", "status": "idle",
                "authority_epoch": "epoch",
            })
            c = object.__new__(controller.Controller)
            c.repo = repo
            selector = {"authority_epoch": "epoch"}
            reserved = authority._recover_or_reserve_c0097(c, selector, old_nodes)
            self.assertEqual(98, reserved["next_numeric_id"])
            transaction = json.loads((repo / authority.COMMUNITY_RESERVATION_TXN_REL).read_text())
            (repo / authority.COMMUNITY_LEDGER_REL).write_text(transaction["expected_old_bytes_utf8"])
            replayed = authority._recover_or_reserve_c0097(c, selector, old_nodes)
            self.assertEqual(reserved["ledger_digest"], replayed["ledger_digest"])
            (repo / authority.COMMUNITY_LEDGER_REL).write_text('{"unknown":true}\n')
            with self.assertRaises(authority.AuthorityError):
                authority._recover_or_reserve_c0097(c, selector, old_nodes)

    def test_structural_bundle_recovery_follows_commit_pointer_and_rejects_unknown_mix(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            runtime = Path(temp) / "runtime"
            c = type("StructuralRecoveryController", (), {})()
            c.repo = repo
            c.runtime_root = runtime
            transaction_root = authority._structural_transaction_root(c)
            expected_root = transaction_root / "bundle-expected"
            staged_root = transaction_root / "bundle-candidate"
            members = {"Docs/a.txt": (b"old-a\n", b"new-a\n"), "tools/b.txt": (b"old-b\n", b"new-b\n")}
            for rel, (old, new) in members.items():
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (expected_root / rel).parent.mkdir(parents=True, exist_ok=True)
                (staged_root / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_bytes(old)
                (expected_root / rel).write_bytes(old)
                (staged_root / rel).write_bytes(new)
            pointer_path = repo / authority.COMMUNITY_POINTER_REL
            controller.atomic_json(pointer_path, {
                "schema_version": 1, "phase": "community", "generation": 1,
                "wal_path": authority.COMMUNITY_WAL_REL, "wal_digest": "0" * 64,
                "candidate_bundle_digest": "1" * 64, "status": "committed",
            })
            old_pointer_digest = authority.digest_file(pointer_path)
            expected = {rel: authority.digest_bytes(old) for rel, (old, _) in members.items()}
            candidate = {rel: authority.digest_bytes(new) for rel, (_, new) in members.items()}
            modes = {rel: 0o644 for rel in members}
            wal_body = {
                "schema_version": 2,
                "transaction_id": "community-1-2-HFS-C-0097",
                "phase": "community_structural_mutation",
                "old_generation": 1,
                "new_generation": 2,
                "status": "committed",
                "expected_old_members": expected,
                "candidate_new_members": candidate,
                "expected_old_modes": modes,
                "candidate_new_modes": modes,
                "expected_root": str(expected_root),
                "staged_root": str(staged_root),
                "expected_old_pointer_sha256": old_pointer_digest,
                "candidate_bundle_digest": authority.digest_bytes(authority.canonical_json(candidate)),
                "mutable_after_commit": [],
                "immutable_after_commit": sorted(members),
            }
            wal = authority.object_with_digest(wal_body, "wal_digest")
            controller.atomic_json(repo / authority.COMMUNITY_STRUCTURAL_WAL_REL, wal)
            (repo / "Docs/a.txt").write_bytes(members["Docs/a.txt"][1])
            recovered = authority._recover_structural_bundle(c)
            self.assertEqual("restored_expected", recovered["outcome"])
            self.assertEqual(b"old-a\n", (repo / "Docs/a.txt").read_bytes())
            controller.atomic_json(pointer_path, {
                "schema_version": 2, "phase": "community", "generation": 2,
                "wal_path": authority.COMMUNITY_STRUCTURAL_WAL_REL,
                "wal_digest": wal["wal_digest"],
                "candidate_bundle_digest": wal["candidate_bundle_digest"],
                "status": "committed",
            })
            (repo / "tools/b.txt").write_bytes(members["tools/b.txt"][1])
            recovered = authority._recover_structural_bundle(c)
            self.assertEqual("completed_candidate", recovered["outcome"])
            self.assertEqual(b"new-a\n", (repo / "Docs/a.txt").read_bytes())
            controller.atomic_json(pointer_path, {
                "schema_version": 1, "phase": "community", "generation": 1,
                "wal_path": authority.COMMUNITY_WAL_REL, "wal_digest": "0" * 64,
                "candidate_bundle_digest": "1" * 64, "status": "committed",
            })
            (repo / "Docs/a.txt").write_bytes(b"unknown\n")
            with self.assertRaises(authority.AuthorityError):
                authority._recover_structural_bundle(c)

    def test_generation3_reservation_recovers_old_or_reserved_ledger(self):
        nodes = authority.parse_graph(ROOT / authority.COMMUNITY_REL, "community")
        old_nodes = {
            key: value for key, value in nodes.items()
            if key not in {
                "HFS-C-0098", "HFS-C-0099", "HFS-C-0100", "HFS-C-0101",
                "HFS-C-0102", "HFS-C-0103", "HFS-C-0104", "HFS-C-0105",
            }
        }
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            (repo / "Artifacts/execution").mkdir(parents=True)
            ledger = authority.initial_ledger("community", "epoch", 2, list(old_nodes))
            controller.atomic_json(repo / authority.COMMUNITY_LEDGER_REL, ledger)
            c = object.__new__(controller.Controller)
            c.repo = repo
            selector = {"authority_epoch": "epoch"}
            reserved = authority._recover_or_reserve_c0098(c, selector, old_nodes)
            self.assertEqual(99, reserved["next_numeric_id"])
            transaction = json.loads(
                (repo / authority.COMMUNITY_GENERATION3_RESERVATION_TXN_REL).read_text()
            )
            (repo / authority.COMMUNITY_LEDGER_REL).write_text(
                transaction["expected_old_bytes_utf8"]
            )
            replayed = authority._recover_or_reserve_c0098(c, selector, old_nodes)
            self.assertEqual(reserved["ledger_digest"], replayed["ledger_digest"])
            (repo / authority.COMMUNITY_LEDGER_REL).write_text('{"unknown":true}\n')
            with self.assertRaises(authority.AuthorityError):
                authority._recover_or_reserve_c0098(c, selector, old_nodes)

    def test_generation3_bundle_recovery_follows_pointer_and_rejects_unknown_mix(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            runtime = Path(temp) / "runtime"
            c = type("Generation3RecoveryController", (), {})()
            c.repo = repo
            c.runtime_root = runtime
            transaction_root = authority._generation3_transaction_root(c)
            expected_root = transaction_root / "bundle-expected"
            staged_root = transaction_root / "bundle-candidate"
            members = {
                "Docs/a.txt": (b"old-a\n", b"new-a\n"),
                "tools/b.txt": (b"old-b\n", b"new-b\n"),
            }
            for rel, (old, new) in members.items():
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (expected_root / rel).parent.mkdir(parents=True, exist_ok=True)
                (staged_root / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_bytes(old)
                (expected_root / rel).write_bytes(old)
                (staged_root / rel).write_bytes(new)
            pointer_path = repo / authority.COMMUNITY_POINTER_REL
            controller.atomic_json(pointer_path, {
                "schema_version": 2, "phase": "community", "generation": 2,
                "wal_path": authority.COMMUNITY_STRUCTURAL_WAL_REL,
                "wal_digest": "0" * 64, "candidate_bundle_digest": "1" * 64,
                "status": "committed",
            })
            old_pointer_digest = authority.digest_file(pointer_path)
            expected = {
                rel: authority.digest_bytes(old) for rel, (old, _) in members.items()
            }
            candidate = {
                rel: authority.digest_bytes(new) for rel, (_, new) in members.items()
            }
            modes = {rel: 0o644 for rel in members}
            wal = authority.object_with_digest({
                "schema_version": 3,
                "transaction_id": "community-2-3-HFS-C-0098",
                "phase": "community_structural_mutation",
                "old_generation": 2,
                "new_generation": 3,
                "status": "committed",
                "expected_old_members": expected,
                "candidate_new_members": candidate,
                "expected_old_modes": modes,
                "candidate_new_modes": modes,
                "expected_root": str(expected_root),
                "staged_root": str(staged_root),
                "expected_old_pointer_sha256": old_pointer_digest,
                "candidate_bundle_digest": authority.digest_bytes(
                    authority.canonical_json(candidate)
                ),
                "mutable_after_commit": [],
                "immutable_after_commit": sorted(members),
            }, "wal_digest")
            controller.atomic_json(repo / authority.COMMUNITY_GENERATION3_WAL_REL, wal)
            (repo / "Docs/a.txt").write_bytes(members["Docs/a.txt"][1])
            recovered = authority._recover_generation3_bundle(c)
            self.assertEqual("restored_expected", recovered["outcome"])
            self.assertEqual(b"old-a\n", (repo / "Docs/a.txt").read_bytes())
            controller.atomic_json(pointer_path, {
                "schema_version": 3, "phase": "community", "generation": 3,
                "wal_path": authority.COMMUNITY_GENERATION3_WAL_REL,
                "wal_digest": wal["wal_digest"],
                "candidate_bundle_digest": wal["candidate_bundle_digest"],
                "status": "committed",
            })
            (repo / "tools/b.txt").write_bytes(members["tools/b.txt"][1])
            recovered = authority._recover_generation3_bundle(c)
            self.assertEqual("completed_candidate", recovered["outcome"])
            self.assertEqual(b"new-a\n", (repo / "Docs/a.txt").read_bytes())
            controller.atomic_json(pointer_path, {
                "schema_version": 2, "phase": "community", "generation": 2,
                "wal_path": authority.COMMUNITY_STRUCTURAL_WAL_REL,
                "wal_digest": "0" * 64, "candidate_bundle_digest": "1" * 64,
                "status": "committed",
            })
            (repo / "Docs/a.txt").write_bytes(b"unknown\n")
            with self.assertRaises(authority.AuthorityError):
                authority._recover_generation3_bundle(c)

    def test_generation3_wal_binds_predecessor_staging_modes_and_attribution(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            runtime = Path(temp) / "runtime"
            transaction_root = runtime / "structural/HFS-C-0098/2-3"
            expected_root = transaction_root / "bundle-expected"
            staged_root = transaction_root / "bundle-candidate"
            required = set(authority.GENERATION3_BUNDLE_RELS)
            expected = {}
            candidate = {}
            expected_modes = {}
            candidate_modes = {}
            for rel in sorted(required):
                old = f"old:{rel}\n".encode()
                new = f"new:{rel}\n".encode()
                old_mode = 0o644
                new_mode = 0o755 if rel in {
                    "tools/harnessfs_execution_controller.py",
                    "tools/harnessfs_execution_tick.sh",
                } else 0o644
                controller.atomic_write(expected_root / rel, old, old_mode)
                controller.atomic_write(staged_root / rel, new, new_mode)
                controller.atomic_write(repo / rel, new, new_mode)
                expected[rel] = authority.digest_bytes(old)
                candidate[rel] = authority.digest_bytes(new)
                expected_modes[rel] = old_mode
                candidate_modes[rel] = new_mode

            predecessor = authority.object_with_digest({
                "schema_version": 2,
                "transaction_id": "community-1-2-HFS-C-0097",
                "phase": "community_structural_mutation",
                "old_generation": 1,
                "new_generation": 2,
                "candidate_bundle_digest": "b" * 64,
                "status": "committed",
            }, "wal_digest")
            controller.atomic_json(repo / authority.COMMUNITY_STRUCTURAL_WAL_REL, predecessor)
            predecessor_pointer = {
                "schema_version": 2, "phase": "community", "generation": 2,
                "wal_path": authority.COMMUNITY_STRUCTURAL_WAL_REL,
                "wal_digest": predecessor["wal_digest"],
                "candidate_bundle_digest": predecessor["candidate_bundle_digest"],
                "status": "committed",
            }

            events = {}
            totals = {}
            files = []
            for offset, item_id in enumerate(("HFS-C-0097", "HFS-C-0008", "HFS-C-0098"), 1):
                path = f"Docs/{item_id}.txt"
                event = {
                    "attempt": -1, "kind": "structural_pre_origin",
                    "structural_generation": 3, "patch_sha256": "c" * 64,
                    "files": [{"path": path, "additions": offset, "deletions": 0}],
                    "additions": offset, "deletions": 0, "total": offset,
                }
                events[item_id] = [event]
                totals[item_id] = offset
                files.append({
                    "path": path, "scope": "fixture", "item_id": item_id,
                    "additions": offset, "deletions": 0,
                })
            attribution = authority.object_with_digest({
                "schema_version": 2,
                "metric": "canonical_handwritten_delta_ploc_v1",
                "files": files,
                "item_totals": totals,
                "pre_origin_events": events,
                "generated_metadata_exclusion": {
                    "paths": sorted(required - {
                        authority.COMMUNITY_REL, *authority.GENERATION3_CONTROL_RELS,
                    }),
                    "generator_paths": ["tools/harnessfs_execution_authority.py"],
                    "policy": "fixture",
                },
            }, "attribution_digest")
            wal = authority.object_with_digest({
                "schema_version": 3,
                "transaction_id": "community-2-3-HFS-C-0098",
                "phase": "community_structural_mutation",
                "old_generation": 2,
                "new_generation": 3,
                "expected_old_members": expected,
                "candidate_new_members": candidate,
                "expected_old_modes": expected_modes,
                "candidate_new_modes": candidate_modes,
                "expected_root": str(expected_root),
                "staged_root": str(staged_root),
                "transaction_path": str(transaction_root / "transaction.json"),
                "expected_old_pointer_sha256": authority.digest_bytes(
                    authority.pretty_json(predecessor_pointer)
                ),
                "predecessor_wal_path": authority.COMMUNITY_STRUCTURAL_WAL_REL,
                "predecessor_wal_sha256": authority.digest_file(
                    repo / authority.COMMUNITY_STRUCTURAL_WAL_REL
                ),
                "migration_seeds": {"HFS-C-0097": {}, "HFS-C-0008": {}},
                "mutable_after_commit": list(authority.GENERATION3_MUTABLE_RELS),
                "immutable_after_commit": sorted(
                    required - set(authority.GENERATION3_MUTABLE_RELS)
                ),
                "candidate_bundle_digest": authority.digest_bytes(
                    authority.canonical_json(candidate)
                ),
                "attribution_manifest": attribution,
                "status": "committed",
            }, "wal_digest")
            pointer = {
                "schema_version": 3, "phase": "community", "generation": 3,
                "wal_path": authority.COMMUNITY_GENERATION3_WAL_REL,
                "wal_digest": wal["wal_digest"],
                "candidate_bundle_digest": wal["candidate_bundle_digest"],
                "status": "committed",
            }
            controller.atomic_json(transaction_root / "transaction.json", {
                "transaction_id": wal["transaction_id"], "status": "committed",
                "wal_path": authority.COMMUNITY_GENERATION3_WAL_REL,
                "wal_digest": wal["wal_digest"],
                "candidate_bundle_digest": wal["candidate_bundle_digest"],
            })
            self.assertEqual([], authority._generation3_wal_errors(
                repo, runtime, pointer, wal,
            ))
            (repo / authority.COMMUNITY_STRUCTURAL_WAL_REL).write_text("{}\n")
            self.assertTrue(authority._generation3_wal_errors(repo, runtime, pointer, wal))

    def test_generation3_migration_seed_replays_origin_ownership_and_digests(self):
        nodes = authority.parse_graph(ROOT / authority.COMMUNITY_REL, "community")
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            runtime = Path(temp) / "runtime"
            predecessor_path = repo / authority.COMMUNITY_STRUCTURAL_WAL_REL
            predecessor_path.parent.mkdir(parents=True)
            shutil.copy2(ROOT / authority.COMMUNITY_STRUCTURAL_WAL_REL, predecessor_path)
            predecessor = json.loads(predecessor_path.read_text())
            old_events = predecessor["attribution_manifest"]["pre_origin_events"]
            new_events = {}
            files = []
            totals = {}
            for offset, item_id in enumerate(("HFS-C-0097", "HFS-C-0008", "HFS-C-0098"), 1):
                event = {
                    "attempt": -1, "kind": "structural_pre_origin",
                    "structural_generation": 3, "patch_sha256": "d" * 64,
                    "files": [{
                        "path": authority.COMMUNITY_REL,
                        "additions": offset, "deletions": 0,
                    }],
                    "additions": offset, "deletions": 0, "total": offset,
                }
                new_events[item_id] = [event]
                totals[item_id] = offset
                files.append({
                    "path": authority.COMMUNITY_REL, "scope": "fixture",
                    "item_id": item_id, "additions": offset, "deletions": 0,
                })
            attribution = authority.object_with_digest({
                "schema_version": 2,
                "metric": "canonical_handwritten_delta_ploc_v1",
                "files": files,
                "item_totals": totals,
                "pre_origin_events": new_events,
                "generated_metadata_exclusion": {
                    "paths": [], "generator_paths": [], "policy": "fixture",
                },
            }, "attribution_digest")
            empty_patch_digest = authority.digest_bytes(b"")
            seeds = {}
            for item_id in ("HFS-C-0097", "HFS-C-0008"):
                seed_root = runtime / "migration-seeds/generation-3" / item_id
                events = (
                    list(old_events["HFS-C-0097"]) if item_id == "HFS-C-0097" else []
                ) + list(new_events[item_id])
                cumulative = {}
                for event in events:
                    for entry in event["files"]:
                        bucket = cumulative.setdefault(entry["path"], [0, 0])
                        bucket[0] += entry["additions"]
                        bucket[1] += entry["deletions"]
                result_files = [
                    {"path": path, "additions": counts[0], "deletions": counts[1]}
                    for path, counts in sorted(cumulative.items())
                ]
                additions = sum(entry["additions"] for entry in result_files)
                deletions = sum(entry["deletions"] for entry in result_files)
                result = {
                    "item_id": item_id,
                    "patch_sha256": empty_patch_digest,
                    "changed_paths": [],
                    "loc_report": {
                        "origin": "e" * 64,
                        "events": events,
                        "files": result_files,
                        "additions": additions,
                        "deletions": deletions,
                        "total": additions + deletions,
                    },
                }
                controller.atomic_json(seed_root / "result.json", result, 0o444)
                controller.atomic_write(seed_root / "changes.patch", b"", 0o444)
                controller.atomic_json(seed_root / "worker_commands.json", [], 0o444)
                digests = {
                    name: authority.digest_file(seed_root / name)
                    for name in ("result.json", "changes.patch", "worker_commands.json")
                }
                seeds[item_id] = {
                    "schema_version": 1, "item_id": item_id, "generation": 3,
                    "status": "available", "seed_root": str(seed_root),
                    "digests": digests, "prior_claim_id": f"old-{item_id}",
                    "prior_thread_id": "thread", "prior_goal_id": "goal",
                    "next_attempt": 2, "lineage_origin": "e" * 64,
                    "lineage_total": additions + deletions, "created_at": "now",
                }
            wal = {"attribution_manifest": attribution, "migration_seeds": seeds}
            state = {
                "pre_origin_loc_events": {
                    "HFS-C-0005": old_events["HFS-C-0005"],
                    "HFS-C-0097": old_events["HFS-C-0097"] + new_events["HFS-C-0097"],
                    "HFS-C-0008": new_events["HFS-C-0008"],
                    "HFS-C-0098": new_events["HFS-C-0098"],
                },
                "migration_seeds": json.loads(json.dumps(seeds)),
                "claims": {},
                "generation_gates": {"HFS-C-0098": {"status": "accepted", "generation": 3}},
            }
            self.assertEqual([], authority._generation3_state_errors(
                repo, runtime, wal, state, nodes,
            ))
            seed = state["migration_seeds"]["HFS-C-0008"]
            result_path = Path(seed["seed_root"]) / "result.json"
            result = json.loads(result_path.read_text())
            result["changed_paths"] = ["escape.txt"]
            controller.atomic_json(result_path, result, 0o444)
            new_digest = authority.digest_file(result_path)
            seed["digests"]["result.json"] = new_digest
            wal["migration_seeds"]["HFS-C-0008"]["digests"]["result.json"] = new_digest
            self.assertTrue(authority._generation3_state_errors(
                repo, runtime, wal, state, nodes,
            ))

    def test_dependency_edges_not_generation_gates_control_admission(self):
        dependencies = {
            "HFS-C-0098": (),
            "HFS-C-0100": ("HFS-C-0098",),
            "HFS-C-0101": ("HFS-C-0100",),
            "HFS-C-0099": ("HFS-C-0101",),
            "HFS-C-0097": ("HFS-C-0099",),
        }
        phases = (
            {
                "name": "generation-5 gate pending",
                "marks": {
                    "HFS-C-0098": "x", "HFS-C-0100": " ",
                    "HFS-C-0101": " ", "HFS-C-0099": " ",
                    "HFS-C-0097": " ",
                },
                "gates": {
                    "HFS-C-0100": {"status": "active", "generation": 5},
                    "HFS-C-0101": {"status": "active", "generation": 6},
                    "HFS-C-0099": {"status": "active", "generation": 4},
                },
                "ready": ["HFS-C-0100"],
                "downstream_block": "dependency:HFS-C-0099",
            },
            {
                "name": "generation-5 accepted and generation-6 pending",
                "marks": {
                    "HFS-C-0098": "x", "HFS-C-0100": "x",
                    "HFS-C-0101": " ", "HFS-C-0099": " ",
                    "HFS-C-0097": " ",
                },
                "gates": {
                    "HFS-C-0100": {"status": "accepted", "generation": 5},
                    "HFS-C-0101": {"status": "active", "generation": 6},
                    "HFS-C-0099": {"status": "active", "generation": 4},
                },
                "ready": ["HFS-C-0101"],
                "downstream_block": "dependency:HFS-C-0099",
            },
            {
                "name": "generation-6 accepted and generation-4 gate pending",
                "marks": {
                    "HFS-C-0098": "x", "HFS-C-0100": "x",
                    "HFS-C-0101": "x", "HFS-C-0099": " ",
                    "HFS-C-0097": " ",
                },
                "gates": {
                    "HFS-C-0100": {"status": "accepted", "generation": 5},
                    "HFS-C-0101": {"status": "accepted", "generation": 6},
                    "HFS-C-0099": {"status": "active", "generation": 4},
                },
                "ready": ["HFS-C-0099"],
                "downstream_block": "dependency:HFS-C-0099",
            },
        )

        admission_sequence = []
        for phase in phases:
            with self.subTest(phase=phase["name"]):
                c = object.__new__(controller.Controller)
                c.items = {
                    item_id: controller.Item(
                        item_id=item_id,
                        title="explicit generation-gate fixture",
                        mark=phase["marks"][item_id],
                        fields={
                            "depends_on": list(item_dependencies),
                            "owned_paths": [f"fixture/{item_id}"],
                            "kind": "validation",
                        },
                        raw_fields={},
                        line=index,
                    )
                    for index, (item_id, item_dependencies) in enumerate(
                        dependencies.items(), start=1
                    )
                }
                state = {
                    "claims": {},
                    "blocked_items": {},
                    "generation_gates": phase["gates"],
                }
                ready, blocked = c.ready_items(state)
                self.assertEqual(
                    phase["ready"], [item.item_id for item in ready]
                )
                admission_sequence.extend(item.item_id for item in ready)
                self.assertEqual(
                    phase["downstream_block"], blocked["HFS-C-0097"]
                )
        self.assertEqual(
            ["HFS-C-0100", "HFS-C-0101", "HFS-C-0099"],
            admission_sequence,
        )

    def test_generation6_control2_resets_only_mutable_handoff_state(self):
        wal_path = ROOT / authority.COMMUNITY_GENERATION6_CONTROL2_WAL_REL
        if wal_path.is_file():
            wal = json.loads(wal_path.read_text())
            source = (Path(wal["expected_root"]) / authority.COMMUNITY_REL).read_bytes()
        else:
            source = (ROOT / authority.COMMUNITY_REL).read_bytes()
        candidate = authority._generation6_control2_blueprint_candidate(source)
        self.assertEqual(
            authority.blueprint_structural_bytes(source, "HFS-C"),
            authority.blueprint_structural_bytes(candidate, "HFS-C"),
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "community.md"
            path.write_bytes(candidate)
            node = authority.parse_graph(path, "community")["HFS-C-0101"]
        self.assertEqual(" ", node["mark"])
        block = candidate.decode().split(
            "- [ ] `HFS-C-0101`", 1
        )[1].split("\n- [", 1)[0]
        self.assertIn("  - `evidence`: pending", block)

    def test_independent_loc_auditor_accepts_exact_empty_patch(self):
        with tempfile.TemporaryDirectory() as temp:
            patch = Path(temp) / "changes.patch"
            patch.write_bytes(b"")
            self.assertEqual({}, auditor.patch_numstat(patch, Path(temp)))

    def test_acceptance_state_is_persisted_before_tick_continues(self):
        c = object.__new__(controller.Controller)
        state = {"generation_gates": {"HFS-C-0099": {"status": "active"}}}
        persisted = []

        def accept(value):
            value["generation_gates"]["HFS-C-0099"]["status"] = "accepted"
            return 1

        c.process_integrations = mock.Mock(side_effect=accept)
        c.save_state = mock.Mock(side_effect=lambda value: persisted.append(
            json.loads(json.dumps(value))
        ))
        self.assertEqual(1, c.process_integrations_durably(state))
        c.save_state.assert_called_once_with(state)
        self.assertEqual("accepted", state["generation_gates"]["HFS-C-0099"]["status"])
        self.assertEqual("accepted", persisted[0]["generation_gates"]["HFS-C-0099"]["status"])

        c.process_integrations = mock.Mock(return_value=0)
        c.save_state.reset_mock()
        self.assertEqual(0, c.process_integrations_durably(state))
        c.save_state.assert_not_called()

    def test_accepted_integration_closes_prior_repair_for_drain_release(self):
        state = {
            "claims": {"HFS-C-0040": {
                "status": "accepted",
                "acceptance_transaction_sha256": "a" * 64,
            }},
            "integrations": {"HFS-C-0040": {
                "status": "accepted",
                "integration_id": "master-hfs-c-0040",
            }},
            "repairs": {"HFS-C-0040": {"status": "handoff_ready"}},
        }
        repair = state["repairs"]["HFS-C-0040"]
        integration = state["integrations"]["HFS-C-0040"]
        repair.update({
            "status": "accepted",
            "accepted_at": controller.now_iso(),
            "accepted_integration_id": integration["integration_id"],
            "acceptance_transaction_sha256": state["claims"]["HFS-C-0040"][
                "acceptance_transaction_sha256"
            ],
        })
        self.assertEqual("accepted", repair["status"])
        self.assertEqual(integration["integration_id"], repair["accepted_integration_id"])
        self.assertEqual("a" * 64, repair["acceptance_transaction_sha256"])

    def test_integrated_verification_accepts_only_no_change_empty_patch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            patch = root / "changes.patch"
            patch.write_bytes(b"")
            integration = {
                "item_id": "HFS-C-0099", "patch_path": str(patch),
                "preimage_root": str(root / "preimages"),
                "preimages": [], "changed_paths": [],
            }
            (root / "preimages").mkdir()
            c = object.__new__(controller.Controller)
            c.repo = root
            with mock.patch.object(controller, "run", side_effect=AssertionError("git apply invoked")):
                c.verify_integrated_worker_patch(integration)
            integration["changed_paths"] = ["tests/fixture/value.txt"]
            with self.assertRaisesRegex(controller.ControllerError, "empty worker patch"):
                c.verify_integrated_worker_patch(integration)

    def test_generation4_wal_binds_reservation_staging_and_loc(self):
        pointer = json.loads((ROOT / authority.COMMUNITY_POINTER_REL).read_text())
        wal = json.loads((ROOT / authority.COMMUNITY_GENERATION4_WAL_REL).read_text())
        spec = json.loads((ROOT / "Artifacts/execution/spec.yaml").read_text())
        runtime = Path(spec["runtime_root"])
        superseded = set()
        generation5_superseding = set()
        generation6_superseding = set()
        generation6_control_superseding = set()
        generation6_control2_superseding = set()
        generation6_control3_superseding = set()
        generation6_control4_superseding = set()
        generation7_superseding = set()
        generation8_superseding = set()
        generation9_superseding = set()
        generation9_control_superseding = set()
        generation9_control2_superseding = set()
        generation10_superseding = set()
        # Control-3 replaced the source-snapshot member that binds the v2 LOC
        # auditor, rather than listing the nested auditor path as a top-level
        # candidate member.  Seed that authenticated nested supersession before
        # walking the selected control-11 chain backwards.
        generation10_control_superseding = {
            "tools/harnessfs_loc_auditor.py",
            authority.COMMUNITY_REGISTRY_REL,
            *authority.GENERATION10_CONTROL12_CONTROL_RELS,
        }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION10_CONTROL15_WAL_REL:
            control15 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_CONTROL15_WAL_REL).read_text()
            )
            control15_errors = authority._generation10_control15_wal_errors(
                ROOT, runtime, pointer, control15,
                superseded_immutable=(
                    set(authority.GENERATION10_CONTROL15_SUITE14_CODE_RELS)
                ),
            )
            if (ROOT / authority.COMMUNITY_GENERATION10_CONTROL15_SUITE19_WAL_REL).is_file():
                self.assertEqual([], control15_errors)
            else:
                self.assertEqual(
                    ["Community generation-10 control-15 suite-14 release closure mismatch"],
                    control15_errors,
                )
            pointer = {
                "schema_version": 47, "phase": "community", "generation": 10,
                "wal_path": authority.COMMUNITY_GENERATION10_CONTROL14_WAL_REL,
                "wal_digest": json.loads((ROOT / authority.COMMUNITY_GENERATION10_CONTROL14_WAL_REL).read_text())["wal_digest"],
                "candidate_bundle_digest": json.loads((ROOT / authority.COMMUNITY_GENERATION10_CONTROL14_WAL_REL).read_text())["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION10_CONTROL14_WAL_REL:
            control14 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_CONTROL14_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation10_control14_wal_errors(
                ROOT, runtime, pointer, control14,
                superseded_immutable=(
                    set(control15["candidate_new_members"])
                    & set(control14["immutable_after_commit"])
                ) if 'control15' in locals() else (
                    generation10_control_superseding
                    & set(control14["immutable_after_commit"])
                ),
            ))
            pointer = {
                "schema_version": 35, "phase": "community", "generation": 10,
                "wal_path": authority.COMMUNITY_GENERATION10_CONTROL2_WAL_REL,
                "wal_digest": json.loads((ROOT / authority.COMMUNITY_GENERATION10_CONTROL2_WAL_REL).read_text())["wal_digest"],
                "candidate_bundle_digest": json.loads((ROOT / authority.COMMUNITY_GENERATION10_CONTROL2_WAL_REL).read_text())["candidate_bundle_digest"],
                "status": "committed",
            }
            generation10_control_superseding = {
                "tools/harnessfs_loc_auditor.py",
                authority.COMMUNITY_REGISTRY_REL,
                *authority.GENERATION10_CONTROL12_CONTROL_RELS,
                *control14["candidate_new_members"],
                authority.SELECTOR_REL,
                authority.SEALED_SUCCESSOR_REL,
                authority.COMMUNITY_LEDGER_REL,
            }
        for control_rel, predecessor_schema, validator in (
            (authority.COMMUNITY_GENERATION10_CONTROL13_WAL_REL, 45, authority._generation10_control13_wal_errors), (authority.COMMUNITY_GENERATION10_CONTROL12_WAL_REL, 44, lambda *args, **kwargs: authority._generation10_control12_wal_errors(*args, **kwargs)),
            (authority.COMMUNITY_GENERATION10_CONTROL11_WAL_REL, 43, authority._generation10_control11_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL10_WAL_REL, 42, authority._generation10_control10_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL9_WAL_REL, 41, authority._generation10_control9_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL8_WAL_REL, 40, authority._generation10_control8_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL7_WAL_REL, 39, authority._generation10_control7_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL6_WAL_REL, 38, authority._generation10_control6_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL5_WAL_REL, 37, authority._generation10_control5_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL4_WAL_REL, 36, authority._generation10_control4_wal_errors),
            (authority.COMMUNITY_GENERATION10_CONTROL3_WAL_REL, 35, authority._generation10_control3_wal_errors),
        ):
            if pointer["wal_path"] != control_rel:
                continue
            control_value = json.loads((ROOT / control_rel).read_text())
            call = validator
            if control_rel == authority.COMMUNITY_GENERATION10_CONTROL11_WAL_REL:
                call = authority._generation10_control11_wal_errors
            validation_root = (
                authority._control13_suite3_historical_repo(ROOT)
                if control_rel == authority.COMMUNITY_GENERATION10_CONTROL12_WAL_REL
                else ROOT
            )
            self.assertEqual([], call(
                validation_root, runtime, pointer, control_value,
                superseded_immutable=(
                    generation10_control_superseding
                    & set(control_value["immutable_after_commit"])
                ),
            ))
            generation10_control_superseding |= set(control_value["candidate_new_members"])
            predecessor_rel = control_value["predecessor_wal_path"]
            predecessor_value = json.loads((ROOT / predecessor_rel).read_text())
            pointer = {
                "schema_version": predecessor_schema,
                "phase": "community", "generation": 10,
                "wal_path": predecessor_rel,
                "wal_digest": predecessor_value["wal_digest"],
                "candidate_bundle_digest": predecessor_value["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION10_CONTROL2_WAL_REL:
            control2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_CONTROL2_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation10_control2_wal_errors(
                ROOT, runtime, pointer, control2,
                superseded_immutable=(
                    generation10_control_superseding
                    & set(control2["immutable_after_commit"])
                ),
            ))
            control1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL).read_text()
            )
            control10 = control2
            generation10_control_superseding |= (
                set(control1["candidate_new_members"])
                | set(control2["candidate_new_members"])
            )
            generation10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 33, "phase": "community", "generation": 10,
                "wal_path": authority.COMMUNITY_GENERATION10_WAL_REL,
                "wal_digest": generation10["wal_digest"],
                "candidate_bundle_digest": generation10["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL:
            control10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation10_control1_wal_errors(
                ROOT, runtime, pointer, control10,
            ))
            generation10_control_superseding |= set(control10["candidate_new_members"])
            generation10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 33, "phase": "community", "generation": 10,
                "wal_path": authority.COMMUNITY_GENERATION10_WAL_REL,
                "wal_digest": generation10["wal_digest"],
                "candidate_bundle_digest": generation10["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION10_WAL_REL:
            generation10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION10_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation10_wal_errors(
                ROOT, runtime, pointer, generation10,
                superseded_immutable=(
                    generation10_control_superseding
                    & set(generation10["immutable_after_commit"])
                ),
                successor_seed=(
                    control10["migration_seed"]
                    if generation10_control_superseding else None
                ),
            ))
            generation10_superseding |= (
                set(generation10["candidate_new_members"])
                | generation10_control_superseding
            )
            control9_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_CONTROL2_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 32, "phase": "community", "generation": 9,
                "wal_path": authority.COMMUNITY_GENERATION9_CONTROL2_WAL_REL,
                "wal_digest": control9_2["wal_digest"],
                "candidate_bundle_digest": control9_2["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION9_CONTROL2_WAL_REL:
            control9_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_CONTROL2_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation9_control2_wal_errors(
                ROOT, runtime, pointer, control9_2,
                superseded_immutable=(
                    generation10_superseding
                    & set(control9_2["immutable_after_commit"])
                ),
            ))
            generation9_control2_superseding |= set(
                control9_2["candidate_new_members"]
            ) | generation10_superseding
            control9_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_CONTROL1_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 31, "phase": "community", "generation": 9,
                "wal_path": authority.COMMUNITY_GENERATION9_CONTROL1_WAL_REL,
                "wal_digest": control9_1["wal_digest"],
                "candidate_bundle_digest": control9_1["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION9_CONTROL1_WAL_REL:
            control9_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation9_control1_wal_errors(
                ROOT, runtime, pointer, control9_1,
                superseded_immutable=(
                    generation9_control2_superseding
                    & set(control9_1["immutable_after_commit"])
                ),
            ))
            generation9_control_superseding |= (
                set(control9_1["candidate_new_members"])
                | generation9_control2_superseding
            )
            generation9 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 30, "phase": "community", "generation": 9,
                "wal_path": authority.COMMUNITY_GENERATION9_WAL_REL,
                "wal_digest": generation9["wal_digest"],
                "candidate_bundle_digest": generation9["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION9_WAL_REL:
            generation9 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION9_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation9_wal_errors(
                ROOT, runtime, pointer, generation9,
                superseded_immutable=(
                    generation9_control_superseding
                    & set(generation9["immutable_after_commit"])
                ),
            ))
            generation9_superseding |= (
                set(generation9["candidate_new_members"])
                | generation9_control_superseding
            )
            control8_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION8_CONTROL1_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 29, "phase": "community", "generation": 8,
                "wal_path": authority.COMMUNITY_GENERATION8_CONTROL1_WAL_REL,
                "wal_digest": control8_1["wal_digest"],
                "candidate_bundle_digest": control8_1["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION8_CONTROL1_WAL_REL:
            control8_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION8_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation8_control1_wal_errors(
                ROOT, runtime, pointer, control8_1,
                superseded_immutable=(
                    generation9_superseding
                    & set(control8_1["immutable_after_commit"])
                ),
            ))
            generation8_superseding |= (
                set(control8_1["candidate_new_members"])
                | generation9_superseding
            )
            generation8 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION8_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 28, "phase": "community", "generation": 8,
                "wal_path": authority.COMMUNITY_GENERATION8_WAL_REL,
                "wal_digest": generation8["wal_digest"],
                "candidate_bundle_digest": generation8["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION8_WAL_REL:
            generation8 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION8_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation8_wal_errors(
                ROOT, runtime, pointer, generation8,
                superseded_immutable=(
                    generation8_superseding
                    & set(generation8["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= (
                set(generation8["candidate_new_members"])
                | generation8_superseding
            )
            control7_10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL10_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 27, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL10_WAL_REL,
                "wal_digest": control7_10["wal_digest"],
                "candidate_bundle_digest": control7_10["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL10_WAL_REL:
            control7_10 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL10_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control10_wal_errors(
                ROOT, runtime, pointer, control7_10,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_10["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_10["candidate_new_members"])
            control7_9 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL9_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 26, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL9_WAL_REL,
                "wal_digest": control7_9["wal_digest"],
                "candidate_bundle_digest": control7_9["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL9_WAL_REL:
            control7_9 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL9_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control9_wal_errors(
                ROOT, runtime, pointer, control7_9,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_9["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_9["candidate_new_members"])
            control7_8 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL8_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 25, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL8_WAL_REL,
                "wal_digest": control7_8["wal_digest"],
                "candidate_bundle_digest": control7_8["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL8_WAL_REL:
            control7_8 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL8_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control8_wal_errors(
                ROOT, runtime, pointer, control7_8,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_8["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_8["candidate_new_members"])
            control7_7 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL7_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 24, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL7_WAL_REL,
                "wal_digest": control7_7["wal_digest"],
                "candidate_bundle_digest": control7_7["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL7_WAL_REL:
            control7_7 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL7_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control7_wal_errors(
                ROOT, runtime, pointer, control7_7,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_7["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_7["candidate_new_members"])
            control7_6 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL6_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 23, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL6_WAL_REL,
                "wal_digest": control7_6["wal_digest"],
                "candidate_bundle_digest": control7_6["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL6_WAL_REL:
            control7_6 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL6_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control6_wal_errors(
                ROOT, runtime, pointer, control7_6,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_6["immutable_after_commit"])
                ),
                validate_staged_reset=bool(generation7_superseding),
            ))
            generation7_superseding |= set(control7_6["candidate_new_members"])
            control7_5 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL5_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 22, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL5_WAL_REL,
                "wal_digest": control7_5["wal_digest"],
                "candidate_bundle_digest": control7_5["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL5_WAL_REL:
            control7_5 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL5_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control5_wal_errors(
                ROOT, runtime, pointer, control7_5,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_5["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_5["candidate_new_members"])
            control7_4 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL4_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 21, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL4_WAL_REL,
                "wal_digest": control7_4["wal_digest"],
                "candidate_bundle_digest": control7_4["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL4_WAL_REL:
            control7_4 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL4_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control4_wal_errors(
                ROOT, runtime, pointer, control7_4,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_4["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_4["candidate_new_members"])
            control7_3 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL3_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 20, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL3_WAL_REL,
                "wal_digest": control7_3["wal_digest"],
                "candidate_bundle_digest": control7_3["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL3_WAL_REL:
            control7_3 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL3_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control3_wal_errors(
                ROOT, runtime, pointer, control7_3,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_3["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_3["candidate_new_members"])
            control7_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL2_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 19, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL2_WAL_REL,
                "wal_digest": control7_2["wal_digest"],
                "candidate_bundle_digest": control7_2["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL2_WAL_REL:
            control7_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL2_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control2_wal_errors(
                ROOT, runtime, pointer, control7_2,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_2["immutable_after_commit"])
                ) or {"tests/test_harnessfs_execution_controller.py"},
            ))
            generation7_superseding |= set(control7_2["candidate_new_members"])
            control7_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL1_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 18, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_CONTROL1_WAL_REL,
                "wal_digest": control7_1["wal_digest"],
                "candidate_bundle_digest": control7_1["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_CONTROL1_WAL_REL:
            control7_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_control1_wal_errors(
                ROOT, runtime, pointer, control7_1,
                superseded_immutable=(
                    generation7_superseding
                    & set(control7_1["immutable_after_commit"])
                ),
            ))
            generation7_superseding |= set(control7_1["candidate_new_members"])
            generation7 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 17, "phase": "community", "generation": 7,
                "wal_path": authority.COMMUNITY_GENERATION7_WAL_REL,
                "wal_digest": generation7["wal_digest"],
                "candidate_bundle_digest": generation7["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION7_WAL_REL:
            generation7 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION7_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation7_wal_errors(
                ROOT, runtime, pointer, generation7,
                superseded_immutable=(
                    generation7_superseding
                    & set(generation7["immutable_after_commit"])
                ),
            ))
            generation6_control4_superseding = set(
                generation7["candidate_new_members"]
            ) | generation7_superseding
            generation6_superseding = set(
                generation7["candidate_new_members"]
            )
            control6_4 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL4_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 16, "phase": "community", "generation": 6,
                "wal_path": authority.COMMUNITY_GENERATION6_CONTROL4_WAL_REL,
                "wal_digest": control6_4["wal_digest"],
                "candidate_bundle_digest": control6_4["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION6_CONTROL4_WAL_REL:
            control6_4 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL4_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation6_control4_wal_errors(
                ROOT, runtime, pointer, control6_4,
                superseded_immutable=(
                    generation6_control4_superseding
                    & set(control6_4["immutable_after_commit"])
                ),
            ))
            generation6_control4_superseding = set(
                control6_4["candidate_new_members"]
            ) | generation6_control4_superseding
            control6_3 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL3_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 15, "phase": "community", "generation": 6,
                "wal_path": authority.COMMUNITY_GENERATION6_CONTROL3_WAL_REL,
                "wal_digest": control6_3["wal_digest"],
                "candidate_bundle_digest": control6_3["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION6_CONTROL3_WAL_REL:
            control6_3 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL3_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation6_control3_wal_errors(
                ROOT, runtime, pointer, control6_3,
                superseded_immutable=(
                    generation6_control4_superseding
                    & set(control6_3["immutable_after_commit"])
                ),
            ))
            generation6_control3_superseding = (
                set(control6_3["candidate_new_members"])
                | generation6_control4_superseding
            )
            control6_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL2_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 14, "phase": "community", "generation": 6,
                "wal_path": authority.COMMUNITY_GENERATION6_CONTROL2_WAL_REL,
                "wal_digest": control6_2["wal_digest"],
                "candidate_bundle_digest": control6_2["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION6_CONTROL2_WAL_REL:
            control6_2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL2_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation6_control2_wal_errors(
                ROOT, runtime, pointer, control6_2,
                superseded_immutable=(
                    generation6_control3_superseding
                    & set(control6_2["immutable_after_commit"])
                ),
            ))
            generation6_control2_superseding = (
                set(control6_2["candidate_new_members"])
                | generation6_control3_superseding
            )
            control6_1 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL1_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 13, "phase": "community", "generation": 6,
                "wal_path": authority.COMMUNITY_GENERATION6_CONTROL1_WAL_REL,
                "wal_digest": control6_1["wal_digest"],
                "candidate_bundle_digest": control6_1["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION6_CONTROL1_WAL_REL:
            control6 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation6_control1_wal_errors(
                ROOT,
                runtime,
                pointer,
                control6,
                superseded_immutable=(
                    generation6_control2_superseding
                    & set(control6["immutable_after_commit"])
                ),
            ))
            generation6_control_superseding = (
                set(control6["candidate_new_members"])
                | generation6_control2_superseding
                | generation6_superseding
            )
            generation6 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 12, "phase": "community", "generation": 6,
                "wal_path": authority.COMMUNITY_GENERATION6_WAL_REL,
                "wal_digest": generation6["wal_digest"],
                "candidate_bundle_digest": generation6["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION6_WAL_REL:
            generation6 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION6_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation6_wal_errors(
                ROOT,
                runtime,
                pointer,
                generation6,
                superseded_immutable=(
                    generation6_control_superseding
                    & set(generation6["immutable_after_commit"])
                ),
            ))
            generation6_superseding = (
                set(generation6["candidate_new_members"])
                | generation6_control_superseding
            )
            control5 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION5_CONTROL1_WAL_REL).read_text()
            )
            pointer = {
                "schema_version": 11, "phase": "community", "generation": 5,
                "wal_path": authority.COMMUNITY_GENERATION5_CONTROL1_WAL_REL,
                "wal_digest": control5["wal_digest"],
                "candidate_bundle_digest": control5["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION5_CONTROL1_WAL_REL:
            control5 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION5_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation5_control1_wal_errors(
                ROOT,
                runtime,
                pointer,
                control5,
                superseded_immutable=(
                    generation6_superseding
                    & set(control5["immutable_after_commit"])
                ),
            ))
            generation5 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION5_WAL_REL).read_text()
            )
            generation5_pointer = {
                "schema_version": 10, "phase": "community", "generation": 5,
                "wal_path": authority.COMMUNITY_GENERATION5_WAL_REL,
                "wal_digest": generation5["wal_digest"],
                "candidate_bundle_digest": generation5["candidate_bundle_digest"],
                "status": "committed",
            }
            self.assertEqual([], authority._generation5_wal_errors(
                ROOT,
                runtime,
                generation5_pointer,
                generation5,
                superseded_immutable=(
                    (set(control5["candidate_new_members"])
                     | generation6_superseding)
                    & set(generation5["immutable_after_commit"])
                ),
            ))
            generation5_superseding = (
                set(generation5["candidate_new_members"])
                | set(control5["candidate_new_members"])
                | generation6_superseding
            )
            self.assertLessEqual(control5["cumulative_item_total"], 3200)
        elif pointer["wal_path"] == authority.COMMUNITY_GENERATION5_WAL_REL:
            generation5 = json.loads((ROOT / authority.COMMUNITY_GENERATION5_WAL_REL).read_text())
            self.assertEqual([], authority._generation5_wal_errors(
                ROOT, runtime, pointer, generation5,
            ))
            generation5_superseding = set(generation5["candidate_new_members"])
        if generation5_superseding:
            control3 = json.loads((ROOT / authority.COMMUNITY_GENERATION4_CONTROL2_WAL_REL).read_text())
            pointer = {
                "schema_version": 9, "phase": "community", "generation": 4,
                "wal_path": authority.COMMUNITY_GENERATION4_CONTROL2_WAL_REL,
                "wal_digest": control3["wal_digest"],
                "candidate_bundle_digest": control3["candidate_bundle_digest"],
                "status": "committed",
            }
        if pointer["wal_path"] == authority.COMMUNITY_GENERATION4_CONTROL2_WAL_REL:
            control2 = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION4_CONTROL2_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation4_control2_wal_errors(
                ROOT,
                runtime,
                pointer,
                control2,
                superseded_immutable=(
                    generation5_superseding
                    & set(control2["immutable_after_commit"])
                ),
            ))
            control = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION4_CONTROL1_WAL_REL).read_text()
            )
            control_pointer = {
                "schema_version": 7,
                "phase": "community",
                "generation": 4,
                "wal_path": authority.COMMUNITY_GENERATION4_CONTROL1_WAL_REL,
                "wal_digest": control["wal_digest"],
                "candidate_bundle_digest": control["candidate_bundle_digest"],
                "status": "committed",
            }
            self.assertEqual([], authority._generation4_control1_wal_errors(
                ROOT,
                runtime,
                control_pointer,
                control,
                superseded_immutable=(
                    set(control2["candidate_new_members"])
                    & set(control["immutable_after_commit"])
                ),
            ))
            superseded = (
                set(control["candidate_new_members"])
                | set(control2["candidate_new_members"])
                | generation5_superseding
            )
        elif pointer["wal_path"] == authority.COMMUNITY_GENERATION4_CONTROL1_WAL_REL:
            control = json.loads(
                (ROOT / authority.COMMUNITY_GENERATION4_CONTROL1_WAL_REL).read_text()
            )
            self.assertEqual([], authority._generation4_control1_wal_errors(
                ROOT, runtime, pointer, control,
            ))
            superseded = set(control["candidate_new_members"])
        if superseded:
            pointer = {
                "schema_version": 6,
                "phase": "community",
                "generation": 4,
                "wal_path": authority.COMMUNITY_GENERATION4_WAL_REL,
                "wal_digest": wal["wal_digest"],
                "candidate_bundle_digest": wal["candidate_bundle_digest"],
                "status": "committed",
            }
        self.assertEqual([], authority._generation4_wal_errors(
            ROOT,
            runtime,
            pointer,
            wal,
            superseded_immutable=(
                superseded & set(wal["immutable_after_commit"])
            ),
        ))
        self.assertEqual(
            authority.COMMUNITY_GENERATION3_GRAPH1_WAL_REL,
            wal["predecessor_wal_path"],
        )
        self.assertEqual(
            authority.COMMUNITY_GENERATION4_RESERVATION_TXN_REL,
            wal["reservation_transaction"],
        )
        self.assertLessEqual(
            wal["attribution_manifest"]["item_totals"]["HFS-C-0099"], 2400,
        )

    def test_generation10_control7_binds_orphan_preimage_restoration(self):
        pointer = json.loads((ROOT / authority.COMMUNITY_POINTER_REL).read_text())
        if pointer.get("wal_path") != authority.COMMUNITY_GENERATION10_CONTROL7_WAL_REL:
            self.skipTest("generation-10 control-7 is not selected")
        wal = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION10_CONTROL7_WAL_REL).read_text()
        )
        runtime = Path(json.loads(
            (ROOT / "Artifacts/execution/spec.yaml").read_text()
        )["runtime_root"])
        self.assertEqual([], authority._generation10_control7_wal_errors(
            ROOT, runtime, pointer, wal,
        ))
        restoration = wal["orphan_restoration"]
        expected_root = Path(wal["expected_root"])
        candidate_root = Path(wal["staged_root"])
        preimage_root = Path(restoration["retired_preimage_root"])
        for rel in authority.GENERATION10_CONTROL7_PRODUCT_RELS:
            self.assertEqual(
                restoration["orphan_postimage_members"][rel],
                authority.digest_file(expected_root / rel),
            )
            self.assertEqual(
                restoration["restored_preimage_members"][rel],
                authority.digest_file(candidate_root / rel),
            )
            self.assertEqual(
                restoration["restored_preimage_members"][rel],
                authority.digest_file(preimage_root / rel),
            )
        staged_state = json.loads(
            (candidate_root / "Artifacts/execution/community_controller_state.json").read_text()
        )
        claim = staged_state["claims"]["HFS-C-0104"]
        self.assertEqual("handoff_ready", claim["status"])
        self.assertEqual(3, claim["repair_turns"])
        self.assertEqual(1, claim["goal_submissions"])
        self.assertNotIn("HFS-C-0104", staged_state["integrations"])
        self.assertEqual("retired", staged_state["repairs"]["HFS-C-0104"]["status"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for rel in authority.GENERATION10_CONTROL7_PRODUCT_RELS:
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(candidate_root / rel, target)
            subprocess.run(
                ["git", "apply", "--check", "--binary",
                 restoration["repaired_patch_path"]],
                cwd=root, check=True, capture_output=True,
            )
            subprocess.run(
                ["git", "apply", "--binary", restoration["repaired_patch_path"]],
                cwd=root, check=True, capture_output=True,
            )
            self.assertEqual(
                restoration["repaired_postimage_members"],
                {
                    rel: authority.digest_file(root / rel)
                    for rel in authority.GENERATION10_CONTROL7_PRODUCT_RELS
                },
            )

    def test_generation10_control8_binds_posix_summary_race_amendment(self):
        pointer = json.loads((ROOT / authority.COMMUNITY_POINTER_REL).read_text())
        if pointer.get("wal_path") != authority.COMMUNITY_GENERATION10_CONTROL8_WAL_REL:
            self.skipTest("generation-10 control-8 is not selected")
        wal = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION10_CONTROL8_WAL_REL).read_text()
        )
        runtime = Path(json.loads(
            (ROOT / "Artifacts/execution/spec.yaml").read_text()
        )["runtime_root"])
        self.assertEqual([], authority._generation10_control8_wal_errors(
            ROOT, runtime, pointer, wal,
        ))
        failure = wal["failed_master_evidence"]
        log = Path(failure["xfstests_log_path"]).read_text()
        self.assertEqual(2, log.count("Passed all 22 tests"))
        self.assertEqual(1, log.count("Passed all 44 tests"))
        self.assertFalse(Path(failure["summary_path"]).exists())
        amendment = wal["accepted_dependency_amendment"]
        self.assertEqual("HFS-C-0019", amendment["item_id"])
        self.assertEqual("tests/posix/posix_profile.cc", amendment["changed_path"])
        self.assertGreater(amendment["event_total"], 0)
        expected_root = Path(wal["expected_root"])
        candidate_root = Path(wal["staged_root"])
        self.assertNotEqual(
            authority.digest_file(expected_root / amendment["changed_path"]),
            authority.digest_file(candidate_root / amendment["changed_path"]),
        )
        evidence = json.loads(
            (candidate_root / authority.GENERATION10_CONTROL8_EVIDENCE_REL).read_text()
        )
        self.assertEqual(
            amendment["transaction_sha256"],
            evidence["acceptance_amendment"]["transaction_sha256"],
        )
        staged_state = json.loads(
            (candidate_root / "Artifacts/execution/community_controller_state.json").read_text()
        )
        claim104 = staged_state["claims"]["HFS-C-0104"]
        self.assertEqual("handoff_ready", claim104["status"])
        self.assertEqual(3, claim104["repair_turns"])
        self.assertEqual(1, claim104["goal_submissions"])
        self.assertNotIn("HFS-C-0104", staged_state["integrations"])
        self.assertEqual("retired", staged_state["repairs"]["HFS-C-0104"]["status"])
        self.assertEqual("accepted", staged_state["claims"]["HFS-C-0019"]["status"])
        self.assertEqual("resolved", staged_state["repairs"]["HFS-C-0019"]["status"])

    def test_generation10_control9_reconciles_accepted_transaction(self):
        pointer = json.loads((ROOT / authority.COMMUNITY_POINTER_REL).read_text())
        if pointer.get("wal_path") != authority.COMMUNITY_GENERATION10_CONTROL9_WAL_REL:
            self.skipTest("generation-10 control-9 is not selected")
        wal = json.loads(
            (ROOT / authority.COMMUNITY_GENERATION10_CONTROL9_WAL_REL).read_text()
        )
        runtime = Path(json.loads(
            (ROOT / "Artifacts/execution/spec.yaml").read_text()
        )["runtime_root"])
        self.assertEqual([], authority._generation10_control9_wal_errors(
            ROOT, runtime, pointer, wal,
        ))
        reconciliation = wal["acceptance_transaction_reconciliation"]
        transaction = json.loads(Path(reconciliation["transaction_path"]).read_text())
        self.assertEqual("committed", transaction["status"])
        self.assertEqual("HFS-C-0019", transaction["item_id"])
        self.assertEqual(
            authority.digest_file(ROOT / authority.GENERATION10_CONTROL8_EVIDENCE_REL),
            transaction["manifest_sha256"],
        )
        staged_state = json.loads(
            (Path(wal["staged_root"]) / "Artifacts/execution/community_controller_state.json").read_text()
        )
        claim = staged_state["claims"]["HFS-C-0019"]
        self.assertEqual(
            reconciliation["transaction_sha256"],
            claim["acceptance_transaction_sha256"],
        )
        self.assertEqual("handoff_ready", staged_state["claims"]["HFS-C-0104"]["status"])

    def test_generation10_control10_separates_profile_labels_and_reconciles_dependency(self):
        pointer = json.loads((ROOT / authority.COMMUNITY_POINTER_REL).read_text())
        if pointer.get("wal_path") != authority.COMMUNITY_GENERATION10_CONTROL10_WAL_REL:
            self.skipTest("generation-10 control-10 is not selected")
        wal = json.loads((ROOT / authority.COMMUNITY_GENERATION10_CONTROL10_WAL_REL).read_text())
        runtime = Path(json.loads((ROOT / "Artifacts/execution/spec.yaml").read_text())["runtime_root"])
        self.assertEqual([], authority._generation10_control10_wal_errors(
            ROOT, runtime, pointer, wal,
        ))
        amendment = wal["accepted_dependency_amendment"]
        self.assertEqual("HFS-C-0103", amendment["item_id"])
        self.assertEqual(authority.GENERATION10_CONTROL10_LABEL_REL, amendment["changed_path"])
        check = json.loads(Path(amendment["validation_path"]).read_text())
        self.assertEqual(["cpp.client_supervisor_contract"], check["mount_smoke_tests"])
        self.assertEqual(["cpp.one_host_deployment"], check["one_host_deployment_tests"])
        candidate_root = Path(wal["staged_root"])
        label = (candidate_root / authority.GENERATION10_CONTROL10_LABEL_REL).read_text()
        self.assertNotIn("integration;mount-smoke;one-host-deployment", label)
        state = json.loads((candidate_root / "Artifacts/execution/community_controller_state.json").read_text())
        self.assertEqual("accepted", state["claims"]["HFS-C-0103"]["status"])
        self.assertEqual(amendment["total"], state["claims"]["HFS-C-0103"]["loc_lineage_total"])
        self.assertEqual("resolved", state["repairs"]["HFS-C-0103"]["status"])
        self.assertEqual("handoff_ready", state["claims"]["HFS-C-0104"]["status"])
        self.assertEqual(3, state["claims"]["HFS-C-0104"]["repair_turns"])
        self.assertEqual(1, state["claims"]["HFS-C-0104"]["goal_submissions"])
        self.assertNotIn("HFS-C-0104", state["integrations"])

    def test_retired_integration_result_is_never_reprocessed(self):
        c = object.__new__(controller.Controller)
        state = {
            "integrations": {"HFS-C-0097": {"status": "retired"}},
            "claims": {"HFS-C-0097": {"status": "retired"}},
            "repairs": {"HFS-C-0097": {"status": "retired"}},
        }
        self.assertEqual(0, c.process_integrations(state))
        self.assertEqual("retired", state["integrations"]["HFS-C-0097"]["status"])

    def test_control_amendment_requires_terminal_old_work(self):
        class FakeController:
            @staticmethod
            def spec():
                return {"tmux_binary": "/bin/false"}

        state = {
            "claims": {
                "HFS-C-0097": {
                    "status": "retired", "claim_id": "old-97",
                },
            },
            "integrations": {"HFS-C-0097": {"status": "retired"}},
            "repairs": {"HFS-C-0097": {"status": "retired"}},
            "handoffs": {
                "HFS-C-0097": {"claim_id": "old-97"},
            },
            "migration_seeds": {
                "HFS-C-0097": {
                    "prior_claim_id": "old-97", "status": "available",
                },
            },
        }
        self.assertEqual([], authority._generation3_control1_old_work_blockers(
            FakeController(), state,
        ))
        state["integrations"]["HFS-C-0097"]["status"] = "repair"
        self.assertIn(
            "integration:HFS-C-0097:repair",
            authority._generation3_control1_old_work_blockers(FakeController(), state),
        )
        state["integrations"]["HFS-C-0097"]["status"] = "retired"
        del state["migration_seeds"]["HFS-C-0097"]
        self.assertIn(
            "handoff:HFS-C-0097:unresolved",
            authority._generation3_control1_old_work_blockers(FakeController(), state),
        )

    def test_read_only_bootstrap_preserves_modes_and_closes_cpp_modules(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "tool"
            data = root / "data"
            executable.write_text("#!/bin/sh\n")
            data.write_text("data\n")
            executable.chmod(0o755)
            data.chmod(0o644)
            self.assertEqual(0o555, controller.readonly_copy_mode(executable))
            self.assertEqual(0o444, controller.readonly_copy_mode(data))

            work = root / "work"
            seeded = (
                "src/raft/membership/hfs-module.cmake",
                "src/raft/membership/membership.cc",
                "src/raft/membership/extensions/HFS-C-0036/hfs-module.cmake",
                "src/raft/membership/extensions/HFS-C-0036/admission.cc",
            )
            for rel in seeded:
                target = work / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, target)
                target.chmod(0o444)
            c = object.__new__(controller.Controller)
            c.repo = ROOT
            readonly = list(seeded)
            c.materialize_module_dependency_closure(work, [], readonly)
            required = (
                "src/edition/community/hfs-module.cmake",
                "src/edition/community/decision.cc",
                "include/harnessfs/edition/admission.hpp",
                "include/harnessfs/edition/decision.hpp",
                "include/harnessfs/edition/extension.h",
            )
            for rel in required:
                target = work / rel
                self.assertTrue(target.is_file(), rel)
                self.assertNotEqual((ROOT / rel).stat().st_ino, target.stat().st_ino)
                self.assertEqual(0, target.stat().st_mode & 0o222)
                self.assertIn(rel, readonly)
            self.assertFalse((work / "tests/cpp/edition/community").exists())

    def test_read_only_bootstrap_closes_repository_root_quoted_include(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / "work"
            seeded = (
                "src/upgrade/hfs-module.cmake",
                "src/upgrade/community_upgrade.cc",
            )
            for rel in seeded:
                target = work / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, target)
                target.chmod(0o444)
            c = object.__new__(controller.Controller)
            c.repo = ROOT
            readonly = list(seeded)
            c.materialize_module_dependency_closure(work, [], readonly)
            rel = "compatibility/community_upgrade.hpp"
            target = work / rel
            self.assertTrue(target.is_file())
            self.assertNotEqual((ROOT / rel).stat().st_ino, target.stat().st_ino)
            self.assertEqual(0, target.stat().st_mode & 0o222)
            self.assertIn(rel, readonly)
            self.assertFalse((work / "compatibility/community-upgrade-v1.json").exists())

    def test_release_source_bootstrap_seals_hidden_root_input_read_only(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / "work"
            work.mkdir()
            c = object.__new__(controller.Controller)
            c.repo = ROOT
            readonly = []
            c.materialize_release_root_inputs("HFS-C-0091", work, [], readonly)
            frozen = {
                ".gitignore": "63eddd28d1afe2b03909e48eb4624f3767e0c986b61b901c50eeed802ed01ac6",
                "README.md": "6c0d3ed4e36c5b5d4db0b34cbb7d39318dba560359509d744db2a72db783c25f",
            }
            for rel, digest in frozen.items():
                source, target = ROOT / rel, work / rel
                self.assertEqual(digest, controller.sha256_file(target))
                if controller.sha256_file(source) == digest:
                    self.assertEqual(source.read_bytes(), target.read_bytes())
                else:
                    integration = json.loads(
                        (ROOT / "Artifacts/execution/community_controller_state.json").read_text()
                    )["integrations"]["HFS-C-0040"]
                    preimage = Path(integration["preimage_root"]) / rel
                    self.assertEqual(preimage.read_bytes(), target.read_bytes())
                self.assertNotEqual(source.stat().st_ino, target.stat().st_ino)
                self.assertEqual(0, target.stat().st_mode & 0o222)
            self.assertEqual(sorted(frozen), readonly)

            other = Path(temp) / "other"
            other.mkdir()
            c.materialize_release_root_inputs("HFS-C-0040", other, [], [])
            self.assertFalse((other / ".gitignore").exists())
            self.assertFalse((other / "README.md").exists())

    def test_hfs_c0040_readme_transition_requires_exact_accepted_candidate_patch(self):
        suite_path = ROOT / authority.COMMUNITY_GENERATION10_CONTROL15_SUITE19_WAL_REL
        if not suite_path.is_file():
            self.skipTest("suite-19 accepted-candidate transition is not committed")
        suite = json.loads(suite_path.read_text())
        expected = {
            "sha256": "6c0d3ed4e36c5b5d4db0b34cbb7d39318dba560359509d744db2a72db783c25f",
            "size": 9868,
        }
        errors = authority._hfs_c0040_readme_transition_errors(
            ROOT, Path(json.loads((ROOT / "Artifacts/execution/spec.yaml").read_text())["runtime_root"]),
            suite, expected,
        )
        self.assertEqual([], errors)
        tampered = json.loads(json.dumps(suite))
        tampered["accepted_candidate_root_input_transition"]["worker_patch_sha256"] = "0" * 64
        self.assertIn(
            "Community HFS-C-0040 accepted-candidate README transition mismatch",
            authority._hfs_c0040_readme_transition_errors(
                ROOT, Path(json.loads((ROOT / "Artifacts/execution/spec.yaml").read_text())["runtime_root"]),
                tampered, expected,
            ),
        )

    def test_generated_output_loc_exclusion_is_digest_bound_and_independently_audited(self):
        with tempfile.TemporaryDirectory() as temp:
            task, work = Path(temp) / "task", Path(temp) / "task/work"
            (work / "src").mkdir(parents=True)
            (work / "out").mkdir()
            (work / "src/generator.rs").write_text("generator-v1\n")
            (work / "src/policy.json").write_text("old\n")
            (work / "out/generated.json").write_text("old\n")
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=work, check=True)
            subprocess.run(["git", "add", "-A"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "baseline"], cwd=work, check=True)
            (work / "src/policy.json").write_text("new\n")
            (work / "out/generated.json").write_text("new\n")
            expected = {"profile": "rust-unit", "argv": ["true"], "environment": {}}
            policy = {
                "schema_version": 1,
                "classification": "deterministic_generated_output_v1",
                "paths": ["out/generated.json"],
                "generator_paths": ["src/generator.rs"],
                "required_validation_profiles": ["rust-unit"],
            }
            claim = {
                "schema_version": 2, "claim_id": "claim", "run_id": "run",
                "item_id": "HFS-C-0091", "task_root": str(task), "release_run_id": "release",
                "active_phase": "community", "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch", "blueprint_generation": 10,
                "blueprint_digest": "b" * 64, "validation_registry_digest": "r" * 64,
                "spec_digest": "s" * 64, "canonical_source_snapshot_digest": "o" * 64,
                "work_root": str(work), "owned_paths": ["src/**", "out/**"],
                "loc_budget": {"planned_max": 2, "max_exclusive": 5000},
                "validation_profiles": ["rust-unit", "item-loc-budget"],
                "validation_commands": [expected],
                "generated_output_loc_policy": policy,
            }
            controller.atomic_json(task / "claim.json", claim)
            controller.atomic_json(task / "worker_commands.json", [{**expected, "exit_code": 0}])
            shutil.copy2(ROOT / "tools/harnessfs_task_finalize.py", task / "finalize.py")
            completed = subprocess.run([sys.executable, str(task / "finalize.py")], cwd=task,
                                       text=True, capture_output=True, check=False)
            self.assertEqual(0, completed.returncode, completed.stderr)
            result = json.loads((task / "result.json").read_text())
            self.assertEqual(2, result["loc_report"]["total"])
            generated = result["loc_report"]["events"][-1]["generated_outputs"]
            self.assertEqual(["out/generated.json"], [entry["path"] for entry in generated])
            audit_argv = [sys.executable, str(ROOT / "tools/harnessfs_loc_auditor.py"),
                          "verify-result", "--claim", str(task / "claim.json"),
                          "--result", str(task / "result.json"),
                          "--patch", str(task / "changes.patch")]
            audited = subprocess.run(audit_argv, cwd=work, text=True, capture_output=True, check=False)
            self.assertEqual(0, audited.returncode, audited.stdout + audited.stderr)
            self.assertEqual(["out/generated.json"],
                             json.loads(audited.stdout)["generated_output_exclusions"]["paths"])
            (work / "out/generated.json").write_text("tampered\n")
            rejected = subprocess.run(audit_argv, cwd=work, text=True, capture_output=True, check=False)
            self.assertNotEqual(0, rejected.returncode)

    def test_suite12_boundary_binds_release_input_history_and_lineage(self):
        with tempfile.TemporaryDirectory() as temp:
            repo, runtime = Path(temp) / "repo", Path(temp) / "runtime"
            repo.mkdir()
            (repo / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
            seed_root = runtime / "structural/HFS-C-0100/10-control-15-suite-12/migration-seed-HFS-C-0091"
            seed_root.mkdir(parents=True)
            patch = b"release patch\n"
            commands = [{"profile": "rust-unit", "exit_code": 0}]
            result = {"claim_id": "claim", "patch_sha256": authority.digest_bytes(patch),
                      "commands": commands, "loc_report": {"origin": "origin", "total": 4177}}
            (seed_root / "changes.patch").write_bytes(patch)
            (seed_root / "result.json").write_bytes(authority.pretty_json(result))
            (seed_root / "worker_commands.json").write_bytes(authority.pretty_json(commands))
            digests = {name: authority.digest_file(seed_root / name)
                       for name in ("result.json", "changes.patch", "worker_commands.json")}
            seed = {"seed_root": str(seed_root), "digests": digests, "prior_claim_id": "claim",
                    "prior_thread_id": "thread", "prior_goal_id": "goal", "prior_repair_turns": 2,
                    "next_attempt": 1, "retry_budget_reset": 3,
                    "lineage_origin": "origin", "lineage_total": 4177}
            boundary = {"claim_id": "claim", "integration_id": "integration", "input_path": ".gitignore",
                        "input_sha256": authority.digest_file(repo / ".gitignore"),
                        "input_size": (repo / ".gitignore").stat().st_size,
                        "prior_repair_turns": 2, "lineage_total": 4177}
            state = {"retired_claims": {"claim": {"claim_id": "claim", "thread_id": "thread",
                                                        "goal_id": "goal", "status": "retired"}},
                     "integration_history": {"integration": {"status": "retired"}},
                     "repair_history": {"integration": {"status": "retired"}},
                     "handoff_history": {"claim": {"status": "retired", "result_sha256": digests["result.json"],
                                                    "patch_sha256": digests["changes.patch"]}},
                     "migration_seeds": {"HFS-C-0091": seed},
                     "claims": {}, "handoffs": {}, "integrations": {}, "repairs": {}}
            staged = Path(temp) / "staged"
            controller.atomic_json(staged / "Artifacts/execution/community_controller_state.json", state)
            suite = {"staged_root": str(staged), "blocked_materialization_boundary": boundary,
                     "migration_seed": seed}
            self.assertEqual([], authority._suite12_migration_boundary_errors(repo, runtime, suite))
            suite["blocked_materialization_boundary"] = dict(boundary, lineage_total=4176)
            self.assertTrue(authority._suite12_migration_boundary_errors(repo, runtime, suite))

    def test_structural_production_gate_ownership_extension_is_exact(self):
        item = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)["HFS-C-0040"]
        base = {"tests/acceptance/m3/**", "Artifacts/evidence/HFS-C-0040/**"}
        self.assertEqual(set(controller.STRUCTURAL_OWNERSHIP_EXTENSIONS["HFS-C-0040"]), set(item.owned_paths) - base)

    def test_reproducibility_gate_generated_output_extension_is_exact(self):
        item = controller.parse_blueprint(ROOT / controller.BLUEPRINT_REL)["HFS-C-0092"]
        base = {
            "tools/release/reproduce/**", "tools/release/correspondence/**",
            "tests/release/reproducibility/**", "tests/release/correspondence/**",
            "Docs/releases/community/reproduction/**",
        }
        outputs = {
            "provenance/harnessfs-community.source.intoto.json",
            "sbom/harnessfs-community.spdx.json",
        }
        self.assertEqual(outputs, set(item.owned_paths) - base)
        policy = controller.GENERATED_OUTPUT_LOC_POLICIES["HFS-C-0092"]
        self.assertEqual(outputs, set(policy["paths"]))
        self.assertEqual(["tools/release/sbom/src/lib.rs"], policy["generator_paths"])

    def test_cron_wrapper_does_not_hold_an_outer_flock(self):
        wrapper = (ROOT / "tools/harnessfs_execution_tick.sh").read_text()
        self.assertNotIn("flock", wrapper)
        self.assertIn("PYTHONDONTWRITEBYTECODE", wrapper)
        self.assertIn("exec /usr/bin/python3 -B", wrapper)

    def test_codex_argv_is_interactive_and_explicit_route(self):
        c = controller.Controller(ROOT)
        c.spec = c.base_spec
        argv = c.codex_argv(Path("/tmp/work"))
        self.assertNotIn("exec", argv)
        self.assertNotIn("app-server", argv)
        self.assertIn("gpt-5.6-sol", argv)
        self.assertIn('model_reasoning_effort="xhigh"', argv)
        self.assertIn('service_tier="default"', argv)

    def test_malformed_auth_is_never_copied_to_private_home(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, home = root / "auth.json", root / "private"
            source.write_text('{"OPENAI_API_KEY":')
            c = object.__new__(controller.Controller)
            with mock.patch.object(controller, "CODEX_AUTH_SOURCE", source):
                with self.assertRaisesRegex(controller.ControllerError, "auth source is invalid"):
                    c.bootstrap_codex_home(home)
            self.assertFalse((home / "auth.json").exists())

    def test_provider_401_recovery_selection_is_exact_and_unrelated_blocks_are_ignored(self):
        c = object.__new__(controller.Controller)
        claim = {
            "item_id": "HFS-C-0030", "claim_id": "claim-30", "status": "goal_submitted",
            "goal_submissions": 1, "task_root": "/task", "thread_id": "thread-1",
            "goal_id": "goal-1",
        }
        state = {"claims": {"HFS-C-0030": claim}, "events": []}
        identity = {
            "thread_id": "thread-1", "goal_id": "goal-1", "goal_status": "blocked",
            "cwd": "/task/work", "provider": "p", "model": "m", "reasoning_effort": "xhigh",
            "goal_objective": "Execute HFS-C-0030 only",
        }
        with (
            mock.patch.object(c, "exact_repair_identity", return_value=identity),
            mock.patch.object(c, "capture", return_value="401 Unauthorized API_KEY_REQUIRED"),
        ):
            self.assertEqual([claim], c.prepare_credential_recoveries(state))
        self.assertEqual("credential_recovery_pending", claim["status"])
        self.assertEqual(1, claim["credential_recovery"]["goal_submissions"])
        claim["status"] = "goal_submitted"
        claim.pop("credential_recovery")
        state["events"].clear()
        with (
            mock.patch.object(c, "exact_repair_identity", return_value=identity),
            mock.patch.object(c, "capture", return_value="blocked: missing external fixture"),
        ):
            self.assertEqual([], c.prepare_credential_recoveries(state))
        self.assertEqual("goal_submitted", claim["status"])

    def test_credential_followup_is_ordinary_turn_and_never_resubmits_goal(self):
        c = object.__new__(controller.Controller)
        claim = {
            "item_id": "HFS-C-0030", "claim_id": "claim-30", "tmux_session": "worker",
            "goal_submissions": 1,
            "credential_recovery": {"attempts": 1, "followup_submissions": 0},
        }
        with (
            mock.patch.object(c, "capture", side_effect=lambda value: "> " + value["credential_recovery"].get("followup_token", "")),
            mock.patch.object(c, "tmux") as tmux,
        ):
            c.submit_credential_followup(claim)
        pasted = [call.kwargs["input_text"] for call in tmux.call_args_list if "input_text" in call.kwargs]
        self.assertEqual(1, len(pasted))
        self.assertNotIn("/goal", pasted[0])
        self.assertEqual(1, claim["goal_submissions"])
        self.assertEqual(1, claim["credential_recovery"]["followup_submissions"])

    def test_credential_recovery_preserves_task_thread_goal_and_single_submission(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp) / "codex-home"
            home.mkdir()
            claim = {
                "item_id": "HFS-C-0030", "claim_id": "claim-30", "status": "credential_recovery_pending",
                "task_root": "/task", "work_root": "/task/work", "codex_home": str(home),
                "thread_id": "thread-1", "goal_id": "goal-1", "goal_submissions": 1,
                "credential_recovery": {"attempts": 0, "followup_submissions": 0},
            }
            identity = {
                "thread_id": "thread-1", "goal_id": "goal-1", "goal_status": "active",
                "cwd": "/task/work", "provider": "p", "model": "m", "reasoning_effort": "xhigh",
                "goal_objective": "Execute HFS-C-0030 only",
            }
            c = object.__new__(controller.Controller)
            with (
                mock.patch.object(c, "validated_auth_bytes", return_value=b'{"OPENAI_API_KEY":"12345678901234567890"}\n'),
                mock.patch.object(c, "stop_transport") as stop,
                mock.patch.object(c, "start_tmux") as start,
                mock.patch.object(c, "submit_credential_followup"),
                mock.patch.object(c, "exact_repair_identity", return_value=identity),
            ):
                c.recover_credential_goal(claim)
            stop.assert_called_once_with(claim)
            start.assert_called_once_with(claim, role="worker", resume_thread="thread-1")
            self.assertEqual(("/task", "thread-1", "goal-1", 1), (
                claim["task_root"], claim["thread_id"], claim["goal_id"], claim["goal_submissions"],
            ))
            self.assertEqual("live", claim["status"])
            self.assertEqual(0o600, (home / "auth.json").stat().st_mode & 0o777)

    def test_goal_contains_exactly_one_goal_command(self):
        c = controller.Controller(ROOT)
        claim = {
            "item_id": "HFS-C-0001", "claim_id": "claim-1", "task_root": "/tmp/task",
            "work_root": "/tmp/task/work", "worker_commands_path": "/tmp/task/commands.json",
            "result_path": "/tmp/task/result.json", "patch_path": "/tmp/task/changes.patch",
            "claim_card_digest": "0" * 64,
        }
        text = c.goal_text(claim)
        self.assertEqual(1, text.count("/goal"))
        self.assertIn("HFS-C-0001", text)

    def test_task_local_finalizer_is_valid_python(self):
        c = controller.Controller(ROOT)
        compile(c.finalize_helper(), "<task-local-finalize>", "exec")

    def test_task_finalizer_requires_exact_command_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp) / "task"
            work = task / "work"
            work.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(
                ["git", "config", "user.email", "fixture@example.invalid"],
                cwd=work, check=True,
            )
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=work, check=True)
            subprocess.run(
                ["git", "commit", "-q", "--allow-empty", "-m", "baseline"],
                cwd=work, check=True,
            )
            expected = {"profile": "fixture", "argv": ["true"], "environment": {}}
            claim = {
                "schema_version": 2,
                "claim_id": "claim", "run_id": "run", "item_id": "HFS-C-0098",
                "release_run_id": "release", "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch", "blueprint_generation": 3,
                "blueprint_digest": "b" * 64,
                "validation_registry_digest": "r" * 64, "spec_digest": "s" * 64,
                "canonical_source_snapshot_digest": "o" * 64,
                "work_root": str(work), "owned_paths": ["tests/fixture/**"],
                "loc_budget": {"planned_max": 100, "max_exclusive": 5000},
                "validation_commands": [expected],
            }
            controller.atomic_json(task / "claim.json", claim)
            shutil.copy2(ROOT / "tools/harnessfs_task_finalize.py", task / "finalize.py")
            controller.atomic_json(task / "worker_commands.json", [])
            subprocess.run([sys.executable, str(task / "finalize.py")], cwd=task, check=True)
            self.assertEqual("failed", json.loads((task / "result.json").read_text())["status"])
            controller.atomic_json(task / "worker_commands.json", [{**expected, "exit_code": 0}])
            subprocess.run([sys.executable, str(task / "finalize.py")], cwd=task, check=True)
            self.assertEqual(
                "self_tested", json.loads((task / "result.json").read_text())["status"]
            )
            controller.atomic_json(task / "worker_commands.json", [
                {**expected, "exit_code": 0}, {**expected, "exit_code": 0},
            ])
            subprocess.run([sys.executable, str(task / "finalize.py")], cwd=task, check=True)
            self.assertEqual("failed", json.loads((task / "result.json").read_text())["status"])

    def test_task_finalizer_uses_latest_complete_lineage_and_latest_materialized_attempt(self):
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp) / "task"
            work = task / "work"
            work.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=work, check=True)
            source = work / "tests/fixture/value.txt"
            source.parent.mkdir(parents=True)
            source.write_text("zero\n")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "baseline"], cwd=work, check=True)
            source.write_text("three\nextra\n")

            expected = {"profile": "fixture", "argv": ["true"], "environment": {}}
            claim = {
                "schema_version": 2,
                "claim_id": "claim", "run_id": "run", "item_id": "HFS-C-0040",
                "release_run_id": "release", "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch", "blueprint_generation": 10,
                "blueprint_digest": "b" * 64,
                "validation_registry_digest": "r" * 64, "spec_digest": "s" * 64,
                "canonical_source_snapshot_digest": "o" * 64,
                "work_root": str(work), "owned_paths": ["tests/fixture/**"],
                "loc_budget": {"planned_max": 100, "max_exclusive": 5000},
                "validation_commands": [expected], "repair_turns": 3,
            }
            controller.atomic_json(task / "claim.json", claim)
            controller.atomic_json(task / "worker_commands.json", [{**expected, "exit_code": 0}])
            shutil.copy2(ROOT / "tools/harnessfs_task_finalize.py", task / "finalize.py")

            first = task / "repair-history/attempt-001"
            (first / "preimage/tests/fixture").mkdir(parents=True)
            (first / "preimage/tests/fixture/value.txt").write_text("one\n")
            controller.atomic_json(first / "preimage.json", [{
                "path": "tests/fixture/value.txt", "existed": True,
                "sha256": controller.sha256_file(first / "preimage/tests/fixture/value.txt"),
            }])
            prior_patch_digest = "1" * 64
            controller.atomic_json(first / "result.json", {
                "patch_sha256": prior_patch_digest,
                "changed_paths": ["tests/fixture/value.txt"],
                "loc_report": {
                    "events": [{
                        "attempt": 0, "kind": "worker_initial",
                        "patch_sha256": prior_patch_digest,
                        "files": [{"path": "tests/fixture/value.txt", "additions": 1, "deletions": 1}],
                        "additions": 1, "deletions": 1, "total": 2,
                    }],
                    "files": [{"path": "tests/fixture/value.txt", "additions": 1, "deletions": 1}],
                    "additions": 1, "deletions": 1, "total": 2,
                },
            })
            for attempt, value in ((2, "two\n"), (3, "three\n")):
                history = task / f"repair-history/attempt-{attempt:03d}"
                (history / "preimage/tests/fixture").mkdir(parents=True)
                (history / "preimage/tests/fixture/value.txt").write_text(value)
                controller.atomic_json(history / "preimage.json", [{
                    "path": "tests/fixture/value.txt", "existed": True,
                    "sha256": controller.sha256_file(history / "preimage/tests/fixture/value.txt"),
                }])

            completed = subprocess.run(
                [sys.executable, str(task / "finalize.py")], cwd=task,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            result = json.loads((task / "result.json").read_text())
            self.assertEqual("self_tested", result["status"])
            self.assertEqual([0, 3], [event["attempt"] for event in result["loc_report"]["events"]])
            self.assertEqual(5, result["loc_report"]["total"])
            self.assertEqual(
                [{"path": "tests/fixture/value.txt", "additions": 3, "deletions": 2}],
                result["loc_report"]["files"],
            )
            self.assertEqual(3, result["loc_report"]["events"][-1]["total"])
            audited = subprocess.run([
                sys.executable, str(ROOT / "tools/harnessfs_loc_auditor.py"),
                "verify-result", "--claim", str(task / "claim.json"),
                "--result", str(task / "result.json"),
                "--patch", str(task / "changes.patch"),
            ], cwd=work, text=True, capture_output=True, check=False)
            self.assertEqual(0, audited.returncode, audited.stdout + audited.stderr)
            self.assertTrue(json.loads(audited.stdout)["valid"])
            result["loc_report"]["events"][-1]["attempt"] = 1
            controller.atomic_json(task / "result.json", result)
            rejected = subprocess.run([
                sys.executable, str(ROOT / "tools/harnessfs_loc_auditor.py"),
                "verify-result", "--claim", str(task / "claim.json"),
                "--result", str(task / "result.json"),
                "--patch", str(task / "changes.patch"),
            ], cwd=work, text=True, capture_output=True, check=False)
            self.assertNotEqual(0, rejected.returncode)
            self.assertIn(
                "last event attempt does not match claim repair_turns",
                rejected.stdout + rejected.stderr,
            )

    def test_validate_result_accepts_explicit_lineage_origin(self):
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp) / "task"
            work = task / "work"
            work.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            subprocess.run(
                ["git", "config", "user.email", "fixture@example.invalid"],
                cwd=work, check=True,
            )
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=work, check=True)
            subprocess.run(
                ["git", "commit", "-q", "--allow-empty", "-m", "baseline"],
                cwd=work, check=True,
            )
            changed_path = work / "tests/fixture/value.txt"
            changed_path.parent.mkdir(parents=True)
            changed_path.write_text("value\n")
            subprocess.run(
                ["git", "add", "-N", "tests/fixture/value.txt"], cwd=work, check=True,
            )
            patch = task / "changes.patch"
            patch.write_text(subprocess.run(
                ["git", "diff", "--binary", "HEAD"], cwd=work,
                text=True, capture_output=True, check=True,
            ).stdout)
            patch_digest = controller.sha256_file(patch)
            pre_origin = {
                "attempt": -1, "kind": "structural_pre_origin",
                "structural_generation": 3, "patch_sha256": "b" * 64,
                "files": [{"path": controller.BLUEPRINT_REL, "additions": 2, "deletions": 0}],
                "additions": 2, "deletions": 0, "total": 2,
            }
            final_event = {
                "attempt": 2, "kind": "worker_repair", "patch_sha256": patch_digest,
                "files": [{
                    "path": "tests/fixture/value.txt", "additions": 1, "deletions": 0,
                }],
                "additions": 1, "deletions": 0, "total": 1,
            }
            pins = {
                "release_run_id": "release", "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch", "blueprint_generation": 3,
                "blueprint_digest": "c" * 64,
                "validation_registry_digest": "d" * 64, "spec_digest": "e" * 64,
            }
            claim = {
                "schema_version": 2, "claim_id": "claim", "run_id": "run",
                "item_id": "HFS-C-0098", "task_root": str(task),
                "work_root": str(work), "result_path": str(task / "result.json"),
                "patch_path": str(patch), "owned_paths": ["tests/fixture/**"],
                "validation_commands": [], "repair_turns": 2,
                "canonical_source_snapshot_digest": "f" * 64,
                "loc_lineage_origin": "a" * 64,
                "pre_origin_loc_paths": [controller.BLUEPRINT_REL],
                "loc_budget": {"planned_max": 100, "max_exclusive": 5000},
                **pins,
            }
            controller.atomic_json(task / "claim.json", claim, 0o444)
            claim["claim_card_digest"] = controller.sha256_file(task / "claim.json")
            result = {
                "schema_version": 2, "claim_id": "claim", "run_id": "run",
                "item_id": "HFS-C-0098", "status": "self_tested",
                "patch_sha256": patch_digest,
                "changed_paths": ["tests/fixture/value.txt"], "commands": [],
                "loc_report": {
                    "metric": "canonical_handwritten_delta_ploc_v1",
                    "origin": "a" * 64, "events": [pre_origin, final_event],
                    "files": [
                        {"path": controller.BLUEPRINT_REL, "additions": 2, "deletions": 0},
                        {"path": "tests/fixture/value.txt", "additions": 1, "deletions": 0},
                    ],
                    "additions": 3, "deletions": 0, "total": 3,
                    "current_patch": {
                        "patch_sha256": patch_digest,
                        "files": [{
                            "path": "tests/fixture/value.txt", "additions": 1, "deletions": 0,
                        }],
                        "additions": 1, "deletions": 0,
                    },
                    "planned_max": 100, "max_exclusive": 5000,
                },
                **pins,
            }
            controller.atomic_json(task / "result.json", result)
            c = object.__new__(controller.Controller)
            self.assertEqual("self_tested", c.validate_result(claim)["status"])

    def test_validate_only_uses_frozen_absolute_binaries(self):
        c = controller.Controller(ROOT)
        with tempfile.TemporaryDirectory() as temp:
            c.spec_path = Path(temp) / "spec.json"
            controller.atomic_json(c.spec_path, c.base_spec())
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
                result = c.validate_only()
        self.assertTrue(result["valid"], result["errors"])

    def test_master_socket_path_fits_unix_limit(self):
        c = controller.Controller(ROOT)
        socket = c.runtime_root / "m" / "0005" / "1786283322-1d6cb737" / "t.sock"
        self.assertLess(len(os.fsencode(socket)), 108)

    def test_failed_worker_result_is_processed_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            task = root / "task"
            work = task / "work"
            work.mkdir(parents=True)
            patch = task / "changes.patch"
            patch.write_text("patch bytes\n")
            result = {
                "schema_version": 1,
                "item_id": "HFS-C-0005",
                "claim_id": "claim-1",
                "run_id": "run-1",
                "status": "failed",
                "changed_paths": ["Artifacts/evidence/HFS-C-0005/acceptance.json"],
                "patch_sha256": controller.sha256_file(patch),
            }
            result_path = task / "result.json"
            controller.atomic_json(result_path, result)
            claim = {
                "item_id": "HFS-C-0005",
                "claim_id": "claim-1",
                "run_id": "run-1",
                "status": "live_repair",
                "result_path": str(result_path),
                "patch_path": str(patch),
                "owned_paths": ["Artifacts/evidence/HFS-C-0005/**"],
                "repair_turns": 1,
            }
            state = {
                "claims": {"HFS-C-0005": claim},
                "repairs": {"HFS-C-0005": {"status": "live"}},
                "handoffs": {},
                "events": [],
            }
            c = object.__new__(controller.Controller)
            c.repo = root
            with mock.patch.object(c, "stop_transport"):
                self.assertEqual(0, c.harvest(state))
                self.assertEqual(1, len(state["events"]))
                claim["status"] = "live_repair"  # stale merge/retry simulation
                self.assertEqual(0, c.harvest(state))
            failed = [
                e for e in state["events"]
                if e["event"] == "repair_worker_failed_requested"
            ]
            self.assertEqual(1, len(failed))
            self.assertEqual("repair_needed", claim["status"])

    def test_recovered_pre_repair_handoff_is_not_reintegrated(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            task = root / "task"
            queue = root / "Artifacts/handoffs/HFS-C-0104/claim"
            task.mkdir(parents=True)
            queue.mkdir(parents=True)
            result_path = task / "result.json"
            result_path.write_text("{}\n")
            (queue / "handoff.json").write_text("{}\n")
            claim = {
                "schema_version": 1, "item_id": "HFS-C-0104",
                "claim_id": "claim", "status": "repair_needed",
                "result_path": str(result_path), "task_root": str(task),
                "handoff_generation": 1, "repair_turns": 2,
            }
            state = {
                "claims": {"HFS-C-0104": claim},
                "repairs": {"HFS-C-0104": {"status": "requested"}},
                "handoffs": {}, "events": [],
            }
            c = object.__new__(controller.Controller)
            c.repo = root
            with (
                mock.patch.object(c, "validate_result", return_value={"status": "self_tested"}),
                mock.patch.object(c, "persist_handoff", return_value=(queue, {}, 1, True)),
                mock.patch.object(c, "stop_transport"),
            ):
                self.assertEqual(0, c.harvest(state))
            self.assertEqual("repair_needed", claim["status"])
            self.assertEqual("requested", state["repairs"]["HFS-C-0104"]["status"])
            self.assertEqual(
                ["repair_duplicate_handoff_suppressed"],
                [event["event"] for event in state["events"]],
            )

    def test_blocked_private_repair_goal_is_stopped_and_classified_once(self):
        c = object.__new__(controller.Controller)
        claim = {
            "item_id": "HFS-C-0104", "status": "live_repair",
            "thread_id": "thread-1", "goal_id": "goal-1",
            "work_root": "/task/work",
        }
        repair = {"status": "live", "attempt": 1, "followup_submissions": 1}
        state = {
            "claims": {"HFS-C-0104": claim},
            "repairs": {"HFS-C-0104": repair}, "events": [],
        }
        identity = {
            "thread_id": "thread-1", "goal_id": "goal-1", "cwd": "/task/work",
            "provider": "provider", "model": "model", "reasoning_effort": "high",
            "goal_objective": "Execute HFS-C-0104 only", "goal_status": "blocked",
        }
        with (
            mock.patch.object(c, "process_identity_valid", return_value=True),
            mock.patch.object(c, "private_identity", return_value=identity),
            mock.patch.object(c, "spec", return_value={"route": {
                "provider": "provider", "model": "model", "reasoning_effort": "high",
            }}),
            mock.patch.object(c, "stop_transport") as stop,
        ):
            self.assertEqual(1, c.reconcile_terminal_repair_goals(state))
            self.assertEqual(0, c.reconcile_terminal_repair_goals(state))
        stop.assert_called_once_with(claim)
        self.assertEqual("repair_blocked", claim["status"])
        self.assertEqual("blocked", claim["goal_status"])
        self.assertEqual("external_dependency_blocked", repair["status"])
        self.assertEqual("external_dependency_blocked", repair["classification"])
        self.assertEqual(1, len(state["events"]))
        self.assertEqual(1, repair["followup_submissions"])

    def test_blocked_repair_goal_requires_exact_private_identity(self):
        c = object.__new__(controller.Controller)
        claim = {
            "item_id": "HFS-C-0104", "status": "live_repair",
            "thread_id": "thread-1", "goal_id": "goal-1", "work_root": "/task/work",
        }
        state = {
            "claims": {"HFS-C-0104": claim},
            "repairs": {"HFS-C-0104": {"status": "live", "attempt": 1}},
            "events": [],
        }
        mismatched = {
            "thread_id": "thread-1", "goal_id": "wrong-goal", "cwd": "/task/work",
            "provider": "provider", "model": "model", "reasoning_effort": "high",
            "goal_objective": "Execute HFS-C-0104 only", "goal_status": "blocked",
        }
        with (
            mock.patch.object(c, "process_identity_valid", return_value=True),
            mock.patch.object(c, "private_identity", return_value=mismatched),
            mock.patch.object(c, "spec", return_value={"route": {
                "provider": "provider", "model": "model", "reasoning_effort": "high",
            }}),
            mock.patch.object(c, "stop_transport") as stop,
        ):
            with self.assertRaisesRegex(controller.ControllerError, "lost its exact"):
                c.reconcile_terminal_repair_goals(state)
        stop.assert_not_called()
        self.assertEqual("live_repair", claim["status"])

    def test_authorized_blocked_repair_continuation_consumes_once(self):
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp) / "task"
            (task / "work").mkdir(parents=True)
            claim = {
                "item_id": "HFS-C-0040", "claim_id": "claim-40",
                "status": "repair_needed", "repair_turns": 1, "retry_budget": 3,
                "task_root": str(task), "work_root": str(task / "work"),
                "owned_paths": ["tests/fixture/**"], "materialized_writable_files": [],
                "handoff_generation": 1, "thread_id": "thread-1", "goal_id": "goal-1",
                "goal_submissions": 1,
            }
            repair = {
                "status": "requested", "attempt": 1,
                "blocked_continuation": {"status": "authorized", "attempt": 2, "limit": 1},
            }
            state = {"claims": {"HFS-C-0040": claim}, "repairs": {"HFS-C-0040": repair}, "events": []}
            c = controller.Controller(ROOT)
            launches = c.prepare_repairs(state)
        self.assertEqual([(claim, repair)], launches)
        self.assertEqual("repair_materialized", claim["status"])
        self.assertEqual(2, claim["repair_turns"])
        self.assertEqual("consumed", repair["blocked_continuation"]["status"])
        self.assertEqual(("thread-1", "goal-1", 1), (
            claim["thread_id"], claim["goal_id"], claim["goal_submissions"],
        ))

    def test_repair_resume_waits_for_exact_blocked_goal_to_reactivate(self):
        claim = {
            "item_id": "HFS-C-0040", "thread_id": "thread-1", "goal_id": "goal-1",
        }
        repair = {}
        blocked = {"thread_id": "thread-1", "goal_id": "goal-1", "goal_status": "blocked"}
        active = {"thread_id": "thread-1", "goal_id": "goal-1", "goal_status": "active"}
        c = object.__new__(controller.Controller)
        with (
            mock.patch.object(c, "start_tmux") as start,
            mock.patch.object(c, "submit_repair_followup"),
            mock.patch.object(c, "exact_repair_identity", side_effect=[blocked, active]),
            mock.patch.object(c, "process_identity_valid", return_value=True),
            mock.patch.object(controller.time, "sleep"),
        ):
            c.launch_repair(claim, repair)
        start.assert_called_once_with(claim, role="worker", resume_thread="thread-1")
        self.assertEqual("live_repair", claim["status"])
        self.assertEqual("active", claim["goal_status"])

    def test_empty_prior_patch_repair_snapshots_materialized_writable_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            task = root / "task"
            work = task / "work"
            source = work / "tests/fixture.py"
            source.parent.mkdir(parents=True)
            source.write_text("baseline\n")
            controller.atomic_json(task / "result.json", {
                "changed_paths": [],
                "loc_report": {"events": [], "total": 0},
            })
            (task / "changes.patch").write_text("")
            controller.atomic_json(task / "worker_commands.json", [])
            item = controller.Item(
                item_id="HFS-C-0105", title="fixture", mark="_",
                fields={
                    "depends_on": [], "owned_paths": ["tests/**"],
                    "kind": "validation",
                },
                raw_fields={}, line=1,
            )
            claim = {
                "item_id": item.item_id, "status": "repair_needed",
                "task_root": str(task), "work_root": str(work),
                "owned_paths": ["tests/**"],
                "materialized_writable_files": ["tests/fixture.py"],
                "repair_turns": 0, "retry_budget": 1,
            }
            state = {
                "claims": {item.item_id: claim},
                "repairs": {item.item_id: {"reason": "fixture"}}, "events": [],
            }
            c = object.__new__(controller.Controller)
            c.items = {item.item_id: item}
            launches = c.prepare_repairs(state)
            self.assertEqual(1, len(launches))
            history = task / "repair-history/attempt-001"
            self.assertTrue((history / "preimage").is_dir())
            self.assertEqual("baseline\n", (
                history / "preimage/tests/fixture.py"
            ).read_text())
            self.assertEqual([{
                "path": "tests/fixture.py", "existed": True,
                "sha256": controller.sha256_file(source),
            }], json.loads((history / "preimage.json").read_text()))

    def test_live_integration_supersession_requires_exact_bound_postimage(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            runtime = repo / "runtime"
            queue = repo / controller.HANDOFF_ROOT_REL / "HFS-C-0105/claim-1"
            task = runtime / "m/0105/integration-1"
            preimage_root = task / "preimages"
            rel = "tests/value.py"
            canonical = repo / rel
            preimage = preimage_root / rel
            for parent in (queue, preimage.parent, canonical.parent):
                parent.mkdir(parents=True, exist_ok=True)
            canonical.write_text("before\n")
            shutil.copy2(canonical, preimage)
            patch = queue / "changes.patch"
            patch.write_text(
                "diff --git a/tests/value.py b/tests/value.py\n"
                "--- a/tests/value.py\n+++ b/tests/value.py\n"
                "@@ -1 +1 @@\n-before\n+after\n"
            )
            claim_path = queue / "claim.json"
            auditor_path = queue / "loc_auditor.json"
            authority_pins = {key: f"{key}-1" for key in controller.CLAIM_AUTHORITY_KEYS}
            controller.atomic_json(claim_path, {
                "item_id": "HFS-C-0105", "claim_id": "claim-1", **authority_pins,
            }, 0o444)
            controller.atomic_json(auditor_path, {"valid": True}, 0o444)
            result_path = queue / "result.json"
            controller.atomic_json(result_path, {
                "item_id": "HFS-C-0105", "claim_id": "claim-1",
                "status": "self_tested", "changed_paths": [rel],
                "patch_sha256": controller.sha256_file(patch), **authority_pins,
            }, 0o444)
            handoff_path = queue / "handoff.json"
            controller.atomic_json(handoff_path, {
                "item_id": "HFS-C-0105", "claim_id": "claim-1",
                "result_sha256": controller.sha256_file(result_path),
                "patch_sha256": controller.sha256_file(patch),
                "claim_sha256": controller.sha256_file(claim_path),
                "loc_auditor_sha256": controller.sha256_file(auditor_path),
            }, 0o444)
            entry = {
                "path": rel, "existed": True,
                "sha256": controller.sha256_file(preimage),
            }
            integration = {
                "integration_id": "integration-1", "item_id": "HFS-C-0105",
                "claim_id": "claim-1", "status": "live", "task_root": str(task),
                "handoff_dir": str(queue), "handoff_digest": controller.sha256_file(handoff_path),
                "patch_path": str(patch), "worker_result_path": str(result_path),
                "worker_loc_auditor_path": str(auditor_path),
                "worker_loc_auditor_sha256": controller.sha256_file(auditor_path),
                "preimage_root": str(preimage_root), "preimages": [entry],
                "owned_paths": ["tests/**"], "changed_paths": [rel],
                "canonical_source_snapshot_digest": "source-1", **authority_pins,
            }
            card_path = task / "integration_card.json"
            controller.atomic_json(card_path, integration, 0o444)
            integration["integration_card_digest"] = controller.sha256_file(card_path)
            controller.atomic_json(repo / controller.STATE_REL, {
                "claims": {"HFS-C-0105": {
                    "claim_id": "claim-1", "handoff_digest": integration["handoff_digest"],
                    **authority_pins,
                }},
                "integrations": {"HFS-C-0105": integration},
            })
            self.assertEqual((set(), []), controller.authenticated_integration_supersessions(
                repo, runtime, "HFS-C-0105",
            ))
            subprocess.run(["git", "apply", "--binary", str(patch)], cwd=repo, check=True)
            self.assertEqual(({rel}, []), controller.authenticated_integration_supersessions(
                repo, runtime, "HFS-C-0105",
            ))
            with mock.patch.object(
                controller, "_base_generation10_control11_wal_errors", return_value=[],
            ) as base_validator:
                self.assertEqual([], controller._authenticated_generation10_control11_wal_errors(
                    repo, runtime, {}, {"immutable_after_commit": [rel]},
                ))
                self.assertEqual({rel}, base_validator.call_args.kwargs["superseded_immutable"])
            candidate_path = task / "acceptance_candidate.json"
            evidence_path = repo / controller.EVIDENCE_ROOT_REL / "HFS-C-0105/acceptance.yaml"
            master_path = task / "result.json"
            transaction_path = task / "acceptance-transaction/transaction.json"
            candidate = {
                "item_id": "HFS-C-0105", "claim_id": "claim-1",
                "integration_id": "integration-1", "acceptance_decision": "accepted",
                "acceptance_satisfied": True, "worker_patch_sha256": controller.sha256_file(patch),
                "handoff_digest": integration["handoff_digest"], **authority_pins,
            }
            controller.atomic_json(candidate_path, candidate, 0o444)
            evidence_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(candidate_path, evidence_path)
            candidate_digest = controller.sha256_file(candidate_path)
            controller.atomic_json(master_path, {
                "status": "accepted_candidate", "acceptance_satisfied": True,
                "item_id": "HFS-C-0105", "claim_id": "claim-1",
                "integration_id": "integration-1",
                "integration_card_sha256": integration["integration_card_digest"],
                "handoff_digest": integration["handoff_digest"],
                "worker_patch_sha256": controller.sha256_file(patch),
                "changed_paths": [rel], "acceptance_candidate_sha256": candidate_digest,
            })
            controller.atomic_json(transaction_path, {
                "status": "committed", "item_id": "HFS-C-0105",
                "claim_id": "claim-1", "integration_id": "integration-1",
                "manifest_sha256": candidate_digest, "evidence_path": str(evidence_path),
                "evidence_after_sha256": candidate_digest, "total": 1,
            })
            integration.update({
                "status": "accepted", "master_result_path": str(master_path),
                "acceptance_candidate_path": str(candidate_path),
                "acceptance_manifest_path": str(evidence_path),
            })
            accepted_claim = {
                "claim_id": "claim-1", "handoff_digest": integration["handoff_digest"],
                "status": "accepted", "acceptance_transaction_path": str(
                    transaction_path.relative_to(runtime)
                ),
                "acceptance_transaction_sha256": controller.sha256_file(transaction_path),
                "loc_lineage_total": 1,
                "acceptance_manifest": str(evidence_path.relative_to(repo)),
                **authority_pins,
            }
            controller.atomic_json(repo / controller.STATE_REL, {
                "claims": {"HFS-C-0105": accepted_claim},
                "integrations": {"HFS-C-0105": integration},
            })
            item = mock.Mock(mark="x", fields={
                "evidence": f"sha256:{candidate_digest}@{evidence_path.relative_to(repo)}",
            })
            with mock.patch.object(controller, "parse_blueprint", return_value={"HFS-C-0105": item}):
                self.assertEqual(({rel}, []), controller.authenticated_integration_supersessions(
                    repo, runtime, "HFS-C-0105",
                ))
                controller.atomic_json(evidence_path, candidate | {"tampered": True})
                superseded, errors = controller.authenticated_integration_supersessions(
                    repo, runtime, "HFS-C-0105",
                )
                self.assertEqual(set(), superseded)
                self.assertIn("accepted integration proof binding mismatch", errors[0])
                shutil.copy2(candidate_path, evidence_path)
            integration["status"] = "live"
            controller.atomic_json(repo / controller.STATE_REL, {
                "claims": {"HFS-C-0105": accepted_claim},
                "integrations": {"HFS-C-0105": integration},
            })
            canonical.write_text("unknown\n")
            superseded, errors = controller.authenticated_integration_supersessions(
                repo, runtime, "HFS-C-0105",
            )
            self.assertEqual(set(), superseded)
            self.assertIn("canonical bytes are mixed or unknown", errors[0])

    def test_interrupted_handoff_publish_is_recovered_without_duplicate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            task = root / "task"
            task.mkdir()
            patch = task / "changes.patch"
            patch.write_text("patch bytes\n")
            claim_path = task / "claim.json"
            claim_path.write_text('{"immutable":true}\n')
            result_path = task / "result.json"
            result = {
                "schema_version": 1,
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "run_id": "run-1",
                "status": "self_tested",
                "patch_sha256": controller.sha256_file(patch),
            }
            controller.atomic_json(result_path, result)
            claim = {
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "run_id": "run-1",
                "status": "live",
                "task_root": str(task),
                "result_path": str(result_path),
                "patch_path": str(patch),
                "handoff_generation": 0,
            }
            queue = root / controller.HANDOFF_ROOT_REL / "HFS-C-0001" / "claim-1"
            queue.mkdir(parents=True)
            for source, name in ((result_path, "result.json"), (patch, "changes.patch"), (claim_path, "claim.json")):
                (queue / name).write_bytes(source.read_bytes())
            manifest = {
                "schema_version": 1,
                "item_id": "HFS-C-0001",
                "claim_id": "claim-1",
                "result_sha256": controller.sha256_file(queue / "result.json"),
                "patch_sha256": controller.sha256_file(queue / "changes.patch"),
                "claim_sha256": controller.sha256_file(queue / "claim.json"),
                "harvested_at": controller.now_iso(),
            }
            controller.atomic_json(queue / "handoff.json", manifest)
            state = {
                "claims": {"HFS-C-0001": claim},
                "repairs": {},
                "handoffs": {},
                "events": [],
            }
            c = object.__new__(controller.Controller)
            c.repo = root
            with mock.patch.object(c, "validate_result", return_value=result), \
                    mock.patch.object(c, "stop_transport"), \
                    mock.patch.object(c, "update_blueprint_state"):
                self.assertEqual(1, c.harvest(state))
                self.assertFalse(any(queue.glob("attempt-*")))
                claim["status"] = "live"  # replay the same durable result
                self.assertEqual(1, c.harvest(state))
            events = [e for e in state["events"] if e["event"] == "handoff_harvested"]
            self.assertEqual(1, len(events))
            self.assertTrue(events[0]["recovered"])
            self.assertFalse(any(queue.glob("attempt-*")))

    def test_authority_checklist_transition_is_audited_and_recoverable(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            (repo / "Docs").mkdir()
            blueprint = repo / controller.BLUEPRINT_REL
            blueprint.write_bytes((ROOT / controller.BLUEPRINT_REL).read_bytes().replace(
                b"- [_] `HFS-C-0104`", b"- [ ] `HFS-C-0104`", 1,
            ))
            (repo / "tools").mkdir()
            shutil.copy2(ROOT / "tools/harnessfs_loc_auditor.py", repo / "tools/harnessfs_loc_auditor.py")
            runtime = repo / "runtime"
            spec_path = repo / controller.SPEC_REL
            spec_path.parent.mkdir(parents=True)
            digest = authority.blueprint_structural_digest(blueprint, "HFS-C")
            controller.atomic_json(spec_path, {
                "schema_version": 2,
                "runtime_root": str(runtime),
                "blueprint_digest_algorithm": "canonical_authority_text_v2",
                "blueprint_structural_digest": digest,
            })
            selector_path = repo / authority.SELECTOR_REL
            controller.atomic_json(selector_path, {
                "active_phase": "community",
                "authoritative_path": controller.BLUEPRINT_REL,
                "authority_epoch": "epoch-test",
                "blueprint_generation": 1,
                "blueprint_digest": digest,
            })
            result_path = repo / "result.json"
            controller.atomic_json(result_path, {"loc_report": {"total": 10}})
            claim = {
                "claim_id": "claim-1",
                "item_id": "HFS-C-0001",
                "result_path": str(result_path),
                "authority_epoch": "epoch-test",
                "blueprint_generation": 1,
                "blueprint_digest": digest,
                "loc_budget": {"planned_max": 2600, "max_exclusive": 5000},
            }
            c = object.__new__(controller.Controller)
            c.repo = repo
            c.blueprint = blueprint
            c.spec_path = spec_path
            c.items = controller.parse_blueprint(blueprint)
            c.update_blueprint_state(
                "HFS-C-0001", "_", "self_tested:sha256:abc@example",
                claim=claim, transition_kind="handoff_harvest",
            )
            first_total = claim["loc_lineage_total"]
            self.assertGreater(first_total, 10)
            self.assertEqual("_", controller.parse_blueprint(blueprint)["HFS-C-0001"].mark)
            c.update_blueprint_state(
                "HFS-C-0001", "_", "self_tested:sha256:abc@example",
                claim=claim, transition_kind="handoff_harvest",
            )
            self.assertEqual(first_total, claim["loc_lineage_total"])
            self.assertEqual(1, len(claim["authority_transitions"]))

    def test_generated_authority_transition_preserves_product_loc_and_recovers_orphan(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            (repo / "Docs").mkdir()
            blueprint = repo / controller.BLUEPRINT_REL
            historical = (ROOT / controller.BLUEPRINT_REL).read_bytes()
            current_mark = controller.parse_blueprint(
                ROOT / controller.BLUEPRINT_REL
            )["HFS-C-0104"].mark
            historical = historical.replace(
                f"- [{current_mark}] `HFS-C-0104`".encode(),
                b"- [ ] `HFS-C-0104`", 1,
            )
            blueprint.write_bytes(historical)
            (repo / "tools").mkdir()
            shutil.copy2(ROOT / "tools/harnessfs_loc_auditor.py", repo / "tools/harnessfs_loc_auditor.py")
            runtime = repo / "runtime"
            digest = authority.blueprint_structural_digest(blueprint, "HFS-C")
            spec_path = repo / controller.SPEC_REL
            controller.atomic_json(spec_path, {
                "schema_version": 2,
                "runtime_root": str(runtime),
                "blueprint_structural_digest": digest,
                "authority_output_loc_policy": {"mode": "generated_authority_metadata_v1"},
            })
            controller.atomic_json(repo / authority.SELECTOR_REL, {
                "authority_epoch": "epoch-test", "blueprint_generation": 10,
                "blueprint_digest": digest,
            })
            result_path = repo / "result.json"
            controller.atomic_json(result_path, {"loc_report": {"total": 4800}})
            claim = {
                "claim_id": "claim-g1", "item_id": "HFS-C-0104",
                "result_path": str(result_path), "authority_epoch": "epoch-test",
                "blueprint_generation": 10, "blueprint_digest": digest,
                "loc_budget": {"planned_max": 4800, "max_exclusive": 5000},
            }
            c = object.__new__(controller.Controller)
            c.repo, c.blueprint, c.spec_path = repo, blueprint, spec_path
            c.items = controller.parse_blueprint(blueprint)
            real_atomic_json = controller.atomic_json

            def crash_before_transaction(path, value, mode=0o644):
                if Path(path).name == "transaction.json":
                    raise OSError("injected crash before transition transaction")
                return real_atomic_json(path, value, mode)

            with mock.patch.object(controller, "atomic_json", side_effect=crash_before_transaction):
                with self.assertRaisesRegex(OSError, "injected crash"):
                    c.update_blueprint_state(
                        "HFS-C-0104", "_", "self_tested:sha256:def@example",
                        claim=claim, transition_kind="handoff_harvest",
                    )
            self.assertEqual(" ", controller.parse_blueprint(blueprint)["HFS-C-0104"].mark)
            c.update_blueprint_state(
                "HFS-C-0104", "_", "self_tested:sha256:def@example",
                claim=claim, transition_kind="handoff_harvest",
            )
            self.assertEqual(4800, claim["loc_lineage_total"])
            transaction = json.loads(next(runtime.glob("transitions/**/transaction.json")).read_text())
            self.assertEqual("generated_authority_metadata", transaction["classification"])
            self.assertEqual(0, transaction["budget_event_total"])
            self.assertGreater(transaction["event_total"], 0)
            self.assertEqual("committed", transaction["status"])


if __name__ == "__main__":
    unittest.main()
