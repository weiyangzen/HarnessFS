import unittest
import itertools
import math
import random

from tools.hfs_plan import (
    SMALL_NODE_POLICIES,
    _device_failure_capacity_bound,
    _max_shard_volume,
    _repair_capacity_bound,
    edition_for_nodes,
    make_plan,
    parse_capacities,
    policies_for_nodes,
)


class PolicyTests(unittest.TestCase):
    def test_every_layout_fits_and_has_parity(self):
        for nodes, policies in SMALL_NODE_POLICIES.items():
            for k, m in policies.values():
                self.assertLessEqual(k + m, nodes)
                self.assertGreaterEqual(m, 1)

    def test_edition_boundary_is_fixed(self):
        for nodes in range(2, 5):
            self.assertEqual(edition_for_nodes(nodes), "Community")
            self.assertFalse(make_plan(nodes, nodes * 7, "raid5").enterprise_license_required)
        for nodes in (5, 8, 9, 64, 1000):
            self.assertEqual(edition_for_nodes(nodes), "Enterprise")
            self.assertTrue(make_plan(nodes, nodes * 7, "raid5").enterprise_license_required)
        self.assertEqual(policies_for_nodes(9)["raid6"], (4, 2))

    def test_capacity_scales_for_arbitrary_equal_disk_size(self):
        small = make_plan(6, 18, "raid6")
        large = make_plan(6, 18_000, "raid6")
        self.assertAlmostEqual(
            large.cold_nominal_logical_tb,
            small.cold_nominal_logical_tb * 1000,
        )
        self.assertAlmostEqual(
            large.hot_nominal_logical_tb,
            small.hot_nominal_logical_tb * 1000,
        )

    def test_waterfill_handles_extreme_capacity_skew(self):
        self.assertAlmostEqual(
            _max_shard_volume((1e-9, 1e9), 2),
            1e-9,
            delta=1e-12,
        )
        self.assertAlmostEqual(
            _max_shard_volume((0.16720935466494452, 3351.697758985128), 2),
            0.16720935466494452,
            places=12,
        )
        skewed = (
            840981048.466581,
            13060.100766213416,
            18420074.723866954,
            2.377580851332076e-09,
            46.38055279836031,
            1.9891464102896393e-08,
        )
        self.assertAlmostEqual(
            _max_shard_volume(skewed, 6),
            min(skewed),
            delta=min(skewed) * 1e-12,
        )

    def test_arbitrary_storage_node_count_keeps_bounded_width(self):
        for nodes in (9, 64, 1000):
            plan = make_plan(nodes, nodes * 15.36, "raid6", repair_headroom=2)
            self.assertEqual(plan.edition, "Enterprise")
            self.assertEqual((plan.k, plan.m, plan.stripe_width), (4, 2, 6))
            self.assertEqual(plan.unused_failure_domains, nodes - 6)
            self.assertIsNotNone(plan.cold_repair_bound_after_two_hosts_tb)

    def test_raid5_six_node_capacity_endpoints(self):
        plan = make_plan(6, 18, "raid5")
        self.assertEqual((plan.k, plan.m), (4, 1))
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 14.4)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 11.52)
        self.assertEqual(plan.hot_format, "REP2")
        self.assertAlmostEqual(plan.hot_nominal_logical_tb, 9.0)
        self.assertEqual(plan.unused_failure_domains, 1)
        self.assertEqual(plan.edition, "Enterprise")

    def test_raid6_six_node_capacity_endpoints(self):
        plan = make_plan(6, 18, "raid6")
        self.assertEqual((plan.k, plan.m), (4, 2))
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 12.0)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 9.6)
        self.assertEqual(plan.hot_format, "REP3")
        self.assertAlmostEqual(plan.hot_nominal_logical_tb, 6.0)
        self.assertEqual(plan.unused_failure_domains, 0)
        self.assertEqual(plan.metadata_voters, 5)
        self.assertEqual(plan.metadata_voter_failures_tolerated, 2)

    def test_raid6_with_one_repair_domain(self):
        plan = make_plan(6, 18, "raid6", repair_headroom=1)
        self.assertEqual((plan.k, plan.m), (3, 2))
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 10.8)
        self.assertAlmostEqual(plan.cold_repair_bound_after_one_host_tb or 0, 9.0)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 8.64)
        self.assertEqual(plan.unused_failure_domains, 1)

    def test_raid6_two_failure_repair_plan(self):
        plan = make_plan(6, 18, "raid6", repair_headroom=2)
        self.assertEqual((plan.k, plan.m, plan.unused_failure_domains), (2, 2, 2))
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 9.0)
        self.assertAlmostEqual(plan.cold_repair_bound_after_two_hosts_tb or 0, 6.0)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 6.0)
        self.assertAlmostEqual(plan.cold_planned_physical_tb, 12.0)
        self.assertAlmostEqual(plan.total_unallocated_raw_fraction, 1 / 3)
        self.assertAlmostEqual(plan.coldify_extra_raw_per_logical, 2.0)
        self.assertAlmostEqual(plan.coldify_peak_raw_per_logical, 5.0)

    def test_raid5_cannot_claim_two_simultaneous_failures(self):
        with self.assertRaisesRegex(ValueError, "exceeds data failure tolerance"):
            make_plan(8, 24, "raid5", repair_headroom=2)
        self.assertIsNone(
            make_plan(8, 24, "raid5").cold_repair_bound_after_two_hosts_tb
        )

    def test_heterogeneous_nodes_report_stranded_capacity(self):
        plan = make_plan(
            4,
            None,
            "raid5",
            node_capacities_tb=(2.0, 2.0, 2.0, 8.0),
        )
        self.assertEqual((plan.k, plan.m), (3, 1))
        self.assertAlmostEqual(plan.cold_balanced_physical_tb, 8.0)
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 6.0)
        self.assertAlmostEqual(plan.cold_stranded_raw_tb, 6.0)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 4.8)

    def test_multi_device_boundaries_are_preserved(self):
        plan = make_plan(
            4,
            None,
            "raid5",
            node_devices_tb=((4.0,), (4.0, 4.0), (4.0,), (4.0, 4.0)),
        )
        self.assertEqual(plan.node_capacities_tb, (4.0, 8.0, 4.0, 8.0))
        self.assertEqual(plan.node_devices_tb[1], (4.0, 4.0))
        self.assertAlmostEqual(plan.cold_stranded_raw_tb, 8.0)
        self.assertAlmostEqual(plan.cold_nominal_logical_tb, 12.0)
        self.assertIsNone(plan.cold_post_device_loss_capacity_upper_bound_tb)
        self.assertFalse(plan.cold_plan_fits_post_device_loss_bound)

    def test_device_loss_bound_does_not_silently_claim_self_heal(self):
        plan = make_plan(
            3,
            None,
            "raid5",
            node_devices_tb=((1.0, 1.0), (1.0, 1.0), (1.0, 1.0)),
        )
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 3.2)
        self.assertAlmostEqual(
            plan.cold_post_device_loss_capacity_upper_bound_tb or 0,
            2.0,
        )
        self.assertFalse(plan.cold_plan_fits_post_device_loss_bound)
        self.assertIn("device-loss self-heal is not claimed", plan.caveat or "")

    def test_device_bound_handles_duplicate_and_extreme_devices(self):
        self.assertAlmostEqual(
            _device_failure_capacity_bound(((1.0, 1.0), (1.0, 1.0)), 1, 1) or 0,
            1.0,
        )
        devices = (
            (
                0.030379798455716343,
                1.0483232486090741e-08,
                9019.360713090498,
                1.4807897969427965e-08,
            ),
            (3.0059012487226213e-06, 12391911.983333463),
        )
        self.assertAlmostEqual(
            _device_failure_capacity_bound(devices, 1, 1) or 0,
            3.0059012487226213e-06,
            delta=3.0059012487226213e-18,
        )
        adversarial = (
            (1.351916218880605e-10,),
            (377147826.10144895, 2.3523602889976863e-07),
            (
                2.649615521514589e-07,
                0.00012129703989565576,
                26406406.70629231,
                464.0571435421835,
            ),
        )
        expected = min(
            _max_shard_volume(
                tuple(
                    math.fsum(
                        capacity
                        for disk, capacity in enumerate(disks)
                        if node != failed_node or disk != failed_device
                    )
                    for node, disks in enumerate(adversarial)
                ),
                2,
            )
            for failed_node, disks in enumerate(adversarial)
            for failed_device in range(len(disks))
        )
        self.assertAlmostEqual(
            _device_failure_capacity_bound(adversarial, 1, 1) or 0,
            expected,
            delta=expected * 1e-12,
        )

    def test_hot_and_cold_repair_bounds_are_separate(self):
        plan = make_plan(
            8,
            None,
            "raid5",
            node_capacities_tb=(1, 1, 1, 1, 1, 1, 4, 1),
        )
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 5.6)
        self.assertAlmostEqual(plan.cold_repair_bound_after_one_host_tb or 0, 5.6)
        self.assertAlmostEqual(plan.hot_planned_logical_tb, 4.4)
        self.assertAlmostEqual(plan.hot_repair_bound_after_one_host_tb or 0, 3.5)
        self.assertIn("HOT endpoint", plan.caveat or "")

    def test_two_node_external_voter_is_expressible(self):
        non_ha = make_plan(2, 8, "raid5")
        self.assertEqual(non_ha.metadata_voters, 2)
        self.assertEqual(non_ha.metadata_voter_failures_tolerated, 0)
        self.assertIn("independent third", non_ha.caveat or "")

        with_witness = make_plan(2, 8, "raid5", metadata_voters=3)
        self.assertEqual(with_witness.external_metadata_voters, 1)
        self.assertEqual(with_witness.metadata_voter_failures_tolerated, 1)
        self.assertFalse(with_witness.metadata_placement_certified)

    def test_metadata_voters_do_not_depend_on_data_policy(self):
        raid5 = make_plan(6, 18, "raid5")
        raid6 = make_plan(6, 18, "raid6")
        self.assertEqual(raid5.metadata_voters, raid6.metadata_voters)
        self.assertEqual(raid5.metadata_voters, 5)
        self.assertEqual(make_plan(6, 18, "raid6", metadata_voters=3).metadata_voters, 3)

    def test_full_width_warns_about_repair_headroom(self):
        plan = make_plan(3, 12, "raid6")
        self.assertEqual(plan.unused_failure_domains, 0)
        self.assertIn("No spare", plan.caveat or "")

    def test_reserve_buckets_are_disjoint(self):
        plan = make_plan(6, 18, "raid6", reserve=0.10, repair_headroom=1)
        self.assertAlmostEqual(plan.cold_planned_logical_tb, 9.0)
        self.assertAlmostEqual(plan.total_unallocated_raw_fraction, 1 - 15 / 18)
        self.assertAlmostEqual(
            plan.configured_free_space_tb
            + plan.topology_stranded_after_target_tb
            + plan.repair_headroom_extra_tb,
            plan.total_unallocated_raw_tb,
        )

    def test_capacity_properties_across_supported_topologies(self):
        for nodes in range(2, 33):
            policies = policies_for_nodes(nodes)
            for policy in policies:
                plan = make_plan(nodes, nodes * 3.7, policy)
                self.assertLessEqual(plan.cold_planned_logical_tb, plan.cold_nominal_logical_tb)
                self.assertLessEqual(plan.hot_planned_logical_tb, plan.hot_nominal_logical_tb)
                self.assertGreaterEqual(plan.total_unallocated_raw_tb, 0)
                scaled = make_plan(nodes, nodes * 7.4, policy)
                self.assertAlmostEqual(
                    scaled.cold_nominal_logical_tb,
                    plan.cold_nominal_logical_tb * 2,
                    places=7,
                )

    def test_largest_host_repair_shortcut_matches_exhaustive_oracle(self):
        rng = random.Random(0x484653)
        for nodes in range(3, 11):
            for failures in (1, 2):
                for _ in range(25):
                    capacities = tuple(rng.uniform(0.1, 20.0) for _ in range(nodes))
                    k, m = (2, 2)
                    if nodes - failures < k + m:
                        continue
                    expected = min(
                        _max_shard_volume(
                            tuple(
                                capacity
                                for index, capacity in enumerate(capacities)
                                if index not in failed
                            ),
                            k + m,
                        )
                        * k
                        for failed in itertools.combinations(range(nodes), failures)
                    )
                    self.assertAlmostEqual(
                        _repair_capacity_bound(capacities, k, m, failures) or 0,
                        expected,
                        places=9,
                    )

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            make_plan(1, 4, "raid6")
        self.assertEqual(make_plan(9, 36, "raid6").edition, "Enterprise")
        with self.assertRaises(ValueError):
            make_plan(8, 0, "raid6")
        with self.assertRaises(ValueError):
            make_plan(2, 8, "raid6")
        with self.assertRaises(ValueError):
            make_plan(6, 18, "raid6", 1.0)
        with self.assertRaises(ValueError):
            make_plan(4, None, "raid5", node_capacities_tb=(2, 2, 2))
        with self.assertRaises(ValueError):
            make_plan(4, 8, "raid6", layout=(4, 2))
        with self.assertRaises(ValueError):
            make_plan(6, 18, "raid6", layout=(5, 1))
        with self.assertRaises(ValueError):
            make_plan(6, 18, "raid6", metadata_voters=2)
        with self.assertRaises(ValueError):
            make_plan(4, None, "raid5", node_devices_tb=((2,), (2,), (), (2,)))

    def test_parser_rejects_non_finite_and_preserves_devices(self):
        self.assertEqual(parse_capacities("3,3+4,8"), ((3.0,), (3.0, 4.0), (8.0,)))
        for text in ("nan,3", "inf,3", "-1,3", "0,3"):
            with self.assertRaises(Exception):
                parse_capacities(text)


if __name__ == "__main__":
    unittest.main()
