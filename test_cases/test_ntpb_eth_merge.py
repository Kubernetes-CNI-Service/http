"""Public fixtures for the NTPB ETH full/minimal union."""
import copy
import unittest


class EthMergeTests(unittest.TestCase):
    def test_unique_set_merges_disjoint_keys_and_preserves_role_ntp_listen(self):
        from tools.ntpb_eth_merge import merge_minimal_system
        roles = [{"set": {"interface": {"swp1": {}}, "system": {"ntp": {"listen": ["mgmt"]},
                  "aaa": {"role": {"ops": {}}}}}}]
        site = [{"set": {"system": {"aaa": {"role": {"ops": {}}}, "ntp": {"vrf": "mgmt"}}}}]
        before = copy.deepcopy((roles, site))
        self.assertEqual(merge_minimal_system(roles, site), [{"set": {"interface": {"swp1": {}},
            "system": {"aaa": {"role": {"ops": {}}}, "ntp": {"listen": ["mgmt"], "vrf": "mgmt"}}}}])
        self.assertEqual(before, (roles, site))

    def test_overlapping_scalar_or_list_must_match_and_error_names_only_path(self):
        from tools.ntpb_eth_merge import merge_minimal_system
        for left, right in (("role-side", "site-side"), (["one","two"], ["two","one"]), (True, 1)):
            with self.subTest(left=left):
                with self.assertRaisesRegex(ValueError, r"set\.system\.aaa\.user\.example\.role") as refused:
                    merge_minimal_system([{"set": {"system": {"aaa": {"user": {"example": {"role": left}}}}}}],
                                         [{"set": {"system": {"aaa": {"user": {"example": {"role": right}}}}}}])
                self.assertNotIn("site-side", str(refused.exception))
                self.assertNotIn("role-side", str(refused.exception))

    def test_only_one_mapping_set_and_no_unowned_minimal_path(self):
        from tools.ntpb_eth_merge import merge_minimal_system
        for full, minimal in (([], [{"set": {"system": {}}}]),
                              ([{"set": {}}, {"set": {}}], [{"set": {"system": {}}}]),
                              ([{"set": "bad"}], [{"set": {"system": {}}}]),
                              ([{"set": {}}], [{"set": {"system": {}, "interface": {}}}])):
            with self.subTest(full=full), self.assertRaises(ValueError):
                merge_minimal_system(full, minimal)
