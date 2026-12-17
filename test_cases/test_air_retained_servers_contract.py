"""AIR retained-server contract from ISSUE-0013, F02 (77c76e6), and C224 (2d4fab4).

The literal topology and expected endpoints are independent of the producer.
Both AIR writers run against real temporary DOT and JSON files.
"""

from contextlib import redirect_stdout
import io
import json
import linecache
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from test_cases.test_splitter_profile_breakout_workflow import P2P


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "DAY0-Prepare/template/p2p-rules/01-inventory.log"
ZTP = "ztp-server"
BCM = "AIR-Rack-BCM-A"
UFM = "AIR-site-UfM-01"
LEAVES = {"AIR-OOB-Leaf01", "AIR-OOB-Leaf02", "AIR-OOB-Leaf03"}
FIXED_ZTP_MAC = "02:00:00:00:00:11"
SOURCE_EDGES = (
    ("OOB-Leaf01", "swp7", "demo-ztp-server", "BF-P1"),
    ("OOB-Leaf02", "swp8", "Rack-BCM-A", "eth1"),
    ("OOB-Leaf02", "swp10", "Rack-BCM-A", "mgmt0"),
    ("OOB-Leaf03", "swp9", "site-UfM-01", "enp9s0"),
    ("OOB-Core99", "swp1", "OOB-Leaf01", "swp2"),
)
# Workbook port cells use physical numeric labels; the DOT expectations above
# use independently declared canonical Linux interfaces, not producer output.
WORKBOOK_ROWS = (
    ("OOB-Leaf01", "7", "demo-ztp-server", "BF-P1"),
    ("OOB-Leaf02", "8", "Rack-BCM-A", "eth1"),
    ("OOB-Leaf02", "10", "Rack-BCM-A", "mgmt0"),
    ("OOB-Leaf03", "9", "site-UfM-01", "enp9s0"),
    ("OOB-Core99", "1", "OOB-Leaf01", "2"),
)
EXPECTED_SERVER_LINKS = {
    frozenset((("AIR-OOB-Leaf01", "swp7"), (ZTP, "eth1"))),
    frozenset((("AIR-OOB-Leaf02", "swp8"), (BCM, "eth0"))),
    frozenset((("AIR-OOB-Leaf02", "swp10"), (BCM, "eth1"))),
    frozenset((("AIR-OOB-Leaf03", "swp9"), (UFM, "eth0"))),
}
EXPECTED_RETAINED_SOURCE_ENDPOINTS = {
    (BCM, "eth0"),
    (BCM, "eth1"),
    (UFM, "eth0"),
}


def _template():
    def prototype(os_name, model, *, mac=None):
        value = {"os": os_name, "labels": {"model": model},
                 "cpu": 2, "memory": 4096, "storage": 20}
        if mac is not None:
            value["management_interfaces"] = {
                "eth0": {"ip": "192.0.2.1", "mac_address": mac},
            }
        return value

    return {"content": {
        "nodes": {
            "OOB-Leaf": prototype("cumulus-vx-5.18.1", "SN2201"),
            "OOB-Core": prototype("cumulus-vx-5.18.1", "SN5610"),
            "ztp-server": prototype("generic/ubuntu2204", "SERVERTEST",
                                    mac=FIXED_ZTP_MAC),
            "bcm": prototype("generic/ubuntu2204", "SERVERTEST",
                             mac=FIXED_ZTP_MAC),
            "ufm": prototype("generic/ubuntu2204", "SERVERTEST",
                             mac=FIXED_ZTP_MAC),
        },
        "oob": {},
    }}


def _mini_policy():
    return {
        "node_allowlist": {}, "link_rewrites": [],
        "mini_sampling": {
            "location_prefix_regex": r"^(?P<logical>.+)$",
            "unknown_role_action": "exclude",
            "roles": [{
                "name": "oob-leaf",
                "hostname_regex": r"^OOB-Leaf(?P<index>\d+)$",
                "selection": {"mode": "indices", "capture_group": "index",
                              "indices": [1]},
            }],
        },
    }


class AirRetainedServersContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "lldpq.dot"
        self.air = self.root / "air.dot"
        self.air_json = self.root / "air.json"
        self.template = self.root / "air-template.json"
        self.source.write_text("\n".join(
            f'"{left}":"{left_port}" -- "{right}":"{right_port}"'
            for left, left_port, right, right_port in SOURCE_EDGES
        ) + "\n", encoding="utf-8")
        self.template.write_text(json.dumps(_template()), encoding="utf-8")
        self.patterns, self.order = P2P.load_inventory(INVENTORY)

    def produce(self, *, mini=False, os_version="5.18.1"):
        policy = None
        if mini:
            policy_file = self.root / "03-air-topology-policy.json"
            policy_file.write_text(json.dumps(_mini_policy()), encoding="utf-8")
            policy = P2P.load_air_topology_policy(
                policy_file, project_root=self.root,
            )
        with redirect_stdout(io.StringIO()):
            P2P.generate_air_dot(
                self.source, self.air, self.patterns, self.order,
                template_file=self.template, air_topology_policy=policy,
                os_version=os_version,
                mini=mini,
                mini_devices_file=self.root / "customer-mini.txt" if mini else None,
            )
        return policy

    def json_document(self, policy=None):
        with redirect_stdout(io.StringIO()):
            P2P.generate_air_json(
                self.air, self.air_json, self.template,
                lldpq_file=self.source, air_topology_policy=policy,
            )
        return json.loads(self.air_json.read_text(encoding="utf-8"))

    @staticmethod
    def endpoint_links(document):
        return {
            frozenset((endpoint["node"], endpoint["interface"])
                      for endpoint in link)
            for link in document["content"]["links"]
            if all(isinstance(endpoint, dict) for endpoint in link)
        }

    def assert_servers_and_ports(self, document):
        nodes = document["content"]["nodes"]
        self.assertTrue({ZTP, BCM, UFM} <= set(nodes))
        self.assertEqual(3, len({ZTP.casefold(), BCM.casefold(), UFM.casefold()}))
        self.assertTrue(EXPECTED_SERVER_LINKS <= self.endpoint_links(document), self.endpoint_links(document))
        self.assertEqual("generic/ubuntu2404", nodes[BCM]["os"])
        self.assertEqual("generic/ubuntu2404", nodes[UFM]["os"])
        for name in (BCM, UFM):
            self.assertIs(False, nodes[name]["oob"])
            self.assertNotIn("labels", nodes[name])
        ips = [nodes[name]["management_interfaces"]["eth0"]["ip"]
               for name in (ZTP, BCM, UFM)]
        macs = [nodes[name]["management_interfaces"]["eth0"]["mac_address"]
                for name in (ZTP, BCM, UFM)]
        self.assertTrue(all(ips))
        self.assertEqual(3, len(set(ips)))
        self.assertEqual(3, len(set(macs)))
        self.assertEqual(FIXED_ZTP_MAC, macs[0])
        self.assertNotIn(FIXED_ZTP_MAC, macs[1:])

    def assert_retained_mapped_endpoint_provenance(self, document):
        _nodes, dot_links = P2P._parse_air_dot(self.air)
        dot_connections = {
            frozenset(((left, left_port), (right, right_port)))
            for left, left_port, right, right_port in dot_links
        }
        dot_endpoints = {
            (name, interface)
            for left, left_port, right, right_port in dot_links
            for name, interface in ((left, left_port), (right, right_port))
        }
        json_endpoints = {
            (endpoint["node"], endpoint["interface"])
            for link in document["content"]["links"]
            for endpoint in link if isinstance(endpoint, dict)
        }
        self.assertTrue(EXPECTED_SERVER_LINKS <= dot_connections)
        self.assertTrue(EXPECTED_SERVER_LINKS <= self.endpoint_links(document))
        self.assertTrue(EXPECTED_RETAINED_SOURCE_ENDPOINTS <= dot_endpoints)
        self.assertTrue(EXPECTED_RETAINED_SOURCE_ENDPOINTS <= json_endpoints)
        self.assertNotIn((BCM, "BMC"), dot_endpoints)
        self.assertNotIn((BCM, "BMC"), json_endpoints)

    def test_retained_interfaces_are_stably_mapped_in_dot_and_json(self):
        with self.source.open("a", encoding="utf-8") as stream:
            stream.write('"OOB-Leaf02":"swp11" -- "Rack-BCM-A":"BMC"\n')
        self.produce()
        self.assert_retained_mapped_endpoint_provenance(self.json_document())

    def test_full_air_dot_and_json_keep_distinct_server_endpoint_owners(self):
        self.produce()
        dot_nodes, dot_links = P2P._parse_air_dot(self.air)
        self.assertTrue({ZTP, BCM, UFM} <= {name for name, _ in dot_nodes})
        self.assertTrue(EXPECTED_SERVER_LINKS <= {
            frozenset(((left, left_port), (right, right_port)))
            for left, left_port, right, right_port in dot_links
        })
        self.assert_servers_and_ports(self.json_document())

    def test_written_retained_server_images_change_without_ztp_or_switch_image_drift(self):
        for mini in (False, True):
            with self.subTest(mini=mini):
                policy = self.produce(mini=mini, os_version="5.18.9")
                dot_nodes = dict(P2P._parse_air_dot(self.air)[0])
                nodes = self.json_document(policy)["content"]["nodes"]
                for name in (BCM, UFM):
                    self.assertEqual("generic/ubuntu2404", dot_nodes[name]["os"])
                    self.assertEqual("generic/ubuntu2404", nodes[name]["os"])
                self.assertEqual("generic/ubuntu2204", dot_nodes[ZTP]["os"])
                self.assertEqual("generic/ubuntu2204", nodes[ZTP]["os"])
                for name in LEAVES:
                    self.assertEqual("cumulus-vx-5.18.9", dot_nodes[name]["os"])
                    self.assertEqual("cumulus-vx-5.18.9", nodes[name]["os"])

    def test_ambiguous_retained_server_role_still_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "ambiguous AIR retained server class"):
            P2P._air_retained_server_prototype(_template()["content"]["nodes"], "AIR-BCM-UFM")

    def test_real_workbook_entrypoint_retained_images_reach_dynamic_inventory(self):
        """Actual workbook extraction/writers/lock feed the actual consumer."""
        from openpyxl import Workbook
        from test_cases.test_xlsx_zero_row_fail_closed import prepare_runtime
        from ztp.tools.dynamic_air_inventory import dynamic_air_devices, topology_nodes

        def workbook_writer(path):
            book = Workbook()
            sheet = book.active
            sheet.title = "OOB Server-LF"
            sheet.append(["Source", "", "Dest", ""])
            sheet.append(["name", "port", "name", "port"])
            for left, left_port, right, right_port in WORKBOOK_ROWS:
                sheet.append([left, left_port, right, right_port])
            book.save(path)
            book.close()

        for mini in (False, True):
            with self.subTest(mini=mini):
                root = (self.root / ("mini-workbook" if mini else "full-workbook")).resolve()
                paths = prepare_runtime(root, workbook_writer)
                p2p_dir = paths["p2p_dir"]
                for name in ("01-inventory.log", "02-port-mapping.log"):
                    paths["inventory" if name == "01-inventory.log" else "port_map"].write_bytes(
                        (INVENTORY.parent / name).read_bytes()
                    )
                paths["air_template"].write_text(json.dumps(_template()), encoding="utf-8")
                argv = ["b-xlsx_to_dot.py", "-y", "--os-version", "5.18.9", "--deployment-scope", "air"]
                if mini:
                    policy = paths["devices"].parent / "03-air-topology-policy.json"
                    customer = paths["devices"].parent / "customer-mini.txt"
                    policy.write_text(json.dumps(_mini_policy()), encoding="utf-8")
                    customer.write_text("ztp-server\n", encoding="utf-8")
                    argv.extend(["--air-link-policy", str(policy), "--mini", str(customer)])
                with mock.patch.multiple(
                    P2P,
                    SCRIPT_DIR=str(p2p_dir),
                    DEFAULT_INV=str(paths["inventory"]),
                    DEFAULT_PORT_MAP=str(paths["port_map"]),
                    DEVICES_CONFIG=str(paths["devices"]),
                    AIR_JSON_TEMPLATE=str(paths["air_template"]),
                    HTTP_ROOT=root,
                ), mock.patch.object(P2P, "stop_native_ztp_monitors") as stop_boundary, mock.patch.object(
                    sys, "argv", argv
                ), redirect_stdout(io.StringIO()):
                    P2P.main()
                stop_boundary.assert_called_once_with(root)
                self.assertTrue((root / ".deployment.lock").is_file())
                self.air = paths["output"] / "rack-links-air.dot"
                air_json = paths["output"] / "p2p-air.json"
                document = json.loads(air_json.read_text(encoding="utf-8"))
                self.assert_servers_and_ports(document)
                dot_nodes = dict(P2P._parse_air_dot(self.air)[0])
                for name in (BCM, UFM):
                    self.assertEqual("generic/ubuntu2404", dot_nodes[name]["os"])
                self.assertEqual("generic/ubuntu2204", document["content"]["nodes"][ZTP]["os"])
                expected_switches = LEAVES if mini else LEAVES | {"AIR-OOB-Core99"}
                self.assertEqual(expected_switches, {row["hostname"] for row in topology_nodes(air_json)})
                devices = dynamic_air_devices(paths["devices"], air_json=air_json, leases=None)
                self.assertEqual(expected_switches, {row["hostname"] for row in devices})
                self.assertTrue(all(row["dynamic_dhcp"] == "true" for row in devices))
                self.assertTrue(
                    all(document["content"]["nodes"][name]["os"] == "cumulus-vx-5.18.9" for name in expected_switches)
                )
                self.assertFalse({BCM, UFM, ZTP} & {row["hostname"] for row in devices})

    def test_retained_non_ztp_servers_inherit_owner_ztp_vm_tier(self):
        self.produce()
        nodes = self.json_document()["content"]["nodes"]
        for name in (BCM, UFM):
            with self.subTest(name=name):
                self.assertEqual(
                    {"cpu": 8, "memory": 8192, "storage": 80},
                    {field: nodes[name].get(field)
                     for field in ("cpu", "memory", "storage")},
                )

    def test_production_template_fallback_keeps_bcm_ufm_as_generic_vms(self):
        """The production template has only one oob-mgmt-server prototype."""
        document = _template()
        document["content"]["nodes"].pop("bcm")
        document["content"]["nodes"].pop("ufm")
        ztp = document["content"]["nodes"]["ztp-server"]
        ztp["os"] = "oob-mgmt-server"
        ztp["oob"] = True
        ztp["labels"] = {"group": "SERVER", "model": "oob-mgmt-server"}
        document["content"]["model_port_profiles"] = {
            "oob-mgmt-server": ["eth0", "eth1-9"],
        }
        self.template.write_text(json.dumps(document), encoding="utf-8")
        self.source.write_text(
            self.source.read_text(encoding="utf-8")
            + '\n"OOB-Leaf01":"swp11" -- "Rack-BCM-A":"P1"\n'
            + '"OOB-Leaf01":"swp12" -- "Rack-BCM-A":"P2"\n'
            + '"OOB-Leaf01":"swp13" -- "Rack-BCM-A":"BF3-BMC"\n'
            + '"OOB-Leaf01":"swp14" -- "Rack-BCM-A":"BMC"\n',
            encoding="utf-8",
        )

        self.produce()
        dot_nodes, dot_links = P2P._parse_air_dot(self.air)
        by_name = dict(dot_nodes)
        for name in (BCM, UFM):
            self.assertEqual("generic/ubuntu2404", by_name[name]["os"])
            self.assertEqual("false", by_name[name]["oob"])
            self.assertNotIn("model", by_name[name])
            self.assertEqual("8", by_name[name]["cpus"])
            self.assertEqual("8192", by_name[name]["memory"])
            self.assertEqual("80", by_name[name]["storage"])
        bcm_ports = {
            interface
            for left, left_port, right, right_port in dot_links
            for node, interface in ((left, left_port), (right, right_port))
            if node == BCM
        }
        self.assertEqual({"eth0", "eth1", "eth2", "eth3"}, bcm_ports)

        air = self.json_document()
        self.assert_servers_and_ports(air)
        self.assertEqual("oob-mgmt-server", air["content"]["nodes"][ZTP]["os"])
        self.assertIs(True, air["content"]["nodes"][ZTP]["oob"])
        self.assertIn("labels", air["content"]["nodes"][ZTP])

    def test_every_retained_bmc_named_port_is_dropped(self):
        with self.source.open("a", encoding="utf-8") as stream:
            stream.write('"OOB-Leaf02":"swp11" -- "Rack-BCM-A":"BMC"\n')
            stream.write(
                '"OOB-Leaf02":"swp12" -- "Rack-BCM-A":"BF3-BMC"\n'
            )
        self.produce()
        _nodes, dot_links = P2P._parse_air_dot(self.air)
        self.assertFalse(any(
            (left == BCM and "bmc" in left_port.casefold())
            or (right == BCM and "bmc" in right_port.casefold())
            for left, left_port, right, right_port in dot_links
        ))
        links = self.json_document()["content"]["links"]
        self.assertFalse(any(
            isinstance(endpoint, dict)
            and endpoint.get("node") == BCM
            and "bmc" in endpoint.get("interface", "").casefold()
            for link in links for endpoint in link
        ))
        for switch_port in ("swp11", "swp12"):
            self.assertTrue(any(
                {"node": "AIR-OOB-Leaf02", "interface": switch_port}.items()
                <= endpoint.items()
                and "unconnected" in link
                for link in links for endpoint in link
                if isinstance(endpoint, dict)
            ))

    def test_mini_retains_servers_and_promotes_their_adjacent_switches(self):
        policy = self.produce(mini=True)
        report = json.loads((self.root / "air-mini-selection.json").read_text())
        minimum = set(report["minimum_required"])
        selected = set(report["selected"])
        missing = set(report["customer_missing_minimum"])
        self.assertEqual([], report["customer_provided"])
        self.assertTrue({ZTP, "Rack-BCM-A", "site-UfM-01"} <= minimum)
        self.assertTrue({"OOB-Leaf01", "OOB-Leaf02", "OOB-Leaf03"} <= minimum)
        self.assertEqual(minimum, selected)
        self.assertEqual(minimum, missing)
        self.assertNotIn("OOB-Core99", selected)
        by_hostname = {item["hostname"]: item for item in report["selection_reasons"]}
        for leaf in ("OOB-Leaf02", "OOB-Leaf03"):
            self.assertEqual("minimum retained-server adjacency",
                             by_hostname[leaf]["reason"])
        dot_nodes, _ = P2P._parse_air_dot(self.air)
        emitted = {name for name, _ in dot_nodes}
        self.assertTrue({ZTP, BCM, UFM} | LEAVES <= emitted)
        self.assertNotIn("AIR-OOB-Core99", emitted)
        self.assert_servers_and_ports(self.json_document(policy))

    def test_customer_ztp_entry_resolves_without_retained_alias_ambiguity(self):
        (self.root / "customer-mini.txt").write_text(
            "ztp-server\n", encoding="utf-8",
        )
        policy = self.produce(mini=True)
        report = json.loads((self.root / "air-mini-selection.json").read_text())
        self.assertEqual(["ztp-server"], report["customer_provided"])
        self.assertIn("ztp-server", report["selected"])
        self.assertTrue({"Rack-BCM-A", "site-UfM-01"}
                        <= set(report["minimum_required"]))
        self.assert_servers_and_ports(self.json_document(policy))

    def test_management_mac_collision_reaches_the_management_guard(self):
        self.produce()
        original = P2P._stable_air_mac

        def collide(namespace, node, interface):
            if (namespace == "management" and interface == "eth0"
                    and "bcm" in str(node).casefold()):
                return FIXED_ZTP_MAC
            return original(namespace, node, interface)

        with mock.patch.object(P2P, "_stable_air_mac", side_effect=collide):
            try:
                self.json_document()
            except ValueError as error:
                self.assertRegex(str(error), "duplicate generated AIR MAC")
                deepest = error.__traceback__
                while deepest.tb_next is not None:
                    deepest = deepest.tb_next
                self.assertEqual("generate_air_json", deepest.tb_frame.f_code.co_name)
                self.assertEqual(
                    'raise ValueError(f"duplicate generated AIR MAC: {management_mac}")',
                    linecache.getline(deepest.tb_frame.f_code.co_filename,
                                      deepest.tb_lineno).strip(),
                )
            else:
                self.fail("management MAC collision did not reach its guard")


if __name__ == "__main__":
    unittest.main()
