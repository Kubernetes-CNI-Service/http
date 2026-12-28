"""Literal mini targets through real LOAD validation, Monitor and full HTML.

Only private paths are redirected. Offline/no-SSH observations and literal
DHCP events are input models, not native services, transport or AIR proof.
No producer roster, child validation, reader or HTML builder is replaced.

v3.1.8 WP-2 (MON_MINI, TEST 50bc0745d81969d149d77d3ad02a67e784b269e5 and
f45a430d81ca65a6613176a1be6b9581bd40a601, C214
12f86f1cd88925626ea9928e9f97aa4224515ac2): the private tree lives under the
run's own TMPDIR. DEV keeps DHCP observations out of a DHCP-disabled release
(F02, e4d38ce), so the runtime BCM/UFM cycle produces a DHCP-enabled parent
through the same real LOAD. ``MiniInventoryReaderBoundaryTests`` adds the
guide's reader cases (v3.1.8 guide WP-2 items 4.2 and 5): a CSV that is not
the committed source/effective CSV, AIR reports of another release, project or
publication state, and a missing logical parent never fall back to ordinary
full-CSV readers.
"""
from __future__ import annotations

import csv
import dataclasses
import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock
import zipfile

from test_cases.module_loader import load_script

ROOT = Path(__file__).resolve().parents[1]
PICKED = {"AIR-picked-a", "AIR-picked-b"}
BASELINES = {"AIR-FW01", "AIR-FW02"}
EXPECTED_STATIC = {"AIR-picked-a", "AIR-picked-b", "AIR-FW01", "AIR-FW02"}
EXCLUDED = {"AIR-excluded-a", "AIR-excluded-b"}
BCM_RUNTIME = "AIR-DISCOVERED-CUMULUS-020000000041"
UFM_RUNTIME = "AIR-UNKNOWN-UNKNOWN-020000000042"
STATIC_IDENTITIES = {
    "AIR-picked-a": "02:00:00:00:00:21",
    "AIR-picked-b": "02:00:00:00:00:22",
    "AIR-FW01": "02:00:00:00:00:23",
    "AIR-FW02": "02:00:00:00:00:24",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def image(path):
    metadata = path.lstat()
    return tuple(getattr(metadata, key) for key in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns")), path.read_bytes()


class PageMembership(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ztp = []
        self.switches = set()

    def handle_starttag(self, tag, values):
        attributes = dict(values)
        classes = attributes.get("class", "").split()
        if tag == "tr" and "ztp-row" in classes:
            self.ztp.append(attributes["data-hostname"])
        if attributes.get("data-hn") and any(value in classes for value in (
                "lst-row", "sw-card", "sw-miss")):
            self.switches.add(attributes["data-hn"])


class MiniTargetProducerWorkflowTests(unittest.TestCase):
    def setUp(self):
        # The private tree lives under the run's own TMPDIR, not in the source tree.
        self.temporary = tempfile.TemporaryDirectory(prefix="mini-real-producer-")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name).resolve()
        self.private.chmod(0o700)
        self.load = load_script("mini_producer_load", ROOT / "DAY0-Prepare/11-load.py")
        self.monitor = load_script("mini_producer_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        self.html = load_script("mini_producer_html", ROOT / "monitor/generate-monitor-html.py")
        self.project = self.private / "DAY0-Prepare/customer"
        self.project.mkdir(parents=True)
        self.ztp = self.private / "ztp"
        topology_dir = self.ztp / "config/isc-dhcp-server"
        topology_dir.mkdir(parents=True)
        self.topology = topology_dir / "p2p-air.json"
        nodes = {
            name: {"os": "cumulus-vx", "management_interfaces": {
                "eth0": {"mac_address": mac}}}
            for name, mac in STATIC_IDENTITIES.items()
        }
        nodes["BCM-server"] = {"os": "generic/ubuntu2404", "management_interfaces": {
            "eth0": {"mac_address": "02:00:00:00:00:41"}}}
        nodes["UFM-server"] = {"os": "generic/ubuntu2404", "management_interfaces": {
            "eth0": {"mac_address": "02:00:00:00:00:42"}}}
        self.topology.write_text(json.dumps({"content": {"nodes": nodes}}) + "\n")
        self.source = self.project / "02-devices_config.csv"
        header = ["hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
                  "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac"]
        rows = [
            ["prod-leaf", "eth", "leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:00:00:11", "", "", "", ""],
            ["AIR-picked-a", "air", "leaf", "192.0.2.21", "24", "192.0.2.1", "02:00:00:00:00:21", "", "", "", ""],
            ["AIR-picked-b", "air", "leaf", "192.0.2.22", "24", "192.0.2.1", "02:00:00:00:00:22", "", "", "", ""],
            ["AIR-excluded-a", "air", "leaf", "192.0.2.31", "24", "192.0.2.1", "02:00:00:00:00:31", "", "", "", ""],
            ["AIR-excluded-b", "air", "leaf", "192.0.2.32", "24", "192.0.2.1", "02:00:00:00:00:32", "", "", "", ""],
        ]
        private_inventory = self.project / ".load-inventory-producer-workflow"
        private_inventory.mkdir(mode=0o700)
        self.effective = private_inventory / self.source.name
        for path, selected_rows in ((self.source, rows), (self.effective, rows[:3])):
            with path.open("w", newline="", encoding="utf-8") as stream:
                csv.writer(stream).writerows([header, *selected_rows])
        self.effective.chmod(0o600)
        self.global_file = self.project / "01-global.yaml"
        self.global_file.write_text("schema_version: 1\ncommon:\n  timezone: UTC\n  mgmt:\n"
                                    "    dhcp-server:\n      status: disabled\n")
        self.subnet = self.project / "02-dhcp-subnet_config.csv"
        self.subnet.write_text("shared_network,subnet\n")
        workbook = self.project / "independent P2P.xlsx"
        with zipfile.ZipFile(workbook, "w") as archive:
            archive.writestr("xl/workbook.xml", "<workbook/>")
        (self.project / "p2p.xlsx").symlink_to(workbook.name)
        self.policy = self.project / "03-air-topology-policy.json"
        self.policy.write_text('{"mini_sampling": {"mode": "independent-fixture"}}\n')
        self.mini = self.project / "04-air-mini-devices.txt"
        self.mini.write_text("AIR-picked-a\nAIR-picked-b\n")
        release = self.project / "99-output-eth/independent-child"
        release.mkdir(parents=True)
        default = release / "default.yaml"
        default.write_bytes(b"- set: {}\n")
        child_rows = []
        for name, mac in STATIC_IDENTITIES.items():
            config = release / (name + ".yaml")
            config.write_text("- set:\n    system:\n      hostname: " + name + "\n")
            (release / (mac.replace(":", "") + ".yaml")).symlink_to(config.name)
            child_rows.append({"hostname": name, "type": "air", "environment": "air",
                               "identity_state": "managed", "macs": [mac],
                               "config": config.name, "config_sha256": sha(config)})
        (release / ".published-complete").write_bytes(b"independent child complete\n")
        (release / "release-manifest.json").write_text(json.dumps({
            "schema_version": 1, "release_id": "independent-cumulus-child",
            "deployment_scope": "air", "switch_scope": "eth", "devices": child_rows,
            "effective_default": default.name, "effective_default_sha256": sha(default),
        }) + "\n")
        (self.ztp / "config/cumulus").mkdir()
        (self.ztp / "config/cumulus/latest_yaml").symlink_to(release)
        settings = self.load.GlobalSettings(
            dhcp_enabled=False, dhcp_package="isc-dhcp-server", http_enabled=False,
            http_package="apache2", http_root=self.private, ztp_enabled=False,
            ztp_prefix="/ztp", ztp_ips={}, versions={})
        self.inputs = self.load.ProjectInputs(
            global_file=self.global_file, devices_file=self.source, subnet_file=self.subnet,
            p2p_file=workbook, device_types=frozenset({"air", "eth"}), pubkeys=(), settings=settings,
            deployment_scope="air", switch_scope="eth", air_topology_policy=self.policy,
            mini_devices_file=self.mini, effective_devices_file=self.effective,
            effective_devices_sha256=sha(self.effective))
        self.dhcp_status = "disabled"
        self.before = {path: image(path) for path in (
            self.source, self.effective, self.global_file, self.topology, self.policy, self.mini)}

    def enable_dhcp_child(self):
        """DEV F02 (e4d38ce): only a DHCP-enabled release admits DHCP runtime observations.

        The DHCP child is an independent literal publication of the four static
        eth0 identities; the parent is still produced and committed by real LOAD.
        """
        self.global_file.write_text(self.global_file.read_text().replace(
            "status: disabled", "status: enabled"))
        self.before[self.global_file] = image(self.global_file)
        dhcp_dir = self.topology.parent
        hosts = "".join(
            "host " + name + " {\n  hardware ethernet " + mac + ";\n}\n"
            for name, mac in STATIC_IDENTITIES.items())
        files = {"dhcpd.conf": "# independent mini DHCP fixture\n", "dhcpd_eth.hosts": hosts,
                 "dhcpd_ib.hosts": "", "dhcpd_nvl.hosts": ""}
        for name, text in files.items():
            (dhcp_dir / name).write_text(text)
        (dhcp_dir / "dhcp-release-manifest.json").write_text(json.dumps({
            "schema_version": 1, "release_id": "independent-dhcp-child",
            "deployment_scope": "air", "switch_scope": "eth",
            "devices": [{"hostname": name, "interface": "eth0", "type": "air", "mac": mac,
                         "identity_state": "identified"}
                        for name, mac in STATIC_IDENTITIES.items()],
            "outputs": {name: {"sha256": sha(dhcp_dir / name)} for name in files},
            "counts": {"host_declarations_by_family": {"eth": len(STATIC_IDENTITIES), "ib": 0, "nvl": 0}},
        }) + "\n")
        self.inputs = dataclasses.replace(
            self.inputs, settings=dataclasses.replace(self.inputs.settings, dhcp_enabled=True))
        self.dhcp_status = "enabled"

    def produce(self):
        with mock.patch.object(self.load, "ZTP_DIR", self.ztp):
            parent = self.load.validate_and_publish_release(self.project, self.inputs, publish=False)
            self.assertEqual(EXPECTED_STATIC, {row["hostname"] for row in parent["inventory"]})
            self.assertEqual(STATIC_IDENTITIES, {row["hostname"]: row["eth0_mac"] for row in parent["inventory"]})
            self.assertEqual(BASELINES, {row["hostname"] for row in parent["inventory"] if row["identity_source"] == "air_json"})
            self.assertEqual(self.dhcp_status, parent["dhcp_status"])
            self.assertEqual({"cumulus"} | ({"dhcp"} if self.dhcp_status == "enabled" else set()),
                             set(parent["components"]))
            candidate = self.load.prepare_current_release(self.project, parent)
            try:
                self.load.commit_prepared_release(candidate)
            finally:
                self.load.discard_prepared_release(candidate)
        self.assertEqual(parent, json.loads((self.project / "99-output-ztp/current-release.json").read_text()))
        return parent

    def write_archive(self, directory):
        directory.mkdir()
        with tarfile.open(directory / "20261013_000000-air.tar.gz", "w:gz") as archive:
            payloads = {"collection.json": b'{"environment":"air"}\n'}
            # Omitted old rows and UFM are intentionally in an old archive.
            # The actual HTML consumer must filter, not this producer fixture.
            for name in ("AIR-picked-a", "AIR-excluded-a", "AIR-excluded-b", UFM_RUNTIME):
                payloads[name + ".info"] = (
                    "Switch Type: ETH\nHostname: " + name + "\n").encode()
            for name, payload in payloads.items():
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                member.mode = 0o600
                archive.addfile(member, io.BytesIO(payload))

    def cycle(self, *, runtime):
        if runtime:
            self.enable_dhcp_child()
        parent = self.produce()
        output = self.private / "observations"
        args = self.monitor.parser().parse_args([
            str(self.project), "--offline", "--no-ssh", "--scope", "air",
            "--air-json", str(self.topology), "--output-dir", str(output)])
        journal = self.private / "dhcp.log"
        events = ""
        if runtime:
            events = (
                "2026-10-13T00:00:00Z ZTP_DHCP_EVENT_V1 event=commit mac=02:00:00:00:00:41 ip=192.0.2.141 known=0 vendor60_hex=63:75:6d:75:6c:75:73 lease_state=active\n"
                "2026-10-13T00:00:00Z ZTP_DHCP_EVENT_V1 event=commit mac=02:00:00:00:00:42 ip=192.0.2.142 known=0 vendor60_hex=75:6e:6b:6e:6f:77:6e lease_state=active\n")
        journal.write_text(events)
        args.dhcp_log = journal
        args.apache_log = self.private / "apache.log"
        args.apache_log.write_bytes(b"")
        args.dhcp_leases = self.private / "leases"
        args.dhcp_leases.write_bytes(b"")
        report_dir = self.monitor.monitor_once(args, self.project)
        report = json.loads((report_dir / "report.json").read_text())
        expected = {"AIR-picked-a", "AIR-picked-b", "AIR-FW01", "AIR-FW02"}
        if runtime:
            expected.add(BCM_RUNTIME)
        self.assertEqual(expected, {row["hostname"] for row in report["devices"]})
        self.assertEqual(5 if runtime else 4, len(report["devices"]))
        self.assertEqual([UFM_RUNTIME] if runtime else [], [row["hostname"] for row in report["runtime_diagnostics"]])
        self.assertEqual(parent["release_id"], report["release_id"])
        self.assertEqual("published", report["publication_state"])
        html_dir = self.private / "page"
        html_dir.mkdir()
        archive_dir = self.private / "eth-info"
        self.write_archive(archive_dir)
        absent = self.private / "absent"
        page = html_dir / "monitor.html"
        patches = dict(BASE_DIR=html_dir, DEVICES_CSV=self.source, GLOBAL_FILE=self.global_file,
                       ETH_LOG=self.source, IB_LOG=self.source, NV_LOG=self.source,
                       ACTIVE_AIR_JSON=self.topology, ZTP_STATUS_DIR=output, OUTPUT=page,
                       LOG_FILE=html_dir / "generate.log", GENERATION_LOCK=html_dir / ".lock",
                       ETH_INFO_DIR=archive_dir, SPX_LINK_DIR=absent / "spx", IB_INFO_DIR=absent / "ib",
                       IBL_LINK_DIR=absent / "ibl", NV_INFO_DIR=absent / "nv", NVL_LINK_DIR=absent / "nvl",
                       P2P_OUTPUT_DIR=absent / "p2p", P2P_INPUT_LINK=absent / "input.xlsx")
        with mock.patch.multiple(self.html, **patches), \
                mock.patch.object(self.html.load_ztp_status, "__defaults__", (output, self.source, "all")), \
                mock.patch.dict(self.html.dynamic_air_devices.__kwdefaults__, leases=args.dhcp_leases):
            self.assertEqual((output, self.source, "all"), self.html.load_ztp_status.__defaults__)
            self.assertTrue(all(path.is_relative_to(self.private) for path in self.html.load_ztp_status.__defaults__[:2]))
            self.assertEqual(args.dhcp_leases, self.html.dynamic_air_devices.__kwdefaults__["leases"])
            self.assertTrue(args.dhcp_leases.is_relative_to(self.private))
            status = self.html.load_ztp_status(output, self.source, scope="air")
            self.assertEqual(expected, {row["hostname"] for row in status["devices"]})
            self.assertEqual(5 if runtime else 4, sum(status["counts"].values()))
            # f45a430 generates inside the private publication generation of TEST 50efbbd,
            # which DEV does not have; DEV's real entry (main) holds generation_lock.
            self.assertFalse(page.exists())
            with self.html.generation_lock(html_dir / ".lock"):
                self.html._generate_monitor_html("air")
        document = page.read_text()
        parsed = PageMembership()
        parsed.feed(document)
        self.assertEqual(expected, set(parsed.ztp))
        self.assertEqual(5 if runtime else 4, len(parsed.ztp))
        self.assertEqual({name.casefold() for name in expected}, parsed.switches)
        self.assertFalse(EXCLUDED & set(parsed.ztp))
        self.assertNotIn("prod-leaf", parsed.ztp)
        self.assertNotIn(UFM_RUNTIME, parsed.ztp)
        if runtime:
            self.assertIn(UFM_RUNTIME, document)
            self.assertIn("Excluded from Main ZTP Progress", document)
        self.assertTrue(stat.S_ISREG(page.lstat().st_mode))
        self.assertFalse(list(html_dir.glob(".monitor.html.*")))
        for path, before in self.before.items():
            self.assertEqual(before, image(path), str(path))

    def test_real_mini_release_producer_monitor_full_html_preserves_four_literal_targets(self):
        self.cycle(runtime=False)

    def test_real_mini_release_producer_keeps_qualified_bcm_and_ufm_diagnostic_only(self):
        self.cycle(runtime=True)


class MiniInventoryReaderBoundaryTests(unittest.TestCase):
    """Guide WP-2 4.2/5: mini evidence only for the committed CSV, source and logical project.

    A missing or changed authority never degrades to the ordinary full-CSV reader
    (v3.1.8 guide :199 「CSV、来源与逻辑项目一致才用 mini 证据，缺失或变化不回落为普通」; tests :201).
    """

    def setUp(self):
        from test_cases.test_project_contracts import mini_inventory_release_fixture
        old_path = list(sys.path)
        sys.path.insert(0, str(ROOT / "tools"))
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), old_path))
        self.monitor = load_script("mini_boundary_monitor", ROOT / "DAY0-Prepare/12-ztp-monitor.py")
        self.html = load_script("mini_boundary_html", ROOT / "monitor/generate-monitor-html.py")
        self.temp = tempfile.TemporaryDirectory(prefix="mini-reader-boundary-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.project = self.root / "customer"
        self.parent, self.source, self.selected, self.parent_path = mini_inventory_release_fixture(self.project)
        self.topology = self.project / "independent-air.json"
        self.topology.write_text(json.dumps({"content": {"nodes": {
            name: {"os": "cumulus", "management_interfaces": {"eth0": {"mac_address": mac}}}
            for name, mac in (
                ("AIR-picked-a", "02:00:00:00:00:21"),
                ("AIR-picked-b", "02:00:00:00:00:22"),
                ("AIR-baseline", "02:00:00:00:00:23"),
            )
        }}}), encoding="utf-8")

    def readers(self, path):
        """Every reader this package binds, called on one CSV path (callers patch the page globals)."""
        return {
            "monitor.read_devices": lambda: {device["hostname"] for device in self.monitor.read_devices(
                path, "air", air_json=self.topology, dhcp_leases=None)},
            "html.load_ztp_inventory": lambda: set(self.html.load_ztp_inventory(path)),
            "html.load_dynamic_air_inventory": lambda: {
                device["hostname"] for device in self.html.load_dynamic_air_inventory(path)},
            "html.read_host_csv": lambda: set(self.html.read_host_csv(path, {"air"})),
        }

    def call_all(self, path):
        results = {}
        with mock.patch.object(self.html, "DEVICES_CSV", path), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            for name, reader in self.readers(path).items():
                results[name] = reader()
        return results

    def assert_all_refuse(self, path):
        with mock.patch.object(self.html, "DEVICES_CSV", path), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            for name, reader in self.readers(path).items():
                with self.subTest(reader=name), self.assertRaises(ValueError):
                    reader()

    def test_deployed_alias_of_the_committed_source_reads_the_committed_mini_selection(self):
        alias_dir = self.root / "monitor-alias"
        alias_dir.mkdir()
        alias = alias_dir / "02-devices_config.csv"
        alias.symlink_to(self.source)
        results = self.call_all(alias)
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"}, results["monitor.read_devices"])
        self.assertEqual({"prod-leaf", "air-picked-a", "air-picked-b"}, results["html.load_ztp_inventory"])
        self.assertEqual({"AIR-baseline"}, results["html.load_dynamic_air_inventory"])
        self.assertEqual({"AIR-picked-a", "AIR-picked-b"}, results["html.read_host_csv"])

    def test_csv_that_is_not_the_committed_source_or_effective_csv_is_refused(self):
        other = self.project / "02-devices_config-copy.csv"
        other.write_bytes(self.source.read_bytes())
        self.assert_all_refuse(other)
        alias_dir = self.root / "foreign-alias"
        alias_dir.mkdir()
        alias = alias_dir / "02-devices_config.csv"
        alias.symlink_to(other)
        self.assert_all_refuse(alias)

    def test_missing_logical_parent_behind_a_present_selector_never_reads_the_full_csv(self):
        output = self.parent_path.parent
        (output / "current").symlink_to("generations/" + self.parent["release_id"])
        self.parent_path.unlink()
        self.assert_all_refuse(self.source)

    def test_changed_effective_or_source_csv_is_refused_not_read_as_ordinary(self):
        for path in (self.selected, self.source):
            before = path.read_bytes()
            with self.subTest(path=path.name):
                path.write_bytes(before + b"AIR-late,air,leaf,192.0.2.41,02:00:00:00:00:41\n")
                try:
                    self.assert_all_refuse(self.source)
                finally:
                    path.write_bytes(before)

    def _published_report(self):
        output = self.project / "observations"
        args = self.monitor.parser().parse_args([
            str(self.project), "--offline", "--no-ssh", "--scope", "air",
            "--air-json", str(self.topology), "--output-dir", str(output)])
        for attribute in ("dhcp_log", "apache_log", "dhcp_leases"):
            path = self.project / (attribute + ".txt")
            path.write_bytes(b"")
            setattr(args, attribute, path)
        report_dir = self.monitor.monitor_once(args, self.project)
        return output, report_dir / "report.json"

    def test_air_report_of_another_release_project_environment_or_publication_is_not_used(self):
        output, report_path = self._published_report()
        original = json.loads(report_path.read_text())
        self.assertEqual("published", original.get("publication_state"))
        self.assertEqual(self.parent["release_id"], original["release_id"])
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            status = self.html.load_ztp_status(output, self.source, scope="air")
        self.assertTrue(status["available"])
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in status["devices"]})
        sibling = self.root / "customer-b"
        foreign_binding = json.loads(json.dumps(original["inventory_authority"]).replace(
            json.dumps(str(self.project))[1:-1], json.dumps(str(sibling))[1:-1]))
        self.assertNotEqual(original["inventory_authority"], foreign_binding)
        variants = {
            "other release": {**original, "release_id": "0" * 20},
            "all-scope other release": {**original, "scope": "all", "release_id": "0" * 20},
            "other project authority": {**original, "inventory_authority": foreign_binding},
            "missing authority": {key: value for key, value in original.items() if key != "inventory_authority"},
            "HOLD": {**original, "publication_state": "HOLD"},
            "prepared": {**original, "publication_state": "prepared"},
            "all-scope HOLD": {**original, "scope": "all", "publication_state": "HOLD"},
            "all-scope prepared": {**original, "scope": "all", "publication_state": "prepared"},
            "unpublished legacy": {key: value for key, value in original.items() if key != "publication_state"},
        }
        for name, report in variants.items():
            with self.subTest(variant=name):
                report_path.write_text(json.dumps(report) + "\n")
                with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                        mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
                    status = self.html.load_ztp_status(output, self.source, scope="air")
                self.assertFalse(status["available"])
                self.assertEqual([], status["devices"])
                self.assertEqual({}, status["counts"])


class MiniInventorySelectionLayerTests(unittest.TestCase):
    """Each selection layer on its own: the committed derived CSV rows, the parent AIR targets, the closing
    rechecks and the ordinary (non-mini) negative control (C214 12f86f1cd88925626ea9928e9f97aa4224515ac2
    README 「分别绑定root source CSV及已提交derived CSV」「真正parent AIR目标及当前拓扑baseline保留」
    「CSV metadata/动态baseline/缺失采集placeholder/主进度统一使用选择，不只是删CSV行」; guide :199, :201).
    The fixture and report helper are the boundary class's own (shared, no test methods inherited)."""

    setUp = MiniInventoryReaderBoundaryTests.setUp
    _published_report = MiniInventoryReaderBoundaryTests._published_report

    def seal(self, parent):
        keys = ("project", "deployment_scope", "switch_scope", "inputs", "input_sources", "dhcp_status",
                "components", "inventory") + (("generated_inputs",) if "generated_inputs" in parent else ())
        parent["release_id"] = hashlib.sha256(json.dumps(
            {key: parent[key] for key in keys}, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()[:20]
        self.parent_path.write_text(json.dumps(parent) + "\n", encoding="utf-8")
        self.parent = parent

    def widen_layers(self):
        """Source gains an Ethernet row the derived CSV lacks; derived CSV and topology gain AIR rows the parent lacks."""
        with self.source.open("a", encoding="utf-8") as stream:
            stream.write("prod-source-only,eth,leaf,192.0.2.12,02:00:00:00:00:12\n")
        with self.selected.open("a", encoding="utf-8") as stream:
            stream.write("AIR-stray,air,leaf,192.0.2.25,02:00:00:00:00:25\n")
        topology = json.loads(self.topology.read_text())
        topology["content"]["nodes"]["AIR-topology-only"] = {
            "os": "cumulus", "management_interfaces": {"eth0": {"mac_address": "02:00:00:00:00:26"}}}
        self.topology.write_text(json.dumps(topology), encoding="utf-8")
        parent = json.loads(self.parent_path.read_text())
        parent["inputs"]["devices"] = hashlib.sha256(self.source.read_bytes()).hexdigest()
        parent["generated_inputs"]["effective_devices"]["sha256"] = hashlib.sha256(self.selected.read_bytes()).hexdigest()
        self.seal(parent)

    def test_rows_come_from_the_derived_csv_and_air_targets_from_the_parent(self):
        self.widen_layers()
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            self.assertEqual({"prod-leaf", "AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                             {device["hostname"] for device in self.monitor.read_devices(
                                 self.source, "all", air_json=self.topology, dhcp_leases=None)})
            self.assertEqual({"prod-leaf", "air-picked-a", "air-picked-b"}, set(self.html.load_ztp_inventory(self.source)))
            self.assertEqual(["AIR-baseline"], [device["hostname"] for device in
                                                self.html.load_dynamic_air_inventory(self.source)])
            self.assertEqual(["prod-leaf", "AIR-picked-a", "AIR-picked-b"],
                             self.html.read_host_csv(self.source, {"air", "eth"}))

    def drift_selected(self):
        self.selected.write_bytes(self.selected.read_bytes() + b"\n")

    def test_drift_while_the_html_inventory_rows_are_read_is_refused(self):
        real = self.html.csv.reader
        def drifting(*args, **kwargs):
            self.assertTrue(self.selected.samefile(args[0].name))
            self.drift_selected()
            return real(*args, **kwargs)
        # Only inject at the HTML consumer, after the independent seal check.
        reader = mock.Mock(side_effect=drifting)
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "csv", SimpleNamespace(reader=reader, Error=self.html.csv.Error)):
            with self.assertRaisesRegex(ValueError, "inventory"):
                self.html.load_ztp_inventory(self.source)
        reader.assert_called_once()

    def test_drift_while_the_html_host_list_is_read_is_refused(self):
        real = self.html.csv.reader
        def drifting(*args, **kwargs):
            self.drift_selected()
            return real(*args, **kwargs)
        with mock.patch.object(self.html.csv, "reader", side_effect=drifting):
            with self.assertRaisesRegex(ValueError, "inventory"):
                self.html.read_host_csv(self.source, {"air"})

    def test_drift_while_the_monitor_targets_are_read_is_refused(self):
        real = self.monitor.dynamic_air_devices
        def drifting(*args, **kwargs):
            devices = real(*args, **kwargs)
            self.drift_selected()
            return devices
        with mock.patch.object(self.monitor, "dynamic_air_devices", side_effect=drifting):
            with self.assertRaisesRegex(ValueError, "inventory"):
                self.monitor.read_devices(self.source, "air", air_json=self.topology, dhcp_leases=None)

    def test_drift_after_the_html_reports_are_read_is_refused(self):
        output, _report_path = self._published_report()
        def drifting(*_args, **_kwargs):
            self.drift_selected()
            return None
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology), \
                mock.patch.object(self.html, "_load_ztp_watch_state", side_effect=drifting):
            with self.assertRaisesRegex(ValueError, "inventory"):
                self.html.load_ztp_status(output, self.source, scope="air")

    def test_unreadable_committed_csv_is_refused_not_an_empty_inventory(self):
        def unreadable(*_args, **_kwargs):
            self.assertTrue(self.selected.samefile(_args[0].name))
            raise self.html.csv.Error("independent unreadable committed CSV")
        # Only inject at the HTML consumer, after the independent seal check.
        reader = mock.Mock(side_effect=unreadable)
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "csv", SimpleNamespace(reader=reader, Error=self.html.csv.Error)):
            with self.assertRaisesRegex(ValueError, "committed inventory"):
                self.html.load_ztp_inventory(self.source)
        reader.assert_called_once()

    def test_published_member_without_topology_identity_is_a_diagnostic_not_a_target(self):
        output, report_path = self._published_report()
        report = json.loads(report_path.read_text())
        stages = {name: {"status": "pending", "detail": "", "timestamp": "", "success_index": 0}
                  for name in ("dhcp", "bootstrap", "config_http", "ssh", "network", "version",
                               "config_apply", "ssh_keys", "complete")}
        unknown = {"hostname": "AIR-UNKNOWN-UNKNOWN-020000000042", "type": "unknown", "environment": "air",
                   "platform_family": "unknown", "unbound_identity": True, "managed_ztp": False,
                   "dynamic_dhcp": True, "ip": "192.0.2.142", "mac": "02:00:00:00:00:42",
                   "ztp_round": 1, "overall": "warning", "stages": stages,
                   "progress": {"done": 0, "total": 9, "percent": 0}, "issues": []}
        report["devices"].append(unknown)
        report_path.write_text(json.dumps(report) + "\n")
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            status = self.html.load_ztp_status(output, self.source, scope="air")
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-baseline"},
                         {device["hostname"] for device in status["devices"]})
        self.assertEqual(3, sum(status["counts"].values()))
        self.assertEqual([unknown["hostname"]], [device["hostname"] for device in status["runtime_diagnostics"]])

    def test_monitor_refuses_a_current_parent_read_that_differs_from_the_selection(self):
        real = self.monitor.load_release_identity
        def other_release(project):
            return {**real(project), "release_id": "0" * 20}
        with mock.patch.object(self.monitor, "load_release_identity", side_effect=other_release):
            with self.assertRaisesRegex(ValueError, "release identity changed"):
                self._published_report()
        self.assertFalse(list((self.project / "observations").glob("*/report.json")))

    def test_ordinary_committed_inventory_keeps_runtime_identities_ordinary(self):
        """Negative control: a committed parent without a derived CSV (source == effective) is not a mini
        selection; an unqualified runtime identity stays an ordinary report/page member (pre-C214 behaviour)."""
        global_path = self.project / "01-global.yaml"
        global_path.write_bytes(global_path.read_bytes().replace(b"status: disabled", b"status: enabled"))
        parent = {key: value for key, value in self.parent.items() if key != "generated_inputs"}
        parent["dhcp_status"] = "enabled"
        parent["components"] = {"dhcp": {"release_id": "independent-dhcp", "manifest_sha256": "0" * 64}}
        parent["inputs"] = {**parent["inputs"], "global": hashlib.sha256(global_path.read_bytes()).hexdigest()}
        self.seal(parent)
        stages = {name: {"status": "pending", "detail": "", "timestamp": "", "success_index": 0}
                  for name in ("dhcp", "bootstrap", "config_http", "ssh", "network", "version",
                               "config_apply", "ssh_keys", "complete")}
        unknown = {"hostname": "AIR-UNKNOWN-UNKNOWN-020000000042", "type": "unknown", "environment": "air",
                   "platform_family": "unknown", "product": "", "serial": "", "unbound_identity": True,
                   "managed_ztp": False, "dynamic_dhcp": True, "ip": "192.0.2.142",
                   "mac": "02:00:00:00:00:42", "mac_plain": "020000000042", "lease_state": "active",
                   "ztp_round": 1, "overall": "warning", "stages": stages,
                   "progress": {"done": 0, "total": 9, "percent": 0}, "issues": []}
        with mock.patch.object(self.monitor, "runtime_unknown_devices", return_value=[dict(unknown)]):
            output, report_path = self._published_report()
        report = json.loads(report_path.read_text())
        self.assertIn(unknown["hostname"], {device["hostname"] for device in report["devices"]})
        self.assertEqual([], report["runtime_diagnostics"])
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            status = self.html.load_ztp_status(output, self.source, scope="air")
        self.assertIn(unknown["hostname"], {device["hostname"] for device in status["devices"]})
        self.assertEqual([], status["runtime_diagnostics"])

    def _status_for(self, change):
        output, report_path = self._published_report()
        report_path.write_text(json.dumps(change(json.loads(report_path.read_text()))) + "\n")
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            return self.html.load_ztp_status(output, self.source, scope="air")

    def test_diagnostics_panel_escapes_observed_identity(self):
        """DHCP-observed identity is external input; 12f86f1 renders every field through html.escape."""
        page = self.html.render_runtime_inventory_diagnostics({"runtime_diagnostics": [
            {"hostname": "<img src=x onerror=alert(1)>", "mac": "02:00:00:00:00:51",
             "platform_family": "ubuntu", "ip": "192.0.2.51"}]})
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)

    def test_unnamed_diagnostics_are_kept_per_mac(self):
        """12f86f1 de-duplicates diagnostics by MAC first, hostname only when there is no MAC."""
        status = self._status_for(lambda report: {**report, "runtime_diagnostics": [
            {"hostname": "", "mac": "02:00:00:00:00:61", "platform_family": "ubuntu", "ip": "192.0.2.61"},
            {"hostname": "", "mac": "02:00:00:00:00:62", "platform_family": "ubuntu", "ip": "192.0.2.62"}]})
        self.assertTrue(status["available"])
        self.assertEqual({"02:00:00:00:00:61", "02:00:00:00:00:62"},
                         {item["mac"] for item in status["runtime_diagnostics"]})

    def test_non_list_runtime_diagnostics_makes_the_report_unusable(self):
        """12f86f1 refuses a report whose runtime_diagnostics is not a list (no silent drop)."""
        status = self._status_for(lambda report: {**report, "runtime_diagnostics": {"mac": "02:00:00:00:00:71"}})
        self.assertFalse(status["available"])
        self.assertEqual([], status["devices"])

    def test_removed_derived_directory_never_reads_the_full_csv(self):
        """Guide :199 「缺失……不回落为普通」: the mini parent still declares a derived CSV that is gone."""
        self.selected.unlink()
        self.selected.parent.rmdir()
        self.assert_all_refuse(self.source)

    readers = MiniInventoryReaderBoundaryTests.readers
    assert_all_refuse = MiniInventoryReaderBoundaryTests.assert_all_refuse

    def test_library_and_page_gates_have_identical_code(self):
        """MM-9: ZMON imports tools/mini_inventory_scope.py, the page generator keeps a local copy.
        Both function bodies (docstrings excluded) must stay identical so the two readers decide alike."""
        import ast

        def bodies(path):
            tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
            found = {}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.name in {
                        "committed_mini_inventory", "_declares_mini_inventory"}:
                    body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr)
                                             and isinstance(node.body[0].value, ast.Constant)
                                             and isinstance(node.body[0].value.value, str)) else node.body
                    found[node.name] = (ast.dump(node.args), ast.dump(node.returns) if node.returns else None,
                                        [ast.dump(statement) for statement in body])
            return found

        library = bodies("tools/mini_inventory_scope.py")
        page = bodies("monitor/generate-monitor-html.py")
        self.assertEqual({"committed_mini_inventory", "_declares_mini_inventory"}, set(library))
        self.assertEqual(library, page)


class OrdinaryCommittedProjectNegativeControlTests(unittest.TestCase):
    """Guide :201 「普通目标负对照」 with MM-0 (a) (guide :199; http dev 2026-11-30): an ordinary committed
    project (parent without generated_inputs, no derived directory) whose CSV is edited after load keeps the
    base Monitor/page behaviour -- the current CSV is read and no inventory drift is raised."""

    setUp = MiniInventoryReaderBoundaryTests.setUp
    _published_report = MiniInventoryReaderBoundaryTests._published_report
    seal = MiniInventorySelectionLayerTests.seal

    def make_ordinary_and_edit_after_load(self):
        parent = {key: value for key, value in self.parent.items() if key != "generated_inputs"}
        parent["inventory"] = [*parent["inventory"],
                               {"hostname": "AIR-omitted-a", "type": "air", "eth0_mac": "020000000031"},
                               {"hostname": "AIR-omitted-b", "type": "air", "eth0_mac": "020000000032"}]
        self.seal(parent)
        self.selected.unlink()
        self.selected.parent.rmdir()
        with self.source.open("a", encoding="utf-8") as stream:
            stream.write("AIR-edited-after-load,air,leaf,192.0.2.41,02:00:00:00:00:41\n")

    def test_csv_edited_after_an_ordinary_load_is_read_as_before(self):
        self.make_ordinary_and_edit_after_load()
        current_air = {"AIR-picked-a", "AIR-picked-b", "AIR-omitted-a", "AIR-omitted-b", "AIR-edited-after-load"}
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            self.assertEqual(current_air | {"AIR-baseline"}, {device["hostname"] for device in self.monitor.read_devices(
                self.source, "air", air_json=self.topology, dhcp_leases=None)})
            self.assertEqual({name.casefold() for name in current_air} | {"prod-leaf"},
                             set(self.html.load_ztp_inventory(self.source)))
            self.assertEqual(["AIR-baseline"], [device["hostname"] for device in
                                                self.html.load_dynamic_air_inventory(self.source)])
            self.assertEqual(sorted(current_air), sorted(self.html.read_host_csv(self.source, {"air"})))

    def test_monitor_and_page_status_run_as_before_on_an_ordinary_project_edited_after_load(self):
        self.make_ordinary_and_edit_after_load()
        output, report_path = self._published_report()
        report = json.loads(report_path.read_text())
        expected = {"AIR-picked-a", "AIR-picked-b", "AIR-omitted-a", "AIR-omitted-b", "AIR-edited-after-load",
                    "AIR-baseline"}
        self.assertEqual(expected, {device["hostname"] for device in report["devices"]})
        self.assertNotIn("publication_state", report)
        self.assertNotIn("inventory_authority", report)
        with mock.patch.object(self.html, "DEVICES_CSV", self.source), \
                mock.patch.object(self.html, "ACTIVE_AIR_JSON", self.topology):
            status = self.html.load_ztp_status(output, self.source, scope="air")
        self.assertTrue(status["available"])
        self.assertEqual(expected, {device["hostname"] for device in status["devices"]})

    def test_full_page_generation_runs_as_before_on_an_ordinary_project_edited_after_load(self):
        """The page-generation entry (_generate_monitor_html) is one of the gated call sites too."""
        self.make_ordinary_and_edit_after_load()
        output, _report = self._published_report()
        html_dir = self.root / "page"
        html_dir.mkdir()
        absent = self.root / "absent"
        page = html_dir / "monitor.html"
        patches = dict(BASE_DIR=html_dir, DEVICES_CSV=self.source, GLOBAL_FILE=self.project / "01-global.yaml",
                       ETH_LOG=self.source, IB_LOG=self.source, NV_LOG=self.source,
                       ACTIVE_AIR_JSON=self.topology, ZTP_STATUS_DIR=output, OUTPUT=page,
                       LOG_FILE=html_dir / "generate.log", GENERATION_LOCK=html_dir / ".lock",
                       ETH_INFO_DIR=absent / "eth", SPX_LINK_DIR=absent / "spx", IB_INFO_DIR=absent / "ib",
                       IBL_LINK_DIR=absent / "ibl", NV_INFO_DIR=absent / "nv", NVL_LINK_DIR=absent / "nvl",
                       P2P_OUTPUT_DIR=absent / "p2p", P2P_INPUT_LINK=absent / "input.xlsx")
        with mock.patch.multiple(self.html, **patches), \
                mock.patch.object(self.html.load_ztp_status, "__defaults__", (output, self.source, "all")):
            with self.html.generation_lock(html_dir / ".lock"):
                self.html._generate_monitor_html("air")
        self.assertTrue(page.is_file())
        self.assertIn("AIR-edited-after-load", page.read_text())

    def test_unedited_ordinary_project_report_keeps_the_base_shape(self):
        parent = {key: value for key, value in self.parent.items() if key != "generated_inputs"}
        self.seal(parent)
        self.selected.unlink()
        self.selected.parent.rmdir()
        _output, report_path = self._published_report()
        report = json.loads(report_path.read_text())
        self.assertNotIn("publication_state", report)
        self.assertNotIn("inventory_authority", report)
        self.assertEqual({"AIR-picked-a", "AIR-picked-b", "AIR-omitted-a", "AIR-omitted-b", "AIR-baseline"},
                         {device["hostname"] for device in report["devices"]})


if __name__ == "__main__":
    unittest.main()
