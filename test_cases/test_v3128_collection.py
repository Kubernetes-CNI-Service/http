"""R28-05/08 Ubuntu Device and R28-06 collection boundaries."""
from __future__ import annotations

import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from datetime import timezone

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "test_cases/fixtures/v3128"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def section(cmd, out):
    return f"\n####################\n# Execute Command: {cmd}\n####################\n{out}\n"


def snapshot(host="bcm01", kind="BCM"):
    return (f"Device: {host}\nServer Type: {kind}\nSerial: SN01\nCollect Time: 2026-12-10 08:01:22\n"
            + section("hostname", host)
            + section("dmidecode -s system-serial-number", "SN01")
            + section("cat /etc/os-release", 'VERSION_ID="22.04"')
            + section("uname -r", "6.8.0-1030")
            + section("ip -br link", "enp8s0 UP 02:00:00:00:00:01\nlo UNKNOWN 00:00:00:00:00:00\nens3 DOWN 02:00:00:00:00:02")
            + section("ip -br addr", "enp8s0 UP 192.0.2.2/24")
            + section("ipmitool lan print 1", "MAC Address : 02:00:00:00:00:03"))


def archive(root, hosts):
    path = root / "20261210-080122.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, body in hosts.items():
            info = tarfile.TarInfo(f"20261210-080122/{name}.info")
            info.size = len(body.encode())
            tar.addfile(info, io.BytesIO(body.encode()))
    return path


class Collection28(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cron = module("cron28", "monitor/collector-cron.py")
        cls.status = module("status28", "monitor/issue-tracker/switch-status.py")
        cls.sync = module("bcm28", "tools/bcm-device-sync.py")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.csv = self.root / "04-host-interfaces.csv"
        self.master = self.root / "02-devices_config.csv"
        self.master.write_text("hostname,type,eth0_ip\nbcm01,server_bcm,192.0.2.2\n")

    def test_managed_fixed_width_categories(self):
        node_counts = self.status.managed_node_counts
        full = (FIX / "cmsh-device-list-2312.txt").read_text()
        self.assertEqual(node_counts(full), {
            "up": 583, "total": 1189, "categories": {
                "dgx": {"up": 0, "total": 1}, "gb300": {"up": 14, "total": 594},
                "gb300pod2": {"up": 569, "total": 594}}})
        short = (FIX / "cmsh-device-list.txt").read_text()
        self.assertEqual(node_counts(short)["up"], 2)
        self.assertEqual(node_counts(short)["total"], 4)
        self.assertEqual(node_counts("\n".join(short.splitlines()[:3])), {"up": 0, "total": 0, "categories": {}})
        self.assertIsNone(node_counts("cmsh: command not found"))
        self.assertIsNone(node_counts(short + "\n# Command failed: 124"))

    def test_versions_ha_and_local_interfaces_independent_of_cmsh(self):
        parser = self.status.monitor_parser()
        inventory = [dict(hostname=h, type="server_bcm") for h in ("bcm01", "bcm02")]
        active = snapshot() + (FIX / "bcm-active.info.txt").read_text()
        standby = snapshot("bcm02") + (FIX / "bcm-passive.info.txt").read_text()
        managed = section("cmsh -c 'device;list'", (FIX / "cmsh-device-list.txt").read_text())

        def status(hosts, rows=inventory, previous=None):
            return self.status.build_bundle(parser, "bcm", inventory=rows, planned=None,
                archive=archive(self.root, hosts) if hosts else None, zone=timezone.utc, previous_history=previous)[1]

        doc = status({"bcm01": active + managed, "bcm02": standby})
        self.assertEqual(doc["summary"]["collected"], 2)
        a, b = [r["last_known_snapshot"] for r in doc["devices"]]
        self.assertEqual((a["ha_summary"], b["ha_summary"]), ("Active / OK", "Passive / OK"))
        self.assertEqual(a["version"], "BCM: 11.32.0\nUbuntu: 24.04")
        self.assertEqual(b["version"], "BCM: N/A\nUbuntu: 22.04")
        self.assertEqual(a["kernel_version"], "6.8.0-1030")
        self.assertEqual((a["interfaces_up"], a["interfaces_total"], a["managed_nodes"]["total"]), (1, 2, 4))
        self.assertIsNone(b["managed_nodes"])
        self.assertTrue(b["managed_nodes_error"])
        self.assertEqual(a["health"], "ok")
        self.assertEqual(status({}, previous=doc)["devices"][0]["availability_state"], "Offline")
        failed = status({"bcm01": active.replace("active mode", "active master mode"),
                         "bcm02": standby.replace("OK", "FAILED", 1)})
        self.assertEqual([r["last_known_snapshot"]["ha_summary"] for r in failed["devices"]],
                         ["Active / FAILED", "Passive / FAILED"])
        self.assertIsNone(status({"bcm01": active}, inventory[:1])["devices"][0]["last_known_snapshot"]["ha_ok"])
        self.assertIsNone(status({"bcm01": snapshot()})["devices"][0]["last_known_snapshot"]["ha_ok"])

    def test_delayed_full_sync_preserves_local_facts_and_unrelated_sources(self):
        self.csv.write_text("source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                            "data,gpu,,eth0,02:00:00:00:00:aa,,,,\n"
                            "bcm,old,,eth0,02:00:00:00:00:ab,,,,\n"
                            "bcm,bcm01,,ens3,02:00:00:00:00:ac,,,,0x00000000000000aa\n")
        log = []
        facts = self.cron.ufm_interface_facts(snapshot(), "")
        def delayed(project):
            for source, name in (("ufm", "ufm01"), ("minerva", "min01"), ("bcm", "bcm01"), ("bcm", "bcm01")):
                self.cron.merge_ufm_interfaces(project, {name: facts}, log.append, source=source)
            return []
        with mock.patch.object(self.sync.project_loader, "resolve_project_dir", return_value=self.root), \
             mock.patch.object(self.sync, "_fetch_online_bcm_rows", side_effect=delayed):
            self.assertEqual(self.sync.main(["--project-dir", str(self.root)]), 0)
        rows = list(csv.DictReader(io.StringIO(self.csv.read_text())))
        self.assertEqual(len(rows), 10)
        self.assertEqual({r["hostname"] for r in rows}, {"gpu", "ufm01", "min01", "bcm01"})
        local = {r["interface"]: r for r in rows if r["hostname"] == "bcm01"}
        self.assertEqual(local["ens3"]["mac"], "02:00:00:00:00:ac")
        self.assertTrue(local["ens3"]["guid"].endswith("aa"))
        self.assertEqual(local["mgmt"]["mac"], "02:00:00:00:00:03")
        self.assertTrue(any("retained" in x for x in log))

    def test_ubuntu_shell_modes_no_service_or_managed_host_access(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        # Stub command execution including timeout to avoid accessing local hardware.
        for name, body in (("hostname", "echo bcm01"), ("timeout", "echo \"$*\" >> commands"),
                           ("ipmitool", "exit 1"), ("flock", "exit 0")):
            f = bindir / name
            f.write_text("#!/bin/sh\n" + body + "\n")
            f.chmod(0o700)
        for kind, path, args in (("BCM", "ethernet/monitor/bcm-info.sh", []),
                                 ("BCM", "ethernet/monitor/bcm-info.sh", ["--pair"]),
                                 ("Minerva", "spectrumX/monitor/minerva-info.sh", [])):
            subprocess.run(["bash", str(ROOT / path), *args], cwd=self.root, check=True,
                           env=dict(os.environ, PATH=f"{bindir}:/usr/bin:/bin", TMPDIR=str(self.root)))
            text = (self.root / "monitor/bcm01.info").read_text()
            self.assertRegex(text, rf"Server Type:\s+{kind}")
            self.assertEqual(text.count("cmsh -c 'device;list'"), int(kind == "BCM"))
            self.assertEqual("cmha status" in text, bool(args))
            self.assertEqual("/etc/cm-install-release" in text, kind == "BCM")
            self.assertNotRegex(text, "ufm|mst start|systemctl|ibdiagnet")
            self.assertIn("ip -br link", text)
            self.assertIn("lsb_release -a", text)
            self.assertIn("# Collect complete", text)

    def test_bcm_only_plan_local_subset_and_ssh_failure(self):
        base = self.root / "ethernet/monitor"
        base.mkdir(parents=True)
        (base / "eth.csv").write_text("hostname,type,eth0_ip\n")
        (base / "bcm.csv").write_text(self.master.read_text() + "bcm02,server_bcm,192.0.2.3\n")
        (base / "bcm-info.sh").symlink_to(ROOT / "ethernet/monitor/bcm-info.sh")
        (base / "bcm-info").mkdir()
        def plan(category, *args):
            run = self.cron.CollectorRun(self.cron.parse_collector_argv(
                ["--entry-path", str(base / "cron.sh"), "--prod", "--category", category, *args]))
            self.addCleanup(run.cleanup)
            self.assertTrue(run.prepare_static_inventory())
            self.assertTrue(run.detect_eth_environment())
            self.assertTrue(run.parse_csv_hosts())
            run.apply_category_filter()
            run.record_planned_devices()
            return run
        self.assertEqual(plan("link").planned_devices, [])
        for category in ("device", "all"):
            self.assertEqual(plan(category).planned_devices, ["bcm01", "bcm02"])
        run = plan("device", "--device-type", "server_bcm")
        calls = []
        def ssh(args, **kwargs):
            if args[0] == "tar":
                return subprocess.run(args, capture_output=True, text=True)
            calls.append(args)
            self.assertIn("--pair", args[-1])
            self.assertIn("bcm-info.sh", args[-1])
            if "root@192.0.2.3" in args:
                return subprocess.CompletedProcess(args, 255, "", "offline")
            return subprocess.CompletedProcess(args, 0, snapshot() + "\n# Collect complete\n", "")
        with mock.patch.object(self.cron, "_run_cmd", side_effect=ssh):
            self.assertTrue(run.collect_servers())
        self.assertEqual(len(calls), 2)
        blocked = plan("device")
        with mock.patch.object(self.cron, "_run_cmd", side_effect=AssertionError("archive must be retained")):
            self.assertFalse(blocked.collect_servers())
        self.assertEqual(blocked.freeze_device_collection_counts()[0]["failed_count"], 2)
        self.assertEqual(run.freeze_device_collection_counts()[0]["succeeded"], 1)
        with tarfile.open(run.server_archive) as tar:
            self.assertEqual([Path(n).name for n in tar.getnames() if n.endswith(".info")], ["bcm01.info"])

        (self.root / "99-output-monitor").mkdir()
        self.master.write_text((base / "bcm.csv").read_text())
        planned = self.root / "planned"
        planned.write_text("bcm01\nbcm02\n")
        prior = archive(self.root, {"bcm01": snapshot(), "bcm02": snapshot("bcm02")})
        self.assertEqual(self.status.main(["--project-dir", str(self.root), "--device-type", "bcm",
                                         "--archive", str(prior), "--planned", str(planned)]), 0)
        self.assertEqual(self.status.main(["--project-dir", str(self.root), "--device-type", "bcm",
                                         "--archive", run.server_archive, "--planned", str(planned)]), 0)
        status = json.loads((self.root / "99-output-monitor/ethernet/bcm-status/bcm-device-status.json").read_text())
        self.assertEqual(status["summary"]["collected"], 1)
        self.assertEqual(status["devices"][1]["availability_state"], "Offline")
        (base / "project-files").symlink_to(self.root)
        (base / "post-collect.py").write_text(
            "def _maybe_sync_bcm_host_interfaces(project):\n"
            "    with (project / 'calls').open('a') as log: log.write('sync\\n')\n")
        run.sync_bcm_without_switches()
        run.eth_archive = "already-handled-by-post-collect"
        run.sync_bcm_without_switches()
        run.eth_archive = ""
        run.area = "spx"
        run.sync_bcm_without_switches()
        self.assertEqual((self.root / "calls").read_text(), "sync\n")

    def test_physical_nic_and_replacement_partition(self):
        text = snapshot() + section("ls -d /sys/class/net/*/device", "/sys/class/net/hostnic/device")
        facts = self.cron.ufm_interface_facts(text.replace("enp8s0", "hostnic"), "")
        self.assertEqual({row["interface"] for row in facts}, {"hostnic", "mgmt"})
        for raw_type, kind in (("spx", "spx"), ("spx_spine", "spx"), ("spx_leaf", "spx"),
                               ("eth_spx", "eth"), ("server_bcm", "bcm"), ("server_minerva", "minerva")):
            self.assertEqual(self.status._replacement_record_scope({"type": raw_type}), ({kind}, "prod"))
        self.assertEqual(self.cron.key_device_kind("SPX"), "SPX 交换机")

    def test_minerva_query_uses_independent_configuration_and_explicit_read_only_adapter(self):
        config = self.root / "01-global.yaml"
        config.write_text("schema_version: 2\ncommon: {mgmt: {minerva: {status: disabled}}}\n")
        with mock.patch.object(self.sync.urllib.request, "urlopen") as request:
            self.assertIsNone(self.sync.query_minerva(self.root, "/mock/status"))
            request.assert_not_called()
            config.write_text("schema_version: 2\ncommon:\n  mgmt:\n"
                              "    bcm: {status: enabled, endpoint: 'https://other.example'}\n"
                              "    minerva: {status: enabled, endpoint: 'https://minerva.example', verify_tls: ca.pem}\n")
            for name in ("minerva.pem", "minerva.key", "ca.pem"):
                (self.root / name).write_text("mock")
            request.return_value.__enter__.return_value.read.return_value = b'{"data":[{"name":"gpu"}]}'
            with mock.patch.object(self.sync.ssl, "create_default_context") as context:
                self.assertEqual(self.sync.query_minerva(self.root, "/mock/status"), {"data": [{"name": "gpu"}]})
                self.assertEqual(request.call_args.args[0].full_url, "https://minerva.example/mock/status")
                self.assertEqual(request.call_args.args[0].method, "GET")
                self.assertEqual(Path(context.call_args.kwargs["cafile"]).name, "ca.pem")
                self.assertEqual(Path(context.return_value.load_cert_chain.call_args.kwargs["keyfile"]).name, "minerva.key")
                request.side_effect = self.sync.ssl.SSLError("bad CA")
                with self.assertRaises(self.sync.BcmSyncError):
                    self.sync.query_minerva(self.root, "/mock/status")
            self.assertEqual(request.call_count, 2)
            self.assertFalse(self.csv.exists())

    def test_worker_freezes_validates_and_counts_server_separately(self):
        worker = module("worker28", "monitor/switch-collection-worker.py")
        emitter = module("emitter28", "monitor/tools/collection_v2_emitter.py")
        base = self.root / "ethernet/monitor"
        base.mkdir(parents=True)
        (base / "eth.csv").write_text("hostname,type,eth0_ip\nsw,eth_spx,192.0.2.1\n")
        (base / "bcm.csv").write_text(self.master.read_text())
        _, raw = worker._collection_inventory_payload(base, "ethernet")
        self.assertEqual(emitter.inventory_selection(raw, "ethernet/prod", category="device"), (("sw", "bcm01"), True))
        self.assertEqual(emitter.inventory_selection(raw, "ethernet/prod", category="link"), (("sw",), True))
        plan = dict(eth=["sw|192.0.2.1"], spx=["sw|192.0.2.1"], bcm=["bcm01|192.0.2.2"],
                    ib=[], nv=[], dynamic_identities=[], ufm=[])
        ctx = dict(target_plan=plan, prod_runtime_rows=[])
        self.assertTrue(worker._collection_target_plan_matches_sources(ctx, raw, "ethernet/prod"))
        plan["bcm"] = ["bcm01|192.0.2.100"]
        self.assertFalse(worker._collection_target_plan_matches_sources(ctx, raw, "ethernet/prod"))

    def test_spx_worker_device_link_and_distinct_credentials(self):
        worker = module("worker_spx28", "monitor/switch-collection-worker.py")
        emitter = module("emitter_spx28", "monitor/tools/collection_v2_emitter.py")
        base = self.root / "spectrumX/monitor"
        base.mkdir(parents=True)
        lines = ("hostname,type,eth0_ip\n"
                 "fabric-spine01,spx_leaf,192.0.2.1\nfabric-leaf01,spx_spine,192.0.2.2\n"
                 "lf02,spx,192.0.2.3\nsp02,spx,192.0.2.4\nsw03,spx,192.0.2.5\n")
        switches = ["fabric-spine01", "fabric-leaf01", "lf02", "sp02", "sw03"]
        (base / "spx.csv").write_text(lines)
        (base / "minerva.csv").write_text("hostname,type,eth0_ip\nmin01,server_minerva,192.0.2.6\n")
        _, raw = worker._collection_inventory_payload(base, "spx")
        for category, expected in (("device", switches + ["min01"]), ("link", switches)):
            run = self.cron.CollectorRun(self.cron.parse_collector_argv(
                ["--entry-path", str(base / "cron.sh"), "--prod", "--category", category]))
            self.addCleanup(run.cleanup)
            self.assertEqual(run.area, "spx")
            self.assertTrue(run.prepare_static_inventory())
            self.assertTrue(run.detect_eth_environment())
            self.assertTrue(run.parse_csv_hosts())
            with tempfile.TemporaryFile() as fd:
                run.args.emit_target_plan_fd = fd.fileno()
                with self.assertRaises(SystemExit) as exit_code:
                    run.maybe_emit_target_plan_and_exit()
                self.assertEqual(exit_code.exception.code, 0)
                fd.seek(0)
                plan = json.load(fd)
            self.assertEqual(plan["eth"], [])
            self.assertEqual(plan["spx"], [])
            self.assertEqual(plan["minerva"], ["min01|192.0.2.6"])
            self.assertEqual(len(plan["spx_switches"]), 5)
            self.assertTrue(worker._collection_target_plan_matches_sources(
                {"target_plan": plan}, raw, "spx/prod"))
            run.apply_category_filter()
            run.record_planned_devices()
            self.assertEqual(run.planned_devices, expected)
            self.assertEqual(emitter.inventory_selection(raw, "spx/prod", category=category),
                             (tuple(expected), True))
        self.assertEqual(run.data_path("spx-link"), base / "spx-link")
        self.assertEqual(worker.PLATFORM_PASSWORD_KEYS, ("eth", "spx", "ib", "nvl"))
        self.assertEqual(worker._validated_passwords_map({"eth":"one","spx":"two"})["spx"], "two")
        with mock.patch.dict(worker.SCRIPTS, {"spx": base / "cron.sh"}):
            self.assertIn(str(base / "cron.sh"), [c[1] for c in worker.commands_for_scope("prod")])
            self.assertNotIn(str(base / "cron.sh"), [c[1] for c in worker.commands_for_scope("air")])
        self.assertEqual(worker.collection_cycle_source_slots("prod", include_spx=True),
                         ("ethernet/prod", "spx/prod", "infiniband/prod", "nvlink/prod"))

    def test_history_split_preview_idempotency_and_ambiguous_names(self):
        from monitor.tools.switch_collection_gate import migrate_link_history
        self.master.write_text("hostname,type,eth0_ip\noob,eth_spx,192.0.2.1\nlf01.a,spx_leaf,192.0.2.2\n"
                               "sw.a,spx,192.0.2.3\nsw.b,eth_spx,192.0.2.4\n")
        mon = self.root / "99-output-monitor"
        old = mon / "ethernet/spx-link/20261231-1000.csv"
        old.parent.mkdir(parents=True)
        raw = "Hostname,Interface,Effective-BER\noob,swp1,1\nlf01,swp2,2\nsw,swp3,3\nmissing,swp4,4\n"
        old.write_text(raw)
        summary = {"eth_spx": 1, "spx": 1, "skipped": 2}
        self.assertEqual(migrate_link_history(self.root, dry_run=True), summary)
        eth = mon / "ethernet/eth_spx-link/history" / old.name
        spx = mon / "spectrumX/spx-link/history" / old.name
        self.assertFalse(eth.exists())
        for _ in range(2):
            self.assertEqual(migrate_link_history(self.root), summary)
            self.assertEqual(old.read_text(), raw)
            self.assertEqual(eth.read_text().splitlines()[1:], ["oob,swp1,1"])
            self.assertEqual(spx.read_text().splitlines()[1:], ["lf01.a,swp2,2"])

        self.master.write_text(self.master.read_text().replace("oob,eth_spx", "oob,spx"))
        migrate_link_history(self.root)
        self.assertEqual(spx.read_text().splitlines()[1:], ["lf01.a,swp2,2"])
        (mon / "spectrumX").rename(mon / "other")
        (mon / "spectrumX").symlink_to(mon / "other")
        with self.assertRaises(ValueError):
            migrate_link_history(self.root)

    def test_minerva_local_mutual_tls_preserves_ssh_status_on_failure(self):
        from http.server import BaseHTTPRequestHandler
        import socket
        import ssl
        from concurrent.futures import ThreadPoolExecutor

        parser = self.status.monitor_parser()
        doc = self.status.build_bundle(parser, "minerva", inventory=[
            dict(hostname="minerva01", type="server_minerva")], planned=None,
            archive=archive(self.root, {"minerva01": snapshot("minerva01", "Minerva")}),
            zone=timezone.utc, previous_history=None)[1]
        status = self.root / "minerva-device-status.json"
        status.write_text(json.dumps(doc))
        self.assertEqual(doc["devices"][0]["availability_state"], "Online")
        self.assertEqual(doc["network"], "spectrumX")
        config = self.root / "tls.conf"
        config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=localhost\n"
                          "[ext]\nsubjectAltName=IP:192.0.2.24\nbasicConstraints=critical,CA:TRUE\n")
        for peer in ("minerva", "server"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-config", str(config), "-keyout", peer + ".key", "-out", peer + ".pem"],
                           cwd=self.root, capture_output=True, check=True, timeout=20)
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                calls.append((self.path, bool(self.connection.getpeercert())))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"data":[{"name":"example-node"}]}')

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.root / "server.pem", self.root / "server.key")
        tls.load_verify_locations(cafile=str(self.root / "minerva.pem"))
        tls.verify_mode = ssl.CERT_REQUIRED
        # Real mTLS and HTTP on a private socket pair without a listening port.
        def serve(connection):
            with tls.wrap_socket(connection, server_side=True) as encrypted:
                Handler(encrypted, ("192.0.2.24", 0), None)
        (self.root / "01-global.yaml").write_text("schema_version: 2\ncommon:\n  mgmt:\n"
            "    minerva: {status: enabled, endpoint: 'https://192.0.2.24:443', verify_tls: server.pem}\n")
        client, server = socket.socketpair()
        client.settimeout(5)
        server.settimeout(5)
        with client, server, ThreadPoolExecutor(max_workers=1) as pool, \
                mock.patch.dict(os.environ, {"NO_PROXY": "192.0.2.24", "no_proxy": "192.0.2.24"}), \
                mock.patch.object(socket.socket, "setsockopt"), \
                mock.patch.object(socket, "create_connection", return_value=client) as connect:
            response = pool.submit(serve, server)
            self.assertEqual(self.sync.query_minerva(self.root, "/mock/nodes"),
                             {"data": [{"name": "example-node"}]})
            response.result(timeout=10)
            self.assertEqual(connect.call_args.args[0], ("192.0.2.24", 443))
            self.assertEqual(calls, [("/mock/nodes", True)])
            connect.side_effect = ConnectionRefusedError()
            with self.assertRaises(self.sync.BcmSyncError):
                self.sync.query_minerva(self.root, "/mock/nodes")
        self.assertEqual(json.loads(status.read_text()), doc)
        self.assertFalse(self.csv.exists())

    def test_committed_release_preserves_local_server_subset_and_effective_values(self):
        from monitor.tools.switch_collection_gate import with_server_inventory
        base = self.root / "ethernet/monitor"
        base.mkdir(parents=True)
        (base / "project-files").symlink_to(self.root)
        (base / "bcm.csv").write_text(self.master.read_text())
        self.master.write_text(self.master.read_text() + "bcm02,server_bcm,192.0.2.3\n")
        effective = self.master.read_bytes().replace(b"192.0.2.2", b"192.0.2.42")
        selected = with_server_inventory(base, "ethernet", b"hostname,type,eth0_ip\n", effective=effective)
        self.assertEqual(selected, b"hostname,type,eth0_ip\nbcm01,server_bcm,192.0.2.42\n")

    def test_local_real_history_requires_matching_project(self):
        from monitor.tools.switch_collection_gate import migrate_link_history
        project = self.root / "DAY0-Prepare/example"
        project.mkdir(parents=True)
        (project / self.master.name).write_text("hostname,type,eth0_ip\nleaf,spx,192.0.2.5\n")
        old = self.root / "ethernet/monitor/spx-link/20261231-1001.csv"
        old.parent.mkdir(parents=True)
        old.write_text("Hostname,Interface,Effective-BER\nleaf,swp1,1\n")
        self.assertEqual(migrate_link_history(project)["spx"], 0)
        (old.parent.parent / "project-files").symlink_to(project)
        self.assertEqual(migrate_link_history(project)["spx"], 1)
        new = project / "99-output-monitor/spectrumX/spx-link/history" / old.name
        self.assertEqual(new.read_text(), old.read_text())
        (project / self.master.name).write_text("hostname,type,eth0_ip\nleaf,eth_spx,192.0.2.5\n")
        migrate_link_history(project)
        self.assertFalse((project / "99-output-monitor/ethernet/eth_spx-link/history" / old.name).exists())

    def test_issue_tracker_legacy_eth_is_not_authority_for_spx_or_servers(self):
        tracker = module("tracker28", "monitor/issue-tracker/issue-tracker-sync.py")
        self.master.write_text("hostname,type,eth0_ip\noob,eth_spx,192.0.2.1\nlf01,spx,192.0.2.2\n"
                               "sp01,spx_spine,192.0.2.3\nbcm01,server_bcm,192.0.2.4\n"
                               "min01,server_minerva,192.0.2.5\n")
        kinds = tracker._load_inventory_host_kinds(self.root)
        self.assertEqual(kinds, {"oob": "eth", "lf01": "spx", "sp01": "spx",
                                 "bcm01": "bcm", "min01": "minerva"})
        self.assertEqual(set(tracker.SWITCH_KINDS), {"eth", "ib", "ufm", "nvl"})
        rows = [[], list(tracker.SWITCH_COLUMNS)]
        for name in ("lf01", "min01", "bcm01"):
            rows.append(["NV10000", "", "CVT", "", "", name, "", "", "", "OOB", "", "", "", "New"])
        changes = tracker.plan_eth_ib_switch_updates(
            rows, {"eth": {"rows": [{"Host Name": "sp01"}]}},
            covered_kinds={"eth"}, host_kinds=kinds)
        self.assertEqual(changes["data_updates"], [])

    def test_archive_filter_and_download_include_spx_operational_sources(self):
        with mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]):
            pkg = module("pkg28", "tools/_package_common.py")
            download = module("download28", "tools/tar-for-download.py")
        project = self.root / "DAY0-Prepare/example"
        project.mkdir(parents=True)
        with mock.patch.multiple(pkg, ROOT=self.root, DAY0=project.parent, MANIFEST=self.root / "ztp/.setup_manifest"):
            select = pkg.PackageFilter(project, self.root / "bundle.tar.gz", day0_all=False,
                include_images=False, include_apps=False, include_firmware=False, max_file_size=1048576)
            self.assertIsNone(select(tarfile.TarInfo("spectrumX/monitor/reference.xlsx")))
            self.assertIsNotNone(select(tarfile.TarInfo("spectrumX/monitor/cron.sh")))
        logfile = self.root / "spectrumX/monitor/cronjob.log"
        logfile.parent.mkdir(parents=True)
        logfile.write_bytes(b"spx log")
        files = download._collect_runtime_tree_files(self.root, {"unreadable_paths": [], "skipped_special": []})
        self.assertEqual({name: data for name, data, _ in files}["runtime-tree/spectrumX/monitor/cronjob.log"], b"spx log")

    def test_snmac_autodiscovery_uses_new_archives_and_server_local_interface(self):
        self.master.write_text("hostname,type,eth0_ip,eth0_mac,sn\n"
                               "min01,server_minerva,192.0.2.2,,\nbcm01,server_bcm,192.0.2.3,,\n"
                               "leaf01,spx_leaf,192.0.2.4,,\n")
        for subdir, host, body in (
            ("ethernet/bcm-info", "bcm01", snapshot().replace("192.0.2.2", "192.0.2.3")
                .replace("SN01", "BCM-SN001").replace(":01\nlo", ":03\nlo")),
            ("spectrumX/minerva-info", "min01", snapshot("min01", "Minerva").replace("SN01", "MIN-SN002")),
            ("spectrumX/spx-info", "leaf01", "Device: leaf01\nSwitch Type: ETH\n" +
                section("ip -br link", "eth0 UP 02:00:00:00:00:04"))):
            folder = self.root / "99-output-monitor" / subdir
            folder.mkdir(parents=True)
            archive(folder, {host: body})
        cmd = [sys.executable, "-B", str(ROOT / "tools/helper-extract-snmac.py"), "--csv", str(self.master)]
        result = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        actual = list(csv.DictReader(io.StringIO(self.master.read_text())))
        self.assertEqual([r["eth0_mac"] for r in actual],
                         ["02:00:00:00:00:01", "02:00:00:00:00:03", "02:00:00:00:00:04"])
        self.assertEqual([r["sn"] for r in actual], ["MIN-SN002", "BCM-SN001", ""])

    def test_tracker_replays_slots_from_verified_completion_including_mixed_upgrade(self):
        import copy
        from monitor.tools.issue_tracker_cycle_source import read_completed_cycle_evidence
        from test_cases.test_collection_cycle_persistence import WORKER, successful_cycle_result, TOKEN_1, TOKEN_2
        with WORKER.CollectionGate("/fixture-prod", "prod", status_dir=self.root / "status",
                                   enforce_cooldown=False, lane="collection") as gate:
            store = WORKER.CollectionCycleStore(gate=gate)
            for token in (TOKEN_1, TOKEN_2):
                with mock.patch.object(WORKER, "_mint_cycle_run_token", return_value=token):
                    identity = store.allocate_start(process_inspector=lambda _binding: "dead")
                store.publish_launch(identity, pid=4321, boot_id="fixture", process_start_time="9000",
                    argv=["collector"], context={"scope": "prod"}, credential_argv_positions=(),
                    credential_context_names=())
                run = successful_cycle_result(identity)
                if token == TOKEN_2:
                    additional = copy.deepcopy(run["outcomes"][0])
                    additional["source_slot"] = additional["child_result"]["source_slot"] = "spx/prod"
                    run["outcomes"].insert(1, additional)
                    run["summary"]["results"].insert(1, additional["child_result"])
                    run["summary"]["slot_counts"]["spx/prod"] = {"planned": 1, "succeeded": 1, "failed_count": 0}
                store.publish_completion(identity, run)
            old, new = read_completed_cycle_evidence(store)
            self.assertEqual(old.source_slots, ("ethernet/prod", "infiniband/prod", "nvlink/prod"))
            self.assertEqual(new.source_slots, ("ethernet/prod", "spx/prod", "infiniband/prod", "nvlink/prod"))
            self.assertTrue(old.qualifying and new.qualifying)
