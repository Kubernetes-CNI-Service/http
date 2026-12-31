#!/usr/bin/env python3
"""v3.1.24 WT-24-1E tests: cross-net OOB aliases, BCM auto-sync, BF3 LLDP/MAC, A-SU & topology_refresh.

Covers:
1. `monitor/tools/alias_extractor.py`, `ethernet/monitor/post-collect.py` & `02-port-mapping.log` (`#22, #27`):
   - Cross-network OOB alias resolution (`eth` includes `ib`, `nvl`, `server` from `02-devices_config.csv`)
     preventing false `alias_collides_canonical` on `ufm-02` / `ib-sw` / `nvl-sw` OOB links;
   - `[AUTOALIAS] WARN:` logging and bounded `diagnostics` in `latest-b.json["aliases"]`;
   - Auto-sync `04-host-interfaces.csv` via `tools/bcm-device-sync.py` before `live_eth_prov` &
     `analyze_lldp.py` when `common.mgmt.bcm` is enabled, with fail-open `[BCM-SYNC] WARN:` on failure;
   - Default `P1,enP22s22f0np0` & `P2,enP22s22f1np1` rules under `[GB300-GPU]` and `[Gigabyte]`.
2. `tools/lldp-analyze-tool/analyze_lldp.py` (`#31, #33, #36` + Owner `q4`):
   - Unambiguous short-name alias lookup (`su03-682` <-> `su03-682.cm.example.invalid`);
   - BlueField-3 firmware default LLDP `node-<bmc_mac>-device-<dpu_mac>` + BCM MAC matching (`CONFIRMED_HOST_MAC`,
     `WRONG_HOST_MAC`, and `Fix_Group` swap pairing) + same-host swapped NIC MAC detection;
   - Owner `q4` (`matching_when_no_bcm`): `CONFIRMED_SW_SIDE` when `04-host-interfaces.csv` is absent,
     `device_names_match` holds, and `Remote Port` is a valid unicast MAC (preserving `SW_LLDP_PRESENT` on
     non-MAC port mismatch and `WRONG_PEER` on `SW-SW`);
   - Unified 3-section `────` console summary (`Actual Links (lldp)`, `P2P Defined Links (dot)`,
     `Validation Results`) alongside legacy summary lines.
3. Online Google Sheet `A-SU` population & default venv detection (`#21, #26` + Owner `q3`):
   - `prefer_a_fallback_z_su` (`_resolve_link_a_su`);
   - `p2p-to-validation.py` `BasicData` / `<stem>-location.json` population of `Nodes` `Rack`/`Unit` and
     `DC Floor Layout` `ScalableUnit`, plus `topology.py` `a_endpoint.su_number` fallback;
   - `issue-tracker-sync.py` safe `~/.venvs/http/cabletracker/bin/python` auto-probe (`0o022` / uid check)
     and post-engine `ETH Cabling` `A-SU` / `Local SU Number` backfill gated by `format_precheck.py`
     with zero edits to `cabletracker/*`.
4. `tools/topology_refresh.py` (`#35`):
   - `[1/4]`..`[4/4]` live stdout stage progress (suppressed in `--json` mode);
   - Root-owned `monitor/` `sudo -n` handoff and non-interactive graceful fallback to
     `<project>/99-output-monitor/monitor.html` with warning instead of `PermissionError`.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from test_cases.issue_tracker_template import TEMPLATE  # noqa: E402

ALIAS_EXTRACTOR_PATH = ROOT / "monitor/tools/alias_extractor.py"
ETH_POST_COLLECT_PATH = ROOT / "ethernet/monitor/post-collect.py"
PORT_MAP_TEMPLATE_PATH = ROOT / "DAY0-Prepare/template/p2p-rules/02-port-mapping.log"
LLDP_ANALYZER_PATH = ROOT / "tools/lldp-analyze-tool/analyze_lldp.py"
P2P_TO_CVT_PATH = ROOT / "ztp/config/nvos/template/P2P/p2p-to-validation.py"
IB_TOPOLOGY_LIB_PATH = ROOT / "tools/ibdiagnet-analyze-tool/lib/topology.py"
ISSUE_SYNC_PATH = ROOT / "monitor/issue-tracker/issue-tracker-sync.py"
FORMAT_PRECHECK_PATH = ROOT / "monitor/issue-tracker/format_precheck.py"
CABLETRACKER_RUNNER_PATH = ROOT / "monitor/issue-tracker/cabletracker/cabletracker_runner.py"
TOPOLOGY_REFRESH_PATH = ROOT / "tools/topology_refresh.py"

EXPECTED_LOCKED_RUNNER_SHA256 = "35afc63efbb8ce2de31f7e4a010c5679e3df6dba80a5291e0b75656572de430e"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_tar_gz(path: Path, members: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 1798000000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return path


def _make_eth_switch_info(
    hostname: str,
    peers: list[tuple[str, str, str, str]],
    *,
    sn: str = "MT2600ETH101",
    mgmt_mac: str = "02:00:00:10:00:01",
) -> bytes:
    sep = "#" * 60
    widths = (16, 14, 14, 10, 8, 10, 52, 24, 10)
    headers = (
        "Interface", "Admin Status", "Oper Status", "Speed", "MTU",
        "Type", "Remote Host", "Remote Port", "Summary",
    )
    fmt = lambda cols: "".join(str(c).ljust(w) for c, w in zip(cols, widths))
    lines = [
        fmt(headers),
        fmt(tuple("-" * (w - 2) for w in widths)),
    ]
    for port, oper, rhost, rport in peers:
        lines.append(fmt((port, "up", oper, "100G", "9216", "swp", rhost, rport, "ok")))
    body = (
        f"Device: {hostname}\nSwitch Type: ETH (SN5600)\nCollect Time: 2026-12-23 02:00:00\n"
        f"{sep}\n# Execute Command: nv show platform\n{sep}\n"
        f"serial-number  {sn}\nsystem-type    SN5600\nsoftware       Cumulus Linux 5.18.0\nmgmt-mac       {mgmt_mac}\n"
        f"{sep}\n# Execute Command: ip -br link\n{sep}\n"
        f"eth0             UP             {mgmt_mac} <BROADCAST,MULTICAST,UP,LOWER_UP>\n"
        f"{sep}\n# Execute Command: nv show platform inventory\n{sep}\n"
        "Component  HW Version  Model  Serial  State  Type\n"
        "---------  ----------  -----  ------  -----  ----\n"
        "PSU1  A1  M1  S1  ok  psu\nFAN1/1  A1  M2  S2  ok  fan\n"
        f"{sep}\n# Execute Command: nv show system health\n{sep}\nstatus      OK\n"
        f"{sep}\n# Execute Command: nv show interface\n{sep}\n"
        + "\n".join(lines)
        + "\n# Collect complete\n"
    )
    return body.encode("utf-8")


class CrossNetAliasAndBcmAutoSyncTests(unittest.TestCase):
    """Task 1 (`#22, #27`): Cross-net OOB aliases, autoalias diagnostics, BCM auto-sync & port-mapping."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-1e-t1-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_device_status_precedes_background_validation(self):
        post = _load_module("v27_eth_deferred", ETH_POST_COLLECT_PATH)
        project = self.workdir / "DAY0-Prepare/fixture"
        out = project / "99-output-p2p"
        status = project / "99-output-monitor/ethernet/eth-status"
        out.mkdir(parents=True)
        status.mkdir(parents=True)
        archive = self.workdir / "20261230-1241-prod.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            content = _make_eth_switch_info("leaf001", [])
            member = tarfile.TarInfo("leaf001.info")
            member.size = len(content)
            tf.addfile(member, io.BytesIO(content))
        events = []
        def write_status(*_a, **_kw):
            events.append("status")
            (status / "eth-device-status.json").write_text(json.dumps({"source":{"archive":archive.name}}))
            return {"name":"eth-switch-status.json"}
        def enqueue(_status_dir, item, **_kw):
            events.append("enqueue")
            self.assertTrue(item["device_status_published"])
            return 0
        with (
            mock.patch.dict(os.environ, HTTP_ZTP_ETH_HANDOFF="background", HTTP_TOPOLOGY_REFRESH_DEFER_HTML="1"),
            mock.patch.object(post, "_run_optional_switch_status", side_effect=write_status),
            mock.patch.object(post, "submit_or_coalesce_round", side_effect=enqueue),
            mock.patch.object(post, "run_command", return_value=subprocess.CompletedProcess([],0,"","")) as run,
        ):
            self.assertEqual(0, post.main(["--archive",str(archive),"--project-dir",str(project),"--scope","prod"]))
            self.assertEqual(["status","enqueue"],events)
            self.assertEqual(0,post._refresh_html("prod", no_p2p_convert=True))
            run.assert_not_called()
            self.assertEqual(0,post._refresh_html("prod", no_p2p_convert=True, background_report="new.xlsx"))
            run.assert_called_once()

    def test_default_port_mapping_has_p1_p2_for_gb300_and_gigabyte(self) -> None:
        analyzer = _load_module("wt24_lldp_pm", LLDP_ANALYZER_PATH)
        rules = analyzer.load_port_mapping_rules(PORT_MAP_TEMPLATE_PATH)
        for role in ("gb300-gpu", "gigabyte"):
            self.assertIn(role, rules)
            self.assertEqual("enP22s22f0np0", analyzer.normalize_host_port("P1", role=role, port_mapping_rules=rules))
            self.assertEqual("enP22s22f1np1", analyzer.normalize_host_port("P2", role=role, port_mapping_rules=rules))
            self.assertEqual("enP22s22f0np0", analyzer.normalize_host_port("BF-P1", role=role, port_mapping_rules=rules))
            self.assertEqual("enP22s22f1np1", analyzer.normalize_host_port("BF-P2", role=role, port_mapping_rules=rules))

    def test_eth_collect_planned_devices_resolves_ufm_ib_and_nvl_oob_aliases(self) -> None:
        from monitor.tools import alias_extractor
        from tools import device_identity

        dev_csv = self.workdir / "02-devices_config.csv"
        dev_csv.write_text(
            "hostname,type,sn,eth0_mac,eth0_ip\n"
            "oob-leaf01.example.invalid,eth,SN01,02:00:00:01:00:01,192.0.2.11\n"
            "ufm02.example.invalid,server_ufm,SN02,02:00:00:01:00:02,192.0.2.12\n"
            "ib-spine01.example.invalid,ib,SN03,02:00:00:01:00:03,192.0.2.13\n"
            "nvl-sw01.example.invalid,nvl,SN04,02:00:00:01:00:04,192.0.2.14\n",
            encoding="utf-8",
        )
        aliases_csv = self.workdir / "04-device-aliases.csv"
        aliases_csv.write_text(
            "P2P Device Name,Alias\n"
            "ufm02.example.invalid,ufm-02\n"
            "ib-spine01.example.invalid,ib-sw-oob-01\n"
            "nvl-sw01.example.invalid,nvl-rack-oob-01\n",
            encoding="utf-8",
        )
        dot_file = self.workdir / "fabric-lldpq.dot"
        dot_file.write_text(
            'graph "lldp" {\n'
            '  "oob-leaf01":"swp1" -- "ufm-02":"eth0"\n'
            '  "oob-leaf01":"swp2" -- "ib-sw-oob-01":"eth0"\n'
            '  "oob-leaf01":"swp3" -- "nvl-rack-oob-01":"eth0"\n'
            '}\n',
            encoding="utf-8",
        )
        manual_snap = device_identity.read_device_aliases(aliases_csv)
        planned = alias_extractor.collect_planned_devices(
            network="eth",
            dot_path=dot_file,
            devices_csv_path=dev_csv,
            manual_aliases=manual_snap,
        )
        planned_hosts = {h for _n, h in planned}
        self.assertIn("ufm02.example.invalid", planned_hosts)
        self.assertIn("ib-spine01.example.invalid", planned_hosts)
        self.assertIn("nvl-sw01.example.invalid", planned_hosts)
        self.assertNotIn("ufm-02", planned_hosts)
        self.assertNotIn("ib-sw-oob-01", planned_hosts)
        self.assertNotIn("nvl-rack-oob-01", planned_hosts)

        archive = _write_tar_gz(
            self.workdir / "20261223-0200-prod.tar.gz",
            {
                "collection.json": json.dumps(
                    {
                        "environment": "prod",
                        "subset": False,
                        "partial": False,
                        "failed_count": 0,
                        "planned_devices": ["oob-leaf01.example.invalid"],
                    }
                ).encode("utf-8"),
                "oob-leaf01.info": _make_eth_switch_info(
                    "su1-oob-leaf01.example.invalid",
                    [
                        ("swp1", "up", "ufm-02", "eth0"),
                        ("swp2", "up", "ib-sw-oob-01", "eth0"),
                        ("swp3", "up", "nvl-rack-oob-01", "eth0"),
                    ],
                ),
            },
        )
        ext_res = alias_extractor.extract_auto_aliases(
            aliases_path=aliases_csv,
            snapshot_path=archive,
            network="eth",
            dot_path=dot_file,
            devices_csv_path=dev_csv,
        )
        self.assertTrue(ext_res.all_verified, f"Unexpected alias diagnostics: {ext_res.snapshot.diagnostics} / {ext_res.diagnostics}")
        self.assertEqual((), ext_res.snapshot.diagnostics)

    def test_post_collect_bcm_auto_sync_and_autoalias_diagnostics_workflow(self) -> None:
        """Multi-script workflow: `post-collect.py` runs `bcm-device-sync.py` before provenance/analyzer & logs autoalias diags."""
        repo = self.workdir / "mini-repo"
        for rel in (
            "ethernet/monitor/post-collect.py",
            "tools/lldp-analyze-tool/analyze_lldp.py",
            "tools/lldp-analyze-tool/build_report.py",
            "tools/project_contract.py",
            "tools/project_loader.py",
            "tools/project_pointer.py",
            "tools/cli_args.py",
            "tools/device_identity.py",
            "tools/fs_atomic.py",
            "tools/log_rotation.py",
            "tools/collection_archive.py",
            "tools/p2p_project_rules.py",
            "tools/topology_miswire_attribution.py",
            "monitor/tools/alias_extractor.py",
            "ztp/tools/p2p_standardize.py",
            "ztp/tools/topology_rules.py",
        ):
            src = ROOT / rel
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        for pkg_init in ("tools/__init__.py", "monitor/__init__.py", "monitor/tools/__init__.py", "ztp/__init__.py", "ztp/tools/__init__.py"):
            init_src = ROOT / pkg_init
            init_dst = repo / pkg_init
            init_dst.parent.mkdir(parents=True, exist_ok=True)
            if init_src.is_file():
                shutil.copy2(init_src, init_dst)
            else:
                init_dst.write_text("", encoding="utf-8")
        (repo / "ethernet/monitor/analyze-tool").symlink_to("../../tools/lldp-analyze-tool/analyze_lldp.py")

        # Lightweight stub for generate-monitor-html.py
        html_stub = repo / "monitor/generate-monitor-html.py"
        html_stub.parent.mkdir(parents=True, exist_ok=True)
        html_stub.write_text(
            "#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n"
            "(Path(__file__).resolve().parent / 'monitor.html').write_text('<html>ok</html>', encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        html_stub.chmod(0o755)

        project = repo / "DAY0-Prepare/proj-bcm"
        (project / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (project / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        eth_info = project / "99-output-monitor/ethernet/eth-info"
        eth_status = project / "99-output-monitor/ethernet/eth-status"
        eth_info.mkdir(parents=True, exist_ok=True)
        eth_status.mkdir(parents=True, exist_ok=True)
        os.symlink("proj-bcm", repo / "DAY0-Prepare/activate-project")
        os.symlink(project / "99-output-p2p", repo / "monitor/99-output-p2p")
        os.symlink(project / "99-output-monitor", repo / "monitor/99-output-monitor")

        (project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  timezone: UTC\n"
            "  mgmt:\n"
            "    bcm:\n"
            "      status: enabled\n"
            "      endpoint: https://192.0.2.50:8081\n"
            "      verify_tls: false\n",
            encoding="utf-8",
        )
        (project / "02-devices_config.csv").write_text(
            "hostname,type,sn,eth0_mac,eth0_ip\n"
            "leaf01.example.invalid,eth,SN101,02:00:00:10:00:01,192.0.2.101\n",
            encoding="utf-8",
        )
        # Intentional duplicate alias conflict on row 3 to also exercise [AUTOALIAS] WARN + aliases_info["diagnostics"]
        (project / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "gpu-node-01,su03-682.cm.example.invalid\n"
            "other-node-99,su03-682.cm.example.invalid\n",
            encoding="utf-8",
        )
        (project / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n[GB300-GPU]\ngpu-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, project / "p2p-rules/02-port-mapping.log")
        (project / "p2p-rules/03-splitter.log").write_text("", encoding="utf-8")

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "BasicData"
        ws.append(["SU/POD", "Name"])
        ws.append(["SU1", "leaf01"])
        ws.append(["SU1", "gpu-node-01"])
        real_p2p = project / "fabric.xlsx"
        wb.save(real_p2p)
        wb.close()
        os.symlink("fabric.xlsx", project / "p2p.xlsx")

        from ztp.tools import p2p_standardize
        loc_payload = p2p_standardize.extract_basicdata_locations(
            real_p2p,
            expected_sha256=_sha256_file(real_p2p),
            devices_csv_path=project / "02-devices_config.csv",
        )
        p2p_standardize.write_location_json(project / "99-output-p2p/fabric-location.json", loc_payload)

        dot_path = project / "99-output-p2p/fabric-lldpq.dot"
        dot_path.write_text(
            'graph "lldp" {\n'
            '  "leaf01":"swp1" -- "gpu-node-01":"P1"\n'
            '}\n',
            encoding="utf-8",
        )

        # Spy `tools/bcm-device-sync.py`: writes `04-host-interfaces.csv` on round 1, exits 1 on round 2
        bcm_marker = self.workdir / "bcm-sync-mode.txt"
        bcm_marker.write_text("ok", encoding="utf-8")
        bcm_spy = repo / "tools/bcm-device-sync.py"
        bcm_spy.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\nfrom pathlib import Path\n"
            "mode = Path(" + repr(str(bcm_marker)) + ").read_text(encoding='utf-8').strip()\n"
            "if mode != 'ok':\n"
            "    sys.stderr.write('simulated BCM connection timeout\\n')\n"
            "    sys.exit(1)\n"
            "proj = Path(sys.argv[sys.argv.index('--project-dir') + 1])\n"
            "(proj / '04-host-interfaces.csv').write_text(\n"
            "    'source,hostname,sn,interface,mac,ip,bond_master,timestamp\\n'\n"
            "    'bcm,gpu-node-01,SN-GPU1,enP22s22f0np0,02:00:00:cc:dd:02,192.0.2.201,,2026-12-23T02:00:00Z\\n',\n"
            "    encoding='utf-8',\n"
            ")\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        bcm_spy.chmod(0o755)

        arch1 = _write_tar_gz(
            eth_info / "20261223-0200-prod.tar.gz",
            {
                "collection.json": json.dumps(
                    {
                        "environment": "prod",
                        "subset": False,
                        "partial": False,
                        "failed_count": 0,
                        "planned_count": 1,
                        "device_count": 1,
                        "planned_devices": ["leaf01.example.invalid"],
                    }
                ).encode("utf-8"),
                "leaf01.info": _make_eth_switch_info(
                    "leaf01.example.invalid",
                    [
                        (
                            "swp1",
                            "up",
                            "node-02-00-00-aa-bb-01-device-02-00-00-cc-dd-01",
                            "02:00:00:cc:dd:02",
                        )
                    ],
                ),
            },
        )
        run1 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(repo / "ethernet/monitor/post-collect.py"),
                "--archive",
                str(arch1),
                "--scope",
                "prod",
                "--project-dir",
                str(project),
                "--status-dir",
                str(eth_status),
                "--no-p2p-convert",
            ],
            cwd=repo,
            env={**os.environ, "HTTP_ZTP_ETH_HANDOFF": "foreground", "HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY": "0"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        combined1 = run1.stdout + run1.stderr
        self.assertEqual(0, run1.returncode, combined1)
        self.assertTrue((project / "04-host-interfaces.csv").is_file())
        self.assertIn("[AUTOALIAS] WARN:", combined1)
        latest_b = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("verified", latest_b["verified_state"])
        self.assertFalse(latest_b["aliases"]["all_verified"])
        self.assertTrue(latest_b["aliases"].get("diagnostics"))
        wire_doc = json.loads(Path(latest_b["payload"]["path"]).read_text(encoding="utf-8"))
        self.assertEqual("CONFIRMED_HOST_MAC", wire_doc["rows"][0]["lldp_status"])
        self.assertEqual("SUCCESS", wire_doc["rows"][0]["status"])

        # Round 2: `bcm-device-sync.py` fails -> fail-open with `[BCM-SYNC] WARN:`
        bcm_marker.write_text("fail", encoding="utf-8")
        arch2 = _write_tar_gz(
            eth_info / "20261223-0205-prod.tar.gz",
            {
                "collection.json": json.dumps(
                    {
                        "environment": "prod",
                        "subset": False,
                        "partial": False,
                        "failed_count": 0,
                        "planned_count": 1,
                        "device_count": 1,
                        "planned_devices": ["leaf01.example.invalid"],
                    }
                ).encode("utf-8"),
                "leaf01.info": _make_eth_switch_info(
                    "leaf01.example.invalid",
                    [
                        (
                            "swp1",
                            "up",
                            "node-02-00-00-aa-bb-01-device-02-00-00-cc-dd-01",
                            "02:00:00:cc:dd:02",
                        )
                    ],
                ),
            },
        )
        run2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(repo / "ethernet/monitor/post-collect.py"),
                "--archive",
                str(arch2),
                "--scope",
                "prod",
                "--project-dir",
                str(project),
                "--status-dir",
                str(eth_status),
                "--no-p2p-convert",
            ],
            cwd=repo,
            env={**os.environ, "HTTP_ZTP_ETH_HANDOFF": "foreground", "HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY": "0"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        combined2 = run2.stdout + run2.stderr
        self.assertEqual(0, run2.returncode, combined2)
        self.assertIn("[BCM-SYNC] WARN:", combined2)


class AnalyzeLldpBf3ShortAliasAndSummaryTests(unittest.TestCase):
    """Task 2 (`#31, #33, #36` + Owner `q4`): Short-name alias, BF3 firmware LLDP, no-BCM MAC & 3-box summary."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-1e-t2-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.analyzer = _load_module("wt24_lldp_analyzer", LLDP_ANALYZER_PATH)

    def test_short_name_alias_lookup_unambiguous_and_collision_safe(self) -> None:
        aliases = {
            "gpu-srv-682": frozenset({"su03-682.cm.example.invalid"}),
            "ambig-a": frozenset({"shared-short.a.example.invalid"}),
            "ambig-b": frozenset({"shared-short.b.example.invalid"}),
            "canon-collide.other.example.invalid": frozenset(),
            "holder-x": frozenset({"canon-collide.cm.example.invalid"}),
        }
        self.assertTrue(self.analyzer.device_names_match("su03-682", "gpu-srv-682", aliases))
        self.assertTrue(self.analyzer.device_names_match("su03-682.cm.example.invalid", "gpu-srv-682", aliases))
        self.assertFalse(self.analyzer.device_names_match("shared-short", "ambig-a", aliases))
        self.assertFalse(self.analyzer.device_names_match("shared-short", "ambig-b", aliases))
        self.assertFalse(self.analyzer.device_names_match("canon-collide", "holder-x", aliases))

    def test_bf3_firmware_lldp_mac_swap_attribution_and_3box_summary(self) -> None:
        proj = self.workdir / "proj-bf3"
        (proj / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (proj / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n[GB300-GPU]\ngpu-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, proj / "p2p-rules/02-port-mapping.log")
        (proj / "p2p-rules/03-splitter.log").write_text("", encoding="utf-8")
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "gpu-01,su03-601.cm.example.invalid\n"
            "gpu-02,su03-602.cm.example.invalid\n"
            "gpu-03,su03-603.cm.example.invalid\n"
            "gpu-04,su03-604.cm.example.invalid\n",
            encoding="utf-8",
        )
        (proj / "04-host-interfaces.csv").write_text(
            "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
            # BCM short hostnames!
            "bcm,su03-601,SN601,rf0,02:00:00:aa:bb:01,192.0.2.61,,2026-12-23T01:00:00Z\n"
            "bcm,su03-601,SN601,enP22s22f0np0,02:00:00:cc:dd:02,198.51.100.61,,2026-12-23T01:00:00Z\n"
            # gpu-02 (`su03-602`): P1 & P2 cables swapped under BF3 firmware LLDP!
            "bcm,su03-602,SN602,rf0,02:00:00:aa:bb:02,192.0.2.62,,2026-12-23T01:00:00Z\n"
            "bcm,su03-602,SN602,enP22s22f0np0,02:00:00:cc:dd:12,198.51.100.62,,2026-12-23T01:00:00Z\n"
            "bcm,su03-602,SN602,enP22s22f1np1,02:00:00:cc:dd:13,198.51.100.63,,2026-12-23T01:00:00Z\n"
            # gpu-03 (`su03-603`): OS hostname advertised, P1 & P2 MACs swapped!
            "bcm,su03-603,SN603,enP22s22f0np0,02:00:00:cc:dd:22,198.51.100.64,,2026-12-23T01:00:00Z\n"
            "bcm,su03-603,SN603,enP22s22f1np1,02:00:00:cc:dd:23,198.51.100.65,,2026-12-23T01:00:00Z\n"
            # gpu-04 (`su03-604`): conflicting BMC MAC check (02:00:00:aa:bb:99 belongs to another host)
            "bcm,su03-604,SN604,enP22s22f0np0,02:00:00:cc:dd:32,198.51.100.66,,2026-12-23T01:00:00Z\n"
            "bcm,su03-999,SN999,rf0,02:00:00:aa:bb:99,192.0.2.99,,2026-12-23T01:00:00Z\n",
            encoding="utf-8",
        )
        dot_file = self.workdir / "bf3-lldpq.dot"
        dot_file.write_text(
            'graph "lldp" {\n'
            '  "leaf01":"swp1" -- "gpu-01":"P1"\n'
            '  "leaf01":"swp2" -- "gpu-02":"P1"\n'
            '  "leaf01":"swp3" -- "gpu-02":"P2"\n'
            '  "leaf01":"swp4" -- "gpu-03":"P1"\n'
            '  "leaf01":"swp5" -- "gpu-03":"P2"\n'
            '  "leaf01":"swp6" -- "gpu-04":"P1"\n'
            '}\n',
            encoding="utf-8",
        )
        archive = _write_tar_gz(
            self.workdir / "20261223-0210-prod.tar.gz",
            {
                "leaf01.info": _make_eth_switch_info(
                    "leaf01",
                    [
                        ("swp1", "up", "node-02-00-00-aa-bb-01-device-02-00-00-cc-dd-01", "02:00:00:cc:dd:02"),
                        ("swp2", "up", "node-02-00-00-aa-bb-02-device-02-00-00-cc-dd-11", "02:00:00:cc:dd:13"),
                        ("swp3", "up", "node-02-00-00-aa-bb-02-device-02-00-00-cc-dd-11", "02:00:00:cc:dd:12"),
                        ("swp4", "up", "su03-603", "02:00:00:cc:dd:23"),
                        ("swp5", "up", "su03-603", "02:00:00:cc:dd:22"),
                        ("swp6", "up", "node-02-00-00-aa-bb-99-device-02-00-00-cc-dd-31", "02:00:00:cc:dd:32"),
                    ],
                )
            },
        )
        out_dir = self.workdir / "out"
        payload_json = self.workdir / "payload.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(LLDP_ANALYZER_PATH),
                "--project-dir",
                str(proj),
                "--archive",
                str(archive),
                "--dot",
                str(dot_file),
                "--inventory",
                str(proj / "p2p-rules/01-inventory.log"),
                "--device-aliases",
                str(proj / "04-device-aliases.csv"),
                "--output-dir",
                str(out_dir),
                "--payload-json",
                str(payload_json),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        # Check unified 3-box summary + legacy lines
        for marker in (
            "Actual Links (lldp)",
            "Collected switches",
            "Total analyzed",
            "SW-Host (SW-OTHER)",
            "P2P Defined Links (dot)",
            "Validation Results",
            "Matching",
            "Miswired",
            "Expected DOT:",
            "Latest archive:",
            "Collected switches: 1; analyzed links: 6",
            "Status:",
            "Unexpected LLDP links:",
            "Generated:",
        ):
            self.assertIn(marker, proc.stdout)

        payload = json.loads(payload_json.read_text(encoding="utf-8"))
        matching = {r["interface_a"]: r for r in payload["matching_links"]}
        loose_matching = {r["interface_a"]: r for r in payload["loose_matching_links"]}
        miswired = {r["interface_a"]: r for r in payload["miswired_links"]}
        self.assertEqual({}, matching)
        self.assertIn("swp1", loose_matching)
        self.assertEqual("CONFIRMED_HOST_MAC", loose_matching["swp1"]["status"])
        self.assertIn("su03-601:enP22s22f0np0", loose_matching["swp1"]["detail"])

        for p in ("swp2", "swp3", "swp4", "swp5"):
            self.assertIn(p, miswired)
            self.assertEqual("WRONG_HOST_MAC", miswired[p]["status"])
            self.assertIn("(BCM MAC ->", miswired[p]["detail"])
            self.assertTrue(miswired[p].get("fix_group"), f"Expected Fix_Group swap pairing on {p}: {miswired[p]}")
        self.assertEqual(miswired["swp2"]["fix_group"], miswired["swp3"]["fix_group"])
        self.assertEqual(miswired["swp4"]["fix_group"], miswired["swp5"]["fix_group"])

        # Conflicting bmc_mac on swp6 must NOT be promoted to CONFIRMED_HOST_MAC
        self.assertIn("swp6", miswired)
        self.assertEqual("SW_LLDP_PRESENT", miswired["swp6"]["status"])
        self.assertIn("su03-999", miswired["swp6"]["detail"])

    def test_single_member_bond_keeps_exact_fdb_match_with_extra_unknown_mac(self):
        a = self.analyzer
        expected_mac = "02:00:00:00:00:11"
        unknown = "02:00:00:00:00:12"
        other = "02:00:00:00:00:13"
        csv_path = self.workdir / "04-host-interfaces.csv"
        csv_path.write_text("source,hostname,sn,interface,mac,ip,bond_master,timestamp,guid\n"
                            f"data,vast01,,eth0,{expected_mac},,,,\n"
                            f"data,vast02,,eth0,{other},,,,\n")
        host_index, warnings = a.load_host_interfaces_index(csv_path)
        self.assertFalse(warnings)
        link = a.ExpectedLink(a.Endpoint("leaf", "swp1"), a.Endpoint("vast01", "eth0"), 1)
        def check(macs, *, members=1, port=unknown):
            state = a.InterfaceState("swp1", "up", "up", "100G", "swp", "vast01", port)
            l2 = a.SwitchL2State(port_to_bond={"swp1": "bond1"},
                                 bond_to_slaves={"bond1": ["swp1", "swp2"][:members]},
                                 fdb_by_ifname={"bond1": [a.FdbRecord(m, "bond1") for m in macs]})
            return a.analyze_link(link, {"leaf": {"swp1": state}}, {"leaf"}, {},
                                  host_index=host_index, switch_l2_states={"leaf": l2})
        result = check([unknown, expected_mac])
        self.assertEqual("CONFIRMED_HOST_MAC", result.status)
        self.assertIn(expected_mac, result.detail)
        self.assertIn(unknown, result.detail)
        self.assertNotEqual("CONFIRMED_HOST_MAC", check([unknown]).status)
        self.assertNotEqual("CONFIRMED_HOST_MAC", check([unknown, expected_mac], members=2).status)
        self.assertEqual("WRONG_HOST_MAC", check([expected_mac, other]).status)
        conflict = check([expected_mac, other], port=expected_mac)
        self.assertEqual("WRONG_HOST_MAC", conflict.status)
        self.assertIn(other, conflict.detail)
        self.assertIn(unknown, check([expected_mac, unknown], port=expected_mac).detail)
        self.assertEqual("unconfirmed_links", check([unknown]).category)
        self.assertNotEqual("CONFIRMED_HOST_MAC", check([expected_mac, unknown], port="eth9").status)

    def test_mac_port_without_registered_evidence_cannot_confirm_a_peer(self) -> None:
        aliases = {"gpu-01": frozenset({"su03-601.cm.example.invalid"})}
        eth_names = {"leaf01", "leaf02"}
        snapshots = {
            "leaf01": {
                "swp1": self.analyzer.InterfaceState("swp1", "up", "up", "100G", "swp", "su03-601", "02:00:00:cc:dd:02"),
                "swp2": self.analyzer.InterfaceState("swp2", "up", "up", "100G", "swp", "su03-601", "eth9"),
                "swp3": self.analyzer.InterfaceState("swp3", "up", "up", "100G", "swp", "leaf02", "02:00:00:10:00:02"),
            },
            "leaf02": {
                "swp3": self.analyzer.InterfaceState("swp3", "up", "up", "100G", "swp", "leaf01", "swp3"),
            },
        }
        empty_hi = self.analyzer.HostInterfacesIndex()
        self.assertFalse(empty_hi.present)

        r_mac = self.analyzer.analyze_link(
            self.analyzer.ExpectedLink(
                self.analyzer.Endpoint("leaf01", "swp1"),
                self.analyzer.Endpoint("gpu-01", "P1"),
                1,
            ),
            snapshots,
            eth_names,
            aliases,
            host_index=empty_hi,
        )
        assert r_mac is not None
        self.assertEqual("NO_LLDP", r_mac.status)

        r_non_mac = self.analyzer.analyze_link(
            self.analyzer.ExpectedLink(
                self.analyzer.Endpoint("leaf01", "swp2"),
                self.analyzer.Endpoint("gpu-01", "eth0"),
                2,
            ),
            snapshots,
            eth_names,
            aliases,
            host_index=empty_hi,
        )
        assert r_non_mac is not None
        self.assertEqual("SW_LLDP_PRESENT", r_non_mac.status)

        r_sw_sw = self.analyzer.analyze_link(
            self.analyzer.ExpectedLink(
                self.analyzer.Endpoint("leaf01", "swp3"),
                self.analyzer.Endpoint("leaf02", "swp3"),
                3,
            ),
            snapshots,
            eth_names,
            aliases,
            host_index=empty_hi,
        )
        assert r_sw_sw is not None
        self.assertEqual("WRONG_PEER", r_sw_sw.status)


class OnlineASuAndEngineVenvTests(unittest.TestCase):
    """Task 3 (`#21, #26` + Owner `q3`): IB CVT + ETH Cabling `A-SU` & default venv detection."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-1e-t3-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_locked_cabletracker_runner_untouched(self) -> None:
        self.assertEqual(EXPECTED_LOCKED_RUNNER_SHA256, _sha256_file(CABLETRACKER_RUNNER_PATH))

    def test_ib_cvt_basicdata_populates_rack_ru_su_and_circuit_a_su_fallback(self) -> None:
        cvt_mod = _load_module("wt24_p2p_to_cvt", P2P_TO_CVT_PATH)
        sys.path.insert(0, str(ROOT / "tools/ibdiagnet-analyze-tool"))
        topo_mod = _load_module("wt24_ib_topo", IB_TOPOLOGY_LIB_PATH)

        work = self.workdir / "ib-cvt"
        work.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx", work / "cvt-template.xlsx")
        (work / "01-inventory.log").write_text(
            "[IB-SW]\nib-spine*\nib-leaf*\n[GB300-GPU]\ngpu-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, work / "02-port-mapping.log")
        (work / "03-splitter.log").write_text("", encoding="utf-8")
        (work / "02-devices_config.csv").write_text(
            "hostname,type\nib-spine-01,ib\nib-leaf-04,ib\n",
            encoding="utf-8",
        )

        # Build P2P workbook where CL/CS sheet has NO Rack/U columns, while BasicData provides Floor/Rack/RU/SU!
        p2p_xlsx = work / "p2p.xlsx"
        wb = openpyxl.Workbook()
        ws_bd = wb.active
        ws_bd.title = "BasicData"
        ws_bd.append(["Floor", "Rack", "RU", "SU/POD", "Hostname"])
        ws_bd.append(["2F", "R01", "40", "Core", "ib-spine-01"])
        ws_bd.append(["2F", "R04", "22", "SU04", "ib-leaf-04"])
        ws_cl = wb.create_sheet("IB-CL-Links")
        ws_cl.append(["Hostname", "Port", "Hostname", "Port"])
        ws_cl.append(["ib-spine-01", "1/1/1", "ib-leaf-04", "1/1/1"])
        wb.save(p2p_xlsx)
        wb.close()

        out_cvt = work / "output-p2p/p2p-cvt.xlsx"
        prev_base = os.environ.get("XLSX_TO_CSV_BASE_DIR")
        os.environ["XLSX_TO_CSV_BASE_DIR"] = str(work)
        try:
            ns = cvt_mod.parse_args(["-o", str(out_cvt), "--fabric-id", "FAB1"])
            cvt_mod.convert(ns)
        finally:
            if prev_base is None:
                os.environ.pop("XLSX_TO_CSV_BASE_DIR", None)
            else:
                os.environ["XLSX_TO_CSV_BASE_DIR"] = prev_base

        self.assertTrue(out_cvt.is_file())
        wb_out = openpyxl.load_workbook(out_cvt, read_only=True, data_only=True)
        try:
            nodes_rows = [list(r) for r in wb_out["Nodes"].iter_rows(values_only=True)]
            layout_rows = [list(r) for r in wb_out["DC Floor Layout"].iter_rows(values_only=True)]
        finally:
            wb_out.close()

        nodes_by_name = {r[4]: r for r in nodes_rows[1:]}
        self.assertEqual(("R01", "40"), (nodes_by_name["ib-spine-01"][1], str(nodes_by_name["ib-spine-01"][2])))
        self.assertEqual(("R04", "22"), (nodes_by_name["ib-leaf-04"][1], str(nodes_by_name["ib-leaf-04"][2])))

        layout_by_rack = {r[3]: r for r in layout_rows[1:]}
        self.assertEqual("Core", layout_by_rack["R01"][2])
        self.assertEqual("SU4", layout_by_rack["R04"][2])

        # Verify `topology.py` applies `prefer_a_fallback_z_su` on `a_endpoint.su_number`
        plan = topo_mod.parse_plan(out_cvt, ROOT / "tools/ibdiagnet-analyze-tool/config/port_profiles.csv")
        iblink_log = work / "sample_iblinkinfo.log"
        iblink_log.write_text(
            'Switch: 0x0200000000000001 MF0;ib-spine-01:QM9700/U1:\n'
            '      1    1[  ] ==( 4X       53.125 Gbps Active/  LinkUp)==>      2    1[  ] "MF0;ib-leaf-04:QM9700/U1" ( )\n'
            'Switch: 0x0200000000000004 MF0;ib-leaf-04:QM9700/U1:\n'
            '      2    1[  ] ==( 4X       53.125 Gbps Active/  LinkUp)==>      1    1[  ] "MF0;ib-spine-01:QM9700/U1" ( )\n',
            encoding="utf-8",
        )
        circuits = topo_mod.build_cvt_payload_from_iblinkinfo(plan, iblink_log, collected_epoch=1798000000.0)
        self.assertEqual(1, len(circuits))
        self.assertEqual("ib-spine-01", circuits[0]["a_endpoint"]["node"])
        self.assertEqual("SU4", circuits[0]["a_endpoint"]["su_number"])
        self.assertEqual("SU4", circuits[0]["z_endpoint"]["su_number"])

    def test_issue_tracker_sync_auto_detects_safe_home_venv_python(self) -> None:
        sync_mod = _load_module("wt24_it_sync_venv", ISSUE_SYNC_PATH)
        fake_home = self.workdir / "home-safe"
        venv_bin = fake_home / ".venvs/http/cabletracker/bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        for p in (
            fake_home,
            fake_home / ".venvs",
            fake_home / ".venvs/http",
            fake_home / ".venvs/http/cabletracker",
            venv_bin,
        ):
            p.chmod(0o755)
        fake_py = venv_bin / "python"
        fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_py.chmod(0o755)

        with mock.patch.dict(os.environ, {"HOME": str(fake_home)}), mock.patch.object(
            sync_mod, "CONTAINER_ENGINE_PYTHON", str(self.workdir / "nonexistent-container-python"), create=True
        ):
            parsed_auto = sync_mod.parse_args([])
            self.assertEqual(str(fake_py), parsed_auto.engine_python)
            parsed_explicit = sync_mod.parse_args(["--engine-python", "/custom/bin/python3"])
            self.assertEqual("/custom/bin/python3", parsed_explicit.engine_python)

            # Group-writable `.venvs/http/cabletracker` (`0o775`) must be rejected -> fallback to sys.executable
            (fake_home / ".venvs/http/cabletracker").chmod(0o775)
            parsed_unsafe = sync_mod.parse_args([])
            self.assertEqual(sys.executable, parsed_unsafe.engine_python)

    def test_eth_cabling_a_su_backfill_and_format_precheck_gate(self) -> None:
        sync_mod = _load_module("wt24_it_sync_asu", ISSUE_SYNC_PATH)
        precheck_mod = _load_module("wt24_fmt_precheck", FORMAT_PRECHECK_PATH)

        self.assertEqual("SU4", sync_mod._resolve_link_a_su("Core", "SU4"))
        self.assertEqual("SU4", sync_mod._resolve_link_a_su("", "SU4"))
        self.assertEqual("SU2", sync_mod._resolve_link_a_su("SU2", "SU4"))
        self.assertEqual("Core", sync_mod._resolve_link_a_su("Core", "Core"))
        self.assertEqual("", sync_mod._resolve_link_a_su("", ""))

        proj = self.workdir / "proj-eth-asu"
        (proj / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "gpu-srv-04,su04-host01.cm.example.invalid\n",
            encoding="utf-8",
        )
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "BasicData"
        ws.append(["SU/POD", "Hostname"])
        ws.append(["Core", "oob-core-01"])
        ws.append(["Core", "oob-core-02"])
        ws.append(["SU04", "gpu-srv-04"])
        ws.append(["SU02", "eth-leaf-02"])
        p2p_file = proj / "site-eth.xlsx"
        wb.save(p2p_file)
        wb.close()
        os.symlink("site-eth.xlsx", proj / "p2p.xlsx")

        from ztp.tools import p2p_standardize
        loc_doc = p2p_standardize.extract_basicdata_locations(
            p2p_file,
            expected_sha256=_sha256_file(p2p_file),
        )
        p2p_standardize.write_location_json(proj / "99-output-p2p/site-eth-location.json", loc_doc)

        # Build in-memory Google Sheets mock matching Tracker_template_v3 `ETH Cabling`
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        idx = {name: i for i, name in enumerate(headers)}

        def _make_row(
            fid: str,
            a_su: str,
            a_node: str,
            z_node: str,
            *,
            a_port: str = "swp1",
            status: str = "New",
        ) -> list[str]:
            r = [""] * len(headers)
            r[idx["Fault ID"]] = fid
            r[idx["A-SU"]] = a_su
            r[idx["A-Node"]] = a_node
            r[idx["A-Port"]] = a_port
            r[idx["Z-Node"]] = z_node
            r[idx["Status"]] = status
            return r

        sheet_rows: list[list[str]] = [
            list(eth_tpl["title"]),
            headers,
            _make_row("NV30001", "", "oob-core-01", "su04-host01", a_port="swp1"),   # Core -> Z in SU4 => SU4
            _make_row("NV30002", "MANUAL", "eth-leaf-02", "oob-core-01", a_port="swp2"),  # non-empty operator value => NEVER overwritten!
            _make_row("NV30003", "", "oob-core-01", "oob-core-02", a_port="swp3"),   # both Core => Core
            _make_row("NV30004", "", "eth-leaf-02", "oob-core-01", a_port="swp4"),   # A in SU2 => SU2
            _make_row("NV30005", "", "eth-leaf-02", "oob-core-01", a_port="swp5", status="Closed"),  # Closed => untouched!
            _make_row("ETH-006", "", "eth-leaf-02", "oob-core-01", a_port="swp6"),   # non-NV\d+ Fault ID => untouched!
            _make_row("NV30007", "", "eth-leaf-02", "oob-core-01", a_port=""),       # empty A-Port => untouched!
            _make_row("NV30008", "Core", "eth-leaf-02", "oob-core-01", a_port="swp8"),  # existing non-empty => untouched!
        ]
        recorded_batches: list[dict] = []

        class _FakeReq:
            def __init__(self, fn):
                self._fn = fn

            def execute(self):
                return self._fn()

        class _FakeValues:
            def get(self, *, spreadsheetId, range):
                if range.endswith("!A1"):
                    return _FakeReq(lambda: {"values": [[sheet_rows[0][0]]]})
                if range.endswith("!2:2"):
                    return _FakeReq(lambda: {"values": [list(sheet_rows[1])]})
                if range.endswith("!1:2"):
                    return _FakeReq(lambda: {"values": [list(sheet_rows[0]), list(sheet_rows[1])]})
                return _FakeReq(lambda: {"values": [list(r) for r in sheet_rows]})

            def batchUpdate(self, *, spreadsheetId, body):
                def _apply():
                    recorded_batches.append(copy.deepcopy(body))
                    for item in body.get("data", []):
                        _sh, r1, r2, c1, c2 = precheck_mod.parse_range(item["range"])
                        assert r1 == r2 and c1 == c2
                        while len(sheet_rows[r1 - 1]) < c1:
                            sheet_rows[r1 - 1].append("")
                        sheet_rows[r1 - 1][c1 - 1] = item["values"][0][0]
                    return {"totalUpdatedCells": len(body.get("data", []))}

                return _FakeReq(_apply)

        class _FakeSpreadsheets:
            def get(self, *, spreadsheetId, fields=None):
                return _FakeReq(lambda: {"sheets": [{"properties": {"sheetId": 10, "title": "ETH Cabling"}}]})

            def values(self):
                return _FakeValues()

        class _FakeService:
            def spreadsheets(self):
                return _FakeSpreadsheets()

        fake_svc = _FakeService()

        # Verify `format_precheck.Policy` rejects header-row writes and permits data-row A-SU writes
        doc_gate = precheck_mod.document_from_service(fake_svc, "1" + "S" * 43)
        pol = precheck_mod.Policy(doc_gate, ["ETH Cabling"])
        with self.assertRaises(precheck_mod.FormatChange):
            pol.values_write("batchUpdate", {"body": {"data": [{"range": "'ETH Cabling'!H2", "values": [["SU4"]]}]}})
        with self.assertRaises(precheck_mod.ShadowFinished):
            pol.values_write("batchUpdate", {"body": {"data": [{"range": "'ETH Cabling'!H3", "values": [["SU4"]]}]}})

        logs: list[str] = []
        res = sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "S" * 43,
            cabling_sheet="ETH Cabling",
            service=fake_svc,
            allow_online_write=True,
            log=logs.append,
        )
        self.assertEqual("synced", res["status"])
        self.assertEqual(3, res["updated"])
        self.assertEqual(1, len(recorded_batches))
        self.assertEqual("SU4", sheet_rows[2][idx["A-SU"]])
        self.assertEqual("MANUAL", sheet_rows[3][idx["A-SU"]])
        self.assertEqual("Core", sheet_rows[4][idx["A-SU"]])
        self.assertEqual("SU2", sheet_rows[5][idx["A-SU"]])
        self.assertEqual("", sheet_rows[6][idx["A-SU"]])
        self.assertEqual("", sheet_rows[7][idx["A-SU"]])
        self.assertEqual("", sheet_rows[8][idx["A-SU"]])
        self.assertEqual("Core", sheet_rows[9][idx["A-SU"]])

        # Verify missing A-Port / Local Port column returns missing-columns & logs warning
        broken_headers = ["DroppedPort" if h == "A-Port" else h for h in headers]
        sheet_rows[1] = broken_headers
        miss_logs: list[str] = []
        miss_res = sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "S" * 43,
            cabling_sheet="ETH Cabling",
            service=fake_svc,
            log=miss_logs.append,
        )
        self.assertEqual("missing-columns", miss_res["status"])
        self.assertEqual(0, miss_res["updated"])
        self.assertTrue(any("missing" in ln.lower() for ln in miss_logs), miss_logs)

        # Verify handle_domain checks asu_res["status"] and logs warning on abnormal status
        import inspect
        hd_src = inspect.getsource(sync_mod.handle_domain)
        self.assertIn('asu_res.get("status")', hd_src)
        self.assertIn("ETH: WARN: A-SU backfill", hd_src)


class TopologyRefreshProgressAndSudoFallbackTests(unittest.TestCase):
    """Task 4 (`#35`): `[1/4]`..`[4/4]` live progress & root-owned `monitor/` `sudo` handoff/fallback."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt24-1e-t4-")
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.topo_mod = _load_module("wt24_topo_refresh", TOPOLOGY_REFRESH_PATH)

    def test_classified_project_can_refresh_without_legacy_csv_links(self):
        from monitor.tools import domain_bundle_store
        from tools import inventory_subset
        repo, proj = self._build_minimal_refresh_tree()
        inventory_subset.refresh_classifications(proj / "02-devices_config.csv")
        cfg=domain_bundle_store.monitor_project_paths(repo / "monitor")
        self.assertEqual(proj / "eth.csv",cfg["ETH_LOG"])
        self.assertEqual(proj / "nvsw.csv",cfg["NV_LOG"])
        self.assertEqual(proj / "ib.csv",cfg["IB_LOG"])
        self.assertEqual(proj / "99-output-monitor/infiniband/ufm-info",cfg["UFM_INFO_DIR"])
        (repo/"monitor/99-output-p2p").unlink()
        self.assertEqual(proj/"99-output-p2p",domain_bundle_store.monitor_project_paths(repo/"monitor")["P2P_OUTPUT_DIR"])
        self.assertEqual((proj/"eth.csv",proj/"ib.csv",proj/"nvsw.csv"),
                         self.topo_mod._project_monitor_inventories(proj))
        (proj/"ib.csv").write_text("hostname,type\nwrong,ib\n")
        with self.assertRaises(ValueError):
            self.topo_mod._project_monitor_inventories(proj)

    def _build_minimal_refresh_tree(self) -> tuple[Path, Path]:
        repo = self.workdir / "repo"
        (repo / "DAY0-Prepare").mkdir(parents=True, exist_ok=True)
        (repo / "monitor").mkdir(parents=True, exist_ok=True)
        (repo / "tools").mkdir(parents=True, exist_ok=True)
        shutil.copy2(TOPOLOGY_REFRESH_PATH, repo / "tools/topology_refresh.py")

        html_gen = repo / "monitor/generate-monitor-html.py"
        html_gen.write_text(
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "OUTPUT = Path(__file__).resolve().parent / 'monitor.html'\n"
            "LOG_FILE = Path(__file__).resolve().parent / 'generate-monitor.log'\n"
            "GENERATION_LOCK = Path(__file__).resolve().parent / '.generate-monitor-html.lock'\n"
            "def main(scope='prod', convert_p2p=False):\n"
            "    GENERATION_LOCK.write_text('lock', encoding='utf-8')\n"
            "    OUTPUT.write_text(f'<html>{scope}</html>', encoding='utf-8')\n"
            "    return 0\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(main())\n",
            encoding="utf-8",
        )
        html_gen.chmod(0o755)

        proj = repo / "DAY0-Prepare/proj-r"
        (proj / "p2p-rules").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        (proj / "99-output-monitor").mkdir(parents=True, exist_ok=True)
        os.symlink("proj-r", repo / "DAY0-Prepare/activate-project")
        os.symlink(proj / "99-output-p2p", repo / "monitor/99-output-p2p")
        os.symlink(proj / "99-output-monitor", repo / "monitor/99-output-monitor")

        (proj / "01-global.yaml").write_text(
            "schema_version: 2\ncommon:\n  timezone: UTC\n",
            encoding="utf-8",
        )
        v2_hdr = [
            "hostname", "type", "template", "eth0_ip", "netmask", "eth0_gw",
            "eth0_mac", "eth1_ip", "netmask", "eth1_gw", "eth1_mac", "lo_ip",
            "vlan_id", "svi_ip", "netmask", "vlan_ports",
            "bgp_asn", "bgp_ports", "bond_ports", "bond_type", "bond_mac", "peerlink_ports", "vrl",
            "evpn_vrf", "evpn_l3vni", "evpn_l3vlan", "dhcp_relay",
            "evpn_l2vni", "evpn_l2vlan", "svi_ip", "netmask", "vlan_ports",
            "sn",
        ]
        mid_na = ["NA"] * (len(v2_hdr) - 8)
        (proj / "02-devices_config.csv").write_text(
            ",".join(v2_hdr) + "\n"
            + ",".join(["leaf01", "eth", "tan-leaf", "192.0.2.21", "24", "192.0.2.1", "02:00:00:20:00:01", *mid_na, "MT2600ETH001"]) + "\n",
            encoding="utf-8",
        )
        return repo, proj

    def test_progress_lines_printed_in_text_mode_and_omitted_in_json_mode(self) -> None:
        repo, proj = self._build_minimal_refresh_tree()
        buf_txt = io.StringIO()
        with redirect_stdout(buf_txt):
            rc_txt = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=False, http_root=repo)
        self.assertEqual(0, rc_txt)
        out_txt = buf_txt.getvalue()
        pos = [out_txt.find(tag) for tag in ("[1/4]", "[2/4]", "[3/4]", "[4/4]", "[OK]")]
        self.assertTrue(all(p >= 0 for p in pos), f"Missing stage progress tags in:\n{out_txt}")
        self.assertEqual(pos, sorted(pos))

        buf_json = io.StringIO()
        with redirect_stdout(buf_json):
            rc_json = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=True, http_root=repo)
        self.assertEqual(0, rc_json)
        parsed = json.loads(buf_json.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertNotIn("[1/4]", buf_json.getvalue())

    def test_root_owned_monitor_dir_sudo_handoff_and_noninteractive_fallback(self) -> None:
        repo, proj = self._build_minimal_refresh_tree()
        mon_dir = repo / "monitor"
        real_stat = Path.stat

        def _fake_stat(path_obj: Path, *args, **kwargs):
            st = real_stat(path_obj, *args, **kwargs)
            if path_obj.resolve(strict=False) == mon_dir.resolve(strict=False):
                # Simulate root-owned 0755 `/srv/http-ztp/monitor` (`st_uid == 0`, not writable by operator)
                vals = list(st)
                vals[4] = 0          # st_uid = 0 (root)
                vals[5] = 0          # st_gid = 0 (root)
                vals[0] = stat.S_IFDIR | 0o755
                return os.stat_result(vals)
            return st

        # Case A: Non-interactive session where `sudo -n` fails -> warns & falls back to `<proj>/99-output-monitor/monitor.html`!
        seen_sudo_cmds: list[list[str]] = []
        real_sub_run = subprocess.run

        def _fake_run_fail_sudo(cmd, *args, **kwargs):
            if cmd and Path(cmd[0]).name == "sudo":
                seen_sudo_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="sudo: a password is required\n")
            return real_sub_run(cmd, *args, **kwargs)

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.object(Path, "stat", _fake_stat),
            mock.patch.object(os, "geteuid", return_value=1000),
            mock.patch.object(sys.stdin, "isatty", return_value=False),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_fail_sudo),
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
        ):
            rc = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=False, http_root=repo)

        self.assertEqual(0, rc, out_buf.getvalue() + err_buf.getvalue())
        self.assertEqual(1, len(seen_sudo_cmds))
        self.assertEqual(["sudo", "-n"], seen_sudo_cmds[0][:2])
        fallback_html = proj / "99-output-monitor/monitor.html"
        self.assertTrue(fallback_html.is_file())
        self.assertIn(str(fallback_html), out_buf.getvalue())
        self.assertRegex(out_buf.getvalue() + err_buf.getvalue(), r"(?i)warn|回退|fallback")

        # Case B: `sudo -n` succeeds -> writes `<repo>/monitor/monitor.html`
        seen_sudo_ok: list[list[str]] = []

        def _fake_run_ok_sudo(cmd, *args, **kwargs):
            if cmd and Path(cmd[0]).name == "sudo":
                seen_sudo_ok.append(list(cmd))
                (mon_dir / "monitor.html").write_text("<html>sudo-ok</html>", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return real_sub_run(cmd, *args, **kwargs)

        out_ok = io.StringIO()
        with (
            mock.patch.object(Path, "stat", _fake_stat),
            mock.patch.object(os, "geteuid", return_value=1000),
            mock.patch.object(sys.stdin, "isatty", return_value=False),
            mock.patch.object(subprocess, "run", side_effect=_fake_run_ok_sudo),
            redirect_stdout(out_ok),
        ):
            rc2 = self.topo_mod.run_topology_refresh(project=proj, scope="prod", as_json=False, http_root=repo)

        self.assertEqual(0, rc2)
        self.assertEqual(1, len(seen_sudo_ok))
        self.assertIn(str(mon_dir / "monitor.html"), out_ok.getvalue())

    def test_ib_asu_prioritizes_per_device_location_over_bare_rack_collision(self) -> None:
        """Codex Round 21 2.1: Multi-row racks sharing bare rack number (e.g. A104=SU1, B104=SU2)
        must resolve each switch's exact SU from location_map before rack_obj.scalable_unit."""
        from importlib.util import module_from_spec, spec_from_file_location

        if str(ROOT / "tools/ibdiagnet-analyze-tool") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools/ibdiagnet-analyze-tool"))
        topo_path = ROOT / "tools/ibdiagnet-analyze-tool/lib/topology.py"
        spec = spec_from_file_location("_ib_topo_r21", topo_path)
        assert spec and spec.loader
        ib_topo = module_from_spec(spec)
        sys.modules["_ib_topo_r21"] = ib_topo
        spec.loader.exec_module(ib_topo)

        loc_map = {
            "ib-leaf-su1-01": {"rack": "A104", "u": "20", "su": "SU1"},
            "ib-leaf-su2-01": {"rack": "B104", "u": "20", "su": "SU2"},
        }
        # Even if bare rack 104 Rack object carries SU1 or Core, ib-leaf-su2-01 must resolve to SU2!
        su_su2 = ib_topo._lookup_ib_node_su_from_location("ib-leaf-su2-01", loc_map)
        su_su1 = ib_topo._lookup_ib_node_su_from_location("ib-leaf-su1-01", loc_map)
        self.assertEqual("SU2", su_su2)
        self.assertEqual("SU1", su_su1)


class CodexR22EthBackfillSafetyTests(unittest.TestCase):
    """Codex R22 2.1 (P0): ETH `sync_eth_cabling_a_su` & `export_cabling_fault_id_map` backfill safety."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None,
            prefix="wt24-r22-eth-asu-",
        )
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()
        self.sync_mod = _load_module("wt24_r22_it_sync", ISSUE_SYNC_PATH)
        self.precheck_mod = _load_module("wt24_r22_precheck", FORMAT_PRECHECK_PATH)

    def _setup_project(self) -> tuple[Path, Path]:
        from ztp.tools import p2p_standardize

        proj = self.workdir / "DAY0-Prepare/proj-r22-eth"
        (proj / "99-output-p2p").mkdir(parents=True, exist_ok=True)
        mon_dir = proj / "99-output-monitor"
        mon_dir.mkdir(parents=True, exist_ok=True)
        (proj / "04-device-aliases.csv").write_text(
            "P2P Device Name,Alias\n"
            "leaf1,su1-oob-leaf1.cm.example.invalid\n",
            encoding="utf-8",
        )
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "BasicData"
        ws.append(["SU/POD", "Hostname"])
        ws.append(["SU01", "leaf1"])
        ws.append(["SU02", "leaf2"])
        ws.append(["SU03", "leaf3"])
        ws.append(["Core", "oob-core-01"])
        p2p_file = proj / "site.xlsx"
        wb.save(p2p_file)
        wb.close()
        os.symlink("site.xlsx", proj / "p2p.xlsx")
        loc_doc = p2p_standardize.extract_basicdata_locations(
            p2p_file, expected_sha256=_sha256_file(p2p_file)
        )
        p2p_standardize.write_location_json(proj / "99-output-p2p/site-location.json", loc_doc)
        return proj, mon_dir

    def _build_service(self, state: dict[str, Any]):
        precheck_mod = self.precheck_mod

        class _Req:
            def __init__(self, fn):
                self._fn = fn

            def execute(self):
                return self._fn()

        class _Values:
            def get(self_v, *, spreadsheetId, range):
                def _do():
                    rows = state["rows"]
                    if range.endswith("!A1"):
                        return {"values": [[rows[0][0]]]}
                    if range.endswith("!2:2"):
                        return {"values": [list(rows[1])]}
                    if range.endswith("!1:2"):
                        return {"values": [list(rows[0]), list(rows[1])]}
                    state["full_get_count"] = state.get("full_get_count", 0) + 1
                    snap = [list(r) for r in rows]
                    on_after_get = state.get("on_after_full_get")
                    if on_after_get is not None:
                        on_after_get(state["full_get_count"], state)
                    return {"values": snap}

                return _Req(_do)

            def batchUpdate(self_v, *, spreadsheetId, body):
                def _apply():
                    state["batches"].append(copy.deepcopy(body))
                    rows = state["rows"]
                    for item in body.get("data", []):
                        _sh, r1, r2, c1, c2 = precheck_mod.parse_range(item["range"])
                        assert r1 == r2 and c1 == c2
                        while len(rows[r1 - 1]) < c1:
                            rows[r1 - 1].append("")
                        rows[r1 - 1][c1 - 1] = item["values"][0][0]
                    return {"totalUpdatedCells": len(body.get("data", []))}

                return _Req(_apply)

        class _Spreadsheets:
            def get(self_s, *, spreadsheetId, fields=None):
                return _Req(lambda: {"sheets": [{"properties": {"sheetId": 10, "title": "ETH Cabling"}}]})

            def values(self_s):
                return _Values()

        class _Svc:
            def spreadsheets(self_s):
                return _Spreadsheets()

        return _Svc()

    @staticmethod
    def _cabling_row(headers: list[str], fid: str, a_su: str, a_node: str, a_port: str, z_node: str, status: str) -> list[str]:
        idx = {h: i for i, h in enumerate(headers)}
        row = [""] * len(headers)
        row[idx["Fault ID"]] = fid
        row[idx["A-SU"]] = a_su
        row[idx["A-Node"]] = a_node
        row[idx["A-Port"]] = a_port
        row[idx["Z-Node"]] = z_node
        row[idx["Z-Port"]] = "swp49"
        if "Status" in idx:
            row[idx["Status"]] = status
        elif "Workflow" in idx:
            row[idx["Workflow"]] = status
        return row

    def test_duplicate_nv30xxx_multi_endpoint_conflict_isolates_zero_writes_and_excludes_from_fault_map(self) -> None:
        from monitor.tools import link_id_ledger

        proj, mon_dir = self._setup_project()
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        su_idx = headers.index("A-SU")

        # Sub-case A: Only conflicted NV30001 on leaf1 (SU1) & leaf2 (SU2) -> 0 writes, status="conflict"
        state_a: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
                self._cabling_row(headers, "NV30001", "", "leaf2", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        logs_a: list[str] = []
        res_a = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "A" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_a),
            monitor_dir=mon_dir,
            allow_online_write=True,
            log=logs_a.append,
        )
        self.assertEqual("conflict", res_a["status"])
        self.assertEqual(0, res_a["updated"])
        self.assertEqual(1, res_a["conflicts"])
        self.assertEqual([], state_a["batches"])
        self.assertEqual("", state_a["rows"][2][su_idx])
        self.assertEqual("", state_a["rows"][3][su_idx])
        self.assertTrue(any("NV30001" in m and "conflict" in m.casefold() for m in logs_a), logs_a)
        fmap_a = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual("", link_id_ledger.lookup_fault_id(fmap_a, "leaf1", "swp1", "oob-core-01", "swp49"))
        self.assertEqual("", link_id_ledger.lookup_fault_id(fmap_a, "leaf2", "swp1", "oob-core-01", "swp49"))

        # Sub-case B: Conflicted NV30001 isolated while valid NV30009 on leaf3 (SU3) still updates cleanly
        state_b: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
                self._cabling_row(headers, "NV30001", "", "leaf2", "swp1", "oob-core-01", "New"),
                self._cabling_row(headers, "NV30009", "", "leaf3", "swp2", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res_b = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "A" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_b),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("synced", res_b["status"])
        self.assertEqual(1, res_b["updated"])
        self.assertEqual(1, res_b["conflicts"])
        self.assertEqual("", state_b["rows"][2][su_idx])
        self.assertEqual("", state_b["rows"][3][su_idx])
        self.assertEqual("SU3", state_b["rows"][4][su_idx])
        fmap_b = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual("", link_id_ledger.lookup_fault_id(fmap_b, "leaf1", "swp1", "oob-core-01", "swp49"))
        self.assertEqual("NV30009", link_id_ledger.lookup_fault_id(fmap_b, "leaf3", "swp2", "oob-core-01", "swp49"))

    def test_row_swap_and_concurrent_edit_between_initial_read_and_precommit_never_overwrites_manual_or_closed(self) -> None:
        proj, mon_dir = self._setup_project()
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        su_idx = headers.index("A-SU")
        fid_idx = headers.index("Fault ID")

        # 1) Codex exact counterexample: Row 3 (NV30001, New, empty) & Row 4 (NV30002, Closed, MANUAL)
        # swap physical positions right after the first full A1:AZ read!
        def _swap_rows_3_and_4(call_no: int, st: dict[str, Any]) -> None:
            if call_no == 1:
                st["rows"][2], st["rows"][3] = st["rows"][3], st["rows"][2]

        state_swap: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
                self._cabling_row(headers, "NV30002", "MANUAL", "leaf2", "swp1", "oob-core-01", "Closed"),
            ],
            "batches": [],
            "on_after_full_get": _swap_rows_3_and_4,
        }
        res_swap = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "B" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_swap),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        # Row 3 is now NV30002 (Closed, MANUAL) -> MUST remain MANUAL!
        self.assertEqual("NV30002", state_swap["rows"][2][fid_idx])
        self.assertEqual("MANUAL", state_swap["rows"][2][su_idx])
        # Row 4 is now NV30001 (New, relocated cleanly) -> updated to SU1!
        self.assertEqual("NV30001", state_swap["rows"][3][fid_idx])
        self.assertEqual("SU1", state_swap["rows"][3][su_idx])
        self.assertEqual("synced", res_swap["status"])
        self.assertEqual(1, res_swap["updated"])

        # 2) Concurrent operator edit sets NV30001 to MANUAL & Closed after initial read -> 0 writes!
        def _operator_edits_row3(call_no: int, st: dict[str, Any]) -> None:
            if call_no == 1:
                st["rows"][2][su_idx] = "MANUAL"

        state_edit: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
            "on_after_full_get": _operator_edits_row3,
        }
        res_edit = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "B" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_edit),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual(0, res_edit["updated"])
        self.assertEqual([], state_edit["batches"])
        self.assertEqual("MANUAL", state_edit["rows"][2][su_idx])

    def test_renamed_or_duplicate_status_header_refuses_backfill_and_blocks_fault_map_export(self) -> None:
        from monitor.tools import link_id_ledger

        proj, mon_dir = self._setup_project()
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        su_idx = headers.index("A-SU")

        # 1) Rename Status -> Workflow: must refuse backfill AND refuse publishing fault-id-map.json!
        workflow_headers = ["Workflow" if h == "Status" else h for h in headers]
        state_wf: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                workflow_headers,
                self._cabling_row(workflow_headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
                self._cabling_row(workflow_headers, "NV30002", "", "leaf2", "swp1", "oob-core-01", "Closed"),
            ],
            "batches": [],
        }
        logs_wf: list[str] = []
        res_wf = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "C" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_wf),
            monitor_dir=mon_dir,
            log=logs_wf.append,
        )
        self.assertEqual("missing-columns", res_wf["status"])
        self.assertEqual(0, res_wf["updated"])
        self.assertFalse(res_wf["fault_map_exported"])
        self.assertEqual([], state_wf["batches"])
        self.assertEqual("", state_wf["rows"][2][su_idx])
        self.assertEqual("", state_wf["rows"][3][su_idx])
        self.assertFalse(link_id_ledger.fault_map_path(mon_dir, "eth").exists())

        fmap_direct = self.sync_mod.export_cabling_fault_id_map(
            project=proj,
            monitor_dir=mon_dir,
            domain_name="eth",
            spreadsheet_id="1" + "C" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_wf),
        )
        self.assertEqual("missing-columns", fmap_direct["status"])
        self.assertFalse(link_id_ledger.fault_map_path(mon_dir, "eth").exists())

        # 2) Duplicate required header (`Status` twice) -> duplicate-columns, 0 writes, fault_map_exported=False
        dup_headers = list(headers) + ["Status"]
        state_dup: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                dup_headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New") + ["New"],
            ],
            "batches": [],
        }
        res_dup = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "C" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_dup),
            monitor_dir=mon_dir,
        )
        self.assertEqual("duplicate-columns", res_dup["status"])
        self.assertEqual(0, res_dup["updated"])
        self.assertFalse(res_dup["fault_map_exported"])
        self.assertEqual([], state_dup["batches"])

    def test_current_round_eth_lldpq_endpoint_eligibility_skips_stale_foreign_rows(self) -> None:
        proj, mon_dir = self._setup_project()
        eth_status = mon_dir / "ethernet/eth-status"
        eth_status.mkdir(parents=True, exist_ok=True)
        (eth_status / "20261223-0900-prod-eth-lldpq.json").write_text(
            json.dumps({
                "schema_version": 1,
                "domain": "lldp_results",
                "collection_status": "complete",
                "generated_at": 1798000000.0,
                "row_count": 1,
                "rows": [
                    {
                        "status": "FAILED",
                        "local_device": "leaf1",
                        "local_port": "swp1",
                        "expected_device": "oob-core-01",
                        "expected_port": "swp49",
                    }
                ],
            }),
            encoding="utf-8",
        )
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        su_idx = headers.index("A-SU")
        state: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                # Current-round endpoint via alias `su1-oob-leaf1.cm.example.invalid` -> eligible (SU1)
                self._cabling_row(headers, "NV30001", "", "su1-oob-leaf1.cm.example.invalid", "swp1", "oob-core-01", "New"),
                # Stale/foreign row `leaf2:swp9` absent from current `*-eth-lldpq.json` -> skipped!
                self._cabling_row(headers, "NV30002", "", "leaf2", "swp9", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "D" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("synced", res["status"])
        self.assertEqual(1, res["updated"])
        self.assertEqual("SU1", state["rows"][2][su_idx])
        self.assertEqual("", state["rows"][3][su_idx])

    def test_codex_r23_advisory_default_readback_timeout_late_closed_new_conflict_and_input_guards(self) -> None:
        """Codex R23 3.1 & 3.2: readonly_cron_optin_cli advisory default, read-back verification,
        concurrent conflict isolation before fault-id-map export, bidirectional peer check & location sha256."""
        from monitor.tools import link_id_ledger

        proj, mon_dir = self._setup_project()
        eth_tpl = copy.deepcopy(TEMPLATE["ETH Cabling"])
        headers = list(eth_tpl["headers"])
        su_idx = headers.index("A-SU")
        status_idx = headers.index("Status")

        # 0) CLI flag contract: --backfill-eth-asu defaults False and opts in when passed
        parsed_default = self.sync_mod.parse_args([])
        self.assertFalse(parsed_default.backfill_eth_asu)
        parsed_optin = self.sync_mod.parse_args(["--backfill-eth-asu"])
        self.assertTrue(parsed_optin.backfill_eth_asu)

        # 1) Default allow_online_write=False (cron mode): 0 batchUpdate calls, status="advisory-only",
        # writes eth-cabling-asu-suggestions.json with suggested SU1, and exports fault-id-map.json!
        state_adv: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res_adv = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_adv),
            monitor_dir=mon_dir,
        )
        self.assertEqual("advisory-only", res_adv["status"])
        self.assertEqual(0, res_adv["updated"])
        self.assertEqual(1, res_adv["suggested"])
        self.assertTrue(res_adv["fault_map_exported"])
        self.assertEqual([], state_adv["batches"])
        self.assertEqual("", state_adv["rows"][2][su_idx])
        sugg_path = mon_dir / "ethernet/issue-tracker/eth-cabling-asu-suggestions.json"
        self.assertTrue(sugg_path.is_file())
        sugg_doc = json.loads(sugg_path.read_text(encoding="utf-8"))
        self.assertEqual("eth-cabling-asu-suggestions-v1", sugg_doc["schema"])
        self.assertEqual(1, sugg_doc["candidate_count"])
        self.assertEqual("SU1", sugg_doc["candidates"][0]["suggested_a_su"])
        fmap_adv = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual("NV30001", link_id_ledger.lookup_fault_id(fmap_adv, "leaf1", "swp1", "oob-core-01", "swp49"))

        # Seed prior fault-id-map.json (`NV39999` on leaf3:swp9) to verify failed/conflicted runs preserve prior generation!
        link_id_ledger.write_fault_id_map(
            mon_dir,
            "eth",
            [{
                "fault_id": "NV39999",
                "status": "New",
                "local_device": "leaf3",
                "local_port": "swp9",
                "z_node": "oob-core-01",
                "z_port": "swp49",
            }],
        )

        # 2) Read-back TimeoutError (3rd full get raises TimeoutError) -> readback-unverified, verified=0, fault_map_exported=False
        def _timeout_on_3rd_get(call_no: int, _st: dict[str, Any]) -> None:
            if call_no == 3:
                raise TimeoutError("simulated Google Sheets read-back timeout")

        state_to: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
            "on_after_full_get": _timeout_on_3rd_get,
        }
        logs_to: list[str] = []
        res_to = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_to),
            monitor_dir=mon_dir,
            allow_online_write=True,
            log=logs_to.append,
        )
        self.assertEqual("readback-unverified", res_to["status"])
        self.assertEqual(0, res_to["updated"])
        self.assertEqual(1, res_to["attempted"])
        self.assertEqual(0, res_to["verified"])
        self.assertFalse(res_to["fault_map_exported"])
        fmap_after_to = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual("NV39999", link_id_ledger.lookup_fault_id(fmap_after_to, "leaf3", "swp9", "oob-core-01", "swp49"))
        self.assertEqual("", link_id_ledger.lookup_fault_id(fmap_after_to, "leaf1", "swp1", "oob-core-01", "swp49"))

        # 3) Concurrent Closed transition after 2nd get (right before batchUpdate) -> detected on read-back!
        def _close_row_after_2nd_get(call_no: int, st: dict[str, Any]) -> None:
            if call_no == 2:
                st["rows"][2][status_idx] = "Closed"

        state_late_close: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
            "on_after_full_get": _close_row_after_2nd_get,
        }
        res_late_close = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_late_close),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("readback-mismatch", res_late_close["status"])
        self.assertEqual(0, res_late_close["verified"])
        self.assertEqual(1, res_late_close["mismatches"])
        self.assertFalse(res_late_close["fault_map_exported"])

        # 4) New NV30001 conflict appearing on 2nd get -> status="conflict", 0 writes, NV30001 NOT in fault-id-map.json!
        def _add_conflict_after_1st_get(call_no: int, st: dict[str, Any]) -> None:
            if call_no == 1:
                st["rows"].append(
                    self._cabling_row(headers, "NV30001", "", "leaf2", "swp1", "oob-core-01", "New")
                )

        state_new_cf: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
            "on_after_full_get": _add_conflict_after_1st_get,
        }
        res_new_cf = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_new_cf),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("conflict", res_new_cf["status"])
        self.assertEqual(0, res_new_cf["updated"])
        self.assertEqual([], state_new_cf["batches"])
        self.assertFalse(res_new_cf["fault_map_exported"])
        fmap_after_cf = link_id_ledger.load_fault_id_map(mon_dir, "eth")
        self.assertEqual("", link_id_ledger.lookup_fault_id(fmap_after_cf, "leaf1", "swp1", "oob-core-01", "swp49"))
        self.assertEqual("NV39999", link_id_ledger.lookup_fault_id(fmap_after_cf, "leaf3", "swp9", "oob-core-01", "swp49"))

        # 5a) Corrupted eth-lldpq.json -> status="invalid-lldp-report", 0 writes!
        eth_status = mon_dir / "ethernet/eth-status"
        eth_status.mkdir(parents=True, exist_ok=True)
        lldpq_file = eth_status / "20261224-0900-prod-eth-lldpq.json"
        lldpq_file.write_text("{corrupted-json", encoding="utf-8")
        state_corrupt: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res_corrupt = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_corrupt),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("invalid-lldp-report", res_corrupt["status"])
        self.assertEqual(0, res_corrupt["updated"])
        self.assertFalse(res_corrupt["fault_map_exported"])
        self.assertEqual([], state_corrupt["batches"])

        # 5b) Peer z_node changed in eth-lldpq.json (`leaf3` vs sheet `oob-core-01`) -> skipped (0 writes)!
        lldpq_file.write_text(
            json.dumps({
                "schema_version": 1,
                "domain": "lldp_results",
                "collection_status": "complete",
                "generated_at": 1798000000.0,
                "row_count": 1,
                "rows": [
                    {
                        "status": "FAILED",
                        "local_device": "leaf1",
                        "local_port": "swp1",
                        "expected_device": "leaf3",
                        "expected_port": "swp49",
                    }
                ],
            }),
            encoding="utf-8",
        )
        state_peer_diff: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res_peer_diff = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_peer_diff),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("unchanged", res_peer_diff["status"])
        self.assertEqual(0, res_peer_diff["updated"])
        self.assertEqual([], state_peer_diff["batches"])
        self.assertEqual("", state_peer_diff["rows"][2][su_idx])
        lldpq_file.unlink()

        # 5c) Mismatched location.json source_p2p.sha256 -> status="invalid-location-json", 0 writes!
        loc_file = proj / "99-output-p2p/site-location.json"
        loc_tampered = json.loads(loc_file.read_text(encoding="utf-8"))
        loc_tampered["source_p2p"]["sha256"] = "f" * 64
        loc_file.write_text(json.dumps(loc_tampered, indent=2) + "\n", encoding="utf-8")
        state_bad_loc: dict[str, Any] = {
            "rows": [
                list(eth_tpl["title"]),
                headers,
                self._cabling_row(headers, "NV30001", "", "leaf1", "swp1", "oob-core-01", "New"),
            ],
            "batches": [],
        }
        res_bad_loc = self.sync_mod.sync_eth_cabling_a_su(
            project=proj,
            spreadsheet_id="1" + "E" * 43,
            cabling_sheet="ETH Cabling",
            service=self._build_service(state_bad_loc),
            monitor_dir=mon_dir,
            allow_online_write=True,
        )
        self.assertEqual("invalid-location-json", res_bad_loc["status"])
        self.assertEqual(0, res_bad_loc["updated"])
        self.assertFalse(res_bad_loc["fault_map_exported"])
        self.assertEqual([], state_bad_loc["batches"])

    def test_codex_r23_unpacked_xdr_ibdiagnet_directory_without_aports_emits_warning(self) -> None:
        """Codex R23 3.3: validate_ib_topology.py warns when unpacked XDR directory lacks ibdiagnet2.aports."""
        ib_dir = self.workdir / "unpacked-xdr"
        ib_dir.mkdir(parents=True, exist_ok=True)
        (ib_dir / "ibdiagnet2.db_csv").write_text(
            "START_NODES\n"
            "NodeGUID,NodeType,NodeDesc,SystemImageGUID\n"
            "0x0200000000001001,2,MF0;ew-leaf001:Q3400_RA/U1,0x0200000000001001\n"
            "0x4813890300110000,1,su01-010 mlx5_0,0x4813890300110000\n"
            "END_NODES\n",
            encoding="utf-8",
        )
        (ib_dir / "ibdiagnet2.net_dump").write_text(
            '"MF0;ew-leaf001:Q3400_RA/U1", Mellanox, 0x0200000000001001, LID 11\n'
            "# : IB# : Sta : PhysSta : MTU : LWA : LSA : FEC mode : Retran : Neighbor Guid : N# : NLID : Neighbor Description\n"
            'sw1p1 : 1 : ACT : LINK UP : 5 : 4x : 200 : RS : NO-RTR : 0x4813890300110000 : 1 : 101 : "su01-010 mlx5_0"\n',
            encoding="utf-8",
        )
        (ib_dir / "ibdiagnet2.net_dump_ext").write_text(
            "Ty : # : #IB : GUID : LID : Sta : PhysSta : LWA : LSA : Conn LID (#) : "
            "FEC mode : RTR : Raw BER : Effective BER : Symbol BER : Symbol Err : Effective Err : Node Desc\n"
            'SW : sw1p1 : 1 : 0x0200000000001001 : 11 : ACT : LINK UP : 4x : 200 : 101 : RS : NO-RTR : 1e-12 : 1e-17 : 1e-18 : 0 : 0 : "MF0;ew-leaf001:Q3400_RA/U1"\n',
            encoding="utf-8",
        )
        p2p_wb = openpyxl.Workbook()
        ws_nodes = p2p_wb.active
        ws_nodes.title = "Nodes"
        ws_nodes.append(["FabricId", "Rack", "Unit", "NodeName", "NodeType", "NodeModel", "ServerProfile", "Managed"])
        ws_nodes.append(["fab1", "R01", 40, "ew-leaf001", "switch", "Q3400_RA", "", "yes"])
        ws_nodes.append(["fab1", "R02", 10, "su01-010", "host", "GB300", "", "no"])
        ws_links = p2p_wb.create_sheet("Links")
        ws_links.append(["Protocol", "A-Node", "A-Port", "Z-Node", "Z-Port", "Source-Ref"])
        ws_links.append(["ib", "ew-leaf001", "sw1p1", "su01-010", "mlx5_0", "CL!2"])
        p2p_file = self.workdir / "legacy-xdr-p2p.xlsx"
        p2p_wb.save(p2p_file)
        p2p_wb.close()
        out_xlsx = self.workdir / "xdr-unpacked-report.xlsx"

        validator_py = ROOT / "tools/ibdiagnet-analyze-tool/scripts/validate_ib_topology.py"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(validator_py),
                "--ibdiagnet", str(ib_dir),
                "--p2p", str(p2p_file),
                "--output", str(out_xlsx),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        self.assertIn(
            "[WARN] unpacked ibdiagnet directory lacks ibdiagnet2.aports; XDR multi-plane aggregation requires the original .tgz archive or ibdiagnet2.aports",
            proc.stderr + proc.stdout,
        )


class CodexR22IbZEndpointCoreAndMissingLocationTests(unittest.TestCase):
    """Codex R22 2.2 (P1): IB Z-endpoint `Core` attribution on shared bare rack & missing `location.json` guard."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(
            dir=os.environ.get("HTTP_TEST_OWNED_ROOT") or None,
            prefix="wt24-r22-ib-su-",
        )
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name).resolve()

    def test_bare_rack_shared_by_core_spine_and_su1_leaf_preserves_z_core_and_guards_missing_location(self) -> None:
        from ztp.tools import p2p_standardize

        cvt_mod = _load_module("wt24_r22_p2p_to_cvt", P2P_TO_CVT_PATH)
        if str(ROOT / "tools/ibdiagnet-analyze-tool") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools/ibdiagnet-analyze-tool"))
        topo_mod = _load_module("wt24_r22_ib_topo", IB_TOPOLOGY_LIB_PATH)
        sync_mod = _load_module("wt24_r22_ib_sync", ISSUE_SYNC_PATH)

        proj = self.workdir / "DAY0-Prepare/2026-r22-ib"
        rules_dir = proj / "p2p-rules"
        out_p2p = proj / "99-output-p2p"
        ib_ufm = proj / "99-output-monitor/infiniband/ufm-ibdiagnet"
        ib_status = proj / "99-output-monitor/infiniband/ib-status"
        for d in (rules_dir, out_p2p, ib_ufm, ib_status):
            d.mkdir(parents=True, exist_ok=True)

        (proj / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  timezone: UTC\n"
            "  mgmt:\n"
            "    issue-tracker:\n"
            "      status: enabled\n"
            "      spreadsheet_id: " + ("1" + "F" * 43) + "\n"
            "      credentials: cre.json\n",
            encoding="utf-8",
        )
        cre_path = proj / "cre.json"
        cre_path.write_text(
            json.dumps({
                "type": "service_account",
                "project_id": "p",
                "private_key_id": "0" * 40,
                "private_key": "-----BEGIN " + "PRIVATE KEY-----\nsynthetic\n-----END " + "PRIVATE KEY-----\n",
                "client_email": "bot@p.iam.gserviceaccount.com",
                "client_id": "10001",
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
                "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/bot",
                "universe_domain": "googleapis.com",
            }),
            encoding="utf-8",
        )
        cre_path.chmod(0o600)

        (proj / "02-devices_config.csv").write_text(
            "hostname,type\n"
            "ew-spine006,ib\n"
            "ew-leaf003,ib\n"
            "ew-leaf068,ib\n"
            "ib-leaf-a104,ib\n"
            "ib-leaf-b104,ib\n",
            encoding="utf-8",
        )
        (rules_dir / "01-inventory.log").write_text(
            "[IB-SW]\new-spine*\new-leaf*\nib-leaf-*\n",
            encoding="utf-8",
        )
        shutil.copy2(PORT_MAP_TEMPLATE_PATH, rules_dir / "02-port-mapping.log")
        (rules_dir / "03-splitter.log").write_text("", encoding="utf-8")
        shutil.copy2(ROOT / "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx", rules_dir / "cvt-template.xlsx")

        # Bare rack `16` shared by `ew-leaf003` (102-05r16 -> SU1) and `ew-spine006` (102-08r16 -> Core);
        # Bare rack `104` shared by `ib-leaf-a104` (SU1) and `ib-leaf-b104` (SU2);
        # Rack `18` has `ew-leaf068` (SU5).
        p2p_file = proj / "site-ib.xlsx"
        wb = openpyxl.Workbook()
        ws_bd = wb.active
        ws_bd.title = "Basicdata"
        ws_bd.append(["Name", "hostname", "Fixed parameters", "Data Hall", "ROW", "RACK", "U", "Seq", "SU"])
        ws_bd.append(["ibsw-102-05r16u10-su1-lf-03", "ew-leaf003", "ibsw", "102", "05", "16", "10", "03", "SU1"])
        ws_bd.append(["ibsw-102-08r16u27-sp-06", "ew-spine006", "ibsw", "102", "08", "16", "27", "06", "Core"])
        ws_bd.append(["ibsw-202-08r18u10-su5-lf-68", "ew-leaf068", "ibsw", "202", "08", "18", "10", "68", "SU5"])
        ws_bd.append(["ibsw-101-01r104u10-su1-lf-01", "ib-leaf-a104", "ibsw", "101", "01", "104", "10", "01", "SU1"])
        ws_bd.append(["ibsw-101-02r104u10-su2-lf-01", "ib-leaf-b104", "ibsw", "101", "02", "104", "10", "01", "SU2"])
        ws_cs = wb.create_sheet("EW CL-CS")
        ws_cs.append(["Source hostname", "Source Port", "Dest hostname", "Dest Port"])
        ws_cs.append(["ew-leaf068", "sw42p2", "ew-spine006", "sw68p2"])
        ws_cs.append(["ew-leaf003", "sw41p1", "ew-spine006", "sw03p1"])
        ws_cs.append(["ib-leaf-a104", "sw1p1", "ew-spine006", "sw10p1"])
        ws_cs.append(["ib-leaf-b104", "sw1p1", "ew-spine006", "sw11p1"])
        wb.save(p2p_file)
        wb.close()
        (proj / "p2p.xlsx").symlink_to("site-ib.xlsx")

        loc_payload = p2p_standardize.extract_basicdata_locations(
            p2p_file,
            expected_sha256=_sha256_file(p2p_file),
            devices_csv_path=proj / "02-devices_config.csv",
        )
        loc_path = out_p2p / "site-ib-location.json"
        p2p_standardize.write_location_json(loc_path, loc_payload)

        out_cvt = out_p2p / "site-ib-cvt.xlsx"
        with mock.patch.object(cvt_mod, "REPOSITORY_ROOT", self.workdir):
            ns = cvt_mod.parse_args(["--project", str(proj), "-o", str(out_cvt), "--fabric-id", "FAB1"])
            cvt_mod.convert(ns)

        wb_cvt = openpyxl.load_workbook(out_cvt, read_only=True, data_only=True)
        try:
            layout_by_rack = {str(r[3]): (r[2] or "") for r in wb_cvt["DC Floor Layout"].iter_rows(min_row=2, values_only=True)}
        finally:
            wb_cvt.close()
        # R26-25: Basicdata identifies distinct racks by hall, row and rack number.
        self.assertEqual({
            "102F-05-16": "SU1", "102F-08-16": "Core", "202F-08-18": "SU5",
            "101F-01-104": "SU1", "101F-02-104": "SU2",
        }, layout_by_rack)

        plan = topo_mod.parse_plan(out_cvt, ROOT / "tools/ibdiagnet-analyze-tool/config/port_profiles.csv")
        run_id = "20261223-0910-prod-0123456789abcdef"
        iblink_log = ib_ufm / f"{run_id}_ufm01_iblinkinfo.log"
        iblink_log.write_text(
            'Switch: 0x0200000000000068 MF0;ew-leaf068:QM9700/U1:\n'
            '  10  1[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 99  1[  ] "MF0;ew-spine006:QM9700/U1" ( )\n'
            'Switch: 0x0200000000000003 MF0;ew-leaf003:QM9700/U1:\n'
            '  11  1[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 99  2[  ] "MF0;ew-spine006:QM9700/U1" ( )\n'
            'Switch: 0x0200000000000104 MF0;ib-leaf-a104:QM9700/U1:\n'
            '  12  1[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 99  3[  ] "MF0;ew-spine006:QM9700/U1" ( )\n'
            'Switch: 0x0200000000000204 MF0;ib-leaf-b104:QM9700/U1:\n'
            '  13  1[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 99  4[  ] "MF0;ew-spine006:QM9700/U1" ( )\n'
            'Switch: 0x0200000000000099 MF0;ew-spine006:QM9700/U1:\n'
            '  99  1[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 10  1[  ] "MF0;ew-leaf068:QM9700/U1" ( )\n'
            '  99  2[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 11  1[  ] "MF0;ew-leaf003:QM9700/U1" ( )\n'
            '  99  3[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 12  1[  ] "MF0;ib-leaf-a104:QM9700/U1" ( )\n'
            '  99  4[  ] ==( 4X 200 Gbps Active/ LinkUp)==> 13  1[  ] "MF0;ib-leaf-b104:QM9700/U1" ( )\n',
            encoding="utf-8",
        )
        loaded_loc = p2p_standardize.read_location_json(loc_path)

        # 1) With location_payload: Z-endpoint ew-spine006 MUST be "Core" (never "SU1") and each A-endpoint gets its exact SU!
        with_loc = topo_mod.build_cvt_payload_from_iblinkinfo(
            plan, iblink_log, collected_epoch=1798000000.0, location_payload=loaded_loc
        )
        by_a = {c["a_endpoint"]["node"]: c for c in with_loc}
        self.assertEqual("SU5", by_a["ew-leaf068"]["a_endpoint"]["su_number"])
        self.assertEqual("Core", by_a["ew-leaf068"]["z_endpoint"]["su_number"])
        self.assertEqual("SU1", by_a["ew-leaf003"]["a_endpoint"]["su_number"])
        self.assertEqual("Core", by_a["ew-leaf003"]["z_endpoint"]["su_number"])
        self.assertEqual("SU1", by_a["ib-leaf-a104"]["a_endpoint"]["su_number"])
        self.assertEqual("Core", by_a["ib-leaf-a104"]["z_endpoint"]["su_number"])
        self.assertEqual("SU2", by_a["ib-leaf-b104"]["a_endpoint"]["su_number"])
        self.assertEqual("Core", by_a["ib-leaf-b104"]["z_endpoint"]["su_number"])

        # 2) Without the JSON, the CVT still identifies each rack. A leaf must never overwrite Core.
        no_loc = topo_mod.build_cvt_payload_from_iblinkinfo(
            plan, iblink_log, collected_epoch=1798000000.0, location_payload=None
        )
        by_a_noloc = {c["a_endpoint"]["node"]: c for c in no_loc}
        for hostname, su in (("ew-leaf003", "SU1"), ("ew-leaf068", "SU5"),
                             ("ib-leaf-a104", "SU1"), ("ib-leaf-b104", "SU2")):
            self.assertEqual(su, by_a_noloc[hostname]["a_endpoint"]["su_number"])
            self.assertEqual("Core", by_a_noloc[hostname]["z_endpoint"]["su_number"])

        # 3) Missing `<stem>-location.json` on BasicData-backed project:
        # `post-collect.py` keeps local connectivity XLSX (`HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY=1`), marks `location_verified=False`,
        # and online `issue-tracker-sync.py` refuses with exit code 2 (`SyncError`) instead of pushing unverified SUs!
        loc_path.unlink()
        post_env = {**os.environ, "HTTP_TOPOLOGY_REFRESH_LOCAL_ONLY": "1"}
        post_res = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "infiniband/monitor/post-collect.py"),
                "--archive", str(iblink_log),
                "--project-dir", str(proj),
                "--status-dir", str(ib_status),
            ],
            cwd=ROOT, env=post_env, capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(0, post_res.returncode, post_res.stdout + post_res.stderr)
        self.assertTrue((out_p2p / f"{run_id}_ufm01-iblinkinfo-topology-validation.xlsx").is_file())
        latest_b = json.loads((ib_status / "latest-b.json").read_text(encoding="utf-8"))
        self.assertIs(False, latest_b.get("location_verified"))

        sync_out = io.StringIO()
        with redirect_stdout(sync_out):
            rc_online = sync_mod.main(["--project-dir", str(proj), "--only", "ib", "--engine-python", sys.executable])
        self.assertEqual(2, rc_online, sync_out.getvalue())
        self.assertIn("location", sync_out.getvalue().casefold())


if __name__ == "__main__":
    unittest.main()
