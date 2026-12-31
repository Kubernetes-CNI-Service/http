#!/usr/bin/env python3
"""v3.1.23 `WT-23-1A` tests: `DYN-1` (`tools/topology_refresh.py`) + `FB10` `K2/K3/N9` (`post-collect.py`).

Covers:
1. `DYN-1` (`tools/topology_refresh.py` + `monitor/switch-collection-worker.py`):
   - `tools/cli_args.py` strict CLI (`allow_abbrev=False`, `-v/--verbose/--type` exit `2`, `--help` zero side effects),
     frozen cross-lane API `run_topology_refresh(*, project=None, scope="auto", as_json=False, argv=None) -> int`
     and `main(argv=None) -> int`, plus `exec_trace` entrypoint integration (`ET-2`).
   - Sudo-free 2s hot refresh after editing `p2p-rules`, `04-device-aliases.csv` (distinguishing validation-only
     alias edits from Col 3 `Generator Name` `[CONFIG-DRIFT-NOTICE]`), `04-host-interfaces.csv`, and config-affecting
     `p2p.xlsx` fields -> immediate `.xlsx`/`.json` validation report + `monitor.html` update, re-signed
     `ib_topology_provenance.py` sidecar, zero `latest_yaml/` or `current-release.json` mutation, and zero
     `issue-tracker-sync.py` online sync invocation.
   - Live reload of refreshed topology provenance & project `04-device-aliases.csv` in
     `monitor/switch-collection-worker.py` without restarting the worker process.
2. `FB10-K2` (`{ethernet,infiniband,nvlink}/monitor/post-collect.py` confined state-dir cleanup):
   - `.inflight-round.json` stores ONLY controlled relative subdir/filename and `(st_dev, st_ino)` (no absolute
     `pinned_archive_path`).
   - Adversarial matrix across coalesce, orphan recovery, success, and failure/quarantine paths against:
     (a) forged outside `pinned_archive_path` / traversal `..` / absolute subdir,
     (b) symlinked `.inflight-archive-*` parent directory,
     (c) replaced regular-file inode at the same path -> outside/replaced sentinel files ALWAYS survive untouched!
3. `FB10-K3 + N9` (`post-collect.py` retryable failure state retention, backoff, rotation survival & fail-closed pin):
   - Multi-script workflow: callback returns `2` -> `.inflight-round.json` + input digest + pinned hardlink retained
     with `retry_count` & `next_retry_after` -> tight-spin guard defers immediate `--drain` without wiping state ->
     callback raises `RuntimeError` -> state still retained -> `collection_archive.py` rotates/deletes loose
     `eth-info/*.tar.gz` into `*-daily.tar.gz` -> after backoff window, real `post-collect.py --drain` succeeds
     (`rc=0`) from the pinned hardlink and cleans up `.inflight-round.json` & `.inflight-archive-*` once!
   - Newer round superseding backed-off inflight round, `max_retries` quarantine transition, and fail-closed
     refusal on non-`EXDEV` hardlink snapshot errors (`EPERM` / `EMLINK`).
"""

from __future__ import annotations

import errno
import gzip
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))


def _load_script_module(module_name: str, script_path: Path):
    spec = spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {script_path}")
    mod = module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_tar_gz(target: Path, members: dict[str, bytes]) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(target, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 1797638340
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return target


def _eth_switch_info_bytes(
    hostname: str,
    *,
    sn: str = "MT2600ETH001",
    mac: str = "02:00:00:10:00:11",
    lldp_peers: tuple[tuple[str, str, str, str], ...] = (),
    fdb_entries: tuple[tuple[str, str], ...] = (),
) -> bytes:
    """Build synthetic Cumulus switch `.info` capture understood by `analyze_lldp.py`."""
    sep = "#" * 60
    iface_hdr = (
        f"{'Interface':<14}{'Admin Status':<14}{'Oper Status':<14}"
        f"{'Speed':<10}{'MTU':<8}{'Type':<10}{'Remote Host':<24}{'Remote Port':<16}{'Summary':<12}"
    )
    iface_sep = (
        f"{'-' * 12:<14}{'-' * 12:<12}  {'-' * 12:<14}"
        f"{'-' * 8:<10}{'-' * 6:<8}{'-' * 8:<10}{'-' * 22:<24}{'-' * 14:<16}{'-' * 10:<12}"
    )
    rows = [iface_hdr, iface_sep]
    for local_port, oper_state, rem_host, rem_port in lldp_peers:
        rows.append(
            f"{local_port:<14}{'up':<14}{oper_state:<14}{'100G':<10}{'9216':<8}{'swp':<10}"
            f"{rem_host:<24}{rem_port:<16}{'ok':<12}"
        )
    parts = [
        f"Device: {hostname}\nSwitch Type: ETH (SN5600)\nCollect Time: 2026-12-19 03:00:00\n",
        f"{sep}\n# Execute Command: nv show platform\n{sep}\n",
        f"serial-number  {sn}\nsystem-type    SN5600\nsoftware       Cumulus Linux 5.18.0\nmgmt-mac       {mac}\n",
        f"{sep}\n# Execute Command: ip -br link\n{sep}\n",
        f"eth0             UP             {mac} <BROADCAST,MULTICAST,UP,LOWER_UP>\n",
        f"{sep}\n# Execute Command: nv show platform inventory\n{sep}\n",
        "Component  HW Version  Model  Serial  State  Type\n"
        "---------  ----------  -----  ------  -----  ----\n"
        "PSU1  A1  M1  S1  ok  psu\nFAN1/1  A1  M2  S2  ok  fan\n",
        f"{sep}\n# Execute Command: nv show system health\n{sep}\nstatus      OK\n",
        f"{sep}\n# Execute Command: nv show interface\n{sep}\n" + "\n".join(rows) + "\n",
    ]
    if fdb_entries:
        parts.append(f"{sep}\n# Execute Command: bridge fdb show\n{sep}\n")
        for fdb_mac, fdb_port in fdb_entries:
            parts.append(f"{fdb_mac} dev {fdb_port} vlan 10 master bridge\n")
    parts.append("# Collect complete\n")
    return "".join(parts).encode("utf-8")


def _nvl_switch_info_bytes(hostname: str) -> bytes:
    sep = "#" * 60
    return (
        f"Device: {hostname}\n"
        f"{sep}\n# Execute Command: nv show system\n{sep}\n"
        f"hostname: {hostname}\nbuild: NVOS 25.02.2002\n"
    ).encode("utf-8")


def _build_dual_p2p_workbook(
    path: Path,
    *,
    eth_links: list[tuple[str, str, str, str]],
    ib_links: list[tuple[str, str, str, str]] | None = None,
    basic_locations: list[tuple[str, str]] | None = None,
) -> Path:
    wb = openpyxl.Workbook()
    ws_eth = wb.active
    ws_eth.title = "OOB-Links"
    ws_eth.append(["Source", "", "Dest", ""])
    ws_eth.append(["Name", "Port", "Name", "Port"])
    for row in eth_links:
        ws_eth.append(list(row))

    if ib_links:
        ws_ib = wb.create_sheet("CL-Links")
        ws_ib.append(["Source", "", "Dest", ""])
        ws_ib.append(["Name", "Port", "Name", "Port"])
        for row in ib_links:
            ws_ib.append(list(row))

    if basic_locations is not None:
        ws_loc = wb.create_sheet("BasicData")
        ws_loc.append(["Device", "SU"])
        for dev, su in basic_locations:
            ws_loc.append([dev, su])

    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    wb.close()
    return path


class TopologyRefreshCliAndHotRefreshWorkflowTests(unittest.TestCase):
    """Contract 1: `DYN-1` `tools/topology_refresh.py` CLI, API, drift boundary & live worker reload."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.topo_script = ROOT / "tools/topology_refresh.py"
        cls.topo_mod = _load_script_module("wt231a_topology_refresh", cls.topo_script)
        cls.worker_mod = _load_script_module("wt231a_switch_worker", ROOT / "monitor/switch-collection-worker.py")

    def test_cli_contract_help_zero_side_effect_retired_flags_and_frozen_api_signature(self) -> None:
        # 1) Frozen cross-lane API signature for `11-load.py --refresh-topology` (`WT-23-1B`)
        sig = inspect.signature(self.topo_mod.run_topology_refresh)
        for param_name in ("project", "scope", "as_json", "argv"):
            self.assertIn(param_name, sig.parameters)
            self.assertEqual(inspect.Parameter.KEYWORD_ONLY, sig.parameters[param_name].kind)
        self.assertIsNone(sig.parameters["project"].default)
        self.assertEqual("auto", sig.parameters["scope"].default)
        self.assertIs(False, sig.parameters["as_json"].default)
        self.assertIsNone(sig.parameters["argv"].default)

        main_sig = inspect.signature(self.topo_mod.main)
        self.assertIn("argv", main_sig.parameters)

        # 2) `--help` exits 0 with zero filesystem or trace side effects
        with tempfile.TemporaryDirectory(prefix="wt231a-help-") as tmp:
            trace_dir = Path(tmp) / "should-not-exist-trace"
            res = subprocess.run(
                [sys.executable, "-B", str(self.topo_script), "--help"],
                env={
                    **os.environ,
                    "HTTP_TRACE": "verbose",
                    "HTTP_TRACE_NO_PROJECT_DIR": str(trace_dir),
                },
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertIn("--project", res.stdout)
            self.assertIn("--scope", res.stdout)
            self.assertIn("--json", res.stdout)
            self.assertNotIn("--verbose", res.stdout)
            self.assertFalse(trace_dir.exists(), "--help must have zero trace/filesystem side effects")

        # 3) Retired `-v` / `--verbose` / `--type` and abbreviated `--proj` exit 2
        for bad_args in (["-v"], ["--verbose"], ["--type", "prod"], ["--proj", "demo"]):
            with self.subTest(bad_args=bad_args):
                bad = subprocess.run(
                    [sys.executable, "-B", str(self.topo_script), *bad_args],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(2, bad.returncode, bad.stdout + bad.stderr)

    def _create_hermetic_repo_and_project(self, base: Path) -> tuple[Path, Path, Path]:
        """Build a hermetic mini HTTP_ROOT + active project with real converters, analyzers, and HTML generator."""
        repo = base / "http"
        for rel_dir in (
            "DAY0-Prepare/template/p2p-rules",
            "tools/lldp-analyze-tool",
            "tools/ibdiagnet-analyze-tool",
            "ztp/tools",
            "ztp/config/cumulus/template/P2P",
            "ztp/config/cumulus/latest_yaml",
            "ztp/config/nvos/template/P2P",
            "ztp/config/nvos/latest_yaml",
            "ethernet/monitor",
            "infiniband/monitor",
            "nvlink/monitor",
            "monitor/tools",
            "monitor/templates",
            "monitor/issue-tracker",
            "monitor/status",
        ):
            (repo / rel_dir).mkdir(parents=True, exist_ok=True)

        for pkg_rel in ("tools", "ztp/tools", "monitor/tools"):
            for py_src in (ROOT / pkg_rel).glob("*.py"):
                if py_src.is_file():
                    shutil.copy2(py_src, repo / pkg_rel / py_src.name)

        # Copy required real scripts & shared libraries into hermetic repo
        files_to_copy = [
            "tools/lldp-analyze-tool/analyze_lldp.py",
            "tools/lldp-analyze-tool/build_report.py",
            "tools/lldp-analyze-tool/04-lldp-device-aliases.json",
            "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py",
            "ztp/config/nvos/template/P2P/p2p-to-validation.py",
            "ethernet/monitor/post-collect.py",
            "infiniband/monitor/post-collect.py",
            "nvlink/monitor/post-collect.py",
            "monitor/generate-monitor-html.py",
            "monitor/switch-collection-worker.py",
            "monitor/issue-tracker/switch-status.py",
            "DAY0-Prepare/template/p2p-rules/01-inventory.log",
            "DAY0-Prepare/template/p2p-rules/02-port-mapping.log",
            "DAY0-Prepare/template/p2p-rules/03-splitter.log",
            "DAY0-Prepare/template/p2p-rules/air-template-no-oob.json",
            "DAY0-Prepare/template/p2p-rules/air-template.json",
            "DAY0-Prepare/template/p2p-rules/lldpq-template.dot",
            "DAY0-Prepare/template/p2p-rules/cvt-template.xlsx",
        ]
        for rel in files_to_copy:
            src = ROOT / rel
            if src.is_file():
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

        for tpl in (ROOT / "monitor/templates").glob("*"):
            if tpl.is_file():
                shutil.copy2(tpl, repo / "monitor/templates" / tpl.name)

        # Managed ETH analyzer symlink + lightweight hermetic IB analyzer writing valid report + provenance
        (repo / "ethernet/monitor/analyze-tool").symlink_to("../../tools/lldp-analyze-tool/analyze_lldp.py")
        ib_analyzer = repo / "infiniband/monitor/analyze-tool"
        ib_analyzer.write_text(
            "#!/usr/bin/env python3\n"
            "import argparse, json, sys, zipfile\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[2]\n"
            "sys.path.insert(0, str(ROOT))\n"
            "from ztp.tools import ib_topology_provenance as prov\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--ibdiagnet', '--iblinkinfo', dest='actual', required=True)\n"
            "p.add_argument('--p2p', required=True)\n"
            "p.add_argument('--output', required=True)\n"
            "p.add_argument('--payload-json')\n"
            "p.add_argument('--collected-epoch')\n"
            "p.add_argument('--device-aliases')\n"
            "p.add_argument('--location-json')\n"
            "args = p.parse_args()\n"
            "import openpyxl\n"
            "wb = openpyxl.Workbook()\n"
            "ws = wb.active; ws.title = 'Summary'; ws.append(['Metric', 'Value']); ws.append(['Total', 1])\n"
            "for label in ('Matching', 'Loose_Matching', 'Down', 'Unconfirmed', 'Undefined'):\n"
            "    wb.create_sheet(label + '_Links').append(['A-Node', 'A-Port', 'Z-Node', 'Z-Port'])\n"
            "wb.create_sheet('Miswired_Links').append(['A-Node', 'A-Port', 'Z-Node', 'Z-Port'])\n"
            "out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True)\n"
            "wb.save(out); wb.close()\n"
            "profile = Path(args.p2p).parent.parent / 'p2p-rules/cvt-template.xlsx'\n"
            "prov.write_report_provenance(out, Path(args.p2p).resolve(), Path(args.actual).resolve(), profile.resolve())\n"
            "if args.payload_json:\n"
            "    Path(args.payload_json).write_text(json.dumps([{'circuit_id': 'IB-CKT-1', 'status': 'OK'}]) + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        ib_analyzer.chmod(0o755)

        # Spy script for `issue-tracker-sync.py` — must NEVER be called during `topology_refresh.py`!
        sync_calls_log = base / "issue-tracker-sync-calls.jsonl"
        sync_spy = repo / "monitor/issue-tracker/issue-tracker-sync.py"
        sync_spy.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"Path({str(sync_calls_log)!r}).open('a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        sync_spy.chmod(0o755)

        # Create active project `site-dyn1`
        project = repo / "DAY0-Prepare/site-dyn1"
        for sub in (
            "p2p-rules",
            "99-output-p2p",
            "99-output-ztp",
            "99-output-eth/20261219_010000",
            "99-output-ib_nvl/20261219_010000-ib",
            "99-output-monitor/ethernet/eth-info",
            "99-output-monitor/ethernet/eth-status",
            "99-output-monitor/ethernet/eth_spx-link",
            "99-output-monitor/infiniband/ib-info",
            "99-output-monitor/infiniband/ib-status",
            "99-output-monitor/infiniband/ib-link",
            "99-output-monitor/infiniband/ufm-info",
            "99-output-monitor/infiniband/ufm-status",
            "99-output-monitor/infiniband/ufm-ibdiagnet",
            "99-output-monitor/nvlink/nvsw-info",
            "99-output-monitor/nvlink/nvl-status",
            "99-output-monitor/nvlink/nvsw-status",
            "99-output-monitor/nvlink/nvsw-link",
        ):
            (project / sub).mkdir(parents=True, exist_ok=True)

        for seed in (repo / "DAY0-Prepare/template/p2p-rules").iterdir():
            shutil.copy2(seed, project / "p2p-rules" / seed.name)

        (project / "p2p-rules/01-inventory.log").write_text(
            "[Eth-SW]\nleaf*\n[IB-SW]\nib-leaf*\n[Server]\ngpu*\nP2P-PEER-*\n",
            encoding="utf-8",
        )
        (project / "p2p-rules/02-port-mapping.log").write_text(
            "[Eth-SW]\n1to1#,swp#\n[Server]\nBMC,ipmi0\neth0,eth0\n[IB-SW]\n1to1#,1/#/1\n",
            encoding="utf-8",
        )
        (project / "01-global.yaml").write_text(
            "schema_version: 2\n"
            "common:\n"
            "  mgmt:\n"
            "    timezone: Etc/UTC\n",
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
        csv_rows = [
            ",".join(v2_hdr),
            ",".join(["leaf01", "eth", "tan-leaf", "192.0.2.11", "24", "192.0.2.1", "02:00:00:10:00:11", *mid_na, "MT2600ETH001"]),
            ",".join(["ib-leaf01", "ib", "NA", "192.0.2.21", "24", "192.0.2.1", "02:00:00:10:00:21", *mid_na, "MT2600IB0001"]),
            ",".join(["nvl-sw01", "nvl", "NA", "192.0.2.31", "24", "192.0.2.1", "02:00:00:10:00:31", *mid_na, "MT2600NVL001"]),
        ]
        (project / "02-devices_config.csv").write_text("\n".join(csv_rows) + "\n", encoding="utf-8")
        (project / "02-dhcp-subnet_config.csv").write_text(
            "subnet,netmask,range_start,range_end,gateway\n"
            "192.0.2.0,255.255.255.0,192.0.2.100,192.0.2.200,192.0.2.1\n",
            encoding="utf-8",
        )
        (project / "ib.csv").symlink_to("02-devices_config.csv")

        p2p_real = _build_dual_p2p_workbook(
            project / "site-fabric-v1.xlsx",
            eth_links=[
                ("leaf01", "1", "P2P-PEER-SRV01", "BMC"),
                ("leaf01", "2", "gpu01", "eth0"),
            ],
            ib_links=[
                ("ib-leaf01", "1", "gpu01", "1"),
            ],
            basic_locations=[
                ("leaf01", "SU1"),
                ("ib-leaf01", "SU1"),
            ],
        )
        (project / "p2p.xlsx").symlink_to(p2p_real.name)

        # Wire setup pointers so active project & monitor/converter bridges work cleanly
        from tools.project_contract import pointer_link_target

        (repo / "DAY0-Prepare/activate-project").symlink_to(project.name)
        for link_rel, target_rel in (
            ("ztp/config/cumulus/template/P2P/p2p.xlsx", "p2p.xlsx"),
            ("ztp/config/cumulus/template/P2P/output-p2p", "99-output-p2p"),
            ("ztp/config/nvos/template/P2P/p2p.xlsx", "p2p.xlsx"),
            ("ztp/config/nvos/template/P2P/output-p2p", "99-output-p2p"),
            ("ethernet/monitor/99-output-p2p", "99-output-p2p"),
            ("ethernet/monitor/eth-info", "99-output-monitor/ethernet/eth-info"),
            ("ethernet/monitor/eth-status", "99-output-monitor/ethernet/eth-status"),
            ("infiniband/monitor/99-output-p2p", "99-output-p2p"),
            ("infiniband/monitor/ufm-ibdiagnet", "99-output-monitor/infiniband/ufm-ibdiagnet"),
            ("infiniband/monitor/ib-status", "99-output-monitor/infiniband/ib-status"),
            ("nvlink/monitor/99-output-p2p", "99-output-p2p"),
            ("nvlink/monitor/nvsw-info", "99-output-monitor/nvlink/nvsw-info"),
            ("nvlink/monitor/nvl-status", "99-output-monitor/nvlink/nvl-status"),
            ("nvlink/monitor/nvsw-status", "99-output-monitor/nvlink/nvsw-status"),
            ("monitor/01-global.yaml", "01-global.yaml"),
            ("monitor/02-devices_config.csv", "02-devices_config.csv"),
            ("monitor/99-output-p2p", "99-output-p2p"),
            ("monitor/ethernet", "99-output-monitor/ethernet"),
            ("monitor/infiniband", "99-output-monitor/infiniband"),
            ("monitor/nvlink", "99-output-monitor/nvlink"),
            ("monitor/ztp-status", "99-output-ztp"),
            ("infiniband/monitor/ib.csv", "ib.csv"),
        ):
            lp = repo / link_rel
            if os.path.lexists(lp):
                if lp.is_dir() and not lp.is_symlink():
                    shutil.rmtree(lp)
                else:
                    lp.unlink()
            lp.symlink_to(pointer_link_target(link_rel, target_rel))

        # Populate sentinel `latest_yaml/` and `current-release.json` to prove zero mutation
        (repo / "ztp/config/cumulus/latest_yaml/020000100011.yaml").write_text(
            "- set:\n    system:\n      hostname: leaf01\n",
            encoding="utf-8",
        )
        (repo / "ztp/config/nvos/latest_yaml/020000100021.yaml").write_text(
            "- set:\n    system:\n      hostname: ib-leaf01\n",
            encoding="utf-8",
        )
        current_release_doc = {
            "schema_version": 2,
            "release_id": "rel-baseline-0001",
            "project": project.name,
            "deployment_scope": "prod",
            "switch_scope": "all",
            "dhcp_status": "enabled",
            "inputs": {
                "global": _sha256(project / "01-global.yaml"),
                "devices": _sha256(project / "02-devices_config.csv"),
                "subnet": _sha256(project / "02-dhcp-subnet_config.csv"),
                "p2p": _sha256(p2p_real),
            },
            "input_sources": {
                "p2p": {"path": p2p_real.name, "sha256": _sha256(p2p_real)},
            },
            "components": {
                "cumulus": {
                    "release_id": "eth-rel-1",
                    "manifest_sha256": "a" * 64,
                    "published_marker_sha256": "b" * 64,
                    "release_dir": "99-output-eth/20261219_010000",
                },
            },
        }
        (project / "99-output-ztp/current-release.json").write_text(
            json.dumps(current_release_doc, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        # Populate latest valid ETH, IB, and NVL collection archives on disk!
        # - `swp1` sees LLDP peer `actual-bmc-srv01:rf0` (initially WRONG_PEER until port-map + alias refresh!)
        # - `swp2` has no LLDP, only FDB MAC `02:00:00:aa:bb:01` (initially NO_LLDP until `04-host-interfaces.csv` refresh!)
        eth_arch = _make_tar_gz(
            project / "99-output-monitor/ethernet/eth-info/20261219-0300-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "failed_count": 0,
                    "planned_count": 1,
                    "device_count": 1,
                    "planned_devices": ["leaf01"],
                    "collected_at": "2026-12-19T03:00:00Z",
                }).encode("utf-8"),
                "leaf01.info": _eth_switch_info_bytes(
                    "leaf01",
                    lldp_peers=(
                        ("swp1", "up", "actual-bmc-srv01", "rf0"),
                        ("swp2", "up", "", ""),
                    ),
                    fdb_entries=(("02:00:00:aa:bb:01", "swp2"),),
                ),
            },
        )
        assert eth_arch.is_file()

        ib_arch = (
            project
            / "99-output-monitor/infiniband/ufm-ibdiagnet"
            / "20261219-0300-prod-a2a2a2a2a2a2a2a2_ufm01_ibdiagnet2.tgz"
        )
        with gzip.open(ib_arch, "wb") as gzf:
            gzf.write(b"ibdiagnet-synthetic-snapshot\n")

        _make_tar_gz(
            project / "99-output-monitor/nvlink/nvsw-info/20261219-0300-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "failed_count": 0,
                    "planned_count": 1,
                    "device_count": 1,
                    "planned_devices": ["nvl-sw01"],
                }).encode("utf-8"),
                "nvl-sw01.info": _nvl_switch_info_bytes("nvl-sw01"),
            },
        )
        return repo, project, sync_calls_log

    def test_sudo_free_hot_refresh_across_p2p_rules_aliases_host_csv_p2p_drift_and_worker_reload(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wt231a-dyn1-") as tmp:
            base = Path(tmp).resolve()
            repo, project, sync_calls_log = self._create_hermetic_repo_and_project(base)
            out_p2p = project / "99-output-p2p"
            eth_status = project / "99-output-monitor/ethernet/eth-status"
            ib_status = project / "99-output-monitor/infiniband/ib-status"
            nvl_status = project / "99-output-monitor/nvlink/nvl-status"

            rel_file = project / "99-output-ztp/current-release.json"
            cumulus_yaml = repo / "ztp/config/cumulus/latest_yaml/020000100011.yaml"
            nvos_yaml = repo / "ztp/config/nvos/latest_yaml/020000100021.yaml"
            rel_sha_before = _sha256(rel_file)
            cumulus_sha_before = _sha256(cumulus_yaml)
            nvos_sha_before = _sha256(nvos_yaml)

            def _run_refresh(*extra_args: str, trace_mode: str = "off") -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-B", str(repo / "tools/topology_refresh.py"), *extra_args],
                    cwd=repo,
                    env={
                        **os.environ,
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "HTTP_TRACE": trace_mode,
                    },
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )

            # --- Phase 1: Initial sudo-free topology refresh (+ `exec_trace` light session verification!) ---
            r1 = _run_refresh("-p", project.name, "--json", trace_mode="light")
            self.assertEqual(0, r1.returncode, r1.stdout + r1.stderr)
            j1 = json.loads(r1.stdout)
            self.assertTrue(j1["ok"])
            self.assertFalse(j1["config_drift_notice"])
            self.assertFalse(j1["issue_tracker_sync_invoked"])

            # Verify all topology & validation artifacts + monitor.html + trace session exist!
            dot_path = out_p2p / "site-fabric-v1-lldpq.dot"
            cvt_path = out_p2p / "site-fabric-v1-cvt.xlsx"
            loc_path = out_p2p / "site-fabric-v1-location.json"
            snap_path = out_p2p / "active-topology-snapshot.json"
            self.assertTrue(dot_path.is_file())
            self.assertTrue(cvt_path.is_file())
            self.assertTrue(loc_path.is_file())
            self.assertTrue(snap_path.is_file())
            self.assertTrue((repo / "monitor/monitor.html").is_file())
            self.assertTrue((eth_status / "latest-b.json").is_file())
            self.assertTrue((ib_status / "latest-b.json").is_file())
            self.assertTrue((nvl_status / "latest-b.json").is_file())
            self.assertTrue((project / "99-output-trace/sessions").is_dir())
            self.assertGreaterEqual(len(list((project / "99-output-trace/sessions").iterdir())), 1)

            # Verify IB CVT provenance sidecar passes strict `read_cvt_provenance`!
            from ztp.tools import ib_topology_provenance

            cvt_prov_1 = ib_topology_provenance.read_cvt_provenance(cvt_path)
            self.assertEqual(_sha256(cvt_path), cvt_prov_1["cvt_sha256"])

            # Initially: `swp1` expected `P2P-PEER-SRV01:ipmi0` (saw `actual-bmc-srv01:rf0` -> SW_LLDP_PRESENT / WARNING),
            # `swp2` expected `gpu01:eth0` (no LLDP, no host CSV yet -> NO_LLDP / WARNING)
            b_eth_1 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            wire_1 = json.loads(Path(b_eth_1["payload"]["path"]).read_text(encoding="utf-8"))
            rows_1 = {r["local_port"]: r for r in wire_1["rows"]}
            self.assertEqual("WARNING", rows_1["swp1"]["status"])
            self.assertEqual("SW_LLDP_PRESENT", rows_1["swp1"]["lldp_status"])
            self.assertEqual("WARNING", rows_1["swp2"]["status"])
            self.assertEqual("NO_LLDP", rows_1["swp2"]["lldp_status"])

            # --- Phase 2: Edit `p2p-rules/02-port-mapping.log` (`BMC -> rf0`) + validation-only `04-device-aliases.csv` ---
            (project / "p2p-rules/02-port-mapping.log").write_text(
                "[Eth-SW]\n1to1#,swp#\n[Server]\nBMC,rf0\neth0,eth0\n[IB-SW]\n1to1#,1/#/1\n",
                encoding="utf-8",
            )
            (project / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias,Generator Name\n"
                "P2P-PEER-SRV01,actual-bmc-srv01,\n",
                encoding="utf-8",
            )
            html_mtime_1 = (repo / "monitor/monitor.html").stat().st_mtime_ns

            r2 = _run_refresh("-p", project.name, "--json")
            self.assertEqual(0, r2.returncode, r2.stdout + r2.stderr)
            j2 = json.loads(r2.stdout)
            self.assertFalse(
                j2["config_drift_notice"],
                f"Validation-only alias + server port-map edit must NOT trigger config drift: {j2}",
            )
            b_eth_2 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            wire_2 = json.loads(Path(b_eth_2["payload"]["path"]).read_text(encoding="utf-8"))
            rows_2 = {r["local_port"]: r for r in wire_2["rows"]}
            self.assertEqual("SUCCESS", rows_2["swp1"]["status"], "swp1 must turn green after rule + alias refresh!")
            self.assertEqual("WARNING", rows_2["swp2"]["status"])
            self.assertGreaterEqual((repo / "monitor/monitor.html").stat().st_mtime_ns, html_mtime_1)

            # IB CVT provenance must ALSO be freshly re-signed for updated `02-port-mapping.log`!
            cvt_prov_2 = ib_topology_provenance.read_cvt_provenance(cvt_path)
            self.assertEqual(
                _sha256(project / "p2p-rules/02-port-mapping.log"),
                cvt_prov_2["sources"]["port_map"]["sha256"],
            )

            # --- Phase 3: Edit `04-host-interfaces.csv` (`REQ26` host MAC promotion) ---
            (project / "04-host-interfaces.csv").write_text(
                "source,hostname,sn,interface,mac,ip,bond_master,timestamp\n"
                "bcm,gpu01,SN-GPU01,eth0,02:00:00:aa:bb:01,192.0.2.80,,2026-12-19T03:05:00Z\n",
                encoding="utf-8",
            )
            # A duplicate must not stop a real refresh, alter the registry, or
            # turn the FDB-only link green. Removing the conflict must be enough
            # for the following refresh to promote that one port without load.
            registry = project / "04-host-interfaces.csv"
            clean = registry.read_bytes()
            duplicate = clean + b"bcm,gpu02,SN-GPU02,eth0,02:00:00:aa:bb:01,192.0.2.81,,2026-12-19T03:05:00Z\n"
            registry.write_bytes(duplicate)
            conflict = _run_refresh("-p", project.name, "--json")
            self.assertEqual(0, conflict.returncode, conflict.stdout + conflict.stderr)
            receipt = json.loads(conflict.stdout)
            self.assertTrue(receipt["ok"])
            self.assertEqual(1, len(receipt["duplicate_mac_warnings"]))
            self.assertIn("[WARN]", conflict.stderr)
            for marker in ("source=bcm", "gpu01:eth0", "gpu02:eth0"):
                self.assertIn(marker, receipt["duplicate_mac_warnings"][0])
                self.assertIn(marker, conflict.stderr)
            self.assertEqual(duplicate, registry.read_bytes())
            conflict_b = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            self.assertNotEqual(b_eth_2["dedup_key"]["eth_validation_provenance_sha256"],
                                conflict_b["dedup_key"]["eth_validation_provenance_sha256"])
            report = json.loads(Path(conflict_b["payload"]["path"]).read_bytes())
            verdicts = {row["local_port"]: row["status"] for row in report["rows"]}
            self.assertEqual("SUCCESS", verdicts["swp1"])
            self.assertEqual("WARNING", verdicts["swp2"])
            registry.write_bytes(clean)
            r3 = _run_refresh("-p", project.name, "--json")
            self.assertEqual(0, r3.returncode, r3.stdout + r3.stderr)
            j3 = json.loads(r3.stdout)
            self.assertFalse(j3["config_drift_notice"])
            self.assertEqual([], j3["duplicate_mac_warnings"])
            b_eth_3 = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
            self.assertNotEqual(
                b_eth_2["dedup_key"]["eth_validation_provenance_sha256"],
                b_eth_3["dedup_key"]["eth_validation_provenance_sha256"],
            )
            wire_3 = json.loads(Path(b_eth_3["payload"]["path"]).read_text(encoding="utf-8"))
            rows_3 = {r["local_port"]: r for r in wire_3["rows"]}
            self.assertEqual("SUCCESS", rows_3["swp1"]["status"])
            self.assertEqual("SUCCESS", rows_3["swp2"]["status"], "swp2 must turn green via 04-host-interfaces.csv!")

            # --- Phase 4: Edit Col 3 `Generator Name` in `04-device-aliases.csv` -> `[CONFIG-DRIFT-NOTICE]` ---
            (project / "04-device-aliases.csv").write_text(
                "P2P Device Name,Alias,Generator Name\n"
                "P2P-PEER-SRV01,actual-bmc-srv01,\n"
                "leaf01,leaf01,fs-gen-leaf-01\n",
                encoding="utf-8",
            )
            r4_txt = _run_refresh("-p", project.name)
            self.assertEqual(0, r4_txt.returncode, r4_txt.stdout + r4_txt.stderr)
            self.assertIn("[CONFIG-DRIFT-NOTICE]", r4_txt.stdout)

            r4_json = _run_refresh("-p", project.name, "--json")
            self.assertEqual(0, r4_json.returncode, r4_json.stdout + r4_json.stderr)
            j4 = json.loads(r4_json.stdout)
            self.assertTrue(j4["config_drift_notice"])
            self.assertIn("generator_name_changed", j4["config_drift_details"]["reasons"])

            # --- Phase 5: Edit config-affecting `p2p.xlsx` switch link -> `[CONFIG-DRIFT-NOTICE]` ---
            p2p_v2 = _build_dual_p2p_workbook(
                project / "site-fabric-v2.xlsx",
                eth_links=[
                    ("leaf01", "1", "P2P-PEER-SRV01", "BMC"),
                    ("leaf01", "2", "gpu01", "eth0"),
                    ("leaf01", "3", "gpu02", "eth0"),
                ],
                ib_links=[("ib-leaf01", "1", "gpu01", "1")],
                basic_locations=[("leaf01", "SU2"), ("ib-leaf01", "SU2")],
            )
            (project / "p2p.xlsx").unlink()
            (project / "p2p.xlsx").symlink_to(p2p_v2.name)

            # Check live worker reload BEFORE vs AFTER refresh in the same worker module (zero restart!)
            proj_key = hashlib.sha256(os.fsencode(project.resolve())).hexdigest()
            # R26-10: a local wiring edit cannot write back device identities,
            # subnet configuration, aliases or the inventory of host interfaces.
            protected = [project / n for n in ("02-devices_config.csv", "02-dhcp-subnet_config.csv",
                                                "04-device-aliases.csv", "04-host-interfaces.csv")]
            before = {p: (_sha256(p), p.stat().st_mtime_ns) for p in protected}
            r5 = _run_refresh("-p", project.name, "--json")
            self.assertEqual(before, {p: (_sha256(p), p.stat().st_mtime_ns) for p in protected})
            self.assertEqual(0, r5.returncode, r5.stdout + r5.stderr)
            j5 = json.loads(r5.stdout)
            self.assertTrue(j5["config_drift_notice"])
            self.assertIn("p2p_switch_config_inputs_changed", j5["config_drift_details"]["reasons"])
            self.assertTrue((out_p2p / "site-fabric-v2-lldpq.dot").is_file())
            self.assertTrue((out_p2p / "site-fabric-v2-cvt.xlsx").is_file())
            self.assertTrue((out_p2p / "site-fabric-v2-location.json").is_file())

            with mock.patch.object(self.worker_mod, "HTTP_ROOT", repo.resolve()):
                loaded_snap = self.worker_mod.load_active_topology_snapshot(project, http_root=repo)
                self.assertIsNotNone(loaded_snap)
                assert loaded_snap is not None
                self.assertEqual("site-fabric-v2.xlsx", loaded_snap["p2p"]["name"])

                priv_dir = base / "worker-cycle-private"
                priv_dir.mkdir(parents=True, exist_ok=True)
                bindings = {"input_inventory": str(priv_dir / "input.csv")}
                act = self.worker_mod._collection_snapshot_activity_sources(
                    "ethernet/prod", bindings, project_key=proj_key
                )
                self.assertIsNotNone(act)
                assert act is not None
                self.assertEqual(_sha256(p2p_v2), act["topology"]["sha256"])
                self.assertEqual(
                    _sha256(out_p2p / "site-fabric-v2-lldpq.dot"),
                    act["sources"]["dot"]["sha256"],
                )
                self.assertEqual(
                    _sha256(project / "04-device-aliases.csv"),
                    act["sources"]["device_aliases"]["sha256"],
                    "Worker must freeze updated project `04-device-aliases.csv` without restart!",
                )

            # Zero mutation of `current-release.json` or `latest_yaml/`, and ZERO online `issue-tracker-sync.py` calls!
            self.assertEqual(rel_sha_before, _sha256(rel_file), "current-release.json must NEVER be modified!")
            self.assertEqual(cumulus_sha_before, _sha256(cumulus_yaml), "cumulus latest_yaml must NEVER be modified!")
            self.assertEqual(nvos_sha_before, _sha256(nvos_yaml), "nvos latest_yaml must NEVER be modified!")
            self.assertFalse(sync_calls_log.exists(), "issue-tracker-sync.py must NEVER be invoked by topology_refresh!")


class Fb10K2ConfinedCleanupAdversarialTests(unittest.TestCase):
    """Contract 2: `FB10-K2` confined state-dir cleanup across coalesce, orphan recovery, success, and failure."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.eth_post = _load_script_module("wt231a_eth_post_k2", ROOT / "ethernet/monitor/post-collect.py")
        cls.ib_post = _load_script_module("wt231a_ib_post_k2", ROOT / "infiniband/monitor/post-collect.py")
        cls.nvl_post = _load_script_module("wt231a_nvl_post_k2", ROOT / "nvlink/monitor/post-collect.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt231a-k2-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_three_real_post_collect_entries_without_old_links(self):
        project = self.base / "DAY0-Prepare/example"
        (project/"99-output-p2p").mkdir(parents=True)
        (project.parent/"activate-project").symlink_to(project.name)
        for network, incoming, status in (("infiniband","ufm-ibdiagnet","ib-status"),
                                          ("nvlink","nvsw-info","nvsw-status"),
                                          ("ethernet","eth-info","eth-status")):
            with self.subTest(network=network):
                here = self.base / network / "monitor"
                here.mkdir(parents=True)
                (here/"project-files").symlink_to("../../DAY0-Prepare/activate-project")
                path = here / "post-collect.py"
                shutil.copy2(ROOT/network/"monitor/post-collect.py",path)
                expected = project / "99-output-monitor" / network
                (expected/incoming).mkdir(parents=True)
                mod = _load_script_module("v27_post_"+network,path)
                self.assertEqual(expected/incoming,mod.ARCHIVE_DIR.resolve())
                output = mod.resolve_output_dir() if network=="ethernet" else mod.OUTPUT_DIR
                self.assertEqual(project/"99-output-p2p",output.resolve())
                args = () if network=="nvlink" else (output,)
                self.assertEqual((project,expected/status),mod._resolve_project_and_status_dir(*args))
                (here/incoming).mkdir()
                mod = _load_script_module("v27_post_local_"+network,path)
                self.assertEqual(here/incoming,mod.ARCHIVE_DIR)

    def _make_eth_arch(self, name: str) -> Path:
        return _make_tar_gz(
            self.base / "eth-info" / name,
            {"leaf01.info": _eth_switch_info_bytes("leaf01")},
        )

    def test_inflight_marker_stores_only_controlled_relative_pin_metadata_no_absolute_pin_path(self) -> None:
        status_dir = self.base / "eth-status"
        a1 = self._make_eth_arch("20261219-0100-prod.tar.gz")
        self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0100", "archive": str(a1)})

        observed_inflight_doc: list[dict] = []

        def _inspect_inflight(_item: dict) -> int:
            raw_inflight = json.loads((status_dir / ".inflight-round.json").read_text(encoding="utf-8"))
            observed_inflight_doc.append(raw_inflight)
            return 0

        rc = self.eth_post.drain_pending_rounds(status_dir, _inspect_inflight)
        self.assertEqual(0, rc)
        self.assertEqual(1, len(observed_inflight_doc))
        doc = observed_inflight_doc[0]
        self.assertNotIn("pinned_archive_path", doc, ".inflight-round.json must NOT store arbitrary path strings")
        self.assertTrue(str(doc["pinned_archive_dir"]).startswith(".inflight-archive-"))
        self.assertNotIn("/", str(doc["pinned_archive_dir"]))
        self.assertNotIn("..", str(doc["pinned_archive_dir"]))
        self.assertEqual("20261219-0100-prod.tar.gz", doc["pinned_archive_name"])
        self.assertIsInstance(doc["pinned_archive_dev"], int)
        self.assertIsInstance(doc["pinned_archive_ino"], int)

    def _prepare_attacked_marker(
        self,
        status_dir: Path,
        marker_filename: str,
        attack: str,
        outside_dir: Path,
    ) -> Path:
        """Create a real pinned marker, then inject one of 3 adversarial attacks; return sentinel Path."""
        arch = self._make_eth_arch("20261219-0200-prod.tar.gz")
        self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0200", "archive": str(arch)})
        pending_file = status_dir / ".pending-round.json"
        doc = json.loads(pending_file.read_text(encoding="utf-8"))
        rel_dir = doc["pinned_archive_dir"]
        fname = doc["pinned_archive_name"]
        real_pin_dir = status_dir / rel_dir
        real_pin_file = real_pin_dir / fname

        target_marker = status_dir / marker_filename
        if marker_filename == ".inflight-round.json":
            doc.pop("pinned_archive_path", None)
            pending_file.unlink()

        if attack == "forged_outside_path":
            sentinel = outside_dir / f"sentinel-{marker_filename}-{attack}.dat"
            sentinel.write_bytes(b"CRITICAL-OUTSIDE-DATA")
            doc["pinned_archive_path"] = str(sentinel)
            target_marker.write_text(json.dumps(doc) + "\n", encoding="utf-8")
            return sentinel

        if attack == "traversal_rel_dir":
            sentinel = outside_dir / fname
            sentinel.write_bytes(b"CRITICAL-TRAVERSAL-DATA")
            doc.pop("pinned_archive_path", None)
            doc["pinned_archive_dir"] = "../outside"
            target_marker.write_text(json.dumps(doc) + "\n", encoding="utf-8")
            return sentinel

        if attack == "symlinked_parent_dir":
            sym_target_dir = outside_dir / f"sym-target-{marker_filename}"
            sym_target_dir.mkdir(parents=True, exist_ok=True)
            sentinel = sym_target_dir / fname
            # Even if hardlinked to the exact same `(st_dev, st_ino)` as `real_pin_file`, symlink parent MUST abort!
            os.link(real_pin_file, sentinel)
            shutil.rmtree(real_pin_dir)
            real_pin_dir.symlink_to(sym_target_dir)
            target_marker.write_text(json.dumps(doc) + "\n", encoding="utf-8")
            return sentinel

        if attack == "replaced_inode":
            real_pin_file.unlink()
            sentinel = real_pin_file
            sentinel.write_bytes(b"DIFFERENT-INODE-SENTINEL")
            target_marker.write_text(json.dumps(doc) + "\n", encoding="utf-8")
            return sentinel

        raise AssertionError(f"unknown attack {attack}")

    def test_k2_adversarial_matrix_across_coalesce_orphan_success_and_failure_paths(self) -> None:
        attacks = ("forged_outside_path", "traversal_rel_dir", "symlinked_parent_dir", "replaced_inode")

        for attack in attacks:
            # 1) Coalesce path: superseding a tampered `.pending-round.json` with a newer round
            with self.subTest(path="coalesce", attack=attack):
                case_dir = self.base / f"coalesce-{attack}"
                status_dir = case_dir / "eth-status"
                outside_dir = case_dir / "outside"
                outside_dir.mkdir(parents=True)
                sentinel = self._prepare_attacked_marker(status_dir, ".pending-round.json", attack, outside_dir)
                newer = self._make_eth_arch("20261219-0205-prod.tar.gz")
                self.eth_post.write_pending_round(
                    status_dir, {"round_key": "20261219-0205", "archive": str(newer)}
                )
                self.assertTrue(sentinel.exists(), f"Coalesce {attack}: sentinel must survive untouched!")

            # 2) Orphan recovery path: draining a tampered `.inflight-round.json`
            with self.subTest(path="orphan_recovery", attack=attack):
                case_dir = self.base / f"orphan-{attack}"
                status_dir = case_dir / "eth-status"
                outside_dir = case_dir / "outside"
                outside_dir.mkdir(parents=True)
                sentinel = self._prepare_attacked_marker(status_dir, ".inflight-round.json", attack, outside_dir)
                ran: list[str] = []
                self.eth_post.drain_pending_rounds(status_dir, lambda item: ran.append(item["round_key"]) or 0)
                self.assertEqual([], ran, f"Orphan recovery {attack}: tampered marker must be quarantined, not run")
                self.assertTrue(sentinel.exists(), f"Orphan recovery {attack}: sentinel must survive untouched!")
                self.assertGreaterEqual(len(list(status_dir.glob(".quarantined-round-*.json"))), 1)

            # 3) Success completion path: tampering occurs while `runner` is mid-flight, then `runner` returns `0`
            with self.subTest(path="success_completion", attack=attack):
                case_dir = self.base / f"success-{attack}"
                status_dir = case_dir / "eth-status"
                outside_dir = case_dir / "outside"
                outside_dir.mkdir(parents=True)
                arch = self._make_eth_arch("20261219-0210-prod.tar.gz")
                self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0210", "archive": str(arch)})
                sentinel_holder: list[Path] = []

                def _tamper_then_succeed(item: dict) -> int:
                    inf_path = status_dir / ".inflight-round.json"
                    inf_doc = json.loads(inf_path.read_text(encoding="utf-8"))
                    rel_d = inf_doc["pinned_archive_dir"]
                    fn = inf_doc["pinned_archive_name"]
                    pdir = status_dir / rel_d
                    pfile = pdir / fn
                    if attack == "forged_outside_path":
                        s = outside_dir / "s-ok.dat"
                        s.write_bytes(b"KEEP")
                        item["pinned_archive_path"] = str(s)
                        inf_doc["pinned_archive_path"] = str(s)
                        inf_path.write_text(json.dumps(inf_doc) + "\n", encoding="utf-8")
                        sentinel_holder.append(s)
                    elif attack == "traversal_rel_dir":
                        s = outside_dir / fn
                        s.write_bytes(b"KEEP")
                        item["pinned_archive_dir"] = "../outside"
                        inf_doc["pinned_archive_dir"] = "../outside"
                        inf_path.write_text(json.dumps(inf_doc) + "\n", encoding="utf-8")
                        sentinel_holder.append(s)
                    elif attack == "symlinked_parent_dir":
                        st_dir = outside_dir / "sym-ok"
                        st_dir.mkdir(parents=True, exist_ok=True)
                        s = st_dir / fn
                        os.link(pfile, s)
                        shutil.rmtree(pdir)
                        pdir.symlink_to(st_dir)
                        sentinel_holder.append(s)
                    elif attack == "replaced_inode":
                        pfile.unlink()
                        pfile.write_bytes(b"NEW-INODE")
                        sentinel_holder.append(pfile)
                    return 0

                rc = self.eth_post.drain_pending_rounds(status_dir, _tamper_then_succeed)
                self.assertEqual(0, rc)
                self.assertTrue(sentinel_holder[0].exists(), f"Success {attack}: sentinel must survive untouched!")

            # 4) Failure / quarantine path (Codex exact K2 repro: forged marker + callback returns 2 / hits max_retries)
            with self.subTest(path="failure_quarantine", attack=attack):
                case_dir = self.base / f"failure-{attack}"
                status_dir = case_dir / "eth-status"
                outside_dir = case_dir / "outside"
                outside_dir.mkdir(parents=True)
                arch = self._make_eth_arch("20261219-0215-prod.tar.gz")
                self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0215", "archive": str(arch)})
                sentinel_fail: list[Path] = []

                def _tamper_then_fail_rc2(item: dict) -> int:
                    inf_path = status_dir / ".inflight-round.json"
                    inf_doc = json.loads(inf_path.read_text(encoding="utf-8"))
                    inf_doc["retry_count"] = 99  # force immediate quarantine attempt too!
                    rel_d = inf_doc["pinned_archive_dir"]
                    fn = inf_doc["pinned_archive_name"]
                    pdir = status_dir / rel_d
                    pfile = pdir / fn
                    if attack == "forged_outside_path":
                        s = outside_dir / "s-fail.dat"
                        s.write_bytes(b"KEEP-FAIL")
                        item["pinned_archive_path"] = str(s)
                        inf_doc["pinned_archive_path"] = str(s)
                        sentinel_fail.append(s)
                    elif attack == "traversal_rel_dir":
                        s = outside_dir / fn
                        s.write_bytes(b"KEEP-FAIL")
                        item["pinned_archive_dir"] = "../outside"
                        inf_doc["pinned_archive_dir"] = "../outside"
                        sentinel_fail.append(s)
                    elif attack == "symlinked_parent_dir":
                        st_dir = outside_dir / "sym-fail"
                        st_dir.mkdir(parents=True, exist_ok=True)
                        s = st_dir / fn
                        os.link(pfile, s)
                        shutil.rmtree(pdir)
                        pdir.symlink_to(st_dir)
                        sentinel_fail.append(s)
                    elif attack == "replaced_inode":
                        pfile.unlink()
                        pfile.write_bytes(b"NEW-INODE-FAIL")
                        sentinel_fail.append(pfile)
                    inf_path.write_text(json.dumps(inf_doc) + "\n", encoding="utf-8")
                    return 2

                rc = self.eth_post.drain_pending_rounds(status_dir, _tamper_then_fail_rc2)
                self.assertEqual(2, rc)
                self.assertTrue(sentinel_fail[0].exists(), f"Failure {attack}: sentinel must survive untouched!")

        # Also verify IB and NVL `post-collect.py` refuse forged `pinned_archive_path`!
        for label, mod in (("ib", self.ib_post), ("nvl", self.nvl_post)):
            with self.subTest(network=label):
                sdir = self.base / f"{label}-status"
                outside_sentinel = self.base / f"{label}-outside-sentinel.dat"
                outside_sentinel.write_bytes(b"DO-NOT-DELETE")
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / ".inflight-round.json").write_text(
                    json.dumps({
                        "round_key": "20261219-0300",
                        "archive": str(outside_sentinel),
                        "pinned_archive_path": str(outside_sentinel),
                    }) + "\n",
                    encoding="utf-8",
                )
                mod.drain_pending_rounds(sdir, lambda _it: 2)
                self.assertTrue(outside_sentinel.exists())


class Fb10K3RetryableFailureRotationAndBackoffWorkflowTests(unittest.TestCase):
    """Contract 3: `FB10-K3 + N9` retryable failure retention, cross-day rotation survival, backoff & fail-closed pin."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.eth_post = _load_script_module("wt231a_eth_post_k3", ROOT / "ethernet/monitor/post-collect.py")

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wt231a-k3-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_k3_multi_script_rc2_and_exception_retain_pin_across_archive_rotation_then_succeed_once(self) -> None:
        project = self.base / "DAY0-Prepare/site-k3"
        out_p2p = project / "99-output-p2p"
        eth_info = project / "99-output-monitor/ethernet/eth-info"
        eth_status = project / "99-output-monitor/ethernet/eth-status"
        for d in (out_p2p, eth_info, eth_status, project / "p2p-rules"):
            d.mkdir(parents=True, exist_ok=True)

        (project / "01-global.yaml").write_text(
            "schema_version: 2\ncommon:\n  mgmt:\n    timezone: Etc/UTC\n",
            encoding="utf-8",
        )
        (project / "02-devices_config.csv").write_text(
            "hostname,type,template,eth0_ip,netmask,eth0_gw,eth0_mac\n"
            "leaf01,eth,tan-leaf,192.0.2.11,24,192.0.2.1,02:00:00:10:00:11\n",
            encoding="utf-8",
        )
        (project / "p2p-rules/01-inventory.log").write_text("[Eth-SW]\nleaf*\n[Server]\nsrv*\n", encoding="utf-8")
        (project / "p2p-rules/02-port-mapping.log").write_text("[Eth-SW]\n1to1#,swp#\n[Server]\neth0,eth0\n", encoding="utf-8")
        p2p_wb = _build_dual_p2p_workbook(
            project / "k3-oob.xlsx",
            eth_links=[("leaf01", "1", "srv01", "eth0")],
        )
        (project / "p2p.xlsx").symlink_to(p2p_wb.name)
        (out_p2p / "k3-oob-lldpq.dot").write_text('"leaf01":"swp1" -- "srv01":"eth0"\n', encoding="utf-8")

        arch_2359 = _make_tar_gz(
            eth_info / "20261218-2359-prod.tar.gz",
            {
                "collection.json": json.dumps({
                    "environment": "prod",
                    "subset": False,
                    "partial": False,
                    "failed_count": 0,
                    "planned_count": 1,
                    "device_count": 1,
                    "planned_devices": ["leaf01"],
                }).encode("utf-8"),
                "leaf01.info": _eth_switch_info_bytes(
                    "leaf01",
                    lldp_peers=(("swp1", "up", "srv01", "eth0"),),
                ),
            },
        )
        expected_arch_sha = _sha256(arch_2359)

        # Enqueue round at t=1000.0
        self.eth_post.write_pending_round(
            eth_status,
            {
                "round_key": "20261218-2359",
                "archive": str(arch_2359),
                "environment": "prod",
                "no_p2p_convert": True,
            },
            require_pin=True,
        )

        # 1) Attempt 1 at t=1000.0: callback returns `2` -> `.inflight-round.json` & pinned hardlink MUST survive!
        calls: list[int] = []
        rc_fail = self.eth_post.drain_pending_rounds(
            eth_status,
            lambda _item: (calls.append(1) or 2),
            now_epoch=1000.0,
        )
        self.assertEqual(2, rc_fail)
        self.assertEqual([1], calls)
        self.assertTrue((eth_status / ".inflight-round.json").is_file())
        inflight_1 = json.loads((eth_status / ".inflight-round.json").read_text(encoding="utf-8"))
        self.assertEqual(1, inflight_1["retry_count"])
        self.assertIn("rc=2", inflight_1["last_error"])
        self.assertEqual(expected_arch_sha, inflight_1["archive_sha256"])
        self.assertTrue(inflight_1.get("input_digest"))
        next_after_1 = float(inflight_1["next_retry_after"])
        self.assertGreater(next_after_1, 1000.0)
        pin_file = eth_status / inflight_1["pinned_archive_dir"] / inflight_1["pinned_archive_name"]
        self.assertTrue(pin_file.is_file())

        # 2) Tight-spin backoff guard: before `next_retry_after` elapses (t = 1000.5), `--drain` exits cleanly
        #    WITHOUT invoking `runner` and WITHOUT deleting `.inflight-round.json` or `pin_file`!
        rc_deferred = self.eth_post.drain_pending_rounds(
            eth_status,
            lambda _item: (calls.append(99) or 0),
            now_epoch=1000.5,
        )
        self.assertEqual(0, rc_deferred)
        self.assertEqual([1], calls, "Tight-spin guard must NOT invoke callback before next_retry_after!")
        self.assertTrue((eth_status / ".inflight-round.json").is_file())
        self.assertTrue(pin_file.is_file())

        # 3) Attempt 2 after first backoff window (`t = next_after_1 + 1.0`): callback raises `RuntimeError`!
        def _raise_boom(_item: dict) -> int:
            calls.append(2)
            raise RuntimeError("simulated transient crash")

        with self.assertRaisesRegex(RuntimeError, "simulated transient crash"):
            self.eth_post.drain_pending_rounds(
                eth_status,
                _raise_boom,
                now_epoch=next_after_1 + 1.0,
            )
        self.assertEqual([1, 2], calls)
        self.assertTrue((eth_status / ".inflight-round.json").is_file())
        self.assertTrue(pin_file.is_file())
        inflight_2 = json.loads((eth_status / ".inflight-round.json").read_text(encoding="utf-8"))
        self.assertEqual(2, inflight_2["retry_count"])
        self.assertIn("RuntimeError", inflight_2["last_error"])
        next_after_2 = float(inflight_2["next_retry_after"])
        self.assertGreater(next_after_2 - (next_after_1 + 1.0), next_after_1 - 1000.0, "Backoff must step up!")

        # 4) Cross-UTC-day rotation via real `tools/collection_archive.py`!
        #    Add a newer next-day subset archive so `20261218-2359-prod.tar.gz` is bundled into
        #    `20261218-daily.tar.gz` and UNLINKED from `eth-info/`!
        _make_tar_gz(
            eth_info / "20261219-0005-prod.tar.gz",
            {"leaf01.info": _eth_switch_info_bytes("leaf01")},
        )
        from datetime import datetime, timezone
        from tools.collection_archive import archive_directory

        archive_directory(eth_info, now=datetime(2026, 12, 19, 0, 10, tzinfo=timezone.utc))
        self.assertTrue((eth_info / "20261218-daily.tar.gz").is_file())
        self.assertFalse(arch_2359.exists(), "Original loose 23:59 archive must be unlinked by rotation!")
        self.assertTrue(pin_file.is_file(), "Pinned hardlink in eth-status must remain intact across rotation!")

        # 5) After `next_after_2` elapses, run real `ethernet/monitor/post-collect.py --drain`!
        fake_html = self.base / "fake-html.py"
        fake_html.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        fake_html.chmod(0o755)
        fake_sync = self.base / "fake-sync.py"
        fake_sync.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        fake_sync.chmod(0o755)

        with mock.patch.object(self.eth_post, "OUTPUT_DIR", out_p2p), \
                mock.patch.object(self.eth_post, "HTML_GENERATOR", fake_html), \
                mock.patch.object(self.eth_post, "ISSUE_TRACKER_SYNC", fake_sync), \
                mock.patch.object(self.eth_post, "_now_epoch", return_value=next_after_2 + 5.0):
            rc_recover = self.eth_post.main([
                "--drain",
                "--project-dir", str(project),
                "--status-dir", str(eth_status),
            ])
        self.assertEqual(0, rc_recover)
        self.assertFalse((eth_status / ".inflight-round.json").exists(), "Success must clean .inflight-round.json!")
        self.assertFalse(pin_file.exists(), "Success must clean pinned hardlink once!")
        self.assertEqual([], list(eth_status.glob(".inflight-archive*")))
        self.assertTrue((out_p2p / "20261218-2359-prod-ethernet-topology-validation.xlsx").is_file())
        latest_b = json.loads((eth_status / "latest-b.json").read_text(encoding="utf-8"))
        self.assertEqual("20261218-2359-prod.tar.gz", latest_b["input"]["name"])
        self.assertEqual(expected_arch_sha, latest_b["input"]["sha256"])

    def test_k3_supersede_backed_off_round_max_retries_quarantine_and_hardlink_fail_closed(self) -> None:
        status_dir = self.base / "status-edge"
        eth_info = self.base / "eth-info-edge"
        eth_info.mkdir(parents=True)
        a1 = _make_tar_gz(eth_info / "20261219-0400-prod.tar.gz", {"leaf01.info": _eth_switch_info_bytes("leaf01")})
        a2 = _make_tar_gz(eth_info / "20261219-0405-prod.tar.gz", {"leaf01.info": _eth_switch_info_bytes("leaf01")})

        # 1) Backed-off failed round `a1` is immediately superseded when newer `a2` arrives!
        self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0400", "archive": str(a1)})
        self.assertEqual(2, self.eth_post.drain_pending_rounds(status_dir, lambda _it: 2, now_epoch=2000.0))
        inf_a1 = json.loads((status_dir / ".inflight-round.json").read_text(encoding="utf-8"))
        pin_a1 = status_dir / inf_a1["pinned_archive_dir"] / inf_a1["pinned_archive_name"]
        self.assertTrue(pin_a1.is_file())

        # Submit newer `a2` BEFORE `a1`'s backoff expires (`t = 2000.2`) -> `a2` runs immediately and cleans `pin_a1`!
        self.eth_post.write_pending_round(status_dir, {"round_key": "20261219-0405", "archive": str(a2)})
        ran_keys: list[str] = []
        rc_sup = self.eth_post.drain_pending_rounds(
            status_dir,
            lambda it: (ran_keys.append(it["round_key"]) or 0),
            now_epoch=2000.2,
        )
        self.assertEqual(0, rc_sup)
        self.assertEqual(["20261219-0405"], ran_keys)
        self.assertFalse(pin_a1.exists(), "Superseded backed-off pin must be cleaned up!")
        self.assertFalse((status_dir / ".inflight-round.json").exists())

        # 2) Exceeding `MAX_INFLIGHT_RETRIES` moves `.inflight-round.json` to `.quarantined-round-*.json`!
        q_dir = self.base / "status-quarantine"
        self.eth_post.write_pending_round(q_dir, {"round_key": "20261219-0410", "archive": str(a1)})
        with mock.patch.object(self.eth_post, "MAX_INFLIGHT_RETRIES", 2):
            self.assertEqual(2, self.eth_post.drain_pending_rounds(q_dir, lambda _it: 2, now_epoch=3000.0))
            self.assertTrue((q_dir / ".inflight-round.json").is_file())
            self.assertEqual(2, self.eth_post.drain_pending_rounds(q_dir, lambda _it: 2, now_epoch=3100.0))
            self.assertFalse((q_dir / ".inflight-round.json").exists())
            quarantined = list(q_dir.glob(".quarantined-round-*.json"))
            self.assertEqual(1, len(quarantined))
            q_doc = json.loads(quarantined[0].read_text(encoding="utf-8"))
            self.assertIn("max_retries", q_doc["reason"])
            self.assertEqual([], list(q_dir.glob(".inflight-archive*")))

        # 3) Outcome 4: non-`EXDEV` hardlink failure (`EPERM` / `EMLINK`) fails closed — refuses async enqueue!
        fail_pin_dir = self.base / "status-pinfail"
        with mock.patch("os.link", side_effect=OSError(errno.EPERM, "hardlink operation not permitted")):
            with self.assertRaises(OSError):
                self.eth_post.write_pending_round(
                    fail_pin_dir,
                    {"round_key": "20261219-0420", "archive": str(a1)},
                )
            self.assertFalse((fail_pin_dir / ".pending-round.json").exists())

            rc_cli_enq = self.eth_post.main([
                "--archive", str(a1),
                "--scope", "prod",
                "--status-dir", str(fail_pin_dir),
                "--enqueue",
            ])
            self.assertEqual(2, rc_cli_enq, "--enqueue must fail closed when hardlink snapshot creation fails!")
            self.assertFalse((fail_pin_dir / ".pending-round.json").exists())
            self.assertEqual([], list(fail_pin_dir.glob(".inflight-archive*")))


if __name__ == "__main__":
    unittest.main()
